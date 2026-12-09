// `insight-cli work`: the shared reconstruction ledger on the hub. Every command is one hub request;
// files are uploaded as hub blobs first. There is no local ledger: an unreachable hub fails with hub.unavailable.
import {command,Permission,type CommandContext,type OptionDefinition} from '@eyeauras/cli-factory';
import {dirname,join,resolve} from 'node:path';
import {mkdir,mkdtemp,readdir,readFile,rm,stat,writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {createHash} from 'node:crypto';
import {type Workspace} from '../workspace.js';
import {Artifacts} from '../artifacts.js';
import {analysisDirectory} from '../analysis-storage.js';
import {cacheBase} from '../analysis-default.js';
import {localPaths} from '../core/layout.js';
import {connectHub} from '../hub/client.js';
import type {HubClient} from '../hub/contract.js';
import {ledgerDigest} from '../hub/ledger-store.js';
import {type Attachment,type DiscoverScope,type Snapshot,array,discoverScope,fail,identifier,integer,object,parseLease,passportListFields,passportTextFields,rva,sha,string} from './model.js';
import {packageVersion} from '../package-version.js';
import {saveDashboard} from './dashboard.js';
import {LedgerClient,WorkHubs,hubProjectName} from './client.js';
import {legacyRows} from './legacy.js';

type Access=<T>(c:CommandContext,action:(workspace:Workspace)=>Promise<T>)=>Promise<T>;
/** A plan (work ledger) of the hub project; --project always names the hub project (#186). */
const project={flags:'--plan <id>',description:'Plan in the hub project',required:true};
const hubProject={flags:'--project <name>',description:'Hub project (default: the profile hub project)'};
const tagList=(value:unknown)=>value===undefined?undefined:String(value).split(',').map(t=>t.trim()).filter(Boolean);
const file={flags:'--file <path>',description:'Bounded JSON input, uploaded to the hub before use',required:true};
const task={flags:'--task <id>',description:'Assigned work item',required:true};
const worker={flags:'--worker <id>',description:'Cooperative worker label, not authenticated identity',required:true};
const fence={flags:'--fence <n>',description:'Current monotonic lease fence',required:true};
const ttl={flags:'--ttl <seconds>',description:'Lease lifetime on the hub clock, 30..3600 seconds',defaultValue:600};
const revision={flags:'--expect-revision <n>',description:'Observed revision; only intervening planning changes conflict',required:true};
const epoch={flags:'--epoch <id>',description:'Optional project incarnation from brief; a mismatch is rejected'};
/** --plan on commands addressed by task or lease (#198): optional, the hub checks that the task belongs to it. */
const taskPlan={flags:'--plan <id>',description:'Plan of the task (optional: the task or lease names it; another plan is refused)'};
const planOf=(o:Record<string,unknown>)=>o.plan===undefined?{}:{plan:identifier(o.plan)};
const leaseOption={flags:'--lease <token>',description:'Lease token from work next/claim; replaces --task, --worker, --fence and --epoch'};
/** Lease-holding commands accept one token or the explicit task/worker/fence triple. */
const held:OptionDefinition[]=[leaseOption,{...task,required:false},{...worker,required:false},{...fence,required:false},epoch];
function leaseOf(o:Record<string,unknown>):{task:string;worker:string;fence:number;epoch?:string} {
  if(o.lease!==undefined){
    const l=parseLease(o.lease);
    for(const [key,value] of [['task',l.task],['worker',l.worker],['fence',l.fence],['epoch',l.epoch]] as const)
      if(o[key]!==undefined&&value!==undefined&&String(o[key])!==String(value))fail('invalid',`--lease disagrees with explicit --${key}.`);
    return {...l,epoch:o.epoch===undefined?l.epoch:identifier(o.epoch)};
  }
  if(o.task===undefined||o.worker===undefined||o.fence===undefined)fail('invalid','Pass --lease, or all of --task, --worker and --fence.');
  return {task:identifier(o.task),worker:identifier(o.worker),fence:integer(o.fence,1,Number.MAX_SAFE_INTEGER),...(o.epoch===undefined?{}:{epoch:identifier(o.epoch)})};
}
const functionId={flags:'--function <id>',description:'Exact full-hash/RVA function identity',required:true};
const kindOption={flags:'--kind <kind>',description:'reconstruct, review or discover',defaultValue:'reconstruct'};
/** Traversal of a discover task; --functions names its roots. */
const traversal:OptionDefinition[]=[
  {flags:'--strategy <strategy>',description:'discover: breadth (BFS, default) or depth (DFS)'},
  {flags:'--direction <direction>',description:'discover: callees (default), callers or both'},
  {flags:'--max-depth <n>',description:`discover: deepest level, roots are 0 (default 2)`},
  {flags:'--max-functions <n>',description:`discover: most visited functions including roots (default 50)`}];
function traversalOf(o:Record<string,unknown>):DiscoverScope|undefined {
  const given=[o.strategy,o.direction,o.maxDepth,o.maxFunctions].some(value=>value!==undefined);
  if(o.kind!=='discover'){if(given)fail('invalid','--strategy, --direction, --max-depth and --max-functions apply only to --kind discover.');return undefined;}
  return discoverScope(o);
}
const pageLimit={flags:'--limit <n>',description:'Maximum rows (1..1000)',defaultValue:100};
const list=(value:unknown)=>value===undefined?undefined:string(value,Infinity).split(',');
const optionalEpoch=(o:Record<string,unknown>)=>o.epoch===undefined?undefined:identifier(o.epoch);
async function readJson(path:string){
  try{return JSON.parse(await readFile(path,'utf8')) as unknown;}
  catch(error){if((error as NodeJS.ErrnoException).code==='ENOENT')fail('notFound','Input file does not exist: '+path);return fail('invalid','Input must be valid UTF-8 JSON.');}
}

/**
 * Writes a new directory with the retained source/contract of every assigned function and a manifest
 * skeleton whose paths are relative to it. Review manifests leave approved=null; it must be decided.
 */
async function materialize(ledger:LedgerClient,handoff:any,directory:string) {
  await mkdir(directory,{recursive:true});
  if((await readdir(directory)).length)fail('invalid',`${directory} is not empty; pass a new or empty directory.`);
  const task=handoff.task,files:string[]=[],rows:Record<string,unknown>[]=[];
  if(task.kind==='discover'){
    // A report skeleton: roots already at depth 0 with their xrefs still to be observed.
    const manifest=resolve(directory,'discovery-report.json');
    await writeFile(manifest,JSON.stringify({schema:1,kind:'discovery-report',task:task.id,binarySha256:handoff.project.binarySha256,
      discover:task.discover,model:{source:'ghidra',revision:null},
      visited:handoff.functions.map((fn:any)=>({function:fn.id,name:fn.name,depth:0,xrefs:{source:null,complete:null}})),
      edges:[],frontier:[],summary:null,recommended:[]},null,1)+'\n',{flag:'wx'});
    return {directory,manifest,files:0,next:'Fill model, visited, edges, frontier and summary within discover, then: work submit --lease LEASE --file '+manifest};
  }
  for(const fn of handoff.functions){
    const label=fn.rva.toString(16).padStart(8,'0'),folder=resolve(directory,label);await mkdir(folder);
    const copy=async(attachment:Attachment|undefined,name:string)=>{
      if(!attachment)return undefined;const target=resolve(folder,name);
      await ledger.download(attachment,target);files.push(target);return label+'/'+name;};
    const source=await copy(fn.source,'source'+(fn.source?.name?.match(/\.[A-Za-z0-9]{1,8}$/)?.[0]??'.cpp'));
    const contract=await copy(fn.contract,'contract.json');
    // Rework needs the reason: the retained review note and the corpus comparison summary, when present.
    const review=fn.review as {approved?:boolean;worker?:string;sourceSha256?:string;note?:Attachment}|undefined;
    const reviewNote=review?.note?.sha256?await copy(review.note,'previous-review.md'):undefined;
    const comparison=fn.comparison as Record<string,unknown>|undefined;
    if(review||comparison||fn.reviewRequired){
      const target=resolve(folder,'rework-reason.json');
      await writeFile(target,JSON.stringify({review:review?{approved:review.approved,worker:review.worker,
        reviewedSourceSha256:review.sourceSha256,note:reviewNote??null}:null,
        reviewRequired:fn.reviewRequired??null,
        comparison:comparison?{cases:comparison.cases,mismatches:comparison.mismatches,
          firstMismatchInputs:comparison.firstMismatchInputs??null,sourceSha256:comparison.sourceSha256}:null},null,1)+'\n',{flag:'wx'});
      files.push(target);
    }
    if(task.kind==='review'){
      if(!fn.source)fail('invalid','A review assignment names a function without source.');
      rows.push({id:fn.id,sourceSha256:fn.source.sha256,approved:null,note:label+'/review.md',source,contract});
    }else{
      // The passport to fill: every required field, empty, so its shape is known before the first submit.
      const passportPath=resolve(folder,label+'.contract.json');
      await writeFile(passportPath,JSON.stringify(Object.fromEntries([...passportTextFields.map(k=>[k,'']),...passportListFields.map(k=>[k,[]])]),null,1)+'\n',{flag:'wx'});
      files.push(passportPath);
      rows.push({id:fn.id,source:label+'/'+label+'.cpp',contract:label+'/'+label+'.contract.json',...(source?{previousSource:source,previousContract:contract}:{})});
    }
  }
  const manifest=resolve(directory,task.kind==='review'?'review-manifest.json':'submission.json');
  await writeFile(manifest,JSON.stringify({functions:rows},null,1)+'\n',{flag:'wx'});
  return {directory,manifest,files:files.length,
    next:task.kind==='review'?'Write each note, set approved true/false, then: work review --lease LEASE --file '+manifest
      :'Write each .cpp and fill each .contract.json named in the manifest: text fields are one-line strings, list fields are arrays of strings '
        +'(rework: read <rva>/rework-reason.json and previous-review.md first), '
        +'then: work submit --lease LEASE --file '+manifest};
}

/**
 * Uploads the legacy profile ledger's attachments and rows into the profile hub project. The profile workspace is only
 * read: its ledger is opened read-only and its workspace database is not opened at all. Missing attachments refuse the
 * import unless `allowMissing` accepts them.
 */
async function importLegacy(ledger:LedgerClient,directory:string,dryRun:boolean,allowMissing=false){
  const source=join(directory,'work.sqlite'),legacy=legacyRows(source,ledger.project.id),artifacts=new Artifacts(directory);
  const present:Attachment[]=[],missing:Attachment[]=[];
  for(const a of legacy.attachments){
    const path=artifacts.path({id:a.id,kind:'input',sha256:a.sha256,size:a.size});
    const ok=await stat(path).then(s=>s.isFile(),()=>false);
    (ok?present:missing).push(a);
  }
  const counts=Object.fromEntries(Object.entries(legacy.rows).map(([t,r])=>[t,r.length]));
  const summary={source,hubProject:ledger.project,counts,attachments:{present:present.length,missing:missing.map(a=>({sha256:a.sha256,size:a.size,name:a.name}))},
    sourceKept:'The profile ledger file is not changed or removed.'};
  if(dryRun){
    // Only a dry run compares: the import itself converges or refuses a conflict in the hub.
    const current=await ledger.call<{empty:boolean;sha256:string}>('ledger-digest');
    const state=current.empty?'import':current.sha256===ledgerDigest(legacy.rows)?'unchanged':'conflict';
    if(state==='conflict')fail('conflict','Hub project '+ledger.project.name+' already has other ledger data; the profile ledger is not merged into it.',{source,hubProject:ledger.project});
    return {dryRun:true,state,...summary};
  }
  if(missing.length&&!allowMissing)
    fail('notFound',`${missing.length} ledger attachment(s) are missing from ${join(directory,'artifacts')}: ${missing.map(a=>a.name+' ('+a.sha256+')').join(', ')}. Restore them, or import without them with --allow-missing.`,
      {missing:summary.attachments.missing});
  for(const a of present)await ledger.hub.putBlob(a.sha256,artifacts.path({id:a.id,kind:'input',sha256:a.sha256,size:a.size}));
  const temporary=await mkdtemp(join(tmpdir(),'insight-ledger-import-'));
  try{
    const bundle=join(temporary,'ledger.json');
    await writeFile(bundle,JSON.stringify({schema:1,kind:'insight-ledger',tables:legacy.rows}),{flag:'wx'});
    const result=await ledger.call<{state:string}>('import-ledger',{artifact:await ledger.upload(bundle)});
    return {dryRun:false,state:result.state==='imported'?'imported':'unchanged',...summary};
  }finally{await rm(temporary,{recursive:true,force:true});}
}

/**
 * Whether this machine recorded a published `ghidra merge` since `since` (ms): the audit of the profile. A research pass
 * that ends without one left its names, prototypes and comments only in external notes (#213).
 */
export type Publications=(c:CommandContext,since:number)=>boolean;

/** `connect` is the hub seam; production uses connectHub. The workspace keeps dashboards and the legacy profile ledger. */
export function workCommands(access:Access,connect:(c:CommandContext)=>Promise<HubClient>=connectHub,published?:Publications) {
  // One hub client and ledger per installation, client user and hub project, kept across the commands of this owner.
  const hubs=new WorkHubs(connect);
  // Reads use an existing hub project only: creating one needs Ghidra Server, which a read must never require.
  // Every work command takes --project (#191): the hub project of the plan, default the profile's, so one profile serves all.
  const named=(o:Record<string,unknown>)=>typeof o.project==='string'&&o.project?o.project:undefined;
  const call=<T=any>(c:CommandContext,operation:string,body:Record<string,unknown>,o:Record<string,unknown>={})=>hubs.read(c,named(o)).then(l=>l.call<T>(operation,body));
  const read=(name:string,description:string,options:OptionDefinition[],body:(o:Record<string,unknown>)=>Record<string,unknown>)=>
    command(name,description,({options:o},c)=>call(c,name,body(o),o),{permission:Permission.ReadOnly,options:[...options,hubProject]});
  const changing=(name:string,description:string,options:OptionDefinition[],prepare:(l:LedgerClient,o:Record<string,unknown>,c:CommandContext)=>Promise<{project?:string;body:Record<string,unknown>}>,operation=name,
    extend?:(result:any,c:CommandContext)=>Record<string,unknown>)=>
    command(name,description,async({options:o},c)=>{
      const ledger=await hubs.open(c,named(o)),prepared=await prepare(ledger,o,c),result=await ledger.call(operation,{...(options.includes(project)?{}:planOf(o)),...prepared.body});
      const projectId=prepared.project??result?.task?.project??result?.project?.id;
      // Saved workflow state is authoritative even if the derived view cannot be refreshed.
      let dashboard:unknown={state:'deferred',project:projectId??null};
      if(o.refreshDashboard&&projectId)try{dashboard=await access(c,w=>saveDashboard(w,()=>ledger.call<Snapshot>('brief',{project:projectId,limit:200}),projectId));}
        catch(error){dashboard={state:'stale',message:error instanceof Error?error.message:'View unavailable; rerun work dashboard'};}
      return {result,dashboard,...extend?.(result,c)};
    },{permission:Permission.Update,options:[...options,...(options.includes(project)?[]:[taskPlan]),hubProject,{flags:'--refresh-dashboard',description:'Also regenerate the profile HTML view'}]});
  const upload=(l:LedgerClient,c:CommandContext,path:unknown)=>l.upload(resolve(c.cwd,string(path)));
  return [command('work','Shared strict-reconstruction ledger on the hub: fenced assignments, packages, review and read-only progress views',[
    command('timing','Measure reconstruction and independent review from recorded hub events',
      ({options:o},c)=>call(c,'timing',{project:identifier(o.plan),tasks:o.tasks===undefined?undefined:String(o.tasks).split(',')},o),
      {permission:Permission.ReadOnly,options:[project,hubProject,{flags:'--tasks <ids>',description:'Comma-separated reconstruction IDs; default latest ten'}]}),
    command('context','Identify the CLI, profile, hub project and selected plan',async({options:o},c)=>{
      const {hub,ledger}=await hubs.find(c,named(o)),selected=o.plan===undefined?undefined:identifier(o.plan);
      if(!ledger&&selected!==undefined)fail('notFound',`Hub project ${hubProjectName(c)} does not exist yet, so plan ${selected} does not either.`);
      // Before the first work create the hub project may not exist: hubProject.id is then null.
      return {cliVersion:packageVersion,profile:c.profile.name,hub:hub.url,client:hub.client,hubProject:{id:ledger?.project.id??null,name:ledger?.project.name??hubProjectName(c)},workSchema:3,
        project:ledger?await ledger.call('context',{project:selected}):null,registrationOrder:['import','plan','claim'],atomicAssignment:'next'};
    },{permission:Permission.ReadOnly,options:[{...project,required:false},hubProject]}),
    command('list','List the plans of a hub project with their target, version label and tags; --target and --tags select',async({options:o},c)=>{
      const {ledger}=await hubs.find(c,o.project===undefined?undefined:String(o.project));
      const tags=(tagList(o.tags)??[]).map(t=>t.toLowerCase()),rows=ledger?await ledger.call<{target:string;tags:string[]}[]>('list',{}):[];
      return {items:rows.filter(r=>(o.target===undefined||r.target===String(o.target))&&tags.every(t=>r.tags.includes(t)))};
    },{permission:Permission.ReadOnly,options:[hubProject,{flags:'--target <id>',description:'Only plans of this target'},{flags:'--tags <tags>',description:'Only plans with all these tags, comma separated'}]}),
    command('show','One plan in full: target, version label, tags and the stored plan with its inventory sources',async({options:o},c)=>
      (await hubs.read(c,o.project===undefined?undefined:String(o.project))).call('show',{project:identifier(o.plan)}),
      {permission:Permission.ReadOnly,options:[project,hubProject]}),
    command('copy','Copy a plan with its whole history from another hub project into --project, beside its plans; the source stays',async({options:o},c)=>{
      const source=await hubs.read(c,string(o.fromProject,128)),destination=await hubs.read(c,named(o));
      return destination.call('copy',{source:source.project.id,project:identifier(o.plan),...(o.as===undefined?{}:{as:identifier(o.as)})});
    },{permission:Permission.Update,options:[project,hubProject,
      {flags:'--from-project <name>',required:true,description:'Hub project that holds the plan'},
      {flags:'--as <plan>',description:'Plan id in --project (default: the same id); binds to its target of the plan\'s binary'}]}),
    command('set','Rename a plan, rebind it to a target with the same binary, or add and remove its tags (no revision, no effect on planning)',async({options:o},c)=>
      (await hubs.read(c,o.project===undefined?undefined:String(o.project))).call('set',{project:identifier(o.plan),
        ...(o.name===undefined?{}:{name:o.name}),...(o.target===undefined?{}:{target:String(o.target)}),...(o.addTags===undefined?{}:{addTags:tagList(o.addTags)}),...(o.removeTags===undefined?{}:{removeTags:tagList(o.removeTags)})}),
      {permission:Permission.Update,options:[project,hubProject,{flags:'--name <name>',description:'New display name'},
        {flags:'--target <id>',description:'Rebind to this target of the hub project; it must be the same binary (sha256)'},
        {flags:'--add-tags <tags>',description:'Tags to add, comma separated (lower-cased; a-z 0-9 . _ - + :)'},{flags:'--remove-tags <tags>',description:'Tags to remove, comma separated'}]}),
    changing('create','Create a plan over a hub target',[project,{flags:'--target <id>',required:true,description:'Hub target id (hub targets list)'},
      {flags:'--name <name>',required:true,description:'Display name'},{flags:'--tags <tags>',description:'Tags, comma separated'}],
      async(l,o)=>({project:identifier(o.plan),body:{project:o.plan,target:o.target,name:o.name,...(o.tags===undefined?{}:{tags:tagList(o.tags)})}})),
    changing('import','Add bounded function definitions; never promote unwind regions',[project,file,epoch],async(l,o,c)=>
      ({project:identifier(o.plan),body:{project:o.plan,epoch:o.epoch,artifact:await upload(l,c,o.file)}})),
    changing('import-graph','Add dependencies; new evidence conservatively invalidates affected scopes',[project,file,epoch],async(l,o,c)=>
      ({project:identifier(o.plan),body:{project:o.plan,epoch:o.epoch,artifact:await upload(l,c,o.file)}})),
    changing('revise-definition','Retain a definition revision and invalidate affected assignments',
      [project,functionId,file,epoch,{flags:'--expect-version <n>',description:'Current function/package version',required:true}],async(l,o,c)=>
        ({project:identifier(o.plan),body:{project:o.plan,function:o.function,expectVersion:o.expectVersion,epoch:o.epoch,artifact:await upload(l,c,o.file)}})),
    read('history','Page retained package and definition versions',[project,functionId,pageLimit,{flags:'--after-version <n>',description:'Exclusive retained version',defaultValue:0}],
      o=>({project:o.plan,function:o.function,afterVersion:o.afterVersion,limit:o.limit})),
    command('import-legacy','Copy this profile\'s pre-hub ledger into the profile hub project; ids and fences are kept, the source file is untouched',
      async({options:o},c)=>importLegacy(await hubs.open(c),join(analysisDirectory(c),'workspace'),o.dryRun===true,o.allowMissing===true),
      {permission:Permission.Update,options:[{flags:'--dry-run',description:'Report what would be imported without writing to the hub'},
        {flags:'--allow-missing',description:'Import even though some ledger attachments are missing from the profile (they stay missing on the hub)'}]}),
    read('brief','Current consistent overview with bounded rows and explicit limits',[project,pageLimit],o=>({project:o.plan,limit:o.limit})),
    read('events','Keyset page of project events',[project,pageLimit,{flags:'--after <seq>',description:'Exclusive project event sequence',defaultValue:0}],
      o=>({project:o.plan,after:o.after,limit:o.limit})),
    command('export','Write a consistent project checkpoint to a new JSONL file',async({options:o},c)=>{
      const path=resolve(c.cwd,string(o.output)),exported=await call<{project:string;revision:number;records:unknown[]}>(c,'export',{project:identifier(o.plan)},o);
      const text=exported.records.map(r=>JSON.stringify(r)+'\n').join('');
      await writeFile(path,text,{flag:'wx',mode:0o600});
      return {path,project:exported.project,revision:exported.revision,records:exported.records.length,sha256:createHash('sha256').update(text).digest('hex'),
        artifacts:'Attachments stay on the hub; work evidence downloads one.'};
    },{permission:Permission.ReadOnly,options:[project,hubProject,{flags:'--output <path>',description:'New JSONL checkpoint; attachment payloads stay on the hub',required:true}]}),
    read('functions','Keyset page of functions; retain revision when paging',[project,pageLimit,{flags:'--after-rva <hex>',description:'Exclusive RVA cursor, 0x-prefixed'}],
      o=>({project:o.plan,afterRva:o.afterRva===undefined?undefined:rva(o.afterRva),limit:o.limit})),
    read('graph','Keyset page of dependency nodes or edges',[project,pageLimit,{flags:'--kind <kind>',description:'nodes or edges',defaultValue:'edges'},{flags:'--after <id>',description:'Exclusive ID cursor'}],
      o=>({project:o.plan,kind:o.kind,after:o.after,limit:o.limit})),
    changing('reopen-review','Withdraw the current approval and require another review; retain its history',[project,functionId,epoch,
      {flags:'--source-sha256 <sha>',description:'Exact current reconstruction hash',required:true},
      {flags:'--expect-version <n>',description:'Observed package version, including its passport',required:true},
      {flags:'--reason <text>',description:'Retained evidence/reason for reopening approval',required:true}],async(l,o)=>
        ({project:identifier(o.plan),body:{project:o.plan,function:o.function,sourceSha256:o.sourceSha256,expectVersion:o.expectVersion,reason:o.reason,epoch:o.epoch}})),
    changing('plan','Reserve a small nonoverlapping reconstruction or independent-review slice',[project,revision,epoch,
      {flags:'--count <n>',description:'Maximum functions',defaultValue:10},kindOption,
      {flags:'--functions <ids>',description:'Optional comma-separated exact function IDs; for discover, the roots'},
      {flags:'--after-rva <hex>',description:'Continue beyond a bounded frontier'},...traversal],async(l,o)=>
        ({project:identifier(o.plan),body:{project:o.plan,expectRevision:o.expectRevision,count:o.count,kind:o.kind,functions:list(o.functions),
          afterRva:o.afterRva===undefined?undefined:rva(o.afterRva),epoch:o.epoch,discover:traversalOf(o)}})),
    changing('claim','Claim queued or expired work; prints {result:{task, target, revision, lease}, dashboard}: pass result.lease as --lease to handoff, heartbeat, submit, review and release. Claiming your own current lease returns it',[task,worker,ttl],async(l,o)=>
      ({body:{task:o.task,worker:o.worker,ttl:o.ttl}})),
    changing('next','Plan and claim the next slice atomically; prints {result:{task, target, revision, lease}, dashboard}: pass result.lease as --lease to handoff, heartbeat, submit, review and release',[project,epoch,worker,ttl,
      {flags:'--count <n>',description:'Maximum functions',defaultValue:10},kindOption,
      {flags:'--functions <ids>',description:'Optional exact function IDs, e.g. the retry list of work.taskCancelled; for discover, the roots'},...traversal],
      async(l,o)=>({project:identifier(o.plan),body:{project:o.plan,worker:o.worker,count:o.count,kind:o.kind,ttl:o.ttl,epoch:o.epoch,functions:list(o.functions),discover:traversalOf(o)}})),
    changing('heartbeat','Extend a still-current lease on the hub clock',[...held,ttl],async(l,o)=>({body:{...leaseOf(o),ttl:o.ttl}})),
    changing('release','Return a current lease to the queue, keeping its reserved scope',held,async(l,o)=>({body:leaseOf(o)})),
    changing('cancel','Cancel an outstanding task and fence it off before replanning',[task,revision,epoch,{flags:'--reason <text>',description:'Retained cancellation reason',required:true}],
      async(l,o)=>({body:{task:o.task,expectRevision:o.expectRevision,reason:o.reason,epoch:o.epoch}})),
    command('handoff','Exact assigned versions, evidence and lease for a subagent; --materialize writes files and a manifest skeleton',async({options:o},c)=>{
      const ledger=await hubs.read(c,named(o)),result=await ledger.call('handoff',{task:o.lease!==undefined?parseLease(o.lease).task:identifier(o.task),...planOf(o)});
      if(o.materialize===undefined)return result;
      return {...result,materialized:await materialize(ledger,result,resolve(c.cwd,string(o.materialize,4096)))};
    },{permission:Permission.ReadOnly,options:[{...task,required:false},leaseOption,taskPlan,hubProject,
      {flags:'--materialize <dir>',description:'New or empty directory: retained source/contract per function plus a ready submission or review manifest'}]}),
    changing('submit','Retain exact reconstruction source and passport for the whole leased slice, or the discovery report of a discover task',[...held,file],async(l,o,c)=>{
      const lease=leaseOf(o),path=resolve(c.cwd,string(o.file)),manifest=object(await readJson(path));
      if(manifest.kind==='discovery-report')return {body:{...lease,report:await l.upload(path)}};
      const entries=[];
      for(const value of array(manifest.functions)){
        const row=object(value);
        entries.push({id:string(row.id,256),source:await l.upload(resolve(dirname(path),string(row.source))),contract:await l.upload(resolve(dirname(path),string(row.contract)))});
      }
      return {body:{...lease,entries}};
    },'submit',(result,c)=>{
      // A reconstruction pass also names, types and comments its functions in Ghidra and publishes them (#213).
      const since=Number(result?.task?.createdAt);
      if(!published||result?.task?.kind!=='reconstruct'||!Number.isFinite(since)||published(c,since))return {};
      return {warning:{code:'work.noGhidraPublication',message:'No published ghidra merge was recorded on this machine since this task was planned. Put the names, prototypes and comments of the reconstructed functions into Ghidra and publish them with ghidra merge, so the next session starts from them.'}};
    }),
    changing('review','Submit a separate reviewer decision bound to current source hashes',[...held,file],async(l,o,c)=>{
      const lease=leaseOf(o),path=resolve(c.cwd,string(o.file)),entries=[];
      for(const value of array(object(await readJson(path)).functions)){
        const row=object(value);if(typeof row.approved!=='boolean')fail('invalid','approved must be a JSON boolean (replace the null left by handoff --materialize).',{field:'functions[].approved',id:row.id});
        entries.push({id:string(row.id,256),sourceSha256:sha(row.sourceSha256),approved:row.approved,note:await l.upload(resolve(dirname(path),string(row.note)))});
      }
      return {body:{...lease,entries}};
    }),
    changing('compare','Compare supplied observation corpora exactly; never certify universal 1:1',[project,epoch,
      {flags:'--function <id>',description:'Exact function ID',required:true},{flags:'--source-sha256 <sha>',description:'Current reconstruction hash',required:true},
      {flags:'--original <path>',description:'Original observations JSON',required:true},{flags:'--reconstruction <path>',description:'Reconstruction observations JSON',required:true},
      {flags:'--layout <path>',description:'Retained observation-layout JSON named by every outcome hash',required:true}],async(l,o,c)=>
        ({project:identifier(o.plan),body:{project:o.plan,function:o.function,sourceSha256:o.sourceSha256,epoch:optionalEpoch(o),
          original:await upload(l,c,o.original),reconstruction:await upload(l,c,o.reconstruction),layout:await upload(l,c,o.layout)}})),
    command('certify','Fail closed: no supported exhaustive/formal verifier is available',(_,c)=>call(c,'certify',{}),{permission:Permission.Update}),
    command('dashboard','Generate a consistent self-contained read-only HTML projection',({options:o},c)=>{
      const id=identifier(o.plan);
      return access(c,w=>saveDashboard(w,()=>call<Snapshot>(c,'brief',{project:id,limit:200},o),id,o.output===undefined?undefined:resolve(c.cwd,string(o.output))));
    },{permission:Permission.ReadOnly,options:[project,hubProject,{flags:'--output <path>',description:'Optional new snapshot HTML file; existing files are never overwritten'}]}),
    command('evidence','Download and locate a retained content-addressed work attachment',async({options:o},c)=>{
      const digest=sha(o.sha256),size=integer(o.size,1,Number.MAX_SAFE_INTEGER);
      const path=localPaths(analysisDirectory(c),cacheBase(c)).blobCache(digest);
      const cached=await stat(path).then(s=>s.isFile(),()=>false);
      // Blobs belong to the hub, not to a project: no hub project is needed (or created) to download one.
      if(!cached)await hubs.download(c,digest,path);
      return {sha256:digest,size,path,hubProject:hubProjectName(c)};
    },{permission:Permission.ReadOnly,options:[{flags:'--sha256 <sha>',description:'Retained attachment hash',required:true},{flags:'--size <bytes>',description:'Retained attachment size',required:true}]}),
  ])];
}
