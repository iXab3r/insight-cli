import {command,Permission,type CommandContext,type OptionDefinition} from '@eyeauras/cli-factory';
import {basename,dirname,resolve} from 'node:path';
import {lstat,readFile,mkdir,copyFile,writeFile} from 'node:fs/promises';
import {type Workspace} from '../workspace.js';
import {type Attachment,type DiscoverScope,type TaskKind,array,discoverLimits,discoverScope,fail,identifier,integer,object,parseLease,passport,rva,sha,string} from './model.js';
import {packageVersion} from '../package-version.js';
import {WorkStore} from './store.js';
import {saveDashboard} from './dashboard.js';
import {backupWork,verifyWorkBackup,prepareWorkRestore,loadManifest} from './backup.js';

type Access=<T>(c:CommandContext,action:(workspace:Workspace)=>Promise<T>)=>Promise<T>;
const project={flags:'--project <id>',description:'Project in this explicit profile',required:true};
const request={flags:'--request-id <id>',description:'Required durable changing-intent ID; reuse only for the same intent',required:true};
const file={flags:'--file <path>',description:'Bounded JSON input captured immutably before use',required:true};
const task={flags:'--task <id>',description:'Assigned work item',required:true};
const worker={flags:'--worker <id>',description:'Cooperative worker label, not authenticated identity',required:true};
const fence={flags:'--fence <n>',description:'Current monotonic lease fence',required:true};
const ttl={flags:'--ttl <seconds>',description:'Lease lifetime, 30..3600 seconds',defaultValue:600};
const revision={flags:'--expect-revision <n>',description:'Observed revision; only intervening planning changes conflict',required:true};
const epoch={flags:'--epoch <id>',description:'Optional project incarnation from brief; a mismatch is rejected'};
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
  {flags:'--max-depth <n>',description:`discover: deepest level, roots are 0 (default 2, at most ${discoverLimits.maxDepth})`},
  {flags:'--max-functions <n>',description:`discover: most visited functions including roots (default 50, at most ${discoverLimits.maxFunctions})`}];
function traversalOf(o:Record<string,unknown>):DiscoverScope|undefined {
  const given=[o.strategy,o.direction,o.maxDepth,o.maxFunctions].some(value=>value!==undefined);
  if(o.kind!=='discover'){if(given)fail('invalid','--strategy, --direction, --max-depth and --max-functions apply only to --kind discover.');return undefined;}
  return discoverScope(o);
}
const pageLimit={flags:'--limit <n>',description:'Maximum rows (1..1000)',defaultValue:100};

async function capture(workspace:Workspace,path:string,max:number):Promise<Attachment> {
  const info=await lstat(path);
  if(!info.isFile()||info.isSymbolicLink()||info.size<1||info.size>max)fail('limit',`An ordinary nonempty file of at most ${max} bytes is required.`);
  const artifact=await workspace.artifacts.capture(path,'input');
  if(artifact.size>max)fail('limit','Captured input exceeds this command limit.');
  return {...artifact,name:basename(path)};
}
async function json(workspace:Workspace,path:string) {
  const artifact=await capture(workspace,path,8*1024*1024);
  const saved=workspace.artifacts.path({...artifact,kind:'input'});
  let value:unknown;try{value=JSON.parse(await readFile(saved,'utf8'));}catch{fail('invalid','Input must be valid UTF-8 JSON.');}
  return {value,artifact};
}
/**
 * Writes a new directory with the retained source/contract of every assigned function and a manifest
 * skeleton whose paths are relative to it. Review manifests leave approved=null; it must be decided.
 */
async function materialize(w:Workspace,handoff:ReturnType<WorkStore['handoff']>,directory:string) {
  await mkdir(directory,{recursive:false});
  const task=handoff.task,files:string[]=[],rows:Record<string,unknown>[]=[];
  if(task.kind==='discover'){
    // A report skeleton: roots already at depth 0 with their xrefs still to be observed.
    const manifest=resolve(directory,'discovery-report.json');
    await writeFile(manifest,JSON.stringify({schema:1,kind:'discovery-report',task:task.id,binarySha256:handoff.project.binarySha256,
      discover:task.discover,model:{source:'ghidra',revision:null},
      visited:handoff.functions.map(fn=>({function:fn.id,name:fn.name,depth:0,xrefs:{source:null,complete:null}})),
      edges:[],frontier:[],summary:null,recommended:[]},null,1)+'\n',{flag:'wx'});
    return {directory,manifest,files:0,next:'Fill model, visited, edges, frontier and summary within discover, then: work submit --lease LEASE --file '+manifest};
  }
  for(const fn of handoff.functions){
    const label=fn.rva.toString(16).padStart(8,'0'),folder=resolve(directory,label);await mkdir(folder);
    const copy=async(attachment:Attachment|undefined,name:string)=>{
      if(!attachment)return undefined;const target=resolve(folder,name);
      await copyFile(await w.artifacts.verify({id:'input:'+attachment.sha256,kind:'input',sha256:attachment.sha256,size:attachment.size}),target);files.push(target);return label+'/'+name;};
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
    }else rows.push({id:fn.id,source:label+'/'+label+'.cpp',contract:label+'/'+label+'.contract.json',...(source?{previousSource:source,previousContract:contract}:{})});
  }
  const manifest=resolve(directory,task.kind==='review'?'review-manifest.json':'submission.json');
  await writeFile(manifest,JSON.stringify({functions:rows},null,1)+'\n',{flag:'wx'});
  return {directory,manifest,files:files.length,
    next:task.kind==='review'?'Write each note, set approved true/false, then: work review --lease LEASE --file '+manifest
      :'Write each .cpp and .contract.json named in the manifest (rework: read <rva>/rework-reason.json and previous-review.md first), '
        +'then: work submit --lease LEASE --file '+manifest};
}
export function workCommands(access:Access) {
  const run=<T>(c:CommandContext,action:(store:WorkStore,workspace:Workspace)=>Promise<T>|T,readOnly=true)=>access(c,async workspace=>{
    const store=new WorkStore(workspace,Date.now,readOnly);try{return await action(store,workspace);}finally{store.close();}
  });
  const changing=(name:string,description:string,options:OptionDefinition[],action:(s:WorkStore,w:Workspace,o:Record<string,unknown>,c:CommandContext)=>Promise<{input:unknown;apply:()=>unknown;project:string}>)=>
    command(name,description,async({options:o},c)=>run(c,async(s,w)=>{
      const prepared=await action(s,w,o,c);
      const result=s.mutate(name,prepared.input,string(o.requestId),prepared.apply);
      // Saved workflow state is authoritative even if the derived view cannot be refreshed.
      let dashboard:unknown={state:"deferred",project:prepared.project};if(o.refreshDashboard)try{dashboard=await saveDashboard(w,s,prepared.project);}catch(error){dashboard={state:'stale',message:error instanceof Error?error.message:'View unavailable; rerun work dashboard'};}
      return {result,dashboard};
    },false),{permission:Permission.Update,options:[...options,request,{flags:"--refresh-dashboard",description:"Also regenerate the profile HTML view"}]});
  return [command('work','Shared strict-reconstruction ledger, fenced assignments and read-only progress views',[
    command('migrate','Initialize or migrate this profile ledger',(_,c)=>run(c,s=>({schema:2,epoch:s.incarnation}),false),{permission:Permission.Update}),
    command('timing','Measure reconstruction and independent review from recorded server events',
      ({options:o},c)=>run(c,s=>s.timing(identifier(o.project),o.tasks===undefined?undefined:String(o.tasks).split(','))),
      {permission:Permission.ReadOnly,options:[project,{flags:'--tasks <ids>',description:'Comma-separated reconstruction IDs; default latest ten'}]}),
    command('context','Identify the CLI, profile and selected project',({options:o},c)=>run(c,(s,w)=>({
      cliVersion:packageVersion,profile:w.profile,workSchema:2,project:o.project===undefined?null:s.context(identifier(o.project)),
      registrationOrder:['import','plan','claim'],atomicAssignment:'next'
    })),{permission:Permission.ReadOnly,options:[{...project,required:false}]}),
    command('projects','List projects in this profile',(_,c)=>run(c,s=>({projects:s.projects()})),{permission:Permission.ReadOnly}),
    changing('create','Bind an RE project to an existing immutable target',[project,{flags:'--target <id>',required:true,description:'Immutable Workspace target'},
      {flags:'--name <name>',required:true,description:'Display name'}],async(s,w,o,c)=>({input:{project:o.project,target:o.target,name:o.name},project:identifier(o.project),apply:()=>s.create(identifier(o.project),string(o.target),string(o.name))})),
    changing('import','Add bounded function definitions; never promote unwind regions',[project,file,epoch],async(s,w,o,c)=>{
      const input=await json(w,resolve(c.cwd,string(o.file)));return {input:{project:o.project,artifact:input.artifact,epoch:o.epoch},project:identifier(o.project),apply:()=>s.importInventory(identifier(o.project),input.value,input.artifact,o.epoch===undefined?undefined:identifier(o.epoch))};
    }),
    changing('import-graph','Add dependencies; new evidence conservatively invalidates affected scopes',[project,file,epoch],async(s,w,o,c)=>{
      const input=await json(w,resolve(c.cwd,string(o.file)));return {input:{project:o.project,artifact:input.artifact,epoch:o.epoch},project:identifier(o.project),apply:()=>s.importGraph(identifier(o.project),input.value,input.artifact,o.epoch===undefined?undefined:identifier(o.epoch))};
    }),
    changing('revise-definition','Retain a definition revision and invalidate affected assignments',
      [project,functionId,file,epoch,{flags:'--expect-version <n>',description:'Current function/package version',required:true}],async(s,w,o,c)=>{
        const input=await json(w,resolve(c.cwd,string(o.file)));
        return {input:{project:o.project,function:o.function,version:o.expectVersion,artifact:input.artifact,epoch:o.epoch},project:identifier(o.project),
          apply:()=>s.reviseDefinition(identifier(o.project),string(o.function,256),integer(o.expectVersion,1,Number.MAX_SAFE_INTEGER),input.value,input.artifact,o.epoch===undefined?undefined:identifier(o.epoch))};
      }),
    command('history','Page retained package and definition versions',({options:o},c)=>run(c,s=>s.history(identifier(o.project),string(o.function,256),integer(o.afterVersion,0,Number.MAX_SAFE_INTEGER),integer(o.limit,1,1000))),
      {permission:Permission.ReadOnly,options:[project,functionId,pageLimit,{flags:'--after-version <n>',description:'Exclusive retained version',defaultValue:0}]}),
    command('backup','Copy work metadata and referenced payloads to an exclusive new directory',({options:o},c)=>run(c,(s,w)=>backupWork(s,w,resolve(c.cwd,string(o.output)))),
      {permission:Permission.Update,options:[{flags:'--output <path>',description:'New directory outside the source workspace',required:true}]}),
    command('verify-backup','Verify metadata and retained work artifact availability',async({options:o},c)=>{const verified=await verifyWorkBackup(resolve(c.cwd,string(o.directory)));
      return {path:verified.root,backupId:verified.manifest.id,manifestSha256:verified.sha256,...verified.summary,scope:verified.manifest.scope,accepted1to1:0};},
      {permission:Permission.ReadOnly,options:[{flags:'--directory <path>',description:'Backup root containing manifest.json',required:true}]}),
    command('restore','Restore into empty work storage with a fresh epoch and cancelled historical leases',({options:o},c)=>run(c,async(s,w)=>{
      s.assertCurrentRequestId(identifier(o.requestId));
      const directory=resolve(c.cwd,string(o.directory)),verified=await loadManifest(directory);
      const intent={backupId:verified.manifest.id,manifestSha256:verified.sha256,stateSha256:verified.manifest.state.sha256};
      const reservation=w.reserveAdministration('work.restore',intent,identifier(o.requestId));
      if(reservation.request.state==='failed')s.mutate('restore',intent,identifier(o.requestId),()=>{throw Error('retained failure');});
      if(s.request(identifier(o.requestId)).receipt)return {result:s.mutate('restore',intent,identifier(o.requestId),()=>{throw Error('receipt must replay');}),cleanup:{state:'not-needed'}};
      let prepared:Awaited<ReturnType<typeof prepareWorkRestore>>;
      try{prepared=await prepareWorkRestore(s,w,verified);}
      catch(error){w.administrationState(reservation.request.id,'failed',{metadataCommitted:false,stagedImmutableMaterialsMayRemain:true,message:String(error)});throw error;}
      let result:unknown,cleanup:unknown;
      try{result=s.mutate('restore',intent,identifier(o.requestId),()=>s.restoreState(prepared.stage,prepared.targets,prepared.origin));}
      finally{try{await prepared.cleanup();cleanup={state:'confirmed'};}catch(error){cleanup={state:'incomplete',message:String(error)};}}
      return {result,cleanup};
    },false),{permission:Permission.Update,options:[request,{flags:'--directory <path>',description:'Verified backup; work storage must be empty',required:true}]}),
    command('brief','Current consistent overview with bounded rows and explicit limits',({options:o},c)=>run(c,s=>s.snapshot(identifier(o.project),integer(o.limit,1,1000))),{permission:Permission.ReadOnly,options:[project,pageLimit]}),
    command('request','Recover a saved work intent and its local transaction receipt',({options:o},c)=>run(c,s=>s.request(identifier(o.requestId))),{permission:Permission.ReadOnly,options:[request]}),
    command('events','Keyset page of durable project events and originating request references',({options:o},c)=>run(c,s=>s.events(identifier(o.project),integer(o.after,0,Number.MAX_SAFE_INTEGER),integer(o.limit,1,1000))),{permission:Permission.ReadOnly,options:[project,pageLimit,{flags:'--after <seq>',description:'Exclusive global event sequence',defaultValue:0}]}),
    command('export','Stream a consistent project checkpoint to a new JSONL file',({options:o},c)=>run(c,s=>s.export(identifier(o.project),resolve(c.cwd,string(o.output)))),{permission:Permission.ReadOnly,options:[project,{flags:'--output <path>',description:'New JSONL checkpoint; immutable artifact payloads stay separate',required:true}]}),
    command('functions','Keyset page of functions; retain revision when paging',({options:o},c)=>run(c,s=>s.functions(identifier(o.project),o.afterRva===undefined?-1:rva(o.afterRva),integer(o.limit,1,1000))),{permission:Permission.ReadOnly,options:[project,pageLimit,{flags:'--after-rva <hex>',description:'Exclusive RVA cursor, 0x-prefixed'}]}),
    command('graph','Keyset page of dependency nodes or edges',({options:o},c)=>run(c,s=>{
      if(o.kind!=='nodes'&&o.kind!=='edges')fail('invalid','Graph kind is nodes or edges.');
      return s.graph(identifier(o.project),o.after===undefined?'':string(o.after,256),integer(o.limit,1,1000),o.kind);
    }),{permission:Permission.ReadOnly,options:[project,pageLimit,{flags:'--kind <kind>',description:'nodes or edges',defaultValue:'edges'},{flags:'--after <id>',description:'Exclusive ID cursor'}]}),
    changing('reopen-review','Withdraw the current approval and require another review; retain its history',[project,functionId,epoch,
      {flags:'--source-sha256 <sha>',description:'Exact current reconstruction hash',required:true},
      {flags:'--expect-version <n>',description:'Observed package version, including its passport',required:true},
      {flags:'--reason <text>',description:'Retained evidence/reason for reopening approval',required:true}],async(s,w,o,c)=>({input:o,project:identifier(o.project),
        apply:()=>s.reopenReview(identifier(o.project),string(o.function,256),sha(o.sourceSha256),integer(o.expectVersion,1,Number.MAX_SAFE_INTEGER),
          string(o.reason,2000),o.epoch===undefined?undefined:identifier(o.epoch))})),
    changing('plan','Reserve a small nonoverlapping reconstruction or independent-review slice',[project,revision,epoch,
      {flags:'--count <n>',description:'Maximum functions, 1..50',defaultValue:10},kindOption,
      {flags:'--functions <ids>',description:'Optional comma-separated exact function IDs; for discover, the roots'},
      {flags:'--after-rva <hex>',description:'Continue beyond a bounded frontier'},...traversal],async(s,w,o,c)=>{const scope=traversalOf(o);return {input:o,project:identifier(o.project),
        apply:()=>s.plan(identifier(o.project),integer(o.expectRevision,1,Number.MAX_SAFE_INTEGER),integer(o.count,1,50),string(o.kind) as TaskKind,
          o.functions===undefined?undefined:string(o.functions,16000).split(','),o.afterRva===undefined?-1:rva(o.afterRva),o.epoch===undefined?undefined:identifier(o.epoch),undefined,scope)};}),
    changing('claim','Claim queued or expired work and obtain a fresh fence',[task,worker,ttl],async(s,w,o,c)=>({input:o,project:s.handoff(identifier(o.task)).project.id,
      apply:()=>s.claim(identifier(o.task),identifier(o.worker),integer(o.ttl,30,3600))})),
    changing('next','Plan and claim the next slice atomically; returns a lease token',[project,epoch,
      {flags:'--worker <id>',description:'Cooperative worker label, not authenticated identity',required:true},ttl,
      {flags:'--count <n>',description:'Maximum functions, 1..50',defaultValue:10},kindOption,
      {flags:'--functions <ids>',description:'Optional exact function IDs, e.g. the retry list of work.taskCancelled; for discover, the roots'},...traversal],
      async(s,w,o,c)=>{const scope=traversalOf(o);return {input:o,project:identifier(o.project),
        apply:()=>s.next(identifier(o.project),identifier(o.worker),integer(o.count,1,50),string(o.kind) as TaskKind,integer(o.ttl,30,3600),o.epoch===undefined?undefined:identifier(o.epoch),
          o.functions===undefined?undefined:string(o.functions,16000).split(','),scope)};}),
    changing('heartbeat','Extend a still-current lease',[...held,ttl],async(s,w,o,c)=>{const l=leaseOf(o);return {input:o,project:s.handoff(l.task).project.id,
      apply:()=>s.heartbeat(l.task,l.worker,l.fence,integer(o.ttl,30,3600),l.epoch)};}),
    changing('release','Return a current lease to the queue, keeping its reserved scope',held,async(s,w,o,c)=>{const l=leaseOf(o);return {input:o,project:s.handoff(l.task).project.id,
      apply:()=>s.release(l.task,l.worker,l.fence,l.epoch)};}),
    changing('cancel','Cancel an outstanding task and fence it off before replanning',[task,revision,epoch,{flags:'--reason <text>',description:'Retained cancellation reason',required:true}],async(s,w,o,c)=>({input:o,project:s.handoff(identifier(o.task)).project.id,
      apply:()=>s.cancel(identifier(o.task),integer(o.expectRevision,1,Number.MAX_SAFE_INTEGER),string(o.reason,2000),o.epoch===undefined?undefined:identifier(o.epoch))})),
    command('handoff','Exact assigned versions, evidence and lease for a subagent; --materialize writes files and a manifest skeleton',({options:o},c)=>run(c,async(s,w)=>{
      const result=s.handoff(o.lease!==undefined?parseLease(o.lease).task:identifier(o.task));
      if(o.materialize===undefined)return result;
      return {...result,materialized:await materialize(w,result,resolve(c.cwd,string(o.materialize,4096)))};
    }),{permission:Permission.ReadOnly,options:[{...task,required:false},leaseOption,
      {flags:'--materialize <dir>',description:'New directory: retained source/contract per function plus a ready submission or review manifest'}]}),
    changing('submit','Retain exact reconstruction source and passport for the whole leased slice, or the discovery report of a discover task',[...held,file],async(s,w,o,c)=>{
      const l=leaseOf(o),path=resolve(c.cwd,string(o.file)),manifest=await json(w,path),body=object(manifest.value);
      if(s.handoff(l.task).task.kind==='discover'){
        if(manifest.artifact.size>discoverLimits.reportBytes)fail('limit',`A discovery report is at most ${discoverLimits.reportBytes} bytes.`);
        return {input:{task:o.task,worker:o.worker,fence:o.fence,epoch:o.epoch,lease:o.lease,report:manifest.artifact},project:s.handoff(l.task).project.id,
          apply:()=>s.submitDiscovery(l.task,l.worker,l.fence,manifest.value,manifest.artifact,l.epoch)};
      }
      const entries:Parameters<WorkStore['submit']>[3]=[];
      for(const [index,value] of array(body.functions,50).entries()){
        const row=object(value),sourcePath=resolve(dirname(path),string(row.source)),contractPath=resolve(dirname(path),string(row.contract));
        const source=await capture(w,sourcePath,16*1024*1024),contract=await json(w,contractPath);
        entries.push({id:string(row.id,256),source,contract:contract.artifact,passport:passport(contract.value,`functions[${index}].contract`)});
      }
      return {input:{task:o.task,worker:o.worker,fence:o.fence,epoch:o.epoch,lease:o.lease,manifest:manifest.artifact,entries:entries.map(({passport,...binding})=>binding)},project:s.handoff(l.task).project.id,
        apply:()=>s.submit(l.task,l.worker,l.fence,entries,l.epoch)};
    }),
    changing('review','Submit a separate reviewer decision bound to current source hashes',[...held,file],async(s,w,o,c)=>{
      const l=leaseOf(o),path=resolve(c.cwd,string(o.file)),manifest=await json(w,path),entries:Parameters<WorkStore['review']>[3]=[];
      for(const value of array(object(manifest.value).functions,50)){
        const row=object(value);if(typeof row.approved!=='boolean')fail('invalid','approved must be a JSON boolean (replace the null left by handoff --materialize).',{field:'functions[].approved',id:row.id});
        entries.push({id:string(row.id,256),sourceSha256:sha(row.sourceSha256),approved:row.approved,
          note:await capture(w,resolve(dirname(path),string(row.note)),2*1024*1024)});
      }
      return {input:{task:o.task,worker:o.worker,fence:o.fence,epoch:o.epoch,lease:o.lease,manifest:manifest.artifact,entries},project:s.handoff(l.task).project.id,
        apply:()=>s.review(l.task,l.worker,l.fence,entries,l.epoch)};
    }),
    changing('compare','Compare supplied observation corpora exactly; never certify universal 1:1',[project,epoch,
      {flags:'--function <id>',description:'Exact function ID',required:true},{flags:'--source-sha256 <sha>',description:'Current reconstruction hash',required:true},
      {flags:'--original <path>',description:'Original observations JSON',required:true},{flags:'--reconstruction <path>',description:'Reconstruction observations JSON',required:true},
      {flags:'--layout <path>',description:'Retained observation-layout JSON named by every outcome hash',required:true}],async(s,w,o,c)=>{
      const original=await json(w,resolve(c.cwd,string(o.original))),reconstruction=await json(w,resolve(c.cwd,string(o.reconstruction)));
      const layout=await json(w,resolve(c.cwd,string(o.layout))),schema=object(layout.value);
      if(schema.schema!==1||schema.kind!=='observation-layout')fail('invalid','Layout needs schema 1 and kind observation-layout.');
      string(schema.description,8000);
      return {input:{project:o.project,function:o.function,sourceSha256:o.sourceSha256,epoch:o.epoch,original:original.artifact,reconstruction:reconstruction.artifact,layout:layout.artifact},project:identifier(o.project),
        apply:()=>s.compare(identifier(o.project),string(o.function,256),sha(o.sourceSha256),original.value,reconstruction.value,[original.artifact,reconstruction.artifact],layout.artifact,o.epoch===undefined?undefined:identifier(o.epoch))};
    }),
    command('certify','Fail closed: no supported exhaustive/formal verifier is available',(_,c)=>run(c,s=>s.certify()),{permission:Permission.Update}),
    command('dashboard','Generate a consistent self-contained read-only HTML projection',({options:o},c)=>run(c,async(s,w)=>saveDashboard(w,s,identifier(o.project),o.output===undefined?undefined:resolve(c.cwd,string(o.output)))),{permission:Permission.ReadOnly,options:[project,{flags:'--output <path>',description:'Optional new snapshot HTML file; existing files are never overwritten'}]}),
    command('evidence','Verify and locate a retained content-addressed work attachment',({options:o},c)=>run(c,async(s,w)=>{
      const digest=sha(o.sha256),size=integer(o.size,1,4*1024*1024*1024),path=await w.artifacts.verify({id:'input:'+digest,kind:'input',sha256:digest,size});
      return {sha256:digest,size,path};
    }),{permission:Permission.ReadOnly,options:[{flags:'--sha256 <sha>',description:'Retained attachment hash',required:true},{flags:'--size <bytes>',description:'Retained attachment size',required:true}]}),
  ])];
}
