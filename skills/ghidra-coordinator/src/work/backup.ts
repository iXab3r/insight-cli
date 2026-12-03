import {DatabaseSync} from 'node:sqlite';
import {createHash,randomUUID} from 'node:crypto';
import {constants} from 'node:fs';
import {open,lstat,mkdir,realpath,link,unlink,rmdir} from 'node:fs/promises';
import {resolve,dirname,basename,join,relative,isAbsolute,sep} from 'node:path';
import {Artifacts,type Artifact} from '../artifacts.js';
import {type Workspace} from '../workspace.js';
import {WorkStore,workSchema,workTableColumns} from './store.js';
import {type Attachment,type Project,type Task,type WorkFunction,archivedOutcomes,array,definition,digest,fail,identifier,integer,object,sha,stable,string,discoverLimits,discoverScope,taskKinds} from './model.js';

const manifestLimit=32*1024*1024,stateLimit=2*1024*1024*1024,lineLimit=16*1024*1024,artifactLimit=100000;
const stages=['discovered','partial','reconstructed','corpus_match','reviewed','mismatch'];
type Manifest={schema:1;kind:'insight-work-backup';id:string;incarnation:string;scope:string;
  state:{file:'state.jsonl';sha256:string;size:number};artifacts:Artifact[];createdAt:number};
type Visitor=(record:Record<string,unknown>)=>void;

function artifact(value:unknown):Artifact {
  const r=object(value),kind=r.kind??(typeof r.id==='string'?r.id.split(':')[0]:undefined),hash=sha(r.sha256);
  if(kind!=='input'&&kind!=='snapshot')fail('backup','Unknown work artifact kind.');
  if(r.id!==kind+':'+hash)fail('backup','Artifact identity/hash disagreement.');
  return {id:String(r.id),kind,sha256:hash,size:integer(r.size,1,4*1024*1024*1024)};
}
function references(value:unknown,refs:Map<string,Artifact>,depth=0):void {
  if(depth>128)fail('limit','Backup metadata nesting exceeds 128.');
  if(!value||typeof value!=='object')return;
  if(Array.isArray(value)){for(const item of value)references(item,refs,depth+1);return;}
  const r=value as Record<string,unknown>;
  if(typeof r.id==='string'&&/^(input|snapshot):[0-9a-f]{64}$/.test(r.id)){
    const a=artifact(r),prior=refs.get(a.id);
    if(prior&&stable(prior)!==stable(a))fail('backup','Conflicting artifact declarations.');
    refs.set(a.id,a);if(refs.size>artifactLimit)fail('limit','Work backup exceeds 100000 artifact references.');
  }
  if(r.record==='row'){
    const row=object(r.row);
    for(const key of ['data','result'])if(typeof row[key]==='string')references(JSON.parse(row[key]),refs,depth+1);
  }
  for(const item of Object.values(r))references(item,refs,depth+1);
}
async function ordinary(path:string,limit:number) {
  const info=await lstat(path);if(!info.isFile()||info.isSymbolicLink()||info.size<1||info.size>limit)fail('backup','Expected a bounded ordinary backup file.');
  const handle=await open(path,constants.O_RDONLY|constants.O_NOFOLLOW);
  try{
    const opened=await handle.stat();
    if(!opened.isFile()||opened.size!==info.size)fail('backup','Backup file changed while opening.');
    return handle;
  }catch(error){await handle.close();throw error;}
}
async function scanState(path:string,expected:{sha256:string;size:number},visit:Visitor) {
  const handle=await ordinary(path,stateLimit),hash=createHash('sha256');let size=0,pending='';
  try{
    for await(const chunk of handle.createReadStream({encoding:'utf8',autoClose:false})){
      const text=String(chunk);hash.update(text);size+=Buffer.byteLength(text);
      if(size>expected.size)fail('backup','State grew while reading.');
      pending+=text;let index:number;
      while((index=pending.indexOf('\n'))>=0){
        const line=pending.slice(0,index);pending=pending.slice(index+1);
        if(!line||Buffer.byteLength(line)>lineLimit)fail('limit','State record exceeds the backup record budget.');
        visit(object(JSON.parse(line)));
      }
      if(Buffer.byteLength(pending)>lineLimit)fail('limit','State record exceeds the backup record budget.');
    }
    if(pending||size!==expected.size||hash.digest('hex')!==expected.sha256)fail('backup','State is incomplete or its hash changed.');
  }finally{await handle.close();}
}
async function verifyPayload(storage:Artifacts,ref:Artifact) {
  const directory=join(storage.directory,'artifacts'),info=await lstat(directory);
  if(!info.isDirectory()||info.isSymbolicLink()||await realpath(directory)!==resolve(directory))fail('backup','Artifact directory is not an ordinary owned directory.');
  const path=storage.path(ref),handle=await ordinary(path,ref.size),hash=createHash('sha256');let size=0;
  try{for await(const chunk of handle.createReadStream({autoClose:false})){
    size+=chunk.length;if(size>ref.size)fail('backup','Payload grew during verification.');hash.update(chunk);
  }}finally{await handle.close();}
  if(size!==ref.size||hash.digest('hex')!==ref.sha256)fail('backup','Backup payload hash/size mismatch.');
  return path;
}
export async function loadManifest(directory:string) {
  if((await lstat(directory)).isSymbolicLink())fail('backup','Backup root must not be a symbolic link.');
  const root=await realpath(directory),path=join(root,'manifest.json'),handle=await ordinary(path,manifestLimit);
  const parts:Buffer[]=[];let length=0;
  try{for await(const chunk of handle.createReadStream({autoClose:false})){
    const bytes=Buffer.from(chunk);length+=bytes.length;if(length>manifestLimit)fail('limit','Manifest grew beyond its budget.');parts.push(bytes);
  }}finally{await handle.close();}
  const bytes=Buffer.concat(parts);
  const r=object(JSON.parse(bytes.toString('utf8')));
  if(r.schema!==1||r.kind!=='insight-work-backup')fail('backup','Unsupported work backup format.');
  identifier(r.id);identifier(r.incarnation);const state=object(r.state);
  if(state.file!=='state.jsonl')fail('backup','State filename is fixed, never a caller path.');
  const refs=array(r.artifacts,artifactLimit).map(artifact);
  if(new Set(refs.map(x=>x.id)).size!==refs.length)fail('backup','Duplicate manifest artifacts.');
  const manifest={...r,state:{file:'state.jsonl',sha256:sha(state.sha256),size:integer(state.size,1,stateLimit)},artifacts:refs} as Manifest;
  return {root,path,bytes,manifest,sha256:createHash('sha256').update(bytes).digest('hex')};
}
function inspector(manifest:Manifest,visit?:Visitor) {
  let records=0,ended=false,header=false,requests=0;const refs=new Map<string,Artifact>(),counts:Record<string,number>={},targets=new Set<string>();
  return {
    read(record:Record<string,unknown>){
      if(ended)fail('backup','Records follow the end marker.');
      if(!records&&(record.record!=='header'||record.format!=='insight-work-backup-state'||record.schema!==1||record.workSchema!==2||record.incarnation!==manifest.incarnation))
        fail('backup','State header identity/version mismatch.');
      if(record.record==='header'){if(header)fail('backup','Duplicate state header.');header=true;}
      else if(record.record==='row'){
        const table=string(record.table),columns=workTableColumns[table as keyof typeof workTableColumns];
        if(!columns)fail('backup','Unknown required work table.');
        const row=object(record.row);
        if(stable(Object.keys(row).sort())!==stable([...columns].sort()))fail('backup','Stored columns disagree with work schema.');
        for(const value of Object.values(row))if(value!==null&&typeof value!=='string'&&!(typeof value==='number'&&Number.isSafeInteger(value)))fail('backup','Unsupported stored scalar.');
        counts[table]=(counts[table]??0)+1;
      }else if(record.record==='target'){
        const target=object(record.value),id=string(target.id);if(targets.has(id))fail('backup','Duplicate target metadata.');targets.add(id);
        const input=artifact(target.input);
        if(input.kind!=='input'||input.sha256!==sha(target.binarySha256))fail('backup','Target bytes/hash disagree.');
      }else if(record.record==='administration'){object(record.request);requests++;}
      else if(record.record==='end'){
        if(record.complete!==true||record.accepted1to1!==0||record.recordsBeforeEnd!==records||record.requestCount!==requests)fail('backup','Invalid final state marker.');
        const declared=object(record.counts);
        for(const table of Object.keys(workTableColumns))if(declared[table]!== (counts[table]??0))fail('backup','State counts disagree.');
        ended=true;
      }else fail('backup','Unknown required record kind.');
      references(record,refs);visit?.(record);records++;
    },
    finish(){
      if(!ended)fail('backup','Missing final state marker.');
      const declared=new Map(manifest.artifacts.map(x=>[x.id,x]));
      if(refs.size!==declared.size)fail('backup','Artifact inventory does not close the state references.');
      for(const [id,ref] of refs)if(stable(declared.get(id))!==stable(ref))fail('backup','Missing or changed retained artifact declaration.');
      return {records,counts,targets:targets.size,artifacts:refs.size};
    },
  };
}
export async function verifyWorkBackup(directory:string) {
  const loaded=await loadManifest(resolve(directory)),inspect=inspector(loaded.manifest);
  await scanState(join(loaded.root,'state.jsonl'),loaded.manifest.state,r=>inspect.read(r));
  const summary=inspect.finish(),storage=new Artifacts(loaded.root);
  for(const ref of loaded.manifest.artifacts)await verifyPayload(storage,ref);
  return {...loaded,summary};
}
export async function backupWork(store:WorkStore,workspace:Workspace,destination:string) {
  const output=join(await realpath(dirname(resolve(destination))),basename(resolve(destination)));
  const rel=relative(workspace.directory,output);
  if(!rel||(!isAbsolute(rel)&&rel!=='..'&&!rel.startsWith('..'+sep)))fail('backup','Backup must be outside the source workspace.');
  await mkdir(output,{mode:0o700}); // Exclusive root; completion is the last, fixed manifest file.
  const refs=new Map<string,Artifact>();
  try{
    const state=store.writeBackupState(join(output,'state.jsonl'),r=>references(r,refs));
    const storage=new Artifacts(output);
    for(const ref of [...refs.values()].sort((a,b)=>a.id.localeCompare(b.id))){
      const copied=await storage.capture(await workspace.artifacts.verify(ref),ref.kind);
      if(stable(copied)!==stable(ref))fail('backup','Copied artifact differs from its declaration.');
    }
    const manifest:Manifest={schema:1,kind:'insight-work-backup',id:'b_'+randomUUID(),incarnation:store.incarnation,
      scope:'All work projects, journal, history, receipts, target bytes and referenced payloads; no native sessions, profiles, credentials or tool installations.',
      state:{file:'state.jsonl',sha256:state.sha256,size:state.size},artifacts:[...refs.values()].sort((a,b)=>a.id.localeCompare(b.id)),createdAt:Date.now()};
    const data=stable(manifest)+'\n';if(Buffer.byteLength(data)>manifestLimit)fail('limit','Backup manifest exceeds 32 MiB.');
    const pending=join(output,'pending-manifest-'+randomUUID()),handle=await open(pending,'wx',0o600);
    try{await handle.writeFile(data);await handle.sync();}finally{await handle.close();}
    await link(pending,join(output,'manifest.json'));await unlink(pending);
    if(process.platform!=='win32'){
      const directory=await open(output,constants.O_RDONLY);try{await directory.sync();}finally{await directory.close();}
    }
    const verified=await verifyWorkBackup(output);
    return {path:output,manifestSha256:verified.sha256,backupId:manifest.id,scope:manifest.scope,...verified.summary,accepted1to1:0};
  }catch(error){
    fail('backup','Backup is incomplete or could not be verified; preserve this output and inspect it before using another destination.',
      {path:output,completionMarker:'manifest.json',cause:error instanceof Error?error.message:String(error)});
  }
}

function validateStage(db:DatabaseSync,targets:Map<string,Record<string,unknown>>,incarnation:string) {
  if(db.prepare('PRAGMA foreign_key_check').all().length)fail('backup','Backup has broken work references.');
  const projects=new Map<string,Project>();
  for(const row of db.prepare('SELECT id,data FROM projects').iterate()){
    const p=object(JSON.parse(String(row.data))) as unknown as Project;identifier(p.id);sha(p.binarySha256);
    if(p.id!==row.id||targets.get(p.target)?.binarySha256!==p.binarySha256)fail('backup','Project target binding disagrees.');
    integer(p.revision,1,Number.MAX_SAFE_INTEGER);integer(p.planningRevision,1,p.revision);
    if(p.epoch!==incarnation||p.phase!=='reverse-engineering'||p.inventory.complete!==false)fail('backup','Unsupported project epoch/phase/completeness.');
    projects.set(p.id,p);
  }
  const checkPackage=(value:unknown,project:string)=>{
    const fn=object(value) as unknown as WorkFunction,p=projects.get(project);
    if(!p)fail('backup','Function has no project.');
    const declared=definition(fn.definition,p.binarySha256);
    if(fn.id!==declared.id||fn.rva!==declared.rva||fn.name!==declared.name||fn.risk!==declared.risk||stable(fn.resources)!==stable(declared.resources)
      ||!stages.includes(fn.stage)||fn.accepted1to1!==false)fail('backup','Invalid work function package.');
    integer(fn.version,1,Number.MAX_SAFE_INTEGER);integer(fn.definitionRevision,1,fn.version);
    if(fn.definitionSha256!==digest(fn.definition))fail('backup','Definition hash mismatch.');
    if(fn.source){artifact(fn.source);artifact(fn.contract);integer(fn.packageDefinitionRevision,1,fn.definitionRevision!);}
    return fn;
  };
  for(const row of db.prepare('SELECT * FROM functions').iterate()){
    const fn=checkPackage(JSON.parse(String(row.data)),String(row.project));
    if(fn.id!==row.id||fn.rva!==row.rva||fn.stage!==row.stage)
      fail('backup','Invalid work function identity/stage.');
    const last=db.prepare('SELECT data FROM function_versions WHERE project=? AND id=? AND version=?').get(String(row.project),String(row.id),fn.version);
    if(!last||last.data!==row.data)fail('backup','Current function version is not retained.');
  }
  for(const row of db.prepare('SELECT * FROM function_versions').iterate()){
    const fn=checkPackage(JSON.parse(String(row.data)),String(row.project));
    if(fn.id!==row.id||fn.version!==row.version)fail('backup','Malformed function history.');
  }
  for(const row of db.prepare('SELECT * FROM tasks').iterate()){
    const task=object(JSON.parse(String(row.data))) as unknown as Task;
    if(task.id!==row.id||task.project!==row.project||task.status!==row.status||!['queued','leased','submitted','cancelled'].includes(task.status))fail('backup','Invalid task metadata.');
    identifier(task.id);integer(task.fence,0,Number.MAX_SAFE_INTEGER);integer(task.leaseUntil,0,Number.MAX_SAFE_INTEGER);
    if(!taskKinds.includes(task.kind)||task.epoch!==projects.get(task.project)?.epoch)fail('backup','Invalid task kind/epoch.');
    if(task.kind==='discover'){
      const scope=discoverScope(object(task.discover));
      if(stable(scope)!==stable(task.discover)||array(task.functions,50).length>scope.maxFunctions)fail('backup','Invalid discovery scope.');
      if(task.status==='submitted'){
        const report=artifact(object(object(task.result).report));
        if(report.kind!=='input'||report.size>discoverLimits.reportBytes)fail('backup','Invalid discovery report reference.');
      }
    }else if(task.discover!==undefined)fail('backup','Traversal scope belongs to discover tasks only.');
    const ids=array(task.functions,50).map(x=>string(x,256));if(!ids.length||new Set(ids).size!==ids.length)fail('backup','Invalid frozen scope.');
    for(const id of ids)if(!db.prepare('SELECT 1 FROM functions WHERE project=? AND id=?').get(task.project,id))fail('backup','Task function is absent.');
    if(stable(Object.keys(object(task.versions)).sort())!==stable([...ids].sort()))fail('backup','Task versions do not close its frozen scope.');
    for(const version of Object.values(task.versions))integer(version,1,Number.MAX_SAFE_INTEGER);
  }
  for(const row of db.prepare('SELECT l.project,l.resource,l.task,t.project owner,t.status,t.data FROM locks l JOIN tasks t ON t.id=l.task').iterate()){
    const task=JSON.parse(String(row.data)) as Task;
    if(row.project!==row.owner||!['queued','leased'].includes(String(row.status))||!task.resources.includes(String(row.resource)))
      fail('backup','Reservation disagrees with its frozen task.');
  }
}
export async function prepareWorkRestore(store:WorkStore,workspace:Workspace,input:string|Awaited<ReturnType<typeof loadManifest>>) {
  const verified=typeof input==="string"?await loadManifest(resolve(input)):input;
  const manifestRef:Attachment={...await workspace.artifacts.capture(verified.path,'input'),name:'manifest.json'};
  if(manifestRef.sha256!==verified.sha256)fail('backup','Manifest changed during capture.');
  const statePath=join(verified.root,'state.jsonl');
  await (await ordinary(statePath,stateLimit)).close();
  const stateRef:Attachment={...await workspace.artifacts.capture(statePath,'input'),name:'state.jsonl'};
  if(stateRef.sha256!==verified.manifest.state.sha256)fail('backup','State changed during capture.');
  const stageDirectory=join(workspace.directory,'work-restore-'+randomUUID());await mkdir(stageDirectory,{mode:0o700});
  const stagePath=join(stageDirectory,'stage.sqlite'),stage=new DatabaseSync(stagePath),targets=new Map<string,Record<string,unknown>>();
  const cleanup=async()=>{stage.close();await unlink(stagePath);await rmdir(stageDirectory);};
  try{
    stage.exec(workSchema);stage.exec('CREATE TABLE backup_administration(id TEXT PRIMARY KEY)');stage.exec('BEGIN IMMEDIATE');
    const inspect=inspector(verified.manifest,r=>{
      if(r.record==='row'){
        const table=String(r.table);if(table==='archived_requests')return; // Imported after current receipt collection.
        const columns=workTableColumns[table as keyof typeof workTableColumns],row=object(r.row);
        stage.prepare('INSERT INTO '+table+'('+columns.join(',')+') VALUES('+columns.map(()=>'?').join(',')+')')
          .run(...columns.map(c=>row[c] as string|number|null));
      }else if(r.record==='target'){const target=object(r.value);targets.set(String(target.id),target);}
    });
    await scanState(workspace.artifacts.path({...stateRef,kind:'input'}),verified.manifest.state,r=>inspect.read(r));inspect.finish();
    // A second bounded pass retains request history, including failed/no-op intents and earlier restores.
    const archive=(key:string,value:unknown)=>{
      identifier(key);
      const previous=stage.prepare('SELECT data FROM archived_requests WHERE caller_id=?').get(key);
      const histories=[...(previous?archivedOutcomes(JSON.parse(String(previous.data))):[]),...archivedOutcomes(value)];
      const unique=[...new Map(histories.map(item=>[stable(item),item])).values()];
      const retained=unique.length===1?unique[0]:{kind:'request-history-set',histories:unique};
      stage.prepare('INSERT INTO archived_requests VALUES(?,?) ON CONFLICT(caller_id) DO UPDATE SET data=excluded.data').run(key,stable(retained));
    };
    await scanState(workspace.artifacts.path({...stateRef,kind:'input'}),verified.manifest.state,r=>{
      if(r.record==='row'&&r.table==='archived_requests'){const row=object(r.row);archive(String(row.caller_id),JSON.parse(String(row.data)));}
      if(r.record==='administration'){
        const request=object(r.request),id=String(request.id),local=stage.prepare('SELECT result FROM receipts WHERE id=?').get(id);
        if(typeof request.operation!=='string'||!request.operation.startsWith('work.'))fail('backup','Unexpected administration namespace.');
        stage.prepare('INSERT INTO backup_administration VALUES(?)').run(id);
        if(request.state==='applied'&&!local)fail('backup','Applied request lacks the captured local receipt.');
        if(stable(r.receipt)!==stable(local?JSON.parse(String(local.result)):null))fail('backup','Request/local receipt mismatch.');
        archive(String(request.callerId??id),{request,receipt:r.receipt,origin:{incarnation:verified.manifest.incarnation,backupId:verified.manifest.id}});
      }
    });
    if(stage.prepare('SELECT 1 FROM receipts r WHERE NOT EXISTS(SELECT 1 FROM backup_administration a WHERE a.id=r.id)').get())
      fail('backup','Work receipt has no administration intent.');
    validateStage(stage,targets,verified.manifest.incarnation);stage.exec('COMMIT');
    const storage=new Artifacts(verified.root);
    for(const ref of verified.manifest.artifacts){
      const captured=await workspace.artifacts.capture(await verifyPayload(storage,ref),ref.kind);
      if(stable(captured)!==stable(ref))fail('backup','Restored payload differs.');
    }
    const bindings=new Map<string,string>();
    for(const [oldId,target] of targets){
      const input=artifact(target.input);
      const current=await workspace.importTarget(workspace.artifacts.path(input));
      if(current.binarySha256!==target.binarySha256)fail('binding','Restored target changed.');
      bindings.set(oldId,current.id);
    }
    return {stage,targets:bindings,origin:{incarnation:verified.manifest.incarnation,manifest:manifestRef,state:stateRef},
      intent:{backupId:verified.manifest.id,manifestSha256:verified.sha256,stateSha256:stateRef.sha256},cleanup};
  }catch(error){
    try{stage.exec('ROLLBACK');}catch{}try{await cleanup();}catch{}
    throw error;
  }
}
