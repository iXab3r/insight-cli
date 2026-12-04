import {id as checkedId} from '../model.js';
import {timingReport} from './timing.js';
import {DatabaseSync} from 'node:sqlite';
import {chmodSync,existsSync,lstatSync} from 'node:fs';
import {join} from 'node:path';
import {randomUUID} from 'node:crypto';
import {createHash} from 'node:crypto';
import {openSync,writeSync,fsyncSync,closeSync,unlinkSync} from 'node:fs';
import {type Workspace} from '../workspace.js';
import {type DiscoverScope,type TaskKind,discoverLimits,discoveryReport,taskKinds,type Attachment,type Project,type Snapshot,type Task,type WorkFunction,
  archivedOutcomes,array,definition,digest,fail,leaseToken,identifier,integer,object,passport,sha,stable,string,reviewState} from './model.js';

export const workTableColumns={
  projects:['id','data'],functions:['project','id','rva','stage','data'],tasks:['id','project','status','data'],
  locks:['project','resource','task'],events:['seq','project','revision','kind','data'],receipts:['id','result'],
  graph_nodes:['project','id','data'],graph_edges:['project','id','data'],
  function_versions:['project','id','version','data','reason','at','request'],archived_requests:['caller_id','data'],
  function_resources:['project','function_id','resource','evidence_edge'],
} as const;
/** Edge kinds whose source exclusively reserves the target; everything else is a read dependency. */
export const exclusiveEdgeKinds=['writes','initializes','owns','frees'];
const timingIndexes=`CREATE INDEX IF NOT EXISTS work_clock_by_task ON events(project,json_extract(data,'$.task'),seq)
 WHERE kind IN ('task.claimed','reconstruction.submitted','review.submitted');
 CREATE INDEX IF NOT EXISTS work_package_events ON events(project,json_extract(data,'$.request'))
 WHERE kind IN ('reconstruction.submitted','review.submitted');`;
export const workSchema=`
 PRAGMA busy_timeout=5000; PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA foreign_keys=ON;
 CREATE TABLE IF NOT EXISTS projects(id TEXT PRIMARY KEY,data TEXT NOT NULL);
 CREATE TABLE IF NOT EXISTS functions(project TEXT NOT NULL REFERENCES projects(id),id TEXT NOT NULL,
   rva INTEGER NOT NULL,stage TEXT NOT NULL,data TEXT NOT NULL,PRIMARY KEY(project,id));
 CREATE INDEX IF NOT EXISTS function_frontier ON functions(project,stage,rva);
 CREATE TABLE IF NOT EXISTS tasks(id TEXT PRIMARY KEY,project TEXT NOT NULL REFERENCES projects(id),
   status TEXT NOT NULL,data TEXT NOT NULL);
 CREATE INDEX IF NOT EXISTS task_project ON tasks(project,status);
 CREATE TABLE IF NOT EXISTS locks(project TEXT NOT NULL,resource TEXT NOT NULL,task TEXT NOT NULL REFERENCES tasks(id),
   PRIMARY KEY(project,resource));
 CREATE TABLE IF NOT EXISTS events(seq INTEGER PRIMARY KEY AUTOINCREMENT,project TEXT NOT NULL,
   revision INTEGER NOT NULL,kind TEXT NOT NULL,data TEXT NOT NULL);
 ${timingIndexes}
 CREATE TABLE IF NOT EXISTS receipts(id TEXT PRIMARY KEY,result TEXT NOT NULL);
 CREATE TABLE IF NOT EXISTS graph_nodes(project TEXT NOT NULL REFERENCES projects(id),id TEXT NOT NULL,data TEXT NOT NULL,PRIMARY KEY(project,id));
 CREATE TABLE IF NOT EXISTS graph_edges(project TEXT NOT NULL REFERENCES projects(id),id TEXT NOT NULL,data TEXT NOT NULL,PRIMARY KEY(project,id));
 CREATE TABLE IF NOT EXISTS work_metadata(key TEXT PRIMARY KEY,value TEXT NOT NULL);
 CREATE TABLE IF NOT EXISTS function_versions(project TEXT NOT NULL,id TEXT NOT NULL,version INTEGER NOT NULL,
   data TEXT NOT NULL,reason TEXT NOT NULL,at INTEGER NOT NULL,request TEXT,PRIMARY KEY(project,id,version),
   FOREIGN KEY(project,id) REFERENCES functions(project,id));
 CREATE TABLE IF NOT EXISTS archived_requests(caller_id TEXT PRIMARY KEY,data TEXT NOT NULL);
 CREATE TABLE IF NOT EXISTS function_resources(project TEXT NOT NULL,function_id TEXT NOT NULL,resource TEXT NOT NULL,evidence_edge TEXT NOT NULL,
   PRIMARY KEY(project,function_id,resource,evidence_edge),FOREIGN KEY(project,function_id) REFERENCES functions(project,id));
 CREATE TRIGGER IF NOT EXISTS work_versions_no_update BEFORE UPDATE ON function_versions BEGIN SELECT RAISE(ABORT,'immutable work version'); END;
 CREATE TRIGGER IF NOT EXISTS work_versions_no_delete BEFORE DELETE ON function_versions BEGIN SELECT RAISE(ABORT,'immutable work version'); END;
`;

/** Fast profile-owned workflow data. Native Ghidra publication remains in Research/Workspace. */
export class WorkStore {
  readonly db:DatabaseSync;
  readonly incarnation:string;
  private currentRequest?:string;
  constructor(readonly workspace:Workspace,private readonly clock:()=>number=Date.now,readOnly=false) {
    const path=join(workspace.directory,'work.sqlite');
    if(existsSync(path)&&(!lstatSync(path).isFile()||lstatSync(path).isSymbolicLink()))
      fail('storage','Work database must be an ordinary profile-owned file.');
    const present=existsSync(path);
    this.db=new DatabaseSync(readOnly&&!present?':memory:':path,{readOnly:readOnly&&present});
    if(!readOnly&&!present)chmodSync(path,0o600);
    try {
      const version=Number(this.db.prepare('PRAGMA user_version').get()?.user_version);
      if(version>2)fail('storage','Work schema is newer; preserve it and use its matching build.');
      if(version===2){
        const epoch=this.db.prepare("SELECT value FROM work_metadata WHERE key='incarnation'").get()?.value;
        if(!epoch)fail('storage','Work incarnation is missing; preserve and recover the database.');
        this.incarnation=String(epoch);
        this.db.exec('PRAGMA busy_timeout=5000; PRAGMA foreign_keys=ON;');
        if(!readOnly)this.reconcileWriterScopes();
        return;
      }
      if(readOnly&&present)fail('migrationRequired','Run work migrate with Update permission before reading this older ledger.');
      this.db.exec(workSchema);
      this.tx(()=>{
        this.db.prepare('INSERT OR IGNORE INTO work_metadata VALUES(?,?)').run('incarnation',randomUUID());
        const epoch=String(this.db.prepare("SELECT value FROM work_metadata WHERE key='incarnation'").get()!.value);
        if(version<2){
        for(const row of this.db.prepare('SELECT id,data FROM projects ORDER BY id').iterate()){
          const p=JSON.parse(String(row.data)) as Project;
          p.planningRevision??=p.revision;p.epoch??=epoch;this.putProject(p);
        }
        for(const row of this.db.prepare('SELECT project,data FROM functions ORDER BY project,id').iterate()){
          const fn=JSON.parse(String(row.data)) as WorkFunction;
          fn.definitionRevision??=1;fn.definitionSha256??=digest(fn.definition);
          if(fn.source)fn.packageDefinitionRevision??=fn.definitionRevision;
          this.db.prepare('UPDATE functions SET data=? WHERE project=? AND id=?').run(stable(fn),String(row.project),fn.id);
          this.recordVersion(String(row.project),fn,'migration-current-only');
        }
        for(const row of this.db.prepare('SELECT data FROM tasks ORDER BY id').iterate()){
          const task=JSON.parse(String(row.data)) as Task;task.epoch??=epoch;this.putTask(task);
        }
        const affected=new Set<string>();
        for(const row of this.db.prepare('SELECT project,data FROM graph_edges ORDER BY project,id').iterate()){
          const project=String(row.project);
          if(this.retainGraphResources(project,JSON.parse(String(row.data))))affected.add(project);
        }
        for(const id of affected){
          const project=this.project(id),reason='Migration added direct graph reservations; legacy scopes require replanning.';
          const cancelledTasks=this.invalidateTasks(project,reason).length;
          this.invalidatePackages(project,reason);
          this.event(project,'resources.migrated',{reason,cancelledTasks});
        }
        }
        this.db.prepare("INSERT OR REPLACE INTO work_metadata VALUES('writer_scope_check', '1')").run();
        this.db.exec('PRAGMA user_version=2');
      },true);
      this.incarnation=String(this.db.prepare("SELECT value FROM work_metadata WHERE key='incarnation'").get()!.value);
    } catch(error) {this.db.close();throw error;}
  }
  // Development schema 2 could keep a source-less assignment after its writer
  // footprint expanded. Reconcile only live scopes once at the next writable open.
  private reconcileWriterScopes(){
    const marker="SELECT 1 FROM work_metadata WHERE key='writer_scope_check'";
    if(this.db.prepare(marker).get())return;
    this.tx(()=>{
      if(this.db.prepare(marker).get())return;
      this.db.exec(timingIndexes);
      const active=this.db.prepare("SELECT data FROM tasks WHERE status IN ('queued','leased')").all();
      for(const row of active){
        const task=JSON.parse(String(row.data)) as Task;
        if(task.kind==='discover')continue;
        const held=new Set(task.resources);
        const missing=task.functions.filter(fn=>this.derivedResources(task.project,fn,10001).some(key=>!held.has(key)));
        if(missing.length)this.invalidateTasks(this.project(task.project),'New writer evidence expanded the reserved scope',new Set(missing),true);
      }
      this.db.prepare("INSERT INTO work_metadata VALUES('writer_scope_check','1')").run();
    },true);
  }
  close(){this.db.close();}
  private tx<T>(action:()=>T,write=false):T {
    this.db.exec(write?'BEGIN IMMEDIATE':'BEGIN');
    try {const result=action();this.db.exec('COMMIT');return result;}
    catch(error){this.db.exec('ROLLBACK');throw error;}
  }
  private project(id:string):Project {
    identifier(id);const row=this.db.prepare('SELECT data FROM projects WHERE id=?').get(id);
    if(!row)fail('notFound','Project is not present in this profile.');
    const result=JSON.parse(String(row.data)) as Project;
    if(this.workspace.target(result.target).binarySha256!==result.binarySha256)
      fail('binding','Project target identity changed.');
    return result;
  }
  private putProject(project:Project){this.db.prepare('UPDATE projects SET data=? WHERE id=?').run(stable(project),project.id);}
  private function(project:string,id:string):WorkFunction {
    const row=this.db.prepare('SELECT data FROM functions WHERE project=? AND id=?').get(project,string(id,256));
    if(!row)fail('notFound','Function is not present in this project.');return JSON.parse(String(row.data));
  }
  private recordVersion(project:string,fn:WorkFunction,reason:string) {
    const prior=this.db.prepare('SELECT data FROM function_versions WHERE project=? AND id=? AND version=?').get(project,fn.id,fn.version);
    if(prior){if(prior.data!==stable(fn))fail('storage','Function version was already retained with other bytes.');return;}
    this.db.prepare('INSERT INTO function_versions VALUES(?,?,?,?,?,?,?)')
      .run(project,fn.id,fn.version,stable(fn),reason,this.clock(),this.currentRequest??null);
  }
  private putFunction(project:string,fn:WorkFunction,reason='package.changed'){
    this.db.prepare('UPDATE functions SET stage=?,data=? WHERE project=? AND id=?').run(fn.stage,stable(fn),project,fn.id);
    this.recordVersion(project,fn,reason);
  }
  private task(id:string):Task {
    const row=this.db.prepare('SELECT data FROM tasks WHERE id=?').get(identifier(id));
    if(!row)fail('notFound','Task was not found.');return JSON.parse(String(row.data));
  }
  private putTask(task:Task){this.db.prepare('UPDATE tasks SET status=?,data=? WHERE id=?').run(task.status,stable(task),task.id);}
  private event(project:Project,kind:string,data:unknown,planning=true) {
    project.revision++;if(planning)project.planningRevision=project.revision;this.putProject(project);
    this.db.prepare('INSERT INTO events(project,revision,kind,data) VALUES(?,?,?,?)')
      .run(project.id,project.revision,kind,stable({at:this.clock(),request:this.currentRequest,...object(data)}));
  }
  /** An explicit epoch must match; omission is allowed. Restore already cancels every old assignment. */
  private checkEpoch(project:Project,epoch?:string) {
    if(epoch!==undefined&&identifier(epoch)!==project.epoch)
      fail('staleEpoch','This epoch belongs to another work incarnation; read a fresh brief.');
  }
  private cancelled(task:Task):never {
    fail('taskCancelled','Task was cancelled and cannot be resumed; request new work with work next.',
      {task:task.id,reason:task.result,functions:task.functions,retry:`work next --kind ${task.kind} --functions ${task.functions.join(',')}`+(task.discover?
        ` --strategy ${task.discover.strategy} --direction ${task.discover.direction} --max-depth ${task.discover.maxDepth} --max-functions ${task.discover.maxFunctions}`:'')});
  }
  private planning(project:Project,expected:number,epoch?:string) {
    this.checkEpoch(project,epoch);const value=integer(expected,1,Number.MAX_SAFE_INTEGER);
    if(value<(project.planningRevision??project.revision)||value>project.revision)
      fail('staleRevision','Refresh the shared brief before planning.',{currentRevision:project.revision,planningRevision:project.planningRevision,epoch:project.epoch});
  }
  private lease(taskId:string,worker:string,fence:number,epoch?:string):Task {
    const task=this.task(taskId);
    const project=this.project(task.project);this.checkEpoch(project,epoch);
    if(task.status==='cancelled')this.cancelled(task);
    if(task.epoch!==project.epoch)fail('staleEpoch','Assignment belongs to another work incarnation.');
    if(task.status!=='leased'||task.worker!==identifier(worker)||task.fence!==integer(fence,1,Number.MAX_SAFE_INTEGER)
      ||task.leaseUntil<=this.clock())fail('staleLease','Lease is expired, reclaimed or belongs to another worker.');
    // A discovery changes no function: reconstruction of its roots meanwhile does not make it stale.
    if(task.kind!=='discover')for(const id of task.functions)if(this.function(task.project,id).version!==task.versions[id])
      fail('staleFunction','Assigned function changed since planning; preserve work and re-plan.');
    return task;
  }
  /** `reservations`: the cause concerns reserved packages or resources only, which a discovery never holds. */
  private invalidateTasks(project:Project,reason:string,functionIds?:ReadonlySet<string>,reservations=false):string[] {
    const ids:string[]=[];
    for(const row of this.db.prepare("SELECT data FROM tasks WHERE project=? AND status IN ('queued','leased') ORDER BY id").all(project.id)){
      const task=JSON.parse(String(row.data)) as Task;if(functionIds&&!task.functions.some(id=>functionIds.has(id)))continue;
      if(reservations&&task.kind==='discover')continue;
      const previous={...task};task.status='cancelled';task.fence=integer(task.fence+1,1,Number.MAX_SAFE_INTEGER);task.leaseUntil=0;
      task.result={reason,replanRequired:true};this.putTask(task);
      this.db.prepare('DELETE FROM locks WHERE task=?').run(task.id);
      this.event(project,'task.invalidated',{reason,previous,task:task.id});ids.push(task.id);
    }
    return ids;
  }
  /**
   * Only a writer edge reserves its target exclusively. Calls/reads are read dependencies: they are
   * visible in handoff and invalidate packages of their endpoints when new, but never lock.
   */
  private retainGraphResources(project:string,edge:Record<string,unknown>) {
    const fn=String(edge.source),resource=String(edge.target);
    if(edge.confidence==='rejected'||!exclusiveEdgeKinds.includes(String(edge.kind))||fn===resource
      ||!this.db.prepare('SELECT 1 FROM functions WHERE project=? AND id=?').get(project,fn))return 0;
    return Number(this.db.prepare('INSERT OR IGNORE INTO function_resources VALUES(?,?,?,?)').run(project,fn,resource,String(edge.id)).changes);
  }
  /** Exclusive keys from retained writer edges; older rows derived from other edge kinds are ignored. */
  private derivedResources(project:string,fn:string,limit:number):string[] {
    return this.db.prepare(`SELECT DISTINCT r.resource FROM function_resources r JOIN graph_edges e ON e.project=r.project AND e.id=r.evidence_edge
      WHERE r.project=? AND r.function_id=? AND json_extract(e.data,'$.source')=r.function_id AND json_extract(e.data,'$.confidence')<>'rejected'
      AND json_extract(e.data,'$.kind') IN (${exclusiveEdgeKinds.map(()=>'?').join(',')}) LIMIT ?`)
      .all(project,fn,...exclusiveEdgeKinds,limit).map(row=>String(row.resource));
  }
  /** Retained packages (with source) of the given functions become invalid; packages without source are untouched. */
  private invalidatePackages(project:Project,reason:string,functionIds?:ReadonlySet<string>) {
    const changed=new Set<string>();
    const lookup=this.db.prepare('SELECT data FROM functions WHERE project=? AND id=?');
    const rows=functionIds?Array.from(functionIds,id=>lookup.get(project.id,id)!):
      this.db.prepare('SELECT data FROM functions WHERE project=? ORDER BY id').iterate(project.id);
    for(const row of rows){
      const fn=JSON.parse(String(row.data)) as WorkFunction;
      if(functionIds&&!fn.source)continue;
      fn.version++;fn.invalidated={reason,at:this.clock(),request:this.currentRequest};
      if(fn.source)fn.stage='partial';this.putFunction(project.id,fn,'dependencies.changed');changed.add(fn.id);
    }
    return changed;
  }
  reviseDefinition(projectId:string,functionId:string,expectedVersion:number,input:unknown,artifact:Attachment,epoch?:string) {
    const project=this.project(projectId);this.checkEpoch(project,epoch);
    const current=this.function(project.id,functionId),manifest=object(input);
    if(current.version!==integer(expectedVersion,1,Number.MAX_SAFE_INTEGER))fail('staleFunction','Definition/package changed; inspect it before revising.');
    if(manifest.schema!==1||manifest.kind!=='function-definition-revision'||manifest.binarySha256!==project.binarySha256)
      fail('binding','Revision requires the exact target hash and function-definition-revision kind.');
    const next=definition(manifest.definition,project.binarySha256),reason=string(manifest.reason,2000);
    if(next.id!==current.id)fail('binding','An entry change creates another anchor; it cannot revise this function.');
    if(stable(next.definition)===stable(current.definition)){
      this.event(project,'definition.confirmed',{function:current.id,artifact,reason},false);
      return {function:current.id,version:current.version,definitionRevision:current.definitionRevision,changed:false,revision:project.revision};
    }
    const cancelledTasks=this.invalidateTasks(project,reason,new Set([current.id])).length;
    current.definition=next.definition;current.resources=next.resources;current.name=next.name;current.risk=next.risk;
    current.definitionRevision=(current.definitionRevision??1)+1;current.definitionSha256=digest(current.definition);
    current.invalidated={reason,at:this.clock(),request:this.currentRequest};current.version++;
    if(current.source)current.stage='partial';
    this.putFunction(project.id,current,'definition.revised');
    this.event(project,'definition.revised',{function:current.id,definitionRevision:current.definitionRevision,artifact,reason,cancelledTasks});
    return {function:current.id,version:current.version,definitionRevision:current.definitionRevision,definitionSha256:current.definitionSha256,changed:true,cancelledTasks,revision:project.revision,accepted1to1:false};
  }
  history(projectId:string,functionId:string,after:number,limit:number) {
    return this.tx(()=>{
      const project=this.project(projectId);this.function(project.id,functionId);
      const rows=this.db.prepare('SELECT version,data,reason,at,request FROM function_versions WHERE project=? AND id=? AND version>? ORDER BY version LIMIT ?')
        .all(project.id,functionId,integer(after,0,Number.MAX_SAFE_INTEGER),integer(limit,1,1000)+1);
      return {project:project.id,function:functionId,items:rows.slice(0,limit).map(row=>({version:Number(row.version),data:JSON.parse(String(row.data)) as WorkFunction,
        reason:String(row.reason),at:Number(row.at),request:row.request===null?null:String(row.request)})),
        nextAfterVersion:rows.length>limit?Number(rows[limit-1]!.version):null,historyScope:'Retained ledger versions; earlier package history is available only where legacy events captured it.'};
    });
  }
  /** Explicitly withdraw a current approval without inventing a definition/source change. */
  reopenReview(projectId:string,functionId:string,sourceSha256:string,expectedVersion:number,reason:string,epoch?:string) {
    const project=this.project(projectId);this.checkEpoch(project,epoch);
    const fn=this.function(project.id,functionId);
    if(fn.version!==integer(expectedVersion,1,Number.MAX_SAFE_INTEGER))fail('staleFunction','Package changed; inspect it before reopening review.');
    if(!fn.source||fn.source.sha256!==sha(sourceSha256)||!fn.contract)
      fail('binding','Reopening review must name the current source hash and retained package.');
    if(fn.invalidated||reviewState(fn)!=='approved'||!['reviewed','partial'].includes(fn.stage))
      fail('conflict','Only a current approved, non-invalidated package can be reopened.');
    if(this.db.prepare('SELECT 1 FROM locks WHERE project=? AND resource=?').get(project.id,fn.id))
      fail('reservedFunction','Complete or cancel the outstanding assignment before reopening review.');
    const why=string(reason,2000);
    fn.reviewRequired={reason:why,at:this.clock(),sourceSha256:fn.source.sha256,contractSha256:fn.contract.sha256,request:this.currentRequest};
    fn.stage='partial';fn.version++;this.putFunction(project.id,fn,'review.reopened');
    this.event(project,'review.reopened',{function:fn.id,sourceSha256:fn.source.sha256,contractSha256:fn.contract.sha256,
      previousReview:fn.review,reason:why,version:fn.version});
    return {function:fn.id,sourceSha256:fn.source.sha256,contractSha256:fn.contract.sha256,version:fn.version,
      reviewState:reviewState(fn),revision:project.revision,accepted1to1:false};
  }
  /** One local transaction is replayed only from its durable receipt, never from an external effect. */
  assertCurrentRequestId(requestId:string) {
    if(this.db.prepare('SELECT 1 FROM archived_requests WHERE caller_id=?').get(identifier(requestId)))
      fail('historicalRequest','This ID belongs to restored history; inspect work request and use a new intent.');
  }
  mutate<T>(operation:string,input:unknown,requestId:string,action:()=>T):T {
    this.assertCurrentRequestId(requestId);
    const reservation=this.workspace.reserveAdministration('work.'+operation,input,identifier(requestId));
    const key=reservation.request.id;
    if(reservation.request.state==='failed')fail('previousFailure','Request has a retained failure; use a new intent.',reservation.request.result);
    try {
      const result=this.tx(()=>{
        const previous=this.db.prepare('SELECT result FROM receipts WHERE id=?').get(key);
        if(previous)return JSON.parse(String(previous.result)) as T;
        if(reservation.request.state==='applied')fail('storage','Applied work receipt is missing; preserve storage and recover it.');
        this.currentRequest=key;let next:T;
        try{next=action();}finally{this.currentRequest=undefined;}
        this.db.prepare('INSERT INTO receipts VALUES(?,?)').run(key,stable(next));return next;
      },true);
      this.workspace.administrationState(key,'applied',result);return result;
    } catch(error) {
      // If COMMIT succeeded but the Workspace acknowledgment failed, the local receipt is authoritative.
      if(reservation.request.state!=='applied'&&!this.db.prepare('SELECT 1 FROM receipts WHERE id=?').get(key))
        this.workspace.administrationState(key,'failed',{code:(error as {code?:string}).code??'work.failed',message:error instanceof Error?error.message:'Work transaction failed'});
      throw error;
    }
  }
  create(projectId:string,targetId:string,name:string) {
    const id=identifier(projectId),target=this.workspace.target(checkedId(targetId,'--target'));
    if(this.db.prepare('SELECT 1 FROM projects WHERE id=?').get(id))fail('conflict','Project ID already exists.');
    const project:Project={id,target:target.id,binarySha256:target.binarySha256,name:string(name),revision:1,planningRevision:1,epoch:this.incarnation,
      phase:'reverse-engineering',inventory:{complete:false,reportedTotal:null,sources:[]},createdAt:this.clock()};
    this.db.prepare('INSERT INTO projects VALUES(?,?)').run(id,stable(project));
    this.db.prepare('INSERT INTO events(project,revision,kind,data) VALUES(?,?,?,?)')
      .run(id,1,'project.created',stable({at:this.clock(),request:this.currentRequest,target:target.id}));
    return {project,strict1to1:'No function is accepted without a replayable exhaustive/formal verifier.'};
  }
  importInventory(projectId:string,input:unknown,artifact:Attachment,epoch?:string) {
    const project=this.project(projectId),manifest=object(input);
    this.checkEpoch(project,epoch);
    if(manifest.schema!==1||manifest.binarySha256!==project.binarySha256)
      fail('binding','Inventory schema/target SHA does not match this project.');
    if(manifest.kind!=='function-definitions')fail('invalid','Only function definitions are admitted; unwind regions are not functions.');
    const functions=array(manifest.functions,5000).map(x=>definition(x,project.binarySha256));
    if(!functions.length||new Set(functions.map(f=>f.id)).size!==functions.length)
      fail('invalid','Inventory needs unique function entries.');
    let added=0;
    for(const fn of functions){
      const previous=this.db.prepare('SELECT data FROM functions WHERE project=? AND id=?').get(project.id,fn.id);
      if(previous){
        const prior=JSON.parse(String(previous.data)) as WorkFunction;
        if(stable(prior.definition)!==stable(fn.definition))fail('conflict','Imported definition changed; do not overwrite retained reconstruction.');
      }else{
        fn.definitionRevision=1;fn.definitionSha256=digest(fn.definition);
        this.db.prepare('INSERT INTO functions VALUES(?,?,?,?,?)').run(project.id,fn.id,fn.rva,fn.stage,stable(fn));added++;
        this.recordVersion(project.id,fn,'inventory.imported');
      }
    }
    if(manifest.reportedTotal!==undefined)project.inventory.reportedTotal=integer(manifest.reportedTotal,
      Number(this.db.prepare('SELECT count(*) n FROM functions WHERE project=?').get(project.id)!.n),100_000_000);
    project.inventory.sources.push(artifact);
    this.event(project,'inventory.imported',{artifact,added,source:manifest.source??null,completeness:'not-established'},added>0);
    return {project:project.id,revision:project.revision,added,inventoryComplete:false};
  }
  /**
   * "Has unknowns" is not "needs rework". A partial package returns to the reconstruct lane only when
   * it has no source, was invalidated by new evidence/definition, or a reviewer rejected it. Partial
   * packages with current source go to review; an approval records the review but keeps them partial.
   */
  private static needsRework(fn:WorkFunction) {
    return fn.stage==='discovered'||fn.stage==='mismatch'||fn.stage==='partial'&&(!fn.source||!!fn.invalidated||fn.review?.approved===false);
  }
  private static reviewable(fn:WorkFunction) {
    if(fn.stage==='reconstructed'||fn.stage==='corpus_match')return true;
    return fn.stage==='partial'&&!!fn.source&&!fn.invalidated&&(!!fn.reviewRequired||fn.review?.sourceSha256!==fn.source.sha256);
  }
  private static readonly reworkSql=`(stage IN ('discovered','mismatch') OR stage='partial' AND (json_extract(data,'$.source') IS NULL
    OR json_extract(data,'$.invalidated') IS NOT NULL OR json_extract(data,'$.review.approved')=0))`;
  plan(projectId:string,expectedRevision:number,count:number,kind:TaskKind,selected?:string[],afterRva=-1,epoch?:string,excludeAuthor?:string,discover?:DiscoverScope) {
    const project=this.project(projectId);
    this.planning(project,expectedRevision,epoch);
    count=integer(count,1,50);
    if(!taskKinds.includes(kind))fail('invalid','Task kind is reconstruct, review or discover.');
    if(selected&&(!selected.length||selected.length>count||new Set(selected).size!==selected.length))
      fail('scope','Explicit function selection must contain 1..count unique IDs.');
    if(kind==='discover')return this.planDiscovery(project,selected,discover);
    if(discover)fail('invalid','Traversal options apply only to --kind discover.');
    // Explicit reconstruct selection may rework any package that is not reviewed/reconstructed;
    // automatic selection serves new functions first, then packages that need rework.
    const eligible=(fn:WorkFunction)=>kind==='review'?WorkStore.reviewable(fn)
      :selected?['discovered','partial','mismatch'].includes(fn.stage):WorkStore.needsRework(fn);
    const lanes=kind==='review'?["stage IN ('reconstructed','corpus_match','partial')"]
      :["stage='discovered'",`stage<>'discovered' AND ${WorkStore.reworkSql}`];
    const start=integer(afterRva,-1,0xffffffff);
    const accepted:WorkFunction[]=[],resources=new Set<string>(),holders=new Set<string>();let scanned=0,skippedHubs=0,reserved=0,ownWork=0,lane=0,cursor=start;
    const page=()=>selected?selected.map(id=>this.function(project.id,id)):
      this.db.prepare(`SELECT data FROM functions WHERE project=? AND rva>? AND ${lanes[lane]} ORDER BY rva LIMIT 5000`)
        .all(project.id,cursor).map(row=>JSON.parse(String(row.data)) as WorkFunction);
    // Automatic selection walks bounded pages lane by lane until the slice is full; explicit selection is exact.
    for(let pages=0;accepted.length<count&&pages<(selected?1:20);pages++){
      const candidates=page();
      if(!candidates.length){if(selected||++lane>=lanes.length)break;cursor=start;continue;}
      scanned+=candidates.length;
      for(const fn of candidates){
        if(accepted.length>=count)break;cursor=fn.rva;
        if(!eligible(fn)||kind==='review'&&excludeAuthor!==undefined&&fn.author===excludeAuthor){
          if(eligible(fn))ownWork++;
          if(selected)fail('conflict','Function is not eligible for the requested work kind.');continue;
        }
        const derived=this.derivedResources(project.id,fn.id,10001);
        if(derived.length>10000){
          if(selected)fail('limit','Exclusive resource frontier exceeds 10000; use a smaller investigated scope.');
          skippedHubs++;continue;
        }
        const keys=[...new Set([fn.id,...fn.resources,...derived])];
        if(new Set([...resources,...keys]).size>10000){
          if(selected||!accepted.length)fail('limit','Assignment resource set exceeds 10000; reduce the function count.');break;
        }
        const holder=keys.map(key=>this.db.prepare('SELECT task FROM locks WHERE project=? AND resource=?').get(project.id,key)).find(Boolean);
        if(holder){
          if(selected)fail('conflict','Explicitly selected function/resource is already reserved.');
          reserved++;holders.add(String(holder.task));continue;
        }
        accepted.push(fn);keys.forEach(key=>resources.add(key));
      }
      if(selected)break;
    }
    if(!accepted.length){
      const waiting=Number(this.db.prepare(`SELECT count(*) n FROM functions WHERE project=? AND ${WorkStore.reworkSql}`).get(project.id)!.n);
      const waitingIds=this.db.prepare(`SELECT id FROM functions WHERE project=? AND ${WorkStore.reworkSql} ORDER BY rva LIMIT 20`).all(project.id).map(row=>String(row.id));
      // Name who holds the reservations: a released lease keeps its scope until claimed again or cancelled.
      const reservedBy=[...holders].slice(0,20).map(id=>{const t=this.task(id);
        return {task:t.id,status:t.status,worker:t.worker??null,leaseUntil:t.leaseUntil||null,functions:t.functions.length};});
      const hint=reserved?'Eligible functions are reserved by outstanding tasks (reservedBy); a queued (released) task keeps its scope until '
        +'claimed with work claim --task ID or cancelled with work cancel. Retry after they are submitted or cancelled.'
        :ownWork?'Remaining review candidates are your own reconstructions; another worker must review them.'
        :kind==='review'&&waiting?`${waiting} functions need (re)construction before review; take --kind reconstruct work.`
        :'No eligible function remains for this work kind.';
      fail('noWork','No unreserved eligible function was found. '+hint,{scanned,reserved,ownWork,skippedHubs,awaitingReconstruction:waiting,awaitingReconstructionIds:waitingIds,reservedBy,scanBound:100000});
    }
    if(Buffer.byteLength(stable([...resources]))>512*1024)fail('limit','Assignment resource bytes exceed 512 KiB; reduce the function count.');
    const task:Task={id:'w_'+randomUUID(),project:project.id,kind,status:'queued',
      functions:accepted.map(f=>f.id),versions:Object.fromEntries(accepted.map(f=>[f.id,f.version])),
      resources:[...resources].sort(),fence:0,leaseUntil:0,createdAt:this.clock(),epoch:project.epoch};
    this.db.prepare('INSERT INTO tasks VALUES(?,?,?,?)').run(task.id,project.id,task.status,stable(task));
    for(const resource of resources)this.db.prepare('INSERT INTO locks VALUES(?,?,?)').run(project.id,resource,task.id);
    this.event(project,'task.planned',{task});return {task,revision:project.revision};
  }
  /**
   * A discovery task reads the call graph around explicit roots and changes no function, so it reserves nothing:
   * reconstruction and review of the same functions continue meanwhile.
   */
  private planDiscovery(project:Project,roots:string[]|undefined,scope:DiscoverScope|undefined) {
    if(!roots)fail('invalid','Discovery needs explicit root function IDs: --functions.');
    if(!scope)fail('invalid','Discovery needs its traversal scope.');
    if(roots.length>scope.maxFunctions)fail('scope','Every root is visited: --max-functions must be at least the number of roots.');
    const functions=roots.map(id=>this.function(project.id,id));
    const task:Task={id:'w_'+randomUUID(),project:project.id,kind:'discover',status:'queued',
      functions:functions.map(f=>f.id),versions:Object.fromEntries(functions.map(f=>[f.id,f.version])),
      resources:[],fence:0,leaseUntil:0,createdAt:this.clock(),epoch:project.epoch,discover:scope};
    this.db.prepare('INSERT INTO tasks VALUES(?,?,?,?)').run(task.id,project.id,task.status,stable(task));
    this.event(project,'task.planned',{task});return {task,revision:project.revision};
  }
  claim(taskId:string,worker:string,ttl:number) {
    const task=this.task(taskId),project=this.project(task.project);worker=identifier(worker);ttl=integer(ttl,30,3600);
    if(task.status==='cancelled')this.cancelled(task);
    if(!['queued','leased'].includes(task.status)||task.status==='leased'&&task.leaseUntil>this.clock())
      fail('alreadyClaimed','Task is submitted or has an active lease.');
    if(task.kind==='review'&&task.functions.some(id=>this.function(task.project,id).author===worker))
      fail('selfReview','Reviewer must differ from every reconstruction author in this slice.');
    if(task.kind!=='discover')for(const id of task.functions)if(this.function(task.project,id).version!==task.versions[id])
      fail('staleFunction','Task inputs changed. Cancel this reservation and plan a fresh task.');
    task.status='leased';task.worker=worker;task.fence=integer(task.fence+1,1,Number.MAX_SAFE_INTEGER);task.leaseUntil=this.clock()+ttl*1000;
    this.putTask(task);this.event(project,'task.claimed',{task:task.id,worker,fence:task.fence,leaseUntil:task.leaseUntil},false);
    return {task,revision:project.revision,lease:leaseToken(task)};
  }
  /** Plan and claim one slice atomically at the current state; no observed revision is needed. */
  next(projectId:string,worker:string,count:number,kind:TaskKind,ttl:number,epoch?:string,selected?:string[],discover?:DiscoverScope) {
    const project=this.project(projectId);worker=identifier(worker);
    if(selected)count=Math.max(count,selected.length);
    // A worker retry may only take packages that still need rework; plan --functions remains the orchestrator override.
    if(selected&&kind==='reconstruct')for(const id of selected)if(!WorkStore.needsRework(this.function(project.id,id)))
      fail('conflict','Function no longer needs rework (already resubmitted or awaiting review); take plain work next.',{function:id});
    const planned=this.plan(project.id,project.revision,count,kind,selected,-1,epoch,worker,discover);
    return this.claim(planned.task.id,worker,ttl);
  }
  heartbeat(taskId:string,worker:string,fence:number,ttl:number,epoch?:string) {
    const task=this.lease(taskId,worker,fence,epoch),project=this.project(task.project);
    task.leaseUntil=this.clock()+integer(ttl,30,3600)*1000;this.putTask(task);
    this.event(project,'task.renewed',{task:task.id,worker,fence},false);return {task,revision:project.revision};
  }
  release(taskId:string,worker:string,fence:number,epoch?:string) {
    const task=this.lease(taskId,worker,fence,epoch),project=this.project(task.project);
    task.status='queued';delete task.worker;task.leaseUntil=0;this.putTask(task);
    this.event(project,'task.released',{task:task.id,fence},false);return {task,revision:project.revision};
  }
  cancel(taskId:string,expectedRevision:number,reason:string,epoch?:string) {
    const task=this.task(taskId),project=this.project(task.project);
    this.planning(project,expectedRevision,epoch);
    if(!['queued','leased'].includes(task.status))fail('conflict','Only an outstanding task can be cancelled.');
    task.status='cancelled';task.fence=integer(task.fence+1,1,Number.MAX_SAFE_INTEGER);task.leaseUntil=0;task.result={reason:string(reason,2000)};
    this.putTask(task);this.db.prepare('DELETE FROM locks WHERE task=?').run(task.id);
    this.event(project,'task.cancelled',{task:task.id,reason});return {task,revision:project.revision};
  }
  submit(taskId:string,worker:string,fence:number,entries:{id:string;source:Attachment;contract:Attachment;passport:unknown}[],epoch?:string) {
    const task=this.lease(taskId,worker,fence,epoch),project=this.project(task.project);
    if(task.kind!=='reconstruct')fail('invalid',task.kind==='review'?'Use review for a review assignment.':'A discover assignment takes a discovery report.');
    if(entries.length!==task.functions.length||new Set(entries.map(e=>e.id)).size!==entries.length
      ||entries.some(e=>!task.functions.includes(e.id)))fail('scope','Submission must cover exactly the assigned slice.');
    for(const entry of entries){
      const fn=this.function(project.id,entry.id),contract=passport(entry.passport);
      fn.source=entry.source;fn.contract=entry.contract;fn.passport=contract;fn.author=worker;
      fn.packageDefinitionRevision=fn.definitionRevision;delete fn.invalidated;
      fn.stage=(contract.unknowns as unknown[]).length?'partial':'reconstructed';fn.version++;
      delete fn.review;delete fn.reviewRequired;delete fn.comparison;this.putFunction(project.id,fn);
    }
    task.status='submitted';task.leaseUntil=0;task.result={functions:entries.map(e=>e.id),accepted1to1:false};
    this.putTask(task);this.db.prepare('DELETE FROM locks WHERE task=?').run(task.id);
    this.event(project,'reconstruction.submitted',{task:task.id,worker,functions:entries.map(e=>e.id)});
    return {task,revision:project.revision,accepted1to1:false};
  }
  /**
   * Retains the discovery report of a leased discover task and completes it. Function stages and packages are
   * untouched; newly found functions are registered only through an explicit work import.
   */
  submitDiscovery(taskId:string,worker:string,fence:number,report:unknown,artifact:Attachment,epoch?:string) {
    const task=this.lease(taskId,worker,fence,epoch),project=this.project(task.project);
    if(task.kind!=='discover'||!task.discover)fail('invalid','Only a discover assignment takes a discovery report.');
    if(integer(artifact.size,1,Number.MAX_SAFE_INTEGER)>discoverLimits.reportBytes)fail('limit',`A discovery report is at most ${discoverLimits.reportBytes} bytes.`);
    const summary=discoveryReport(report,{task:task.id,binarySha256:project.binarySha256,roots:task.functions,scope:task.discover});
    task.status='submitted';task.leaseUntil=0;task.result={report:artifact,...summary,submittedAt:this.clock(),accepted1to1:false};this.putTask(task);
    this.event(project,'discovery.submitted',{task:task.id,worker,report:artifact.sha256,visited:summary.visited,edges:summary.edges,frontier:summary.frontier});
    return {task,revision:project.revision,accepted1to1:false};
  }
  review(taskId:string,worker:string,fence:number,decisions:{id:string;sourceSha256:string;approved:boolean;note:Attachment}[],epoch?:string) {
    const task=this.lease(taskId,worker,fence,epoch),project=this.project(task.project);
    if(task.kind!=='review')fail('invalid','This is not a review assignment.');
    if(decisions.length!==task.functions.length||new Set(decisions.map(e=>e.id)).size!==decisions.length
      ||decisions.some(e=>!task.functions.includes(e.id)))fail('scope','Review must cover exactly the assigned slice.');
    for(const decision of decisions){
      if(typeof decision.approved!=='boolean')fail('invalid','Review approved must be a JSON boolean.');
      const fn=this.function(project.id,decision.id);
      if(fn.invalidated)fail('staleFunction','Reconstruct against the current definition/dependencies before review.');
      if(fn.author===worker)fail('selfReview','A reconstruction author cannot approve their own work.');
      if(fn.source?.sha256!==decision.sourceSha256)fail('staleFunction','Review does not name the current source hash.');
      fn.review={worker,sourceSha256:decision.sourceSha256,contractSha256:fn.contract?.sha256,note:decision.note,approved:decision.approved};
      delete fn.reviewRequired;
      // Approval never erases unknowns: a package with open unknowns stays partial with its review recorded.
      const open=((fn.passport as {unknowns?:unknown[]}|undefined)?.unknowns??[]).length>0;
      fn.stage=decision.approved&&!open?'reviewed':'partial';fn.version++;this.putFunction(project.id,fn);
    }
    task.status='submitted';task.leaseUntil=0;task.result={decisions,accepted1to1:false};this.putTask(task);
    this.db.prepare('DELETE FROM locks WHERE task=?').run(task.id);
    this.event(project,'review.submitted',{task:task.id,worker});return {task,revision:project.revision,accepted1to1:false};
  }
  compare(projectId:string,functionId:string,sourceSha:string,original:unknown,reconstruction:unknown,artifacts:Attachment[],layout:Attachment,epoch?:string) {
    const project=this.project(projectId),fn=this.function(project.id,functionId);
    this.checkEpoch(project,epoch);
    if(fn.invalidated)fail('staleFunction','Reconstruct against the current definition/dependencies before comparison.');
    if(this.db.prepare('SELECT 1 FROM locks WHERE project=? AND resource=?').get(project.id,fn.id))
      fail('reservedFunction','Comparison cannot change a reserved package. Complete or cancel its outstanding assignment first.');
    if(!fn.source||fn.source.sha256!==sourceSha)fail('binding','Comparison must name the current reconstructed source.');
    const a=object(original),b=object(reconstruction);
    for(const value of [a,b])if(value.schema!==1||value.binarySha256!==project.binarySha256||value.function!==fn.id)
      fail('binding','Observation corpus belongs to another target or function.');
    if(b.sourceSha256!==sourceSha)fail('binding','Reconstruction observations name another source.');
    const cases=(value:unknown)=>array(value,10000).map(row=>{
      const c=object(row),outcome=object(c.outcome);string(c.input,65536);
      if(outcome.encoding!=='hex-bytes-v1'||typeof outcome.bytes!=='string'||outcome.bytes.length>131072||!/^(?:[0-9a-f]{2})*$/.test(outcome.bytes))
        fail('invalid','Outcomes need lossless lowercase hex-bytes-v1 bytes, not JSON numeric approximations.');
      if(sha(outcome.layoutSha256)!==layout.sha256)fail('binding','Outcome layout hash must match the retained layout artifact.');return c;
    });
    const left=cases(a.cases),right=cases(b.cases);
    if(!left.length||left.length!==right.length)fail('invalid','Both corpora need the same nonempty input set.');
    const indexed=new Map(right.map(c=>[stable(c.input),c]));
    if(indexed.size!==right.length||new Set(left.map(c=>stable(c.input))).size!==left.length)
      fail('invalid','Duplicate corpus inputs are not coverage.');
    let mismatches=0;const firstMismatchInputs:unknown[]=[];
    for(const c of left){const other=indexed.get(stable(c.input));if(!other)fail('invalid','Corpus input sets differ.');
      if(stable(c.outcome)!==stable(other.outcome)){mismatches++;if(firstMismatchInputs.length<5)firstMismatchInputs.push(c.input);}}
    const result={cases:left.length,mismatches,firstMismatchInputs,artifacts,layout,sourceSha256:sourceSha,
      level:'supplied-corpus-comparison',origin:'Input observations are reported, not native-execution attestation',accepted1to1:false};
    const unknowns=Array.isArray(fn.passport?.unknowns)?fn.passport.unknowns:[];
    const rejected=fn.review?.approved===false;
    fn.comparison=result;fn.stage=mismatches?'mismatch':unknowns.length||rejected||fn.reviewRequired?'partial':fn.stage==='reviewed'?'reviewed':'corpus_match';
    fn.version++;if(mismatches&&!rejected)delete fn.review;this.putFunction(project.id,fn);
    this.event(project,'corpus.compared',{function:fn.id,...result});return {project:project.id,revision:project.revision,...result};
  }
  certify():never {fail('proofVerifierUnavailable','Strict 1:1 acceptance requires a supported replayable exhaustive/formal verifier. Corpus matches, reviews and uploaded passed flags cannot authorize it.');}
  importGraph(projectId:string,input:unknown,artifact:Attachment,epoch?:string) {
    const project=this.project(projectId),manifest=object(input);
    this.checkEpoch(project,epoch);let changed=0;
    if(manifest.schema!==1||manifest.binarySha256!==project.binarySha256||manifest.kind!=='dependency-graph')
      fail('binding','Graph schema, kind and full target hash are required.');
    const nodes=array(manifest.nodes,5000).map(object),edges=array(manifest.edges,10000).map(object);
    const kinds=['global','type','vtable','dispatch-site','packet','asset-package','subsystem','source-declaration'];
    const affected=new Set<string>();
    const expanded=new Set<string>();
    const put=(table:string,row:Record<string,unknown>)=>{
      const id=string(row.id,256),data=stable(row),prior=this.db.prepare(`SELECT data FROM ${table} WHERE project=? AND id=?`).get(project.id,id);
      if(prior&&prior.data!==data)fail('conflict','Graph evidence is additive. Correct with a new record ID.');
      if(!prior){this.db.prepare(`INSERT INTO ${table} VALUES(?,?,?)`).run(project.id,id,data);changed++;}
      return !prior;
    };
    for(const node of nodes){
      const kind=string(node.kind);string(node.label);string(node.evidence,4000);
      if(!kinds.includes(kind)||!string(node.id,256).startsWith(`${kind}:${project.binarySha256}:`))
        fail('binding','Graph node ID must include its kind and full target hash. Function definitions use inventory import.');
      if(!['observed','reported','hypothesis','rejected'].includes(String(node.confidence)))fail('invalid','Node confidence is explicit.');
      put('graph_nodes',node);
    }
    const endpoint=(value:unknown)=>{const id=string(value,256);
      if(!this.db.prepare('SELECT 1 FROM functions WHERE project=? AND id=?').get(project.id,id)
        &&!this.db.prepare('SELECT 1 FROM graph_nodes WHERE project=? AND id=?').get(project.id,id))
        fail('notFound','Graph endpoint has no explicit inventory node.');return id;};
    for(const edge of edges){
      endpoint(edge.source);endpoint(edge.target);string(edge.kind,128);string(edge.evidence,4000);
      if(!['observed','reported','hypothesis','rejected'].includes(String(edge.confidence)))fail('invalid','Edge confidence is explicit.');
      if(put('graph_edges',edge)&&edge.confidence!=='rejected')for(const end of [edge.source,edge.target])
        if(this.db.prepare('SELECT 1 FROM functions WHERE project=? AND id=?').get(project.id,String(end)))affected.add(String(end));
      if(this.retainGraphResources(project.id,edge)){
        const owner=this.db.prepare('SELECT task FROM locks WHERE project=? AND resource=?').get(project.id,String(edge.source));
        if(owner&&!this.db.prepare('SELECT 1 FROM locks WHERE project=? AND task=? AND resource=?').get(project.id,String(owner.task),String(edge.target)))
          expanded.add(String(edge.source));
      }
    }
    // Only endpoints of new non-rejected edges are affected: their retained packages become invalid and
    // assignments that froze those packages are cancelled. Nodes and rejected edges invalidate nothing.
    const invalidated=affected.size?this.invalidatePackages(project,'Dependency graph changed at this function',affected):new Set<string>();
    const replan=new Set([...invalidated,...expanded]);
    const cancelled=replan.size?this.invalidateTasks(project,'Dependency evidence changed the package or its exclusive reservations',replan,true):[];
    // Counts are exact; ID lists are bounded to the first 100 and say so.
    const ids=(values:Iterable<string>)=>{const all=[...values].sort();return {ids:all.slice(0,100),truncated:all.length>100};};
    const impact={affectedFunctionIds:ids(affected),invalidatedPackageIds:ids(invalidated),cancelledTaskIds:ids(cancelled)};
    project.inventory.sources.push(artifact);this.event(project,'graph.imported',{artifact,nodes:nodes.length,edges:edges.length,changed,
      affectedFunctions:affected.size,invalidatedPackages:invalidated.size,cancelledTasks:cancelled.length,...impact,complete:false},changed>0);
    return {project:project.id,revision:project.revision,nodes:nodes.length,edges:edges.length,changed,affectedFunctions:affected.size,
      invalidatedPackages:invalidated.size,cancelledTasks:cancelled.length,...impact,graphComplete:false,
      impact:'Endpoint-scoped invalidation; only writer edges reserve resources. This is not proved dependency closure.'};
  }
  timing(projectId:string,selected?:string[]){
    return this.tx(()=>({project:this.context(projectId),...timingReport(this.db,projectId,selected)}));
  }
  context(projectId:string){
    const {id,target,binarySha256,epoch,revision}=this.project(projectId);
    return {id,target,binarySha256,epoch,revision};
  }
  projects(){return this.tx(()=>this.db.prepare('SELECT data FROM projects ORDER BY id').all().map(r=>JSON.parse(String(r.data)) as Project));}
  request(callerId:string) {
    const archived=this.db.prepare('SELECT data FROM archived_requests WHERE caller_id=?').get(identifier(callerId));
    if(archived){
      const histories=archivedOutcomes(JSON.parse(String(archived.data))),current=this.workspace.administrationByCaller(callerId);
      if(current?.operation.startsWith('work.')&&!histories.some(row=>object(row.request).id===current.id)){
        const local=this.db.prepare('SELECT result FROM receipts WHERE id=?').get(current.id);
        histories.push({request:current,receipt:local?JSON.parse(String(local.result)):null,origin:{incarnation:this.incarnation,scope:'current-work-administration'}});
      }
      return histories.length===1?{...histories[0],historical:true,leaseAuthorization:'not-current'}:
        {historical:true,leaseAuthorization:'not-current',ambiguous:true,histories};
    }
    const request=this.workspace.administrationByCaller(identifier(callerId));
    if(!request||!request.operation.startsWith('work.'))fail('notFound','No work intent with that request ID in this profile.');
    const receipt=this.db.prepare('SELECT result FROM receipts WHERE id=?').get(request.id);
    return {request,receipt:receipt?JSON.parse(String(receipt.result)):null};
  }
  events(projectId:string,after:number,limit:number) {
    return this.tx(()=>{const project=this.project(projectId),rows=this.db.prepare('SELECT seq,revision,kind,data FROM events WHERE project=? AND seq>? ORDER BY seq LIMIT ?')
      .all(project.id,integer(after,0,Number.MAX_SAFE_INTEGER),integer(limit,1,1000)+1);
      return {project:project.id,revision:project.revision,items:rows.slice(0,limit).map(r=>({...r,data:JSON.parse(String(r.data))})),
        nextAfter:rows.length>limit?Number(rows[limit-1]!.seq):null};});
  }
  /** Synchronous streamed projection holds one consistent read snapshot without buffering the inventory. */
  export(projectId:string,path:string) {
    const fd=openSync(path,'wx',0o600),hash=createHash('sha256');let records=0;
    const line=(value:unknown)=>{const bytes=Buffer.from(stable(value)+'\n');let offset=0;
      while(offset<bytes.length)offset+=writeSync(fd,bytes,offset);hash.update(bytes);records++;};
    try{return this.tx(()=>{
      const project=this.project(projectId),requests=new Set<string>();
      line({record:'project',schema:1,project,target:this.workspace.target(project.target),generatedAt:this.clock(),accepted1to1:0});
      for(const [table,record] of [['functions','function'],['graph_nodes','node'],['graph_edges','edge'],['tasks','task']] as const)
        for(const row of this.db.prepare(`SELECT data FROM ${table} WHERE project=? ORDER BY id`).iterate(project.id))line({record,value:JSON.parse(String(row.data))});
      for(const row of this.db.prepare('SELECT seq,revision,kind,data FROM events WHERE project=? ORDER BY seq').iterate(project.id)){
        const data=JSON.parse(String(row.data));if(data.request)requests.add(data.request);
        line({record:'event',...row,data});
      }
      // Restores key archived rows by caller label. Events reference internal
      // request IDs, including individual outcomes within a retained history set.
      const histories=new Map<string,Record<string,unknown>>();
      for(const row of this.db.prepare('SELECT data FROM archived_requests').iterate()){
        const record=JSON.parse(String(row.data));
        for(const outcome of archivedOutcomes(record)){
          const id=String(object(outcome.request).id);
          if(requests.has(id)&&(record.kind!=='request-history-set'||!histories.has(id)))histories.set(id,outcome);
        }
      }
      const receiptById=this.db.prepare('SELECT result FROM receipts WHERE id=?');
      for(const id of requests){
        const history=histories.get(id);
        const request=history?.request??this.workspace.administration(id),receipt=receiptById.get(id);
        // The work receipt is authoritative during the small post-COMMIT/pre-ACK window.
        line({record:'request',value:request,workReceipt:history?.receipt??(receipt?JSON.parse(String(receipt.result)):null),
          ...(history?{historical:true,leaseAuthorization:'not-current'}:{})});}
      line({record:'end',revision:project.revision,recordsBeforeEnd:records,complete:true,scope:'This project workflow snapshot only; discovery/graph/1:1 remain incomplete. Artifacts are references, not payload copies.'});
      fsyncSync(fd);return {path,project:project.id,revision:project.revision,records,sha256:hash.digest('hex'),artifacts:'Preserve the profile artifact directory separately.'};
    });}catch(error){closeSync(fd);unlinkSync(path);throw error;}finally{try{closeSync(fd);}catch{}}
  }
  graph(projectId:string,after:string,limit:number,kind:'nodes'|'edges') {
    return this.tx(()=>{const project=this.project(projectId),table=kind==='nodes'?'graph_nodes':'graph_edges';
      const rows=this.db.prepare(`SELECT id,data FROM ${table} WHERE project=? AND id>? ORDER BY id LIMIT ?`)
        .all(project.id,after,integer(limit,1,1000)+1);
      return {project:project.id,revision:project.revision,items:rows.slice(0,limit).map(r=>JSON.parse(String(r.data))),
        nextAfter:rows.length>limit?String(rows[limit-1]!.id):null,complete:false};});
  }
  handoff(taskId:string) {
    return this.tx(()=>{const task=this.task(taskId),project=this.project(task.project);
      if(task.kind==='discover')return {project,task,functions:task.functions.map(id=>this.function(project.id,id)),discover:task.discover,
        instructions:['Walk the call graph from these roots yourself, through Ghidra xrefs or a pinned graph inventory, within discover.',
          'Visit each function once (module hash + RVA); roots are depth 0. Record calls you cannot resolve or that leave the depth/function limit as frontier.',
          'State for every visited function where its xrefs came from and whether that observation was complete: empty xrefs do not prove no calls.',
          'Submit one discovery-report with work submit. Register new functions only with work import. Another scope or strategy is a new task.']};
      return {project,task,functions:task.functions.map(id=>this.function(project.id,id)),
        instructions:['Reconstruct only this assigned slice. Do not implement game/subsystems.',
          'Preserve ABI, exact effects, errors, ordering, unknowns and source evidence.',
          'Renew the lease. Submit with worker and current fence. A stale lease cannot write.',
          'Reconstruction, corpus equality and review are not universal 1:1 proof.']};});
  }
  snapshot(projectId:string,limit=200):Snapshot {
    return this.tx(()=>{
      const project=this.project(projectId),counts:Snapshot['counts']={discovered:0,partial:0,reconstructed:0,corpus_match:0,reviewed:0,mismatch:0};
      for(const row of this.db.prepare('SELECT stage,count(*) n FROM functions WHERE project=? GROUP BY stage').all(project.id))
        counts[row.stage as keyof typeof counts]=Number(row.n);
      return {project,counts,trackedFunctions:Object.values(counts).reduce((a,b)=>a+b,0),accepted1to1:0,
        functions:this.db.prepare('SELECT data FROM functions WHERE project=? ORDER BY rva LIMIT ?').all(project.id,integer(limit,1,1000)).map(row=>{const fn=JSON.parse(String(row.data));return {...fn,reviewState:reviewState(fn)};}),
        tasks:this.db.prepare('SELECT data FROM tasks WHERE project=? ORDER BY rowid DESC LIMIT 100').all(project.id).map(row=>JSON.parse(String(row.data))),
        events:this.db.prepare('SELECT seq,revision,kind,data FROM events WHERE project=? ORDER BY seq DESC LIMIT 50').all(project.id).map(row=>({...row,data:JSON.parse(String(row.data))})),
        graph:{nodes:this.db.prepare('SELECT data FROM graph_nodes WHERE project=? ORDER BY id LIMIT 200').all(project.id).map(r=>JSON.parse(String(r.data))),
          edges:this.db.prepare('SELECT data FROM graph_edges WHERE project=? ORDER BY id LIMIT 200').all(project.id).map(r=>JSON.parse(String(r.data))),
          nodeCount:Number(this.db.prepare('SELECT count(*) n FROM graph_nodes WHERE project=?').get(project.id)!.n),
          edgeCount:Number(this.db.prepare('SELECT count(*) n FROM graph_edges WHERE project=?').get(project.id)!.n),complete:false},
        generatedAt:this.clock(),functionLimit:limit,limits:['Inventory completeness is not established.','Universal 1:1 certification is unavailable; no function is accepted.','Displayed function/task/event slices are bounded.']};
    });
  }
  /** Full work metadata only: native contexts/configuration are deliberately outside this snapshot. */
  writeBackupState(path:string,observe:(value:unknown)=>void) {
    const fd=openSync(path,'wx',0o600),hash=createHash('sha256');let records=0,bytes=0;
    const line=(value:unknown)=>{
      const data=Buffer.from(stable(value)+'\n');
      if(data.length>16*1024*1024||bytes+data.length>2*1024*1024*1024)fail('limit','Work backup metadata exceeds the record/total budget.');
      let offset=0;while(offset<data.length)offset+=writeSync(fd,data,offset);hash.update(data);bytes+=data.length;records++;
      observe(value);
    };
    try{
      const result=this.workspace.withAdministrationSnapshot('work.',requests=>this.tx(()=>{
        line({record:'header',format:'insight-work-backup-state',schema:1,workSchema:2,incarnation:this.incarnation,profile:this.workspace.profile,createdAt:this.clock()});
        const targets=new Set<string>();
        for(const row of this.db.prepare('SELECT data FROM projects ORDER BY id').iterate()){
          const project=JSON.parse(String(row.data)) as Project;
          if(!targets.has(project.target)){line({record:'target',value:this.workspace.target(project.target)});targets.add(project.target);}
        }
        const counts:Record<string,number>={};
        for(const [table] of Object.entries(workTableColumns)){
          let count=0;
          for(const row of this.db.prepare(`SELECT * FROM ${table} ORDER BY rowid`).iterate()){
            line({record:'row',table,row});count++;
          }
          counts[table]=count;
        }
        let requestCount=0;
        for(const request of requests){
          const receipt=this.db.prepare('SELECT result FROM receipts WHERE id=?').get(request.id);
          if(request.state==='applied'&&!receipt)fail('storage','Applied work administration lacks a local receipt.');
          line({record:'administration',request,receipt:receipt?JSON.parse(String(receipt.result)):null});requestCount++;
        }
        line({record:'end',recordsBeforeEnd:records,counts,requestCount,complete:true,accepted1to1:0});
        fsyncSync(fd);return {counts,requestCount,incarnation:this.incarnation};
      },true));
      return {...result,sha256:hash.digest('hex'),size:bytes,records};
    }finally{closeSync(fd);}
  }
  restoreState(stage:DatabaseSync,targets:Map<string,string>,origin:{incarnation:string;manifest:Attachment;state:Attachment}) {
    for(const table of Object.keys(workTableColumns))
      if(Number(this.db.prepare(`SELECT count(*) n FROM ${table}`).get()!.n))fail('conflict','Restore requires empty work storage; never replace current work.');
    const current=this.currentRequest?this.workspace.administration(this.currentRequest):undefined;
    if(current?.callerId&&stage.prepare('SELECT 1 FROM archived_requests WHERE caller_id=?').get(current.callerId))
      fail('conflict','Restore request ID collides with historical history; use a fresh ID.');
    for(const [table,columns] of Object.entries(workTableColumns)){
      if(table==='locks'||table==='receipts')continue;
      const insert=this.db.prepare(`INSERT INTO ${table}(${columns.join(',')}) VALUES(${columns.map(()=>'?').join(',')})`);
      for(const source of stage.prepare(`SELECT * FROM ${table} ORDER BY rowid`).iterate()){
        const row={...source};
        if(table==='projects'){
          const project=JSON.parse(String(row.data)) as Project;
          const target=targets.get(project.target);if(!target)fail('binding','Backup target mapping is incomplete.');
          project.target=target;project.epoch=this.incarnation;delete project.epochRequired;
          row.data=stable(project);
        }
        insert.run(...columns.map(column=>row[column]??null));
      }
    }
    let cancelledTasks=0;
    for(const row of this.db.prepare('SELECT data FROM tasks ORDER BY id').iterate()){
      const task=JSON.parse(String(row.data)) as Task,previous={...task};task.epoch=this.incarnation;
      if(task.status==='queued'||task.status==='leased'){
        task.status='cancelled';task.fence=integer(task.fence+1,1,Number.MAX_SAFE_INTEGER);task.leaseUntil=0;delete task.worker;
        task.result={reason:'Restore requires a fresh assignment in the new epoch',replanRequired:true};cancelledTasks++;
        this.putTask(task);this.event(this.project(task.project),'task.restore-cancelled',{previous,task:task.id,origin});
      }else this.putTask(task);
    }
    const projects=[];let restoredProjects=0;
    for(const row of this.db.prepare('SELECT id FROM projects ORDER BY id').iterate()){
      const project=this.project(String(row.id));
      this.event(project,'project.restored',{origin,epoch:this.incarnation});
      restoredProjects++;
      if(projects.length<100)projects.push({id:project.id,target:project.target,revision:project.revision,planningRevision:project.planningRevision,epoch:project.epoch});
    }
    return {projects,restoredProjects,projectsComplete:restoredProjects<=100,projectSummaryLimit:100,
      cancelledTasks,origin,epoch:this.incarnation,accepted1to1:0,scope:'Work metadata and retained artifacts; no native contexts or configuration restored.'};
  }
  functions(projectId:string,after:number,limit:number) {
    return this.tx(()=>{const project=this.project(projectId),rows=this.db.prepare('SELECT data FROM functions WHERE project=? AND rva>? ORDER BY rva LIMIT ?')
      .all(project.id,integer(after,-1,0xffffffff),integer(limit,1,1000)+1).map(row=>JSON.parse(String(row.data)) as WorkFunction);
      const more=rows.length>limit,items=rows.slice(0,limit).map(fn=>({...fn,reviewState:reviewState(fn)}));return {project:project.id,revision:project.revision,items,
        nextAfterRva:more?items.at(-1)?.rva:null,consistency:'This page only; revision is explicit. This is not a frozen whole-project export.'};});
  }
}
