// Work ledger state in hub.db (#163). Every table is prefixed `ledger_` and scoped by hub project id (`scope`).
// The hub clock measures leases and every changing call runs in one SQLite transaction (see LedgerStore.tx).
import {createHash,randomUUID} from 'node:crypto';
import type {DatabaseSync} from 'node:sqlite';
import {type DiscoverScope,type TaskKind,discoverLimits,discoveryReport,taskKinds,type Attachment,type Project,type Snapshot,type Task,type WorkFunction,
  array,definition,digest,fail,leaseToken,identifier,integer,object,passport,sha,stable,string,reviewState} from '../work/model.js';
import {timingReport} from '../work/timing.js';

/** Columns of every ledger table after `scope`, in export order. */
export const ledgerTables={
  projects:['id','data'],functions:['project','id','rva','stage','data'],tasks:['id','project','status','data'],
  locks:['project','resource','task'],events:['seq','project','revision','kind','data'],
  graph_nodes:['project','id','data'],graph_edges:['project','id','data'],
  function_versions:['project','id','version','data','reason','at','task'],
  function_resources:['project','function_id','resource','evidence_edge'],
} as const;
export type LedgerRows=Record<keyof typeof ledgerTables,Record<string,unknown>[]>;
/** Edge kinds whose source exclusively reserves the target; everything else is a read dependency. */
export const exclusiveEdgeKinds=['writes','initializes','owns','frees'];

export function ledgerSchema(db:DatabaseSync){
  db.exec(`
 CREATE TABLE IF NOT EXISTS ledger_projects(scope TEXT NOT NULL,id TEXT NOT NULL,data TEXT NOT NULL,PRIMARY KEY(scope,id));
 CREATE TABLE IF NOT EXISTS ledger_functions(scope TEXT NOT NULL,project TEXT NOT NULL,id TEXT NOT NULL,rva INTEGER NOT NULL,stage TEXT NOT NULL,data TEXT NOT NULL,
   PRIMARY KEY(scope,project,id));
 CREATE INDEX IF NOT EXISTS ledger_function_frontier ON ledger_functions(scope,project,stage,rva);
 CREATE INDEX IF NOT EXISTS ledger_function_order ON ledger_functions(scope,project,rva);
 CREATE TABLE IF NOT EXISTS ledger_tasks(scope TEXT NOT NULL,id TEXT NOT NULL,project TEXT NOT NULL,status TEXT NOT NULL,data TEXT NOT NULL,PRIMARY KEY(scope,id));
 CREATE INDEX IF NOT EXISTS ledger_task_project ON ledger_tasks(scope,project,status);
 CREATE TABLE IF NOT EXISTS ledger_locks(scope TEXT NOT NULL,project TEXT NOT NULL,resource TEXT NOT NULL,task TEXT NOT NULL,PRIMARY KEY(scope,project,resource));
 CREATE INDEX IF NOT EXISTS ledger_lock_task ON ledger_locks(scope,task);
 CREATE TABLE IF NOT EXISTS ledger_events(scope TEXT NOT NULL,seq INTEGER NOT NULL,project TEXT NOT NULL,revision INTEGER NOT NULL,kind TEXT NOT NULL,data TEXT NOT NULL,
   PRIMARY KEY(scope,seq));
 CREATE INDEX IF NOT EXISTS ledger_clock_by_task ON ledger_events(scope,project,json_extract(data,'$.task'),seq)
   WHERE kind IN ('task.claimed','reconstruction.submitted','review.submitted');
 CREATE TABLE IF NOT EXISTS ledger_graph_nodes(scope TEXT NOT NULL,project TEXT NOT NULL,id TEXT NOT NULL,data TEXT NOT NULL,PRIMARY KEY(scope,project,id));
 CREATE TABLE IF NOT EXISTS ledger_graph_edges(scope TEXT NOT NULL,project TEXT NOT NULL,id TEXT NOT NULL,data TEXT NOT NULL,PRIMARY KEY(scope,project,id));
 CREATE TABLE IF NOT EXISTS ledger_function_versions(scope TEXT NOT NULL,project TEXT NOT NULL,id TEXT NOT NULL,version INTEGER NOT NULL,
   data TEXT NOT NULL,reason TEXT NOT NULL,at INTEGER NOT NULL,task TEXT,PRIMARY KEY(scope,project,id,version));
 CREATE TABLE IF NOT EXISTS ledger_function_resources(scope TEXT NOT NULL,project TEXT NOT NULL,function_id TEXT NOT NULL,resource TEXT NOT NULL,evidence_edge TEXT NOT NULL,
   PRIMARY KEY(scope,project,function_id,resource,evidence_edge));
 CREATE TRIGGER IF NOT EXISTS ledger_versions_no_update BEFORE UPDATE ON ledger_function_versions BEGIN SELECT RAISE(ABORT,'immutable work version'); END;`);
}

/** Runs `action` in one write transaction of the hub database. */
export function transaction<T>(db:DatabaseSync,action:()=>T,write=true):T {
  db.exec(write?'BEGIN IMMEDIATE':'BEGIN');
  try{const result=action();db.exec('COMMIT');return result;}
  catch(error){db.exec('ROLLBACK');throw error;}
}

/** Rows of one hub project, without `scope`, in a stable order. */
export function readRows(db:DatabaseSync,scope:string):LedgerRows {
  return Object.fromEntries(Object.entries(ledgerTables).map(([table,columns])=>[table,
    db.prepare(`SELECT ${columns.join(',')} FROM ledger_${table} WHERE scope=? ORDER BY rowid`).all(scope).map(row=>({...row}))])) as LedgerRows;
}
const canonical=(rows:LedgerRows)=>stable(Object.fromEntries(Object.entries(ledgerTables).map(([table,columns])=>[table,
  [...(rows[table as keyof LedgerRows]??[])].map(row=>columns.map(c=>row[c]??null)).map(r=>stable(r)).sort()])));
/** Content identity of a project's ledger rows, independent of row order. */
export const ledgerDigest=(rows:LedgerRows)=>createHash('sha256').update(canonical(rows)).digest('hex');
export const rowCounts=(rows:LedgerRows)=>Object.fromEntries(Object.keys(ledgerTables).map(t=>[t,rows[t as keyof LedgerRows]?.length??0]));

/**
 * Writes `rows` into an empty hub project. Identical existing rows converge; any other existing ledger data is refused,
 * so an import never merges two histories. Ids, fences and revisions are kept as given.
 */
export function writeRows(db:DatabaseSync,scope:string,rows:LedgerRows):{state:'imported'|'unchanged';counts:Record<string,number>} {
  for(const table of Object.keys(rows))if(!(table in ledgerTables))fail('invalid','Unknown ledger table '+table+'.');
  const counts=rowCounts(rows);
  return transaction(db,()=>{
    const existing=readRows(db,scope);
    if(Object.values(existing).some(r=>r.length)){
      if(canonical(existing)===canonical(rows))return {state:'unchanged',counts};
      fail('conflict','This hub project already has other ledger data; an import never merges two ledgers.',{existing:rowCounts(existing),incoming:counts});
    }
    for(const [table,columns] of Object.entries(ledgerTables)){
      const insert=db.prepare(`INSERT INTO ledger_${table}(scope,${columns.join(',')}) VALUES(?,${columns.map(()=>'?').join(',')})`);
      for(const row of rows[table as keyof LedgerRows]??[])insert.run(scope,...columns.map(c=>{
        const v=row[c]??null;if(v!==null&&!['string','number','bigint'].includes(typeof v))fail('invalid',`Ledger ${table}.${c} must be text or a number.`);return v as string|number|null;}));
    }
    return {state:'imported',counts};
  });
}

/** The ledger of one hub project. `client` is the hub client name recorded with events. */
export class LedgerStore {
  constructor(readonly db:DatabaseSync,readonly scope:string,private readonly clock:()=>number=Date.now,readonly client='unknown-client'){}
  tx<T>(action:()=>T,write=false):T {return transaction(this.db,action,write);}
  private get(sql:string,...args:(string|number|null)[]){return this.db.prepare(sql).get(this.scope,...args);}
  private all(sql:string,...args:(string|number|null)[]){return this.db.prepare(sql).all(this.scope,...args);}
  private run(sql:string,...args:(string|number|null)[]){return this.db.prepare(sql).run(this.scope,...args);}
  private project(id:string):Project {
    identifier(id);const row=this.get('SELECT data FROM ledger_projects WHERE scope=? AND id=?',id);
    if(!row)fail('notFound','Project is not present in this hub project.');
    return JSON.parse(String(row.data)) as Project;
  }
  private putProject(project:Project){this.db.prepare('UPDATE ledger_projects SET data=? WHERE scope=? AND id=?').run(stable(project),this.scope,project.id);}
  private function(project:string,id:string):WorkFunction {
    const row=this.get('SELECT data FROM ledger_functions WHERE scope=? AND project=? AND id=?',project,string(id,256));
    if(!row)fail('notFound','Function is not present in this project.');return JSON.parse(String(row.data));
  }
  /** Retains a new function version (versions only rise; the table refuses to change a retained one). */
  private recordVersion(project:string,fn:WorkFunction,reason:string,task?:string) {
    this.run('INSERT INTO ledger_function_versions(scope,project,id,version,data,reason,at,task) VALUES(?,?,?,?,?,?,?,?)',project,fn.id,fn.version,stable(fn),reason,this.clock(),task??null);
  }
  private putFunction(project:string,fn:WorkFunction,reason='package.changed',task?:string){
    this.db.prepare('UPDATE ledger_functions SET stage=?,data=? WHERE scope=? AND project=? AND id=?').run(fn.stage,stable(fn),this.scope,project,fn.id);
    this.recordVersion(project,fn,reason,task);
  }
  private task(id:string):Task {
    const row=this.get('SELECT data FROM ledger_tasks WHERE scope=? AND id=?',identifier(id));
    if(!row)fail('notFound','Task was not found.');return JSON.parse(String(row.data));
  }
  private putTask(task:Task){this.db.prepare('UPDATE ledger_tasks SET status=?,data=? WHERE scope=? AND id=?').run(task.status,stable(task),this.scope,task.id);}
  private insertTask(task:Task){this.run('INSERT INTO ledger_tasks(scope,id,project,status,data) VALUES(?,?,?,?,?)',task.id,task.project,task.status,stable(task));}
  private unlock(task:Task){this.run('DELETE FROM ledger_locks WHERE scope=? AND task=?',task.id);}
  private holder(project:string,resource:string){return this.get('SELECT task FROM ledger_locks WHERE scope=? AND project=? AND resource=?',project,resource);}
  private insertEvent(project:string,revision:number,kind:string,data:Record<string,unknown>){
    this.run(`INSERT INTO ledger_events(scope,seq,project,revision,kind,data) VALUES(?,(SELECT coalesce(max(seq),0)+1 FROM ledger_events WHERE scope=?),?,?,?,?)`,this.scope,
      project,revision,kind,stable({at:this.clock(),client:this.client,...data}));
  }
  private event(project:Project,kind:string,data:unknown,planning=true) {
    project.revision++;if(planning)project.planningRevision=project.revision;this.putProject(project);
    this.insertEvent(project.id,project.revision,kind,object(data));
  }
  /** An explicit epoch must match; omission is allowed. */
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
  /**
   * The current lease of `worker` at `fence` and its project, or a concrete reason why it is not current. The task lock
   * reserves the assigned functions, so they still have their planned versions.
   */
  private lease(taskId:string,worker:string,fence:number,epoch?:string):{task:Task;project:Project} {
    const task=this.task(taskId);
    const project=this.project(task.project);this.checkEpoch(project,epoch);
    if(task.status==='cancelled')this.cancelled(task);
    if(task.epoch!==project.epoch)fail('staleEpoch','Assignment belongs to another work incarnation.');
    worker=identifier(worker);fence=integer(fence,1,Number.MAX_SAFE_INTEGER);
    const holder={task:task.id,status:task.status,worker:task.worker??null,fence:task.fence,leaseUntil:task.leaseUntil||null};
    if(fence!==task.fence)fail('staleFence',`Lease fence ${fence} is stale; the task was reclaimed with fence ${task.fence}.`,holder);
    if(task.status!=='leased')fail('staleLease',`Lease ended: the task is ${task.status}.`,holder);
    if(task.worker!==worker)fail('leaseHeld',`Lease is held by worker ${task.worker}.`,holder);
    if(task.leaseUntil<=this.clock())fail('leaseExpired','Lease expired; claim the task again for a new fence.',holder);
    return {task,project};
  }
  /** `reservations`: the cause concerns reserved packages or resources only, which a discovery never holds. */
  private invalidateTasks(project:Project,reason:string,functionIds?:ReadonlySet<string>,reservations=false):string[] {
    const ids:string[]=[];
    for(const row of this.all("SELECT data FROM ledger_tasks WHERE scope=? AND project=? AND status IN ('queued','leased') ORDER BY id",project.id)){
      const task=JSON.parse(String(row.data)) as Task;if(functionIds&&!task.functions.some(id=>functionIds.has(id)))continue;
      if(reservations&&task.kind==='discover')continue;
      const previous={...task};task.status='cancelled';task.fence=integer(task.fence+1,1,Number.MAX_SAFE_INTEGER);task.leaseUntil=0;
      task.result={reason,replanRequired:true};this.putTask(task);this.unlock(task);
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
      ||!this.get('SELECT 1 FROM ledger_functions WHERE scope=? AND project=? AND id=?',project,fn))return 0;
    return Number(this.run('INSERT OR IGNORE INTO ledger_function_resources(scope,project,function_id,resource,evidence_edge) VALUES(?,?,?,?,?)',project,fn,resource,String(edge.id)).changes);
  }
  /** Exclusive keys from retained writer edges. */
  private derivedResources(project:string,fn:string,limit:number):string[] {
    return this.all(`SELECT DISTINCT r.resource FROM ledger_function_resources r JOIN ledger_graph_edges e ON e.scope=r.scope AND e.project=r.project AND e.id=r.evidence_edge
      WHERE r.scope=? AND r.project=? AND r.function_id=? AND json_extract(e.data,'$.source')=r.function_id AND json_extract(e.data,'$.confidence')<>'rejected'
      AND json_extract(e.data,'$.kind') IN (${exclusiveEdgeKinds.map(()=>'?').join(',')}) LIMIT ?`,project,fn,...exclusiveEdgeKinds,limit).map(row=>String(row.resource));
  }
  /** Retained packages (with source) of the given functions become invalid; packages without source are untouched. */
  private invalidatePackages(project:Project,reason:string,functionIds?:ReadonlySet<string>) {
    const changed=new Set<string>();
    const rows=functionIds?Array.from(functionIds,id=>this.get('SELECT data FROM ledger_functions WHERE scope=? AND project=? AND id=?',project.id,id)!):
      this.all('SELECT data FROM ledger_functions WHERE scope=? AND project=? ORDER BY id',project.id);
    for(const row of rows){
      const fn=JSON.parse(String(row.data)) as WorkFunction;
      if(functionIds&&!fn.source)continue;
      fn.version++;fn.invalidated={reason,at:this.clock()};
      if(fn.source)fn.stage='partial';this.putFunction(project.id,fn,'dependencies.changed');changed.add(fn.id);
    }
    return changed;
  }
  reviseDefinition(projectId:string,functionId:string,expectedVersion:number,input:unknown,artifact:Attachment,epoch?:string) {
    const project=this.project(projectId);this.checkEpoch(project,epoch);
    const current=this.function(project.id,functionId),manifest=object(input);
    if(manifest.schema!==1||manifest.kind!=='function-definition-revision'||manifest.binarySha256!==project.binarySha256)
      fail('binding','Revision requires the exact target hash and function-definition-revision kind.');
    const next=definition(manifest.definition,project.binarySha256),reason=string(manifest.reason,2000);
    if(next.id!==current.id)fail('binding','An entry change creates another anchor; it cannot revise this function.');
    // The current definition already equals the revision: a repeat converges without a new version.
    if(stable(next.definition)===stable(current.definition))
      return {function:current.id,version:current.version,definitionRevision:current.definitionRevision,changed:false,revision:project.revision};
    if(current.version!==integer(expectedVersion,1,Number.MAX_SAFE_INTEGER))fail('staleFunction','Definition/package changed; inspect it before revising.');
    const cancelledTasks=this.invalidateTasks(project,reason,new Set([current.id])).length;
    current.definition=next.definition;current.resources=next.resources;current.name=next.name;current.risk=next.risk;
    current.definitionRevision=(current.definitionRevision??1)+1;
    current.invalidated={reason,at:this.clock()};current.version++;
    if(current.source)current.stage='partial';
    this.putFunction(project.id,current,'definition.revised');
    this.event(project,'definition.revised',{function:current.id,definitionRevision:current.definitionRevision,artifact,reason,cancelledTasks});
    return {function:current.id,version:current.version,definitionRevision:current.definitionRevision,changed:true,cancelledTasks,revision:project.revision,accepted1to1:false};
  }
  history(projectId:string,functionId:string,after:number,limit:number) {
    return this.tx(()=>{
      const project=this.project(projectId);this.function(project.id,functionId);
      const rows=this.all('SELECT version,data,reason,at,task FROM ledger_function_versions WHERE scope=? AND project=? AND id=? AND version>? ORDER BY version LIMIT ?',
        project.id,functionId,integer(after,0,Number.MAX_SAFE_INTEGER),integer(limit,1,1000)+1);
      return {project:project.id,function:functionId,items:rows.slice(0,limit).map(row=>({version:Number(row.version),data:JSON.parse(String(row.data)) as WorkFunction,
        reason:String(row.reason),at:Number(row.at),task:row.task===null?null:String(row.task)})),
        nextAfterVersion:rows.length>limit?Number(rows[limit-1]!.version):null,historyScope:'Retained ledger versions; earlier package history is available only where legacy events captured it.'};
    });
  }
  /** Explicitly withdraw a current approval without inventing a definition/source change. */
  reopenReview(projectId:string,functionId:string,sourceSha256:string,expectedVersion:number,reason:string,epoch?:string) {
    const project=this.project(projectId);this.checkEpoch(project,epoch);
    const fn=this.function(project.id,functionId),why=string(reason,2000);
    const result=()=>({function:fn.id,sourceSha256:fn.source!.sha256,contractSha256:fn.contract!.sha256,version:fn.version,
      reviewState:reviewState(fn),revision:project.revision,accepted1to1:false});
    // The same reopening already happened and nothing changed since: return it.
    if(fn.reviewRequired?.reason===why&&fn.reviewRequired.sourceSha256===sourceSha256&&fn.version===expectedVersion+1&&fn.source&&fn.contract)return result();
    if(fn.version!==integer(expectedVersion,1,Number.MAX_SAFE_INTEGER))fail('staleFunction','Package changed; inspect it before reopening review.');
    if(!fn.source||fn.source.sha256!==sha(sourceSha256)||!fn.contract)
      fail('binding','Reopening review must name the current source hash and retained package.');
    if(fn.invalidated||reviewState(fn)!=='approved'||!['reviewed','partial'].includes(fn.stage))
      fail('conflict','Only a current approved, non-invalidated package can be reopened.');
    if(this.holder(project.id,fn.id))fail('reservedFunction','Complete or cancel the outstanding assignment before reopening review.');
    fn.reviewRequired={reason:why,at:this.clock(),sourceSha256:fn.source.sha256,contractSha256:fn.contract.sha256};
    fn.stage='partial';fn.version++;this.putFunction(project.id,fn,'review.reopened');
    this.event(project,'review.reopened',{function:fn.id,sourceSha256:fn.source.sha256,contractSha256:fn.contract.sha256,
      previousReview:fn.review,reason:why,version:fn.version});
    return result();
  }
  create(projectId:string,targetId:string,name:string,tags:string[]=[]) {
    const id=identifier(projectId);name=string(name);
    const target=this.db.prepare('SELECT id,sha256 FROM targets WHERE project_id=? AND id=?').get(this.scope,string(targetId,128));
    if(!target)fail('notFound','Target is not registered in this hub project; see hub targets list.');
    const strict1to1='No function is accepted without a replayable exhaustive/formal verifier.';
    const prior=this.get('SELECT data FROM ledger_projects WHERE scope=? AND id=?',id);
    if(prior){
      const project=JSON.parse(String(prior.data)) as Project;
      if(project.target===target.id&&project.name===name)return {project,strict1to1};
      fail('conflict','Project ID already exists with another target or name.');
    }
    const project:Project={id,target:String(target.id),binarySha256:String(target.sha256),name,revision:1,planningRevision:1,epoch:randomUUID(),
      phase:'reverse-engineering',inventory:{complete:false,reportedTotal:null,sources:[]},createdAt:this.clock(),...(tags.length?{tags:[...new Set(tags)].sort()}:{})};
    this.run('INSERT INTO ledger_projects(scope,id,data) VALUES(?,?,?)',id,stable(project));
    this.insertEvent(id,1,'project.created',{target:project.target});
    return {project,strict1to1};
  }
  /** Compact rows of every plan (#186): without inventory sources, with the target's name and version label from the hub. */
  list(){return this.tx(()=>this.planRows());}
  private planRows(){
    const targets=new Map(this.db.prepare('SELECT id,name,version_label FROM targets WHERE project_id=?').all(this.scope).map(t=>[String(t.id),t]));
    return this.all('SELECT data FROM ledger_projects WHERE scope=? ORDER BY id').map(r=>{
      const p=JSON.parse(String(r.data)) as Project,t=targets.get(p.target);
      return {plan:p.id,name:p.name,tags:p.tags??[],target:p.target,targetName:t?String(t.name):null,
        targetVersionLabel:t&&t.version_label!==null?String(t.version_label):null,revision:p.revision,createdAt:new Date(p.createdAt).toISOString()};
    });
  }
  /** One plan in full: its list row and the stored plan, inventory sources included. */
  show(projectId:string){
    return this.tx(()=>{const project=this.project(projectId);return {...this.planRows().find(row=>row.plan===project.id)!,stored:project};});
  }

  /**
   * Copies a plan of another hub project on this hub, with its whole history, into this one beside its other plans
   * (#195). The plan binds to this project's target of the same binary (`targetId` names it, else the one with the
   * plan's sha256). Rows keep their ids, revisions, fences and attachments; event numbers continue this project's
   * stream. The source plan stays as it is: remove its project when it is no longer needed.
   */
  copyPlan(source:string,planId:string,targetId?:string){
    const plan=new LedgerStore(this.db,source,this.clock,this.client).project(planId);
    if(this.get('SELECT id FROM ledger_projects WHERE scope=? AND id=?',planId))
      fail('conflict',`Plan ${planId} already exists in this hub project; rename one of them with work set --name, or remove it.`);
    const target=targetId===undefined?this.get('SELECT id,sha256 FROM targets WHERE project_id=? AND sha256=?',plan.binarySha256)
      :this.get('SELECT id,sha256 FROM targets WHERE project_id=? AND id=?',targetId);
    if(!target)fail('notFound',targetId===undefined?`This hub project has no target of the plan's binary ${plan.binarySha256}; register it with hub targets add.`
      :'Target '+targetId+' is not registered in this hub project.');
    if(target.sha256!==plan.binarySha256)fail('conflict',`Target ${targetId} has a different binary from plan ${planId} (${plan.binarySha256}).`);
    targetId=String(target.id);
    this.run('INSERT INTO ledger_projects(scope,id,data) VALUES(?,?,?)',planId,stable({...plan,target:targetId}));
    const counts:Record<string,number>={projects:1};
    const eventOffset=Number(this.get('SELECT coalesce(max(seq),0) AS seq FROM ledger_events WHERE scope=?')?.seq??0);
    for(const [table,columns] of Object.entries(ledgerTables)){
      if(table==='projects')continue;
      const projection=columns.map(column=>table==='events'&&column==='seq'?'seq+?':column).join(',');
      const stmt=this.db.prepare(`INSERT INTO ledger_${table}(scope,${columns.join(',')})
        SELECT ?,${projection} FROM ledger_${table} WHERE scope=? AND project=?`);
      counts[table]=Number((table==='events'?stmt.run(this.scope,eventOffset,source,planId):stmt.run(this.scope,source,planId)).changes);
    }
    return {plan:planId,source,target:targetId,revision:plan.revision,epoch:plan.epoch,eventOffset,counts};
  }
  /**
   * Renames a plan or adds and removes its tags. A metadata edit: no revision or event, no effect on planning. Tags are
   * applied one by one inside the transaction, so edits of different tags by several agents all apply.
   */
  setPlan(projectId:string,change:{name?:string;addTags?:string[];removeTags?:string[];target?:string}){
    const project=this.project(projectId);
    if(change.name!==undefined)project.name=string(change.name);
    // Rebinding (#191): another target of this hub project with the plan's binary, e.g. when the old registration is gone.
    if(change.target!==undefined){
      const target=this.db.prepare('SELECT id,sha256 FROM targets WHERE project_id=? AND id=?').get(this.scope,string(change.target,128));
      if(!target)fail('notFound','Target '+change.target+' is not registered in this hub project; see hub targets list.');
      if(String(target.sha256)!==project.binarySha256)
        fail('conflict',`Target ${change.target} is binary ${String(target.sha256)}; plan ${project.id} is about ${project.binarySha256}. Create a new plan for another build.`);
      project.target=String(target.id);
    }
    const tags=new Set(project.tags??[]);for(const t of change.addTags??[])tags.add(t);for(const t of change.removeTags??[])tags.delete(t);
    project.tags=[...tags].sort();this.putProject(project);
    return {plan:project.id,name:project.name,tags:project.tags,target:project.target};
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
      const previous=this.get('SELECT data FROM ledger_functions WHERE scope=? AND project=? AND id=?',project.id,fn.id);
      if(previous){
        const prior=JSON.parse(String(previous.data)) as WorkFunction;
        if(stable(prior.definition)!==stable(fn.definition))fail('conflict','Imported definition changed; do not overwrite retained reconstruction.');
      }else{
        fn.definitionRevision=1;
        this.run('INSERT INTO ledger_functions(scope,project,id,rva,stage,data) VALUES(?,?,?,?,?,?)',project.id,fn.id,fn.rva,fn.stage,stable(fn));added++;
        this.recordVersion(project.id,fn,'inventory.imported');
      }
    }
    const total=Number(this.get('SELECT count(*) n FROM ledger_functions WHERE scope=? AND project=?',project.id)!.n);
    const reportedTotal=manifest.reportedTotal===undefined?project.inventory.reportedTotal:integer(manifest.reportedTotal,total,100_000_000);
    // The same inventory again changes nothing.
    if(!added&&reportedTotal===project.inventory.reportedTotal&&project.inventory.sources.some(s=>s.sha256===artifact.sha256))
      return {project:project.id,revision:project.revision,added,inventoryComplete:false};
    project.inventory.reportedTotal=reportedTotal;
    if(!project.inventory.sources.some(s=>s.sha256===artifact.sha256))project.inventory.sources.push(artifact);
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
  private static readonly reviewSql=`(stage IN ('reconstructed','corpus_match') OR stage='partial' AND json_extract(data,'$.source') IS NOT NULL
    AND json_extract(data,'$.invalidated') IS NULL AND (json_extract(data,'$.reviewRequired') IS NOT NULL
    OR json_extract(data,'$.review.sourceSha256') IS NOT json_extract(data,'$.source.sha256')))`;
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
    const eligible=(fn:WorkFunction)=>kind==='review'?LedgerStore.reviewable(fn)
      :selected?['discovered','partial','mismatch'].includes(fn.stage):LedgerStore.needsRework(fn);
    const lanes=kind==='review'?[LedgerStore.reviewSql]:["stage='discovered'",`stage<>'discovered' AND ${LedgerStore.reworkSql}`];
    const start=integer(afterRva,-1,0xffffffff),own=kind==='review'&&excludeAuthor!==undefined;
    const accepted:WorkFunction[]=[],resources=new Set<string>(),holders=new Set<string>();let scanned=0,skippedHubs=0,reserved=0,ownWork=0,lane=0,cursor=start;
    // Automatic selection reads only eligible functions not reserved themselves (lock primary key), lane by lane in rva order.
    const free=`NOT EXISTS(SELECT 1 FROM ledger_locks l WHERE l.scope=f.scope AND l.project=f.project AND l.resource=f.id)`;
    const page=()=>selected?selected.map(id=>this.function(project.id,id)):
      this.all(`SELECT data FROM ledger_functions f WHERE scope=? AND project=? AND rva>? AND ${lanes[lane]} AND ${free}${own?" AND json_extract(data,'$.author') IS NOT ?":''}
        ORDER BY rva LIMIT 256`,project.id,cursor,...(own?[excludeAuthor!]:[])).map(row=>JSON.parse(String(row.data)) as WorkFunction);
    scan:while(accepted.length<count){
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
          if(selected||!accepted.length)fail('limit','Assignment resource set exceeds 10000; reduce the function count.');break scan;
        }
        const holder=keys.map(key=>this.holder(project.id,key)).find(Boolean);
        if(holder){
          if(selected)fail('conflict','Explicitly selected function/resource is already reserved.');
          reserved++;holders.add(String(holder.task));continue;
        }
        accepted.push(fn);keys.forEach(key=>resources.add(key));
      }
      if(selected)break;
    }
    if(!accepted.length){
      if(!selected){
        // Functions reserved themselves were not read; the reply still names them and their holders.
        const any=`(${lanes.join(' OR ')})`,locked=`SELECT l.task FROM ledger_functions f JOIN ledger_locks l ON l.scope=f.scope AND l.project=f.project AND l.resource=f.id
          WHERE f.scope=? AND f.project=? AND ${any}`;
        reserved+=Number(this.get(`SELECT count(*) n FROM (${locked})`,project.id)!.n);
        for(const row of this.all(`SELECT DISTINCT task FROM (${locked}) LIMIT 20`,project.id))holders.add(String(row.task));
        if(own)ownWork+=Number(this.get(`SELECT count(*) n FROM ledger_functions f WHERE scope=? AND project=? AND ${any} AND ${free} AND json_extract(data,'$.author')=?`,project.id,excludeAuthor!)!.n);
      }
      const waiting=Number(this.get(`SELECT count(*) n FROM ledger_functions WHERE scope=? AND project=? AND ${LedgerStore.reworkSql}`,project.id)!.n);
      const waitingIds=this.all(`SELECT id FROM ledger_functions WHERE scope=? AND project=? AND ${LedgerStore.reworkSql} ORDER BY rva LIMIT 20`,project.id).map(row=>String(row.id));
      // Name who holds the reservations: a released lease keeps its scope until claimed again or cancelled.
      const reservedBy=[...holders].slice(0,20).map(id=>{const t=this.task(id);
        return {task:t.id,status:t.status,worker:t.worker??null,leaseUntil:t.leaseUntil||null,functions:t.functions.length};});
      const hint=reserved?'Eligible functions are reserved by tasks in progress (reservedBy); a released or expired task is handed out by the '
        +'next work next. Retry after they are submitted, released or expire.'
        :ownWork?'Remaining review candidates are your own reconstructions; another worker must review them.'
        :kind==='review'&&waiting?`${waiting} functions need (re)construction before review; take --kind reconstruct work.`
        :'No eligible function remains for this work kind.';
      fail('noWork','No unreserved eligible function was found. '+hint,{scanned,reserved,ownWork,skippedHubs,awaitingReconstruction:waiting,awaitingReconstructionIds:waitingIds,reservedBy});
    }
    if(Buffer.byteLength(stable([...resources]))>512*1024)fail('limit','Assignment resource bytes exceed 512 KiB; reduce the function count.');
    const task:Task={id:'w_'+randomUUID(),project:project.id,kind,status:'queued',
      functions:accepted.map(f=>f.id),versions:Object.fromEntries(accepted.map(f=>[f.id,f.version])),
      resources:[...resources].sort(),fence:0,leaseUntil:0,createdAt:this.clock(),epoch:project.epoch};
    this.insertTask(task);
    for(const resource of resources)this.run('INSERT INTO ledger_locks(scope,project,resource,task) VALUES(?,?,?,?)',project.id,resource,task.id);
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
    this.insertTask(task);
    this.event(project,'task.planned',{task});return {task,revision:project.revision};
  }
  claim(taskId:string,worker:string,ttl:number) {
    const task=this.task(taskId),project=this.project(task.project);worker=identifier(worker);ttl=integer(ttl,30,3600);
    if(task.status==='cancelled')this.cancelled(task);
    const now=this.clock();
    // Claiming the lease you already hold returns it unchanged.
    if(task.status==='leased'&&task.worker===worker&&task.leaseUntil>now)return {task,target:project.target,revision:project.revision,lease:leaseToken(task)};
    if(task.status==='submitted')fail('alreadyClaimed','Task is already submitted.',{task:task.id,worker:task.worker??null});
    if(task.status==='leased'&&task.leaseUntil>now)
      fail('alreadyClaimed',`Task has an active lease held by worker ${task.worker}.`,{task:task.id,worker:task.worker,leaseUntil:task.leaseUntil});
    if(task.kind==='review'&&task.functions.some(id=>this.function(task.project,id).author===worker))
      fail('selfReview','Reviewer must differ from every reconstruction author in this slice.');
    // A queued task keeps its reservation: every change of an assigned function cancels the task or is refused.
    task.status='leased';task.worker=worker;task.fence=integer(task.fence+1,1,Number.MAX_SAFE_INTEGER);task.leaseUntil=now+ttl*1000;
    this.putTask(task);this.event(project,'task.claimed',{task:task.id,worker,fence:task.fence,leaseUntil:task.leaseUntil},false);
    return {task,target:project.target,revision:project.revision,lease:leaseToken(task)};
  }
  /** Plan and claim one slice atomically at the current state; no observed revision is needed. */
  next(projectId:string,worker:string,count:number,kind:TaskKind,ttl:number,epoch?:string,selected?:string[],discover?:DiscoverScope) {
    const project=this.project(projectId);worker=identifier(worker);
    if(selected){
      count=Math.max(count,selected.length);
      // The same explicit request by the same worker returns the lease it already holds.
      const wanted=stable([...selected].sort());
      for(const row of this.all("SELECT data FROM ledger_tasks WHERE scope=? AND project=? AND status='leased'",project.id)){
        const held=JSON.parse(String(row.data)) as Task;
        if(held.worker===worker&&held.kind===kind&&held.leaseUntil>this.clock()&&stable([...held.functions].sort())===wanted&&stable(held.discover??null)===stable(discover??null))
          return {task:held,target:project.target,revision:project.revision,lease:leaseToken(held)};
      }
    }
    // Outstanding work goes out first: a released task, or one whose lease expired (its agent stopped or crashed), keeps
    // its reservation and is handed to the next worker with a new fence, oldest first.
    if(!selected){
      const now=this.clock();
      for(const row of this.all("SELECT data FROM ledger_tasks WHERE scope=? AND project=? AND status IN ('queued','leased') ORDER BY json_extract(data,'$.createdAt'),id",project.id)){
        const open=JSON.parse(String(row.data)) as Task;
        if(open.kind!==kind||open.epoch!==project.epoch||open.status==='leased'&&open.leaseUntil>now)continue;
        if(kind==='review'&&open.functions.some(id=>this.function(project.id,id).author===worker))continue;
        return this.claim(open.id,worker,ttl);
      }
    }
    // A worker retry may only take packages that still need rework; plan --functions remains the orchestrator override.
    if(selected&&kind==='reconstruct')for(const id of selected)if(!LedgerStore.needsRework(this.function(project.id,id)))
      fail('conflict','Function no longer needs rework (already resubmitted or awaiting review); take plain work next.',{function:id});
    const planned=this.plan(project.id,project.revision,count,kind,selected,-1,epoch,worker,discover);
    return this.claim(planned.task.id,worker,ttl);
  }
  heartbeat(taskId:string,worker:string,fence:number,ttl:number,epoch?:string) {
    const {task,project}=this.lease(taskId,worker,fence,epoch);
    task.leaseUntil=this.clock()+integer(ttl,30,3600)*1000;this.putTask(task);
    this.event(project,'task.renewed',{task:task.id,worker,fence},false);return {task,revision:project.revision};
  }
  release(taskId:string,worker:string,fence:number,epoch?:string) {
    const current=this.task(taskId);
    if(current.status==='queued'&&current.fence===fence){
      // Releasing again what this worker released at this fence returns the queued task.
      const last=this.get(`SELECT data FROM ledger_events WHERE scope=? AND project=? AND kind IN ('task.released','task.claimed') AND json_extract(data,'$.task')=? ORDER BY seq DESC LIMIT 1`,current.project,current.id);
      const data=last?JSON.parse(String(last.data)):{};
      if(data.worker===worker&&data.fence===fence&&!data.leaseUntil)return {task:current,revision:this.project(current.project).revision};
    }
    const {task,project}=this.lease(taskId,worker,fence,epoch);
    task.status='queued';delete task.worker;task.leaseUntil=0;this.putTask(task);
    this.event(project,'task.released',{task:task.id,worker,fence},false);return {task,revision:project.revision};
  }
  cancel(taskId:string,expectedRevision:number,reason:string,epoch?:string) {
    const task=this.task(taskId),project=this.project(task.project),why=string(reason,2000);
    if(task.status==='cancelled'&&(task.result as {reason?:unknown}|undefined)?.reason===why)return {task,revision:project.revision};
    this.planning(project,expectedRevision,epoch);
    if(!['queued','leased'].includes(task.status))fail('conflict','Only an outstanding task can be cancelled.');
    task.status='cancelled';task.fence=integer(task.fence+1,1,Number.MAX_SAFE_INTEGER);task.leaseUntil=0;task.result={reason:why};
    this.putTask(task);this.unlock(task);
    this.event(project,'task.cancelled',{task:task.id,reason:why});return {task,revision:project.revision};
  }
  /** A submitted task whose stored outcome equals this repeat; anything else goes through the lease checks. */
  private resubmitted(taskId:string,worker:string,fence:number,same:(result:Record<string,unknown>)=>boolean){
    const task=this.task(taskId);
    if(task.status!=='submitted'||task.worker!==worker||task.fence!==fence||!same(object(task.result??{})))return;
    return {task,revision:this.project(task.project).revision,accepted1to1:false as const};
  }
  submit(taskId:string,worker:string,fence:number,entries:{id:string;source:Attachment;contract:Attachment;passport:unknown}[],epoch?:string) {
    const binding=stable(entries.map(e=>({id:e.id,source:e.source.sha256,contract:e.contract.sha256})).sort((a,b)=>a.id<b.id?-1:1));
    const repeat=this.resubmitted(taskId,worker,fence,r=>stable(r.packages??null)===binding);if(repeat)return repeat;
    const {task,project}=this.lease(taskId,worker,fence,epoch);
    if(task.kind!=='reconstruct')fail('invalid',task.kind==='review'?'Use review for a review assignment.':'A discover assignment takes a discovery report.');
    if(entries.length!==task.functions.length||new Set(entries.map(e=>e.id)).size!==entries.length
      ||entries.some(e=>!task.functions.includes(e.id)))fail('scope','Submission must cover exactly the assigned slice.');
    for(const entry of entries){
      const fn=this.function(project.id,entry.id),contract=passport(entry.passport);
      fn.source=entry.source;fn.contract=entry.contract;fn.passport=contract;fn.author=task.worker!;
      fn.packageDefinitionRevision=fn.definitionRevision;delete fn.invalidated;
      fn.stage=(contract.unknowns as unknown[]).length?'partial':'reconstructed';fn.version++;
      delete fn.review;delete fn.reviewRequired;delete fn.comparison;this.putFunction(project.id,fn,'package.changed',task.id);
    }
    task.status='submitted';task.leaseUntil=0;task.result={functions:entries.map(e=>e.id),packages:JSON.parse(binding),accepted1to1:false};
    this.putTask(task);this.unlock(task);
    this.event(project,'reconstruction.submitted',{task:task.id,worker,functions:entries.map(e=>e.id)});
    return {task,revision:project.revision,accepted1to1:false};
  }
  /**
   * Retains the discovery report of a leased discover task and completes it. Function stages and packages are
   * untouched; newly found functions are registered only through an explicit work import.
   */
  submitDiscovery(taskId:string,worker:string,fence:number,report:unknown,artifact:Attachment,epoch?:string) {
    const repeat=this.resubmitted(taskId,worker,fence,r=>(r.report as Attachment|undefined)?.sha256===artifact.sha256);if(repeat)return repeat;
    const {task,project}=this.lease(taskId,worker,fence,epoch);
    if(task.kind!=='discover'||!task.discover)fail('invalid','Only a discover assignment takes a discovery report.');
    if(integer(artifact.size,1,Number.MAX_SAFE_INTEGER)>discoverLimits.reportBytes)fail('limit',`A discovery report is at most ${discoverLimits.reportBytes} bytes.`);
    const summary=discoveryReport(report,{task:task.id,binarySha256:project.binarySha256,roots:task.functions,scope:task.discover});
    task.status='submitted';task.leaseUntil=0;task.result={report:artifact,...summary,submittedAt:this.clock(),accepted1to1:false};this.putTask(task);
    this.event(project,'discovery.submitted',{task:task.id,worker,report:artifact.sha256,visited:summary.visited,edges:summary.edges,frontier:summary.frontier});
    return {task,revision:project.revision,accepted1to1:false};
  }
  review(taskId:string,worker:string,fence:number,decisions:{id:string;sourceSha256:string;approved:boolean;note:Attachment}[],epoch?:string) {
    const repeat=this.resubmitted(taskId,worker,fence,r=>stable(r.decisions??null)===stable(decisions));if(repeat)return repeat;
    const {task,project}=this.lease(taskId,worker,fence,epoch);
    if(task.kind!=='review')fail('invalid','This is not a review assignment.');
    if(decisions.length!==task.functions.length||new Set(decisions.map(e=>e.id)).size!==decisions.length
      ||decisions.some(e=>!task.functions.includes(e.id)))fail('scope','Review must cover exactly the assigned slice.');
    for(const decision of decisions){
      const fn=this.function(project.id,decision.id);
      if(fn.invalidated)fail('staleFunction','Reconstruct against the current definition/dependencies before review.');
      if(fn.author===task.worker)fail('selfReview','A reconstruction author cannot approve their own work.');
      if(fn.source?.sha256!==decision.sourceSha256)fail('staleFunction','Review does not name the current source hash.');
      fn.review={worker:task.worker,sourceSha256:decision.sourceSha256,contractSha256:fn.contract?.sha256,note:decision.note,approved:decision.approved};
      delete fn.reviewRequired;
      // Approval never erases unknowns: a package with open unknowns stays partial with its review recorded.
      const open=((fn.passport as {unknowns?:unknown[]}|undefined)?.unknowns??[]).length>0;
      fn.stage=decision.approved&&!open?'reviewed':'partial';fn.version++;this.putFunction(project.id,fn,'package.changed',task.id);
    }
    task.status='submitted';task.leaseUntil=0;task.result={decisions,accepted1to1:false};this.putTask(task);this.unlock(task);
    this.event(project,'review.submitted',{task:task.id,worker});return {task,revision:project.revision,accepted1to1:false};
  }
  compare(projectId:string,functionId:string,sourceSha:string,original:unknown,reconstruction:unknown,artifacts:Attachment[],layout:Attachment,epoch?:string) {
    const project=this.project(projectId),fn=this.function(project.id,functionId);
    this.checkEpoch(project,epoch);
    if(fn.invalidated)fail('staleFunction','Reconstruct against the current definition/dependencies before comparison.');
    if(this.holder(project.id,fn.id))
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
    // The same comparison of the same package is already retained.
    if(stable(fn.comparison??null)===stable(result))return {project:project.id,revision:project.revision,...result};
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
      const id=string(row.id,256),data=stable(row),prior=this.get(`SELECT data FROM ledger_${table} WHERE scope=? AND project=? AND id=?`,project.id,id);
      if(prior&&prior.data!==data)fail('conflict','Graph evidence is additive. Correct with a new record ID.');
      if(!prior){this.run(`INSERT INTO ledger_${table}(scope,project,id,data) VALUES(?,?,?,?)`,project.id,id,data);changed++;}
      return !prior;
    };
    for(const node of nodes){
      const kind=string(node.kind);string(node.label);string(node.evidence,4000);
      if(!kinds.includes(kind)||!string(node.id,256).startsWith(`${kind}:${project.binarySha256}:`))
        fail('binding','Graph node ID must include its kind and full target hash. Function definitions use inventory import.');
      if(!['observed','reported','hypothesis','rejected'].includes(String(node.confidence)))fail('invalid','Node confidence is explicit.');
      put('graph_nodes',node);
    }
    const isFunction=(id:string)=>!!this.get('SELECT 1 FROM ledger_functions WHERE scope=? AND project=? AND id=?',project.id,id);
    const endpoint=(value:unknown)=>{const id=string(value,256);
      if(!isFunction(id)&&!this.get('SELECT 1 FROM ledger_graph_nodes WHERE scope=? AND project=? AND id=?',project.id,id))
        fail('notFound','Graph endpoint has no explicit inventory node.');return id;};
    for(const edge of edges){
      endpoint(edge.source);endpoint(edge.target);string(edge.kind,128);string(edge.evidence,4000);
      if(!['observed','reported','hypothesis','rejected'].includes(String(edge.confidence)))fail('invalid','Edge confidence is explicit.');
      if(put('graph_edges',edge)&&edge.confidence!=='rejected')for(const end of [edge.source,edge.target])
        if(isFunction(String(end)))affected.add(String(end));
      if(this.retainGraphResources(project.id,edge)){
        const owner=this.holder(project.id,String(edge.source));
        if(owner&&!this.get('SELECT 1 FROM ledger_locks WHERE scope=? AND project=? AND task=? AND resource=?',project.id,String(owner.task),String(edge.target)))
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
    const known=project.inventory.sources.some(s=>s.sha256===artifact.sha256);
    // The same graph again changes nothing.
    if(!changed&&known)return {project:project.id,revision:project.revision,nodes:nodes.length,edges:edges.length,changed,affectedFunctions:0,
      invalidatedPackages:0,cancelledTasks:0,...impact,graphComplete:false,impact:'No new evidence.'};
    if(!known)project.inventory.sources.push(artifact);
    this.event(project,'graph.imported',{artifact,nodes:nodes.length,edges:edges.length,changed,
      affectedFunctions:affected.size,invalidatedPackages:invalidated.size,cancelledTasks:cancelled.length,...impact,complete:false},changed>0);
    return {project:project.id,revision:project.revision,nodes:nodes.length,edges:edges.length,changed,affectedFunctions:affected.size,
      invalidatedPackages:invalidated.size,cancelledTasks:cancelled.length,...impact,graphComplete:false,
      impact:'Endpoint-scoped invalidation; only writer edges reserve resources. This is not proved dependency closure.'};
  }
  timing(projectId:string,selected?:string[]){
    return this.tx(()=>({project:this.context(projectId),...timingReport(this.db,this.scope,projectId,selected)}));
  }
  context(projectId:string){
    const {id,target,binarySha256,epoch,revision}=this.project(projectId);
    return {id,target,binarySha256,epoch,revision};
  }
  events(projectId:string,after:number,limit:number) {
    return this.tx(()=>{const project=this.project(projectId),rows=this.all('SELECT seq,revision,kind,data FROM ledger_events WHERE scope=? AND project=? AND seq>? ORDER BY seq LIMIT ?',
      project.id,integer(after,0,Number.MAX_SAFE_INTEGER),integer(limit,1,1000)+1);
      return {project:project.id,revision:project.revision,items:rows.slice(0,limit).map(r=>({...r,data:JSON.parse(String(r.data))})),
        nextAfter:rows.length>limit?Number(rows[limit-1]!.seq):null};});
  }
  /** One consistent read of a project checkpoint, as JSONL records. */
  export(projectId:string) {
    return this.tx(()=>{
      const project=this.project(projectId),records:unknown[]=[];
      const target=this.db.prepare('SELECT * FROM targets WHERE project_id=? AND id=?').get(this.scope,project.target);
      records.push({record:'project',schema:2,project,target:target?{...target}:null,generatedAt:this.clock(),accepted1to1:0});
      for(const [table,record] of [['functions','function'],['graph_nodes','node'],['graph_edges','edge'],['tasks','task']] as const)
        for(const row of this.all(`SELECT data FROM ledger_${table} WHERE scope=? AND project=? ORDER BY id`,project.id))records.push({record,value:JSON.parse(String(row.data))});
      for(const row of this.all('SELECT seq,revision,kind,data FROM ledger_events WHERE scope=? AND project=? ORDER BY seq',project.id))
        records.push({record:'event',...row,data:JSON.parse(String(row.data))});
      records.push({record:'end',revision:project.revision,recordsBeforeEnd:records.length,complete:true,
        scope:'This project workflow snapshot only; discovery/graph/1:1 remain incomplete. Attachments are hub blob references, not payload copies.'});
      return {project:project.id,revision:project.revision,records};
    });
  }
  graph(projectId:string,after:string,limit:number,kind:'nodes'|'edges') {
    return this.tx(()=>{const project=this.project(projectId),table=kind==='nodes'?'ledger_graph_nodes':'ledger_graph_edges';
      const rows=this.all(`SELECT id,data FROM ${table} WHERE scope=? AND project=? AND id>? ORDER BY id LIMIT ?`,project.id,after,integer(limit,1,1000)+1);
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
      for(const row of this.all('SELECT stage,count(*) n FROM ledger_functions WHERE scope=? AND project=? GROUP BY stage',project.id))
        counts[row.stage as keyof typeof counts]=Number(row.n);
      const count=(table:string)=>Number(this.get(`SELECT count(*) n FROM ledger_${table} WHERE scope=? AND project=?`,project.id)!.n);
      return {project,counts,trackedFunctions:Object.values(counts).reduce((a,b)=>a+b,0),accepted1to1:0,
        functions:this.all('SELECT data FROM ledger_functions WHERE scope=? AND project=? ORDER BY rva LIMIT ?',project.id,integer(limit,1,1000)).map(row=>{const fn=JSON.parse(String(row.data));return {...fn,reviewState:reviewState(fn)};}),
        tasks:this.all('SELECT data FROM ledger_tasks WHERE scope=? AND project=? ORDER BY rowid DESC LIMIT 100',project.id).map(row=>JSON.parse(String(row.data))),
        events:this.all('SELECT seq,revision,kind,data FROM ledger_events WHERE scope=? AND project=? ORDER BY seq DESC LIMIT 50',project.id).map(row=>({...row,data:JSON.parse(String(row.data))})),
        graph:{nodes:this.all('SELECT data FROM ledger_graph_nodes WHERE scope=? AND project=? ORDER BY id LIMIT 200',project.id).map(r=>JSON.parse(String(r.data))),
          edges:this.all('SELECT data FROM ledger_graph_edges WHERE scope=? AND project=? ORDER BY id LIMIT 200',project.id).map(r=>JSON.parse(String(r.data))),
          nodeCount:count('graph_nodes'),edgeCount:count('graph_edges'),complete:false},
        generatedAt:this.clock(),functionLimit:limit,limits:['Inventory completeness is not established.','Universal 1:1 certification is unavailable; no function is accepted.','Displayed function/task/event slices are bounded.']};
    });
  }
  functions(projectId:string,after:number,limit:number) {
    return this.tx(()=>{const project=this.project(projectId),rows=this.all('SELECT data FROM ledger_functions WHERE scope=? AND project=? AND rva>? ORDER BY rva LIMIT ?',
      project.id,integer(after,-1,0xffffffff),integer(limit,1,1000)+1).map(row=>JSON.parse(String(row.data)) as WorkFunction);
      const more=rows.length>limit,items=rows.slice(0,limit).map(fn=>({...fn,reviewState:reviewState(fn)}));return {project:project.id,revision:project.revision,items,
        nextAfterRva:more?items.at(-1)?.rva:null,consistency:'This page only; revision is explicit. This is not a frozen whole-project export.'};});
  }
}
