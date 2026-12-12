import {randomUUID,createHash} from 'node:crypto';
import {DatabaseSync} from 'node:sqlite';
import {mkdirSync,statSync,existsSync} from 'node:fs';
import {join} from 'node:path';
import {performance} from 'node:perf_hooks';
import {CliError} from '@eyeauras/cli-factory';
import {diagnosticFailure} from './diagnostic-error.js';
import {mergeAudit,progressCommands,progressEvent,type MergeAudit} from './merge-audit.js';

import {auditLimits,auditPolicy,auditUnavailable,collectAudit,metadataNumber,type AuditPolicy} from './audit-retention.js';
export {auditLimits} from './audit-retention.js';
const applicationId=0x49534155;
const uuid=/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/i;
const categories=new Set(['native-checkouts','duplicate-exports','temporary-caches','detached-projects','unreferenced-snapshots']);
const reasons=new Set(['live-or-uncertain','ownership-unproved','referenced','private-work','capture-unproved','link-or-special','removal-failed','other','repository-rebind','unsaved-changes','previous-publication','file-in-use']);
const resourceTypes=new Set(['snapshot','native-view','project','export','cache','other']);
const states=new Set(['accepted','running','applied','failed','unknown','ready','opening','stopped','needs_recovery','planned','complete','analyzed']);
const fsCodes=new Set(['EACCES','EPERM','ENOSPC','EROFS','EIO','ENOENT','EMFILE','ENFILE','EBUSY','ERR_SQLITE_ERROR','ERR_INVALID_STATE']);
function field(value:unknown,key:string):unknown{try{return value&&typeof value==='object'?(value as Record<string,unknown>)[key]:undefined;}catch{return undefined;}}
export function auditHash(value:string){return createHash('sha256').update(value).digest('hex');}
export function auditErrorCode(error:unknown){const code=field(error,'code');return typeof code==='string'&&(fsCodes.has(code)||/^native\.(busy|not_found|modified|invalid|unavailable|failed|remote)$/.test(code))?code:'unavailable';}
function correlation(raw:unknown){
 const out:Record<string,string>={};
 for(const [key,re]of Object.entries({session:/^s_(?:[a-f0-9]{12}|[a-f0-9-]{36})$/i,target:/^t_[a-f0-9]{32}$/i,context:/^c_[a-f0-9-]{36}$/i,request:/^[qa]_[a-f0-9-]{36}$/i,traceId:uuid,gcId:uuid})){
  const value=field(raw,key);if(typeof value==='string'&&re.test(value))out[key]=value;
 }
 return out;
}
// Request provenance comes from committed ledger notifications, never caller/result shape.
function commandCorrelation(raw:unknown){const out=correlation(raw);delete out.request;return out;}
function details(raw:unknown){
 const out:Record<string,unknown>={...correlation(raw)};
 for(const key of ['callerHash','resourceHash']){const value=field(raw,key);if(typeof value==='string'&&/^[a-f0-9]{64}$/.test(value))out[key]=value;}
 for(const key of ['bytes','items','retainedCount','durationMs','pid','removedEvents','expiredEvents','eventsBefore','eventsAfter','liveBytesBefore','liveBytesAfterPrune']){const value=field(raw,key);if(typeof value==='number'&&Number.isFinite(value)&&value>=0&&value<=Number.MAX_SAFE_INTEGER)out[key]=value;}
 for(const key of ['version','baseVersion','latestVersion','busyRetries','conflicts','blocks','nativeAtMs','nativePid','javaThreadId']){
  const n=field(raw,key);if(typeof n==='number'&&Number.isSafeInteger(n)&&n>=0)out[key]=n;
 }
 const part=field(raw,'part');if(part==='programBlocks'||part==='changeData')out.part=part;
 for(const key of ['resolver','exception','causeClass']){const name=field(raw,key);if(typeof name==='string'&&/^(?:(?:ghidra|java|javax|db)\.[\w.$]+|InsightWc(?:Ops|Merge)\$\w+)$/.test(name))out[key]=name;}
 const site=field(raw,'javaSite');if(typeof site==='string'&&/^(?:(?:ghidra|java|javax|db)\.[\w.$]+|InsightWc\w+(?:\$\w+)*)#[\w$<>]+:-?\d+$/.test(site))out.javaSite=site;
 const state=field(raw,'state'),reason=field(raw,'reason'),category=field(raw,'category'),dryRun=field(raw,'dryRun'),outcome=field(raw,'outcome');
 if(typeof state==='string'&&(states.has(state)||state==='published'||state==='unchanged'))out.state=state;
 if(typeof reason==='string'&&reasons.has(reason))out.reason=reason;
 if(typeof category==='string'&&categories.has(category))out.category=category;
 if(typeof dryRun==='boolean')out.dryRun=dryRun;
 if(outcome==='success'||outcome==='failure')out.outcome=outcome;
 const artifact=field(raw,'artifact'),resourceType=field(raw,'resourceType');if(typeof artifact==='string'&&/^(snapshot|native):[a-f0-9]{64}$/.test(artifact))out.artifact=artifact;
 if(typeof resourceType==='string'&&resourceTypes.has(resourceType))out.resourceType=resourceType;
 const automatic=field(raw,'automatic'),gcTrigger=field(raw,'gcTrigger');if(typeof automatic==='boolean')out.automatic=automatic;if(typeof gcTrigger==='string'&&['periodic','event-limit','byte-limit','multiple'].includes(gcTrigger))out.gcTrigger=gcTrigger;
 const error=field(raw,'error');if(error!==undefined)out.failure=diagnosticFailure(error)??{code:auditErrorCode(error)};
 return out;
}
/** A stored event as append() wrote it. */
function readRecord(row:Record<string,unknown>):AuditRecord{
 return {...JSON.parse(String(row.data)),sequence:Number(row.seq)};
}
function unavailable():never{return auditUnavailable();}
export interface AuditRecord extends Record<string,unknown>{schema:1;sequence:number;operationId:string;command:string;event:string;at:string}
interface AuditSnapshot {storeId:string|null;count:number;oldestSequence:number|null;newestSequence:number|null;prunedEvents:number}
export interface AuditPage extends AuditSnapshot {schema:1;items:AuditRecord[];hasMore:boolean;nextBefore:number|null}
export interface AuditFilter {limit?:number;before?:number;operationId?:string;command?:string;session?:string;target?:string;request?:string;traceId?:string;event?:string;since?:number;until?:number;failures?:boolean}
const schema=`
 CREATE TABLE IF NOT EXISTS metadata(key TEXT PRIMARY KEY,value TEXT NOT NULL);
 CREATE TABLE IF NOT EXISTS events(seq INTEGER PRIMARY KEY AUTOINCREMENT,at_ms INTEGER NOT NULL,operation_id TEXT NOT NULL,event TEXT NOT NULL,command TEXT NOT NULL,session TEXT,target TEXT,request TEXT,caller_hash TEXT,outcome TEXT,data TEXT NOT NULL CHECK(length(data)<=4096));
 CREATE INDEX IF NOT EXISTS events_operation ON events(operation_id,seq);
 CREATE INDEX IF NOT EXISTS events_session ON events(session,operation_id);
 CREATE INDEX IF NOT EXISTS events_target ON events(target,operation_id);
 CREATE INDEX IF NOT EXISTS events_request ON events(request,caller_hash);
 CREATE INDEX IF NOT EXISTS events_at ON events(at_ms);
 DROP TRIGGER IF EXISTS audit_writer_v2;`;
/**
 * Independent operational history, never recovery authority. No argument/result serialization.
 * One connection serves the owner's lifetime: the schema is created and retention runs once, when it opens.
 */
export class AuditStore {
 readonly path:string;
 private readonly policy:AuditPolicy;
 private db:DatabaseSync|undefined;
 constructor(readonly directory:string,limits:{events:number;days:number;databaseBytes?:number}=auditLimits){
  this.path=join(directory,'activity.sqlite');this.policy=auditPolicy(limits);
 }
 private open():DatabaseSync{
  if(this.db)return this.db;
  mkdirSync(this.directory,{recursive:true,mode:0o700});
  const db=new DatabaseSync(this.path);
  try{
   db.exec('PRAGMA busy_timeout=5000; PRAGMA synchronous=NORMAL;');
   // WAL is a property of the file. Switching to it does not wait for other connections, so processes that create the
   // store at the same moment retry while another one holds it; an existing store is already WAL.
   for(let attempt=0;String(db.prepare('PRAGMA journal_mode').get()?.journal_mode)!=='wal';attempt++){
    try{db.exec('PRAGMA journal_mode=WAL');}
    catch(error){if(attempt>=400||(error as {errcode?:number}).errcode!==5)throw error;Atomics.wait(new Int32Array(new SharedArrayBuffer(4)),0,0,25);}
   }
   db.exec('BEGIN IMMEDIATE');
   try{
    db.exec(schema);
    const now=Date.now();
    for(const [key,value] of Object.entries({storeId:randomUUID(),prunedEvents:'0',lastSweepMs:String(now),gcRuns:'0',lastGcRemoved:'0'}))db.prepare('INSERT OR IGNORE INTO metadata VALUES(?,?)').run(key,value);
    if(Number(db.prepare('PRAGMA user_version').get()?.user_version)!==3)db.exec(`PRAGMA application_id=${applicationId}; PRAGMA user_version=3;`);
    db.exec('COMMIT');
   }catch(error){db.exec('ROLLBACK');throw error;}
   collectAudit(db,this.policy,Date.now());
  }catch(error){db.close();throw error;}
  return this.db=db;
 }
 /** Readers do not create history: without a file there is nothing to read. */
 private reader():DatabaseSync|undefined{return this.db??(existsSync(this.path)?this.open():undefined);}
 close(){this.db?.close();this.db=undefined;}
 append(operationId:string,command:string,event:string,raw:unknown={},scope:unknown={}){
  const at=Date.now(),data:Record<string,unknown>={schema:1,operationId,command,event,at:new Date(at).toISOString(),...details(scope),...details(raw),pid:process.pid},text=JSON.stringify(data);
  const value=(key:string)=>typeof data[key]==='string'?data[key] as string:null;
  this.open().prepare('INSERT INTO events(at_ms,operation_id,event,command,session,target,request,caller_hash,outcome,data) VALUES(?,?,?,?,?,?,?,?,?,?)').run(at,operationId,event,command,value('session'),value('target'),value('request'),value('callerHash'),value('outcome'),text);
 }
 private snapshot(db:DatabaseSync):AuditSnapshot{
  const range=db.prepare('SELECT count(*) count,min(seq) oldestSequence,max(seq) newestSequence FROM events').get()!,storeId=db.prepare("SELECT value FROM metadata WHERE key='storeId'").get()?.value;
  return {storeId:typeof storeId==='string'?storeId:null,prunedEvents:metadataNumber(db,'prunedEvents'),count:Number(range.count),oldestSequence:range.oldestSequence===null?null:Number(range.oldestSequence),newestSequence:range.newestSequence===null?null:Number(range.newestSequence)};
 }
 list(filter:AuditFilter={}):AuditPage{
  const limit=filter.limit??50;if(!Number.isSafeInteger(limit)||limit<1||limit>10000)throw new CliError('Audit limit must be 1–10000.',{code:'audit.invalid'});
  try{
   const db=this.reader();if(!db)return {schema:1,storeId:null,count:0,oldestSequence:null,newestSequence:null,prunedEvents:0,items:[] as AuditRecord[],hasMore:false,nextBefore:null};
   db.exec('BEGIN');
   try{
    const snapshot=this.snapshot(db),clauses:string[]=[],values:(string|number)[]=[];
    const add=(sql:string,value:string|number|undefined)=>{if(value!==undefined){clauses.push(sql);values.push(value);}};
    add('seq<?',filter.before);add('operation_id=?',filter.operationId);add('command=?',filter.command);add('event=?',filter.event);add('at_ms>=?',filter.since);add('at_ms<=?',filter.until);
    for(const key of ['session','target'] as const)add(`operation_id IN (SELECT operation_id FROM events WHERE ${key}=?)`,filter[key]);
    if(filter.request!==undefined){clauses.push('operation_id IN (SELECT operation_id FROM events WHERE request=? OR caller_hash=?)');values.push(filter.request,auditHash(filter.request));}
    add("operation_id IN (SELECT operation_id FROM events WHERE json_extract(data,'$.traceId')=?)",filter.traceId);
    if(filter.failures)clauses.push("outcome='failure'");
    const rows=db.prepare(`SELECT seq,operation_id,event,command,data FROM events ${clauses.length?'WHERE '+clauses.join(' AND '):''} ORDER BY seq DESC LIMIT ?`).all(...values,limit+1),hasMore=rows.length>limit;
    const items=rows.slice(0,limit).map(row=>readRecord(row));
    return {schema:1,...snapshot,items,hasMore,nextBefore:hasMore?items.at(-1)!.sequence:null};
   }finally{db.exec('COMMIT');}
  }catch{return unavailable();}
 }
 status(){
  const retention={...auditLimits,...this.policy},meaning='No terminal record retained; this does not prove an operation is still running.';
  try{
   const db=this.reader();if(!db)return {initialized:false,storeId:null,count:0,oldestSequence:null,newestSequence:null,prunedEvents:0,retention,maintenance:{schemaVersion:3,runs:0,lastSweepMs:0,lastRemoved:0,sharedByProfile:true},unfinished:[],unfinishedMeaning:meaning};
   db.exec('BEGIN');
   try{
    // Merge admission, analysis starts and legacy command start records identify attempts awaiting their outcome.
    const unfinished=db.prepare("SELECT s.seq,s.operation_id,s.command,s.event,s.data FROM events s WHERE s.event IN ('command.started','merge.queued','analysis.analyzing') AND NOT EXISTS(SELECT 1 FROM events e WHERE e.operation_id=s.operation_id AND e.event IN ('command.succeeded','command.failed')) ORDER BY seq DESC LIMIT 20").all().map(row=>{const record=readRecord(row);return {operationId:record.operationId,command:record.command,startedAtMs:Date.parse(record.at),pid:record.pid};});
    return {initialized:true,...this.snapshot(db),bytes:statSync(this.path).size,retention,
     maintenance:{schemaVersion:Number(db.prepare('PRAGMA user_version').get()?.user_version),runs:metadataNumber(db,'gcRuns'),lastSweepMs:metadataNumber(db,'lastSweepMs'),lastRemoved:metadataNumber(db,'lastGcRemoved'),sharedByProfile:true,journalMode:String(db.prepare('PRAGMA journal_mode').get()?.journal_mode)},
     unfinished,unfinishedMeaning:meaning};
   }finally{db.exec('COMMIT');}
  }catch{return unavailable();}
 }
}
/** Commands record their terminal outcome. Merge also records progress while native work is running. */
export async function auditCommand<T>(store:AuditStore,command:string,options:unknown,action:()=>Promise<T>,warn:(code:string)=>void=()=>{}):Promise<T>{
 const operationId=randomUUID(),started=performance.now(),scope=commandCorrelation(options),request=field(options,'requestId');
 if(typeof request==='string'&&request.length<=4096)scope.callerHash=auditHash(request);
 const record=(event:string,raw:Record<string,unknown>)=>{try{store.append(operationId,command,event,raw,scope);}catch(error){try{warn(auditErrorCode(error));}catch{}}};
 const merging=command==='ghidra merge'||command==='ghidra open';
 let stage=command;
 const progress:MergeAudit=(phase,data={})=>{
   if(command==='ghidra open'&&phase==='initialAnalysis'){
     Object.assign(scope,commandCorrelation(data));stage='ghidra analysis run';
   }
   if(command==='ghidra open'&&phase==='preparing')stage='ghidra merge';
   const event=progressEvent(stage,phase);if(event)record(event,data);
 };
 try{const value=await (progressCommands.has(command)?mergeAudit.run(progress,action):action());Object.assign(scope,commandCorrelation(value));record('command.succeeded',{durationMs:performance.now()-started,outcome:'success',state:field(value,'state'),...(merging?{version:field(value,'version')}:{}),bytes:field(value,'bytes'),retainedCount:field(value,'retainedCount')});return value;}
 catch(error){Object.assign(scope,commandCorrelation(field(error,'result')));record('command.failed',{durationMs:performance.now()-started,outcome:'failure',error});throw error;}
}
