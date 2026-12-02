import {AsyncLocalStorage} from 'node:async_hooks';
import {randomUUID,createHash} from 'node:crypto';
import {DatabaseSync} from 'node:sqlite';
import {mkdirSync,lstatSync,chmodSync} from 'node:fs';
import {join} from 'node:path';
import {performance} from 'node:perf_hooks';
import {CliError} from '@eyeauras/cli-factory';
import {diagnosticFailure} from './diagnostic-error.js';

import {auditLimits,auditPolicy,auditUnavailable,initializeRetention,retentionState,auditStorageMode,requireAuditStorageMode,collectAudit,acquireAuditWriter,auditAdmissionMs,type AuditPolicy} from './audit-retention.js';
export {auditLimits} from './audit-retention.js';
const applicationId=0x49534155;
const uuid=/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/i;
const kinds=new Set(['audit.gc','command.started','command.succeeded','command.failed','transport.failed','request.state','gc.started','gc.finished','gc.failed','gc.category','gc.retained','gc.remove.started','gc.remove.succeeded','gc.remove.failed','gc.remove.planned','gc.release.started','gc.release.succeeded','gc.release.failed']);
const categories=new Set(['native-checkouts','duplicate-exports','temporary-caches','detached-projects','unreferenced-snapshots']);
const reasons=new Set(['live-or-uncertain','ownership-unproved','referenced','private-work','capture-unproved','link-or-special','removal-failed','other']);
const resourceTypes=new Set(['snapshot','native-view','project','export','cache','other']);
const states=new Set(['accepted','running','applied','failed','unknown','ready','opening','stopped','needs_recovery','planned','complete']);
const fsCodes=new Set(['EACCES','EPERM','ENOSPC','EROFS','EIO','ENOENT','EMFILE','ENFILE','EBUSY','ERR_SQLITE_ERROR','ERR_INVALID_STATE']);
function field(value:unknown,key:string):unknown{try{return value&&typeof value==='object'?(value as Record<string,unknown>)[key]:undefined;}catch{return undefined;}}
export function auditHash(value:string){return createHash('sha256').update(value).digest('hex');}
export function auditErrorCode(error:unknown){const code=field(error,'code');return typeof code==='string'&&fsCodes.has(code)?code:'unavailable';}
function correlation(raw:unknown){
 const out:Record<string,string>={};
 for(const [key,re]of Object.entries({session:/^s_[a-f0-9-]{36}$/i,target:/^t_[a-f0-9]{32}$/i,context:/^c_[a-f0-9-]{36}$/i,request:/^[qa]_[a-f0-9-]{36}$/i,traceId:uuid,gcId:uuid})){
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
 const state=field(raw,'state'),reason=field(raw,'reason'),category=field(raw,'category'),dryRun=field(raw,'dryRun'),outcome=field(raw,'outcome');
 if(typeof state==='string'&&states.has(state))out.state=state;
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
function readRecord(row:Record<string,unknown>):AuditRecord{
 const text=String(row.data);if(Buffer.byteLength(text)>auditLimits.eventBytes)unavailable();
 const raw=JSON.parse(text),operationId=field(raw,'operationId'),command=field(raw,'command'),event=field(raw,'event'),at=field(raw,'at'),sequence=Number(row.seq);
 if(field(raw,'schema')!==1||typeof operationId!=='string'||!uuid.test(operationId)||operationId!==row.operation_id||typeof command!=='string'||!/^[a-z0-9][a-z0-9 -]{0,159}$/.test(command)||command!==row.command||typeof event!=='string'||!kinds.has(event)||event!==row.event||typeof at!=='string'||!/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$/.test(at)||!Number.isSafeInteger(sequence)||sequence<1)unavailable();
 const result:AuditRecord={schema:1,sequence,operationId,command,event,at,...details(raw)},failure=field(raw,'failure');
 if(failure!==undefined){const code=field(failure,'code');
  result.failure=typeof code==='string'?(diagnosticFailure(new CliError('Recorded failure',{code,result:{transport:field(failure,'transport')}}))??{code:fsCodes.has(code)?code:'unavailable'}):{code:'unavailable'};
 }
 return result;
}
function unavailable():never{return auditUnavailable();}
function stat(path:string){try{return lstatSync(path);}catch(error){if(field(error,'code')==='ENOENT')return;throw error;}}
export interface AuditRecord extends Record<string,unknown>{schema:1;sequence:number;operationId:string;command:string;event:string;at:string}
interface AuditSnapshot {storeId:string|null;count:number;oldestSequence:number|null;newestSequence:number|null;prunedEvents:number}
export interface AuditPage extends AuditSnapshot {schema:1;items:AuditRecord[];hasMore:boolean;nextBefore:number|null}
export interface AuditFilter {limit?:number;before?:number;operationId?:string;command?:string;session?:string;target?:string;request?:string;traceId?:string;event?:string;since?:number;until?:number;failures?:boolean}
/** Independent operational history, never recovery authority. No argument/result serialization. */
export class AuditStore {
 readonly path:string;
 private readonly initialPolicy:AuditPolicy;
 private readonly admissionMs:number;
 /**
  * `admissionMs` bounds the wait of a write for the shared writer lock (default three seconds). Its opening reads
  * and its commit each wait for the database that long as well, and never less than three seconds; the waits add up.
  */
 constructor(readonly directory:string,limits:{events:number;days:number;databaseBytes?:number}=auditLimits,options:{admissionMs?:number}={}){
  this.path=join(directory,'activity.sqlite');this.initialPolicy=auditPolicy(limits);this.admissionMs=options.admissionMs??auditAdmissionMs;
  if(!Number.isSafeInteger(this.admissionMs)||this.admissionMs<1||this.admissionMs>60000)throw new Error('Invalid audit admission wait.');
 }
 private open(write:boolean):DatabaseSync|undefined{
  const existing=stat(this.directory);if(!existing&&!write)return;
  if(!existing)mkdirSync(this.directory,{recursive:true,mode:0o700});
  const dir=stat(this.directory),file=stat(this.path);if(!dir?.isDirectory()||dir.isSymbolicLink()||file&&(!file.isFile()||file.isSymbolicLink()||file.nlink!==1))unavailable();
  if(!file&&!write)return;
  let db:DatabaseSync|undefined;
  try{
   // A writer's reads before admission wait as long as its admission does: another writer's durable commit can
   // hold the database for longer than SQLite's short default under disk load.
   db=new DatabaseSync(this.path,{readOnly:!write});db.exec('PRAGMA busy_timeout='+(write?Math.max(3000,this.admissionMs):3000)+';');
   db.exec('BEGIN');
   const version=Number(db.prepare('PRAGMA user_version').get()?.user_version),app=Number(db.prepare('PRAGMA application_id').get()?.application_id),foreign=version===0&&app===0&&Boolean(db.prepare("SELECT name FROM sqlite_master WHERE type='table'").get());
   db.exec('END');if(foreign)unavailable();
   if(write&&version===0&&app===0){
    db.exec('PRAGMA auto_vacuum=FULL; PRAGMA synchronous=FULL; BEGIN IMMEDIATE;');
    const currentVersion=Number(db.prepare('PRAGMA user_version').get()?.user_version);
    if(currentVersion===0){
     if(db.prepare("SELECT name FROM sqlite_master WHERE type='table'").get())unavailable();
    db.exec(`
      CREATE TABLE IF NOT EXISTS metadata(key TEXT PRIMARY KEY,value TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS events(seq INTEGER PRIMARY KEY AUTOINCREMENT,at_ms INTEGER NOT NULL,operation_id TEXT NOT NULL,event TEXT NOT NULL,command TEXT NOT NULL,session TEXT,target TEXT,request TEXT,caller_hash TEXT,outcome TEXT,data TEXT NOT NULL CHECK(length(data)<=4096));
      CREATE INDEX IF NOT EXISTS events_operation ON events(operation_id,seq);
      CREATE INDEX IF NOT EXISTS events_session ON events(session,operation_id);
      CREATE INDEX IF NOT EXISTS events_target ON events(target,operation_id);
      CREATE INDEX IF NOT EXISTS events_request ON events(request,caller_hash);
      CREATE INDEX IF NOT EXISTS events_at ON events(at_ms);
      PRAGMA application_id=${applicationId}; PRAGMA user_version=1;`);
     db.prepare('INSERT OR IGNORE INTO metadata VALUES(?,?)').run('storeId',randomUUID());
     db.prepare('INSERT OR IGNORE INTO metadata VALUES(?,?)').run('prunedEvents','0');
     initializeRetention(db,this.initialPolicy,Date.now());
    }else if(![1,2].includes(currentVersion)||Number(db.prepare('PRAGMA application_id').get()?.application_id)!==applicationId)unavailable();
    db.exec('COMMIT');
   }else if(![1,2].includes(version)||app!==applicationId)unavailable();
   this.metadata(db);
   if(write){
    requireAuditStorageMode(db);
    if(Number(db.prepare('PRAGMA user_version').get()?.user_version)===2)retentionState(db);chmodSync(this.path,0o600);db.exec('PRAGMA synchronous=FULL;');
   }else if(Number(db.prepare('PRAGMA user_version').get()?.user_version)===2)retentionState(db);
   return db;
  }catch(error){db?.close();throw error;}
 }
 private insert(db:DatabaseSync,operationId:string,command:string,event:string,raw:unknown,scope:unknown,at:number){
  const data:Record<string,unknown>={schema:1,operationId,command,event,at:new Date(at).toISOString(),...details(scope),...details(raw),pid:process.pid},text=JSON.stringify(data);
  if(Buffer.byteLength(text)>auditLimits.eventBytes)throw new Error('Internal audit event exceeds its bound.');
  const value=(key:string)=>typeof data[key]==='string'?data[key] as string:null;
  return Number(db.prepare('INSERT INTO events(at_ms,operation_id,event,command,session,target,request,caller_hash,outcome,data,writer_version) VALUES(?,?,?,?,?,?,?,?,?,?,2)').run(at,operationId,event,command,value('session'),value('target'),value('request'),value('callerHash'),value('outcome'),text).lastInsertRowid);
 }
 append(operationId:string,command:string,event:string,raw:unknown={},scope:unknown={}){
  if(!uuid.test(operationId)||!kinds.has(event)||!/^[a-z0-9][a-z0-9 -]{0,159}$/.test(command))throw new Error('Invalid internal audit event.');
  const db=this.open(true)!;
  try{
   acquireAuditWriter(db,this.directory,this.admissionMs);const metadata=this.metadata(db),version=Number(db.prepare('PRAGMA user_version').get()?.user_version);requireAuditStorageMode(db);
   if(version===1)initializeRetention(db,this.initialPolicy,0);else if(version!==2)unavailable();
   const state=retentionState(db);
   const at=Date.now(),sequence=this.insert(db,operationId,command,event,raw,scope,at);
   collectAudit(db,at,sequence,metadata.prunedEvents,state,data=>this.insert(db,operationId,command,'audit.gc',data,scope,at));
   db.exec('COMMIT');
  }finally{db.close();}
 }
 private metadata(db:DatabaseSync){
  const storeId=db.prepare("SELECT value FROM metadata WHERE key='storeId'").get()?.value,rawPruned=db.prepare("SELECT value FROM metadata WHERE key='prunedEvents'").get()?.value;
  if(typeof storeId!=='string'||!uuid.test(storeId)||typeof rawPruned!=='string'||!/^\d+(?:\.0+)?$/.test(rawPruned)||!Number.isSafeInteger(Number(rawPruned)))unavailable();
  return {storeId,prunedEvents:Number(rawPruned)};
 }
 private snapshot(db:DatabaseSync):AuditSnapshot{
  const range=db.prepare('SELECT count(*) count,min(seq) oldestSequence,max(seq) newestSequence FROM events').get()!;
  return {...this.metadata(db),count:Number(range.count),oldestSequence:range.oldestSequence===null?null:Number(range.oldestSequence),newestSequence:range.newestSequence===null?null:Number(range.newestSequence)};
 }
 list(filter:AuditFilter={}):AuditPage{
  const limit=filter.limit??50;if(!Number.isSafeInteger(limit)||limit<1||limit>10000)throw new CliError('Audit limit must be 1–10000.',{code:'audit.invalid'});
  let db:DatabaseSync|undefined;
  try{
   db=this.open(false);if(!db)return {schema:1,storeId:null,count:0,oldestSequence:null,newestSequence:null,prunedEvents:0,items:[] as AuditRecord[],hasMore:false,nextBefore:null};
   db.exec('BEGIN');const snapshot=this.snapshot(db),clauses:string[]=[],values:(string|number)[]=[];
   const add=(sql:string,value:string|number|undefined)=>{if(value!==undefined){clauses.push(sql);values.push(value);}};
   add('seq<?',filter.before);add('operation_id=?',filter.operationId);add('command=?',filter.command);add('event=?',filter.event);add('at_ms>=?',filter.since);add('at_ms<=?',filter.until);
   for(const key of ['session','target'] as const)add(`operation_id IN (SELECT operation_id FROM events WHERE ${key}=?)`,filter[key]);
   if(filter.request!==undefined){clauses.push('operation_id IN (SELECT operation_id FROM events WHERE request=? OR caller_hash=?)');values.push(filter.request,auditHash(filter.request));}
   add("operation_id IN (SELECT operation_id FROM events WHERE json_extract(data,'$.traceId')=?)",filter.traceId);
   if(filter.failures)clauses.push("outcome='failure'");
   const rows=db.prepare(`SELECT seq,operation_id,event,command,data FROM events ${clauses.length?'WHERE '+clauses.join(' AND '):''} ORDER BY seq DESC LIMIT ?`).all(...values,limit+1),hasMore=rows.length>limit;
   const items=rows.slice(0,limit).map(row=>readRecord(row));db.exec('COMMIT');
   return {schema:1,...snapshot,items,hasMore,nextBefore:hasMore?items.at(-1)!.sequence:null};
  }catch{return unavailable();}finally{db?.close();}
 }
 status(){
  let db:DatabaseSync|undefined;
  try{
   db=this.open(false);if(!db)return {initialized:false,storeId:null,count:0,oldestSequence:null,newestSequence:null,prunedEvents:0,retention:{...auditLimits,...this.initialPolicy},maintenance:{schemaVersion:2,runs:0,lastSweepMs:0,lastRemoved:0,sharedByProfile:true},unfinished:[],unfinishedMeaning:'No terminal record retained; this does not prove an operation is still running.'};
   db.exec('BEGIN');const check=db.prepare('PRAGMA quick_check(1)').get();if(!check||Object.values(check)[0]!=='ok')unavailable();
   const unfinished=db.prepare("SELECT s.seq,s.operation_id,s.command,s.event,s.data FROM events s WHERE event='command.started' AND NOT EXISTS(SELECT 1 FROM events e WHERE e.operation_id=s.operation_id AND e.event IN ('command.succeeded','command.failed')) ORDER BY seq DESC LIMIT 20").all().map(row=>{const record=readRecord(row);return {operationId:record.operationId,command:record.command,startedAtMs:Date.parse(record.at),pid:record.pid};});
   const result={initialized:true,...this.snapshot(db),bytes:stat(this.path)?.size,retention:{...auditLimits,...(Number(db.prepare('PRAGMA user_version').get()?.user_version)===2?retentionState(db).policy:this.initialPolicy)},maintenance:{schemaVersion:Number(db.prepare('PRAGMA user_version').get()?.user_version),...(Number(db.prepare('PRAGMA user_version').get()?.user_version)===2?retentionState(db):{runs:0,lastSweepMs:0,lastRemoved:0}),sharedByProfile:true,...auditStorageMode(db)},unfinished,unfinishedMeaning:'No terminal record retained; this does not prove an operation is still running.'};db.exec('COMMIT');return result;
  }catch{return unavailable();}finally{db?.close();}
 }
}
interface Activity {store:AuditStore;operationId:string;command:string;scope:Record<string,string>;warn:(code:string)=>void;disabled:boolean}
const active=new AsyncLocalStorage<Activity>();
export function bindAudit(raw:unknown){const context=active.getStore();if(context)Object.assign(context.scope,correlation(raw));}
export function auditEvent(event:string,raw:unknown={}){
 const context=active.getStore();if(!context||context.disabled)return;
 try{context.store.append(context.operationId,context.command,event,raw,context.scope);}catch(error){context.disabled=true;try{context.warn(auditErrorCode(error));}catch{}}
}
export async function auditCommand<T>(store:AuditStore,command:string,options:unknown,action:()=>Promise<T>,warn:(code:string)=>void=()=>{}):Promise<T>{
 const operationId=randomUUID(),started=performance.now(),scope=commandCorrelation(options),request=field(options,'requestId');
 if(typeof request==='string'&&request.length<=4096)scope.callerHash=auditHash(request);
 return active.run({store,operationId,command,scope,warn,disabled:false},async()=>{
  auditEvent('command.started');
  try{const value=await action();Object.assign(scope,commandCorrelation(value));auditEvent('command.succeeded',{durationMs:performance.now()-started,outcome:'success',state:field(value,'state'),bytes:field(value,'bytes'),retainedCount:field(value,'retainedCount')});return value;}
  catch(error){Object.assign(scope,commandCorrelation(field(error,'result')));auditEvent('command.failed',{durationMs:performance.now()-started,outcome:'failure',error});throw error;}
 });
}
