import type {DatabaseSync} from 'node:sqlite';
import {readdirSync,unlinkSync,writeFileSync} from 'node:fs';
import {join} from 'node:path';
import {randomBytes} from 'node:crypto';
import {CliError} from '@eyeauras/cli-factory';

export const auditLimits={events:20000,days:30,eventBytes:4096,databaseBytes:16*1024*1024,sweepIntervalMs:5*60000};
export interface AuditPolicy {events:number;days:number;databaseBytes:number}
export interface RetentionState {policy:AuditPolicy;lastSweepMs:number;runs:number;lastRemoved:number}
export function auditUnavailable():never{throw new CliError('Audit history is unavailable or incompatible; preserve its files. No history was reset.',{code:'audit.unavailable'});}
export function auditPolicy(input:{events:number;days:number;databaseBytes?:number}):AuditPolicy{
 const policy={events:input.events,days:input.days,databaseBytes:input.databaseBytes??auditLimits.databaseBytes};
 if(!Number.isSafeInteger(policy.events)||policy.events<4||policy.events>auditLimits.events||!Number.isSafeInteger(policy.days)||policy.days<1||policy.days>auditLimits.days||!Number.isSafeInteger(policy.databaseBytes)||policy.databaseBytes<256*1024||policy.databaseBytes>auditLimits.databaseBytes)auditUnavailable();
 return policy;
}
const keys=['retentionEvents','retentionDays','retentionBytes','lastSweepMs','gcRuns','lastGcRemoved'];
function set(db:DatabaseSync,key:string,value:number){if(!Number.isSafeInteger(value)||value<0)auditUnavailable();db.prepare('INSERT OR REPLACE INTO metadata(key,value) VALUES(?,?)').run(key,String(value));}
/** Called only in the owned schema initialization/upgrade transaction. Never overwrite unknown metadata. */
export function initializeRetention(db:DatabaseSync,policy:AuditPolicy,now:number){
 for(const key of keys)if(db.prepare('SELECT value FROM metadata WHERE key=?').get(key))auditUnavailable();
 db.exec("ALTER TABLE events ADD COLUMN writer_version INTEGER NOT NULL DEFAULT 1; CREATE TRIGGER audit_writer_v2 BEFORE INSERT ON events WHEN NEW.writer_version IS NOT 2 BEGIN SELECT RAISE(ABORT,'Incompatible audit writer'); END;");
 for(const [key,value]of Object.entries({retentionEvents:policy.events,retentionDays:policy.days,retentionBytes:policy.databaseBytes,lastSweepMs:now,gcRuns:0,lastGcRemoved:0}))set(db,key,value);
 db.exec('PRAGMA user_version=2');
}
export function retentionState(db:DatabaseSync):RetentionState{
 if(!db.prepare("SELECT name FROM sqlite_master WHERE type='trigger' AND name='audit_writer_v2'").get())auditUnavailable();
 const rows=db.prepare("SELECT key,value FROM metadata WHERE key IN ('retentionEvents','retentionDays','retentionBytes','lastSweepMs','gcRuns','lastGcRemoved')").all(),values:Record<string,number>={};
 for(const row of rows){if(typeof row.key!=='string'||typeof row.value!=='string'||!/^\d+$/.test(row.value)||!Number.isSafeInteger(Number(row.value)))auditUnavailable();values[row.key]=Number(row.value);}
 if(keys.some(key=>values[key]===undefined))auditUnavailable();
 return {policy:auditPolicy({events:values.retentionEvents!,days:values.retentionDays!,databaseBytes:values.retentionBytes!}),lastSweepMs:values.lastSweepMs!,runs:values.gcRuns!,lastRemoved:values.lastGcRemoved!};
}
export function auditStorageMode(db:DatabaseSync){return {autoVacuum:Number(db.prepare('PRAGMA auto_vacuum').get()?.auto_vacuum),journalMode:String(db.prepare('PRAGMA journal_mode').get()?.journal_mode)};}
export function requireAuditStorageMode(db:DatabaseSync){const mode=auditStorageMode(db);if(mode.autoVacuum!==1||mode.journalMode!=='delete')auditUnavailable();}
const writerWait=new Int32Array(new SharedArrayBuffer(4));
const pause=(ms:number)=>{if(ms>0)Atomics.wait(writerWait,0,0,ms);};
const waiterName=/^\.writer-(\d{13})-(\d{13})-(\d+)-([a-f0-9]{16})$/;
/** Older waiters of live processes, oldest first; stale or foreign entries never block admission. */
function olderWaiters(directory:string,own:string,now:number){
 let names:string[];try{names=readdirSync(directory);}catch{return [];}
 return names.filter(name=>{
  const match=waiterName.exec(name);if(!match||name>=own)return false;
  const deadline=Number(match[2]),pid=Number(match[3]);
  // A waiter gives up at its own admission deadline; a marker past it (or of a dead process) is abandoned,
  // so even a reused PID can hold others back no longer than that waiter's own wait.
  if(now>deadline+1000||!live(pid)){try{unlinkSync(join(directory,name));}catch{/* Another writer removed it. */}return false;}
  return true;
 });
}
function live(pid:number){try{process.kill(pid,0);return true;}catch(error){return (error as NodeJS.ErrnoException).code==='EPERM';}}
export const auditAdmissionMs=3000;
/**
 * Fair writer admission across processes. SQLite has no queue: a continuously re-entering writer can win every
 * free interval and starve others past the deadline. Each writer registers an ordered waiter marker, only the
 * oldest live waiter contends for the lock, and the marker is removed as soon as the lock is held.
 * Retry only a definitely unacquired auxiliary DB lock, never INSERT, COMMIT or a tool action.
 */
export function acquireAuditWriter(db:DatabaseSync,directory:string,admissionMs=auditAdmissionMs){
 const started=Date.now(),deadline=performance.now()+admissionMs;let attempt=0;
 const own='.writer-'+String(started).padStart(13,'0')+'-'+String(started+admissionMs).padStart(13,'0')+'-'+process.pid+'-'+randomBytes(8).toString('hex'),marker=join(directory,own);
 let registered=false;try{writeFileSync(marker,'',{flag:'wx',mode:0o600});registered=true;}catch{/* Without a marker this writer contends unordered, as before. */}
 try{
  for(;;){
   if(registered&&olderWaiters(directory,own,Date.now()).length&&performance.now()<deadline){pause(Math.min(2,deadline-performance.now()));continue;}
   const remaining=deadline-performance.now();db.exec('PRAGMA busy_timeout='+Math.max(0,Math.min(50,Math.ceil(remaining))));
   try{db.exec('BEGIN IMMEDIATE');return;}catch(error){
    let busy=false;try{const e=error as {code?:unknown;errcode?:unknown};busy=e?.code==='ERR_SQLITE_ERROR'&&typeof e.errcode==='number'&&Number.isSafeInteger(e.errcode)&&e.errcode>0&&[5,6].includes(e.errcode&255);}catch{}
    if(!busy||performance.now()>=deadline)throw error;
    // SQLite's long busy-handler backoff can repeatedly miss short free intervals; restart it with bounded jitter.
    pause(Math.max(0,Math.min(5+(process.pid+attempt++*13)%21,deadline-performance.now())));
   }
  }
 }finally{
  if(registered)try{unlinkSync(marker);}catch{/* Removed by a peer as abandoned. */}
  // The admitted writer's commit waits for readers as long as its admission did.
  db.exec('PRAGMA busy_timeout='+Math.max(3000,Math.ceil(admissionMs)));
 }
}
export function liveAuditBytes(db:DatabaseSync){return (Number(db.prepare('PRAGMA page_count').get()?.page_count)-Number(db.prepare('PRAGMA freelist_count').get()?.freelist_count))*Number(db.prepare('PRAGMA page_size').get()?.page_size);}
function count(db:DatabaseSync){return Number(db.prepare('SELECT count(*) count FROM events').get()!.count);}
/** The caller holds BEGIN IMMEDIATE. Summary insertion is direct, never another append/GC call. */
export function collectAudit(db:DatabaseSync,now:number,incoming:number,pruned:number,state:RetentionState,summary:(data:Record<string,unknown>)=>void){
 const policy=state.policy,eventsBefore=count(db),liveBytesBefore=liveAuditBytes(db),periodic=now<state.lastSweepMs||now-state.lastSweepMs>=auditLimits.sweepIntervalMs;
 const reserve=128*1024,eventPressure=eventsBefore>policy.events||periodic&&eventsBefore+1>policy.events,bytePressure=liveBytesBefore>policy.databaseBytes||periodic&&liveBytesBefore+reserve>policy.databaseBytes;
 if(!periodic&&!eventPressure&&!bytePressure)return;
 const expiredEvents=Number(db.prepare('DELETE FROM events WHERE at_ms<? AND seq<>?').run(now-policy.days*86400000,incoming).changes);let removed=expiredEvents;
 const targetEvents=Math.max(2,Math.floor(policy.events*0.8));
 const drop=(n:number)=>Number(db.prepare('DELETE FROM events WHERE seq IN (SELECT seq FROM events WHERE seq<>? ORDER BY seq LIMIT ?)').run(incoming,n).changes);
 if(eventPressure)removed+=drop(Math.max(0,count(db)-(targetEvents-1))); // reserve the GC record itself
 const trimBytes=bytePressure||liveAuditBytes(db)+reserve>policy.databaseBytes;
 if(trimBytes){
  const targetBytes=Math.min(Math.floor(policy.databaseBytes*0.75),policy.databaseBytes-reserve);
  while(liveAuditBytes(db)>targetBytes){const changed=drop(Math.max(1,Math.ceil(count(db)*0.1)));if(!changed)auditUnavailable();removed+=changed;}
 }
 // Account for the maintenance event even if the original pressure was only age.
 if(count(db)+1>policy.events)removed+=drop(Math.max(0,count(db)-(targetEvents-1)));
 const eventsAfter=count(db)+1,liveBytesAfterPrune=liveAuditBytes(db);
 set(db,'prunedEvents',pruned+removed);set(db,'lastSweepMs',now);set(db,'gcRuns',state.runs+1);set(db,'lastGcRemoved',removed);
 summary({automatic:true,state:'complete',outcome:'success',gcTrigger:eventPressure&&trimBytes?'multiple':eventPressure?'event-limit':trimBytes?'byte-limit':'periodic',removedEvents:removed,expiredEvents,eventsBefore,eventsAfter,liveBytesBefore,liveBytesAfterPrune});
 if(count(db)>policy.events||liveAuditBytes(db)>policy.databaseBytes)auditUnavailable();
}
