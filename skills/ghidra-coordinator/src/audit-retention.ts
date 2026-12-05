import type {DatabaseSync} from 'node:sqlite';
import {randomUUID} from 'node:crypto';
import {CliError} from '@eyeauras/cli-factory';

export const auditLimits={events:20000,days:30,eventBytes:4096,databaseBytes:16*1024*1024,sweepIntervalMs:5*60000};
export interface AuditPolicy {events:number;days:number;databaseBytes:number}
export function auditUnavailable():never{throw new CliError('Audit history is unavailable or incompatible; preserve its files. No history was reset.',{code:'audit.unavailable'});}
export function auditPolicy(input:{events:number;days:number;databaseBytes?:number}):AuditPolicy{
 const policy={events:input.events,days:input.days,databaseBytes:input.databaseBytes??auditLimits.databaseBytes};
 if(!Number.isSafeInteger(policy.events)||policy.events<4||policy.events>auditLimits.events||!Number.isSafeInteger(policy.days)||policy.days<1||policy.days>auditLimits.days||!Number.isSafeInteger(policy.databaseBytes)||policy.databaseBytes<256*1024||policy.databaseBytes>auditLimits.databaseBytes)auditUnavailable();
 return policy;
}
export function liveAuditBytes(db:DatabaseSync){return (Number(db.prepare('PRAGMA page_count').get()?.page_count)-Number(db.prepare('PRAGMA freelist_count').get()?.freelist_count))*Number(db.prepare('PRAGMA page_size').get()?.page_size);}
export function metadataNumber(db:DatabaseSync,key:string){const value=Number(db.prepare('SELECT value FROM metadata WHERE key=?').get(key)?.value);return Number.isSafeInteger(value)?value:0;}
function set(db:DatabaseSync,key:string,value:number){db.prepare('INSERT OR REPLACE INTO metadata(key,value) VALUES(?,?)').run(key,String(value));}
/**
 * Retention runs once when a store is opened, and only when a sweep is due: it removes expired events, then the
 * oldest ones above the event or byte budget, and records one `audit.gc` summary when it removed anything.
 */
export function collectAudit(db:DatabaseSync,policy:AuditPolicy,now:number){
 const last=metadataNumber(db,'lastSweepMs');
 if(now>=last&&now-last<auditLimits.sweepIntervalMs)return;
 db.exec('BEGIN IMMEDIATE');
 try{
  const count=()=>Number(db.prepare('SELECT count(*) count FROM events').get()!.count);
  const drop=(n:number)=>Number(db.prepare('DELETE FROM events WHERE seq IN (SELECT seq FROM events ORDER BY seq LIMIT ?)').run(n).changes);
  const eventsBefore=count(),liveBytesBefore=liveAuditBytes(db);
  const expiredEvents=Number(db.prepare('DELETE FROM events WHERE at_ms<?').run(now-policy.days*86400000).changes);let removed=expiredEvents;
  const target=Math.max(2,Math.floor(policy.events*0.8));
  if(count()>=policy.events)removed+=drop(count()-(target-1));
  const targetBytes=Math.floor(policy.databaseBytes*0.75);
  for(let n=0;n<32&&liveAuditBytes(db)>targetBytes;n++){const changed=drop(Math.max(1,Math.ceil(count()*0.1)));if(!changed)break;removed+=changed;}
  set(db,'prunedEvents',metadataNumber(db,'prunedEvents')+removed);set(db,'lastSweepMs',now);set(db,'gcRuns',metadataNumber(db,'gcRuns')+1);set(db,'lastGcRemoved',removed);
  if(removed){
   const data={schema:1,operationId:randomUUID(),command:'audit',event:'audit.gc',at:new Date(now).toISOString(),automatic:true,state:'complete',outcome:'success',
    gcTrigger:eventsBefore>=policy.events?'event-limit':liveBytesBefore>targetBytes?'byte-limit':'periodic',removedEvents:removed,expiredEvents,eventsBefore,eventsAfter:count()+1,liveBytesBefore,liveBytesAfterPrune:liveAuditBytes(db),pid:process.pid};
   db.prepare('INSERT INTO events(at_ms,operation_id,event,command,outcome,data) VALUES(?,?,?,?,?,?)').run(now,data.operationId,data.event,data.command,'success',JSON.stringify(data));
  }
  db.exec('COMMIT');
 }catch(error){db.exec('ROLLBACK');throw error;}
}
