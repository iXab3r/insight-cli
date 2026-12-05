import test from 'node:test';import assert from 'node:assert/strict';
import {mkdtemp,rm,stat,mkdir} from 'node:fs/promises';import {tmpdir} from 'node:os';import {join,dirname} from 'node:path';import {randomUUID} from 'node:crypto';import {DatabaseSync} from 'node:sqlite';
import {CliError} from '@eyeauras/cli-factory';import {AuditStore,auditCommand} from '../src/activity-audit.js';
const budget=256*1024;
async function fixture(t:test.TestContext){
 const root=await mkdtemp(join(tmpdir(),'audit-gc-'));assert.equal(dirname(root),tmpdir());const stores:AuditStore[]=[];
 t.after(async()=>{for(const store of stores)store.close();await rm(root,{recursive:true,force:true});});
 return {root,open:(directory:string,limits?:{events:number;days:number;databaseBytes?:number})=>{const store=new AuditStore(join(root,directory),limits);stores.push(store);return store;}};
}
function payload(){return {session:'s_'+randomUUID(),target:'t_'+'a'.repeat(32),context:'c_'+randomUUID(),request:'q_'+randomUUID(),traceId:randomUUID(),callerHash:'b'.repeat(64),resourceHash:'c'.repeat(64),error:new CliError('PRIVATE_NEVER_LOGGED',{code:'coordinator.transport',result:{transport:{phase:'body',method:'POST',port:19000,causeCodes:['ECONNRESET','UND_ERR_SOCKET','EPIPE','ETIMEDOUT']}}})};}
const command='ghidra '+'a'.repeat(140);
function sweepDue(store:AuditStore,patch?:(db:DatabaseSync)=>void){const db=new DatabaseSync(store.path);try{db.prepare("UPDATE metadata SET value='0' WHERE key='lastSweepMs'").run();patch?.(db);}finally{db.close();}}
test('retention runs once when a store opens and only when a sweep is due',async t=>{
 const {open}=await fixture(t),writer=open('audit',{events:20,days:30,databaseBytes:budget});
 for(let n=0;n<120;n++)writer.append(randomUUID(),'targets list','command.succeeded');
 assert.equal(writer.list({limit:200}).count,120,'No retention runs while a store stays open');writer.close();
 const fresh=open('audit',{events:20,days:30,databaseBytes:budget});assert.equal(fresh.list({limit:200}).count,120,'A sweep is not due right after creation');fresh.close();
 sweepDue(writer);
 const swept=open('audit',{events:20,days:30,databaseBytes:budget}),page=swept.list({limit:200}),status=swept.status() as any;
 assert.ok(page.count<=20);assert.equal(page.count+page.prunedEvents,Number(page.newestSequence));assert.equal(status.maintenance.runs,1);assert.equal(status.maintenance.journalMode,'wal');
 const gc=swept.list({event:'audit.gc'}).items;assert.equal(gc.length,1);assert.equal(gc[0]!.gcTrigger,'event-limit');assert.equal(gc[0]!.automatic,true);assert.ok(Number(gc[0]!.removedEvents)>=100);
 swept.close();assert.equal((open('audit',{events:20,days:30,databaseBytes:budget}).status() as any).maintenance.runs,1,'The next open is not due again');
});
test('expired events are removed by a due sweep; an empty sweep records only its counters',async t=>{
 const {open}=await fixture(t),store=open('expiry');store.append(randomUUID(),'targets list','command.succeeded');store.close();
 sweepDue(store,db=>db.prepare('UPDATE events SET at_ms=0').run());
 const swept=open('expiry'),gc=swept.list().items.find(x=>x.event==='audit.gc')!;assert.equal(gc.expiredEvents,1);assert.equal(gc.removedEvents,1);assert.equal(swept.list().count,1);swept.close();
 sweepDue(store);const empty=open('expiry'),status=empty.status() as any;assert.equal(status.maintenance.runs,2);assert.equal(status.maintenance.lastRemoved,0);assert.equal(empty.list({event:'audit.gc'}).items.length,1);
});
test('a due sweep brings dense history back under its byte budget',async t=>{
 const {open}=await fixture(t),store=open('bytes',{events:2000,days:30,databaseBytes:budget});
 for(let n=0;n<450;n++)store.append(randomUUID(),command,'command.failed',payload());store.close();
 sweepDue(store);const swept=open('bytes',{events:2000,days:30,databaseBytes:budget}),status=swept.status() as any;
 assert.ok(status.count<450);assert.ok(swept.list({event:'audit.gc'}).items.some(x=>x.gcTrigger==='byte-limit'));
 const db=new DatabaseSync(store.path);try{const live=(Number(db.prepare('PRAGMA page_count').get()!.page_count)-Number(db.prepare('PRAGMA freelist_count').get()!.freelist_count))*Number(db.prepare('PRAGMA page_size').get()!.page_size);assert.ok(live<=budget,String(live));}finally{db.close();}
 assert.doesNotMatch(JSON.stringify(swept.list({limit:1000})),/PRIVATE_NEVER_LOGGED/);
});
test('a history written by the previous audit format stays readable and writable',async t=>{
 const {root,open}=await fixture(t),directory=join(root,'legacy');await mkdir(directory);
 const db=new DatabaseSync(join(directory,'activity.sqlite'));
 db.exec(`CREATE TABLE metadata(key TEXT PRIMARY KEY,value TEXT NOT NULL);
  CREATE TABLE events(seq INTEGER PRIMARY KEY AUTOINCREMENT,at_ms INTEGER NOT NULL,operation_id TEXT NOT NULL,event TEXT NOT NULL,command TEXT NOT NULL,session TEXT,target TEXT,request TEXT,caller_hash TEXT,outcome TEXT,data TEXT NOT NULL CHECK(length(data)<=4096),writer_version INTEGER NOT NULL DEFAULT 1);
  CREATE TRIGGER audit_writer_v2 BEFORE INSERT ON events WHEN NEW.writer_version IS NOT 2 BEGIN SELECT RAISE(ABORT,'Incompatible audit writer'); END;
  INSERT INTO metadata VALUES('storeId','${randomUUID()}'),('prunedEvents','3'),('lastSweepMs','${Date.now()}'); PRAGMA user_version=2;`);
 const operation=randomUUID();db.prepare('INSERT INTO events(at_ms,operation_id,event,command,data,writer_version) VALUES(?,?,?,?,?,2)').run(Date.now(),operation,'command.started','targets list',JSON.stringify({schema:1,operationId:operation,command:'targets list',event:'command.started',at:new Date().toISOString(),pid:1}));db.close();
 const store=open('legacy');store.append(randomUUID(),'targets list','command.succeeded');
 const page=store.list(),status=store.status() as any;assert.equal(page.count,2);assert.equal(page.prunedEvents,3);assert.equal(status.maintenance.schemaVersion,3);assert.equal(status.unfinished.length,1);
});
test('a failed audit write warns once and never changes the command outcome',async t=>{
 const {open}=await fixture(t),store=open('failure');let warnings=0,effects=0;const value={done:true};
 t.mock.method(store,'append',()=>{throw Object.assign(Error('PRIVATE_FAILURE'),{code:'EBUSY'});});
 assert.equal(await auditCommand(store,'targets list',{},async()=>{effects++;return value;},()=>warnings++),value);assert.equal(effects,1);assert.equal(warnings,1);
 await assert.rejects(auditCommand(store,'targets list',{},async()=>{throw new CliError('original',{code:'tool.failed'});},()=>warnings++),/original/);assert.equal(warnings,2);
 t.mock.restoreAll();await auditCommand(store,'targets list',{},async()=>value);assert.equal(store.list().count,1);
 assert.ok((await stat(store.path)).size>0);
});
