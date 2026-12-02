import test from 'node:test';import assert from 'node:assert/strict';
import {mkdtemp,rm,readFile,readdir,stat} from 'node:fs/promises';import {tmpdir} from 'node:os';import {join,dirname} from 'node:path';import {randomUUID} from 'node:crypto';import {execFile} from 'node:child_process';import {promisify} from 'node:util';import {DatabaseSync} from 'node:sqlite';
import {CliError} from '@eyeauras/cli-factory';import {AuditStore,auditCommand,auditEvent,auditLimits} from '../src/activity-audit.js';
const exec=promisify(execFile),budget=256*1024;
async function fixture(t:test.TestContext){const root=await mkdtemp(join(tmpdir(),'audit-gc-'));assert.equal(dirname(root),tmpdir());t.after(()=>rm(root,{recursive:true,force:true}));return root;}
function payload(){return {session:'s_'+randomUUID(),target:'t_'+'a'.repeat(32),context:'c_'+randomUUID(),request:'q_'+randomUUID(),traceId:randomUUID(),callerHash:'b'.repeat(64),resourceHash:'c'.repeat(64),error:new CliError('PRIVATE_NEVER_LOGGED',{code:'coordinator.transport',result:{transport:{phase:'body',method:'POST',port:19000,causeCodes:['ECONNRESET','UND_ERR_SOCKET','EPIPE','ETIMEDOUT']}}})};}
const command='ghidra '+ 'a'.repeat(140);
test('automatic count GC is hysteretic, records its own work once and shares its policy',async t=>{
 const root=await fixture(t),store=new AuditStore(join(root,'audit'),{events:20,days:30,databaseBytes:budget});for(let n=0;n<120;n++)store.append(randomUUID(),'targets list','command.started');
 const status=store.status() as any,page=store.list({limit:200}),runs=status.maintenance.runs;assert.ok(runs>0&&runs<30);assert.ok(page.count<=20);assert.equal(Number(page.newestSequence),120+runs);assert.equal(page.count+page.prunedEvents,Number(page.newestSequence));
 const gc=store.list({event:'audit.gc'}).items;assert.ok(gc.length);assert.ok(gc.every(x=>x.automatic===true&&x.gcTrigger==='event-limit'&&x.outcome==='success'&&Number(x.removedEvents)>0));
 const other=new AuditStore(store.directory);other.append(randomUUID(),'targets list','command.started');const shared=other.status() as any;assert.equal(shared.retention.events,20);assert.equal(shared.retention.databaseBytes,budget);assert.equal(shared.maintenance.sharedByProfile,true);assert.ok(shared.count<=20);
});
test('the actual SQLite file plateaus under byte pressure even with repeated dense events',async t=>{
 const root=await fixture(t),store=new AuditStore(join(root,'audit'),{events:2000,days:30,databaseBytes:budget});let max=0;
 for(let n=0;n<450;n++){store.append(randomUUID(),command,'transport.failed',payload());const bytes=(await stat(store.path)).size;max=Math.max(max,bytes);assert.ok(bytes<=budget,'Committed database exceeded its byte budget: '+bytes);}
 const status=store.status() as any;assert.ok(status.count<450);assert.ok(status.maintenance.runs>1);assert.equal(status.maintenance.autoVacuum,1);assert.equal(status.maintenance.journalMode,'delete');assert.ok(store.list({event:'audit.gc'}).items.some(x=>x.gcTrigger==='byte-limit'));assert.deepEqual(await readdir(store.directory),['activity.sqlite']);
 assert.doesNotMatch(JSON.stringify(store.list({limit:1000})),/PRIVATE_NEVER_LOGGED/);t.diagnostic(JSON.stringify({eventsAppended:450,gcRuns:status.maintenance.runs,maxFileBytes:max,limitBytes:budget,finalBytes:status.bytes}));
});
test('expired events and a no-op periodic sweep are audited without a self-triggered loop',async t=>{
 const root=await fixture(t),store=new AuditStore(join(root,'audit'));store.append(randomUUID(),'targets list','command.started');let db=new DatabaseSync(store.path);db.prepare('UPDATE events SET at_ms=0').run();db.prepare("UPDATE metadata SET value='0' WHERE key='lastSweepMs'").run();db.close();
 store.append(randomUUID(),'targets list','command.started');const swept=store.list(),gc=swept.items.find(x=>x.event==='audit.gc')!;assert.equal(gc.expiredEvents,1);assert.equal(gc.removedEvents,1);assert.equal(gc.eventsAfter,2);assert.equal(gc.gcTrigger,'periodic');
 const runs=(store.status() as any).maintenance.runs;for(let n=0;n<25;n++)store.append(randomUUID(),'targets list','command.started');assert.equal((store.status() as any).maintenance.runs,runs);
 db=new DatabaseSync(store.path);db.prepare("UPDATE metadata SET value='0' WHERE key='lastSweepMs'").run();db.close();store.append(randomUUID(),'targets list','command.started');assert.equal((store.status() as any).maintenance.runs,runs+1);assert.equal(store.list({event:'audit.gc'}).items[0]!.removedEvents,0);
});
test('parallel instances share one bounded file and atomically account for every GC event',async t=>{
 const root=await fixture(t),directory=join(root,'shared'),seed=new AuditStore(directory,{events:2000,days:30,databaseBytes:budget});seed.append(randomUUID(),'targets list','command.started');
 const module=new URL('../src/activity-audit.js',import.meta.url).href;const source=`import {AuditStore} from ${JSON.stringify(module)};import{randomUUID}from'node:crypto';const store=new AuditStore(process.argv[1],undefined,{admissionMs:60000});for(let n=0;n<Number(process.argv[2]??80);n++)store.append(randomUUID(),'${command}','transport.failed',{session:'s_'+randomUUID(),target:'t_'+'a'.repeat(32),context:'c_'+randomUUID(),request:'q_'+randomUUID(),traceId:randomUUID(),callerHash:'b'.repeat(64),resourceHash:'c'.repeat(64)});`;
 const trigger=new DatabaseSync(seed.path);trigger.prepare("UPDATE metadata SET value='0' WHERE key='lastSweepMs'").run();trigger.close();await Promise.all(Array.from({length:4},()=>exec(process.execPath,['--input-type=module','-e',source,directory,'1'])));assert.equal((seed.status() as any).maintenance.runs,1);
 await Promise.all(Array.from({length:4},()=>exec(process.execPath,['--input-type=module','-e',source,directory,'80'])));
 const page=seed.list({limit:1000}),status=seed.status() as any;assert.equal(Number(page.newestSequence),325+status.maintenance.runs);assert.equal(page.count+page.prunedEvents,Number(page.newestSequence));assert.equal(new Set(page.items.map(x=>x.sequence)).size,page.count);assert.ok(status.bytes<=budget);assert.equal(status.retention.databaseBytes,budget);assert.deepEqual(await readdir(directory),['activity.sqlite']);assert.ok(status.maintenance.runs>0);
});
test('writer admission follows the order of live waiters and ignores abandoned markers',async t=>{
 const root=await fixture(t),directory=join(root,'order'),store=new AuditStore(directory,undefined,{admissionMs:400});store.append(randomUUID(),'targets list','command.started');
 const {writeFile:write,readdir:list}=await import('node:fs/promises');
 // An older waiter of a live process keeps priority until this writer's own deadline.
 const marker=(start:number,deadline:number,pid:number,tag:string)=>'.writer-'+String(start).padStart(13,'0')+'-'+String(deadline).padStart(13,'0')+'-'+pid+'-'+tag.repeat(16);
 const older=marker(Date.now()-50,Date.now()+10000,process.pid,'0');await write(join(directory,older),'');
 let started=performance.now();store.append(randomUUID(),'targets list','command.started');assert.ok(performance.now()-started>=350,'A younger writer jumped an older live waiter');
 assert.deepEqual((await list(directory)).sort(),['activity.sqlite',older].sort());
 // Markers of dead processes and markers older than any admission wait never block and are removed.
 // A marker past its own deadline is abandoned even when its PID is alive (for example, reused).
 const dead=marker(Date.now()-50,Date.now()+120000,2147483646,'1'),abandoned=marker(Date.now()-5000,Date.now()-2000,process.pid,'2');
 await rm(join(directory,older));await write(join(directory,dead),'');await write(join(directory,abandoned),'');
 // The dead marker's own deadline lies beyond the bound, so only a working liveness check admits in time.
 // A long admission window makes "blocked" unmistakable: honouring either marker would wait a minute, so the bound
 // below is far above any scheduling delay of a loaded machine and the check never depends on its speed.
 const patient=new AuditStore(directory,undefined,{admissionMs:60000});
 started=performance.now();patient.append(randomUUID(),'targets list','command.started');assert.ok(performance.now()-started<30000,'A dead or abandoned marker blocked admission');
 assert.deepEqual(await list(directory),['activity.sqlite']);assert.equal(store.list().count,3);
});
test('v1 history is upgraded transactionally and compacted without changing store identity',async t=>{
 const root=await fixture(t),store=new AuditStore(join(root,'legacy'));for(let n=0;n<300;n++)store.append(randomUUID(),command,'transport.failed',payload());const oldId=store.list().storeId,oldBytes=(await stat(store.path)).size;assert.ok(oldBytes>budget);
 let db=new DatabaseSync(store.path);db.exec("DROP TRIGGER audit_writer_v2; ALTER TABLE events DROP COLUMN writer_version; PRAGMA user_version=1; DELETE FROM metadata WHERE key IN ('retentionEvents','retentionDays','retentionBytes','lastSweepMs','gcRuns','lastGcRemoved');");db.close();
 const beforeRead=await readFile(store.path),newStore=new AuditStore(store.directory,{events:2000,days:30,databaseBytes:budget});assert.equal((newStore.status() as any).maintenance.schemaVersion,1);assert.deepEqual(await readFile(store.path),beforeRead);
 newStore.append(randomUUID(),'targets list','command.started');const status=newStore.status() as any;assert.equal(status.storeId,oldId);assert.equal(status.maintenance.schemaVersion,2);assert.ok(status.bytes<=budget);assert.ok(status.bytes<oldBytes);assert.ok(newStore.list({event:'audit.gc'}).items.length);assert.ok(newStore.list().items.some(x=>x.event==='transport.failed'));
});
test('GC deletion, metadata and its report roll back together when COMMIT fails',async t=>{
 const root=await fixture(t),store=new AuditStore(join(root,'rollback'),{events:6,days:30});for(let n=0;n<6;n++)store.append(randomUUID(),'targets list','command.started');const before=await readFile(store.path),execOriginal=DatabaseSync.prototype.exec;
 t.mock.method(DatabaseSync.prototype,'exec',function(this:DatabaseSync,sql:string){if(sql==='COMMIT')throw Error('injected commit failure');return execOriginal.call(this,sql);});assert.throws(()=>store.append(randomUUID(),'targets list','command.started'));t.mock.restoreAll();assert.deepEqual(await readFile(store.path),before);assert.equal(store.list().count,6);assert.equal((store.status() as any).maintenance.runs,0);assert.equal(store.list({event:'audit.gc'}).items.length,0);
 store.append(randomUUID(),'targets list','command.started');assert.equal((store.status() as any).maintenance.runs,1);assert.ok(store.list({event:'audit.gc'}).items.length);
});
test('a failed audit write disables retries only for that command and never changes its outcome',async t=>{
 const root=await fixture(t),store=new AuditStore(join(root,'failure')),original=store.append.bind(store);let attempts=0,warnings=0;const value={done:true};t.mock.method(store,'append',(...args:Parameters<AuditStore['append']>)=>{attempts++;if(attempts>1)throw Object.assign(Error('PRIVATE_FAILURE'),{code:'EBUSY'});return original(...args);});
 assert.equal(await auditCommand(store,'targets list',{},async()=>{for(let n=0;n<40;n++)auditEvent('gc.retained',{reason:'referenced'});return value;},()=>warnings++),value);assert.equal(attempts,2);assert.equal(warnings,1);t.mock.restoreAll();await auditCommand(store,'targets list',{},async()=>value);assert.equal(store.list().count,3);assert.equal(store.status().unfinished.length,1);
});
test('corrupt shared policy and foreign journal modes are preserved and refused for writes',async t=>{
 const root=await fixture(t),store=new AuditStore(join(root,'bad-policy'));store.append(randomUUID(),'targets list','command.started');let db=new DatabaseSync(store.path);db.prepare("UPDATE metadata SET value=? WHERE key='retentionBytes'").run(String(auditLimits.databaseBytes+1));db.close();let before=await readFile(store.path);assert.throws(()=>store.append(randomUUID(),'targets list','command.started'));assert.deepEqual(await readFile(store.path),before);
 const wal=new AuditStore(join(root,'wal'));wal.append(randomUUID(),'targets list','command.started');db=new DatabaseSync(wal.path);db.exec('PRAGMA journal_mode=WAL');db.close();before=await readFile(wal.path);assert.throws(()=>wal.append(randomUUID(),'targets list','command.started'));assert.deepEqual(await readFile(wal.path),before);
});

test('a pre-admitted legacy writer is fenced by the schema upgrade before it can insert or collect',async t=>{
 const root=await fixture(t),store=new AuditStore(join(root,'rolling'));store.append(randomUUID(),'targets list','command.started');let db=new DatabaseSync(store.path);db.exec("DROP TRIGGER audit_writer_v2; ALTER TABLE events DROP COLUMN writer_version; PRAGMA user_version=1; DELETE FROM metadata WHERE key IN ('retentionEvents','retentionDays','retentionBytes','lastSweepMs','gcRuns','lastGcRemoved');");db.close();
 const old=new DatabaseSync(store.path),legacy=old.prepare('INSERT INTO events(at_ms,operation_id,event,command,session,target,request,caller_hash,outcome,data) VALUES(?,?,?,?,?,?,?,?,?,?)');assert.equal(old.prepare('PRAGMA user_version').get()!.user_version,1);store.append(randomUUID(),'targets list','command.started');const before=await readFile(store.path);old.exec('BEGIN IMMEDIATE');assert.throws(()=>legacy.run(Date.now(),randomUUID(),'command.started','targets list',null,null,null,null,null,'{}'),/Incompatible audit writer/);old.exec('ROLLBACK');old.close();assert.deepEqual(await readFile(store.path),before);assert.equal((store.status() as any).maintenance.schemaVersion,2);
});

test('only unacquired SQLite BUSY locks retry; a successful action and its events execute once',async t=>{
 const root=await fixture(t),store=new AuditStore(join(root,'busy-retry'));store.append(randomUUID(),'targets list','command.started');const original=DatabaseSync.prototype.exec;let begins=0,actions=0;
 t.mock.method(DatabaseSync.prototype,'exec',function(this:DatabaseSync,sql:string){if(sql==='BEGIN IMMEDIATE'&&++begins<=2)throw Object.assign(Error('synthetic busy'),{code:'ERR_SQLITE_ERROR',errcode:5});return original.call(this,sql);});
 assert.equal(await auditCommand(store,'targets list',{},async()=>{actions++;return 7;}),7);t.mock.restoreAll();assert.equal(actions,1);assert.equal(begins,4);assert.equal(store.list().count,3);assert.equal(store.list().items.filter(x=>x.event==='command.succeeded').length,1);
});
test('COMMIT BUSY and non-BUSY admission errors are never replayed',async t=>{
 const root=await fixture(t);for(const phase of ['commit','io'] as const){const store=new AuditStore(join(root,phase));store.append(randomUUID(),'targets list','command.started');const before=await readFile(store.path),original=DatabaseSync.prototype.exec;let begins=0,commits=0,actions=0,warnings=0;
  t.mock.method(DatabaseSync.prototype,'exec',function(this:DatabaseSync,sql:string){if(sql==='BEGIN IMMEDIATE'){begins++;if(phase==='io')throw Object.assign(Error('synthetic IO'),{code:'ERR_SQLITE_ERROR',errcode:10});}if(sql==='COMMIT'){commits++;if(phase==='commit')throw Object.assign(Error('synthetic COMMIT busy'),{code:'ERR_SQLITE_ERROR',errcode:5});}return original.call(this,sql);});
  assert.equal(await auditCommand(store,'targets list',{},async()=>{actions++;return 9;},()=>warnings++),9);t.mock.restoreAll();assert.equal(actions,1);assert.equal(warnings,1);assert.equal(begins,1);assert.equal(commits,phase==='commit'?1:0);assert.deepEqual(await readFile(store.path),before);
 }
});
