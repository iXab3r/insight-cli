import test from 'node:test';import assert from 'node:assert/strict';
import {mkdtemp,rm,mkdir,readFile,writeFile} from 'node:fs/promises';import {tmpdir} from 'node:os';import {join,dirname} from 'node:path';import {randomUUID} from 'node:crypto';import {execFile} from 'node:child_process';import {promisify} from 'node:util';
import {createCliFixture} from '@eyeauras/cli-factory/testing';import {CliError} from '@eyeauras/cli-factory';
import {AuditStore,auditCommand} from '../src/activity-audit.js';import {createInsightCli} from '../src/cli.js';
import {mergeAudit} from '../src/merge-audit.js';
const exec=promisify(execFile);
async function fixture(t:test.TestContext){const root=await mkdtemp(join(tmpdir(),'audit-feature-'));assert.equal(dirname(root),tmpdir());const stores:AuditStore[]=[];const track=(store:AuditStore)=>{stores.push(store);return store;};t.after(async()=>{for(const store of stores)store.close();await rm(root,{recursive:true,force:true});});return {root,store:track(new AuditStore(join(root,'audit'))),track};}
test('merge progress is readable before completion and retains only diagnostic fields after failure',async t=>{
 const {store}=await fixture(t),session='s_abcdef123456',target='t_'+'b'.repeat(32);
 let release!:()=>void;
 const held=new Promise<void>(resolve=>{release=resolve;});
 const merge=auditCommand(store,'ghidra merge',{session,target},async()=>{
   const log=mergeAudit.getStore()!;
   log('queued');
   log('waiting');
   await held;
   log('retrySummary',{durationMs:430,busyRetries:2});
   log('nativeFailure',{exception:'java.io.IOException',javaSite:'db.buffers.LocalBufferFile#copyFile:1037',message:'PRIVATE_TEST_INPUT'});
   throw Object.assign(new Error('PRIVATE_TEST_INPUT'),{code:'native.failed'});
 });
 try{
   const [waiting]=store.list({session,target}).items;
   assert.equal(waiting?.event,'merge.waiting');
   assert.equal(store.status().unfinished[0]?.operationId,waiting?.operationId);
 }finally{release();}
 await assert.rejects(merge,/PRIVATE_TEST_INPUT/);
 store.close();
 const events=store.list({session,target}).items;
 assert.deepEqual(events[0]?.failure,{code:'native.failed'});
 assert.equal(events[1]?.javaSite,'db.buffers.LocalBufferFile#copyFile:1037');
 assert.equal(events[2]?.busyRetries,2);
 assert.doesNotMatch(JSON.stringify(events),/PRIVATE_TEST_INPUT/);
 assert.deepEqual(store.status().unfinished,[]);
});
test('audit records one row per ordinary command attempt without arguments, payloads, paths or exception text',async t=>{
 const {root,store}=await fixture(t),secret='PRIVATE_AUDIT_CANARY',session='s_'+randomUUID(),target='t_'+'a'.repeat(32),value={session,target,state:'ready',private:secret,path:root};
 assert.equal(await auditCommand(store,'ghidra open',{session:'new',target,requestId:secret},async()=>value),value);
 const page=store.list();assert.deepEqual(page.items.map(x=>x.event),['command.succeeded']);assert.equal(typeof page.items[0]!.durationMs,'number');assert.equal(page.items[0]!.session,session);
 assert.doesNotMatch(JSON.stringify(page),new RegExp(secret+'|'+root.replace(/[.*+?^${}()|[\]\\]/g,'\\$&')));assert.equal(store.list({session}).items.length,1);assert.equal(store.list({request:secret}).items.length,1);assert.equal(store.status().unfinished.length,0);
 await assert.rejects(auditCommand(store,'ghidra open',{},async()=>{throw new CliError(secret,{code:'coordinator.transport'});}),new RegExp(secret));
 const failed=store.list({failures:true}).items;assert.equal(failed.length,1);assert.equal(failed[0]!.event,'command.failed');assert.doesNotMatch(JSON.stringify(failed),new RegExp(secret));
});
test('exports are bounded, contain correlation metadata and never overwrite an existing file',async t=>{
 const f=await createCliFixture(t,{applicationId:'insight-cli'}),app=f.createApplication(runtime=>createInsightCli({runtime}));await f.json(app,['targets','list']);await f.json(app,['targets','list']);
 const output=join(f.root,'audit-export.json');assert.notEqual((await f.run(app,['audit','export','--output',output,'--json'])).exitCode,0);await f.profileStore.setPermissions('default',['ReadOnly','Update']);const value=await f.json(app,['audit','export','--output',output,'--limit','1']) as any;assert.equal(value.events,1);assert.equal(value.hasMore,true);const bytes=await readFile(output);const exported=JSON.parse(bytes.toString());assert.equal(exported.exportSchema,1);assert.equal(exported.items.length,1);assert.ok(exported.nextBefore);assert.equal(Object.hasOwn(exported,'path'),false);
 assert.notEqual((await f.run(app,['audit','export','--output',output,'--json'])).exitCode,0);assert.deepEqual(await readFile(output),bytes);
});
test('an unavailable audit warns once per command without changing successful CLI outcomes or private input',async t=>{
 const f=await createCliFixture(t,{applicationId:'insight-cli'}),app=f.createApplication(runtime=>createInsightCli({runtime}));const initial=await f.json(app,['audit','status']) as any;const directory=dirname(initial.path);await mkdir(dirname(directory),{recursive:true});await writeFile(directory,'foreign file');
 const value=await f.run(app,['targets','list','--json']);assert.equal(value.exitCode,0);assert.equal((value.stderr.match(/Insight audit unavailable/g)??[]).length,1);assert.equal(await readFile(directory,'utf8'),'foreign file');
 assert.notEqual((await f.json(app,['audit','status']) as any).lastWriteFailure,null);
});
test('concurrent fresh processes append complete independent attempts without lost records',async t=>{
 const {store}=await fixture(t),module=new URL('../src/activity-audit.js',import.meta.url).href;
 const source=`import {AuditStore,auditCommand} from ${JSON.stringify(module)};const store=new AuditStore(process.argv[1]);for(let n=0;n<8;n++)await auditCommand(store,'targets list',{},async()=>n,code=>process.stderr.write('AUDIT_WRITE_FAILED:'+code));store.close();`;
 const writers=await Promise.all(Array.from({length:4},()=>exec(process.execPath,['--input-type=module','-e',source,store.directory])));assert.ok(writers.every(x=>!x.stderr.includes('AUDIT_WRITE_FAILED')),JSON.stringify(writers.map(x=>x.stderr)));
 const page=store.list({limit:200});assert.equal(page.items.length,32);assert.equal(new Set(page.items.map(x=>x.sequence)).size,32);assert.equal(new Set(page.items.map(x=>x.operationId)).size,32);
});
test('corrupt history is preserved and refused, never silently reset',async t=>{
 const {store}=await fixture(t);await mkdir(store.directory);await writeFile(store.path,'PRIVATE_CORRUPT_BYTES');assert.throws(()=>store.list(),/preserve/);assert.throws(()=>store.append(randomUUID(),'targets list','command.succeeded'));assert.equal(await readFile(store.path,'utf8'),'PRIVATE_CORRUPT_BYTES');
});
test('caller-chosen q/a UUIDs are hashed even when a command result echoes requestId',async t=>{
 const {store}=await fixture(t);for(const prefix of ['q_','a_']){const caller=prefix+randomUUID();await auditCommand(store,'targets list',{requestId:caller},async()=>({requestId:caller,request:caller}));const page=store.list({request:caller});assert.equal(page.items.length,1);assert.ok(page.items.every(x=>typeof x.callerHash==='string'));assert.ok(page.items.every(x=>x.request===undefined));assert.equal(JSON.stringify(page).includes(caller),false);}
});
test('a failed command records its code and transport diagnostic, never its message',async t=>{
 const {store}=await fixture(t),failure=new CliError('PRIVATE_MESSAGE',{code:'coordinator.transport',result:{transport:{phase:'fetch',method:'GET',port:19000,causeCodes:['ECONNRESET']}}});await assert.rejects(auditCommand(store,'ghidra open',{},async()=>{throw failure;}));
 const page=store.list();assert.doesNotMatch(JSON.stringify(page),/PRIVATE/);assert.deepEqual((page.items[0]!.failure as any).transport.causeCodes,['ECONNRESET']);
});

test('open records analysis and merge progress under one operation while it is running',async t=>{
 const {store}=await fixture(t);
 await auditCommand(store,'ghidra open',{},async()=>{
   const log=mergeAudit.getStore()!;
   log('initialAnalysis',{session:'s_abcdef123456',target:'t_'+'b'.repeat(32)});
   log('analyzing');
   assert.equal(store.status().unfinished[0]?.command,'ghidra open');
   log('saved');log('preparing');log('checkin');log('nativeFailure');
   const events=store.list().items;
   assert.equal(new Set(events.map(e=>e.operationId)).size,1);
   assert.deepEqual(events.map(e=>e.event).reverse(),['analysis.analyzing','analysis.saved','merge.preparing','merge.checkin','merge.nativeFailure']);
 });
});
