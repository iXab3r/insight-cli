import test from 'node:test';import assert from 'node:assert/strict';
import {mkdtemp,rm,mkdir,readFile,writeFile,link,stat} from 'node:fs/promises';import {tmpdir} from 'node:os';import {join,dirname} from 'node:path';import {randomUUID} from 'node:crypto';import {execFile} from 'node:child_process';import {promisify} from 'node:util';
import {DatabaseSync} from 'node:sqlite';
import {createCliFixture} from '@eyeauras/cli-factory/testing';import {CliError} from '@eyeauras/cli-factory';
import {AuditStore,auditCommand,auditEvent} from '../src/activity-audit.js';import {createInsightCli} from '../src/cli.js';import {Workspace} from '../src/workspace.js';import {SessionBackend} from './fixtures/session-backend.js';import {HttpBridge} from '../src/transport.js';import {traceCommand} from '../src/internal-timing.js';
const exec=promisify(execFile);
async function fixture(t:test.TestContext){const root=await mkdtemp(join(tmpdir(),'audit-feature-'));assert.equal(dirname(root),tmpdir());const close:(()=>void)[]=[];t.after(async()=>{for(const action of close)action();await rm(root,{recursive:true,force:true});});return {root,store:new AuditStore(join(root,'audit')),track:<T extends {close():void}>(value:T)=>{close.push(()=>value.close());return value;}};}
test('audit records one command attempt without arguments, payloads, paths or exception text',async t=>{
 const {root,store}=await fixture(t),secret='PRIVATE_AUDIT_CANARY',session='s_'+randomUUID(),target='t_'+'a'.repeat(32),value={session,target,state:'ready',private:secret};
 assert.equal(await auditCommand(store,'ghidra open',{session:'new',target,requestId:secret},async()=>{auditEvent('gc.retained',{resourceHash:'b'.repeat(64),reason:'referenced',token:secret,path:root});return value;}),value);
 const page=store.list();assert.equal(page.items.length,3);assert.deepEqual(page.items.map(x=>x.event),['command.succeeded','gc.retained','command.started']);assert.doesNotMatch(JSON.stringify(page),new RegExp(secret+'|'+root.replace(/[.*+?^${}()|[\]\\]/g,'\\$&')));assert.equal(store.list({session}).items.length,3);assert.equal(store.list({request:secret}).items.length,3);assert.equal(store.status().unfinished.length,0);
});
test('admitted CLI commands are audited for JSON and RPC; audit reads neither start tools nor audit themselves',async t=>{
 const f=await createCliFixture(t,{applicationId:'insight-cli',profiles:[{name:'default',permissions:['ReadOnly','Update']}]});let starts=0;
 const app=f.createApplication(runtime=>createInsightCli({runtime,backend:w=>{starts++;return new SessionBackend(w);}}));
 const initial=await f.json(app,['audit','status']) as any;assert.equal(initial.initialized,false);assert.equal(starts,0);
 const input=join(f.root,'PRIVATE_INPUT_NAME.exe');await writeFile(input,'owned audit input');const target=await f.json(app,['targets','add',input]) as any;
 const normal=await f.json(app,['targets','list']);const [rpc]=await f.rpc(app,[['targets','list']]) as any[];assert.deepEqual(rpc.result,normal);
 const page=await f.json(app,['audit','list','--command','targets add']) as any;assert.equal(page.items.length,2);assert.doesNotMatch(JSON.stringify(page),/PRIVATE_INPUT_NAME|owned audit input/);assert.equal(starts,0);
 const count=(await f.json(app,['audit','status']) as any).count;await f.json(app,['audit','show',page.items[0].operationId]);assert.equal((await f.json(app,['audit','status']) as any).count,count);
 assert.equal((await f.run(app,['audit','list','--limit','201','--json'])).exitCode,1);assert.equal((await f.run(app,['audit','list','--since','yesterday','--json'])).exitCode,1);assert.ok(target.target);
});
test('audit remains readable when configured analysis storage is unavailable and records that refusal',async t=>{
 const f=await createCliFixture(t,{applicationId:'insight-cli',profiles:[{name:'default',permissions:['ReadOnly','Update']}]});const app=f.createApplication(runtime=>createInsightCli({runtime,backend:()=>{throw Error('Native must not start');}}));
 const profile=await f.profileStore.get();await f.profileStore.set(profile.name,{...profile.values,analysisDirectory:join(f.root,'missing-volume')});
 const failure=await f.run(app,['targets','list','--json']);assert.notEqual(failure.exitCode,0);
 const page=await f.json(app,['audit','list','--failures']) as any;assert.equal(page.items.length,1);assert.match(page.items[0].failure.code,/^storage\./);assert.equal(page.items[0].command,'targets list');
});
test('exports are bounded, contain correlation metadata and never overwrite an existing file',async t=>{
 const f=await createCliFixture(t,{applicationId:'insight-cli'}),app=f.createApplication(runtime=>createInsightCli({runtime}));await f.json(app,['targets','list']);
 const output=join(f.root,'audit-export.json');assert.notEqual((await f.run(app,['audit','export','--output',output,'--json'])).exitCode,0);await f.profileStore.setPermissions('default',['ReadOnly','Update']);const value=await f.json(app,['audit','export','--output',output,'--limit','1']) as any;assert.equal(value.events,1);assert.equal(value.hasMore,true);const bytes=await readFile(output);const exported=JSON.parse(bytes.toString());assert.equal(exported.exportSchema,1);assert.equal(exported.items.length,1);assert.ok(exported.nextBefore);assert.equal(Object.hasOwn(exported,'path'),false);
 assert.notEqual((await f.run(app,['audit','export','--output',output,'--json'])).exitCode,0);assert.deepEqual(await readFile(output),bytes);
});
test('durable ledger transitions are audited after commit, including unknown; rollback emits no phantom request',async t=>{
 const {root,store,track}=await fixture(t),w=track(new Workspace(join(root,'workspace'),'default'));const input=join(root,'input');await writeFile(input,'owned');const target=await w.importTarget(input);
 let kept='',rolledBack='';await auditCommand(store,'ghidra open',{},async()=>{
  const {context,request}=w.reserveOpen(target.id,'new',{autoAnalyze:false},'PRIVATE_CALLER');kept=request.id;w.startRequest(request.id);w.recordRequest(request.id,'unknown',{message:'PRIVATE_LEDGER_PAYLOAD'});
  assert.throws(()=>(w as any).transaction(()=>{rolledBack=(w as any).insertRequest(context.id,'/set_comment',{text:'PRIVATE_LEDGER_PAYLOAD'},undefined,'synthetic').id;throw Error('rollback');}));
  return {session:context.session,target:target.id};
 });
 const states=store.list({limit:100}).items.filter(x=>x.event==='request.state').reverse();assert.deepEqual(states.map(x=>x.state),['accepted','running','unknown']);assert.ok(states.every(x=>x.request===kept));assert.equal(store.list({request:'PRIVATE_CALLER'}).items.length,5);assert.throws(()=>w.request(rolledBack));assert.ok(store.list().items.every(x=>x.request!==rolledBack));assert.doesNotMatch(JSON.stringify(store.list()),/PRIVATE_CALLER|PRIVATE_LEDGER_PAYLOAD/);
});
test('administration replay does not manufacture another execution or request transition',async t=>{
 const {root,store,track}=await fixture(t),w=track(new Workspace(join(root,'workspace'),'default'));let execution=0;
 for(let n=0;n<2;n++)await auditCommand(store,'ghidra projects create',{requestId:'PRIVATE_ADMIN_CALLER'},async()=>{const {request,replay}=w.reserveAdministration('project.create',{password:'PRIVATE_ADMIN_PAYLOAD'},'PRIVATE_ADMIN_CALLER');if(replay)return request.result;execution++;w.administrationState(request.id,'running');w.administrationState(request.id,'applied',{state:'ready',password:'PRIVATE_ADMIN_PAYLOAD'});return {state:'ready'};});
 assert.equal(execution,1);assert.equal(store.list({limit:100}).items.filter(x=>x.event==='request.state').length,3);assert.equal(store.list().items.filter(x=>x.event==='command.started').length,2);assert.doesNotMatch(JSON.stringify(store.list()),/PRIVATE_ADMIN/);
});
test('transport audit retains POST phase and code, not body/token/message, and never replays a mutation',async t=>{
 const {root,store}=await fixture(t);let mutations=0;const secret='PRIVATE_TRANSPORT_CANARY';const fetch=async(input:string|URL|Request)=>{if(new URL(String(input)).pathname==='/mcp/schema')return Response.json({tools:[{path:'/set_comment',method:'POST',params:[{name:'text',source:'body'}]}]});mutations++;throw new TypeError(secret,{cause:Object.assign(new Error(secret),{code:'ECONNRESET'})});};
 await assert.rejects(auditCommand(store,'ghidra comments set',{},()=>traceCommand(root,'ghidra comments set',()=>new HttpBridge('http://127.0.0.1:19000',fetch as typeof globalThis.fetch,undefined,secret).call('/set_comment',{text:secret}))),/did not complete/);
 const rows=store.list().items;const network=rows.find(x=>x.event==='transport.failed') as any;assert.equal(network.failure.transport.phase,'fetch');assert.equal(network.failure.transport.method,'POST');assert.deepEqual(network.failure.transport.causeCodes,['ECONNRESET']);assert.equal(mutations,1);assert.doesNotMatch(JSON.stringify(rows),new RegExp(secret));assert.equal(new Set(rows.map(x=>x.operationId)).size,1);assert.equal(network.traceId,rows.find(x=>x.event==='command.failed')?.traceId);assert.equal(store.list({traceId:network.traceId}).items.length,3);assert.match(String(rows.find(x=>x.event==='command.failed')?.traceId),/^[a-f0-9-]{36}$/);
});
test('unavailable audit emits a visible warning without changing successful CLI outcomes or private input',async t=>{
 const f=await createCliFixture(t,{applicationId:'insight-cli'}),app=f.createApplication(runtime=>createInsightCli({runtime}));const initial=await f.json(app,['audit','status']) as any;const directory=dirname(initial.path);await mkdir(dirname(directory),{recursive:true});await writeFile(directory,'foreign file');
 const value=await f.run(app,['targets','list','--json']);assert.equal(value.exitCode,0);assert.equal((value.stderr.match(/Insight audit unavailable/g)??[]).length,1);assert.equal(await readFile(directory,'utf8'),'foreign file');assert.notEqual((await f.run(app,['audit','status','--json'])).exitCode,0);
});
test('concurrent fresh processes append complete independent attempts without lost or interleaved records',async t=>{
 const {store}=await fixture(t),module=new URL('../src/activity-audit.js',import.meta.url).href;
 const source=`import {AuditStore,auditCommand} from ${JSON.stringify(module)};const store=new AuditStore(process.argv[1],undefined,{admissionMs:60000});for(let n=0;n<8;n++)await auditCommand(store,'targets list',{},async()=>n,code=>process.stderr.write('AUDIT_WRITE_FAILED:'+code));`;
 const writers=await Promise.all(Array.from({length:4},()=>exec(process.execPath,['--input-type=module','-e',source,store.directory])));assert.ok(writers.every(x=>!x.stderr.includes('AUDIT_WRITE_FAILED')),JSON.stringify(writers.map(x=>x.stderr)));
 const page=store.list({limit:200});assert.equal(page.items.length,64);assert.equal(new Set(page.items.map(x=>x.sequence)).size,64);assert.equal(new Set(page.items.map(x=>x.operationId)).size,32);assert.equal(store.status().unfinished.length,0);
});
test('an abruptly ended owned process leaves a durable start and an explicitly unproved outcome',async t=>{
 const {store}=await fixture(t),module=new URL('../src/activity-audit.js',import.meta.url).href;
 await exec(process.execPath,['--input-type=module','-e',`import {AuditStore,auditCommand} from ${JSON.stringify(module)};await auditCommand(new AuditStore(process.argv[1]),'ghidra open',{},async()=>process.exit(0));`,store.directory]);
 assert.deepEqual(store.list().items.map(x=>x.event),['command.started']);assert.equal(store.status().unfinished.length,1);assert.match(String(store.status().unfinishedMeaning),/does not prove/);
});
test('retention is bounded, self-audited and pagination stays stable during new appends',async t=>{
 const {store:original}=await fixture(t),store=new AuditStore(original.directory,{events:6,days:30});for(let n=0;n<10;n++)store.append(randomUUID(),'targets list','command.started');
 const first=store.list({limit:2});assert.ok(first.prunedEvents>0);assert.ok(first.count<=6);assert.ok(Number(first.oldestSequence)>1);assert.ok(store.list({event:'audit.gc'}).items.length>0);
 store.append(randomUUID(),'targets list','command.started');const next=store.list({limit:2,before:first.nextBefore!});assert.ok(next.items.every(x=>x.sequence<first.items.at(-1)!.sequence));assert.ok(next.items.every(x=>!first.items.some(y=>x.sequence===y.sequence)));
 const prior=store.list(),db=new DatabaseSync(store.path);db.prepare("UPDATE metadata SET value=? WHERE key='prunedEvents'").run(prior.prunedEvents+'.0');db.prepare("UPDATE metadata SET value='0' WHERE key='lastSweepMs'").run();db.prepare('UPDATE events SET at_ms=0').run();db.close();
 store.append(randomUUID(),'targets list','command.started');const after=store.list();assert.equal(after.count,2);assert.equal(after.prunedEvents,prior.prunedEvents+prior.count);assert.ok(after.items.every(x=>x.sequence>Number(prior.newestSequence)));assert.equal(store.list({event:'audit.gc'}).items.length,1);
 assert.ok((await stat(store.path)).size<1024*1024);
});
test('corrupt, linked and future-schema history is preserved and refused, never silently reset',async t=>{
 const {root,store}=await fixture(t);await mkdir(store.directory);await writeFile(store.path,'PRIVATE_CORRUPT_BYTES');assert.throws(()=>store.list(),/preserve/);assert.throws(()=>store.append(randomUUID(),'targets list','command.started'));assert.equal(await readFile(store.path,'utf8'),'PRIVATE_CORRUPT_BYTES');
 const future=new AuditStore(join(root,'future'));future.append(randomUUID(),'targets list','command.started');let db=new DatabaseSync(future.path);db.exec('PRAGMA user_version=99');db.close();const bytes=await readFile(future.path);assert.throws(()=>future.list(),/preserve/);assert.throws(()=>future.append(randomUUID(),'targets list','command.started'));assert.deepEqual(await readFile(future.path),bytes);
 const linked=new AuditStore(join(root,'linked'));linked.append(randomUUID(),'targets list','command.started');await link(linked.path,join(root,'foreign-history'));assert.throws(()=>linked.list(),/preserve/);assert.throws(()=>linked.append(randomUUID(),'targets list','command.started'));
});

test('reader/export revalidates records and cannot expose newly injected payload fields',async t=>{
 const {store}=await fixture(t),failure=new CliError('PRIVATE_MESSAGE',{code:'coordinator.transport',result:{transport:{phase:'fetch',method:'GET',port:19000,causeCodes:['ECONNRESET']}}});await assert.rejects(auditCommand(store,'ghidra open',{},async()=>{throw failure;}));
 const db=new DatabaseSync(store.path),row=db.prepare("SELECT seq,data FROM events WHERE event='command.failed'").get()!,data=JSON.parse(String(row.data));data.argv=['PRIVATE_INJECTED'];data.password='PRIVATE_INJECTED';data.failure.transport.message='PRIVATE_INJECTED';data.failure.transport.causeCodes.push('PRIVATE_INJECTED');db.prepare('UPDATE events SET data=? WHERE seq=?').run(JSON.stringify(data),Number(row.seq));db.close();
 const page=store.list();assert.doesNotMatch(JSON.stringify(page),/PRIVATE/);assert.deepEqual((page.items[0]!.failure as any).transport.causeCodes,['ECONNRESET']);
});

test('caller-chosen q/a UUIDs are hashed even when a command result echoes requestId',async t=>{
 const {store}=await fixture(t);for(const prefix of ['q_','a_']){const caller=prefix+randomUUID();await auditCommand(store,'targets list',{requestId:caller},async()=>({requestId:caller,request:caller}));const page=store.list({request:caller});assert.equal(page.items.length,2);assert.ok(page.items.every(x=>typeof x.callerHash==='string'));assert.ok(page.items.every(x=>x.request===undefined));assert.equal(JSON.stringify(page).includes(caller),false);}
});
test('invalid audit metadata refuses append and retention before any bytes can change',async t=>{
 const {root}=await fixture(t);for(const [key,value]of [['storeId','corrupt-store'],['prunedEvents','not-a-count']] as const){
  const store=new AuditStore(join(root,key));store.append(randomUUID(),'targets list','command.started');const db=new DatabaseSync(store.path);db.prepare('UPDATE events SET at_ms=0').run();db.prepare('UPDATE metadata SET value=? WHERE key=?').run(value,key);db.close();const before=await readFile(store.path),warnings:string[]=[];let effects=0;
  assert.equal(await auditCommand(store,'targets list',{},async()=>{effects++;return 'success';},code=>warnings.push(code)),'success');assert.equal(effects,1);assert.ok(warnings.length>0);assert.throws(()=>store.list(),/preserve/);assert.throws(()=>store.status(),/preserve/);assert.deepEqual(await readFile(store.path),before);
 }
});
test('unfinished-status rows use the same validation as list and cannot leak corrupted columns',async t=>{
 const {store}=await fixture(t);store.append(randomUUID(),'targets list','command.started');const db=new DatabaseSync(store.path);db.prepare('UPDATE events SET command=?,operation_id=?').run('PRIVATE_STATUS_CANARY','PRIVATE_STATUS_CANARY');db.close();const before=await readFile(store.path);assert.throws(()=>store.list(),/preserve/);assert.throws(()=>store.status(),/preserve/);assert.deepEqual(await readFile(store.path),before);
});
