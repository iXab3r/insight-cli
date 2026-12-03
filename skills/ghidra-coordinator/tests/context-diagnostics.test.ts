import test from 'node:test';
import assert from 'node:assert/strict';
import {createCliFixture} from '@eyeauras/cli-factory/testing';
import {writeFile,readFile,mkdir} from 'node:fs/promises';
import {join} from 'node:path';
import {createInsightCli} from '../src/cli.js';
import {SessionBackend} from './fixtures/session-backend.js';
import {recordLifecycle,navigationResult} from '../src/context-diagnostics.js';
import {traceCommand,timed} from '../src/internal-timing.js';
import type {Workspace} from '../src/workspace.js';

const diagnostic=()=>({functions:{sampled:1,oneByteBodies:1,bodyBytes:1,entriesWithInstructions:0,complete:true},instructions:{sampled:0,complete:true},references:{sampled:0,complete:true},definedData:{sampled:1,strings:0,complete:true},scan:{visited:2,maximum:10000,sampleLimitPerCategory:128,complete:true,reason:'exhausted'},assessment:'sparse-metadata',recommendations:['Use bounded decode'],read_only:{modification_unchanged:true}});
test('navigation shares CLI/RPC read-only scope, validates budgets and separates initial policy from observations',async t=>{
 const f=await createCliFixture(t,{applicationId:'insight-cli',profiles:[{name:'default',permissions:['ReadOnly','Update']}]});let calls=0,saves=0;
 const app=f.createApplication(runtime=>createInsightCli({runtime,backend:workspace=>{const backend=new SessionBackend(workspace);backend.saved=async()=>{saves++;throw Error('No diagnostic save');};backend.call=async(_scope,operation,p)=>{assert.equal(operation,'/navigation_diagnostic');assert.deepEqual(p,{max_scan:10000});calls++;return diagnostic();};return backend;}}));
 const input=join(f.root,'secret-selector.exe');await writeFile(input,'owned navigation');const selected=await f.json(app,['ghidra','open',input,'--session','new','--no-analysis']) as {session:string;target:string};
 await f.profileStore.setPermissions('default',['ReadOnly']);const args=['ghidra','analysis','navigation','--session',selected.session,'--target',selected.target];
 const value=await f.json(app,args) as any;assert.equal(value.value.initialAnalysis,'none');assert.equal(value.value.priorAnalysis,'unknown');assert.equal(value.value.assessment,'sparse-metadata');
 const [rpc]=await f.rpc(app,[args]) as any[];assert.deepEqual(rpc.result,value);assert.equal(saves,0);
 for(const budget of ['0','200001'])assert.notEqual((await f.run(app,[...args,'--max-scan',budget,'--json'])).exitCode,0);assert.equal(calls,2);
 const malformed=diagnostic();malformed.functions.sampled=10001;assert.throws(()=>navigationResult(malformed,10000),/Malformed navigation/);
});
test('lifecycle is non-starting, retains bounded events and never exposes private process receipts',async t=>{
 const f=await createCliFixture(t,{applicationId:'insight-cli',profiles:[{name:'default',permissions:['ReadOnly','Update']}]});let workspace!:Workspace,opens=0;
 const app=f.createApplication(runtime=>createInsightCli({runtime,backend:w=>{workspace=w;const backend=new SessionBackend(w),open=backend.open.bind(backend);backend.open=async(...args)=>{opens++;return open(...args);};return backend;}}));
 const input=join(f.root,'owned.exe');await writeFile(input,'owned lifecycle');const selected=await f.json(app,['ghidra','open',input,'--session','new']) as {session:string;target:string},context=workspace.context(selected),before=opens;
 for(let n=0;n<130;n++)await recordLifecycle(workspace,context.id,{at:new Date().toISOString(),event:'stop',reason:'owner_dispose',pid:100+n});
 const root=join(workspace.directory,'ghidra-native','context',context.id),processRoot=join(root,'owned');await mkdir(processRoot,{recursive:true});
 const binding={context:context.id,target:selected.target,session:selected.session,root:processRoot,pid:9,tokenSecret:'private-secret'};
 for(const path of [join(root,'current.json'),join(processRoot,'process.json')])await writeFile(path,JSON.stringify(binding));
 await writeFile(join(processRoot,'stopped.json'),JSON.stringify({pid:9,tokenSecret:'private-secret'}));
 const args=['ghidra','diagnostics','lifecycle','--session',selected.session,'--target',selected.target];await f.profileStore.setPermissions('default',['ReadOnly']);
 const value=await f.json(app,args) as any;assert.equal(value.lifecycle.events.length,128);assert.equal(value.lifecycle.latest.reason,'unknown');assert.equal(value.lifecycle.ownerShutdownCause,'unknown');assert.doesNotMatch(JSON.stringify(value),/private-secret|\/owned/);
 const [rpc]=await f.rpc(app,[args]) as any[];assert.deepEqual(rpc.result,value);assert.equal(opens,before);
 await writeFile(join(root,'current.json'),JSON.stringify({...binding,target:'other'}));assert.notEqual((await f.run(app,[...args,'--json'])).exitCode,0);assert.equal(opens,before);
});
test('timings summarize recent attempts per phase without starting Ghidra or mixing other contexts',async t=>{
 const f=await createCliFixture(t,{applicationId:'insight-cli',profiles:[{name:'default',permissions:['ReadOnly','Update']}]});let workspace!:Workspace,opens=0;
 const app=f.createApplication(runtime=>createInsightCli({runtime,backend:w=>{workspace=w;const backend=new SessionBackend(w),open=backend.open.bind(backend);backend.open=async(...args)=>{opens++;return open(...args);};return backend;}}));
 const input=join(f.root,'owned.exe');await writeFile(input,'owned timings');const selected=await f.json(app,['ghidra','open',input,'--session','new']) as {session:string;target:string},before=opens;
 const pause=(ms:number)=>new Promise(resolve=>setTimeout(resolve,ms));
 await traceCommand(workspace.directory,'ghidra merge',async()=>{
  await timed('facade.queue','shared',()=>pause(5));
  await timed('native.call','checkout.update',()=>timed('native.helper','native-checkout',()=>pause(5)));
  for(let n=0;n<2;n++)await timed('native.call','read.latest',()=>pause(1));
  return selected;
 },selected);
 await traceCommand(workspace.directory,'ghidra merge',async()=>({session:'s_00000000-0000-4000-8000-000000000000',target:selected.target}),{session:'s_00000000-0000-4000-8000-000000000000',target:selected.target});
 const args=['ghidra','diagnostics','timings','--session',selected.session,'--target',selected.target,'--command','ghidra merge'];await f.profileStore.setPermissions('default',['ReadOnly']);
 const value=await f.json(app,args) as any;assert.equal(value.traces.length,1);const [trace]=value.traces;assert.equal(trace.command,'ghidra merge');
 const phase=(name:string,operation:string)=>trace.phases.find((p:any)=>p.phase===name&&p.operation===operation);
 assert.equal(phase('native.call','read.latest').count,2);assert.equal(phase('native.helper','native-checkout').count,1);assert.ok(phase('facade.queue','shared').totalMs>=0);
 // Nested helper time is part of its call and is not counted again in the unattributed remainder.
 assert.ok(trace.unattributedMs<=trace.totalMs);assert.ok(trace.totalMs>=phase('native.call','checkout.update').totalMs);
 const [rpc]=await f.rpc(app,[args]) as any[];assert.deepEqual(rpc.result,value);assert.equal(opens,before);
 assert.notEqual((await f.run(app,[...args.slice(0,-1),'ghidra; open','--json'])).exitCode,0);
});
test('internal spans correlate nested phases and failures without recording arguments, paths or exception text',async t=>{
 const f=await createCliFixture(t,{applicationId:'insight-cli'});const root=join(f.root,'owned');
 await traceCommand(root,'ghidra functions inspect',async()=>{await timed('native.http','/get_functions',async()=>{});await assert.rejects(timed('adapter.normalize','functions.inspect',async()=>{throw Error('SECRET_PAYLOAD');}));});
 const text=await readFile(join(root,'diagnostics/timings.jsonl'),'utf8'),rows=text.trim().split('\n').map(line=>JSON.parse(line));assert.equal(rows.length,3);assert.equal(new Set(rows.map(row=>row.trace)).size,1);
 const parent=rows.find(row=>row.phase==='facade.command');assert.ok(rows.filter(row=>row.phase!=='facade.command').every(row=>row.parent===parent.span));assert.ok(rows.every(row=>row.durationMs>=0));assert.equal(rows.find(row=>row.phase==='adapter.normalize').outcome,'failure');assert.doesNotMatch(text,/SECRET_PAYLOAD/);
});


test('failed command exposes a trace id whose safe transport cause and session are retained',async t=>{
 const {HttpBridge}=await import('../src/transport.js');const {CliError}=await import('@eyeauras/cli-factory');const f=await createCliFixture(t,{applicationId:'insight-cli'}),root=join(f.root,'transport-trace');
 const selected={session:'s_00000000-0000-4000-8000-000000000001',target:'t_'+'a'.repeat(32)};let received:any;
 const fetch=async()=>{throw new TypeError('SYNTHETIC_PRIVATE_MESSAGE',{cause:Object.assign(new Error('SYNTHETIC_PRIVATE_PATH'),{code:'ECONNRESET'})});};
 try{await traceCommand(root,'ghidra open',()=>new HttpBridge('http://127.0.0.1:19011',fetch as typeof globalThis.fetch).instance(),selected);}catch(error){received=error;}
 assert.ok(received instanceof CliError);assert.equal(received.code,'coordinator.transport');const detail=received.result as {traceId:string};assert.match(detail.traceId,/^[0-9a-f-]{36}$/);
 const text=await readFile(join(root,'diagnostics/timings.jsonl'),'utf8'),rows=text.trim().split('\n').map(line=>JSON.parse(line));assert.ok(rows.every(row=>row.trace===detail.traceId&&row.session===selected.session&&row.target===selected.target));
 const native=rows.find(row=>row.phase==='native.http');assert.equal(native.failure.code,'coordinator.transport');assert.deepEqual(native.failure.transport.causeCodes,['ECONNRESET']);assert.equal(native.failure.transport.phase,'fetch');assert.doesNotMatch(text,/SYNTHETIC_PRIVATE/);
});
test('trace scope captures generated ids but never raw selectors, caller arguments or arbitrary error details',async t=>{
 const {CliError}=await import('@eyeauras/cli-factory');const f=await createCliFixture(t,{applicationId:'insight-cli'}),root=join(f.root,'scope-trace'),selected={session:'s_00000000-0000-4000-8000-000000000002',target:'t_'+'b'.repeat(32)};
 await traceCommand(root,'ghidra open',async()=>({...selected,input:'SYNTHETIC_PRIVATE_INPUT'}),{session:'new',target:'SYNTHETIC_PRIVATE_TARGET'});
 await assert.rejects(traceCommand(root,'ghidra save',async()=>{throw new CliError('SYNTHETIC_PRIVATE_MESSAGE',{code:'coordinator.timeout',exitCode:7,next:[['sessions','status']],result:{...selected,private:'SYNTHETIC_PRIVATE_RESULT'}});}), (error:unknown)=>{const e=error as any;assert.equal(e.exitCode,7);assert.deepEqual(e.next,[['sessions','status']]);assert.equal(e.result.private,'SYNTHETIC_PRIVATE_RESULT');return true;});
 const text=await readFile(join(root,'diagnostics/timings.jsonl'),'utf8'),rows=text.trim().split('\n').map(line=>JSON.parse(line));assert.ok(rows.every(row=>row.session===selected.session&&row.target===selected.target));assert.doesNotMatch(text,/SYNTHETIC_PRIVATE/);
});
test('trace write failure cannot replay or fail an acknowledged operation',async t=>{
 const f=await createCliFixture(t,{applicationId:'insight-cli'}),root=join(f.root,'not-a-directory');await writeFile(root,'owned file');let calls=0;assert.equal(await traceCommand(root,'ghidra save',async()=>{calls++;return 42;}),42);assert.equal(calls,1);
});


test('diagnostic correlation never changes a recorded domain-rejection envelope',async t=>{
 const {CliError}=await import('@eyeauras/cli-factory');const f=await createCliFixture(t,{applicationId:'insight-cli'}),root=join(f.root,'domain-replay');const failure=new CliError('Recorded domain rejection',{code:'coordinator.remote',result:{requestId:'synthetic-replay',state:'failed'}});
 for(let n=0;n<2;n++)await assert.rejects(traceCommand(root,'ghidra debugger step',async()=>{throw failure;}),error=>error===failure);
 assert.deepEqual(failure.result,{requestId:'synthetic-replay',state:'failed'});
});


test('recovered unknown outcomes keep their recorded envelope even when it contains transport evidence',async t=>{
 const {CliError}=await import('@eyeauras/cli-factory');const f=await createCliFixture(t,{applicationId:'insight-cli'}),root=join(f.root,'unknown-replay');const failure=new CliError('Retained outcome',{code:'coordinator.unknown',result:{requestId:'synthetic-unknown',state:'unknown',transport:{phase:'fetch',method:'POST',port:19000,causeCodes:['ECONNRESET']}}});
 await assert.rejects(traceCommand(root,'ghidra merge',async()=>{throw failure;}),error=>error===failure);assert.equal(Object.hasOwn(failure.result as object,'traceId'),false);
});


test('failed open with a registered target retains the generated session in CLI output and traces',async t=>{
 const {CliError}=await import('@eyeauras/cli-factory');const f=await createCliFixture(t,{applicationId:'insight-cli',profiles:[{name:'default',permissions:['ReadOnly','Update']}]});let workspace!:Workspace,failNext=false,generated='',attempts=0;
 const app=f.createApplication(runtime=>createInsightCli({runtime,backend:w=>{workspace=w;const backend=new SessionBackend(w),open=backend.open.bind(backend);backend.open=async(scope,request)=>{if(!failNext)return open(scope,request);generated=scope.session;attempts++;throw new CliError('Synthetic transport failure',{code:'coordinator.transport',result:{operation:'/mcp/schema',transport:{phase:'fetch',method:'GET',port:19000,causeCodes:['ECONNRESET']}}});};return backend;}}));
 const input=join(f.root,'owned-correlation.exe');await writeFile(input,'owned correlation input');const first=await f.json(app,['ghidra','open',input,'--session','new']) as any;failNext=true;
 const failed=await f.run(app,['ghidra','open','--session','new','--target',first.target,'--request-id','synthetic-open-failure','--json']);assert.notEqual(failed.exitCode,0);const value=JSON.parse(failed.stdout);assert.equal(value.session,generated);assert.notEqual(value.session,'new');assert.equal(value.target,first.target);assert.match(value.traceId,/^[0-9a-f-]{36}$/);assert.equal(attempts,1);
 const rows=(await readFile(join(workspace.directory,'diagnostics/timings.jsonl'),'utf8')).trim().split('\n').map(line=>JSON.parse(line)).filter(row=>row.trace===value.traceId);assert.ok(rows.length);assert.ok(rows.every(row=>row.session===generated&&row.target===first.target));assert.ok(rows.some(row=>row.failure?.transport?.causeCodes.includes('ECONNRESET')));
});
test('unusual thrown values cannot be replaced by diagnostic inspection failures',async t=>{
 const {transportDiagnostic,diagnosticFailure}=await import('../src/diagnostic-error.js');const {proxy,revoke}=Proxy.revocable({},{});revoke();assert.deepEqual(transportDiagnostic(proxy,'fetch','GET',19000).causeCodes,[]);assert.equal(diagnosticFailure(proxy),undefined);
 const f=await createCliFixture(t,{applicationId:'insight-cli'});let rejected=false;try{await traceCommand(join(f.root,'unusual-error'),'ghidra open',async()=>{throw proxy;});}catch(error){rejected=true;assert.equal(error===proxy,true);}assert.equal(rejected,true);
});
