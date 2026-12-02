import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp,mkdir,writeFile,rm,readFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {randomUUID} from 'node:crypto';
import {Workspace} from '../src/workspace.js';
import {Research} from '../src/research.js';
import {GhidraServer} from '../src/server.js';
import {SessionBackend} from './fixtures/session-backend.js';

test('owned local server roles are verified once per authenticated server process',async t=>{
  const root=await mkdtemp(join(tmpdir(),'insight-authority-'));t.after(()=>rm(root,{recursive:true,force:true}));
  await mkdir(join(root,'server'),{recursive:true});
  const c={secrets:{require:async()=>'synthetic-password'},profile:{name:'default',values:{}}};
  const server=new GhidraServer(root,{} as never,c as never) as unknown as {run:(...args:unknown[])=>Promise<unknown>;authority:(binding:unknown)=>Promise<void>};
  const runs:string[]=[];let permission:(role:string)=>number=role=>role==='reader'?0:1;
  server.run=async(label,_main,args)=>{runs.push(String(label));const role=String((args as string[])[1]);return {repository:'insight_owned',role,permission:permission(role)};};
  const local={mode:'local',instance:'server_'+randomUUID(),pid:101,toolProcessId:randomUUID(),port:1,identityPort:4,origin:'ghidra://127.0.0.1:1',repository:'insight_owned',
    readerUser:'reader',publisherUser:'publisher',readerSecret:'r',publisherSecret:'p'};
  await server.authority(local);await server.authority(local);
  assert.deepEqual(runs,['verify-reader','verify-publisher']);
  // Another server process is verified again, including a restart that reuses the PID.
  await server.authority({...local,pid:102});assert.equal(runs.length,4);
  await server.authority({...local,pid:102,toolProcessId:randomUUID()});assert.equal(runs.length,6);
  // External servers keep per-owner verification only.
  await server.authority({...local,mode:'external',pid:undefined});await server.authority({...local,mode:'external',pid:undefined});assert.equal(runs.length,10);
  // A refused verification records nothing; the next call verifies again.
  permission=()=>2;await assert.rejects(server.authority({...local,pid:103}),/permissions/);assert.equal(runs.length,11);
  assert.doesNotMatch(await readFile(join(root,'server','authority.json'),'utf8'),/"pid":103/);
  permission=(role:string)=>role==='reader'?0:1;await server.authority({...local,pid:103});assert.equal(runs.length,13);
});

test('open of a quiet context does not wait behind another context holding the target lane',async t=>{
  const root=await mkdtemp(join(tmpdir(),'insight-open-lane-'));const workspace=new Workspace(join(root,'workspace'),'default');
  t.after(async()=>{workspace.close();await rm(root,{recursive:true,force:true});});
  const input=join(root,'input.bin');await writeFile(input,'offline lane fixture');const target=await workspace.importTarget(input);
  const backend=new SessionBackend(workspace),research=new Research(workspace,async()=>backend);
  const first=await research.open(target.id,'new',{autoAnalyze:false}) as {session:string};
  let release!:()=>void;const held=new Promise<void>(resolve=>{release=resolve;});
  // Simulate a long merge of another context holding the per-target lane.
  const lane=(research as unknown as {sharedOrder:(target:string,action:()=>Promise<void>)=>Promise<void>}).sharedOrder(target.id,()=>held);
  try{
    const opened=await Promise.race([research.open(target.id,'new',{autoAnalyze:false}),new Promise((_,reject)=>setTimeout(()=>reject(Error('open waited for the target lane')),5000))]) as {session:string;state:string};
    assert.equal(opened.state,'ready');assert.notEqual(opened.session,first.session);
  }finally{release();await lane;}
});

test('merge continues in the published checkout by default, releases it with --close and falls back to release when continuation fails',async t=>{
  const {createCliFixture}=await import('@eyeauras/cli-factory/testing'),{createInsightCli}=await import('../src/cli.js');
  const f=await createCliFixture(t,{applicationId:'insight-cli',profiles:[{name:'default',permissions:['ReadOnly','Update']}]});
  let backend!:SessionBackend;const calls={continued:0,dropped:0};let continuation:'yes'|'no'|'throw'='yes';
  const app=f.createApplication(runtime=>createInsightCli({runtime,backend:workspace=>{
    backend=new SessionBackend(workspace);const publish=backend.publishNative!.bind(backend),drop=backend.dropNative!.bind(backend);
    Object.assign(backend,{
      publishNative:async(publication:never)=>({...await publish(publication),observation:{state:'checked_in'}}),
      continueNative:async()=>{calls.continued++;if(continuation==='throw')throw Error('Kept checkout unreadable');return continuation==='yes';},
      dropNative:async(...args:Parameters<typeof drop>)=>{calls.dropped++;return drop(...args);},
    });return backend;}}));
  const input=join(f.root,'merge.exe');await writeFile(input,'owned merge fixture');
  const scope=await f.json(app,['ghidra','open',input,'--session','new']) as {session:string;target:string},selectors=['--session',scope.session,'--target',scope.target];
  const edit=(text:string)=>f.json(app,['ghidra','comments','set',...selectors,'--address','1000','--kind','eol','--text',text]);
  await edit('one');assert.equal((await f.json(app,['ghidra','merge',...selectors]) as {state:string}).state,'merged');assert.deepEqual(calls,{continued:1,dropped:0});
  await edit('two');await f.json(app,['ghidra','merge',...selectors,'--close']);assert.deepEqual(calls,{continued:1,dropped:1});
  continuation='no';await edit('three');await f.json(app,['ghidra','merge',...selectors]);assert.deepEqual(calls,{continued:2,dropped:2});
  continuation='throw';await edit('four');assert.equal((await f.json(app,['ghidra','merge',...selectors]) as {state:string}).state,'merged');assert.deepEqual(calls,{continued:3,dropped:3});
});

test('closing a context whose worker already stopped does not relaunch it',async t=>{
  const {createCliFixture}=await import('@eyeauras/cli-factory/testing'),{createInsightCli}=await import('../src/cli.js');
  const f=await createCliFixture(t,{applicationId:'insight-cli',profiles:[{name:'default',permissions:['ReadOnly','Update']}]});
  let opens=0,closes=0,stopped=false;
  const app=f.createApplication(runtime=>createInsightCli({runtime,backend:workspace=>{
    const backend=new SessionBackend(workspace),open=backend.open.bind(backend),close=backend.close.bind(backend);
    Object.assign(backend,{open:async(...args:Parameters<typeof open>)=>{opens++;return open(...args);},close:async(...args:Parameters<typeof close>)=>{closes++;return close(...args);},closed:async()=>stopped});
    return backend;}}));
  const input=join(f.root,'close.exe');await writeFile(input,'owned close fixture');
  const scope=await f.json(app,['ghidra','open',input,'--session','new']) as {session:string;target:string},selectors=['--session',scope.session,'--target',scope.target];
  // A running worker is closed through its own save/stop.
  await f.json(app,['ghidra','close',...selectors]);assert.equal(closes,1);
  const before=opens;stopped=true;
  assert.equal((await f.json(app,['ghidra','close',...selectors,'--request-id','close-stopped']) as {state:string}).state,'closed');
  assert.equal(opens,before,'No relaunch to close a stopped worker');assert.equal(closes,1);
});

test('a check-in that provably never reached a service publishes nothing and leaves the lane open',async t=>{
  const {createCliFixture}=await import('@eyeauras/cli-factory/testing'),{createInsightCli}=await import('../src/cli.js'),{CliError}=await import('@eyeauras/cli-factory');
  const f=await createCliFixture(t,{applicationId:'insight-cli',profiles:[{name:'default',permissions:['ReadOnly','Update']}]});
  let workspace!:Workspace,unsent=true;
  const app=f.createApplication(runtime=>createInsightCli({runtime,backend:w=>{workspace=w;
    const backend=new SessionBackend(w),publish=backend.publishNative!.bind(backend);
    Object.assign(backend,{publishNative:async(publication:never)=>{if(unsent)throw new CliError('Native checkin was not sent; nothing changed on the server.',{code:'coordinator.notSent'});return publish(publication);}});
    return backend;}}));
  const input=join(f.root,'unsent.exe');await writeFile(input,'owned unsent fixture');
  const scope=await f.json(app,['ghidra','open',input,'--session','new']) as {session:string;target:string},selectors=['--session',scope.session,'--target',scope.target];
  await f.json(app,['ghidra','comments','set',...selectors,'--address','1000','--kind','eol','--text','pending']);
  assert.notEqual((await f.run(app,['ghidra','merge',...selectors,'--request-id','unsent-merge','--json'])).exitCode,0);
  assert.equal(workspace.scopedRequest(scope,'unsent-merge')!.state,'failed','Not an unknown outcome');
  assert.equal(workspace.activePublication(scope.target),undefined,'No retained publication freezes the lane');
  unsent=false;assert.equal((await f.json(app,['ghidra','merge',...selectors]) as {state:string}).state,'merged');
});

test('a cancelled one-shot helper is "not sent" only when its process provably never started',async t=>{
  const root=await mkdtemp(join(tmpdir(),'insight-not-spawned-'));t.after(()=>rm(root,{recursive:true,force:true}));
  const {CliError}=await import('@eyeauras/cli-factory');
  await mkdir(join(root,'runtime','processes'),{recursive:true});
  const server=new GhidraServer(root,{} as never,{appArguments:{AppDataDirectory:root}} as never) as unknown as {neverSpawned:(error:unknown)=>Promise<boolean>};
  const cancelled=(id:string)=>new CliError('Tool execution failed.',{code:'tool.cancelled',result:{process:id}});
  const record=async(id:string,value:Record<string,unknown>)=>writeFile(join(root,'runtime','processes',id+'.json'),JSON.stringify(value));
  const [absent,reserved,spawned,started]=[randomUUID(),randomUUID(),randomUUID(),randomUUID()];
  await record(reserved,{phase:'reserved',state:'failed'});await record(spawned,{phase:'launch_failed',state:'failed'});await record(started,{phase:'direct_child_only',pid:42});
  assert.equal(await server.neverSpawned(cancelled(absent)),true);
  assert.equal(await server.neverSpawned(cancelled(reserved)),true);
  assert.equal(await server.neverSpawned(cancelled(spawned)),false,'A launch that may have spawned keeps its cancellation');
  assert.equal(await server.neverSpawned(cancelled(started)),false);
  assert.equal(await server.neverSpawned(Object.assign(new Error('aborted'),{name:'AbortError'})),true);
  assert.equal(await server.neverSpawned(new CliError('Timed out.',{code:'tool.timeout',result:{process:absent}})),false);
});
