import test from 'node:test';
import assert from 'node:assert/strict';
import {createServer,type IncomingMessage,type ServerResponse} from 'node:http';
import {mkdir,readFile,writeFile} from 'node:fs/promises';
import {join} from 'node:path';
import {randomUUID} from 'node:crypto';
import {CliError} from '@eyeauras/cli-factory';
import {withWorkerLeases,holdWorkerLease,dropWorkerLease,inWorkerLeaseScope,workerLeaseHeld} from '../src/worker-lease.js';
import {recoveryFixture} from './scoped-recovery-fixture.js';
import {helperSourcesKey} from '../src/native-inputs.js';

const dead=2147483646;
type Lease=(binding:Record<string,unknown>,action:string,holder?:string,reason?:string)=>Promise<{state:string;holders?:number;idleForMs?:number}>;
interface Internals{lease:Lease;holdLease:(binding:Record<string,unknown>)=>Promise<string>;settleRetired:(binding:Record<string,unknown>)=>Promise<string|undefined>;
  evictIdle:(requesting:string)=>Promise<void>;detachable:(record:{binding:Record<string,unknown>})=>Promise<boolean>;
  running:Map<string,{binding:Record<string,unknown>}>;capacity:{slots:Set<string>}}

test('a command releases each held worker once when it ends, and replaced or dropped holds are not released twice',async()=>{
  const events:string[]=[];
  const lease=(name:string)=>({renew:async()=>{events.push('renew '+name);},release:async()=>{events.push('release '+name);}});
  assert.equal(inWorkerLeaseScope(),false);
  await withWorkerLeases(async()=>{
    assert.equal(inWorkerLeaseScope(),true);
    holdWorkerLease('a',lease('a1'));holdWorkerLease('b',lease('b'));holdWorkerLease('a',lease('a2'));dropWorkerLease('b');
    assert.equal(workerLeaseHeld('a'),true);assert.equal(workerLeaseHeld('b'),false);
  });
  assert.deepEqual(events.sort(),['release a1','release a2']);
  // Outside a command nothing is retained; a failing release never fails the command.
  holdWorkerLease('outside',lease('never'));
  assert.equal(await withWorkerLeases(async()=>{holdWorkerLease('x',{renew:async()=>{},release:async()=>{throw Error('release failed');}});return 7;}),7);
});

async function leaseServer(t:test.TestContext,handler:(request:Record<string,unknown>,response:ServerResponse,raw:IncomingMessage)=>void){
  const server=createServer((raw,response)=>{let body='';raw.on('data',chunk=>{body+=chunk;});raw.on('end',()=>handler(JSON.parse(body||'{}'),response,raw));});
  await new Promise<void>(ok=>server.listen(0,'127.0.0.1',ok));t.after(()=>new Promise<void>(ok=>server.close(()=>ok())));
  const address=server.address();if(!address||typeof address==='string')throw Error('No port');return address.port;
}
const reply=(response:ServerResponse,status:number,body:Record<string,unknown>)=>{response.writeHead(status,{'Content-Type':'application/json'});response.end(JSON.stringify(body));};
async function closedPort(){const probe=createServer();await new Promise<void>(ok=>probe.listen(0,'127.0.0.1',ok));const address=probe.address();await new Promise<void>(ok=>probe.close(()=>ok()));return address&&typeof address!=='string'?address.port:0;}

test('lease requests distinguish held, idle, retiring, locked, gone, foreign and lease-less workers',async t=>{
  const f=await recoveryFixture(t),backend=f.backend() as unknown as Internals,root=join(f.workspace.directory,'lease-root');await mkdir(root,{recursive:true});
  const binding={pid:process.pid,root,tokenSecret:'context-token'};
  let next:{status:number;body:Record<string,unknown>}={status:200,body:{state:'held',pid:process.pid,holders:1,idleForMs:0}};const seen:Record<string,unknown>[]=[];let authorization:string|undefined;
  const leasePort=await leaseServer(t,(request,response,raw)=>{seen.push(request);authorization=raw.headers.authorization;reply(response,next.status,next.body);});
  assert.deepEqual(await backend.lease(binding,'acquire'),{state:'absent'});
  const holder=randomUUID();
  assert.equal((await backend.lease({...binding,leasePort},'acquire',holder)).state,'held');
  assert.deepEqual(seen.at(-1),{action:'acquire',holder});assert.equal(authorization,'Bearer synthetic-private-token');
  next={status:200,body:{state:'idle',pid:process.pid,holders:0,idleForMs:4200}};assert.deepEqual(await backend.lease({...binding,leasePort},'status'),{state:'idle',holders:0,idleForMs:4200});
  next={status:409,body:{state:'retiring',pid:process.pid}};assert.equal((await backend.lease({...binding,leasePort},'renew',holder)).state,'retiring');
  next={status:423,body:{state:'held',pid:process.pid,holders:2}};assert.deepEqual(await backend.lease({...binding,leasePort},'retire',undefined,'capacity_evicted'),{state:'locked',holders:2});
  assert.deepEqual(seen.at(-1),{action:'retire',reason:'capacity_evicted'});
  // A live process that answers as someone else is never treated as this worker.
  next={status:200,body:{state:'held',pid:process.pid+1}};await assert.rejects(backend.lease({...binding,leasePort},'status'),/different process/);
  next={status:404,body:{}};await assert.rejects(backend.lease({...binding,leasePort},'status'),/different process/);
  // A closed listener of a process that is gone, or a retirement receipt of a gone process, is final without asking.
  assert.equal((await backend.lease({...binding,pid:dead,leasePort:await closedPort()},'acquire',holder)).state,'gone');
  await writeFile(join(root,'idle-exit.json'),JSON.stringify({schema:1,pid:dead,at:new Date().toISOString(),idleMs:60000,reason:'idle_timeout'}));
  const before=seen.length;assert.equal((await backend.lease({...binding,pid:dead,leasePort},'acquire',holder)).state,'gone');assert.equal(seen.length,before);
});

test('a command holds a worker once, renews nothing outside a command and releases at its end',async t=>{
  const f=await recoveryFixture(t),backend=f.backend() as unknown as Internals,root=join(f.workspace.directory,'hold-root');await mkdir(root,{recursive:true});
  const actions:string[]=[];
  const leasePort=await leaseServer(t,(request,response)=>{actions.push(String(request.action));reply(response,200,{state:request.action==='release'?'idle':'held',pid:process.pid,holders:1,idleForMs:0});});
  const binding={pid:process.pid,root,tokenSecret:'context-token',leasePort};
  assert.equal(await backend.holdLease(binding),'held');assert.deepEqual(actions,[]);
  await withWorkerLeases(async()=>{assert.equal(await backend.holdLease(binding),'held');assert.equal(await backend.holdLease(binding),'held');});
  assert.deepEqual(actions,['acquire','release']);
});

test('a worker that stopped by itself becomes an ordinary stop with its reason and released credential',async t=>{
  const f=await recoveryFixture(t),backend=f.backend() as unknown as Internals,context=f.workspace.context(f.scope).id;
  const root=join(f.workspace.directory,'ghidra-native','context',context,'w-retired');await mkdir(root,{recursive:true});
  const binding={kind:'context',mode:'headless',context,target:f.scope.target,pid:dead,root,tokenSecret:'context-'+randomUUID(),leasePort:1};
  await writeFile(join(root,'process.json'),JSON.stringify(binding));
  assert.equal(await backend.settleRetired(binding),undefined,'No receipt: not settled as a self-stop');
  const at=new Date().toISOString();await writeFile(join(root,'idle-exit.json'),JSON.stringify({schema:1,pid:dead,at,idleMs:900000,reason:'capacity_evicted'}));
  backend.capacity.slots.add(context);backend.running.set(root,{binding});
  assert.equal(await backend.settleRetired(binding),'capacity_evicted');
  assert.deepEqual(JSON.parse(await readFile(join(root,'stopped.json'),'utf8')),{pid:dead,tokenSecret:binding.tokenSecret,at,reason:'capacity_evicted'});
  assert.ok(f.deleted.includes(binding.tokenSecret));assert.equal(backend.capacity.slots.has(context),false);assert.equal(backend.running.has(root),false);
  const lifecycle=JSON.parse(await readFile(join(f.workspace.directory,'diagnostics','lifecycle',context+'.json'),'utf8'));
  assert.deepEqual(lifecycle.at(-1),{at,event:'stop',reason:'capacity_evicted',pid:dead});
  // Settling again neither duplicates the lifecycle event nor fails.
  assert.equal(await backend.settleRetired(binding),'capacity_evicted');
  assert.equal(JSON.parse(await readFile(join(f.workspace.directory,'diagnostics','lifecycle',context+'.json'),'utf8')).length,lifecycle.length);
});

test('capacity eviction retires only the longest-idle unheld worker',async t=>{
  const f=await recoveryFixture(t),backend=f.backend() as unknown as Internals;const retired:string[]=[];
  const worker=async(name:string,state:'idle'|'held',idleForMs:number)=>{
    const root=join(f.workspace.directory,'ghidra-native','context','c_'+name,'w-'+name);await mkdir(root,{recursive:true});
    const leasePort=await leaseServer(t,(request,response)=>{
      if(request.action==='retire'){if(state==='held')return reply(response,423,{state,pid:process.pid,holders:1});retired.push(name);return reply(response,200,{state:'retiring',pid:process.pid,holders:0,idleForMs});}
      reply(response,200,{state,pid:process.pid,holders:state==='held'?1:0,idleForMs});
    });
    const binding={kind:'context',mode:'headless',context:'c_'+name,pid:process.pid,root,tokenSecret:'context-'+randomUUID(),leasePort};
    await writeFile(join(root,'process.json'),JSON.stringify(binding));
    backend.running.set(root,{binding});backend.capacity.slots.add(binding.context);return binding;
  };
  await worker('recent',"idle",1000);await worker('busy','held',0);await worker('oldest','idle',90000);
  const statusOnly=backend.lease.bind(backend);
  (backend as unknown as {lease:Lease}).lease=async(binding,action,holder,reason)=>{const result=await statusOnly(binding,action,holder,reason);
    // The process is gone once retirement is accepted, as after a real exit.
    if(action==='retire'&&result.state==='retiring'){binding.pid=dead;await writeFile(join(String(binding.root),'process.json'),JSON.stringify(binding));}return result;};
  await backend.evictIdle('c_requesting');
  assert.deepEqual(retired,['oldest']);assert.equal(backend.capacity.slots.has('c_oldest'),false);assert.equal(backend.capacity.slots.has('c_busy'),true);assert.equal(backend.capacity.slots.has('c_recent'),true);
  // The evicted worker exited without its own receipt: it is still settled as an ordinary stop with its credential released.
  const evicted=JSON.parse(await readFile(join(f.workspace.directory,'ghidra-native','context','c_oldest','w-oldest','stopped.json'),'utf8'));
  assert.equal(evicted.reason,'capacity_evicted');assert.equal(f.deleted.length,1);
});

test('owner disposal detaches only opened headless context workers that carry an idle lease',async t=>{
  const f=await recoveryFixture(t),backend=f.backend() as unknown as Internals;
  const context=f.workspace.context(f.scope).id,parent=join(f.workspace.directory,'ghidra-native','context',context);await mkdir(parent,{recursive:true});
  const binding={kind:'context',mode:'headless',context,pid:process.pid,root:join(parent,'w-live'),tokenSecret:'context-live',leasePort:1,idleMs:900000};
  await writeFile(join(parent,'current.json'),JSON.stringify(binding));
  assert.equal(await backend.detachable({binding}),true);
  for(const changed of [{leasePort:undefined},{mode:'gui'},{kind:'shared'},{pid:dead},{tokenSecret:'context-other'}])
    assert.equal(await backend.detachable({binding:{...binding,...changed}}),false,JSON.stringify(changed));
  // A worker whose open has not completed (no matching current receipt) still stops with its owner.
  await writeFile(join(parent,'current.json'),JSON.stringify({...binding,root:join(parent,'w-previous')}));
  assert.equal(await backend.detachable({binding}),false);
});


async function continuationFixture(t:test.TestContext){
  const f=await recoveryFixture(t),w=f.workspace,context=w.context(f.scope);
  const published=await f.sharedReceipt(2,'d'.repeat(64)),program=f.checkout.path.slice(1);
  w.saveContext(f.scope,context.generation,{nativeCheckout:{...f.checkout,state:'verified',baseVersion:2},baseRevision:2,baseSnapshot:published,complexChanges:[],scalars:[]});
  const observed={state:'checked_in',checkedOut:true,modified:false,recoverable:false,fileId:f.checkout.fileId,checkoutId:f.checkout.checkoutId,baseVersion:2,projectFiles:[program],
    saved:{fileId:f.checkout.fileId,version:2,fingerprint:'d'.repeat(64)}};
  const backend=f.backend() as unknown as {continueNative:(scope:unknown,observed:Record<string,unknown>)=>Promise<boolean>};
  return {f,w,program,observed,backend};
}
test('a verified publication continues in its kept checkout at the published version',async t=>{
  const {f,w,observed,backend}=await continuationFixture(t);
  assert.equal(await backend.continueNative(f.scope,observed),true);
  const context=w.context(f.scope),checkout=context.nativeCheckout!;
  assert.equal(checkout.state,'active');assert.equal(checkout.baseVersion,2);assert.equal(checkout.checkoutId,f.checkout.checkoutId);
  const receipt=JSON.parse(await readFile(await w.artifacts.verify(context.workingSnapshot!),'utf8'));assert.equal(receipt.fingerprint,'d'.repeat(64));assert.equal(receipt.version,2);
  assert.ok(!f.calls.some(q=>q.operation!=='status'),'No further native operation');
});
for(const [name,patch] of Object.entries({modified:{modified:true},recoverable:{recoverable:true},'other checkout':{checkoutId:99},'other version':{baseVersion:3},
  'foreign file':{projectFiles:['other.bin']},'not checked in':{state:'empty'}}))
  test('an unproved kept checkout is not continued: '+name,async t=>{
    const {f,w,observed,backend}=await continuationFixture(t),before=w.context(f.scope);
    assert.equal(await backend.continueNative(f.scope,{...observed,...patch}),false);
    assert.deepEqual(w.context(f.scope),before,'Disposal stays possible exactly as before');
  });
test('backups proved disposable by the checkout journals are pruned before continuing',async t=>{
  const {f,w,program,observed,backend}=await continuationFixture(t);
  f.server.nativeCheckout=(async(_b:unknown,q:Record<string,unknown>)=>{f.calls.push(q);
    assert.equal(q.operation,'prune-backups');assert.equal(q.verifiedVersion,2);return {...observed,state:'pruned',pruned:[program+'.keep'],projectFiles:[program]};}) as typeof f.server.nativeCheckout;
  assert.equal(await backend.continueNative(f.scope,{...observed,projectFiles:[program,program+'.keep']}),true);
  assert.equal(w.context(f.scope).nativeCheckout!.state,'active');assert.deepEqual(f.calls.map(q=>q.operation),['prune-backups']);
  // A backup that is still present after pruning keeps the old disposal path.
  const second=await continuationFixture(t);
  second.f.server.nativeCheckout=(async()=>({...second.observed,state:'pruned',pruned:[],projectFiles:[second.program,second.program+'.keep']})) as typeof second.f.server.nativeCheckout;
  assert.equal(await second.backend.continueNative(second.f.scope,{...second.observed,projectFiles:[second.program,second.program+'.keep']}),false);
});

test('a lease that accepts a request and stays silent is reported as silent at once, not waited out as a retirement',async t=>{
  const f=await recoveryFixture(t),backend=f.backend() as unknown as Internals,root=join(f.workspace.directory,'silent-root');await mkdir(root,{recursive:true});
  const pending:ServerResponse[]=[],leasePort=await leaseServer(t,(_request,response)=>{pending.push(response);});t.after(()=>{for(const response of pending)response.destroy();});
  const started=Date.now();
  await assert.rejects(backend.lease({pid:process.pid,root,tokenSecret:'context-token',leasePort},'acquire',randomUUID()),(error:unknown)=>{
    const e=error as {code:string;result:{lease:string}};return e.code==='coordinator.busy'&&e.result.lease==='silent';});
  assert.ok(Date.now()-started<12000,'No retirement wait after a timeout');
});
async function openFixture(t:test.TestContext,patch:Record<string,unknown>={}){
  const f=await recoveryFixture(t),backend=f.backend(),context=f.workspace.context(f.scope),events:string[]=[];
  // The binding names this test process: every path that would stop a worker is replaced below.
  const binding={...f.processBinding(process.pid),leasePort:1,idleMs:900000,helpers:await helperSourcesKey(),baseRevision:context.baseRevision,viewEpoch:context.viewEpoch??0,...patch};
  await writeFile(join(binding.root,'process.json'),JSON.stringify(binding));
  const state={gone:false,silent:true,verified:true as boolean,held:'held'};
  Object.assign(backend,{
    lastWorker:async()=>({binding,unfinished:false}),workerReceipt:async()=>{},parkedMarker:async()=>false,
    workerGone:async()=>state.gone,workerEnded:async()=>state.gone,retiredWorker:async()=>state.gone,
    holdLease:async()=>{events.push('hold');if(state.silent){state.silent=false;throw new CliError('Context worker lease did not answer while its process is alive; it is retained.',{code:'coordinator.busy',result:{lease:'silent'}});}return state.held;},
    verified:async()=>{events.push('verified');if(!state.verified)throw new CliError('Timed out',{code:'coordinator.timeout',result:{operation:'/mcp/instance_info'}});return {binding,http:{}};},
    retireUnresponsive:async(_scope:unknown,_binding:unknown,error:{code?:string})=>{if(error.code!=='coordinator.timeout')return false;events.push('retire-unresponsive');return true;},
    retireWorker:async(_binding:unknown,reason:string)=>{events.push('retire:'+reason);state.gone=true;return true;},
    settleRetired:async()=>{events.push('settled');return 'runtime_changed';},
    privateCopy:async()=>{events.push('launch');},stopRecord:async()=>{events.push('stop');},stopParked:async()=>{events.push('stop');},
  });
  return {f,backend,context,events,state,binding};
}
test('a silent lease of a worker that still answers is held again before the worker is used',async t=>{
  const o=await openFixture(t);
  await o.backend.open(o.f.scope);assert.deepEqual(o.events,['hold','verified','hold']);
  // A worker that answers but does not grant the hold is not used.
  o.state.silent=true;o.state.held='retiring';o.events.length=0;
  await assert.rejects(o.backend.open(o.f.scope),{code:'coordinator.busy'});assert.ok(!o.events.includes('launch'));
});
test('a silent lease of a worker that does not answer either leads to its retirement and a new launch',async t=>{
  const o=await openFixture(t);o.state.verified=false;
  await o.backend.open(o.f.scope);assert.deepEqual(o.events,['hold','verified','retire-unresponsive','launch']);
});
for(const [name,patch] of Object.entries({'no recorded helper build':{helpers:undefined},'another helper build':{helpers:'0'.repeat(64)},'another runtime':{runtimeFingerprint:'0'.repeat(64)}}))
test('a context worker with '+name+' is asked to stop and replaced, never used',async t=>{
  const o=await openFixture(t,patch);o.state.silent=false;
  await o.backend.open(o.f.scope);assert.deepEqual(o.events,['retire:runtime_changed','settled','launch']);
});
test('a self-stopped worker whose PID now belongs to another process is gone, not busy',async t=>{
  const f=await recoveryFixture(t),context=f.workspace.context(f.scope).id;
  const backend=f.backend() as unknown as Internals&{retiredInventoryWorker:(binding:unknown)=>Promise<boolean>};
  const root=join(f.workspace.directory,'ghidra-native','context',context,'w-reused');await mkdir(root,{recursive:true});
  // The PID is alive (reused by this test process); the supervisor proves a different birth.
  const binding={kind:'context',mode:'headless',context,target:f.scope.target,pid:process.pid,root,tokenSecret:'context-'+randomUUID(),leasePort:await closedPort()};
  await writeFile(join(root,'process.json'),JSON.stringify(binding));
  await writeFile(join(root,'idle-exit.json'),JSON.stringify({schema:1,pid:process.pid,at:new Date().toISOString(),idleMs:900000,reason:'idle_timeout'}));
  backend.retiredInventoryWorker=async()=>true;
  const started=Date.now();assert.equal((await backend.lease(binding,'acquire',randomUUID())).state,'gone');assert.ok(Date.now()-started<5000,'No wait for an unrelated process');
  assert.equal(await backend.settleRetired(binding),'idle_timeout');assert.ok(f.deleted.includes(binding.tokenSecret));
});

test('a worker is parked only after its project lock is proved released on disk',async t=>{
  const f=await recoveryFixture(t),backend=f.backend() as unknown as {park:(record:unknown)=>Promise<boolean>;parkedMarker:(binding:unknown)=>Promise<boolean>;parkedState:(binding:unknown)=>Promise<string|undefined>;parkWaitMs:number;lease:(...args:unknown[])=>Promise<unknown>};
  backend.parkWaitMs=300;let scripts=0;const actions:string[]=[];
  const lease=async(_binding:unknown,action:unknown,holder:unknown)=>{actions.push(String(action));if(action==='park_held')assert.equal(holder,'holder-of-this-command');return {state:action==='park_held'&&scripts?'locked':'held'};};backend.lease=lease;
  const root=join(f.workspace.directory,'park-root');await mkdir(root,{recursive:true});
  const binding={kind:'context',mode:'headless',leasePort:1,root,pid:process.pid,tokenSecret:'context-'+randomUUID()};
  // Parking belongs to the command's own hold: the worker forgets it when that hold ends.
  assert.equal(await backend.park({binding,http:{call:async()=>{throw Error('no hold, no close');}}}),false);assert.deepEqual(actions,[]);
  const park=(record:unknown)=>withWorkerLeases(async()=>{holdWorkerLease(root,{holder:'holder-of-this-command',renew:async()=>{},release:async()=>{}});return backend.park(record);});
  const locks=async()=>{await writeFile(join(root,'view.lock'),'');await writeFile(join(root,'view.lock~'),'');};
  const {rm:remove}=await import('node:fs/promises');let calls=0;
  await locks();
  assert.equal(await park({binding,http:{call:async(path:string)=>{calls++;assert.equal(path,'/close_project');await remove(join(root,'view.lock'));await remove(join(root,'view.lock~'));return {success:true};}}}),true);
  assert.equal(await backend.parkedState(binding),'closed');assert.equal(await backend.parkedMarker({...binding,pid:process.pid+1}),false);
  // The bridge reports success even when closing failed: a remaining lock is never a parked worker. The marker,
  // written before the close, stays so that this worker is reopened or stopped even if the command ends here.
  await remove(join(root,'parked.json'));await locks();
  actions.length=0;assert.equal(await park({binding,http:{call:async()=>({success:true})}}),false);assert.equal(await backend.parkedMarker(binding),true);
  assert.deepEqual(actions,['park_held']);assert.equal(await backend.parkedState(binding),'closing','A close that was not proved is never recorded as closed');
  // An interrupted close may have closed the project: the marker already exists when the close is sent.
  await remove(join(root,'parked.json'));
  assert.equal(await park({binding,http:{call:async()=>{assert.equal(await backend.parkedMarker(binding),true);throw Error('close interrupted');}}}),false);
  assert.equal(await backend.parkedState(binding),'closing');await remove(join(root,'parked.json'));
  // A helper script that a timed-out command abandoned may still use the program: the project is not closed under it.
  scripts=1;
  assert.equal(await park({binding,http:{call:async()=>{calls++;return {};}}}),false);
  backend.lease=async()=>{throw new Error('lease unreachable');};assert.equal(await park({binding,http:{call:async()=>{calls++;return {};}}}),false);
  backend.lease=lease;scripts=0;
  // A worker that ran agent code is never parked (agent threads or objects may survive a project close).
  await writeFile(join(root,'agent-code.json'),JSON.stringify({schema:1,pid:binding.pid,tokenSecret:binding.tokenSecret}));
  assert.equal(await park({binding,http:{call:async()=>{calls++;return {};}}}),false);await remove(join(root,'agent-code.json'));
  // Workers without cool-down (GUI, older builds) are never parked.
  assert.equal(await park({binding:{...binding,leasePort:undefined},http:{call:async()=>{calls++;return {};}}}),false);assert.equal(calls,1);
});

async function parkedFixture(t:test.TestContext,pid:number){
  const f=await recoveryFixture(t),w=f.workspace,context=w.context(f.scope);
  Object.assign(f.server,{fork(){return f.server;}});
  w.saveContext(f.scope,context.generation,{complexChanges:[],scalars:[],viewEpoch:3,baseRevision:1});
  const binding={...f.processBinding(pid),leasePort:1,viewEpoch:2,baseRevision:1};
  await writeFile(join(f.checkout.root,'process.json'),JSON.stringify(binding));
  await writeFile(join(w.directory,'ghidra-native','context',context.id,'current.json'),JSON.stringify(binding));
  await writeFile(join(f.checkout.root,'parked.json'),JSON.stringify({schema:2,closed:true,pid,tokenSecret:binding.tokenSecret,at:new Date().toISOString()}));
  const backend=f.backend() as unknown as {resumeParked:(scope:unknown)=>Promise<void>};
  return {f,w,context,binding,backend};
}
test('a parked worker reopens its project at the new base and serves again',async t=>{
  const {f,w,context,binding,backend}=await parkedFixture(t,process.pid);const paths:string[]=[];
  const port=Number(new URL(binding.endpoint).port),target=w.target(f.scope.target);
  const leases:string[]=[];
  t.mock.method(globalThis,'fetch',async(input:string|URL,init?:RequestInit)=>{
    const path=new URL(String(input)).pathname;paths.push(path);
    if(path==='/insight/lease'){leases.push(String(JSON.parse(String(init?.body)).action));return Response.json({state:'held',pid:process.pid,holders:1,idleForMs:0});}
    const reply:Record<string,unknown>=path==='/mcp/schema'?{tools:[['/open_project',['path']],['/open_program',['path']],['/get_program_options',['program','group']],['/get_metadata',['program']]]
        .map(([p,params])=>({path:p,method:'GET',params:(params as string[]).map(name=>({name,source:'query'}))}))}:
      path==='/mcp/instance_info'?{pid:process.pid,tcp_port:port,project_path:join(f.checkout.root,'view')}:
      path==='/open_program'||path==='/insight/open'?{success:true,path:binding.program,read_only:false}:
      path==='/get_program_options'?{options:[{name:'Executable SHA256',value:target.binarySha256}]}:{success:true};
    return Response.json(reply);
  });
  // A cached record from the (cancelled) command must not be reused for the reopen.
  (backend as unknown as {running:Map<string,unknown>}).running.set(binding.root,{binding,http:{call:async()=>{throw Error('cancelled command bridge');}}});
  // Reopening saves, so the resuming command holds the worker first (a replayed request has no earlier hold).
  await withWorkerLeases(()=>backend.resumeParked(f.scope));
  // The leased worker reopens its program through its own listener, which writes nothing.
  assert.deepEqual(paths.filter(p=>p.startsWith('/open')||p==='/insight/open'),['/open_project','/insight/open']);
  assert.equal(leases[0],'acquire');assert.ok(paths.indexOf('/insight/lease')<paths.indexOf('/open_project'));
  // A hold kept from before the native operation may have expired in the worker: it is reaffirmed there, not trusted.
  await writeFile(join(f.checkout.root,'parked.json'),JSON.stringify({schema:2,closed:true,pid:process.pid,tokenSecret:binding.tokenSecret,at:new Date().toISOString()}));
  leases.length=0;paths.length=0;
  await withWorkerLeases(async()=>{holdWorkerLease(binding.root,{holder:'kept-hold',renew:async()=>{},release:async()=>{leases.push('release');}});await backend.resumeParked(f.scope);});
  assert.equal(leases[0],'renew');assert.ok(paths.indexOf('/insight/lease')<paths.indexOf('/open_project'));
  assert.ok(leases.includes('unpark'),'The reopened worker admits helper scripts again');assert.equal(leases.at(-1),'release');
  const current=JSON.parse(await readFile(join(w.directory,'ghidra-native','context',context.id,'current.json'),'utf8'));
  assert.equal(current.viewEpoch,3,'The binding follows the new view, so the next command reuses this worker');
  assert.equal(w.context(f.scope).state,'ready');
  await assert.rejects(readFile(join(f.checkout.root,'parked.json')),'The parked marker is gone');
  const lifecycle=JSON.parse(await readFile(join(w.directory,'diagnostics','lifecycle',context.id+'.json'),'utf8'));
  assert.equal(lifecycle.at(-1).event,'restore');
});
test('a worker whose close was never proved is stopped, not reopened, and stays marked until it is',async t=>{
  const {f,binding,backend}=await parkedFixture(t,process.pid);const paths:string[]=[],marker=join(f.checkout.root,'parked.json');
  t.mock.method(globalThis,'fetch',async(input:string|URL)=>{
    const path=new URL(String(input)).pathname;paths.push(path);
    // A command still holds the worker, so it cannot be retired yet.
    return path==='/insight/lease'?Response.json({state:'held',pid:process.pid,holders:1},{status:423}):Response.json({success:true});
  });
  // The close may still complete: reopening now could end with a closed project and no marker. A schema 1 marker
  // proves nothing either, since some builds wrote it before the close was sent.
  for(const unproved of [{schema:2,closed:false},{schema:1}]){
    const text=JSON.stringify({...unproved,pid:process.pid,tokenSecret:binding.tokenSecret,at:new Date().toISOString()});await writeFile(marker,text);
    await assert.rejects(backend.resumeParked(f.scope),(error:unknown)=>(error as {code:string}).code==='coordinator.busy');
    assert.equal(paths.some(path=>path.startsWith('/open')),false);
    assert.equal(await readFile(marker,'utf8'),text,'The marker outlives a stop that did not happen');
  }
  // A damaged marker may be this worker's own pending close: it counts as closing, never as absent or as another worker's.
  const state=(backend as unknown as {parkedState:(binding:unknown)=>Promise<string|undefined>}).parkedState.bind(backend);
  for(const damaged of ['{','{}',JSON.stringify({schema:2,closed:true,pid:process.pid}),JSON.stringify({schema:2,closed:true,pid:'x',tokenSecret:binding.tokenSecret}),
    JSON.stringify({schema:2,closed:true,pid:process.pid,tokenSecret:''}),JSON.stringify({schema:2,closed:true,pid:0,tokenSecret:binding.tokenSecret}),JSON.stringify({schema:2,closed:true,pid:-1,tokenSecret:binding.tokenSecret})]){
    await writeFile(marker,damaged);assert.equal(await state(binding),'closing');
    await assert.rejects(backend.resumeParked(f.scope),(error:unknown)=>(error as {code:string}).code==='coordinator.busy');assert.equal(paths.some(path=>path.startsWith('/open')),false);
  }
  // A well-formed marker of another worker is not this worker's; a proved close is recognised.
  await writeFile(marker,JSON.stringify({schema:2,closed:true,pid:process.pid,tokenSecret:'context-'+randomUUID()}));assert.equal(await state(binding),undefined);
  // A GUI or unleased worker is never parked, so no marker, readable or not, makes it a worker to stop.
  await writeFile(marker,'{');for(const never of [{mode:'gui'},{leasePort:undefined},{kind:'shared'}])assert.equal(await state({...binding,...never}),undefined);
  await writeFile(marker,JSON.stringify({schema:2,closed:true,pid:process.pid,tokenSecret:binding.tokenSecret}));assert.equal(await state(binding),'closed');
  // Nothing runs in a marked worker until it is reopened or stopped.
  await assert.rejects((backend as unknown as {selected:(scope:unknown)=>Promise<unknown>}).selected(f.scope),(error:unknown)=>(error as {code:string}).code==='coordinator.busy');
});
test('a parked worker that cannot continue becomes an ordinary stop',async t=>{
  const {f,backend}=await parkedFixture(t,dead);
  await backend.resumeParked(f.scope);
  const stopped=JSON.parse(await readFile(join(f.checkout.root,'stopped.json'),'utf8'));
  assert.equal(stopped.reason,'view_replaced');assert.equal(stopped.pid,dead);
  await assert.rejects(readFile(join(f.checkout.root,'parked.json')));
});

test('a park that does not complete stops the worker as parked, and an unstoppable worker leaves the Update not sent',async t=>{
  const f=await recoveryFixture(t),context=f.workspace.context(f.scope);
  const backend=f.backend() as unknown as Record<string,(...args:unknown[])=>Promise<unknown>>&{updateNative:(scope:unknown,request:string)=>Promise<unknown>};
  const binding={...f.processBinding(process.pid),leasePort:1},calls:string[]=[];let marked=true,stoppable=true;
  Object.assign(backend,{
    open:async()=>context,selected:async()=>({binding,http:{}}),capture:async()=>({}),park:async()=>false,
    parkedMarker:async()=>marked,
    // A marked worker may have closed its project: it is never asked to prove an open one.
    stopParked:async()=>{calls.push('stopParked');if(!stoppable)throw Object.assign(new Error('A parked context worker is still held by a command; retry after it ends.'),{code:'coordinator.busy'});},
    stopRecord:async()=>{calls.push('stopRecord');},
    notSent:async(_phase:unknown,_checkout:unknown,_request:unknown,action:()=>Promise<unknown>)=>action(),
    nativeOwner:async()=>({root:'root',owner:{},binding:{}}),server:()=>({nativeCheckout:async()=>{calls.push('update');return {};}}),applyNativeUpdate:async()=>'applied',
  });
  assert.equal(await backend.updateNative(f.scope,'q_'+randomUUID()),'applied');assert.deepEqual(calls,['stopParked','update']);
  calls.length=0;marked=false;assert.equal(await backend.updateNative(f.scope,'q_'+randomUUID()),'applied');assert.deepEqual(calls,['stopRecord','update']);
  // A park that fails with an error (for example an unwritable marker) is a park that did not complete.
  calls.length=0;backend.park=async()=>{throw Object.assign(new Error('EACCES'),{code:'EACCES'});};
  assert.equal(await backend.updateNative(f.scope,'q_'+randomUUID()),'applied');assert.deepEqual(calls,['stopRecord','update']);
  // Nothing was dispatched: the request is settled as not sent instead of an unknown outcome without a journal.
  calls.length=0;marked=true;stoppable=false;
  await assert.rejects(backend.updateNative(f.scope,'q_'+randomUUID()),(error:unknown)=>{
    const e=error as {code:string;result:{phase:string}};return e.code==='coordinator.notSent'&&e.result.phase==='update';});
  assert.deepEqual(calls,['stopParked']);
  // An unreachable server is found before dispatch: nothing is sent, and the refusal keeps its cause, memory diagnosis and next step.
  calls.length=0;marked=false;
  backend.nativeOwner=async()=>{throw new CliError('The shared server is not reachable.',{code:'coordinator.blocked',next:[['insight-cli','ghidra','server','status']],result:{memory:'exhausted',memoryCause:'synthetic cause'}});};
  await assert.rejects(backend.updateNative(f.scope,'q_'+randomUUID()),(error:unknown)=>{
    const e=error as CliError&{result:{phase:string;cause:{code:string};memory:string;memoryCause:string}};
    return e.code==='coordinator.notSent'&&e.result.cause.code==='coordinator.blocked'&&e.result.memory==='exhausted'&&e.result.memoryCause==='synthetic cause'&&JSON.stringify(e.next).includes('"server","status"');});
  assert.deepEqual(calls,['stopRecord']);
  // A private save whose reply was lost is an unresolved effect on the context: it keeps its own outcome.
  backend.capture=async()=>{throw new CliError('Ghidra request /save_program exceeded 120 seconds; its outcome may require reconciliation.',{code:'coordinator.timeout'});};
  await assert.rejects(backend.updateNative(f.scope,'q_'+randomUUID()),(error:unknown)=>(error as {code:string}).code==='coordinator.timeout');
  // A lost reply while the context is opened keeps its own outcome as well; a plain local failure is not sent.
  backend.open=async()=>{throw new CliError('Ghidra request /open_program was cancelled; its outcome may require reconciliation.',{code:'coordinator.cancelled'});};
  await assert.rejects(backend.updateNative(f.scope,'q_'+randomUUID()),(error:unknown)=>(error as {code:string}).code==='coordinator.cancelled');
  // While the context is opened the worker may rewrite the saved program: only a refusal that names itself settles the
  // request. A failed, unusable or mismatching reply, and an oversized one, keep their own outcome.
  const {oversizedReplies}=await import('../src/transport.js'),oversized=new CliError('Ghidra response exceeded one MiB.',{code:'coordinator.limit'});oversizedReplies.add(oversized);
  for(const kept of [new CliError('Ghidra bridge rejected the operation.',{code:'coordinator.remote'}),new CliError('Expected a JSON object.',{code:'coordinator.invalid'}),
      new CliError('Native checkout did not reopen its saved writable program.',{code:'coordinator.binding'}),oversized,Object.assign(new Error('ENOENT: private path'),{code:'ENOENT'})]){
    backend.open=async()=>{throw kept;};await assert.rejects(backend.updateNative(f.scope,'q_'+randomUUID()),(error:unknown)=>error===kept);
  }
  // A full worker pool refuses before anything is launched.
  backend.open=async()=>{throw new CliError('Owned context capacity is occupied; close a saved context before opening another.',{code:'coordinator.limit'});};
  await assert.rejects(backend.updateNative(f.scope,'q_'+randomUUID()),(error:unknown)=>{
    const e=error as {code:string;result:{cause:{code:string}}};return e.code==='coordinator.notSent'&&e.result.cause.code==='coordinator.limit';});
  // A save that was confirmed followed by a definite refusal of its inspection is not sent; an unusable reply is not definite.
  backend.open=async()=>context;backend.capture=async()=>{throw new CliError('The context worker refused the helper script before running it; run the command again.',{code:'coordinator.busy'});};
  await assert.rejects(backend.updateNative(f.scope,'q_'+randomUUID()),(error:unknown)=>(error as {code:string;result:{cause:{code:string}}}).code==='coordinator.notSent'&&(error as {result:{cause:{code:string}}}).result.cause.code==='coordinator.busy');
  backend.capture=async()=>{throw new CliError('Ghidra bridge returned an empty body.',{code:'coordinator.malformed'});};
  await assert.rejects(backend.updateNative(f.scope,'q_'+randomUUID()),(error:unknown)=>(error as {code:string}).code==='coordinator.malformed');
  // Through the real save: a reply that does not acknowledge the save, whatever its shape, keeps its own outcome.
  const real=Object.getPrototypeOf(backend) as Record<string,(...args:unknown[])=>Promise<unknown>>;
  backend.capture=real.capture!;
  for(const reply of ['not json',{success:false},{}]){
    backend.selected=async()=>({binding,http:{call:async(path:unknown)=>{assert.equal(path,'/save_program');return reply;}}});
    await assert.rejects(backend.updateNative(f.scope,'q_'+randomUUID()),(error:unknown)=>['coordinator.invalid','coordinator.save'].includes((error as {code:string}).code));
  }
  // Through the real journal wrapper: a refusal settled before dispatch keeps its own cause and is not wrapped again.
  backend.selected=async()=>({binding,http:{}});backend.capture=async()=>({});backend.notSent=real.notSent!;calls.length=0;
  backend.nativeOwner=async()=>{throw new CliError('The native helper ran out of memory.',{code:'tool.exit.code',result:{memory:'exhausted',memoryCause:'synthetic cause'}});};
  await assert.rejects(backend.updateNative(f.scope,'q_'+randomUUID()),(error:unknown)=>{
    const e=error as {code:string;result:{phase:string;cause:{code:string};memoryCause:string}};
    return e.code==='coordinator.notSent'&&e.result.phase==='update'&&e.result.cause.code==='tool.exit.code'&&e.result.memoryCause==='synthetic cause';});
  assert.equal(calls.includes('update'),false);
  // Through the real stop of a marked worker: a refused retirement left the worker as it was (not sent), while a
  // worker that accepted it and is not proved gone may still be saving on its way out (its own outcome).
  backend.park=async()=>false;marked=true;backend.stopParked=real.stopParked!;backend.retireWorker=real.retireWorker!;
  backend.nativeOwner=async()=>({root:'root',owner:{},binding:{}});
  backend.lease=async()=>({state:'locked',holders:1});
  await assert.rejects(backend.updateNative(f.scope,'q_'+randomUUID()),(error:unknown)=>(error as {code:string;result:{cause:{code:string}}}).code==='coordinator.notSent'&&(error as {result:{cause:{code:string}}}).result.cause.code==='coordinator.busy');
  // A retirement request without a usable answer may have been accepted before the answer was lost.
  backend.lease=async()=>{throw new CliError('Context worker lease is unreachable while its process is alive; it is retained.',{code:'coordinator.busy'});};
  await assert.rejects(backend.updateNative(f.scope,'q_'+randomUUID()),(error:unknown)=>(error as {code:string;message:string}).code==='coordinator.busy'&&/unreachable/.test((error as Error).message));
  backend.lease=async()=>({state:'idle'});backend.awaitExit=async()=>false;
  await assert.rejects(backend.updateNative(f.scope,'q_'+randomUUID()),(error:unknown)=>(error as {code:string;message:string}).code==='coordinator.busy'&&/has not exited yet/.test((error as Error).message));
});
