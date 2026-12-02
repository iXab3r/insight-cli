import test from 'node:test';
import assert from 'node:assert/strict';
import {createServer,type IncomingMessage,type ServerResponse} from 'node:http';
import {withWorkerLeases,holdWorkerLease,dropWorkerLease} from '../src/worker-lease.js';
import {recoveryFixture} from './scoped-recovery-fixture.js';

test('a command renews held worker leases once more when it ends and not after a drop',async()=>{
  const renewed:string[]=[];
  await withWorkerLeases(async()=>{
    holdWorkerLease('a',async()=>{renewed.push('a');});holdWorkerLease('b',async()=>{renewed.push('b');});
    holdWorkerLease('a',async()=>{renewed.push('a2');});dropWorkerLease('b');
  });
  assert.deepEqual(renewed,['a2']);
  // Outside a command nothing is retained and a failing renewal never fails the command.
  holdWorkerLease('outside',async()=>{throw Error('never called');});
  assert.equal(await withWorkerLeases(async()=>{holdWorkerLease('x',async()=>{throw Error('renewal failed');});return 7;}),7);
});

async function leaseServer(t:test.TestContext,handler:(request:IncomingMessage,response:ServerResponse)=>void){
  const server=createServer(handler);await new Promise<void>(ok=>server.listen(0,'127.0.0.1',ok));t.after(()=>new Promise<void>(ok=>server.close(()=>ok())));
  const address=server.address();if(!address||typeof address==='string')throw Error('No port');return address.port;
}
test('lease renewal distinguishes held, retiring, foreign and lease-less workers',async t=>{
  const f=await recoveryFixture(t),backend=f.backend() as unknown as {renewLease:(binding:Record<string,unknown>)=>Promise<string>};
  const binding={pid:process.pid,root:'unused',tokenSecret:'context-token'};
  let reply:{status:number;body:Record<string,unknown>}={status:200,body:{state:'held',pid:process.pid}},authorization:string|undefined;
  const leasePort=await leaseServer(t,(request,response)=>{authorization=request.headers.authorization;response.writeHead(reply.status,{'Content-Type':'application/json'});response.end(JSON.stringify(reply.body));});
  assert.equal(await backend.renewLease(binding),'absent');
  assert.equal(await backend.renewLease({...binding,leasePort}),'held');assert.equal(authorization,'Bearer synthetic-private-token');
  reply={status:409,body:{state:'retiring',pid:process.pid}};assert.equal(await backend.renewLease({...binding,leasePort}),'retiring');
  reply={status:200,body:{state:'held',pid:process.pid+1}};await assert.rejects(backend.renewLease({...binding,leasePort}),/different process/);
  // A closed listener of a process that is gone is a completed retirement.
  const probe=createServer();await new Promise<void>(ok=>probe.listen(0,'127.0.0.1',ok));
  const address=probe.address(),closed=address&&typeof address!=='string'?address.port:0;await new Promise<void>(ok=>probe.close(()=>ok()));
  assert.equal(await backend.renewLease({...binding,pid:2147483646,leasePort:closed}),'retiring');
});

test('owner disposal detaches only opened headless context workers that carry an idle lease',async t=>{
  const f=await recoveryFixture(t),backend=f.backend() as unknown as {detachable:(record:{binding:Record<string,unknown>})=>Promise<boolean>};
  const {mkdir,writeFile}=await import('node:fs/promises'),{join}=await import('node:path');
  const context=f.workspace.context(f.scope).id,parent=join(f.workspace.directory,'ghidra-native','context',context);await mkdir(parent,{recursive:true});
  const binding={kind:'context',mode:'headless',context,pid:process.pid,root:join(parent,'w-live'),tokenSecret:'context-live',leasePort:1,idleMs:900000};
  await writeFile(join(parent,'current.json'),JSON.stringify(binding));
  assert.equal(await backend.detachable({binding}),true);
  for(const changed of [{leasePort:undefined},{mode:'gui'},{kind:'shared'},{pid:2147483646},{tokenSecret:'context-other'}])
    assert.equal(await backend.detachable({binding:{...binding,...changed}}),false,JSON.stringify(changed));
  // A worker whose open has not completed (no matching current receipt) still stops with its owner.
  await writeFile(join(parent,'current.json'),JSON.stringify({...binding,root:join(parent,'w-previous')}));
  assert.equal(await backend.detachable({binding}),false);
});
