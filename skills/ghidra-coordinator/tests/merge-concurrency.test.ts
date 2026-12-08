import assert from 'node:assert/strict';
import test from 'node:test';
import {Coordinator} from '../src/core/coordinator.js';
import {FakeNative} from './hub-fakes.js';
import {cliFixture} from './ledger-fixture.js';

test('independent RPC clients can read another checkout and the ledger during a merge', {timeout:20_000}, async t=>{
  const native=new FakeNative();
  native.workerOps=true;
  const {f,app,target}=await cliFixture(t,24442,undefined,async()=>({native,runtimeFingerprint:'fp-1'}));
  const open=async()=>{
    const result=await f.json(app,['ghidra','open','--target',target.target,'--session','new']) as {session:string};
    return ['--target',target.target,'--session',result.session];
  };
  const first=await open();
  const [worker]=native.workers.values();
  await worker!.request('POST','/set',{field:'label',value:'fixture'});
  const second=await open();
  await f.json(app,['work','create','--plan','demo','--target',target.target,'--name','Fixture']);

  const start=performance.now();
  const mark=(event:string)=>t.diagnostic(`+${Math.round(performance.now()-start)} ms ${event}`);
  let entered!:()=>void,release!:()=>void;
  const held=new Promise<void>(resolve=>{entered=resolve;});
  const resumed=new Promise<void>(resolve=>{release=resolve;});
  t.signal.addEventListener('abort',release,{once:true});
  const checkin=worker!.checkin!;
  worker!.checkin=async(...args)=>{
    mark('native check-in held');
    entered();
    await resumed;
    return checkin(...args);
  };
  // Each call opens its own JSON-RPC stream to the same application.
  const request=async(label:string,argv:string[])=>{
    mark(label+' sent');
    const [frame]=await f.rpc(app,[argv]) as {result:Record<string,unknown>;error?:unknown}[];
    assert.ok(frame && !frame.error,JSON.stringify(frame?.error));
    mark(label+' completed');
    return frame.result;
  };
  const merge=request('merge',['ghidra','merge',...first]);
  await Promise.race([held,merge.then(()=>assert.fail('merge skipped check-in'))]);
  let dispatched!:()=>void;
  const atCoordinator=new Promise<void>(resolve=>{dispatched=resolve;});
  const originalStatus=Coordinator.prototype.status;
  t.mock.method(Coordinator.prototype,'status',function(this:Coordinator,...args:Parameters<typeof originalStatus>){
    mark('same-checkout status at coordinator');
    dispatched();
    return originalStatus.apply(this,args);
  });
  let statusCompleted=false;
  const status=request('same-checkout status',['ghidra','status',...first]).then(result=>{statusCompleted=true;return result;});
  try {
    await Promise.race([atCoordinator,status.then(()=>assert.fail('status skipped coordinator'))]);
    const [read,brief]=await Promise.all([
      request('other-checkout read',['ghidra','memory','list',...second]),
      request('ledger brief',['work','brief','--plan','demo']),
    ]);
    assert.ok(read.value);
    assert.equal(brief.trackedFunctions,0);
    assert.equal(statusCompleted,false);
  } finally {
    mark('native check-in released');
    release();
  }
  assert.equal((await merge).version,2);
  assert.equal((await status).version,2);
});
