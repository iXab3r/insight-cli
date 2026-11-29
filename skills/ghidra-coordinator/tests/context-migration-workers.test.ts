import test from 'node:test';
import assert from 'node:assert/strict';
import {spawn} from 'node:child_process';
import {mkdir,readFile,writeFile} from 'node:fs/promises';
import {join} from 'node:path';
import {recoveryFixture} from './scoped-recovery-fixture.js';

async function endedPid(){
  const child=spawn(process.execPath,['-e','process.exit(0)'],{stdio:'ignore'});
  await new Promise<void>((ok,bad)=>{child.once('exit',()=>ok());child.once('error',bad);});return child.pid!;
}

for(const program of ['program','/program'])for(const ready of [false,true])for(const transition of [false,true])
test(`retired legacy ${program} survives native continuation and owner restart (ready: ${ready}, migration: ${transition})`,async t=>{
  const f=await recoveryFixture(t),parent=join(f.checkout.root,'..'),legacy=join(parent,'w-legacy');await mkdir(legacy);
  const binding={...f.processBinding(await endedPid(),legacy),program},processPath=join(legacy,'process.json');
  const processBytes=JSON.stringify(binding),stoppedBytes=JSON.stringify({pid:binding.pid,tokenSecret:binding.tokenSecret});
  await writeFile(processPath,processBytes);await writeFile(join(legacy,'stopped.json'),stoppedBytes);
  const current=join(parent,'current.json');if(ready)await writeFile(current,processBytes);
  if(transition){
    let context=f.workspace.context(f.scope);
    f.workspace.saveContext(f.scope,context.generation,{state:'stopped',nativeCheckout:undefined,workingSnapshot:f.shared,baseSnapshot:f.shared,scalars:[],complexChanges:[]});
    f.workspace.resetMigratedContext(f.scope);context=f.workspace.context(f.scope);
    assert.equal(context.nativeCheckout,undefined);assert.equal(context.workingSnapshot,undefined);
    // The native boundary is mocked; the actual workspace transition keeps the same selector.
    f.workspace.saveContext(f.scope,context.generation,{state:'stopped',nativeCheckout:f.checkout,baseRevision:1,baseSnapshot:f.shared,workingSnapshot:f.local,complexChanges:['private-edit']});
  }
  const before=f.workspace.context(f.scope);
  for(const restart of [false,true]){
    if(restart)f.restart();const backend=f.backend();let copies=0;
    Object.assign(backend,{privateCopy:async(context:typeof before,snapshot:unknown)=>{
      copies++;assert.deepEqual(context.nativeCheckout,before.nativeCheckout);assert.deepEqual(snapshot,before.workingSnapshot);
    }});
    assert.equal(await backend.closed(f.scope),true);
    assert.equal(await (backend as any).neverStartedOrClosed(f.workspace.context(f.scope)),true);
    await (backend as any).inventory();assert.equal((backend as any).capacity.slots.has(f.scope.id),false);
    await backend.open(f.scope);assert.equal(copies,1);
    assert.deepEqual(f.workspace.context(f.scope).nativeCheckout,before.nativeCheckout);
    assert.deepEqual(f.workspace.context(f.scope).workingSnapshot,before.workingSnapshot);
    assert.equal(await readFile(processPath,'utf8'),processBytes);
    assert.equal(await readFile(join(legacy,'stopped.json'),'utf8'),stoppedBytes);
    if(ready)assert.equal(await readFile(current,'utf8'),processBytes);
  }
  assert.deepEqual(f.calls,[]);assert.deepEqual(f.deleted,[]);
  assert.equal(await readFile(f.bytes,'utf8'),'synthetic saved local program bytes');
});

for(const program of ['program','/program'])test(`a live legacy ${program} cannot be ignored after migration`,async t=>{
  const f=await recoveryFixture(t),legacy=join(f.checkout.root,'..','w-legacy-live');await mkdir(legacy);
  const binding={...f.processBinding(process.pid,legacy),program},bytes=JSON.stringify(binding),path=join(legacy,'process.json');
  await writeFile(path,bytes);await writeFile(join(legacy,'stopped.json'),JSON.stringify({pid:binding.pid,tokenSecret:binding.tokenSecret}));
  await writeFile(join(legacy,'..','current.json'),bytes);const backend=f.backend();let copies=0;
  Object.assign(backend,{privateCopy:async()=>{copies++;throw Error('Unproved replacement reached');}});
  await assert.rejects(backend.closed(f.scope),/not proved stopped/);
  await assert.rejects(backend.open(f.scope),/not proved stopped/);
  await assert.rejects((backend as any).inventory(),/not proved stopped/);
  assert.equal(copies,0);assert.deepEqual(f.calls,[]);assert.deepEqual(f.deleted,[]);
  assert.equal(await readFile(path,'utf8'),bytes);assert.equal(await readFile(f.bytes,'utf8'),'synthetic saved local program bytes');
  process.kill(process.pid,0);
});

for(const field of ['target','session','endpoint'] as const)test(`retired legacy ${field} still requires exact ownership`,async t=>{
  const f=await recoveryFixture(t),legacy=join(f.checkout.root,'..','w-legacy-foreign');await mkdir(legacy);
  const binding={...f.processBinding(await endedPid(),legacy),program:'/program',
    ...field==='endpoint'?{endpoint:'http://remote.invalid:19091'}:{[field]:'foreign'}};
  const bytes=JSON.stringify(binding),path=join(legacy,'process.json');await writeFile(path,bytes);
  const backend=f.backend();await assert.rejects(backend.closed(f.scope),{code:'coordinator.binding'});
  await assert.rejects((backend as any).inventory(),{code:'coordinator.binding'});
  assert.equal(await readFile(path,'utf8'),bytes);assert.deepEqual(f.calls,[]);assert.deepEqual(f.deleted,[]);
});
