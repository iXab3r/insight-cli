import test from 'node:test';
import assert from 'node:assert/strict';
import {readFile,writeFile,mkdtemp,mkdir,rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join,resolve} from 'node:path';
import {randomUUID} from 'node:crypto';
import {CliError} from '@eyeauras/cli-factory';
import {Research} from '../src/research.js';
import {GhidraServer} from '../src/server.js';
import {digest} from '../src/model.js';
import {recoveryFixture} from './scoped-recovery-fixture.js';

/**
 * A native helper that ended before completing its operation (for example out of memory) leaves no journal, or only
 * its intent. Such an Update or check-in is settled as never sent only with every proof; anything less stays frozen.
 */
async function unsentFixture(t:test.TestContext,journal:'absent'|'intent'){
  const f=await recoveryFixture(t),w=f.workspace,q=w.reserveRequest(f.scope,'ghidra.merge',{},'lost-checkin').request;
  w.startRequest(q.id,{kind:'native-merge'});w.beginPublication(f.scope,q.id,1,f.local);w.publicationIntent(q.id);
  w.recordRequest(q.id,'unknown',{state:'unknown'});w.unknownPublication(q.id,{state:'unknown'});
  const request={root:f.checkout.root,owner:f.owner,operation:'checkin',fileId:f.checkout.fileId,checkoutId:f.checkout.checkoutId,
    request:q.id,fingerprint:f.saved.fingerprint,expectedVersion:1};
  // The intent the helper writes immediately before checkin(): no result, the check-in marker set.
  const intent:any={request,before:f.saved,checkoutId:3,baseVersion:1,headVersion:1,backupAbsent:true,backupBeforeFileId:null,backupExpected:false,marker:'insight native '+q.id};
  const path=join(f.checkout.root,'operations',q.id+'-checkin.json');if(journal==='intent')await writeFile(path,JSON.stringify(intent));
  // The server never saw the check-in: history holds only the base version.
  f.state.history={...f.state.history,version:1,versions:[{version:1,comment:'insight target '+f.target.id}]};
  return {...f,q,intent,path};
}
const reconcile=async(f:Awaited<ReturnType<typeof unsentFixture>>)=>{const backend=f.backend();await new Research(f.workspace,async()=>backend).reconcileRequests(f.scope,backend);};

for(const journal of ['absent','intent'] as const)test(`a check-in whose helper ended with its journal ${journal} is settled as not sent and reopens the lane`,async t=>{
  const f=await unsentFixture(t,journal),before=f.workspace.context(f.scope),original=journal==='intent'?await readFile(f.path,'utf8'):undefined;
  await reconcile(f);
  const w=f.workspace,result:any=w.request(f.q.id).result;
  assert.equal(w.request(f.q.id).state,'failed');assert.equal(result.state,'not_published');assert.equal(result.reason,'not_sent');assert.equal(result.pendingChanges,1);
  assert.equal(w.publication(f.q.id).state,'conflict');assert.equal(w.model(f.scope.target).state,'ready');assert.equal(w.model(f.scope.target).sharedRevision,1);
  assert.equal(w.activePublication(f.scope.target),undefined);assert.deepEqual(w.context(f.scope),before,'Private work and checkout are retained');
  if(original)assert.equal(await readFile(f.path,'utf8'),original,'The journal is preserved');
  assert.ok(f.calls.every(q=>['verify','history','status'].includes(String(q.operation))),'Readback only');
});

const freezes:Record<string,(f:Awaited<ReturnType<typeof unsentFixture>>)=>Promise<void>|void>={
  'a writer process may still be alive':f=>{f.state.writersSettled=false;},
  'the server history carries its marker':f=>{f.state.history.versions=[{version:1,comment:'initial'},{version:2,comment:'insight native '+f.q.id}];},
  'a server check-in is active':f=>{f.state.history.checkinActive=true;},
  'the server no longer lists the checkout':f=>{f.state.history.checkouts=[];},
  'the server history lacks the base version':f=>{f.state.history.versions=[{version:2,comment:'another writer'}];},
  'the local check-in is active':f=>{f.state.status={...f.state.status,checkinActive:true};},
  'local buffers are recoverable':f=>{f.state.status={...f.state.status,recoverable:true};},
  'the local base moved':f=>{f.state.status={...f.state.status,baseVersion:2};},
  'the local bytes differ':f=>{f.state.status={...f.state.status,saved:{...f.saved,fingerprint:'e'.repeat(64)}};},
  'the local checkout changed':f=>{f.state.status={...f.state.status,checkoutId:4};},
  'the journal holds another request':async f=>{await writeFile(f.path,JSON.stringify({...f.intent,request:{...f.intent.request,fingerprint:'e'.repeat(64)}}));},
  'a worker of the context is live':async f=>{await writeFile(join(f.checkout.root,'process.json'),JSON.stringify(f.processBinding(process.pid)));},
};
for(const [name,change] of Object.entries(freezes))test(`an unsent check-in stays frozen when ${name}`,async t=>{
  const f=await unsentFixture(t,'absent');await change(f);
  try{await reconcile(f);}catch(e){assert.match(String(e),/unverified/);}
  assert.equal(f.workspace.request(f.q.id).state,'unknown');assert.equal(f.workspace.publication(f.q.id).state,'unknown');
  assert.equal(f.workspace.model(f.scope.target).state,'unknown');assert.ok(f.calls.every(q=>q.operation!=='checkin'));
});

for(const drift of ['history','journal','writer'])test(`an unsent check-in stays frozen if the ${drift} changes during readback`,async t=>{
  const f=await unsentFixture(t,'absent'),status=f.server.nativeCheckout.bind(f.server);
  f.server.nativeCheckout=async(b,q)=>{
    const value=await status(b,q);
    if(drift==='history')f.state.history={...f.state.history,versions:[...(f.state.history.versions as object[]),{version:2,comment:'insight native '+f.q.id}]};
    if(drift==='journal')await writeFile(f.path,JSON.stringify(f.intent));
    if(drift==='writer')f.state.writersSettled=false;
    return value;
  };
  await reconcile(f);
  assert.equal(f.workspace.request(f.q.id).state,'unknown');assert.equal(f.workspace.publication(f.q.id).state,'unknown');
});

test('an Update whose helper left no journal is settled as not sent for merge and refresh, only without a live writer',async t=>{
  const f=await recoveryFixture(t),w=f.workspace;
  const merge=w.reserveRequest(f.scope,'ghidra.merge',{},'lost-update').request;w.startRequest(merge.id,{kind:'native-merge'});w.recordRequest(merge.id,'unknown',{state:'unknown'});
  const refresh=w.reserveRequest(f.scope,'ghidra.refresh',{},'lost-refresh').request;w.startRequest(refresh.id,{kind:'native-update'});w.recordRequest(refresh.id,'unknown',{state:'unknown'});
  const before=w.context(f.scope),backend=f.backend(),research=new Research(w,async()=>backend);
  f.state.writersSettled=false;await research.reconcileRequests(f.scope,backend);
  assert.equal(w.request(merge.id).state,'unknown');assert.equal(w.request(refresh.id).state,'unknown');
  f.state.writersSettled=true;await research.reconcileRequests(f.scope,backend);
  assert.deepEqual([w.request(merge.id).state,(w.request(merge.id).result as any).state,(w.request(merge.id).result as any).reason],['failed','not_published','not_sent']);
  assert.deepEqual([w.request(refresh.id).state,(w.request(refresh.id).result as any).state,(w.request(refresh.id).result as any).reason],['failed','not_updated','not_sent']);
  assert.deepEqual(w.context(f.scope),before);assert.equal(f.calls.length,0,'No native operation');
});

test('a failed live check-in is "not sent" only when its journal is absent, no writer remains and termination was proved',async t=>{
  const f=await unsentFixture(t,'absent'),w=f.workspace;
  const oom=new CliError('The native helper ran out of memory; retry when the machine has free memory or fewer concurrent sessions. Tool execution did not complete successfully: exit_code.',
    {code:'tool.exit.code',result:{memory:'exhausted'}});
  let thrown:unknown=oom;f.server.nativeCheckout=async()=>{throw thrown;};
  const backend=f.backend(),publication=w.publication(f.q.id);
  await assert.rejects(backend.publishNative(publication),(e:any)=>e.code==='coordinator.notSent'&&e.result.phase==='checkin'&&e.result.memory==='exhausted'&&/out of memory/.test(e.message));
  thrown=new CliError('Tool termination could not be verified.',{code:'tool.termination.unverified'});
  await assert.rejects(backend.publishNative(publication),(e:any)=>e.code==='tool.termination.unverified');
  thrown=oom;f.state.writersSettled=false;
  await assert.rejects(backend.publishNative(publication),(e:any)=>e.code==='tool.exit.code','A possibly live writer keeps the outcome unknown');
  f.state.writersSettled=true;await writeFile(f.path,JSON.stringify(f.intent));
  await assert.rejects(backend.publishNative(publication),(e:any)=>e.code==='tool.exit.code','A written intent keeps the outcome unknown');
});

test('helper memory exhaustion is reported as such and keeps its failure code',async t=>{
  const root=await mkdtemp(join(tmpdir(),'insight-oom-'));t.after(()=>rm(root,{recursive:true,force:true}));
  const server=new GhidraServer(root,{} as never,{appArguments:{AppDataDirectory:root}} as never) as unknown as {memoryExhausted:(error:unknown)=>Promise<never>};
  const classify=async(error:unknown)=>{try{await server.memoryExhausted(error);}catch(thrown){return thrown as CliError;}throw Error('Not rethrown');};
  const launch=await classify(new CliError('Tool execution did not complete successfully: exit_code.',{code:'tool.exit.code',result:{stderr:'Error occurred during initialization of VM\nCould not reserve enough space for object heap'}}));
  assert.equal(launch.code,'tool.exit.code');assert.equal((launch.result as any).memory,'exhausted');assert.match(launch.message,/out of memory/);
  const inProcess=await classify(new CliError('Java heap space',{code:'coordinator.unknown',result:{diagnostic:'OutOfMemoryError'}}));
  assert.equal(inProcess.code,'coordinator.unknown');assert.equal((inProcess.result as any).memory,'exhausted');
  const diagnostics=join(root,'service');await mkdir(diagnostics);await writeFile(join(diagnostics,'stderr.log'),'java.lang.OutOfMemoryError: unable to create native thread');
  assert.equal(((await classify(new CliError('Tool execution did not complete successfully: exit_code.',{code:'tool.exit.code',result:{diagnostics}}))).result as any).memory,'exhausted');
  const other=new CliError('Timed out.',{code:'tool.timeout',result:{stderr:'ordinary failure'}});assert.equal(await classify(other),other);
  const unsent=new CliError('Not sent.',{code:'tool.notSent',result:{stderr:'OutOfMemoryError'}});assert.equal(await classify(unsent),unsent);
});

test('native journal writers are settled only when every helper and publisher service proved its exit',async t=>{
  const root=await mkdtemp(join(tmpdir(),'insight-writers-'));t.after(()=>rm(root,{recursive:true,force:true}));
  await mkdir(join(root,'runtime','processes'),{recursive:true});
  const state:{unprovedWriters?:number}={};
  const server=new GhidraServer(root,{} as never,{appArguments:{AppDataDirectory:root}} as never,state);
  const record=async(role:string,value:Record<string,unknown>)=>{const id=randomUUID();
    await writeFile(join(root,'runtime','processes',id+'.json'),JSON.stringify({schema:1,id,tool:'ghidra',role,installation:'fixture',executable:'java',
      root:join(root,'runtime/runs',id),profileBinding:digest(resolve(root)),gated:false,createdAt:new Date().toISOString(),ownerPid:process.pid,...value}));return id;};
  assert.equal(await server.nativeWritersSettled(),true);
  await record('native-checkout',{state:'exited'});await record('native-publisher',{state:'failed'});
  // Other roles never write checkout journals.
  await record('native-reader',{state:'running',pid:process.pid,identity:'foreign'});
  assert.equal(await server.nativeWritersSettled(),true);
  state.unprovedWriters=1;assert.equal(await server.nativeWritersSettled(),false,'A writer of this owner with an unproved termination');
  delete state.unprovedWriters;
  // A writer of another owner whose process may be alive (here: the identity cannot be proved).
  await record('native-publisher',{state:'running',pid:process.pid,identity:'foreign',ownerPid:2147483646});
  assert.equal(await server.nativeWritersSettled(),false);
});
