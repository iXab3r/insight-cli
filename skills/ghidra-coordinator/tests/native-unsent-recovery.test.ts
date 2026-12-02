import test from 'node:test';
import assert from 'node:assert/strict';
import {readFile,writeFile,mkdtemp,mkdir,rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join,resolve} from 'node:path';
import {randomUUID} from 'node:crypto';
import {CliError} from '@eyeauras/cli-factory';
import {Research} from '../src/research.js';
import {fail} from '../src/model.js';
import {GhidraServer} from '../src/server.js';
import {digest} from '../src/model.js';
import {processIdentity} from '../src/tool-runtime/identity.js';
import {recoveryFixture} from './scoped-recovery-fixture.js';

/**
 * A native helper that ended before completing its operation (for example out of memory) leaves no journal, or only
 * its intent. Such an Update or check-in is settled as never sent only with every proof; anything less stays frozen.
 */
async function unsentFixture(t:test.TestContext,journal:'absent'|'intent',stopped:'recorded'|'owner'='recorded'){
  const f=await recoveryFixture(t),w=f.workspace,q=w.reserveRequest(f.scope,'ghidra.merge',{},'lost-checkin').request;
  w.startRequest(q.id,{kind:'native-merge'});w.beginPublication(f.scope,q.id,1,f.local);w.publicationIntent(q.id);
  // 'owner': the owner process stopped mid check-in, leaving the intent and a running request unrecorded.
  if(stopped==='recorded'){w.recordRequest(q.id,'unknown',{state:'unknown'});w.unknownPublication(q.id,{state:'unknown'});}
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

test('a check-in whose helper ended before its journal is settled as not sent and reopens the lane',async t=>{
  const f=await unsentFixture(t,'absent'),before=f.workspace.context(f.scope);
  await reconcile(f);
  const w=f.workspace,result:any=w.request(f.q.id).result;
  assert.equal(w.request(f.q.id).state,'failed');assert.equal(result.state,'not_published');assert.equal(result.reason,'not_sent');assert.equal(result.pendingChanges,1);
  assert.equal(w.publication(f.q.id).state,'conflict');assert.equal(w.model(f.scope.target).state,'ready');assert.equal(w.model(f.scope.target).sharedRevision,1);
  assert.equal(w.activePublication(f.scope.target),undefined);assert.deepEqual(w.context(f.scope),before,'Private work and checkout are retained');
  assert.ok(f.calls.every(q=>['verify','history','status'].includes(String(q.operation))),'Readback only');
});

const freezes:Record<string,(f:Awaited<ReturnType<typeof unsentFixture>>)=>Promise<void>|void>={
  'a writer process may still be alive':f=>{f.state.writersSettled=false;},
  // The intent precedes checkin(): the call may have reached the server.
  'the journal holds the check-in intent':async f=>{await writeFile(f.path,JSON.stringify(f.intent));},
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
  assert.deepEqual(w.context(f.scope),before);assert.ok(f.calls.every(q=>q.operation==='status'),'Readback only');
});

test('an Update without a journal stays unknown when the checkout no longer holds the recorded bytes and base',async t=>{
  for(const change of [{saved:{fingerprint:'e'.repeat(64)}},{baseVersion:2},{checkoutId:4},{recoverable:true}] as Record<string,unknown>[]){
    const f=await recoveryFixture(t),w=f.workspace;
    const merge=w.reserveRequest(f.scope,'ghidra.merge',{},'drifted-update').request;w.startRequest(merge.id,{kind:'native-merge'});w.recordRequest(merge.id,'unknown',{state:'unknown'});
    f.state.status={...f.state.status,...change};const backend=f.backend();
    await new Research(w,async()=>backend).reconcileRequests(f.scope,backend);
    assert.equal(w.request(merge.id).state,'unknown',JSON.stringify(change));
  }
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
  f.state.writersSettled=true;
  // A helper that answered keeps its own outcome: a migration requirement or an unknown result is not "not sent".
  thrown=new CliError('Database upgrade required.',{code:'coordinator.migration'});
  await assert.rejects(backend.publishNative(publication),(e:any)=>e.code==='coordinator.migration');
  thrown=new CliError('Prepared native publication changed',{code:'coordinator.unknown',result:{diagnostic:'IllegalStateException'}});
  await assert.rejects(backend.publishNative(publication),(e:any)=>e.code==='coordinator.unknown');
  // An answer that is itself out of memory is a helper that ended without a result.
  thrown=new CliError('Java heap space',{code:'coordinator.unknown',result:{diagnostic:'OutOfMemoryError',memory:'exhausted'}});
  await assert.rejects(backend.publishNative(publication),(e:any)=>e.code==='coordinator.notSent'&&e.result.cause.code==='coordinator.unknown');
  // The Update phase follows the same rule with its own journal.
  const notSent=(backend as unknown as {notSent:(phase:string,checkout:unknown,request:string,action:()=>Promise<unknown>)=>Promise<unknown>}).notSent.bind(backend);
  await assert.rejects(notSent('update',f.checkout,f.q.id,()=>Promise.reject(oom)),(e:any)=>e.code==='coordinator.notSent'&&e.result.phase==='update');
  await writeFile(join(f.checkout.root,'operations',f.q.id+'-update.json'),'{}');
  await assert.rejects(notSent('update',f.checkout,f.q.id,()=>Promise.reject(oom)),(e:any)=>e.code==='tool.exit.code');
  thrown=oom;await writeFile(f.path,JSON.stringify(f.intent));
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
  // A service failure carries only this request's output; earlier output in its log never classifies it.
  const diagnostics=join(root,'service');await mkdir(diagnostics);await writeFile(join(diagnostics,'stderr.log'),'java.lang.OutOfMemoryError: earlier request');
  assert.equal(((await classify(new CliError('Tool execution did not complete successfully: exit_code.',{code:'tool.exit.code',result:{diagnostics,stderr:'java.lang.OutOfMemoryError: unable to create native thread'}}))).result as any).memory,'exhausted');
  const earlier=new CliError('Tool execution did not complete successfully: timeout.',{code:'tool.timeout',result:{diagnostics,stderr:''}});assert.equal(await classify(earlier),earlier);
  const errno=new CliError('Cannot allocate memory',{code:'tool.launch',result:{stderr:'spawn ENOMEM: Cannot allocate memory'}});assert.equal(await classify(errno),errno);
  assert.equal(((await classify(new CliError('x',{code:'tool.exit.code',result:{stderr:'# Native memory allocation (mmap) failed to map 1048576 bytes'}}))).result as any).memory,'exhausted');
  const other=new CliError('Timed out.',{code:'tool.timeout',result:{stderr:'ordinary failure'}});assert.equal(await classify(other),other);
  const unsent=new CliError('Not sent.',{code:'tool.notSent',result:{stderr:'OutOfMemoryError'}});assert.equal(await classify(unsent),unsent);
});

test('native journal writers are settled only when every helper and untracked service proved its exit',async t=>{
  const root=await mkdtemp(join(tmpdir(),'insight-writers-'));t.after(()=>rm(root,{recursive:true,force:true}));
  await mkdir(join(root,'runtime','processes'),{recursive:true});
  let serving=new Set<number>();const state={services:{servingPids:()=>serving}};
  const server=new GhidraServer(root,{} as never,{appArguments:{AppDataDirectory:root}} as never,state as never);
  const self=(await processIdentity(process.pid))!;
  const record=async(role:string,value:Record<string,unknown>)=>{const id=randomUUID(),path=join(root,'runtime','processes',id+'.json');
    await writeFile(path,JSON.stringify({schema:1,id,tool:'ghidra',role,installation:'fixture',executable:'java',
      root:join(root,'runtime/runs',id),profileBinding:digest(resolve(root)),gated:false,createdAt:new Date().toISOString(),ownerPid:process.pid,...value}));return path;};
  const live={state:'running',pid:process.pid,identity:self.birth,strongIdentity:self.strong};
  assert.equal(await server.nativeWritersSettled(),true);
  await record('native-checkout',{state:'exited'});await record('native-publisher',{state:'failed'});
  // Other roles never write checkout journals.
  await record('native-reader',{...live});
  assert.equal(await server.nativeWritersSettled(),true);
  // A live publisher service of this owner counts only while this owner tracks it as serving.
  const publisher=await record('native-publisher',{...live});
  assert.equal(await server.nativeWritersSettled(),false,'Not tracked as serving (for example retired or unproved)');
  serving=new Set([process.pid]);assert.equal(await server.nativeWritersSettled(),true);
  await rm(publisher);
  // A live one-shot helper is never exempt, nor a writer of another owner.
  const helper=await record('native-checkout',{...live});assert.equal(await server.nativeWritersSettled(),false);await rm(helper);
  await record('native-publisher',{...live,ownerPid:2147483646});assert.equal(await server.nativeWritersSettled(),false);
});

test('a check-in interrupted with its owner (intent still committed, request running) is settled the same way',async t=>{
  const f=await unsentFixture(t,'absent','owner');assert.equal(f.workspace.publication(f.q.id).state,'commit_intent');
  await reconcile(f);
  assert.equal(f.workspace.request(f.q.id).state,'failed');assert.equal((f.workspace.request(f.q.id).result as any).reason,'not_sent');
  assert.equal(f.workspace.activePublication(f.scope.target),undefined);
});

test('Update records the exact bytes it hands over, so an Update that never ran is recognised against them',async t=>{
  const f=await recoveryFixture(t),w=f.workspace;
  const merge=w.reserveRequest(f.scope,'ghidra.merge',{},'fresh-bytes').request;w.startRequest(merge.id,{kind:'native-merge'});
  // Ghidra rewrote the saved buffers on open: the capture before Update differs from the recorded working snapshot.
  const captured=await f.localReceipt('f'.repeat(64));f.state.status={...f.state.status,saved:{...f.saved,fingerprint:'f'.repeat(64)}};
  const backend=f.backend() as any;
  Object.assign(backend,{open:async()=>w.context(f.scope),selected:async()=>({binding:{}}),capture:async()=>captured,park:async()=>true});
  f.server.nativeCheckout=async()=>{throw new CliError('Tool execution did not complete successfully: exit_code.',{code:'tool.exit.code',result:{memory:'exhausted'}});};
  await assert.rejects(backend.updateNative(f.scope,merge.id),(e:any)=>e.code==='coordinator.notSent');
  assert.equal(w.context(f.scope).workingSnapshot!.id,captured.id);
  // Had the owner stopped instead, recovery compares the checkout with those bytes.
  w.recordRequest(merge.id,'unknown',{state:'unknown'});
  const status=f.state.status;f.server.nativeCheckout=async(_b:unknown,q:Record<string,unknown>)=>{f.calls.push(q);return status;};
  await new Research(w,async()=>f.backend()).reconcileRequests(f.scope,f.backend());
  assert.equal(w.request(merge.id).state,'failed');assert.equal((w.request(merge.id).result as any).reason,'not_sent');
});

test('a JVM that cannot commit its heap is reported with the concrete cause from its stdout banner',async t=>{
  const root=await mkdtemp(join(tmpdir(),'insight-oom-banner-'));t.after(()=>rm(root,{recursive:true,force:true}));
  const server=new GhidraServer(root,{} as never,{appArguments:{AppDataDirectory:root}} as never) as unknown as {memoryExhausted:(error:unknown)=>Promise<never>};
  // HotSpot prints both the commit warning and its fatal banner to stdout; stderr stays empty.
  const stdout=['OpenJDK 64-Bit Server VM warning: INFO: os::commit_memory(0x0000000080000000, 2147483648, 0) failed; error=\'The paging file is too small for this operation to complete.\' (DOS error/errno=1455)',
    '#','# There is insufficient memory for the Java Runtime Environment to continue.','# Native memory allocation (mmap) failed to map 2147483648 bytes. Error detail: G1 virtual space','#'].join('\r\n');
  let thrown:any;try{await server.memoryExhausted(new CliError('Tool execution did not complete successfully: exit_code.',{code:'tool.exit.code',result:{stdout,stderr:'',exitCode:1}}));}catch(error){thrown=error;}
  assert.equal(thrown.code,'tool.exit.code');assert.equal(thrown.result.reason,'out_of_memory');assert.equal(thrown.result.memory,'exhausted');
  assert.match(thrown.result.memoryCause,/paging file is too small/);assert.match(thrown.message,/paging file is too small.*Free memory or run fewer concurrent sessions/);
});

test('a refusal by an unresolved outcome names it, the reconciling command and how to continue meanwhile',async t=>{
  const f=await recoveryFixture(t),w=f.workspace;
  const merge=w.reserveRequest(f.scope,'ghidra.merge',{},'stuck-merge').request;w.startRequest(merge.id,{kind:'native-merge'});w.recordRequest(merge.id,'unknown',{state:'unknown'});
  const backend=f.backend();
  await assert.rejects(backend.open(f.scope),(e:any)=>{
    assert.equal(e.code,'coordinator.blocked');
    assert.deepEqual(e.result.unresolvedRequests,[{id:merge.id,requestId:'stuck-merge',operation:'ghidra.merge',state:'unknown'}]);
    assert.equal(e.result.next.reconcile,`insight-cli --profile default ghidra open --target ${f.scope.target} --session ${f.scope.session}`);
    assert.equal(e.result.next.inspect,`insight-cli --profile default sessions status ${f.scope.session} --target ${f.scope.target}`);
    assert.equal(e.result.next.continueElsewhere,`insight-cli --profile default ghidra open --target ${f.scope.target} --session new`);
    assert.ok(e.message.includes(e.result.next.reconcile)&&e.message.includes(e.result.next.continueElsewhere));return true;});
  // Abandon cannot settle a native outcome; it points at the same reconciliation instead of a dead end.
  await assert.rejects(new Research(w,async()=>backend).abandon(f.scope,'stuck-merge',true),
    (e:any)=>e.code==='coordinator.unsupported'&&e.message.includes(e.result.next.reconcile)&&e.result.unresolvedRequests.length===1);
});

test('a live "not sent" names its memory cause and says the context stays usable',async t=>{
  const f=await unsentFixture(t,'absent');
  f.server.nativeCheckout=async()=>{throw new CliError('The native helper ran out of memory (The paging file is too small). Free memory or run fewer concurrent sessions, then retry.',
    {code:'tool.exit.code',result:{memory:'exhausted',reason:'out_of_memory',memoryCause:'The paging file is too small'}});};
  await assert.rejects(f.backend().publishNative(f.workspace.publication(f.q.id)),(e:any)=>e.code==='coordinator.notSent'&&e.result.reason==='out_of_memory'&&
    e.result.memoryCause==='The paging file is too small'&&/stays usable.*paging file is too small/.test(e.message));
});

test('a new session of a target held by an unresolved publication is told so, without a dead-end suggestion',async t=>{
  const f=await unsentFixture(t,'intent'),w=f.workspace,backend=f.backend();
  await assert.rejects(new Research(w,async()=>backend).open(f.scope.target,'new',{autoAnalyze:false}),(e:any)=>{
    assert.equal(e.code,'coordinator.blocked');const detail=e.result.detail;
    assert.equal(detail.publication.session,f.scope.session);assert.equal(detail.targetHeld,true);assert.equal(detail.next.continueElsewhere,undefined);
    assert.equal(detail.next.reconcile,`insight-cli --profile default ghidra open --target ${f.scope.target} --session ${f.scope.session}`);
    assert.match(e.message,/holds this target, so a new session of it waits as well/);return true;});
});

test('the reconciling open names what it could not prove and, once proved, what it settled',async t=>{
  const f=await recoveryFixture(t),w=f.workspace;
  const refresh=w.reserveRequest(f.scope,'ghidra.refresh',{},'stuck-refresh').request;w.startRequest(refresh.id,{kind:'native-update'});w.recordRequest(refresh.id,'unknown',{state:'unknown'});
  const backend=f.backend(),research=new Research(w,async()=>backend);
  Object.assign(backend,{open:async()=>w.context(f.scope)});
  f.state.writersSettled=false;
  await assert.rejects(research.open(f.scope.target,f.scope.session,{autoAnalyze:false}),(e:any)=>{
    assert.equal(e.code,'coordinator.blocked');assert.equal(e.result.unresolvedRequests[0].requestId,'stuck-refresh');
    assert.match(e.message,/could not prove its outcome yet; inspect `insight-cli --profile default sessions status .*` and run `insight-cli --profile default ghidra open .*` again/);
    assert.match(e.message,/Continue meanwhile with `insight-cli --profile default ghidra open --target .* --session new`/);return true;});
  f.state.writersSettled=true;
  const opened:any=await research.open(f.scope.target,f.scope.session,{autoAnalyze:false},'open-after-memory');
  assert.equal(opened.state,'ready');
  assert.deepEqual(opened.reconciled,[{id:refresh.id,requestId:'stuck-refresh',operation:'ghidra.refresh',state:'failed',reason:'not_sent'}]);
  // A lost response is retrieved by replaying the same open ID, settlement included.
  assert.deepEqual(((await research.open(f.scope.target,f.scope.session,{autoAnalyze:false},'open-after-memory')) as any).reconciled,opened.reconciled);
});

test('after a machine restart an absent journal proves nothing and the outcome stays unknown',async t=>{
  const f=await recoveryFixture(t),w=f.workspace;
  const refresh=w.reserveRequest(f.scope,'ghidra.refresh',{},'before-restart').request;w.startRequest(refresh.id,{kind:'native-update'});w.recordRequest(refresh.id,'unknown',{state:'unknown'});
  // The request predates the current boot: a crash could have lost a journal the helper had written.
  const db=(w as any).db,row=db.prepare('SELECT data FROM requests WHERE id=?').get(refresh.id);
  db.prepare('UPDATE requests SET data=? WHERE id=?').run(JSON.stringify({...JSON.parse(String(row.data)),createdAt:'2000-01-01T00:00:00.000Z'}),refresh.id);
  const backend=f.backend();await new Research(w,async()=>backend).reconcileRequests(f.scope,backend);
  assert.equal(w.request(refresh.id).state,'unknown');
  const g=await unsentFixture(t,'absent'),row2=(g.workspace as any).db.prepare('SELECT data FROM requests WHERE id=?').get(g.q.id);
  (g.workspace as any).db.prepare('UPDATE requests SET data=? WHERE id=?').run(JSON.stringify({...JSON.parse(String(row2.data)),createdAt:'2000-01-01T00:00:00.000Z'}),g.q.id);
  await reconcile(g);assert.equal(g.workspace.request(g.q.id).state,'unknown');assert.equal(g.workspace.publication(g.q.id).state,'unknown');
});

test('guidance never points into the refusal it explains: held targets, busy servers and abandon',async t=>{
  const f=await unsentFixture(t,'intent'),w=f.workspace,backend=f.backend(),research=new Research(w,async()=>backend);
  // A new session of the held target: the machine-readable follow-ups name the owner, not the new session.
  await assert.rejects(research.open(f.scope.target,'new',{autoAnalyze:false}),(e:any)=>{
    assert.deepEqual(e.next,[['sessions','status',f.scope.session,'--target',f.scope.target],['ghidra','open','--target',f.scope.target,'--session',f.scope.session]]);
    return e.code==='coordinator.blocked';});
  // A busy server makes the owner's reconciliation throw: the response still carries the guidance.
  const read=f.server.nativeRead.bind(f.server);
  f.server.nativeRead=async(b,q)=>{if(q.operation==='verify')fail('unknown','Native item is absent or busy',{diagnostic:'IllegalStateException'});return read(b,q);};
  await assert.rejects(research.open(f.scope.target,f.scope.session,{autoAnalyze:false}),(e:any)=>
    /absent or busy.*could not prove its outcome yet/.test(e.message)&&e.result.guidance.publication.session===f.scope.session&&e.result.guidance.targetHeld===true);
  // Abandon of a native outcome on a held target never prints a missing command.
  await assert.rejects(research.abandon(f.scope,'lost-checkin',true),(e:any)=>e.code==='coordinator.unsupported'&&!/undefined/.test(e.message)&&/holds this target/.test(e.message));
});
