import test from 'node:test';
import assert from 'node:assert/strict';
import {writeFile,mkdtemp,mkdir,rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join,resolve} from 'node:path';
import {randomUUID} from 'node:crypto';
import {CliError} from '@eyeauras/cli-factory';
import {Research} from '../src/research.js';
import {fail,digest} from '../src/model.js';
import {GhidraServer} from '../src/server.js';
import {processIdentity} from '../src/tool-runtime/identity.js';
import {launchProcess} from '../src/tool-runtime/supervisor.js';
import {once} from 'node:events';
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

test('a recorded unknown check-in stays frozen even without a journal: a crash may have lost a journal of a call that reached the server',async t=>{
  for(const stopped of ['recorded','owner'] as const){
    const f=await unsentFixture(t,'absent',stopped),before=f.workspace.context(f.scope),publication=f.workspace.publication(f.q.id).state;
    await reconcile(f);
    assert.equal(f.workspace.publication(f.q.id).state,publication,stopped);assert.ok(f.workspace.activePublication(f.scope.target),'The lane stays frozen');
    assert.deepEqual(f.workspace.context(f.scope),before,'Private work and checkout are retained');assert.ok(f.calls.every(q=>q.operation!=='checkin'));
  }
});

test('a recorded unknown Update stays unknown without a journal; its context-local outcome leaves a new session free',async t=>{
  const f=await recoveryFixture(t),w=f.workspace;
  // An Update that ran can leave the bytes and base unchanged (no incoming change, conflict), so nothing proves it never ran.
  const merge=w.reserveRequest(f.scope,'ghidra.merge',{},'lost-update').request;w.startRequest(merge.id,{kind:'native-merge'});w.recordRequest(merge.id,'unknown',{state:'unknown'});
  const refresh=w.reserveRequest(f.scope,'ghidra.refresh',{},'lost-refresh').request;w.startRequest(refresh.id,{kind:'native-update'});w.recordRequest(refresh.id,'unknown',{state:'unknown'});
  const before=w.context(f.scope),backend=f.backend();await new Research(w,async()=>backend).reconcileRequests(f.scope,backend);
  assert.equal(w.request(merge.id).state,'unknown');assert.equal(w.request(refresh.id).state,'unknown');assert.deepEqual(w.context(f.scope),before);
  assert.equal(f.calls.length,0,'No native operation');
  const guidance=(await import('../src/unresolved-guidance.js')).unresolvedGuidance(w,f.scope);
  assert.equal(guidance.targetHeld,false);assert.equal(guidance.next.continueElsewhere,`insight-cli --profile default ghidra open --target ${f.scope.target} --session new`);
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
  // A journal directory moved aside (with the intent in it) proves nothing: only the directory identified before
  // dispatch counts.
  const {rename:move}=await import('node:fs/promises');const operations=join(f.checkout.root,'operations');
  thrown=oom;f.server.nativeCheckout=async()=>{await writeFile(f.path,JSON.stringify(f.intent));await move(operations,operations+'-moved');throw thrown;};
  await assert.rejects(backend.publishNative(publication),(e:any)=>e.code==='tool.exit.code','A moved journal directory keeps the outcome unknown');
  await move(operations+'-moved',operations);await rm(f.path);f.server.nativeCheckout=async()=>{throw thrown;};
  thrown=oom;await writeFile(f.path,JSON.stringify(f.intent));
  await assert.rejects(backend.publishNative(publication),(e:any)=>e.code==='tool.exit.code','A written intent keeps the outcome unknown');
});

test('a helper refusal before its operation journal is "not sent"; any other helper refusal keeps its outcome',async t=>{
  const {interpret}=await import('../src/server.js');
  assert.throws(()=>interpret({state:'unknown',code:'not-sent',diagnostic:'IllegalStateException',reason:'Saved native repository binding changed'}),
    (e:any)=>e.code==='tool.notSent'&&e.message==='Saved native repository binding changed'&&e.result.diagnostic==='IllegalStateException');
  assert.throws(()=>interpret({state:'unknown',code:'unknown',diagnostic:'IllegalStateException',reason:'Check-in outcome is unknown'}),(e:any)=>e.code==='coordinator.unknown');
  // Through the dispatch guard, the helper's own "not sent" settles the Update even though the helper answered.
  const f=await unsentFixture(t,'absent'),backend=f.backend();
  const notSent=(backend as unknown as {notSent:(phase:string,checkout:unknown,request:string,action:()=>Promise<unknown>)=>Promise<unknown>}).notSent.bind(backend);
  await assert.rejects(notSent('update',f.checkout,f.q.id,async()=>interpret({state:'unknown',code:'not-sent',diagnostic:'IllegalStateException',reason:'Saved native repository binding changed'})),
    (e:any)=>e.code==='coordinator.notSent'&&e.result.phase==='update'&&e.result.cause.code==='tool.notSent');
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
  // A live publisher service of this owner counts only while this owner tracks it as serving. It is a real child
  // launched by this owner, as production services are, so its liveness is proved the same way on every platform.
  const publisher=await launchProcess(root,{tool:'ghidra',role:'native-publisher',installation:'fixture'},process.execPath,['-e','setInterval(()=>{},1000)']);
  t.after(async()=>{if(publisher.exitCode===null&&publisher.signalCode===null){publisher.kill('SIGKILL');await once(publisher,'close');}});
  assert.equal(await server.nativeWritersSettled(),false,'Not tracked as serving (for example retired or unproved)');
  serving=new Set([publisher.pid!]);assert.equal(await server.nativeWritersSettled(),true);
  publisher.kill('SIGKILL');await publisher.toolClosed;serving=new Set();
  // A live one-shot helper is never exempt, nor a writer of another owner.
  const helper=await record('native-checkout',{...live});assert.equal(await server.nativeWritersSettled(),false);await rm(helper);
  await record('native-publisher',{...live,ownerPid:2147483646});assert.equal(await server.nativeWritersSettled(),false);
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

test('a recorded not-sent refusal keeps its phase, cause and memory diagnosis for replay',async()=>{
  const {memoryOf}=await import('../src/research.js');
  const refusal=new CliError('Native update was not sent.',{code:'coordinator.notSent',result:{phase:'update',cause:{code:'coordinator.blocked',message:'The shared server is not reachable.',private:'dropped'},memory:'exhausted',memoryCause:'The paging file is too small',other:'dropped'}});
  assert.deepEqual(memoryOf(refusal),{phase:'update',cause:{code:'coordinator.blocked',message:'The shared server is not reachable.'},memory:'exhausted',memoryCause:'The paging file is too small'});
  assert.deepEqual(memoryOf(new CliError('Not sent.',{code:'coordinator.notSent',result:{phase:'other',cause:'text'}})),{});assert.deepEqual(memoryOf(new Error('plain')),{});
});

test('a new session of a target held by an unresolved publication is told so, without a dead-end suggestion',async t=>{
  const f=await unsentFixture(t,'intent'),w=f.workspace,backend=f.backend();
  await assert.rejects(new Research(w,async()=>backend).open(f.scope.target,'new',{autoAnalyze:false}),(e:any)=>{
    assert.equal(e.code,'coordinator.blocked');const detail=e.result.detail;
    assert.equal(detail.publication.session,f.scope.session);assert.equal(detail.targetHeld,true);assert.equal(detail.next.continueElsewhere,undefined);
    assert.equal(detail.next.reconcile,`insight-cli --profile default ghidra open --target ${f.scope.target} --session ${f.scope.session}`);
    assert.match(e.message,/holds this target, so a new session of it waits as well/);return true;});
});

test('the reconciling open says it could not prove the outcome yet, when to try again and how to continue',async t=>{
  const f=await recoveryFixture(t),w=f.workspace;
  const refresh=w.reserveRequest(f.scope,'ghidra.refresh',{},'stuck-refresh').request;w.startRequest(refresh.id,{kind:'native-update'});w.recordRequest(refresh.id,'unknown',{state:'unknown'});
  const backend=f.backend(),research=new Research(w,async()=>backend);
  Object.assign(backend,{open:async()=>w.context(f.scope)});
  await assert.rejects(research.open(f.scope.target,f.scope.session,{autoAnalyze:false}),(e:any)=>{
    assert.equal(e.code,'coordinator.blocked');assert.equal(e.result.unresolvedRequests[0].requestId,'stuck-refresh');
    assert.match(e.message,/could not prove its outcome yet; inspect `insight-cli --profile default sessions status .*` and run `insight-cli --profile default ghidra open .*` again/);
    assert.match(e.message,/Continue meanwhile with `insight-cli --profile default ghidra open --target .* --session new`/);return true;});
});

test('guidance carries only public identities of the owning context',async t=>{
  const f=await unsentFixture(t,'intent');
  const guidance=(await import('../src/unresolved-guidance.js')).unresolvedGuidance(f.workspace,f.workspace.context(f.scope));
  assert.deepEqual(guidance.owner,{session:f.scope.session,target:f.scope.target},'No private context fields');
});

test('a setup failure of the open is not presented as an unproved outcome',async t=>{
  const f=await recoveryFixture(t);
  await assert.rejects(new Research(f.workspace,async()=>{throw new CliError('Ghidra runtime is not configured.',{code:'coordinator.configuration'});}).open(f.scope.target,f.scope.session,{autoAnalyze:false}),
    (e:any)=>e.code==='coordinator.configuration'&&!/could not prove/.test(e.message)&&e.result.guidance===undefined);
  // Its replay reports that failure, not an unproved outcome.
  const failing=new Research(f.workspace,async()=>{throw new CliError('Ghidra runtime is not configured.',{code:'coordinator.configuration'});});
  await assert.rejects(failing.open(f.scope.target,f.scope.session,{autoAnalyze:false},'setup-open'),(e:any)=>e.code==='coordinator.configuration');
  const backend=f.backend();Object.assign(backend,{open:async()=>f.workspace.context(f.scope)});
  await assert.rejects(new Research(f.workspace,async()=>backend).open(f.scope.target,f.scope.session,{autoAnalyze:false},'setup-open'),
    (e:any)=>e.code==='coordinator.configuration'&&/failed before any work: Ghidra runtime is not configured\. Open again with a new request ID/.test(e.message));
  // A plain setup error (for example a missing runtime path) is recorded the same way and replays before setup runs.
  const raw=new Research(f.workspace,async()=>{throw Object.assign(new Error('ENOENT: no such file or directory'),{code:'ENOENT'});});
  await assert.rejects(raw.open(f.scope.target,f.scope.session,{autoAnalyze:false},'raw-setup'),(e:any)=>e.code==='coordinator.launch'&&/could not set up its runtime/.test(e.message));
  let setups=0;const later=new Research(f.workspace,async()=>{setups++;throw new CliError('Different later failure.',{code:'coordinator.binding'});});
  await assert.rejects(later.open(f.scope.target,f.scope.session,{autoAnalyze:false},'raw-setup'),(e:any)=>e.code==='coordinator.launch'&&/failed before any work: Ghidra open could not set up its runtime/.test(e.message));
  assert.equal(setups,0,'The replay runs no new setup');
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
