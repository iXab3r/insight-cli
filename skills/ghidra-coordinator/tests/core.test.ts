import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp,readdir,rm,stat,utimes,writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {CliError} from '@eyeauras/cli-factory';
import {createCliFixture} from '@eyeauras/cli-factory/testing';
import {BLOB_CACHE_GRACE_MS,CONTEXT_IDLE_MS,LEASE_IDLE_MS,Coordinator,type Scope} from '../src/core/coordinator.js';
import {createInsightCli} from '../src/cli.js';
import {localPaths} from '../src/core/layout.js';
import {FakeHub,FakeNative,fakeFile} from './hub-fakes.js';

/** One hub and one Ghidra Server shared by several machines; each machine has its own storage and coordinator. */
async function world(t:{after:(action:()=>Promise<void>)=>void}) {
  const root=await mkdtemp(join(tmpdir(),'insight-core-')),hub=new FakeHub(),native=new FakeNative(),machines:Coordinator[]=[];
  // Uploads and imports that happened: a present blob or program is answered without one.
  const calls={putBlob:0,importPublish:0,getBlob:0};
  const put=hub.putBlob.bind(hub),get=hub.getBlob.bind(hub),imp=native.importPublish.bind(native);
  hub.putBlob=async(...a)=>{const uploaded=await put(...a);if(uploaded)calls.putBlob++;return uploaded;};hub.getBlob=async(...a)=>{calls.getBlob++;return get(...a);};
  native.importPublish=async(...a)=>{const result=await imp(...a);if(result.state==='published')calls.importPublish++;return result;};
  t.after(async()=>{for(const m of machines)await m.dispose();await rm(root,{recursive:true,force:true});});
  // Background gc after open is off unless a test turns it on.
  const machine=(name:string,gcIntervalMinutes=0,bootedAt?:()=>number)=>{const m=new Coordinator({hub:async()=>hub,native:async()=>({native,runtimeFingerprint:'fp-1'}),
    analysis:join(root,name,'analysis'),cacheBase:join(root,name,'roaming'),project:'demo',gcIntervalMinutes,...(bootedAt?{bootedAt}:{})});machines.push(m);return m;};
  const file=await fakeFile(join(root,'inputs'),'client.exe','synthetic executable');
  return {root,hub,native,calls,machine,file};
}
const code=(expected:string)=>(error:unknown)=>{assert.ok(error instanceof CliError,String(error));assert.equal(error.code,expected);return true;};
const set=(m:Coordinator,s:Scope,field:string,value:string)=>m.request(s,'POST','/set',{field,value});
const get=async(m:Coordinator,s:Scope,field:string)=>((await m.request(s,'GET','/get',{field})) as {value:string|null}).value;

test('opening a new file uploads it once, registers the target and publishes version 1',async t=>{
  const w=await world(t),a=w.machine('a');
  const opened=await a.open({file:w.file.path,session:'new'});
  assert.match(opened.session,/^s_[a-f0-9]{12}$/);assert.match(opened.target,/^t_[a-f0-9]{32}$/);
  assert.deepEqual({uploaded:opened.uploaded,registered:opened.registered,published:opened.published,version:opened.version,modified:opened.modified},
    {uploaded:true,registered:true,published:true,version:1,modified:false});
  assert.deepEqual(w.calls,{putBlob:1,importPublish:1,getBlob:0});
  assert.equal(w.hub.blobs.size,1);assert.equal((await a.targets()).length,1);
  assert.equal((await a.contexts())[0]?.worker,'running');
  // Reopening the same context keeps the copy and its worker (the native layer refuses a checkout while a worker runs).
  const worker=[...w.native.workers.values()][0];
  const again=await a.open({target:opened.target,session:opened.session});
  assert.equal(again.session,opened.session);assert.equal(again.version,1);assert.equal(w.native.workers.size,1);
  assert.equal([...w.native.workers.values()][0],worker,'the running worker is reused');
  assert.deepEqual(w.calls,{putBlob:1,importPublish:1,getBlob:0});
  // Reopening in another mode restarts the worker in that mode.
  assert.equal((await a.open({target:opened.target,session:opened.session,mode:'gui'})).mode,'gui');
  assert.notEqual([...w.native.workers.values()][0],worker);assert.equal(w.native.workers.size,1);
});

test('a worker that exits on its own is forgotten: the next call starts a new one and merge proceeds without saving through it',async t=>{
  const w=await world(t),a=w.machine('a');
  const opened=await a.open({file:w.file.path,session:'new'}),s={session:opened.session,target:opened.target};
  await set(a,s,'x','saved before the crash');
  [...w.native.workers.values()][0]!.crash();await new Promise(r=>setImmediate(r));
  assert.equal((await a.contexts())[0]?.worker,'stopped');
  assert.equal(await get(a,s,'x'),'saved before the crash','a new worker serves the copy');
  assert.equal(w.native.workers.size,1);
  [...w.native.workers.values()][0]!.crash();await new Promise(r=>setImmediate(r));
  assert.deepEqual(await a.merge(s),{...s,state:'published',version:2});
  [...w.native.workers.values()].forEach(x=>x.crash());
  await set(a,s,'y','1');[...w.native.workers.values()][0]!.crash();await new Promise(r=>setImmediate(r));
  assert.deepEqual(await a.close(s),{...s,state:'closed',released:false});
});

test('--project on a context command must name its hub project, by name or id (#198)',async t=>{
  const w=await world(t),a=w.machine('a');
  const opened=await a.open({file:w.file.path,session:'new'}),s={session:opened.session,target:opened.target};
  const id=(await w.hub.project('demo')).id;
  assert.equal(await get(a,{...s,project:'demo'},'x'),null);
  assert.equal(await get(a,{...s,project:id},'x'),null);
  await assert.rejects(get(a,{...s,project:'other'},'x'),(e:Error)=>{code('coordinator.invalid')(e);return /in hub project demo, not other; omit --project or pass --project demo/.test(e.message);});
});

test('a second machine opening the same sha256 or the target id neither uploads nor imports',async t=>{
  const w=await world(t),a=w.machine('a'),b=w.machine('b');
  const first=await a.open({file:w.file.path,session:'new'});
  const same=await b.open({file:w.file.path,session:'new'});
  assert.equal(same.target,first.target);assert.deepEqual([same.uploaded,same.registered,same.published],[undefined,undefined,undefined]);
  const byId=await b.open({target:first.target,session:'new'});
  assert.equal(byId.target,first.target);assert.equal(byId.version,1);
  assert.deepEqual(w.calls,{putBlob:1,importPublish:1,getBlob:0});
  await assert.rejects(b.open({target:'t_missing',session:'new'}),code('hub.notFound'));
});

test('a registered target whose program is absent is downloaded, verified and imported on open by id',async t=>{
  const w=await world(t),b=w.machine('b'),project=await w.hub.project('demo');
  await w.hub.putBlob(w.file.sha256,w.file.path);const {target}=await w.hub.registerTarget(project.id,{sha256:w.file.sha256,name:'client.exe',size:w.file.size});
  const opened=await b.open({target:target.id,session:'new'});
  assert.equal(opened.published,true);assert.equal(w.calls.getBlob,1);
  const cached=localPaths(join(w.root,'b','analysis'),join(w.root,'b','roaming')).blobCache(w.file.sha256);
  assert.equal((await stat(cached)).size,w.file.size);
  assert.equal(await b.targetFile(target.id),cached);assert.equal(w.calls.getBlob,1);
});

test('research writes merge, a second machine merges non-conflicting work, and a repeated merge is unchanged',async t=>{
  const w=await world(t),a=w.machine('a'),b=w.machine('b');
  const opened=await a.open({file:w.file.path,session:'new'}),sa={session:opened.session,target:opened.target};
  const other=await b.open({target:opened.target,session:'new'}),sb={session:other.session,target:other.target};
  await set(a,sa,'comment@401000','from a');assert.equal(await get(a,sa,'comment@401000'),'from a');
  assert.equal((await a.status(sa) as {modified?:boolean}).modified,true);
  assert.deepEqual(await a.merge(sa),{...sa,state:'published',version:2});
  assert.deepEqual(await a.merge(sa),{...sa,state:'unchanged',version:2});
  await set(b,sb,'name@402000','from b');
  assert.deepEqual(await b.merge(sb),{...sb,state:'published',version:3});
  assert.equal(await get(b,sb,'comment@401000'),'from a');
  assert.deepEqual(await a.refresh(sa),{...sa,state:'updated',version:3});
  assert.equal(await get(a,sa,'name@402000'),'from b');
  assert.deepEqual(await a.refresh(sa),{...sa,state:'current',version:3});
});

test('a running worker merges and refreshes on its open program and keeps serving it; a declining worker is stopped and the copy is used',async t=>{
  const w=await world(t);w.native.workerOps=true;
  const a=w.machine('a'),b=w.machine('b');
  const opened=await a.open({file:w.file.path,session:'new'}),sa={session:opened.session,target:opened.target};
  const other=await b.open({target:opened.target,session:'new'}),sb={session:other.session,target:other.target};
  const worker=(m:Coordinator,s:Scope)=>m.diagnostics(s).then(d=>d.contexts[0]?.pid??null);
  const pid=await worker(a,sa);
  await set(a,sa,'name@401000','alpha');
  assert.deepEqual(await a.merge(sa),{...sa,state:'published',version:2});
  assert.deepEqual(await b.refresh(sb),{...sb,state:'updated',version:2});
  assert.deepEqual(w.native.workerCalls,['checkin','update']);
  assert.equal(w.native.workers.size,2,'both workers keep running');assert.equal(await worker(a,sa),pid);
  assert.equal(await get(b,sb,'name@401000'),'alpha');
  // A conflict found by the worker is refused like one found in the copy, and that worker stops.
  await set(a,sa,'name@402000','x');await set(b,sb,'name@402000','y');await a.merge(sa);
  await assert.rejects(b.merge(sb),code('coordinator.conflict'));assert.equal(w.native.workers.size,1,'a worker whose merge was refused stops');
  // A worker that cannot (e.g. a lost check-in) is stopped, and the copy publishes without it.
  w.native.workerReopen=true;await b.discard(sb);await set(b,sb,'name@403000','z');
  assert.deepEqual(await b.merge(sb),{...sb,state:'published',version:4});
  assert.equal(w.native.workers.size,1);
  // Merging with --close publishes through the worker, then closes: the copy keeps its checkout for the pool (#201).
  w.native.workerCalls.length=0;w.native.workerReopen=false;await set(a,sa,'name@404000','w');
  assert.deepEqual(await a.merge(sa,{close:true}),{...sa,state:'published',version:5,closed:true,released:false});
  assert.deepEqual(w.native.workerCalls,['checkin']);
  assert.equal((await a.contexts()).find(r=>r.session===sa.session)?.lease,'free');
});

test('a conflicting merge is refused and keeps the local change; discard drops it',async t=>{
  const w=await world(t),a=w.machine('a'),b=w.machine('b');
  const opened=await a.open({file:w.file.path,session:'new'}),sa={session:opened.session,target:opened.target};
  const other=await b.open({target:opened.target,session:'new'}),sb={session:other.session,target:other.target};
  await set(a,sa,'name@401000','alpha');await set(b,sb,'name@401000','beta');
  await a.merge(sa);
  await assert.rejects(b.merge(sb),(error:unknown)=>{code('coordinator.conflict')(error);
    assert.deepEqual((error as CliError).result,{...sb,state:'conflict',conflicts:1,summary:'1 conflicting field(s)'});return true;});
  await assert.rejects(b.refresh(sb),code('coordinator.conflict'));
  assert.equal((await b.status(sb) as {modified?:boolean}).modified,true);assert.equal(await get(b,sb,'name@401000'),'beta');
  const discarded=await b.discard(sb);
  assert.deepEqual([discarded.state,discarded.version,discarded.modified],['discarded',2,false]);
  assert.equal(await get(b,sb,'name@401000'),'alpha');
});

test('a worker that cannot save is kept: close and release fail with the reason and lose nothing (#198)',async t=>{
  const w=await world(t),a=w.machine('a');
  const opened=await a.open({file:w.file.path,session:'new'}),s={session:opened.session,target:opened.target};
  const worker=[...w.native.workers.values()][0]!;
  worker.save=async()=>{throw Object.assign(new Error('Ghidra could not prepare saving /x.bin (is the disk full?)'),{code:'native.failed'});};
  await assert.rejects(a.close(s,{release:true}),/is the disk full/);
  await assert.rejects(a.close(s),/is the disk full/);
  assert.equal(w.native.workers.size,1);assert.equal((await a.contexts())[0]?.worker,'running');
  // A profile change waits too; discarding drops the edits without saving.
  await assert.rejects(a.dispose(),(e:Error)=>{code('coordinator.busy')(e);return /Free space or close those contexts/.test(e.message);});
  assert.equal((await a.discard(s)).state,'discarded');assert.equal(w.native.workers.size,0);
});

test('when the owner exits, a worker that cannot save is stopped anyway and the failure is reported (#216)',async t=>{
  const w=await world(t),a=w.machine('a');
  const opened=await a.open({file:w.file.path,session:'new'}),s={session:opened.session,target:opened.target};
  const worker=[...w.native.workers.values()][0]!;
  worker.save=async()=>{throw Object.assign(new Error('java.io.IOException: Unable to lock due to active transaction'),{code:'native.failed'});};
  // No command could reach a worker of an exited owner: it gets its stop (and saves once more there) instead of an orphan.
  await assert.rejects(a.dispose(true),(e:Error)=>{code('coordinator.busy')(e);assert.deepEqual((e as CliError).result,{contexts:[`${s.session}/${s.target}`]});return /active transaction/.test(e.message);});
  assert.equal(w.native.workers.size,0);
});

test('close keeps the copy, release refuses unpublished work unless forced, and gc collects closed copies after a day and unused binaries',async t=>{
  const w=await world(t),a=w.machine('a'),b=w.machine('b');
  const opened=await a.open({file:w.file.path,session:'new'}),sa={session:opened.session,target:opened.target};
  const copy=await a.copyRoot(sa),age=async(m:string,s:Scope)=>{const old=new Date(Date.now()-CONTEXT_IDLE_MS-60_000);await utimes(join(w.root,m,'analysis','contexts',s.session,s.target+'.json'),old,old);};
  await set(a,sa,'x','1');
  assert.deepEqual(await a.close(sa),{...sa,state:'closed',released:false});
  assert.equal(w.native.workers.size,0);(await stat(copy)).isDirectory();
  await assert.rejects(a.request(sa,'GET','/get',{field:'x'}),code('coordinator.closed'));
  await assert.rejects(a.close(sa,{release:true}),code('coordinator.modified'));
  // A closed copy is a pooled one: gc leaves it for a day, and then keeps it while it holds unpublished work (#201).
  assert.deepEqual((await a.gc()).retained,[]);await age('a',sa);
  assert.deepEqual((await a.gc()).retained,[{...sa,reason:'modified'}]);
  assert.deepEqual(await a.close(sa,{release:true,force:true}),{...sa,state:'closed',released:true,discardedChanges:true});
  await assert.rejects(stat(copy));assert.deepEqual(await a.contexts(),[]);
  await assert.rejects(a.close(sa),code('coordinator.notFound'));
  // A closed, unmodified copy and a cached binary no open context uses are collected once it was not used for the grace period.
  const other=await b.open({target:opened.target,session:'new'}),sb={session:other.session,target:other.target};
  const cached=await b.targetFile(opened.target);await b.close(sb);
  const download=cached+'.download-1234';await (await import('node:fs/promises')).writeFile(download,'partial');
  assert.deepEqual((await b.gc({dryRun:true})).removedBlobs,[],'a recently used binary may serve another profile');
  const old=new Date(Date.now()-BLOB_CACHE_GRACE_MS-60_000);await utimes(cached,old,old);
  assert.deepEqual((await b.gc({dryRun:true})).released,[],'a closed copy stays in the pool for a day');await age('b',sb);
  const preview=await b.gc({dryRun:true});assert.deepEqual([preview.state,preview.released,preview.removedBlobs],['preview',[sb],[w.file.sha256]]);
  assert.equal((await b.contexts()).length,1);
  const collected=await b.gc();assert.deepEqual([collected.released,collected.removedBlobs],[[sb],[w.file.sha256]]);
  assert.deepEqual(await b.contexts(),[]);
  const cache=join(w.root,'b','roaming','.cache','blobs',w.file.sha256.slice(0,2));assert.deepEqual(await readdir(cache),[w.file.sha256+'.download-1234'],'temporaries are skipped');
  // Merge --close publishes and closes; the copy stays for the next open (#201).
  const third=await b.open({target:opened.target,session:'new'}),sc={session:third.session,target:third.target};
  await set(b,sc,'y','2');assert.deepEqual(await b.merge(sc,{close:true}),{...sc,state:'published',version:2,closed:true,released:false});
  assert.deepEqual((await b.contexts()).map(r=>[r.session,r.lease]),[[sc.session,'free']]);
});

test('gc releases unmodified copies of open contexts idle for a day; open runs it in the background (#177)',async t=>{
  const w=await world(t),a=w.machine('a'),paths=localPaths(join(w.root,'a','analysis'),join(w.root,'a','roaming'));
  const scope=(o:{session:string;target:string})=>({session:o.session,target:o.target});
  const first=await a.open({file:w.file.path,session:'new'}),idle=scope(first);
  const edited=scope(await a.open({target:first.target,session:'new'}));await set(a,edited,'x','unpublished');
  // A copy the native layer cannot release (e.g. bound to another project) is reported; the others are still collected.
  const stuck=scope(await a.open({target:first.target,session:'new'})),stuckRoot=await a.copyRoot(stuck),release=w.native.release.bind(w.native);
  w.native.release=async(r,copy,force)=>{if(copy.root===stuckRoot)throw Object.assign(new Error('bound elsewhere'),{code:'native.invalid'});return release(r,copy,force);};
  const recent=scope(await a.open({target:first.target,session:'new'}));
  const age=async(s:Scope)=>{const old=new Date(Date.now()-CONTEXT_IDLE_MS-60_000);await utimes(join(paths.contexts,s.session,s.target+'.json'),old,old);};
  const sessions=async(m:Coordinator)=>(await m.contexts()).map(r=>r.session).sort();
  // A running worker keeps its context however old the record is; stopping workers (the idle cool-down) leaves them aged.
  for(const s of [idle,edited,stuck,recent])await age(s);
  assert.deepEqual((await a.gc()).released,[]);
  await a.dispose();
  // Any command on a context is a use: status keeps `recent`.
  await a.status(recent);
  const collected=await a.gc();
  assert.deepEqual(collected.released,[idle]);
  assert.deepEqual(collected.retained.sort((x,y)=>x.session.localeCompare(y.session)),
    [{...edited,reason:'modified'},{...stuck,reason:'bound elsewhere'}].sort((x,y)=>x.session.localeCompare(y.session)),'unpublished work stays; a failing copy does not stop the pass');
  assert.deepEqual(await sessions(a),[edited.session,stuck.session,recent.session].sort());
  // The next owner's first open collects in the background; open does not wait for it.
  await age(recent);const b=w.machine('a',60);
  // Explicit sessions: a new one would take an expired pooled copy (#201), which is not what this test is about.
  const fresh=scope(await b.open({target:first.target,session:'s_fresh'}));await b.dispose();
  assert.deepEqual(await sessions(b),[edited.session,stuck.session,fresh.session].sort());
  // The interval holds across owners: another owner's open within the hour does not collect.
  await age(fresh);const c=w.machine('a',60);
  const last=scope(await c.open({target:first.target,session:'s_last'}));await c.dispose();
  assert.deepEqual(await sessions(c),[edited.session,stuck.session,fresh.session,last.session].sort());
});

test('targets list and status are read-only: no project is created and Ghidra Server is not started',async t=>{
  const w=await world(t),a=w.machine('a');let ensured=0,created=0;
  const ensure=w.hub.ensureGhidra.bind(w.hub),project=w.hub.project.bind(w.hub);
  w.hub.ensureGhidra=async(...x)=>{ensured++;return ensure(...x);};w.hub.project=async(...x)=>{created++;return project(...x);};
  assert.deepEqual(await a.targets(),[]);assert.deepEqual([ensured,created,w.hub.projectsByName.size],[0,0,0]);
  const opened=await a.open({file:w.file.path,session:'new'}),s={session:opened.session,target:opened.target};
  ensured=0;created=0;
  assert.equal((await a.targets()).length,1);
  const running=await a.status(s) as {server?:string;version?:number};assert.deepEqual([running.server,running.version],['running',1]);
  const status=w.hub.status.bind(w.hub);
  w.hub.status=async()=>{const x=await status();return {...x,ghidra:{...x.ghidra,running:false}};};
  const stopped=await a.status(s) as {server?:string;version?:number;hub?:string};
  assert.deepEqual([stopped.hub,stopped.server,stopped.version],['available','stopped',undefined]);
  assert.deepEqual([ensured,created],[0,0]);
});

test('hub unavailable: running workers keep reading; anything that needs the hub fails clearly',async t=>{
  const w=await world(t),a=w.machine('a');
  const opened=await a.open({file:w.file.path,session:'new'}),s={session:opened.session,target:opened.target};
  await set(a,s,'x','local');
  w.hub.available=false;
  assert.equal(await get(a,s,'x'),'local');
  await set(a,s,'y','still local');
  await assert.rejects(a.merge(s),code('hub.unavailable'));
  await assert.rejects(a.refresh(s),code('hub.unavailable'));
  await assert.rejects(a.open({file:w.file.path,session:'new'}),code('hub.unavailable'));
  await assert.rejects(a.targets(),code('hub.unavailable'));
  assert.equal((await a.status(s)).hub,'unavailable');
  // The same storage after an owner restart (or an idle stop) has no running worker: it starts from the copy alone, without the hub.
  await a.dispose();const restarted=w.machine('a');
  assert.equal(await get(restarted,s,'y'),'still local');
  await restarted.setMode(s,'gui');assert.equal(await get(restarted,s,'y'),'still local');
  await assert.rejects(restarted.merge(s),code('hub.unavailable'));
  w.hub.available=true;
  assert.equal(await get(restarted,s,'y'),'still local');
  assert.deepEqual(await restarted.merge(s),{...s,state:'published',version:2});
});

test('one hub connection and one project lookup serve every command; a hub that went away is connected again',async t=>{
  const w=await world(t);let connects=0,lookups=0,statuses=0;
  const project=w.hub.project.bind(w.hub),status=w.hub.status.bind(w.hub),ensure=w.hub.ensureGhidra.bind(w.hub);
  w.hub.project=async(...x)=>{lookups++;return project(...x);};w.hub.status=async()=>{statuses++;return status();};
  const a=new Coordinator({hub:async()=>{connects++;return w.hub;},native:async()=>({native:w.native,runtimeFingerprint:'fp-1'}),
    analysis:join(w.root,'a','analysis'),cacheBase:join(w.root,'a','roaming'),project:'demo'});
  t.after(()=>a.dispose());
  const opened=await a.open({file:w.file.path,session:'new'}),s={session:opened.session,target:opened.target};
  await set(a,s,'x','1');await a.merge(s);await a.refresh(s);await a.status(s);await a.targets();await a.merge(s);
  assert.deepEqual([connects,lookups,statuses],[1,1,1]);
  // The hub stops answering once (a local hub that idled out): the cached client is dropped, connecting again starts it.
  let down=true;w.hub.ensureGhidra=async(...x)=>{if(down){down=false;throw Object.assign(new Error('connection refused'),{code:'hub.unavailable'});}return ensure(...x);};
  await set(a,s,'y','2');assert.deepEqual(await a.merge(s),{...s,state:'published',version:3});
  assert.deepEqual([connects,lookups],[2,2]);
  // An unavailable hub fails the command and the next one connects again.
  w.hub.available=false;await assert.rejects(a.refresh(s),code('hub.unavailable'));
  w.hub.available=true;assert.deepEqual(await a.refresh(s),{...s,state:'current',version:3});
  assert.equal(connects,4);
});

test('the exiting owner stops a worker whose save fails and records the failure in the audit (#216)',async t=>{
  const f=await createCliFixture(t,{applicationId:'insight-cli',profiles:[{name:'default',permissions:['ReadOnly','Update']}]});
  const hub=new FakeHub(),native=new FakeNative(),create=()=>f.createApplication(runtime=>createInsightCli({runtime,hub:async()=>hub,native:async()=>({native,runtimeFingerprint:'fp-1'})}));
  const app=create(),input=await fakeFile(f.root,'fixture.exe','cli fixture');
  const opened=await f.json(app,['ghidra','open',input.path,'--session','new']) as {session:string;target:string};
  [...native.workers.values()][0]!.save=async()=>{throw Object.assign(new Error('java.io.IOException: Unable to lock due to active transaction'),{code:'native.failed'});};
  await app.dispose();
  assert.equal(native.workers.size,0,'no worker outlives its owner');
  const next=create();t.after(()=>next.dispose());
  const items=(await f.json(next,['audit','list','--command','ipc-server shutdown']) as {items:Record<string,unknown>[]}).items;
  assert.deepEqual(items.map(i=>[i.event,i.session,i.target,i.exception,(i.failure as {code?:string})?.code]),
    [['worker.save-failed',opened.session,opened.target,'java.io.IOException','coordinator.busy']]);
});

test('CLI wires open, targets, status, research routing and merge to the core',async t=>{
  const f=await createCliFixture(t,{applicationId:'insight-cli',profiles:[{name:'default',permissions:['ReadOnly','Update','Destructive']}]});
  const hub=new FakeHub(),native=new FakeNative();
  const app=f.createApplication(runtime=>createInsightCli({runtime,hub:async()=>hub,native:async()=>({native,runtimeFingerprint:'fp-1'})}));
  const input=await fakeFile(f.root,'fixture.exe','cli fixture');
  const opened=await f.json(app,['ghidra','open',input.path,'--session','new']) as {session:string;target:string;published:boolean};
  assert.equal(opened.published,true);assert.ok(hub.projectsByName.has('default'),'the profile name is the default hub project');
  const selected=['--session',opened.session,'--target',opened.target];
  const targets=await f.json(app,['hub','targets','list']) as {items:{target:string;sha256:string}[]};
  assert.deepEqual(targets.items.map(t=>[t.target,t.sha256]),[[opened.target,input.sha256]]);
  // Target metadata (#182): set a version label and tags, then select by them.
  assert.deepEqual(await f.json(app,['hub','targets','set','--target',opened.target,'--version-label',' 0.4.1 (build 77) ','--add-tags','Steam, win64']),
    {target:opened.target,name:'fixture.exe',versionLabel:'0.4.1 (build 77)',tags:['steam','win64']});
  const pick=async(...filter:string[])=>((await f.json(app,['hub','targets','list',...filter]) as {items:{target:string}[]}).items.map(t=>t.target));
  assert.deepEqual(await pick('--tags','steam,WIN64'),[opened.target]);assert.deepEqual(await pick('--tags','steam,beta'),[]);
  assert.deepEqual(await pick('--version-label','0.4.1 (build 77)'),[opened.target]);assert.deepEqual(await pick('--version-label','0.4.2'),[]);
  assert.deepEqual(await f.json(app,['hub','targets','set','--target',opened.target,'--clear-version-label','--remove-tags','steam']),
    {target:opened.target,name:'fixture.exe',versionLabel:null,tags:['win64']});
  const listed=await f.json(app,['ghidra','memory','list',...selected,'--limit','5']) as {value:{path:string;parameters:Record<string,unknown>}};
  assert.deepEqual(listed.value,{path:'/list_program_items',parameters:{kind:'segments',limit:5,offset:0}});
  assert.equal((await f.json(app,['ghidra','status',...selected]) as {version:number}).version,1);
  assert.equal((await f.json(app,['ghidra','merge',...selected]) as {state:string}).state,'unchanged');
  const audit=async()=>(await f.json(app,['audit','list','--command','ghidra merge',...selected]) as {items:{event:string;operationId:string;state?:string;version?:number}[]}).items;
  const published=await audit();
  assert.deepEqual(published.map(row=>row.event).reverse(),['merge.queued','merge.preparing','merge.saving','merge.worker','merge.reopen','merge.host','command.succeeded']);
  assert.deepEqual([published[0]?.state,published[0]?.version],['unchanged',1]);
  const sessions=await f.json(app,['sessions','list']) as {items:{session:string;targets:string[];contexts:{target:string;state:string;lease?:string}[]}[]};
  assert.deepEqual(sessions.items.map(i=>[i.session,i.targets,i.contexts.map(c=>[c.target,c.state,c.lease])]),[[opened.session,[opened.target],[[opened.target,'open','leased']]]]);
  const missing=await f.run(app,['ghidra','strings','search','--session','s_none','--target',opened.target,'--contains','x','--json']);
  assert.equal(JSON.parse(missing.stderr).error.code,'coordinator.notFound');
  hub.available=false;
  const offline=await f.run(app,['ghidra','merge',...selected,'--json']);
  assert.equal(JSON.parse(offline.stderr).error.code,'hub.unavailable');
  const failed=await audit();
  assert.equal(failed[0]?.event,'command.failed');
  assert.notEqual(failed[0]?.operationId,published[0]?.operationId);
  hub.available=true;
  assert.equal((await f.json(app,['ghidra','close',...selected,'--release']) as {released:boolean}).released,true);
});

// #201: `open --session new` takes a free pooled copy of the program before it checks out a new one.
const scopeOf=(o:{session:string;target:string})=>({session:o.session,target:o.target});
const ageRecord=async(root:string,m:string,s:Scope,ms:number)=>{const old=new Date(Date.now()-ms-60_000);await utimes(join(root,m,'analysis','contexts',s.session,s.target+'.json'),old,old);};

test('a closed copy goes to the next new session, updated to the latest version, and the old session is gone (#201)',async t=>{
  const w=await world(t),a=w.machine('a'),b=w.machine('b');
  const first=scopeOf(await a.open({file:w.file.path,session:'new'}));const copy=await a.copyRoot(first);
  await set(a,first,'name@401000','alpha');await a.merge(first,{close:true});
  // Another machine publishes meanwhile: the pooled copy is behind.
  const other=scopeOf(await b.open({target:first.target,session:'new'}));await set(b,other,'name@402000','beta');await b.merge(other);
  const checkouts=w.native.checkouts;
  const next=await a.open({target:first.target,session:'new'}),second=scopeOf(next);
  assert.notEqual(second.session,first.session);assert.equal(w.native.checkouts,checkouts,'no new checkout');
  assert.equal(await a.copyRoot(second),copy,'the same working copy');
  assert.deepEqual([next.version,next.latestVersion,next.modified],[3,3,false]);
  assert.equal(await get(a,second,'name@402000'),'beta');assert.equal(await get(a,second,'name@401000'),'alpha');
  // A stale caller of the old session reaches nothing: it has no context any more.
  await assert.rejects(a.request(first,'GET','/get',{field:'x'}),code('coordinator.notFound'));
  assert.deepEqual((await a.contexts()).map(r=>[r.session,r.lease]),[[second.session,'leased']]);
  // A session reopened by id after its copy was handed out gets a new copy, never the handed-out one.
  const again=await a.open({target:first.target,session:first.session});
  assert.notEqual(await a.copyRoot(scopeOf(again)),copy);
});

test('a copy with unpublished changes is kept aside with its session; reopened, published and closed it rejoins the pool (#201)',async t=>{
  const w=await world(t),a=w.machine('a');
  const dirty=scopeOf(await a.open({file:w.file.path,session:'new'}));await set(a,dirty,'x','unpublished');await a.close(dirty);
  const checkouts=w.native.checkouts,fresh=scopeOf(await a.open({target:dirty.target,session:'new'}));
  assert.equal(w.native.checkouts,checkouts+1,'a new checkout instead');
  const aside=(await a.contexts()).find(r=>r.session===dirty.session)!;
  assert.equal(aside.lease,'aside');assert.match(aside.keptAside!.reason,/unpublished changes/);
  await a.open({target:dirty.target,session:dirty.session});assert.equal(await get(a,dirty,'x'),'unpublished');
  await a.merge(dirty,{close:true});await a.close(fresh);
  assert.deepEqual((await a.contexts()).map(r=>r.lease).sort(),['free','free']);
});

test('an open copy idle for the lease period or since the machine booted goes to the next new session; a running worker keeps it (#201)',async t=>{
  const w=await world(t),booted={at:0},a=w.machine('a',0,()=>booted.at);
  const held=scopeOf(await a.open({file:w.file.path,session:'new'}));
  await ageRecord(w.root,'a',held,LEASE_IDLE_MS);
  assert.equal((await a.contexts())[0]?.lease,'leased','its worker runs');
  const busy=scopeOf(await a.open({target:held.target,session:'new'}));assert.notEqual(await a.copyRoot(busy),await a.copyRoot(held));
  await a.dispose();
  // The holder stopped (crashed agent: the idle cool-down stops the worker) and the lease period passed.
  await ageRecord(w.root,'a',held,LEASE_IDLE_MS);
  assert.equal((await a.contexts()).find(r=>r.session===held.session)?.lease,'expired');
  const taken=scopeOf(await a.open({target:held.target,session:'new'}));
  assert.equal(await a.copyRoot(taken),join(w.root,'a','analysis',(await a.contexts()).find(r=>r.session===taken.session)!.copy!));
  await assert.rejects(a.status(held),code('coordinator.notFound'));
  // After a reboot nobody holds a lease, however recent its last use.
  await a.dispose();booted.at=Date.now()+1000;
  assert.deepEqual((await a.contexts()).map(r=>r.lease),['expired','expired']);
});

test('two new sessions at once never share a pooled copy (#201)',async t=>{
  const w=await world(t),a=w.machine('a');
  const first=scopeOf(await a.open({file:w.file.path,session:'new'}));await a.close(first);
  const checkouts=w.native.checkouts;
  const [x,y]=await Promise.all([a.open({target:first.target,session:'new'}),a.open({target:first.target,session:'new'})]);
  assert.notEqual(await a.copyRoot(scopeOf(x)),await a.copyRoot(scopeOf(y)));
  assert.equal(w.native.checkouts,checkouts+1,'one takes the pooled copy, the other checks out');
});

test('a pooled copy Ghidra cannot update is kept aside; an unavailable hub fails the open and keeps the copy free (#201)',async t=>{
  const w=await world(t),a=w.machine('a');
  const first=scopeOf(await a.open({file:w.file.path,session:'new'}));await a.close(first);
  const adopt=w.native.adopt.bind(w.native);
  w.native.adopt=async()=>{throw Object.assign(new Error('hub gone'),{code:'hub.unavailable'});};
  await assert.rejects(a.open({target:first.target,session:'new'}),code('hub.unavailable'));
  assert.equal((await a.contexts())[0]?.lease,'free');
  w.native.adopt=async()=>{throw Object.assign(new Error('Ghidra could not update the working copy'),{code:'native.invalid'});};
  const next=scopeOf(await a.open({target:first.target,session:'new'}));
  assert.equal((await a.contexts()).find(r=>r.session===first.session)?.lease,'aside');
  assert.notEqual(await a.copyRoot(next),await a.copyRoot(first));
  w.native.adopt=adopt;
});

test('a transient failure leaves a pooled copy free and the open checks out; a handed-out copy keeps none of its holder\'s mode (#201)',async t=>{
  const w=await world(t),a=w.machine('a');
  const first=scopeOf(await a.open({file:w.file.path,session:'new',mode:'gui'}));await a.close(first);
  const adopt=w.native.adopt.bind(w.native);
  w.native.adopt=async()=>{throw Object.assign(new Error('connection reset'),{code:'native.failed'});};
  const checkouts=w.native.checkouts,other=scopeOf(await a.open({target:first.target,session:'new'}));
  assert.equal(w.native.checkouts,checkouts+1);assert.equal((await a.contexts()).find(r=>r.session===first.session)?.lease,'free');
  await a.close(other);w.native.adopt=adopt;
  const taken=await a.open({target:first.target,session:'new'});
  assert.equal(taken.mode,'headless','the GUI mode of an earlier holder is not inherited');
});

test('invalid build metadata fails before project creation, upload or registration',async t=>{
  const w=await world(t),a=w.machine('a');
  for(const change of [{addTags:['a b c']},{versionLabel:'x'.repeat(129)}])
    await assert.rejects(a.addTarget(w.file.path,{change}),e=>(e as {code:string}).code==='hub.invalid');
  assert.equal(w.hub.projectsByName.size,0);assert.equal(w.hub.blobs.size,0);
});

test('initial check-in holds the context through a long analysis and leaves later edits local',async t=>{
  const w=await world(t),a=w.machine('a');
  let signal!:()=>void,resume!:()=>void;
  const started=new Promise<void>(resolve=>{signal=resolve;}),proceed=new Promise<void>(resolve=>{resume=resolve;});
  t.mock.timers.enable({apis:['setTimeout']});
  w.native.workerOps=true;
  const start=w.native.startWorker.bind(w.native);let saves=0;
  w.native.startWorker=async copy=>{
    const worker=await start(copy);
    worker.save=async()=>{saves++;};
    worker.analyze=async()=>{
      await worker.request('POST','/set',{field:'analysis',value:'done'});
      signal();await proceed;return {};
    };
    return worker;
  };
  const {target}=await a.addTarget(w.file.path),s={session:'s',target:target.id};
  const opening=a.open({...s,analysis:true});
  await started;t.mock.timers.tick(16*60000);
  const edit=set(a,s,'later','local');
  resume();
  const result=await opening;await edit;
  assert.equal(result.version,2);assert.equal(result.latestVersion,undefined);assert.equal(result.modified,undefined);
  assert.deepEqual(w.native.workerCalls,['checkin']);assert.equal(saves,0);
  assert.equal([...w.native.items.values()][0]!.versions[1]!.later,undefined);
  assert.equal(await get(a,s,'later'),'local');
  assert.equal(w.native.workers.size,1);
  t.mock.timers.tick(15*60000);
  assert.equal((await a.status(s)).worker,'stopped');
});

test('GC previews and collection leave the worker idle deadline unchanged',async t=>{
  const w=await world(t),a=w.machine('a');
  t.mock.timers.enable({apis:['setTimeout']});
  const s=await a.open({file:w.file.path,session:'new'});
  t.mock.timers.tick(10*60000);
  await a.gc({dryRun:true});await a.gc({});
  t.mock.timers.tick(5*60000);
  assert.equal((await a.status(s)).worker,'stopped');
});

test('failed close restores idle timeout for the retained worker',async t=>{
  const w=await world(t),a=w.machine('a');
  t.mock.timers.enable({apis:['setTimeout']});
  const s=await a.open({file:w.file.path,session:'new'});
  const worker=[...w.native.workers.values()][0]!;
  worker.save=async()=>{throw Error('disk full');};
  await assert.rejects(a.close(s),/disk full/);
  assert.equal(worker.running,true);worker.save=async()=>{};
  t.mock.timers.tick(15*60000);
  assert.equal((await a.status(s)).worker,'stopped');
});

test('a merge that failed is repeated at once on the closed copy',async t=>{
  const w=await world(t),a=w.machine('a'),s=await a.open({file:w.file.path,session:'new'});
  const worker=[...w.native.workers.values()][0]!;
  worker.checkin=async()=>{throw Object.assign(Error('half-way'),{code:'native.failed'});};
  // A lost answer: the server may hold the version, so the copy asks again before the next edit.
  let calls=0;const checkin=w.native.checkin.bind(w.native);
  w.native.checkin=async(...args)=>{calls++;return checkin(...args);};
  const merged=await a.merge(s);assert.deepEqual([merged.state,merged.notes?.length],['published',1]);assert.deepEqual([worker.running,calls],[false,1]);
  w.native.checkin=async()=>{calls++;throw Object.assign(Error('no answer'),{code:'native.failed'});};
  await assert.rejects(a.merge(s),/no answer/);assert.equal(calls,3);
  // A killed worker's merge is not repeated: the kill asked to end it.
  await a.open({session:s.session,target:s.target});
  const next=[...w.native.workers.values()].at(-1)!;let end=()=>{};
  next.checkin=()=>new Promise((_,reject)=>{end=()=>reject(Object.assign(Error('killed'),{code:'native.failed'}));});
  const kill=next.kill.bind(next);next.kill=async()=>{end();await kill();};
  const merging=assert.rejects(a.merge(s),/killed/);await new Promise(done=>setTimeout(done,50));
  await a.close(s,{kill:true});await merging;assert.equal(calls,3);
});

for(const stage of ['checkout','start','merge','conflict'])test('first import recovery after '+stage,async t=>{
  const w=await world(t),a=w.machine('a'),start=w.native.startWorker.bind(w.native);
  if(stage==='checkout')w.native.checkout=async()=>{throw Error('checkout unavailable');};
  w.native.startWorker=async copy=>{
    if(stage==='start')throw Error('worker unavailable');
    const worker=await start(copy);worker.analyze=async()=>({});
    worker.checkin=async()=>{if(stage==='conflict')return {state:'conflict',conflicts:1,summary:'native conflict'};throw Error('server unavailable');};
    return worker;
  };
  await assert.rejects(a.open({file:w.file.path,session:'new',analysis:true,project:'Other Project'}),error=>{
    const message=(error as Error).message;
    assert.match(message,/Version 1 .* published.*--session s_\w+ --target t_\w+/);
    if(stage==='conflict'){assert.match(message,/native conflict/);assert.doesNotMatch(message,/Retry ghidra merge/);}
    else if(stage==='merge'){assert.match(message,/Analysis was saved\. Retry ghidra merge/);assert.doesNotMatch(message,/analysis run/);}
    else assert.match(message,/ghidra open .*--project "Other Project".*ghidra analysis run .*then ghidra merge/);
    return true;
  });
});

test('close during initial analysis waits for publication on the current server endpoint',async t=>{
  const w=await world(t),a=w.machine('a'),start=w.native.startWorker.bind(w.native);
  const {target}=await a.addTarget(w.file.path),s={session:'s',target:target.id};
  let closing:Promise<unknown>|undefined;
  const order:string[]=[];
  w.native.startWorker=async copy=>{
    const worker=await start(copy),ensure=w.hub.ensureGhidra.bind(w.hub);
    worker.analyze=async()=>{
      closing=a.close(s).then(()=>order.push('closed'));
      w.hub.ensureGhidra=async fp=>({...await ensure(fp),port:23456});
      return {};
    };
    worker.checkin=async ref=>{order.push('checkin:'+ref.port);return {state:'unchanged',version:1};};
    return worker;
  };
  await a.open({...s,analysis:true});await closing;
  assert.deepEqual(order,['checkin:23456','closed']);
});
