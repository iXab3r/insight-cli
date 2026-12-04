import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp,readdir,rm,stat} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {CliError} from '@eyeauras/cli-factory';
import {createCliFixture} from '@eyeauras/cli-factory/testing';
import {Coordinator,type Scope} from '../src/core/coordinator.js';
import {createInsightCli} from '../src/cli.js';
import {localPaths} from '../src/core/layout.js';
import {FakeHub,FakeNative,fakeFile} from './hub-fakes.js';

/** One hub and one Ghidra Server shared by several machines; each machine has its own storage and coordinator. */
async function world(t:{after:(action:()=>Promise<void>)=>void}) {
  const root=await mkdtemp(join(tmpdir(),'insight-core-')),hub=new FakeHub(),native=new FakeNative(),machines:Coordinator[]=[];
  const calls={putBlob:0,importPublish:0,getBlob:0};
  const put=hub.putBlob.bind(hub),get=hub.getBlob.bind(hub),imp=native.importPublish.bind(native);
  hub.putBlob=async(...a)=>{calls.putBlob++;return put(...a);};hub.getBlob=async(...a)=>{calls.getBlob++;return get(...a);};
  native.importPublish=async(...a)=>{calls.importPublish++;return imp(...a);};
  t.after(async()=>{for(const m of machines)await m.dispose();await rm(root,{recursive:true,force:true});});
  const machine=(name:string)=>{const m=new Coordinator({hub:async()=>hub,native:async()=>({native,runtimeFingerprint:'fp-1'}),
    analysis:join(root,name,'analysis'),roaming:join(root,name,'roaming'),project:'demo'});machines.push(m);return m;};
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
  // Reopening the same context keeps the copy and its worker.
  const again=await a.open({target:opened.target,session:opened.session});
  assert.equal(again.session,opened.session);assert.equal(w.native.workers.size,1);assert.deepEqual(w.calls,{putBlob:1,importPublish:1,getBlob:0});
});

test('a second machine opening the same sha256 or the target id neither uploads nor imports',async t=>{
  const w=await world(t),a=w.machine('a'),b=w.machine('b');
  const first=await a.open({file:w.file.path,session:'new'});
  const same=await b.open({file:w.file.path,session:'new'});
  assert.equal(same.target,first.target);assert.deepEqual([same.uploaded,same.registered,same.published],[false,false,false]);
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

test('close keeps the copy, release refuses unpublished work unless forced, and gc collects closed copies and unused binaries',async t=>{
  const w=await world(t),a=w.machine('a'),b=w.machine('b');
  const opened=await a.open({file:w.file.path,session:'new'}),sa={session:opened.session,target:opened.target};
  const copy=localPaths(join(w.root,'a','analysis'),join(w.root,'a','roaming')).context(sa.session,sa.target);
  await set(a,sa,'x','1');
  assert.deepEqual(await a.close(sa),{...sa,state:'closed',released:false});
  assert.equal(w.native.workers.size,0);(await stat(copy)).isDirectory();
  await assert.rejects(a.request(sa,'GET','/get',{field:'x'}),code('coordinator.closed'));
  await assert.rejects(a.close(sa,{release:true}),code('coordinator.modified'));
  assert.deepEqual((await a.gc()).retained,[{...sa,reason:'modified'}]);
  assert.deepEqual(await a.close(sa,{release:true,force:true}),{...sa,state:'closed',released:true,discardedChanges:true});
  await assert.rejects(stat(copy));assert.deepEqual(await a.contexts(),[]);
  await assert.rejects(a.close(sa),code('coordinator.notFound'));
  // A closed, unmodified copy and a cached binary no open context uses are collected.
  const other=await b.open({target:opened.target,session:'new'}),sb={session:other.session,target:other.target};
  await b.targetFile(opened.target);await b.close(sb);
  const preview=await b.gc({dryRun:true});assert.deepEqual([preview.state,preview.released,preview.removedBlobs],['preview',[sb],[w.file.sha256]]);
  assert.equal((await b.contexts()).length,1);
  const collected=await b.gc();assert.deepEqual([collected.released,collected.removedBlobs],[[sb],[w.file.sha256]]);
  assert.deepEqual(await b.contexts(),[]);
  const cache=join(w.root,'b','roaming','.cache','blobs',w.file.sha256.slice(0,2));assert.deepEqual(await readdir(cache),[]);
  // Merge --close publishes and releases in one step.
  const third=await b.open({target:opened.target,session:'new'}),sc={session:third.session,target:third.target};
  await set(b,sc,'y','2');assert.deepEqual(await b.merge(sc,{close:true}),{...sc,state:'published',version:2,closed:true,released:true});
  assert.deepEqual(await b.contexts(),[]);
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
  // The same storage after an owner restart has no running worker: reading needs the hub to start one.
  await a.dispose();const restarted=w.machine('a');
  await assert.rejects(restarted.request(s,'GET','/get',{field:'x'}),(error:unknown)=>{code('hub.unavailable')(error);assert.match((error as Error).message,/no running worker/);return true;});
  w.hub.available=true;
  assert.equal(await get(restarted,s,'y'),'still local');
  assert.deepEqual(await restarted.merge(s),{...s,state:'published',version:2});
});

test('CLI wires open, targets, status, research routing, merge and not-available leaves to the core',async t=>{
  const f=await createCliFixture(t,{applicationId:'insight-cli',profiles:[{name:'default',permissions:['ReadOnly','Update','Destructive']}]});
  const hub=new FakeHub(),native=new FakeNative();
  const app=f.createApplication(runtime=>createInsightCli({runtime,hub:async()=>hub,native:async()=>({native,runtimeFingerprint:'fp-1'})}));
  const input=await fakeFile(f.root,'fixture.exe','cli fixture');
  const opened=await f.json(app,['ghidra','open',input.path,'--session','new']) as {session:string;target:string;published:boolean};
  assert.equal(opened.published,true);assert.ok(hub.projectsByName.has('default'),'the profile name is the default hub project');
  const selected=['--session',opened.session,'--target',opened.target];
  const targets=await f.json(app,['ghidra','targets','list']) as {items:{target:string;sha256:string}[]};
  assert.deepEqual(targets.items.map(t=>[t.target,t.sha256]),[[opened.target,input.sha256]]);
  const listed=await f.json(app,['ghidra','memory','list',...selected,'--limit','5']) as {value:{path:string;parameters:Record<string,unknown>}};
  assert.deepEqual(listed.value,{path:'/list_program_items',parameters:{kind:'segments',limit:5,offset:0}});
  assert.equal((await f.json(app,['ghidra','status',...selected]) as {version:number}).version,1);
  assert.equal((await f.json(app,['ghidra','merge',...selected]) as {state:string}).state,'unchanged');
  const sessions=await f.json(app,['sessions','list']) as {items:{session:string;targets:string[]}[]};
  assert.deepEqual(sessions.items,[{session:opened.session,targets:[opened.target]}]);
  const unavailable=await f.run(app,['ghidra','debugger','status',...selected,'--json']);
  assert.notEqual(unavailable.exitCode,0);assert.equal(JSON.parse(unavailable.stderr).error.code,'coordinator.notAvailable');
  const missing=await f.run(app,['ghidra','strings','search','--session','s_none','--target',opened.target,'--contains','x','--json']);
  assert.equal(JSON.parse(missing.stderr).error.code,'coordinator.notFound');
  hub.available=false;
  const offline=await f.run(app,['ghidra','merge',...selected,'--json']);
  assert.equal(JSON.parse(offline.stderr).error.code,'hub.unavailable');
  hub.available=true;
  assert.equal((await f.json(app,['ghidra','close',...selected,'--release']) as {released:boolean}).released,true);
});
