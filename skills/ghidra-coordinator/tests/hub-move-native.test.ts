// Native move of a project between two hubs (#161, docs/HUB.md Moving between hubs). Real Ghidra on disposable data
// roots; skipped unless INSIGHT_TEST_GHIDRA_HOME and INSIGHT_TEST_JAVA point at a runtime (used read-only).
import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {mkdtemp,rm,writeFile} from 'node:fs/promises';
import {hostname,tmpdir} from 'node:os';
import {join} from 'node:path';
import {programPath} from '../src/core/layout.js';
import {nativeInputs} from '../src/native-inputs.js';
import {JvmNativeGhidra,nativeRuntime} from '../src/native/index.js';
import type {RepositoryRef,WorkingCopy} from '../src/native/contract.js';
import {Hub} from '../src/hub/server.js';
import {HttpHubClient} from '../src/hub/client.js';
import {tinyPe} from './native-wc-fixture.js';

const home=process.env.INSIGHT_TEST_GHIDRA_HOME,java=process.env.INSIGHT_TEST_JAVA;
const skip=!home||!java?'Native hub move: set INSIGHT_TEST_GHIDRA_HOME and INSIGHT_TEST_JAVA':false;
const FP='native-move-test';

async function nativeHub(root:string,name:string,port:number){
  const hub=await Hub.start({dataRoot:join(root,name),listen:'127.0.0.1',port,runtime:{java:java!,ghidraHome:home!,fingerprint:FP},log:()=>{},autostartRegistered:async()=>false});
  const client=new HttpHubClient(`http://127.0.0.1:${port}`);
  return {hub,client,async repository(project:string):Promise<RepositoryRef>{return {...await client.ensureGhidra(FP),repository:project};}};
}
async function comment(n:JvmNativeGhidra,repo:RepositoryRef,copy:WorkingCopy,text:string){
  const w=await n.startWorker(copy,'headless');
  try{assert.equal((await w.request('POST','/set_comment',{program:copy.programPath,address:'0x401000',comment:text,type:'eol'}) as {status:string}).status,'success');await w.save();}
  finally{await w.stop();}
}

test('a project with three versions and an open checkout moves to another hub; the working copy re-binds and checks in',{skip,timeout:1_800_000},async t=>{
  const root=await mkdtemp(join(tmpdir(),'insight-hub-move-native-'));
  const a=await nativeHub(root,'hub-a',24000),b=await nativeHub(root,'hub-b',24010);
  const layers:JvmNativeGhidra[]=[];
  t.after(async()=>{await Promise.all(layers.map(l=>l.close()));await a.hub.shutdown();await b.hub.shutdown();await rm(root,{recursive:true,force:true,maxRetries:5,retryDelay:500});});
  const inputs=await nativeInputs({java,ghidraHome:home});
  const client=async(user:string)=>{const layer=new JvmNativeGhidra(await nativeRuntime(inputs,join(root,'helpers'),join(root,'temp-'+user),undefined,user));layers.push(layer);return layer;};
  const alice=await client('alice.HOSTA'),bob=await client('bob.HOSTB');

  const project=await a.client.project('move');
  const pe=join(root,'tiny.exe'),bytes=tinyPe(),sha256=createHash('sha256').update(bytes).digest('hex');await writeFile(pe,bytes);
  await a.client.putBlob(sha256,pe);
  const {target}=await a.client.registerTarget(project.id,{sha256,name:'tiny.exe',size:bytes.length});
  let repo=await a.repository(project.repository);
  const copy:WorkingCopy={root:join(root,'copies','alice'),programPath:programPath(target.id)};
  assert.deepEqual(await alice.importPublish({repository:repo,file:pe,programPath:copy.programPath,name:'tiny.exe',analysis:false}),{state:'published',version:1});
  const checkout=(await alice.checkout(repo,copy)).checkoutId!;
  await comment(alice,repo,copy,'two');assert.deepEqual(await alice.checkin(repo,copy,'two'),{state:'published',version:2});
  await comment(alice,repo,copy,'three');assert.deepEqual(await alice.checkin(repo,copy,'three'),{state:'published',version:3});
  await comment(alice,repo,copy,'unpublished on hub a');

  const output=join(root,'bundle');
  const exported=await a.client.admin<{programs:{path:string;versions:number[];checkouts:string[]}[]}>('export',{project:'move',output});
  assert.deepEqual(exported.programs.map(p=>[p.path,p.versions,p.checkouts]),[[copy.programPath,[1,2,3],[checkout]]]);
  // Frozen in Ghidra: no check-in and no new checkout; the working copy keeps its edits.
  await assert.rejects(alice.checkin(repo,copy,'refused'));
  await assert.rejects(bob.checkout(repo,{root:join(root,'copies','bob-a'),programPath:copy.programPath}));
  assert.equal((await alice.status(repo,copy)).modified,true);

  const imported=await b.client.admin('import',{input:output});
  assert.equal(imported.state,'imported');
  assert.deepEqual(await b.client.targets(project.id),[target]);
  await a.client.admin('state',{project:'move',action:'tombstone',movedTo:'127.0.0.1:24010'});
  await assert.rejects(a.client.project('move'),(e:{code?:string;message:string})=>e.code==='hub.moved'&&e.message.includes('127.0.0.1:24010'));

  // The working copy re-binds to hub b on its next checkout and publishes its edits there.
  repo=await b.repository(project.repository);
  const status=await alice.checkout(repo,copy);
  assert.deepEqual([status.version,status.latestVersion,status.modified,status.checkoutId],[3,3,true,checkout]);
  assert.deepEqual(await alice.checkin(repo,copy,'after move'),{state:'published',version:4});

  // Checkouts are listed with user and host; a stale one is released explicitly.
  const bobCopy:WorkingCopy={root:join(root,'copies','bob'),programPath:copy.programPath};
  const stale=(await bob.checkout(repo,bobCopy)).checkoutId!;
  const listed=(await b.client.admin<{checkouts:{user:string;host:string;checkout:string}[]}>('checkouts',{project:'move'})).checkouts;
  assert.deepEqual(listed.map(c=>[c.user,c.checkout,c.host]).sort(),[['alice.HOSTA',checkout,hostname()],['bob.HOSTB',stale,hostname()]]);
  assert.equal((await b.client.admin('release',{project:'move',target:target.id,checkout:stale})).released,true);
  assert.deepEqual((await b.client.admin<{checkouts:{user:string}[]}>('checkouts',{project:'move'})).checkouts.map(c=>c.user),['alice.HOSTA']);

  // Old versions go only on request and never the base of an open checkout.
  const gc=await b.client.admin<{versions:{versions:number[]}[]}>('gc',{versions:2});
  assert.deepEqual(gc.versions.map(v=>v.versions),[[1,2]]);
  assert.deepEqual((await b.hub.ghidra.inspect(project.repository))[0]!.versions.map(v=>v.version),[3,4]);
  await comment(alice,repo,copy,'after gc');
  assert.deepEqual(await alice.checkin(repo,copy,'after gc'),{state:'published',version:5});

  // Removing the project deletes its repository on a real Ghidra Server, which does not implement deleteRepository (#195).
  const removed=await b.client.admin<{removed:boolean;repositoryDeleted:boolean;checkoutsDropped:number}>('remove-project',{project:'move',force:true});
  assert.deepEqual([removed.removed,removed.repositoryDeleted,removed.checkoutsDropped],[true,true,1]);
  assert.equal((await b.client.admin<{items:{project:string}[]}>('projects',{})).items.some(p=>p.project==='move'),false);
  const again=await b.client.project('move');
  assert.notEqual(again.id,project.id);
});
