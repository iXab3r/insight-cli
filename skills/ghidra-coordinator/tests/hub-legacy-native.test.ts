// Native legacy import (#161): a synthetic per-profile model built here in temp (no-auth Ghidra Server, repository
// named like the old one, a checkout owned by `publisher`, a project whose OWNER is another name, a workspace DB with
// a target row) is imported into a hub; the copied working copy re-binds and checks in. Never touches real profiles.
import test from 'node:test';
import {hashTree} from './tree-hash.js';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {mkdtemp,rename,rm,writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {localPaths,programPath} from '../src/core/layout.js';
import {importLegacyProfile} from '../src/core/legacy-import.js';
import {nativeInputs} from '../src/native-inputs.js';
import {JvmNativeGhidra,nativeRuntime} from '../src/native/index.js';
import type {WorkingCopy} from '../src/native/contract.js';
import {Hub} from '../src/hub/server.js';
import {HttpHubClient} from '../src/hub/client.js';
import {scanRepository,setProperty} from '../src/hub/repository.js';
import {compileTestServer,startTestServer,tinyPe,type TestServer} from './native-wc-fixture.js';
import {legacyPaths,writeLegacyProfile} from './hub-legacy-fixture.js';

const home=process.env.INSIGHT_TEST_GHIDRA_HOME,java=process.env.INSIGHT_TEST_JAVA;
const skip=!home||!java?'Native legacy import: set INSIGHT_TEST_GHIDRA_HOME and INSIGHT_TEST_JAVA':false;
const OLD_PORT=24030,HUB_PORT=24040,FP='native-legacy-test',USER='me.HOSTM';

test('a legacy profile becomes a hub project; its copied working copy re-binds and publishes',{skip,timeout:1_800_000},async t=>{
  const root=await mkdtemp(join(tmpdir(),'insight-hub-legacy-native-')),analysis=join(root,'analysis'),roaming=join(root,'roaming');
  let server:TestServer|undefined,hub:Hub|undefined;
  const layers:JvmNativeGhidra[]=[];
  t.after(async()=>{await Promise.all(layers.map(l=>l.close()));await server?.stop();await hub?.shutdown();await rm(root,{recursive:true,force:true,maxRetries:5,retryDelay:500});});
  const inputs=await nativeInputs({java,ghidraHome:home});
  const hex=createHash('sha256').update(root).digest('hex').slice(0,32),repository='insight_'+hex;
  const bytes=tinyPe(),sha256=createHash('sha256').update(bytes).digest('hex'),target='t_'+createHash('sha256').update('legacy:'+sha256).digest('hex').slice(0,32);
  const session='s_legacy',legacyRoot=join(analysis,'workspace','ghidra-native','context','c1','w-1');

  // The old model: its owned server with the profile repository, the publisher's checkout with unsaved-to-server work.
  const paths=legacyPaths(analysis,repository);
  const classes=await compileTestServer(inputs,join(root,'server-classes'));
  server=await startTestServer(inputs,classes,join(paths.server,'data'),OLD_PORT,repository,join(root,'old-server-home'));
  const publisher=new JvmNativeGhidra(await nativeRuntime(inputs,join(root,'helpers'),join(root,'temp-publisher'),undefined,'publisher'));layers.push(publisher);
  const old={host:'127.0.0.1',port:OLD_PORT,runtimeFingerprint:FP,repository};
  const pe=join(root,'tiny.exe');await writeFile(pe,bytes);
  assert.equal((await publisher.importPublish({repository:old,file:pe,programPath:programPath(target),name:'tiny.exe',analysis:false})).state,'published');
  const legacyCopy:WorkingCopy={root:legacyRoot,programPath:programPath(target)};
  const checkout=(await publisher.checkout(old,legacyCopy)).checkoutId!;
  const w=await publisher.startWorker(old,legacyCopy,'headless');
  try{await w.request('POST','/set_comment',{program:legacyCopy.programPath,address:'0x401000',comment:'legacy work',type:'eol'});await w.save();}finally{await w.stop();}
  await server.stop();server=undefined;
  // The old checkouts were Ghidra projects named `view`; its OWNER is another name than this client.
  await rename(join(legacyRoot,'wc.gpr'),join(legacyRoot,'view.gpr'));await rename(join(legacyRoot,'wc.rep'),join(legacyRoot,'view.rep'));
  await setProperty(join(legacyRoot,'view.rep','project.prp'),'OWNER','OldOsUser');
  await writeLegacyProfile(analysis,{profile:'legacy',repository,port:OLD_PORT,targets:[{id:target,name:'tiny.exe',sha256,size:bytes.length,content:bytes}],
    contexts:[{id:'c1',session,target,root:legacyRoot,checkoutId:Number(checkout),state:'active'}]});
  const before=await hashTree(paths.workspace);

  hub=await Hub.start({dataRoot:join(root,'hub'),listen:'127.0.0.1',port:HUB_PORT,runtime:{java:java!,ghidraHome:home!,fingerprint:FP},log:()=>{},autostartRegistered:async()=>false});
  const client=new HttpHubClient(`http://127.0.0.1:${HUB_PORT}`);
  const options={profile:'legacy',analysis,roaming,user:USER,hub:async()=>client};
  const dry=await importLegacyProfile({...options,dryRun:true});
  assert.deepEqual(dry.checkoutOwners,[{path:programPath(target),checkout,from:'publisher',to:USER}]);
  assert.deepEqual(await client.projects(),[]);
  const done=await importLegacyProfile({...options,dryRun:false});
  assert.equal(done.hub,'imported');
  assert.deepEqual((await client.targets(hex)).map(x=>x.id),[target]);
  assert.equal(await client.hasBlob(sha256),true);
  assert.deepEqual(await hashTree(paths.workspace),before,'the old profile is unchanged');
  assert.deepEqual((await scanRepository(paths.repository))[0]!.checkouts.map(c=>c.user),['publisher'],'the old repository keeps its owners');

  // This client checks out the copy: Ghidra re-binds it to the hub and keeps the legacy work.
  const me=new JvmNativeGhidra(await nativeRuntime(inputs,join(root,'helpers'),join(root,'temp-me'),undefined,USER));layers.push(me);
  const repo={...await client.ensureGhidra(FP),repository};
  const copy:WorkingCopy={root:localPaths(analysis,roaming).context(session,target),programPath:programPath(target)};
  const status=await me.checkout(repo,copy);
  assert.deepEqual([status.checkoutId,status.version,status.modified],[checkout,1,true]);
  assert.deepEqual(await me.checkin(repo,copy,'legacy work'),{state:'published',version:2});
  assert.deepEqual((await client.admin<{checkouts:{user:string}[]}>('checkouts',{project:'legacy'})).checkouts.map(c=>c.user),[USER]);
});
