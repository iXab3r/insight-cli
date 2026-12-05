// Offline legacy import (#161): a synthetic per-profile model in temp becomes a hub project; the source stays untouched.
import test from 'node:test';
import {hashTree} from './tree-hash.js';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFile,mkdtemp,rm} from 'node:fs/promises';
import {createServer} from 'node:net';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {localPaths} from '../src/core/layout.js';
import {importLegacyProfile} from '../src/core/legacy-import.js';
import {Hub} from '../src/hub/server.js';
import {HttpHubClient} from '../src/hub/client.js';
import {properties,repositoryDirectory,scanRepository} from '../src/hub/repository.js';
import {DiskGhidra,writeItem} from './hub-fake-ghidra.js';
import {writeLegacyProfile,writeLegacyProject} from './hub-legacy-fixture.js';

const failure=async(promise:Promise<unknown>)=>{try{await promise;}catch(error){return {code:(error as {code?:string}).code,message:(error as Error).message};}return {code:'resolved',message:''};};

test('legacy import: dry run changes nothing; the import keeps ids, rewrites owners in copies only and converges',async()=>{
  const root=await mkdtemp(join(tmpdir(),'insight-hub-legacy-')),analysis=join(root,'analysis'),roaming=join(root,'roaming');
  const hex='0123456789abcdef0123456789abcdef',repository='insight_'+hex,content='MZ legacy',sha256=createHash('sha256').update(content).digest('hex');
  const target='t_'+'a'.repeat(32),session='s_legacy1',checkoutRoot=join(analysis,'workspace','ghidra-native','context','c1','w-1');
  const p=await writeLegacyProfile(analysis,{profile:'old',repository,port:24120,targets:[{id:target,name:'game.exe',sha256,size:content.length,content}],
    contexts:[{id:'c1',session,target,root:checkoutRoot,checkoutId:1,state:'active'},{id:'c2',session:'s_other',target,root:join(root,'gone'),checkoutId:7,state:'dropped'}]});
  await writeItem(p.repository,0,'/'+target+'.bin','fid-1',[1,2],[
    {id:'1',user:'publisher',version:2,project:'HOSTA::'+checkoutRoot.replace(/\\/g,'/')+'/view'},{id:'2',user:'someone.ELSE',version:1,project:'HOSTB::/x/wc'}]);
  await writeLegacyProject(checkoutRoot,target,1,'OldOwner',24120,repository);
  const before=await hashTree(p.workspace);

  let hub:Hub|undefined;
  const options={profile:'old',analysis,roaming,user:'me.HOST',osUser:'OsUser',runtimeFingerprint:'fp-1',hub:async()=>{
    hub??=await Hub.start({dataRoot:join(root,'hub'),listen:'127.0.0.1',port:24121,log:()=>{},autostartRegistered:async()=>false,
      runtime:{java:'/j',ghidraHome:'/g',fingerprint:'fp-1'},ghidraChild:o=>new DiskGhidra(o)});
    return new HttpHubClient('http://127.0.0.1:24121',undefined,'me.HOST');
  }};
  try{
    const dry=await importLegacyProfile({...options,dryRun:true});
    assert.equal(dry.dryRun,true);assert.equal(hub,undefined,'a dry run does not touch the hub');
    assert.deepEqual(dry.project,{id:hex,name:'old',repository});
    assert.deepEqual(dry.targets,[{id:target,name:'game.exe',sha256,size:content.length}]);
    assert.deepEqual(dry.checkoutOwners,[{path:'/'+target+'.bin',checkout:'1',from:'publisher',to:'me.HOST'}]);
    assert.deepEqual(dry.workingCopies,[{session,target,from:checkoutRoot,to:localPaths(analysis,roaming).context(session,target),checkout:'1'}]);
    assert.deepEqual(dry.skipped,[{session:'s_other',target,reason:'checkout state dropped'}]);
    assert.deepEqual(await hashTree(analysis),before.map(f=>({...f,path:'workspace/'+f.path})),'nothing written');

    // The bundle names the profile's runtime, so a hub with another runtime refuses it before anything is activated.
    const other=await failure(importLegacyProfile({...options,runtimeFingerprint:'fp-2',dryRun:false}));
    assert.equal(other.code,'hub.runtime_mismatch');
    assert.deepEqual(await new HttpHubClient('http://127.0.0.1:24121').projects(),[]);
    const done=await importLegacyProfile({...options,dryRun:false});
    assert.equal(done.hub,'imported');
    const client=new HttpHubClient('http://127.0.0.1:24121');
    assert.deepEqual((await client.projects()).map(x=>[x.id,x.name,x.repository]),[[hex,'old',repository]]);
    assert.deepEqual((await client.targets(hex)).map(t=>[t.id,t.sha256,t.name,t.createdBy]),[[target,sha256,'game.exe','me.HOST']]);
    assert.equal(await client.hasBlob(sha256),true);
    const copy=localPaths(analysis,roaming).context(session,target);
    const [item]=await scanRepository(repositoryDirectory(join(root,'hub'),repository));
    assert.deepEqual(item!.checkouts.map(c=>[c.id,c.user,c.project]),[['1','me.HOST','HOSTA::'+copy.replace(/\\/g,'/')+'/wc'],['2','someone.ELSE','HOSTB::/x/wc']]);
    assert.equal(properties(await readFile(join(copy,'wc.rep','project.prp'),'utf8')).OWNER,'me.HOST');
    assert.equal(await readFile(join(copy,'wc.rep','idata','00','~00000000.db','db.2.gbf'),'utf8'),'local database');
    const record=JSON.parse(await readFile(join(localPaths(analysis,roaming).contexts,session,target+'.json'),'utf8')) as Record<string,unknown>;
    assert.deepEqual([record.session,record.target,record.name,record.sha256,record.mode],[session,target,'game.exe',sha256,'headless']);
    assert.deepEqual(record.repository,{host:'127.0.0.1',port:24120,repository,runtimeFingerprint:'fp-1'},'the bound address of the copy, for an offline worker start');
    assert.deepEqual(await hashTree(p.workspace),before,'the old profile data is unchanged');

    const again=await importLegacyProfile({...options,dryRun:false});
    assert.equal(again.hub,'present');assert.deepEqual(again.workingCopies.map(c=>(c as unknown as {state:string}).state),['present']);

    // A running old server is refused before anything is read.
    const server=createServer().listen(24120,'127.0.0.1');await new Promise(r=>server.once('listening',r));
    try{const refused=await failure(importLegacyProfile({...options,dryRun:true}));assert.equal(refused.code,'hub.unavailable');assert.match(refused.message,/still answers on port 24120/);}
    finally{server.close();}
    assert.equal((await failure(importLegacyProfile({...options,analysis:join(root,'none'),dryRun:true}))).code,'hub.invalid');
  }finally{await hub?.shutdown();await rm(root,{recursive:true,force:true});}
});
