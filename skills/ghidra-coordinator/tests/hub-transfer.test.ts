// Offline checks of moving projects between hubs, tombstones, checkouts and GC (#161, docs/HUB.md).
import test from 'node:test';
import assert from 'node:assert/strict';
import {cp,mkdtemp,readFile,rm,writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {hubPaths} from '../src/core/layout.js';
import {Hub} from '../src/hub/server.js';
import {hubExtensionFactories,type HubExtension} from '../src/hub/extensions.js';
import {HttpHubClient} from '../src/hub/client.js';
import {collectGarbage} from '../src/hub/admin.js';
import {readBundle} from '../src/hub/bundle.js';
import {hashTree,mangle,repositoryDirectory,scanRepository} from '../src/hub/repository.js';
import {copyDataRoot} from '../src/hub/storage.js';
import {acquireHubLock} from '../src/hub/lock.js';
import {DiskGhidra,writeItem} from './hub-fake-ghidra.js';
import {fakeFile} from './hub-fakes.js';

const failure=async(promise:Promise<unknown>)=>{try{await promise;}catch(error){return {code:(error as {code?:string}).code,message:(error as Error).message};}return {code:'resolved',message:''};};
const HOURS=2*3_600_000;

async function startHub(root:string,name:string,port:number,fingerprint='fp-1'){
  const dataRoot=join(root,name);let ghidra!:DiskGhidra;
  const hub=await Hub.start({dataRoot,listen:'127.0.0.1',port,log:()=>{},autostartRegistered:async()=>false,
    runtime:{java:'/jdk/bin/java',ghidraHome:'/ghidra',fingerprint},ghidraChild:o=>ghidra=new DiskGhidra(o)});
  return {hub,ghidra,dataRoot,client:new HttpHubClient(`http://127.0.0.1:${port}`,undefined,'tester.HOST')};
}

test('mangled repository directories and Ghidra files read from disk',async()=>{
  assert.equal(mangle('insight_0123abcd'),'insight__0123abcd');assert.equal(mangle('Repo_A'),'_repo___a');
  const root=await mkdtemp(join(tmpdir(),'insight-hub-scan-'));
  try{
    await writeItem(root,0,'/t_x.bin','fid-1',[1,2,3],[{id:'2',user:'alice.HOSTA',version:3,project:'HOSTA::C:/copies/a/wc'}]);
    await writeItem(root,1,'/sub/y.bin','fid-2',[1],[]);
    assert.deepEqual((await scanRepository(root)).map(i=>({path:i.path,fileId:i.fileId,versions:i.versions,checkouts:i.checkouts.map(c=>[c.id,c.user,c.host,c.version])})),[
      {path:'/sub/y.bin',fileId:'fid-2',versions:[1],checkouts:[]},
      {path:'/t_x.bin',fileId:'fid-1',versions:[1,2,3],checkouts:[['2','alice.HOSTA','HOSTA',3]]}]);
  }finally{await rm(root,{recursive:true,force:true});}
});

test('export freezes a project, import verifies and preserves ids, the source keeps a tombstone',async()=>{
  const root=await mkdtemp(join(tmpdir(),'insight-hub-move-'));
  const a=await startHub(root,'a',24101),b=await startHub(root,'b',24102),c=await startHub(root,'c',24103,'fp-2');
  try{
    const project=await a.client.project('demo');
    const file=await fakeFile(join(root,'in'),'game.exe','MZ game');
    await a.client.putBlob(file.sha256,file.path);
    const {target}=await a.client.registerTarget(project.id,{sha256:file.sha256,name:'game.exe',size:file.size});
    const repository=repositoryDirectory(a.dataRoot,project.repository);
    await writeItem(repository,0,'/'+target.id+'.bin','fid-1',[1,2,3],[{id:'5',user:'alice.HOSTA',version:3,project:'HOSTA::C:/w/wc'}]);

    const output=join(root,'bundle');
    const exported=await a.client.admin('export',{project:'demo',output});
    assert.equal(exported.state,'exported');
    assert.deepEqual(exported.programs,[{path:'/'+target.id+'.bin',fileId:'fid-1',versions:[1,2,3],checkouts:['5']}]);
    assert.ok(a.ghidra.frozen.has(project.repository),'Ghidra makes every user read-only');
    const bundle=await readBundle(output);
    assert.deepEqual([bundle.project,bundle.targets,bundle.runtimeFingerprint],[project,[target],'fp-1']);
    assert.deepEqual(bundle.files.map(f=>f.path).sort(),['blobs/'+file.sha256,'extensions/ledger/ledger.json','repository/00/00000000.prp','repository/00/~00000000.db/checkout.dat',
      'repository/00/~00000000.db/db.3.gbf','repository/00/~00000000.db/history.dat','repository/userAccess.acl']);
    assert.equal((await a.client.admin('export',{project:'demo',output})).state,'present','repeating an export verifies the existing bundle');

    // Frozen: reads work, target registration is refused with a clear reason.
    assert.equal((await a.client.project('demo')).id,project.id);
    assert.equal((await a.client.targets(project.id)).length,1);
    const frozen=await failure(a.client.registerTarget(project.id,{sha256:file.sha256,name:'again.exe',size:file.size}));
    assert.equal(frozen.code,'hub.frozen');assert.match(frozen.message,/frozen for a move/);

    // A changed or extra file fails verification before anything is activated.
    const tampered=join(root,'tampered');await cp(output,tampered,{recursive:true});
    await writeFile(join(tampered,'repository','00','~00000000.db','history.dat'),'1;x;1;x\n');
    const changed=await failure(b.client.admin('import',{input:tampered}));
    assert.equal(changed.code,'hub.invalid');assert.match(changed.message,/changed repository\/00\/~00000000.db\/history.dat/);
    const extra=join(root,'extra');await cp(output,extra,{recursive:true});await writeFile(join(extra,'repository','stray'),'x');
    assert.match((await failure(b.client.admin('import',{input:extra}))).message,/unlisted repository\/stray/);
    assert.deepEqual(await b.client.projects(),[]);
    assert.equal((await failure(c.client.admin('import',{input:output}))).code,'hub.runtime_mismatch');
    assert.equal((await failure(a.client.admin('import',{input:output}))).code,'hub.invalid','an existing project id is refused');

    const imported=await b.client.admin('import',{input:output});
    assert.equal(imported.state,'imported');
    assert.deepEqual(await b.client.projects(),[project]);
    assert.deepEqual(await b.client.targets(project.id),[target]);
    assert.equal(await b.client.hasBlob(file.sha256),true);
    assert.ok(b.ghidra.history.includes('adopt '+project.repository));
    assert.deepEqual((await hashTree(repositoryDirectory(b.dataRoot,project.repository))).map(f=>'repository/'+f.path+' '+f.sha256),
      bundle.files.filter(f=>f.path.startsWith('repository/')).map(f=>f.path+' '+f.sha256));
    assert.equal((await b.client.admin('import',{input:output})).state,'present','repeating an import converges');

    // Tombstone: the source names the new address; it checks nothing locally beyond the frozen state.
    await a.client.admin('state',{project:'demo',action:'tombstone',movedTo:'127.0.0.1:24102'});
    for(const request of [()=>a.client.project('demo'),()=>a.client.targets(project.id)]){
      const moved=await failure(request());assert.equal(moved.code,'hub.moved');assert.match(moved.message,/127\.0\.0\.1:24102/);
    }
    assert.equal((await failure(a.client.admin('state',{project:'demo',action:'thaw'}))).code,'hub.moved');
    // Source data goes only with an explicit purge; then GC removes the unreferenced binary.
    assert.ok((await scanRepository(repository)).length);
    assert.deepEqual(await a.client.admin('purge',{project:'demo'}),{project:'demo',projectId:project.id,repositoryDeleted:true,targetsRemoved:1,movedTo:'127.0.0.1:24102'});
    assert.deepEqual((await collectGarbage(a.hub,{},Date.now())).blobs,[],'a fresh binary is kept for a grace period');
    assert.deepEqual((await collectGarbage(a.hub,{dryRun:true},Date.now()+HOURS)).blobs,[{sha256:file.sha256,size:file.size}]);
    assert.equal(await a.client.hasBlob(file.sha256),true,'a dry run deletes nothing');
    await collectGarbage(a.hub,{},Date.now()+HOURS);
    assert.equal(await a.client.hasBlob(file.sha256),false);
    assert.equal((await failure(a.client.project('demo'))).code,'hub.moved','the tombstone stays');
  }finally{for(const h of [a,b,c])await h.hub.shutdown();await rm(root,{recursive:true,force:true});}
});

test('checkouts list and release; GC deletes programs of removed targets and, explicitly, old versions',async()=>{
  const root=await mkdtemp(join(tmpdir(),'insight-hub-gc-'));
  const h=await startHub(root,'hub',24104);
  try{
    const project=await h.client.project('gc');
    const repository=repositoryDirectory(h.dataRoot,project.repository);
    const files=[await fakeFile(join(root,'in'),'one.exe','one'),await fakeFile(join(root,'in'),'two.exe','two')];
    const targets=[];
    for(const f of files){await h.client.putBlob(f.sha256,f.path);targets.push((await h.client.registerTarget(project.id,{sha256:f.sha256,name:'x',size:f.size})).target);}
    await writeItem(repository,0,'/'+targets[0]!.id+'.bin','fid-1',[1,2],[{id:'1',user:'gone.OLDHOST',version:2,project:'OLDHOST::D:/old/wc'}]);
    await writeItem(repository,1,'/'+targets[1]!.id+'.bin','fid-2',[1,2,3,4,5],[{id:'3',user:'bob.HOSTB',version:3,project:'HOSTB::/home/bob/wc'}]);

    const listed=await h.client.admin<{checkouts:Record<string,unknown>[]}>('checkouts',{});
    assert.deepEqual(listed.checkouts.map(c=>[c.target,c.checkout,c.user,c.host,c.version,c.latestVersion,c.workingCopy]).sort((x,y)=>String(x[1]).localeCompare(String(y[1]))),[
      [targets[0]!.id,'1','gone.OLDHOST','OLDHOST',2,2,'D:/old/wc'],[targets[1]!.id,'3','bob.HOSTB','HOSTB',3,5,'/home/bob/wc']]);

    // Removing a target registration leaves its program to GC, which never deletes a checked-out program.
    assert.deepEqual(await h.client.admin('remove-target',{project:'gc',target:targets[0]!.id}),{project:'gc',target:targets[0]!.id,removed:true});
    let gc=await collectGarbage(h.hub,{dryRun:true},Date.now()+HOURS);
    assert.deepEqual(gc.items,[]);assert.match(gc.skipped[0]!.reason,/checked out by gone\.OLDHOST@OLDHOST/);
    assert.deepEqual(gc.blobs,[{sha256:files[0]!.sha256,size:files[0]!.size}]);
    assert.deepEqual(await h.client.admin('release',{project:'gc',target:targets[0]!.id,checkout:'1'}),{project:'gc',target:targets[0]!.id,checkout:'1',released:true,user:'gone.OLDHOST'});
    assert.equal((await h.client.admin('release',{project:'gc',target:targets[0]!.id,checkout:'1'})).released,false,'releasing again converges');

    // Versions are pruned only when asked, and never at or after a checkout's base version.
    gc=await collectGarbage(h.hub,{versions:1},Date.now()+HOURS);
    assert.deepEqual(gc.items,[{project:'gc',path:'/'+targets[0]!.id+'.bin'}]);
    assert.deepEqual(gc.versions,[{project:'gc',path:'/'+targets[1]!.id+'.bin',versions:[1,2]}]);
    assert.match(gc.skipped[0]!.reason,/versions from 3 are kept for open checkouts/);
    assert.deepEqual((await scanRepository(repository)).map(i=>[i.path,i.versions]),[['/'+targets[1]!.id+'.bin',[3,4,5]]]);
    assert.equal(await h.client.hasBlob(files[0]!.sha256),false);assert.equal(await h.client.hasBlob(files[1]!.sha256),true);
    assert.deepEqual((await collectGarbage(h.hub,{},Date.now()+HOURS)),{dryRun:false,items:[],versions:[],blobs:[],skipped:[]},'without --versions history is kept');
  }finally{await h.hub.shutdown();await rm(root,{recursive:true,force:true});}
});

test('storage copy verifies every file and refuses a running hub',async()=>{
  const root=await mkdtemp(join(tmpdir(),'insight-hub-storage-'));
  try{
    const h=await startHub(root,'old',24105);await h.client.project('kept');
    const blob=await fakeFile(join(root,'in'),'b.exe','bytes');await h.client.putBlob(blob.sha256,blob.path);
    assert.equal((await failure(copyDataRoot(h.dataRoot,join(root,'new')))).code,'hub.unavailable');
    await h.hub.shutdown();
    assert.equal((await failure(copyDataRoot(h.dataRoot,join(h.dataRoot,'inner')))).code,'hub.invalid');
    const copied=await copyDataRoot(h.dataRoot,join(root,'new'));
    assert.ok(copied.files>=2);
    assert.equal(await readFile(hubPaths(join(root,'new')).blob(blob.sha256),'utf8'),'bytes');
    const moved=await startHub(root,'new',24106);
    try{assert.deepEqual((await moved.client.projects()).map(p=>p.name),['kept']);}finally{await moved.hub.shutdown();}
    const lock=await acquireHubLock(hubPaths(join(root,'new')).lock);lock!.release();
  }finally{await rm(root,{recursive:true,force:true});}
});

test('extensions export and import their project data; their writes follow the freeze and the tombstone',async()=>{
  const root=await mkdtemp(join(tmpdir(),'insight-hub-ext-')),imported:string[]=[];
  const factory=():HubExtension=>({prefix:'probe',handle:async r=>({method:r.method,parts:r.parts,...(r.method==='POST'?await r.body():{})}),
    exportProject:async(id,directory)=>writeFile(join(directory,'data.json'),JSON.stringify({id,fencing:7})),
    importProject:async(id,directory)=>{imported.push(id+' '+await readFile(join(directory,'data.json'),'utf8'));}});
  hubExtensionFactories.push(factory);
  const a=await startHub(root,'a',24107),b=await startHub(root,'b',24108);
  try{
    const project=await a.client.project('ext'),url='http://127.0.0.1:24107/probe/'+project.id;
    const post=(body:object,to=url)=>fetch(to,{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify(body)});
    assert.equal((await post({value:1})).status,200);
    await a.client.admin('export',{project:'ext',output:join(root,'bundle')});
    const refused=await post({value:2});
    assert.equal(refused.status,409);assert.equal(((await refused.json()) as {error:{code:string}}).error.code,'hub.frozen');
    assert.equal((await post({projectId:project.id},'http://127.0.0.1:24107/probe/other')).status,409,'a project id in the body counts too');
    assert.equal((await fetch(url)).status,200,'reads of a frozen project work');
    await b.client.admin('import',{input:join(root,'bundle')});
    assert.deepEqual(imported,[project.id+' '+JSON.stringify({id:project.id,fencing:7})]);
    await a.client.admin('state',{project:'ext',action:'tombstone',movedTo:'127.0.0.1:24108'});
    assert.equal((await fetch(url)).status,410);
  }finally{hubExtensionFactories.splice(hubExtensionFactories.indexOf(factory),1);for(const h of [a,b])await h.hub.shutdown();await rm(root,{recursive:true,force:true});}
});

