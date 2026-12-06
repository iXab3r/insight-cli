import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdir,mkdtemp,readFile,rm,writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {HubStore} from '../src/hub/store.js';
import {cliFixture} from './ledger-fixture.js';

// Files of a hub project over the hub's S3 subset (#189), through the CLI only.
test('hub s3: a folder and a file go up, list by prefix, come back byte for byte, repeat without sending, and are removed',async t=>{
  const {f,app}=await cliFixture(t,24497);
  const folder=join(f.root,'dump');await mkdir(join(folder,'sub'),{recursive:true});
  await writeFile(join(folder,'a.txt'),'alpha');await writeFile(join(folder,'sub','b.bin'),Buffer.from([0,1,2,255]));
  const up=await f.json(app,['hub','s3','put',folder,'--key','dumps/2026-12-06/']) as any;
  assert.deepEqual(up.items.map((i:any)=>[i.key,i.state]),[['dumps/2026-12-06/a.txt','uploaded'],['dumps/2026-12-06/sub/b.bin','uploaded']]);
  assert.equal(up.project,'default');
  // The same content is not sent again.
  assert.deepEqual((await f.json(app,['hub','s3','put',folder,'--key','dumps/2026-12-06']) as any).unchanged,2);
  // A file: the default key is its name; a key ending with / is a prefix.
  const note=join(f.root,'readme.md');await writeFile(note,'# notes');
  assert.deepEqual((await f.json(app,['hub','s3','put',note]) as any).items.map((i:any)=>i.key),['readme.md']);
  assert.deepEqual((await f.json(app,['hub','s3','put',note,'--key','notes/']) as any).items.map((i:any)=>i.key),['notes/readme.md']);
  const listed=await f.json(app,['hub','s3','list','--prefix','dumps/']) as any;
  assert.deepEqual(listed.items.map((o:any)=>[o.key,o.size]),[['dumps/2026-12-06/a.txt',5],['dumps/2026-12-06/sub/b.bin',4]]);
  assert.equal((await f.json(app,['hub','s3','list']) as any).items.length,4);
  // A prefix comes back as a folder; one key as a file.
  const out=await mkdtemp(join(tmpdir(),'insight-s3-out-'));t.after(()=>rm(out,{recursive:true,force:true}));
  await f.json(app,['hub','s3','get','--prefix','dumps/2026-12-06/','--output',join(out,'d')]);
  assert.equal(await readFile(join(out,'d','a.txt'),'utf8'),'alpha');
  assert.deepEqual([...await readFile(join(out,'d','sub','b.bin'))],[0,1,2,255]);
  await f.json(app,['hub','s3','get','--key','notes/readme.md','--output',out]);
  assert.equal(await readFile(join(out,'readme.md'),'utf8'),'# notes');
  // Keys are paths: no empty, . or .. segments.
  const bad=await f.run(app,['hub','s3','put',note,'--key','../escape.md','--json']);
  assert.notEqual(bad.exitCode,0);assert.match(bad.stdout+bad.stderr,/Object key/);
  const missing=await f.run(app,['hub','s3','get','--key','nope.txt','--output',out,'--json']);
  assert.notEqual(missing.exitCode,0);assert.match(missing.stdout+missing.stderr,/NoSuchKey/);
  assert.deepEqual((await f.json(app,['hub','s3','remove','--prefix','dumps/']) as any).removed,['dumps/2026-12-06/a.txt','dumps/2026-12-06/sub/b.bin']);
  assert.deepEqual((await f.json(app,['hub','s3','list']) as any).items.map((o:any)=>o.key),['notes/readme.md','readme.md']);
});

test('S3 objects keep their content from gc and page by key (#189)',async t=>{
  const root=await mkdtemp(join(tmpdir(),'insight-s3-store-')),store=new HubStore(root);
  t.after(async()=>{store.close();await rm(root,{recursive:true,force:true});});
  const p=store.insertProject(HubStore.newProject('s3'));
  for(const n of [1,2,3])store.putObject(p.id,{key:'k/'+n,sha256:String(n).repeat(64),size:n,modifiedBy:'x.HOST'});
  store.putObject(p.id,{key:'other',sha256:'4'.repeat(64),size:4,modifiedBy:'x.HOST'});
  assert.ok(store.referencedBlobs().has('2'.repeat(64)));
  assert.deepEqual(store.listObjects(p.id,'k/','',2).map(o=>o.key),['k/1','k/2','k/3'],'one more than the page tells there are more');
  assert.deepEqual(store.listObjects(p.id,'k/','k/2',2).map(o=>o.key),['k/3']);
  // A put replaces the key; a delete releases the content for gc.
  store.putObject(p.id,{key:'k/1',sha256:'5'.repeat(64),size:5,modifiedBy:'y.HOST'});
  assert.deepEqual([store.object(p.id,'k/1')!.sha256,store.referencedBlobs().has('1'.repeat(64))],['5'.repeat(64),false]);
  assert.equal(store.deleteObject(p.id,'k/2'),true);assert.equal(store.referencedBlobs().has('2'.repeat(64)),false);
  store.removeObjects(p.id);assert.deepEqual(store.objects(p.id),[]);
});
