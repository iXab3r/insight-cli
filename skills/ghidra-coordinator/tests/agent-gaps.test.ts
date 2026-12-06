import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp,rm,writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {Coordinator} from '../src/core/coordinator.js';
import {FakeHub,FakeNative,fakeFile} from './hub-fakes.js';
import {cliFixture,storeFixture} from './ledger-fixture.js';

// Gaps found by the first agent on the 0.9.3 API (#191).
test('ghidra open --project keeps the project for the context; the same binary in another project is named',async t=>{
  const root=await mkdtemp(join(tmpdir(),'insight-gaps-'));
  const hub=new FakeHub(),native=new FakeNative();
  const a=new Coordinator({hub:async()=>hub,native:async()=>({native,runtimeFingerprint:'fp-1'}),analysis:join(root,'a'),cacheBase:join(root,'r'),project:'demo',gcIntervalMinutes:0});
  t.after(async()=>{await a.dispose();await rm(root,{recursive:true,force:true});});
  const file=await fakeFile(join(root,'in'),'client.exe','client build');
  const first=await a.open({file:file.path,session:'new'});
  assert.equal(first.project,'demo');assert.equal('alsoIn' in first,false);
  const other=await a.open({file:file.path,session:'new',project:'archive'});
  assert.deepEqual([other.project,other.alsoIn],['archive',['demo']]);
  assert.match(String(other.note),/also registered in demo/);
  assert.notEqual(other.target,first.target,'a target belongs to its project');
  // Later steps of the context use its project, not the profile's.
  const s={session:other.session,target:other.target};
  await a.request(s,'POST','/set',{field:'x',value:'archived edit'});
  assert.deepEqual(await a.merge(s),{...s,state:'published',version:2});
  assert.equal((await a.status(s) as {version?:number}).version,2);
  assert.equal((await a.contexts()).find(r=>r.session===other.session)?.project,'archive');
});

test('work set --target rebinds a plan to a target of the same binary, and refuses another binary',async t=>{
  const f=await storeFixture(t,{name:'Rebind'});
  // As after a move: the plan names a target this hub project no longer registers.
  f.db.prepare("UPDATE ledger_projects SET data=json_set(data,'$.target','t_gone') WHERE scope=? AND id='demo'").run(f.scope);
  assert.deepEqual(f.mutate(()=>f.store.setPlan('demo',{target:f.target.id})).target,f.target.id);
  assert.equal(f.store.list()[0]!.targetName,'fixture.bin');
  assert.throws(()=>f.mutate(()=>f.store.setPlan('demo',{target:'t_missing'})),/not registered/);
  const other=f.hub.registerTarget(f.scope,{sha256:'b'.repeat(64),name:'other.bin',size:1,createdBy:'x.HOST'}).target.id;
  assert.throws(()=>f.mutate(()=>f.store.setPlan('demo',{target:other})),/Create a new plan for another build/);
});

test('hub projects remove refuses while plans remain, then deletes the project with its targets and files',async t=>{
  const {f,app,h,target}=await cliFixture(t,24498);
  await f.json(app,['work','create','--plan','demo','--target',target.target,'--name','Demo']);
  // Every work command names its hub project with --project, so one profile serves all projects.
  assert.equal((await f.json(app,['work','brief','--plan','demo','--project','default']) as any).project.id,'demo');
  const elsewhere=await f.run(app,['work','brief','--plan','demo','--project','nope','--json']);
  assert.notEqual(elsewhere.exitCode,0);assert.match(elsewhere.stdout+elsewhere.stderr,/Hub project nope does not exist/);
  const note=join(f.root,'note.txt');await writeFile(note,'kept');await f.json(app,['hub','s3','put',note]);
  const refused=await f.run(app,['hub','projects','remove','--project','default','--json']);
  assert.notEqual(refused.exitCode,0);assert.match(refused.stdout+refused.stderr,/1 Work plan\(s\) \(demo\)/);
  const removed=await f.json(app,['hub','projects','remove','--project','default','--force']) as any;
  assert.deepEqual([removed.removed,removed.targetsRemoved,removed.plansRemoved],[true,1,['demo']]);
  assert.deepEqual((await f.json(app,['hub','projects','list']) as any).items,[]);
  assert.equal(h.hub.store.referencedBlobs().size,0,'nothing refers to its binary or file any more; hub gc removes them');
});

test('hub targets add registers a binary without Ghidra; a plan in another project can then be rebound to it (#193)',async t=>{
  const {f,app}=await cliFixture(t,24499);
  const exe=join(f.root,'build.exe');await writeFile(exe,'MZ another build');
  const added=await f.json(app,['hub','targets','add',exe,'--version-label','0.5.5g','--tags','poe2,steam']) as any;
  assert.deepEqual([added.project,added.name,added.versionLabel,added.tags,added.uploaded,added.registered],['default','build.exe','0.5.5g',['poe2','steam'],true,true]);
  const again=await f.json(app,['hub','targets','add',exe]) as any;
  assert.deepEqual([again.target,again.uploaded,again.registered,again.versionLabel],[added.target,false,false,'0.5.5g'],'a repeat changes nothing');
  // The same binary in another project: registered there too, named as also in default; no Ghidra is involved (the
  // fixture has no native tools).
  const elsewhere=await f.json(app,['hub','targets','add',exe,'--project','plans']) as any;
  assert.deepEqual([elsewhere.project,elsewhere.registered,elsewhere.alsoIn],['plans',true,['default']]);
  // A plan whose target lives in another project gets one of its own and is rebound to it.
  await f.json(app,['work','create','--project','plans','--plan','p','--target',elsewhere.target,'--name','P']);
  assert.deepEqual((await f.json(app,['work','set','--project','plans','--plan','p','--target',elsewhere.target]) as any).target,elsewhere.target);
});
