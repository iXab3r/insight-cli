import test from 'node:test';
import assert from 'node:assert/strict';
import {writeFile} from 'node:fs/promises';
import {join} from 'node:path';
import {discoverScope} from '../src/work/model.js';
import {cliFixture,storeFixture} from './ledger-fixture.js';

// Navigation for agents (#186): projects, targets and plans are listed, shown and tagged the same way.
test('hub projects, hub targets and work plans: list, show, set and tags through the CLI; next names the target',async t=>{
  const {f,app,target}=await cliFixture(t,24496);
  // Projects: the profile hub project is the default of show and set.
  const set=await f.json(app,['hub','projects','set','--description',' PoE2 client research ','--add-tags','PoE2,client']) as any;
  assert.deepEqual([set.name,set.description,set.tags],['default','PoE2 client research',['client','poe2']]);
  const projects=await f.json(app,['hub','projects','list','--tags','poe2']) as any;
  assert.deepEqual(projects.items.map((p:any)=>[p.project,p.state,p.description,p.tags,p.targets,p.plans]),[['default','active','PoE2 client research',['client','poe2'],1,0]]);
  assert.deepEqual((await f.json(app,['hub','projects','list','--tags','poe1']) as any).items,[]);
  assert.equal((await f.json(app,['hub','projects','show']) as any).id,projects.items[0].id);
  assert.equal((await f.json(app,['hub','projects','set','--clear-description','--remove-tags','client']) as any).description,null);
  // Targets moved under hub, with --project.
  await f.json(app,['hub','targets','set','--target',target.target,'--version-label','1.0','--add-tags','retail']);
  assert.deepEqual((await f.json(app,['hub','targets','list','--project','default','--tags','retail']) as any).items.map((x:any)=>[x.target,x.versionLabel]),[[target.target,'1.0']]);
  // Plans: --plan names the plan, --project the hub project.
  await f.json(app,['work','create','--plan','demo','--target',target.target,'--name','Demo','--tags','Pilot,poe2']);
  const listed=await f.json(app,['work','list']) as any;
  assert.deepEqual(listed.items,[{plan:'demo',name:'Demo',tags:['pilot','poe2'],target:target.target,targetName:'target.bin',targetVersionLabel:'1.0',revision:1,createdAt:listed.items[0].createdAt}]);
  assert.match(listed.items[0].createdAt,/^\d{4}-\d\d-\d\dT/);
  assert.equal((await f.json(app,['work','list','--tags','poe2,pilot','--project','default']) as any).items.length,1);
  assert.deepEqual((await f.json(app,['work','list','--target','t_other']) as any).items,[]);
  assert.deepEqual(await f.json(app,['work','set','--plan','demo','--name','Pilot plan','--add-tags','wave1','--remove-tags','pilot']),{plan:'demo',name:'Pilot plan',tags:['poe2','wave1'],target:target.target});
  const shown=await f.json(app,['work','show','--plan','demo']) as any;
  assert.deepEqual([shown.plan,shown.name,shown.tags,shown.stored.inventory.sources],['demo','Pilot plan',['poe2','wave1'],[]]);
  assert.equal(shown.stored.revision,1,'a metadata edit is no planning change');
  const bad=await f.run(app,['work','set','--plan','demo','--add-tags','has space','--json']);
  assert.notEqual(bad.exitCode,0);assert.match(bad.stdout+bad.stderr,/Tag/);
  // The agent learns the target to open from next itself.
  const inventory=join(f.root,'inventory.json');
  await writeFile(inventory,JSON.stringify({schema:1,kind:'function-definitions',binarySha256:target.binarySha256,functions:[{rva:'0x1000',name:'one'}]}));
  await f.json(app,['work','import','--plan','demo','--file',inventory]);
  const next=await f.json(app,['work','next','--plan','demo','--worker','author']) as any;
  assert.equal(next.result.target,target.target);
  assert.equal((await f.json(app,['hub','projects','show']) as any).plans,1);
});

test('work next --kind discover hands out a queued discover task (#186)',async t=>{
  const f=await storeFixture(t,{name:'Discovery queue',functions:()=>[{rva:0x1000,name:'root'}]});
  const root=f.store.functions('demo',-1,10).items[0]!.id;
  const queued=f.mutate(()=>f.store.plan('demo',f.store.context('demo').revision,10,'discover',[root],-1,undefined,undefined,discoverScope({}))).task;
  const taken=f.mutate(()=>f.store.next('demo','scout',10,'discover',600));
  assert.equal(taken.task.id,queued.id);assert.equal(taken.target,f.target.id);
});
