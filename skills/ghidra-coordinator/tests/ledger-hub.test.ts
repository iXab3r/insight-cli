import test,{type TestContext} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp,readFile,rm,writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {HubStore} from '../src/hub/store.js';
import {createLedgerExtension} from '../src/hub/ledger.js';
import {LedgerStore,readRows} from '../src/hub/ledger-store.js';
import {LedgerClient} from '../src/work/client.js';
import {HttpHubClient} from '../src/hub/client.js';
import {functionIdentity} from '../src/work/model.js';
import {cliFixture,hubFixture,passport} from './ledger-fixture.js';

const code=async(promise:Promise<unknown>)=>{try{await promise;}catch(error){return (error as {code?:string}).code;}return 'resolved';};

async function seeded(t:TestContext,port:number){
  const h=await hubFixture(t,port),target=await h.target(),owner=h.ledger('owner.HOSTA');
  await owner.call('create',{project:'demo',target:target.id,name:'Shared'});
  const inventory=await h.file(JSON.stringify({schema:1,kind:'function-definitions',binarySha256:target.sha256,
    functions:[0,1,2].map(i=>({rva:0x1000+i*16,name:'f'+i}))}));
  await owner.call('import',{project:'demo',artifact:await owner.upload(inventory)});
  const id=(i:number)=>functionIdentity(target.sha256,0x1000+i*16);
  /** Uploads a source and its passport, as `work submit` does. */
  const entry=async(l:LedgerClient,i:number,text='// reconstruction\n')=>({id:id(i),source:await l.upload(await h.file(text,'f.cpp')),contract:await l.upload(await h.file(JSON.stringify(passport()),'c.json'))});
  return {h,target,owner,id,entry};
}

test('two clients share one hub ledger: claim, renew, expire, reclaim, submit and review with hub-issued fences',async t=>{
  const {h,id,entry}=await seeded(t,24470);
  const a=h.ledger('alice.HOSTA'),b=h.ledger('bob.HOSTB');
  const planned=await a.call('next',{project:'demo',worker:'alice',count:1,ttl:60});
  assert.equal(planned.task.fence,1);assert.deepEqual(planned.task.functions,[id(0)]);
  // Bob sees the same ledger; the task is held by another client.
  const brief=await b.call('brief',{project:'demo'});assert.equal(brief.tasks[0].worker,'alice');
  assert.equal(await code(b.call('claim',{task:planned.task.id,worker:'bob',ttl:60})),'work.alreadyClaimed');
  assert.equal(await code(b.call('heartbeat',{task:planned.task.id,worker:'bob',fence:1,ttl:60})),'work.leaseHeld');
  // Renewal is measured by the hub clock.
  h.tick(50_000);await a.call('heartbeat',{task:planned.task.id,worker:'alice',fence:1,ttl:60});
  h.tick(50_000);assert.equal((await a.call('handoff',{task:planned.task.id})).task.status,'leased');
  h.tick(11_000);
  assert.equal(await code(a.call('heartbeat',{task:planned.task.id,worker:'alice',fence:1,ttl:60})),'work.leaseExpired');
  const reclaimed=await b.call('claim',{task:planned.task.id,worker:'bob',ttl:60});assert.equal(reclaimed.task.fence,2);
  // Alice's fence 1 is stale now, whatever she sends.
  const alicePackage=await entry(a,0,'// alice\n');
  assert.equal(await code(a.call('submit',{task:planned.task.id,worker:'alice',fence:1,entries:[alicePackage]})),'work.staleFence');
  const bobPackage=await entry(b,0);
  const submitted=await b.call('submit',{task:planned.task.id,worker:'bob',fence:2,entries:[bobPackage]});
  assert.equal(submitted.task.status,'submitted');
  assert.deepEqual(await b.call('submit',{task:planned.task.id,worker:'bob',fence:2,entries:[bobPackage]}),submitted,'an identical package returns the existing one');
  assert.equal(await code(b.call('submit',{task:planned.task.id,worker:'bob',fence:2,entries:[alicePackage]})),'work.staleLease');
  // Bob cannot review his own package; Alice can.
  assert.equal(await code(b.call('next',{project:'demo',worker:'bob',kind:'review',count:1})),'work.noWork');
  const review=await a.call('next',{project:'demo',worker:'alice',kind:'review',count:1});
  const note=await a.upload(await h.file('Approved.\n','review.md'));
  const decisions=[{id:id(0),sourceSha256:bobPackage.source.sha256,approved:true,note}];
  const reviewed=await a.call('review',{task:review.task.id,worker:'alice',fence:review.task.fence,entries:decisions});
  assert.deepEqual(await a.call('review',{task:review.task.id,worker:'alice',fence:review.task.fence,entries:decisions}),reviewed);
  const fn=(await b.call('functions',{project:'demo'})).items[0];
  assert.equal(fn.stage,'reviewed');assert.equal(fn.reviewState,'approved');assert.equal(fn.author,'bob');assert.equal(fn.review.worker,'alice');
  // Events record the hub client of each call, so the two machines stay distinguishable.
  const events=(await a.call('events',{project:'demo',limit:100})).items;
  assert.ok(events.some((e:any)=>e.kind==='reconstruction.submitted'&&e.data.client==='bob.HOSTB'));
  assert.ok(events.some((e:any)=>e.kind==='review.submitted'&&e.data.client==='alice.HOSTA'));
  // A missing blob, an unknown project and an unknown route are concrete refusals.
  assert.equal(await code(a.call('import',{project:'demo',artifact:{sha256:'a'.repeat(64),size:3,name:'x.json'}})),'work.notFound');
  assert.equal(await code(new LedgerClient(a.hub,h.url,'x',{...h.project,id:'f'.repeat(32)}).call('projects')),'hub.not_found');
  assert.equal(await code(a.call('nope')),'hub.not_found');
});

test('--plan on a task-addressed command must be the task\'s plan (#198)',async t=>{
  const {h}=await seeded(t,24472);
  const planned=await h.ledger('owner').call('plan',{project:'demo',expectRevision:2,count:1});
  assert.equal(await code(h.ledger('w').call('claim',{task:planned.task.id,worker:'w',ttl:60,plan:'other'})),'work.invalid');
  const claimed=await h.ledger('w').call('claim',{task:planned.task.id,worker:'w',ttl:60,plan:'demo'});
  assert.equal(await code(h.ledger('w').call('heartbeat',{task:planned.task.id,worker:'w',fence:claimed.task.fence,ttl:60,plan:'other'})),'work.invalid');
  assert.equal(await code(h.ledger('w').call('handoff',{task:planned.task.id,plan:'other'})),'work.invalid');
  assert.equal((await h.ledger('w').call('handoff',{task:planned.task.id,plan:'demo'})).task.id,planned.task.id);
});

test('concurrent claims of one task: exactly one lease is issued',async t=>{
  const {h}=await seeded(t,24471);
  const planned=await h.ledger('owner').call('plan',{project:'demo',expectRevision:2,count:1});
  const results=await Promise.all(Array.from({length:12},(_,i)=>code(h.ledger('w'+i+'.HOST').call('claim',{task:planned.task.id,worker:'w'+i,ttl:60}))));
  assert.equal(results.filter(r=>r==='resolved').length,1);
  assert.equal(results.filter(r=>r==='work.alreadyClaimed').length,11);
  assert.equal((await h.ledger('owner').call('handoff',{task:planned.task.id})).task.fence,1);
});

test('work copy adds one plan with its history beside the destination plans; the source stays (#195)',async t=>{
  const {h,target,entry,id}=await seeded(t,24480);
  const source=h.ledger('alice');
  const lease=await source.call('next',{project:'demo',worker:'alice',count:1});
  const payload=await entry(source,0);
  await source.call('submit',{task:lease.task.id,worker:'alice',fence:lease.task.fence,entries:[payload]});
  const reviewer=h.ledger('bob');
  const review=await reviewer.call('next',{project:'demo',worker:'bob',kind:'review',count:1});
  const note=await reviewer.upload(await h.file('Approved fixture.','review.md'));
  await reviewer.call('review',{task:review.task.id,worker:'bob',fence:review.task.fence,
    entries:[{id:id(0),sourceSha256:payload.source.sha256,approved:true,note}]});
  const db=h.hub.store.db,client=h.client('coordinator');
  const destinationProject=await client.project('destination');
  const destination=new LedgerClient(client,h.url,'coordinator',destinationProject);
  const args={source:h.project.id,project:'demo'};
  // Without a target of the plan's binary the copy is refused and names hub targets add.
  await assert.rejects(destination.call('copy',args),(e:Error)=>/hub targets add/.test(e.message));
  const same=h.hub.store.registerTarget(destinationProject.id,{sha256:target.sha256,name:'same.bin',size:target.size,createdBy:'coordinator'}).target;
  await destination.call('create',{project:'existing',target:same.id,name:'Existing destination plan'});
  const revision=(await source.call('context',{project:'demo'})).revision;
  const before=readRows(db,destinationProject.id),original=readRows(db,h.project.id);
  const copied=await destination.call('copy',args);
  const after=readRows(db,destinationProject.id);
  assert.equal(copied.revision,revision);assert.equal(copied.target,same.id);
  assert.deepEqual(readRows(db,h.project.id),original);
  const sorted=(rows:Record<string,unknown>[])=>rows.map(row=>JSON.stringify(row)).sort();
  for(const name of Object.keys(after) as (keyof typeof after)[]){
    const belongs=(row:Record<string,unknown>)=>(name==='projects'?row.id:row.project)==='demo';
    assert.deepEqual(sorted(after[name].filter(row=>!belongs(row))),sorted(before[name]));
    const rows=after[name].filter(belongs).map(row=>name==='events'?{...row,seq:Number(row.seq)-copied.eventOffset}:row);
    if(name==='projects'){
      assert.deepEqual(JSON.parse(String(rows[0]?.data)),{...JSON.parse(String(original.projects[0]?.data)),target:same.id});
    }else assert.deepEqual(sorted(rows),sorted(original[name]));
  }
  assert.equal(await code(destination.call('copy',args)),'work.conflict');
  assert.deepEqual(readRows(db,destinationProject.id),after);

  // A project with its own plan "demo" takes the copy under another id with --as: every row and Task.project carry it.
  const thirdProject=await client.project('third'),third=new LedgerClient(client,h.url,'coordinator',thirdProject);
  const thirdTarget=h.hub.store.registerTarget(thirdProject.id,{sha256:target.sha256,name:'same.bin',size:target.size,createdBy:'coordinator'}).target;
  await third.call('create',{project:'demo',target:thirdTarget.id,name:'Its own demo'});
  assert.equal(await code(third.call('copy',args)),'work.conflict');
  const renamed=await third.call('copy',{...args,as:'demo2'});
  assert.equal(renamed.plan,'demo2');
  const rows=readRows(db,thirdProject.id);
  for(const name of Object.keys(rows) as (keyof typeof rows)[])if(name!=='projects')
    assert.equal(rows[name].filter(row=>row.project==='demo2').length,original[name].length,name);
  assert.ok(rows.tasks.filter(row=>row.project==='demo2').every(row=>JSON.parse(String(row.data)).project==='demo2'));
  assert.equal((await third.call('context',{project:'demo2'})).id,'demo2');
});

test('the hub being unavailable fails work with hub.unavailable; nothing is queued',async t=>{
  const dead=new LedgerClient(new HttpHubClient('http://127.0.0.1:24598',undefined,'x'),'http://127.0.0.1:24598','x',{id:'p',name:'p',repository:'r',createdAt:'',description:null,tags:[]});
  assert.equal(await code(dead.call('projects')),'hub.unavailable');
  const {f,app}=await cliFixture(t,24472);
  const settings=join(f.appArguments.RoamingAppDataDirectory,'hub.json');
  await writeFile(settings,JSON.stringify({...JSON.parse(await readFile(settings,'utf8')),remote:'127.0.0.1:24599'}));
  const failed=await f.run(app,['work','list','--json']);
  assert.notEqual(failed.exitCode,0);assert.match(failed.stderr,/hub\.unavailable/);
});

test('exportProject/importProject carry the ledger between hubs with ids, fences and revisions',async t=>{
  const {h,entry}=await seeded(t,24473);
  const a=h.ledger('alice');
  const lease=await a.call('next',{project:'demo',worker:'alice',count:1});
  await a.call('submit',{task:lease.task.id,worker:'alice',fence:lease.task.fence,entries:[await entry(a,0)]});
  const held=await a.call('next',{project:'demo',worker:'alice',count:1});
  const extension=h.hub.extensions.find(e=>e.prefix==='ledger')!;
  const bundle=await mkdtemp(join(tmpdir(),'insight-ledger-bundle-'));t.after(()=>rm(bundle,{recursive:true,force:true}));
  await extension.exportProject!(h.project.id,bundle);
  const source=readRows(h.hub.store.db,h.project.id);
  // The destination hub: its own hub.db and data root.
  const root=await mkdtemp(join(tmpdir(),'insight-ledger-destination-'));
  const destination=new HubStore(root);
  t.after(async()=>{destination.close();await rm(root,{recursive:true,force:true});});
  const imported=createLedgerExtension({db:destination.db,dataRoot:root},()=>1_800_000_000_000);
  await imported.importProject!(h.project.id,bundle);
  await imported.importProject!(h.project.id,bundle);
  assert.deepEqual(readRows(destination.db,h.project.id),source);
  const moved=new LedgerStore(destination.db,h.project.id,()=>1_700_000_000_000);
  const task=moved.handoff(held.task.id).task;assert.equal(task.fence,held.task.fence);assert.equal(task.worker,'alice');
  assert.equal(moved.snapshot('demo').project.revision,(await a.call('brief',{project:'demo'})).project.revision);
  // The next claim on the destination continues the fence sequence.
  const after=moved.tx(()=>new LedgerStore(destination.db,h.project.id,()=>1_800_000_000_000).claim(held.task.id,'bob',60),true);
  assert.equal(after.task.fence,held.task.fence+1);
  // Another ledger is never merged into an existing one.
  const other=await mkdtemp(join(tmpdir(),'insight-ledger-other-'));t.after(()=>rm(other,{recursive:true,force:true}));
  await extension.exportProject!(h.project.id,other);
  await assert.rejects(imported.importProject!(h.project.id,other),(e:any)=>e.code==='work.conflict');
});
