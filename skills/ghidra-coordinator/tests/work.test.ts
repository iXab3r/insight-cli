import test,{type TestContext} from 'node:test';
import assert from 'node:assert/strict';
import {dashboardHtml} from '../src/work/dashboard.js';
import {integer} from '../src/work/model.js';
import {passport,storeFixture} from './ledger-fixture.js';

const fixture=(t:TestContext,count=20,shared=false)=>storeFixture(t,{count,shared});

test('bounded plans reserve disjoint functions and explicit resource keys; revision, scope and cancellation gates',async t=>{
  const f=await fixture(t),{store:s,mutate:m}=f;
  const plan=(count:number,selected?:string[])=>{const revision=s.snapshot('demo').project.revision;return m(()=>s.plan('demo',revision,count,'reconstruct',selected));};
  const a=plan(10).task;
  assert.equal(a.functions.length,10);
  assert.throws(()=>m(()=>s.plan('demo',2,10,'reconstruct')),/Refresh/);
  const b=plan(10).task;
  assert.equal(a.functions.filter(id=>b.functions.includes(id)).length,0);
  assert.throws(()=>plan(2,[f.id(0),f.id(0)]),/unique/);
  assert.throws(()=>plan(1,[f.id(0)]),/reserved/);
  const revision=s.snapshot('demo').project.revision;
  m(()=>s.cancel(a.id,revision,'Repartition fixture'));
  const c=plan(1,[f.id(0)]).task;
  assert.equal(c.functions[0],f.id(0));
  assert.throws(()=>m(()=>s.claim(a.id,'worker-a',60)),(e:any)=>e.code==='work.taskCancelled');
  assert.throws(()=>integer(null,0,9));
});

test('expired leases are fenced; failed partial submission rolls back; heartbeat and release enforce ownership',async t=>{
  const f=await fixture(t,2),{store:s,mutate:m}=f;
  const planned=m(()=>s.plan('demo',2,2,'reconstruct')).task;
  const first=m(()=>s.claim(planned.id,'worker-a',30)).task;
  assert.throws(()=>m(()=>s.heartbeat(first.id,'worker-b',first.fence,30)),/Lease/);
  f.tick(30001);
  assert.throws(()=>m(()=>s.heartbeat(first.id,'worker-a',first.fence,30)),/Lease/);
  const second=m(()=>s.claim(first.id,'worker-b',60)).task;
  assert.equal(second.fence,first.fence+1);
  const entries=second.functions.map(id=>({id,source:f.attachment,contract:f.attachment,passport:passport()}));
  assert.throws(()=>m(()=>s.submit(first.id,'worker-a',first.fence,entries)),/Lease/);
  assert.throws(()=>m(()=>s.submit(second.id,'worker-b',second.fence,[entries[0]!,{...entries[1]!,passport:{}}])),/Passport field contract.signature/);
  assert.equal(s.snapshot('demo').counts.discovered,2);
  m(()=>s.heartbeat(second.id,'worker-b',second.fence,120));
  m(()=>s.release(second.id,'worker-b',second.fence));
  assert.throws(()=>m(()=>s.submit(second.id,'worker-b',second.fence,entries)),/Lease/);
  const third=m(()=>s.claim(second.id,'worker-c',60)).task;
  m(()=>s.submit(third.id,'worker-c',third.fence,entries));
  assert.equal(s.snapshot('demo').counts.reconstructed,2);
});

test('separate review and exact finite byte comparison never authorize universal 1:1; mismatches retained',async t=>{
  const f=await fixture(t,1),{store:s,mutate:m}=f;
  const task=m(()=>s.plan('demo',2,1,'reconstruct')).task,claim=m(()=>s.claim(task.id,'author',60)).task;
  m(()=>s.submit(task.id,'author',claim.fence,[{id:f.id(0),source:f.attachment,contract:f.attachment,passport:passport()}]));
  const corpus={schema:1,binarySha256:f.target.binarySha256,function:f.id(0),cases:[{input:'00',outcome:{encoding:'hex-bytes-v1',bytes:'00000000',layoutSha256:f.layout.sha256}}]};
  const reconstruction={...corpus,sourceSha256:f.attachment.sha256};
  const compared=m(()=>s.compare('demo',f.id(0),f.attachment.sha256,corpus,reconstruction,[f.attachment],f.layout));
  const revision=s.snapshot('demo').project.revision;
  const review=m(()=>s.plan('demo',revision,1,'review')).task;
  assert.throws(()=>m(()=>s.claim(review.id,'author',60)),/Reviewer/);
  const lease=m(()=>s.claim(review.id,'reviewer',60)).task;
  assert.throws(()=>m(()=>s.review(review.id,'reviewer',lease.fence,[{id:f.id(0),sourceSha256:'b'.repeat(64),approved:true,note:f.attachment}])),/current source/);
  m(()=>s.review(review.id,'reviewer',lease.fence,[{id:f.id(0),sourceSha256:f.attachment.sha256,approved:true,note:f.attachment}]));
  assert.equal(s.timing('demo',[task.id]).rows[0]?.approved,true);
  assert.equal(compared.mismatches,0);assert.equal(compared.accepted1to1,false);
  assert.equal(s.snapshot('demo').counts.reviewed,1);
  assert.throws(()=>s.certify(),/supported replayable exhaustive\/formal verifier/);
  const negative={...reconstruction,cases:[{input:'00',outcome:{...corpus.cases[0]!.outcome,bytes:'01000000'}}]};
  assert.equal(m(()=>s.compare('demo',f.id(0),f.attachment.sha256,corpus,negative,[f.attachment],f.layout)).mismatches,1);
  const snapshot=s.snapshot('demo');assert.equal(snapshot.counts.mismatch,1);assert.equal(snapshot.accepted1to1,0);
  assert.equal(snapshot.functions[0]!.review,undefined);
});

test('partial contract remains partial after matching corpora; foreign hash and numeric observations rejected',async t=>{
  const f=await fixture(t,1),{store:s,mutate:m}=f;
  const task=m(()=>s.plan('demo',2,1,'reconstruct')).task,claim=m(()=>s.claim(task.id,'author',60)).task;
  m(()=>s.submit(task.id,'author',claim.fence,[{id:f.id(0),source:f.attachment,contract:f.attachment,passport:passport(['Unknown error path'])}]));
  const a={schema:1,binarySha256:f.target.binarySha256,function:f.id(0),cases:[{input:'00',outcome:{encoding:'hex-bytes-v1',bytes:'00',layoutSha256:f.layout.sha256}}]},b={...a,sourceSha256:f.attachment.sha256};
  m(()=>s.compare('demo',f.id(0),f.attachment.sha256,a,b,[f.attachment],f.layout));assert.equal(s.snapshot('demo').counts.partial,1);
  const negative={...b,cases:[{input:'00',outcome:{...a.cases[0]!.outcome,bytes:'ff'}}]};
  m(()=>s.compare('demo',f.id(0),f.attachment.sha256,a,negative,[],f.layout));assert.equal(s.snapshot('demo').counts.mismatch,1);
  m(()=>s.compare('demo',f.id(0),f.attachment.sha256,a,b,[],f.layout));assert.equal(s.snapshot('demo').counts.partial,1);
  const revision=s.snapshot('demo').project.revision;
  // A partial package with current source is reviewable; it does not return to reconstruction.
  assert.throws(()=>m(()=>s.plan('demo',revision,1,'reconstruct')),/No unreserved/);
  const review=m(()=>s.plan('demo',revision,1,'review')).task;assert.deepEqual(review.functions,[f.id(0)]);
  const planned=s.snapshot('demo').project.revision;m(()=>s.cancel(review.id,planned,'fixture'));
  assert.throws(()=>m(()=>s.compare('demo',f.id(0),f.attachment.sha256,a,b,[],{...f.layout,sha256:'f'.repeat(64)})),/layout hash/);
  assert.throws(()=>m(()=>s.compare('demo',f.id(0),f.attachment.sha256,{...a,binarySha256:'b'.repeat(64)},b,[],f.layout)),/another target/);
  assert.throws(()=>m(()=>s.compare('demo',f.id(0),f.attachment.sha256,{...a,cases:[{input:'00',outcome:{value:-0}}]},b,[],f.layout)),/lossless/);
});

test('repeated changing calls converge on the stored outcome instead of replaying request ids',async t=>{
  const f=await fixture(t,2),{store:s,mutate:m}=f;
  const planned=m(()=>s.plan('demo',2,1,'reconstruct')).task;
  const first=m(()=>s.claim(planned.id,'author',60));
  assert.deepEqual(m(()=>s.claim(planned.id,'author',60)),first,'claiming the lease you hold returns it');
  assert.throws(()=>m(()=>s.claim(planned.id,'other',60)),(e:any)=>e.code==='work.alreadyClaimed'&&/held by worker author/.test(e.message));
  const entries=[{id:f.id(0),source:f.attachment,contract:f.attachment,passport:passport()}];
  const submitted=m(()=>s.submit(planned.id,'author',first.task.fence,entries));
  const revision=s.snapshot('demo').project.revision;
  assert.deepEqual(m(()=>s.submit(planned.id,'author',first.task.fence,entries)),submitted,'an identical package returns the existing one');
  assert.equal(s.snapshot('demo').project.revision,revision);assert.equal(s.snapshot('demo').functions[0]!.version,2);
  const other={...f.attachment,sha256:'c'.repeat(64),id:'input:'+'c'.repeat(64)};
  assert.throws(()=>m(()=>s.submit(planned.id,'author',first.task.fence,[{...entries[0]!,source:other}])),(e:any)=>e.code==='work.staleLease');
  const next=m(()=>s.next('demo','author',1,'reconstruct',60,undefined,[f.id(1)]));
  assert.deepEqual(m(()=>s.next('demo','author',1,'reconstruct',60,undefined,[f.id(1)])),next,'the same explicit next returns the held lease');
  m(()=>s.release(next.task.id,'author',next.task.fence));
  assert.equal(m(()=>s.release(next.task.id,'author',next.task.fence)).task.status,'queued','a repeated release returns the queued task');
  const observed=s.snapshot('demo').project.revision,cancelled=m(()=>s.cancel(next.task.id,observed,'fixture'));
  assert.deepEqual(m(()=>s.cancel(next.task.id,1,'fixture')),{...cancelled,revision:s.snapshot('demo').project.revision});
  assert.deepEqual(m(()=>s.create('demo',f.target.id,'Synthetic </script><img src=x onerror=alert(1)>')).project.id,'demo');
  assert.throws(()=>m(()=>s.create('demo',f.target.id,'Renamed')),/already exists/);
  const before=s.snapshot('demo').project.revision;
  assert.equal(m(()=>s.importInventory('demo',f.manifest,f.attachment)).added,0);assert.equal(s.snapshot('demo').project.revision,before);
});

test('comparisons cannot invalidate queued, leased or reclaimed reservations',async t=>{
  const f=await fixture(t,1),{store:s,mutate:m}=f;
  const task=m(()=>s.plan('demo',2,1,'reconstruct')).task,lease=m(()=>s.claim(task.id,'author',30)).task;
  m(()=>s.submit(task.id,'author',lease.fence,[{id:f.id(0),source:f.attachment,contract:f.attachment,passport:passport()}]));
  const revision=s.snapshot('demo').project.revision,review=m(()=>s.plan('demo',revision,1,'review')).task;
  const compare=()=>m(()=>s.compare('demo',f.id(0),f.attachment.sha256,{}, {}, [],f.layout));
  assert.throws(compare,/reserved package/);
  const claimed=m(()=>s.claim(review.id,'reviewer',30)).task;assert.throws(compare,/reserved package/);
  f.tick(30001);const reclaimed=m(()=>s.claim(review.id,'other-reviewer',60)).task;assert.throws(compare,/reserved package/);
  m(()=>s.heartbeat(review.id,'other-reviewer',reclaimed.fence,60));
  m(()=>s.release(review.id,'other-reviewer',reclaimed.fence));
  assert.throws(()=>m(()=>s.release(review.id,'reviewer',claimed.fence)),/Lease/);
});

test('a finite match cannot erase an independent rejection of unchanged reconstruction',async t=>{
  const f=await fixture(t,1),{store:s,mutate:m}=f;
  const task=m(()=>s.plan('demo',2,1,'reconstruct')).task,lease=m(()=>s.claim(task.id,'author',30)).task;
  m(()=>s.submit(task.id,'author',lease.fence,[{id:f.id(0),source:f.attachment,contract:f.attachment,passport:passport()}]));
  const revision=s.snapshot('demo').project.revision,review=m(()=>s.plan('demo',revision,1,'review')).task;
  const reviewer=m(()=>s.claim(review.id,'reviewer',30)).task;
  m(()=>s.review(review.id,'reviewer',reviewer.fence,[{id:f.id(0),sourceSha256:f.attachment.sha256,approved:false,note:f.attachment}]));
  const a={schema:1,binarySha256:f.target.binarySha256,function:f.id(0),cases:[{input:'00',outcome:{encoding:'hex-bytes-v1',bytes:'00',layoutSha256:f.layout.sha256}}]},b={...a,sourceSha256:f.attachment.sha256};
  m(()=>s.compare('demo',f.id(0),f.attachment.sha256,a,b,[],f.layout));assert.equal(s.snapshot('demo').counts.partial,1);
  m(()=>s.compare('demo',f.id(0),f.attachment.sha256,a,{...b,cases:[{input:'00',outcome:{...a.cases[0]!.outcome,bytes:'ff'}}]},[],f.layout));
  m(()=>s.compare('demo',f.id(0),f.attachment.sha256,a,b,[],f.layout));
  assert.equal(s.snapshot('demo').counts.partial,1);assert.equal(s.snapshot('demo').functions[0]!.review!.approved,false);
});

test('typed graph imports retain provenance and unresolved sites; invalid endpoint rolls back',async t=>{
  const f=await fixture(t,1),{store:s,mutate:m}=f,id='dispatch-site:'+f.target.binarySha256+':00001010';
  const node={id,kind:'dispatch-site',label:'Unresolved fixture callback',confidence:'reported',evidence:'synthetic fixture'};
  const graph={schema:1,kind:'dependency-graph',binarySha256:f.target.binarySha256,nodes:[node],edges:[{id:'edge-1',source:f.id(0),target:id,kind:'unresolved_dispatch',confidence:'reported',evidence:'fixture'}]};
  assert.throws(()=>m(()=>s.importGraph('demo',{...graph,edges:[{...graph.edges[0],target:'absent'}]},f.attachment)),/no explicit/);
  assert.equal(s.snapshot('demo').graph.nodeCount,0);
  m(()=>s.importGraph('demo',graph,f.attachment));assert.equal(s.snapshot('demo').graph.edgeCount,1);
  assert.throws(()=>m(()=>s.importGraph('demo',{...graph,nodes:[{...node,label:'overwrite'}]},f.attachment)),/additive/);
  const html=dashboardHtml(s.snapshot('demo'));assert.ok(!html.includes('</script><img'));assert.ok(html.includes('\\u003c/script>'));
  assert.match(html,/No supported exhaustive\/formal verifier/);assert.match(html,/Content-Security-Policy/);
});

test('shared global resource prevents assigning disjoint functions to concurrent tasks',async t=>{
  const f=await fixture(t,2,true),{store:s,mutate:m}=f;
  m(()=>s.plan('demo',2,1,'reconstruct',[f.id(0)]));
  assert.throws(()=>m(()=>s.plan('demo',3,1,'reconstruct',[f.id(1)])),/reserved/);
});

test('a project checkpoint lists functions, tasks and events in one consistent read',async t=>{
  const f=await fixture(t,2);
  f.mutate(()=>f.store.plan('demo',2,1,'reconstruct'));
  const exported=f.store.export('demo'),rows=exported.records as any[];
  assert.equal(exported.revision,3);assert.equal(rows.at(-1).record,'end');assert.equal(rows.at(-1).complete,true);
  assert.equal(rows[0].target.sha256,f.target.binarySha256);
  assert.equal(rows.filter(row=>row.record==='function').length,2);
  assert.equal(rows.filter(row=>row.record==='event').length,3);
  assert.ok(rows.filter(row=>row.record==='event').every(row=>row.data.client==='tester.HOST'&&!('request' in row.data)));
  assert.equal(f.store.events('demo',0,1).items.length,1);assert.ok(f.store.events('demo',0,1).nextAfter);
});

test('work next hands out released and expired tasks before planning new ones; never a review of the worker own functions',async t=>{
  const f=await fixture(t,6),{store:s,mutate:m}=f;
  const a=m(()=>s.next('demo','agent-a',2,'reconstruct',30)).task;
  m(()=>s.release(a.id,'agent-a',a.fence));
  const b=m(()=>s.next('demo','agent-b',2,'reconstruct',30)).task;
  assert.equal(b.id,a.id,'a released task goes to the next worker');assert.equal(b.fence,a.fence+1);
  f.tick(1000);
  const c=m(()=>s.next('demo','agent-c',2,'reconstruct',30)).task;
  assert.notEqual(c.id,a.id);
  f.tick(31001);
  const d=m(()=>s.next('demo','agent-d',2,'reconstruct',60)).task;
  assert.equal(d.id,a.id,'the oldest expired lease goes out first');
  assert.throws(()=>m(()=>s.heartbeat(b.id,'agent-b',b.fence,30)),(e:any)=>e.code==='work.staleFence');
  const e=m(()=>s.next('demo','agent-e',2,'reconstruct',60)).task;
  assert.equal(e.id,c.id,'then the next expired one');
  for(const [task,worker] of [[d,'agent-d'],[e,'agent-e']] as const)
    m(()=>s.submit(task.id,worker,task.fence,task.functions.map(id=>({id,source:f.attachment,contract:f.attachment,passport:passport()}))));
  const review=m(()=>s.next('demo','agent-x',4,'review',30)).task;
  m(()=>s.release(review.id,'agent-x',review.fence));
  assert.throws(()=>m(()=>s.next('demo','agent-d',1,'review',30)),(e:any)=>e.code==='work.noWork','a released review is not handed to an author of its functions');
  assert.equal(m(()=>s.next('demo','agent-y',1,'review',30)).task.id,review.id,'another reviewer gets it');
});
