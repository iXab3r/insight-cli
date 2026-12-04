import test,{type TestContext} from 'node:test';
import assert from 'node:assert/strict';
import {parseLease} from '../src/work/model.js';
import {passport as fixturePassport,storeFixture} from './ledger-fixture.js';

const fixture=(t:TestContext,count=20)=>storeFixture(t,{count,name:'Work fixture'});
const passport={...fixturePassport(),observations:[]};

test('definition evolution retains packages and fences old assignments; stale comparisons stay blocked',async t=>{
  const f=await fixture(t,2),s=f.store,m=f.mutate;
  const task=m(()=>s.plan('demo',2,1,'reconstruct',[f.id(0)])).task,lease=m(()=>s.claim(task.id,'author',60)).task;
  m(()=>s.submit(task.id,'author',lease.fence,[{id:f.id(0),source:f.attachment,contract:f.attachment,passport}]));
  const before=s.snapshot('demo').functions[0]!;
  const observed=s.snapshot('demo').project.revision;
  const review=m(()=>s.plan('demo',observed,1,'review')).task;
  const reviewer=m(()=>s.claim(review.id,'reviewer',60)).task;
  const revision={schema:1,kind:'function-definition-revision',binarySha256:f.target.binarySha256,reason:'Discovered shared type',
    definition:{...before.definition,resources:['type:'+f.target.binarySha256+':owner']}};
  const result=m(()=>s.reviseDefinition('demo',f.id(0),before.version,revision,f.attachment));
  assert.equal(result.cancelledTasks,1);
  assert.throws(()=>m(()=>s.review(review.id,'reviewer',reviewer.fence,[{id:f.id(0),sourceSha256:f.attachment.sha256,approved:true,note:f.attachment}])),(e:any)=>e.code==='work.taskCancelled');
  assert.throws(()=>m(()=>s.compare('demo',f.id(0),f.attachment.sha256,{}, {},[],f.attachment)),/current definition/);
  const history=s.history('demo',f.id(0),0,100).items;
  assert.equal(history.at(-1)!.data.definitionRevision,2);
  assert.equal(history.at(-2)!.data.source!.sha256,f.attachment.sha256);
  assert.equal(history.at(-2)!.data.definitionRevision,1);
  assert.throws(()=>s.db.prepare('UPDATE ledger_function_versions SET reason=?').run('erase'),/immutable/);
  assert.equal(m(()=>s.reviseDefinition('demo',f.id(0),before.version,revision,f.attachment)).changed,false,'the same revision converges');
  assert.throws(()=>m(()=>s.reviseDefinition('demo',f.id(0),before.version,{...revision,definition:{...revision.definition,name:'renamed'}},f.attachment)),/changed/);
});

test('new graph facts invalidate only affected endpoints; only writer edges reserve resources',async t=>{
  const f=await fixture(t,4),s=f.store,m=f.mutate;
  const done=m(()=>s.plan('demo',2,1,'reconstruct',[f.id(0)])).task,lease=m(()=>s.claim(done.id,'author',60)).task;
  m(()=>s.submit(done.id,'author',lease.fence,[{id:f.id(0),source:f.attachment,contract:f.attachment,passport}]));
  const working=m(()=>s.next('demo','busy',1,'reconstruct',600)).task;assert.equal(working.functions[0],f.id(1));
  const g='global:'+f.target.binarySha256+':x';
  const graph={schema:1,kind:'dependency-graph',binarySha256:f.target.binarySha256,nodes:[{id:g,kind:'global',label:'fixture',confidence:'reported',evidence:'fixture'}],
    edges:[{id:'call',source:f.id(1),target:f.id(0),kind:'calls',confidence:'observed',evidence:'fixture'},
      {id:'w2',source:f.id(2),target:g,kind:'writes',confidence:'reported',evidence:'fixture'},
      {id:'w3',source:f.id(3),target:g,kind:'writes',confidence:'reported',evidence:'fixture'},
      {id:'r1',source:f.id(1),target:g,kind:'reads',confidence:'reported',evidence:'fixture'},
      {id:'no',source:f.id(3),target:f.id(0),kind:'calls',confidence:'rejected',evidence:'fixture'}]};
  const imported=m(()=>s.importGraph('demo',graph,f.attachment));
  // Only the reconstructed endpoint (fn 0) had a package; the in-flight discovered function keeps its lease.
  assert.equal(imported.invalidatedPackages,1);assert.equal(imported.cancelledTasks,0);
  // Writer and reader edges to the global also make their function sources endpoints; only fn 0 had a package.
  assert.deepEqual(imported.affectedFunctionIds,{ids:[0,1,2,3].map(f.id).sort(),truncated:false});
  assert.deepEqual(imported.invalidatedPackageIds,{ids:[f.id(0)],truncated:false});
  assert.deepEqual(imported.cancelledTaskIds,{ids:[],truncated:false});
  assert.equal(s.handoff(working.id).task.status,'leased');
  const brief=s.snapshot('demo');
  assert.ok(brief.functions.find(fn=>fn.id===f.id(0))!.invalidated);
  assert.ok(brief.functions.filter(fn=>fn.id!==f.id(0)).every(fn=>!fn.invalidated));
  // Writers of the same global are exclusive; a reader is not locked by them.
  m(()=>s.plan('demo',brief.project.revision,1,'reconstruct',[f.id(2)]));
  let revision=s.snapshot('demo').project.revision;
  assert.throws(()=>m(()=>s.plan('demo',revision,1,'reconstruct',[f.id(3)])),/reserved/);
  const before=s.snapshot('demo').project.planningRevision;
  const again=m(()=>s.importGraph('demo',graph,f.attachment));
  assert.equal(again.changed,0);assert.equal(s.snapshot('demo').project.planningRevision,before);
  const nodeOnly=m(()=>s.importGraph('demo',{...graph,nodes:[{...graph.nodes[0],id:g+'2'}],edges:[]},f.attachment));
  assert.equal(nodeOnly.invalidatedPackages,0);assert.equal(nodeOnly.cancelledTasks,0);
});

test('an assignment that froze an affected package is cancelled with an explicit reason',async t=>{
  const f=await fixture(t,2),s=f.store,m=f.mutate;
  const first=m(()=>s.next('demo','author',1,'reconstruct',600));
  m(()=>s.submit(first.task.id,'author',first.task.fence,[{id:f.id(0),source:f.attachment,contract:f.attachment,passport}]));
  const review=m(()=>s.next('demo','reviewer',1,'review',600));
  m(()=>s.importGraph('demo',{schema:1,kind:'dependency-graph',binarySha256:f.target.binarySha256,nodes:[],
    edges:[{id:'c',source:f.id(1),target:f.id(0),kind:'calls',confidence:'observed',evidence:'fixture'}]},f.attachment));
  assert.throws(()=>m(()=>s.heartbeat(review.task.id,'reviewer',review.task.fence,600)),
    (e:any)=>e.code==='work.taskCancelled'&&/work next/.test(e.message)&&e.result.functions[0]===f.id(0)
      &&e.result.retry===`work next --kind review --functions ${f.id(0)}`);
  assert.throws(()=>m(()=>s.claim(review.task.id,'reviewer',600)),(e:any)=>e.code==='work.taskCancelled');
  assert.throws(()=>m(()=>s.next('demo','reviewer',1,'review',600)),/need \(re\)construction before review/);
});

test('work next skips hubs, walks past a busy frontier, excludes self-review and issues lease tokens',async t=>{
  const f=await fixture(t,6),s=f.store,m=f.mutate;
  const hub=f.id(0),edges=Array.from({length:10001},(_,i)=>({id:'h'+i,source:hub,target:'global:'+f.target.binarySha256+':g'+i,kind:'writes',confidence:'reported',evidence:'fixture'}));
  const nodes=edges.map(e=>({id:e.target,kind:'global',label:'g',confidence:'reported',evidence:'fixture'}));
  for(let i=0;i<edges.length;i+=5000){
    m(()=>s.importGraph('demo',{schema:1,kind:'dependency-graph',binarySha256:f.target.binarySha256,nodes:nodes.slice(i,i+5000),edges:[]},f.attachment));
    m(()=>s.importGraph('demo',{schema:1,kind:'dependency-graph',binarySha256:f.target.binarySha256,nodes:[],edges:edges.slice(i,i+5000)},f.attachment));
  }
  const a=m(()=>s.next('demo','a',1,'reconstruct',600));
  assert.equal(a.task.functions[0],f.id(1),'hub is skipped instead of failing automatic planning');
  const token=parseLease(a.lease);assert.deepEqual([token.task,token.worker,token.fence],[a.task.id,'a',a.task.fence]);
  const b=m(()=>s.next('demo','b',1,'reconstruct',600));assert.equal(b.task.functions[0],f.id(2));
  m(()=>s.submit(a.task.id,'a',a.task.fence,[{id:f.id(1),source:f.attachment,contract:f.attachment,passport}]));
  assert.throws(()=>m(()=>s.next('demo','a',1,'review',600)),/your own reconstructions/);
  const review=m(()=>s.next('demo','c',1,'review',600));assert.equal(review.task.functions[0],f.id(1));
  const latest=s.snapshot('demo').project.revision;
  assert.throws(()=>m(()=>s.plan('demo',latest,1,'reconstruct',[hub])),/10000/);
});

test('unknowns go to review, not back to reconstruction; approval keeps them partial',async t=>{
  const f=await fixture(t,4),s=f.store,m=f.mutate;
  const honest={...passport,unknowns:['Out-slot semantics unresolved']};
  const a=m(()=>s.next('demo','a',2,'reconstruct',600));assert.deepEqual(a.task.functions,[f.id(0),f.id(1)]);
  m(()=>s.submit(a.task.id,'a',a.task.fence,a.task.functions.map(id=>({id,source:f.attachment,contract:f.attachment,passport:honest}))));
  // Discovered functions come first; submitted partial packages are not re-offered.
  const b=m(()=>s.next('demo','b',4,'reconstruct',600));assert.deepEqual(b.task.functions,[f.id(2),f.id(3)]);
  m(()=>s.submit(b.task.id,'b',b.task.fence,b.task.functions.map(id=>({id,source:f.attachment,contract:f.attachment,passport:id===f.id(3)?passport:honest}))));
  assert.throws(()=>m(()=>s.next('demo','c',4,'reconstruct',600)),(e:any)=>e.code==='work.noWork'&&e.result.awaitingReconstruction===0);
  // Review takes partial-with-source and reconstructed packages from other authors.
  const r=m(()=>s.next('demo','b',4,'review',600));assert.deepEqual(r.task.functions,[f.id(0),f.id(1)]);
  m(()=>s.review(r.task.id,'b',r.task.fence,[{id:f.id(0),sourceSha256:f.attachment.sha256,approved:true,note:f.attachment},
    {id:f.id(1),sourceSha256:f.attachment.sha256,approved:false,note:f.attachment}]));
  const stage=(id:string)=>s.snapshot('demo').functions.find(fn=>fn.id===id)!;
  assert.equal(stage(f.id(0)).stage,'partial','approval does not erase unknowns');assert.equal(stage(f.id(0)).review?.approved,true);
  const r2=m(()=>s.next('demo','a',4,'review',600));assert.deepEqual(r2.task.functions,[f.id(2),f.id(3)],'reviewed source is not re-reviewed');
  m(()=>s.review(r2.task.id,'a',r2.task.fence,r2.task.functions.map(id=>({id,sourceSha256:f.attachment.sha256,approved:true,note:f.attachment}))));
  assert.equal(stage(f.id(3)).stage,'reviewed');assert.equal(stage(f.id(2)).stage,'partial');
  // Only the rejected package returns to the reconstruct lane.
  const rework=m(()=>s.next('demo','c',4,'reconstruct',600));assert.deepEqual(rework.task.functions,[f.id(1)]);
  m(()=>s.release(rework.task.id,'c',rework.task.fence));
  const current=s.snapshot('demo').project.revision;m(()=>s.cancel(rework.task.id,current,'fixture'));
  // A worker retry cannot retake a package that no longer needs rework; the orchestrator plan override can.
  assert.throws(()=>m(()=>s.next('demo','c',1,'reconstruct',600,undefined,[f.id(0)])),/no longer needs rework/);
  const latest=s.snapshot('demo').project.revision;
  assert.deepEqual(m(()=>s.plan('demo',latest,1,'reconstruct',[f.id(0)])).task.functions,[f.id(0)]);
});

test('a new exclusive edge fences an existing source-less lease before another writer can claim',async t=>{
  const f=await fixture(t,2),s=f.store,g='global:'+f.target.binarySha256+':shared';
  const leased=f.mutate(()=>s.next('demo','first',1,'reconstruct',600)).task;
  const delta=f.mutate(()=>s.importGraph('demo',{schema:1,kind:'dependency-graph',binarySha256:f.target.binarySha256,
    nodes:[{id:g,kind:'global',label:'shared',confidence:'observed',evidence:'fixture'}],
    edges:[0,1].map(i=>({id:'writes-'+i,source:f.id(i),target:g,kind:'writes',confidence:'observed',evidence:'fixture'}))},f.attachment));
  assert.deepEqual(delta.cancelledTaskIds.ids,[leased.id]);
  assert.throws(()=>f.mutate(()=>s.heartbeat(leased.id,'first',leased.fence,60)),/cancelled/i);
  const next=f.mutate(()=>s.next('demo','second',1,'reconstruct',60));
  assert.ok(next.task.resources.includes(g));
  assert.throws(()=>f.mutate(()=>s.plan('demo',s.context('demo').revision,1,'reconstruct',[f.id(1)])),/reserved/);
});

test('timing correlates versions across rework and reports incomplete cohorts',async t=>{
  const f=await fixture(t,2),s=f.store,m=f.mutate,ids:string[]=[];
  for(const approved of [false,true]){
    const author=m(()=>s.next('demo','writer',1,'reconstruct',600,undefined,[f.id(0)])).task;
    ids.push(author.id);
    assert.equal(s.timing('demo',ids).batchToDecisionMs,null);
    m(()=>s.submit(author.id,'writer',author.fence,[{id:f.id(0),source:f.attachment,contract:f.attachment,passport}]));
    const reviewer=m(()=>s.next('demo','reviewer',1,'review',600,undefined,[f.id(0)])).task;
    m(()=>s.review(reviewer.id,'reviewer',reviewer.fence,[{id:f.id(0),sourceSha256:f.attachment.sha256,approved,note:f.attachment}]));
  }
  const report=s.timing('demo',ids);
  assert.deepEqual(report.rows.map(r=>r.approved),[false,true]);
  assert.ok(report.batchToDecisionMs!==null);
  assert.equal(report.byFunction[f.id(0)]?.firstVerdict,false);
  assert.equal(report.byFunction[f.id(0)]?.firstApprovalAt,report.rows[1]?.decisionAt);
  assert.deepEqual(report.queue,[]);
});
