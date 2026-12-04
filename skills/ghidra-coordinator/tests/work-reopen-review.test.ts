import test,{type TestContext} from 'node:test';
import assert from 'node:assert/strict';
import {functionIdentity,reviewState} from '../src/work/model.js';
import {storeFixture} from './ledger-fixture.js';

async function fixture(t:TestContext,unknowns:string[]=[]) {
  const f=await storeFixture(t,{name:'Review reopening fixture',functions:()=>[{rva:'0x1000',name:'fixture'}]});
  const {store:s,mutate:m,attachment,layout,target}=f;
  const id=functionIdentity(target.binarySha256,0x1000),passport={signature:'void f()',abi:'synthetic',inputs:'none',outputs:'none',
    memoryEffects:'none',errors:'none',threading:'single',nondeterminism:'none',recheck:'offline',unknowns,
    dependencies:[],observations:[],inferences:[],rejectedIdeas:[]};
  const authored=m(()=>s.next('demo','author',1,'reconstruct',600));
  m(()=>s.submit(authored.task.id,'author',authored.task.fence,[{id,source:attachment,contract:attachment,passport}]));
  const reviewed=m(()=>s.next('demo','reviewer',1,'review',600));
  m(()=>s.review(reviewed.task.id,'reviewer',reviewed.task.fence,[{id,sourceSha256:attachment.sha256,approved:true,note:attachment}]));
  const current=()=>s.snapshot('demo').functions[0]!;
  const reopen=(version=current().version,hash=attachment.sha256,epoch?:string,reason='New native exception evidence')=>m(()=>s.reopenReview('demo',id,hash,version,reason,epoch));
  const corpus={schema:1,binarySha256:target.binarySha256,function:id,cases:[{input:'00',outcome:{encoding:'hex-bytes-v1',bytes:'00',layoutSha256:layout.sha256}}]};
  const compare=()=>m(()=>s.compare('demo',id,attachment.sha256,corpus,{...corpus,sourceSha256:attachment.sha256},[attachment],layout));
  return {s,m,id,attachment,passport,current,reopen,reviewed,compare};
}

test('reopening withdraws current approval while retaining source, passport, comparison and immutable review history',async t=>{
  const f=await fixture(t),{s,current}=f;f.compare();const before=current();
  const result=f.reopen(),after=current();
  assert.equal(after.stage,'partial');assert.equal(reviewState(after),'stale');assert.equal(after.version,before.version+1);
  for(const key of ['source','contract','passport','definition','review','comparison'] as const)assert.deepEqual(after[key],before[key]);
  assert.equal(after.definitionRevision,before.definitionRevision);assert.equal(after.accepted1to1,false);
  assert.equal(after.reviewRequired?.sourceSha256,before.source!.sha256);assert.equal(after.reviewRequired?.contractSha256,before.contract!.sha256);
  assert.equal(result.revision,s.snapshot('demo').project.planningRevision);
  const history=s.history('demo',f.id,0,100).items;
  assert.equal(history.at(-1)?.reason,'review.reopened');assert.equal(history.at(-2)?.data.review?.approved,true);
  assert.equal(s.snapshot('demo').accepted1to1,0);
});

test('reopen uses source, package-version and epoch guards; failed mutations leave approval intact',async t=>{
  const f=await fixture(t),before=f.current();
  assert.throws(()=>f.reopen(before.version-1),(e:any)=>e.code==='work.staleFunction');
  assert.throws(()=>f.reopen(before.version,'b'.repeat(64)),(e:any)=>e.code==='work.binding');
  assert.throws(()=>f.reopen(before.version,f.attachment.sha256,'other-epoch'),(e:any)=>e.code==='work.staleEpoch');
  assert.deepEqual(f.current(),before);
});

test('repeating the same reopening converges; a different reason against the old version is refused',async t=>{
  const f=await fixture(t),version=f.current().version;
  const a=f.reopen(version),b=f.reopen(version);
  assert.deepEqual(a,b);assert.equal(f.current().version,version+1);
  assert.throws(()=>f.reopen(version,f.attachment.sha256,undefined,'other'),(e:any)=>e.code==='work.staleFunction');
});

test('queued/leased assignments block reopening; cancellation fences the old lease and then permits it',async t=>{
  const f=await fixture(t,['[tool] existing unknown']);
  const revision=f.s.snapshot('demo').project.revision;
  const planned=f.m(()=>f.s.plan('demo',revision,1,'reconstruct',[f.id]));
  assert.throws(()=>f.reopen(),(e:any)=>e.code==='work.reservedFunction');
  const held=f.m(()=>f.s.claim(planned.task.id,'fixer',600));
  assert.throws(()=>f.reopen(),(e:any)=>e.code==='work.reservedFunction');
  const afterClaim=f.s.snapshot('demo').project.revision;
  f.m(()=>f.s.cancel(held.task.id,afterClaim,'Replan after audit'));
  f.reopen();
  assert.throws(()=>f.m(()=>f.s.submit(held.task.id,'fixer',held.task.fence,[{id:f.id,source:f.attachment,contract:f.attachment,passport:f.passport}])),
    (e:any)=>e.code==='work.taskCancelled');
});

test('finite corpus match cannot close reopened review; author and stale submitted leases still cannot review',async t=>{
  const f=await fixture(t);f.reopen();f.compare();
  assert.equal(f.current().stage,'partial');assert.equal(reviewState(f.current()),'stale');
  // Repeating the original review returns its stored outcome and changes nothing; another decision on that lease is refused.
  f.m(()=>f.s.review(f.reviewed.task.id,'reviewer',f.reviewed.task.fence,[{id:f.id,sourceSha256:f.attachment.sha256,approved:true,note:f.attachment}]));
  assert.equal(reviewState(f.current()),'stale');
  assert.throws(()=>f.m(()=>f.s.review(f.reviewed.task.id,'reviewer',f.reviewed.task.fence,
    [{id:f.id,sourceSha256:f.attachment.sha256,approved:false,note:f.attachment}])),(e:any)=>e.code==='work.staleLease');
  assert.throws(()=>f.m(()=>f.s.next('demo','author',1,'review',600)),/own reconstructions/);
  const pending=f.m(()=>f.s.next('demo','new-reviewer',1,'review',600));
  assert.throws(()=>f.m(()=>f.s.review(pending.task.id,'author',pending.task.fence,
    [{id:f.id,sourceSha256:f.attachment.sha256,approved:true,note:f.attachment}])),(e:any)=>e.code==='work.leaseHeld');
  f.m(()=>f.s.review(pending.task.id,'new-reviewer',pending.task.fence,
    [{id:f.id,sourceSha256:f.attachment.sha256,approved:false,note:f.attachment}]));
  assert.equal(reviewState(f.current()),'rejected');assert.equal(f.current().reviewRequired,undefined);
  f.compare();assert.equal(f.current().stage,'partial');assert.equal(reviewState(f.current()),'rejected');
  assert.throws(()=>f.reopen(),(e:any)=>e.code==='work.conflict');
});

test('new approval keeps existing unknowns; passport-only resubmission requires review of the new contract',async t=>{
  const f=await fixture(t,['[tool] existing unknown']);f.reopen();
  const review=f.m(()=>f.s.next('demo','second-reviewer',1,'review',600));
  f.m(()=>f.s.review(review.task.id,'second-reviewer',review.task.fence,
    [{id:f.id,sourceSha256:f.attachment.sha256,approved:true,note:f.attachment}]));
  assert.equal(f.current().stage,'partial');assert.equal(reviewState(f.current()),'approved');
  assert.equal(f.current().review?.contractSha256,f.attachment.sha256);
  f.reopen();
  const revision=f.s.snapshot('demo').project.revision;
  const task=f.m(()=>f.s.plan('demo',revision,1,'reconstruct',[f.id]));
  const held=f.m(()=>f.s.claim(task.task.id,'passport-author',600));
  const contract={...f.attachment,sha256:'b'.repeat(64)};
  f.m(()=>f.s.submit(held.task.id,'passport-author',held.task.fence,
    [{id:f.id,source:f.attachment,contract,passport:{...f.passport,unknowns:['[tool] native handler semantics unresolved']}}]));
  assert.equal(f.current().source?.sha256,f.attachment.sha256);assert.equal(reviewState(f.current()),'none');
  assert.equal(f.current().reviewRequired,undefined);
  assert.equal(f.m(()=>f.s.next('demo','third-reviewer',1,'review',600)).task.functions[0],f.id);
});
