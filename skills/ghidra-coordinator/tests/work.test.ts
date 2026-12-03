import test,{type TestContext} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp,rm,writeFile,readFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join,resolve} from 'node:path';
import {fork} from 'node:child_process';
import {once} from 'node:events';
import {Workspace} from '../src/workspace.js';
import {WorkStore} from '../src/work/store.js';
import {dashboardHtml} from '../src/work/dashboard.js';
import {functionIdentity,integer,type Attachment} from '../src/work/model.js';

async function fixture(t:TestContext,count=20,shared=false) {
  const root=await mkdtemp(join(tmpdir(),'insight-work-'));
  const input=join(root,'fixture.bin');await writeFile(input,'Synthetic offline fixture, not a native reconstruction.');
  const workspace=new Workspace(join(root,'workspace'),'default');let now=1_700_000_000_000;
  const store=new WorkStore(workspace,()=>now),target=await workspace.importTarget(input);
  const attachment:Attachment={...target.input,name:'fixture.bin'};
  const layoutPath=join(root,'layout.json');await writeFile(layoutPath,JSON.stringify({schema:1,kind:'observation-layout',description:'Synthetic fixture outcome bytes'}));
  const layout:Attachment={...await workspace.artifacts.capture(layoutPath,'input'),name:'layout.json'};
  let serial=0;
  const mutate=<T>(action:()=>T)=>store.mutate('fixture',{serial:++serial},'fixture-'+serial,action);
  mutate(()=>store.create('demo',target.id,'Synthetic </script><img src=x onerror=alert(1)>'));
  const manifest={schema:1,kind:'function-definitions',binarySha256:target.binarySha256,reportedTotal:count,
    functions:Array.from({length:count},(_,i)=>({rva:0x1000+i*16,name:'fixture_'+i,resources:shared?['global:'+target.binarySha256+':2000']:[]}))};
  mutate(()=>store.importInventory('demo',manifest,attachment));
  let closed=false;const close=()=>{if(!closed){closed=true;store.close();workspace.close();}};
  t.after(async()=>{close();const path=resolve(root);
    assert.ok(path.startsWith(resolve(tmpdir())+requireSeparator())&&path.includes('insight-work-'));await rm(path,{recursive:true,force:true});});
  return {root,workspace,store,target,attachment,layout,close,mutate,manifest,tick:(ms:number)=>now+=ms,
    id:(i:number)=>functionIdentity(target.binarySha256,0x1000+i*16)};
}
function requireSeparator(){return process.platform==='win32'?'\\':'/';}
const passport=(unknowns:string[]=[])=>({signature:'fixture(u64) -> u64',abi:'Synthetic ABI',inputs:'64-bit bytes',outputs:'64-bit bytes',
  memoryEffects:'None in fixture',errors:'None in fixture',threading:'Single fixture thread',nondeterminism:'None in fixture',
  recheck:'Rerun this offline test; it is not native evidence',unknowns,dependencies:[],observations:['Synthetic fixture'],inferences:[],rejectedIdeas:[]});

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
  // M0.2: a partial package with current source is reviewable; it does not return to reconstruction.
  assert.throws(()=>m(()=>s.plan('demo',revision,1,'reconstruct')),/No unreserved/);
  const review=m(()=>s.plan('demo',revision,1,'review')).task;assert.deepEqual(review.functions,[f.id(0)]);
  const planned=s.snapshot('demo').project.revision;m(()=>s.cancel(review.id,planned,'fixture'));
  assert.throws(()=>m(()=>s.compare('demo',f.id(0),f.attachment.sha256,a,b,[],{...f.layout,sha256:'f'.repeat(64)})),/layout hash/);
  assert.throws(()=>m(()=>s.compare('demo',f.id(0),f.attachment.sha256,{...a,binarySha256:'b'.repeat(64)},b,[],f.layout)),/another target/);
  assert.throws(()=>m(()=>s.compare('demo',f.id(0),f.attachment.sha256,{...a,cases:[{input:'00',outcome:{value:-0}}]},b,[],f.layout)),/lossless/);
});

test('durable local receipt recovers a lost acknowledgment and rejects changed request intent',async t=>{
  const f=await fixture(t,1),{store:s}=f;
  const original=f.workspace.administrationState.bind(f.workspace);let injected=true;
  f.workspace.administrationState=((...args:Parameters<Workspace['administrationState']>)=>{
    if(args[1]==='applied'&&injected){injected=false;throw Error('Fixture acknowledgment loss after COMMIT');}return original(...args);
  });
  const intent={revision:2};let executions=0;
  assert.throws(()=>s.mutate('plan',intent,'lost-ack',()=>{executions++;return s.plan('demo',2,1,'reconstruct');}),/acknowledgment/);
  f.workspace.administrationState=original;
  const reopened=new WorkStore(f.workspace);try{
    const recovered=reopened.mutate('plan',intent,'lost-ack',()=>{executions++;throw Error('Must not run');});
    assert.equal(executions,1);assert.equal((recovered as {task:{functions:string[]}}).task.functions.length,1);
    assert.throws(()=>reopened.mutate('plan',{revision:999},'lost-ack',()=>null),/different effective input/);
  }finally{reopened.close();}
  const directory=f.workspace.directory;f.close();
  const child=fork(new URL('./fixtures/work-recover.js',import.meta.url),[directory],{stdio:['ignore','ignore','ignore','ipc']});
  t.after(()=>{if(child.exitCode===null)child.kill();});
  const [value]=await once(child,'message');assert.equal(value.ok,true,value.message);assert.equal(value.result.task.functions.length,1);
  if(child.exitCode===null)await once(child,'exit');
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

test('streamed checkpoint retains history and request inputs without copying binary payloads',async t=>{
  const f=await fixture(t,2),path=join(f.root,'checkpoint.jsonl');
  f.mutate(()=>f.store.plan('demo',2,1,'reconstruct'));
  const exported=f.store.export('demo',path),rows=(await readFile(path,'utf8')).trim().split('\n').map(line=>JSON.parse(line));
  assert.equal(exported.revision,3);assert.equal(rows.at(-1).record,'end');assert.equal(rows.at(-1).complete,true);
  assert.equal(rows.filter(row=>row.record==='function').length,2);
  assert.equal(rows.filter(row=>row.record==='request').length,3);
  assert.equal(f.store.request('fixture-3').receipt.task.functions.length,1);
  assert.equal(f.store.events('demo',0,1).items.length,1);assert.ok(f.store.events('demo',0,1).nextAfter);
  assert.throws(()=>f.store.export('demo',path),/exist/i);
});

test('two independent processes race one claim: exactly one current lease survives',{timeout:15000},async t=>{
  const f=await fixture(t,1),task=f.mutate(()=>f.store.plan('demo',2,1,'reconstruct')).task;
  const racers=['worker-one','worker-two'].map(worker=>fork(new URL('./fixtures/work-racer.js',import.meta.url),[f.workspace.directory,task.id,worker],{stdio:['ignore','ignore','pipe','ipc']}));
  const errors:string[]=[];for(const child of racers){child.stderr?.on('data',chunk=>errors.push(String(chunk)));t.after(()=>{if(child.exitCode===null)child.kill();});}
  await Promise.all(racers.map(child=>once(child,'message')));
  const results=racers.map(child=>once(child,'message'));
  racers.forEach(child=>child.send('go'));
  const values=(await Promise.all(results)).map(([value])=>value as {ok:boolean;code?:string});
  assert.equal(values.filter(value=>value.ok).length,1,errors.join(''));
  assert.equal(values.find(value=>!value.ok)?.code,'work.alreadyClaimed');
  await Promise.all(racers.map(child=>child.exitCode!==null?Promise.resolve():once(child,'exit')));
  assert.equal(f.store.handoff(task.id).task.fence,1);
});
