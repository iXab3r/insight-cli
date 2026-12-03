import test,{type TestContext} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp,rm,writeFile,readFile,chmod,stat,readdir} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join,resolve,sep} from 'node:path';
import {fork,type ChildProcess} from 'node:child_process';
import {once} from 'node:events';
import {DatabaseSync} from 'node:sqlite';
import {createHash} from 'node:crypto';
import {Workspace} from '../src/workspace.js';
import {WorkStore} from '../src/work/store.js';
import {backupWork,verifyWorkBackup,prepareWorkRestore,loadManifest} from '../src/work/backup.js';
import {functionIdentity,parseLease,type Attachment} from '../src/work/model.js';

async function fixture(t:TestContext,count=20) {
  const root=await mkdtemp(join(tmpdir(),'insight-m0-'));
  const input=join(root,'fixture.bin');await writeFile(input,'Synthetic offline M0 input; no game or native execution.');
  const workspace=new Workspace(join(root,'workspace'),'default'),store=new WorkStore(workspace),target=await workspace.importTarget(input);
  const attachment:Attachment={...target.input,name:'fixture.bin'};let serial=0,closed=false;
  const mutate=<T>(action:()=>T)=>store.mutate('fixture',{serial:++serial},'fixture-'+serial,action);
  mutate(()=>store.create('demo',target.id,'M0 fixture'));
  mutate(()=>store.importInventory('demo',{schema:1,kind:'function-definitions',binarySha256:target.binarySha256,
    functions:Array.from({length:count},(_,i)=>({rva:0x1000+i*16,name:'f_'+i,resources:[]}))},attachment));
  const close=()=>{if(!closed){closed=true;store.close();workspace.close();}};
  t.after(async()=>{close();assert.ok(resolve(root).startsWith(resolve(tmpdir())+sep)&&root.includes('insight-m0-'));await rm(root,{recursive:true,force:true});});
  return {root,workspace,store,target,attachment,mutate,close,id:(i:number)=>functionIdentity(target.binarySha256,0x1000+i*16)};
}
const passport={signature:'fixture()',abi:'synthetic',inputs:'none',outputs:'bytes',memoryEffects:'none',errors:'none',
  threading:'fixture',nondeterminism:'none',recheck:'offline only',unknowns:[],dependencies:[],observations:[],inferences:[],rejectedIdeas:[]};

function legacyFixture(directory:string) {
  const raw=new DatabaseSync(join(directory,'work.sqlite'));
  try{
    for(const row of raw.prepare('SELECT id,data FROM projects').all()){
      const p=JSON.parse(String(row.data));delete p.planningRevision;delete p.epoch;
      raw.prepare('UPDATE projects SET data=? WHERE id=?').run(JSON.stringify(p),String(row.id));
    }
    for(const row of raw.prepare('SELECT project,id,data FROM functions').all()){
      const fn=JSON.parse(String(row.data));delete fn.definitionRevision;delete fn.definitionSha256;delete fn.packageDefinitionRevision;
      raw.prepare('UPDATE functions SET data=? WHERE project=? AND id=?').run(JSON.stringify(fn),String(row.project),String(row.id));
    }
    for(const row of raw.prepare('SELECT id,data FROM tasks').all()){
      const task=JSON.parse(String(row.data));delete task.epoch;
      raw.prepare('UPDATE tasks SET data=? WHERE id=?').run(JSON.stringify(task),String(row.id));
    }
    raw.exec('DROP TABLE function_versions; DROP TABLE function_resources; DROP TABLE archived_requests; DROP TABLE work_metadata; PRAGMA user_version=1');
  }finally{raw.close();}
}

test('20 processes interleave heartbeats with 200 disjoint plans without liveness CAS conflicts',{timeout:120000},async t=>{
  const f=await fixture(t,2020),s=f.store,children:ChildProcess[]=[];const errors:string[]=[];
  try{
    for(let i=0;i<20;i++){
      const revision=s.snapshot('demo',1).project.revision;
      const p=f.mutate(()=>s.plan('demo',revision,1,'reconstruct')).task;
      const worker='w'+i,lease=f.mutate(()=>s.claim(p.id,worker,3600)).task;
      const child=fork(new URL('./fixtures/work-heartbeat.js',import.meta.url),[f.workspace.directory,p.id,worker,String(lease.fence)],{stdio:['ignore','ignore','pipe','ipc']});
      children.push(child);child.stderr?.on('data',x=>{if(errors.join('').length<4000)errors.push(String(x));});
      await once(child,'message');
    }
    const assigned=new Set<string>();
    for(let i=0;i<200;i++){
      const revision=s.snapshot('demo',1).project.revision,child=children[i%20]!;
      const reply=once(child,'message');child.send('tick');const [message]=await reply;
      assert.equal(message.ok,true,message.message??errors.join(''));
      const task=f.mutate(()=>s.plan('demo',revision,10,'reconstruct')).task;
      assert.equal(task.functions.length,10);
      for(const id of task.functions){assert.ok(!assigned.has(id));assigned.add(id);}
    }
    assert.equal(assigned.size,2000);
    const exported=join(f.root,'complete.jsonl');s.export('demo',exported);
    const rows=(await readFile(exported,'utf8')).trim().split('\n').map(x=>JSON.parse(x));
    const active=rows.filter(r=>r.record==='task'&&['queued','leased'].includes(r.value.status)).map(r=>r.value);
    assert.equal(active.length,220);
    const flattened=active.flatMap(r=>r.functions);assert.equal(new Set(flattened).size,flattened.length);
  }finally{
    await Promise.all(children.map(async child=>{
      if(child.exitCode!==null)return;
      const exited=once(child,'exit');if(child.connected)child.send('stop');else child.kill();
      await exited;
    }));
  }
});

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
  assert.throws(()=>s.db.prepare('UPDATE function_versions SET reason=?').run('erase'),/immutable/);
  assert.throws(()=>m(()=>s.reviseDefinition('demo',f.id(0),before.version,revision,f.attachment)),/changed/);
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

test('M0.2: unknowns go to review, not back to reconstruction; approval keeps them partial',async t=>{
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

test('work backup restores metadata, payloads and historical requests into a fresh epoch',async t=>{
  const f=await fixture(t,2),s=f.store,m=f.mutate;
  const task=m(()=>s.plan('demo',2,1,'reconstruct')).task,lease=m(()=>s.claim(task.id,'old-worker',60)).task;
  for(let i=0;i<128;i++)m(()=>s.heartbeat(task.id,'old-worker',lease.fence,3600));
  const readRequests=async(path:string)=>(await readFile(path,'utf8')).trimEnd().split('\n')
    .map(line=>JSON.parse(line)).filter(row=>row.record==='request');
  const before=join(f.root,'before.jsonl');s.export('demo',before);
  const original=await readRequests(before);
  assert.ok(original.length>=128);
  const output=join(f.root,'backup');const backed=await backupWork(s,f.workspace,output);
  assert.equal(backed.accepted1to1,0);await assert.rejects(backupWork(s,f.workspace,output),/exist/i);
  const dest=new Workspace(join(f.root,'restored'),'fresh'),restored=new WorkStore(dest);
  try{
    const prepared=await prepareWorkRestore(restored,dest,output);
    let result;try{result=restored.mutate('restore',prepared.intent,'new-restore',()=>restored.restoreState(prepared.stage,prepared.targets,prepared.origin));}
    finally{await prepared.cleanup();}
    const after=join(f.root,'after.jsonl');restored.export('demo',after);
    const archived=(await readRequests(after)).filter(row=>row.historical);
    assert.deepEqual(archived.map(row=>[row.value.id,row.workReceipt]),original.map(row=>[row.value.id,row.workReceipt]));
    assert.equal(result.cancelledTasks,1);
    const current=restored.snapshot('demo');assert.notEqual(current.project.epoch,s.snapshot('demo').project.epoch);
    assert.equal(current.project.epochRequired,undefined);
    assert.equal(restored.handoff(task.id).task.status,'cancelled');
    assert.throws(()=>restored.mutate('heartbeat',{},'old-heartbeat',()=>restored.heartbeat(task.id,'old-worker',lease.fence,60)),(e:any)=>e.code==='work.taskCancelled');
    assert.throws(()=>restored.mutate('plan',{},'stale-epoch',()=>restored.plan('demo',current.project.revision,1,'reconstruct',undefined,-1,'old-epoch')),/epoch/i);
    const historical=restored.request('fixture-3') as any;
    assert.equal(historical.historical,true);assert.equal(historical.receipt.task.id,task.id);
    assert.throws(()=>restored.mutate('fixture',{serial:3},'fixture-3',()=>null),/restored history/);
    const planned=restored.mutate('plan',{},'fresh-plan',()=>restored.plan('demo',current.project.revision,1,'reconstruct',undefined,-1,current.project.epoch));
    assert.ok(planned.task.functions.length);assert.notEqual(planned.task.id,task.id);
    const mapped=dest.target(current.project.target);assert.equal(mapped.binarySha256,f.target.binarySha256);
    assert.equal(await readFile(await dest.artifacts.verify(mapped.input),'utf8'),await readFile(await f.workspace.artifacts.verify(f.target.input),'utf8'));
    assert.deepEqual(restored.db.prepare('PRAGMA foreign_key_check').all(),[]);
    const receipt=restored.request('new-restore').receipt as any;
    assert.equal(receipt.epoch,current.project.epoch);
    const again=restored.mutate('restore',{backupId:JSON.parse(await readFile(join(output,'manifest.json'),'utf8')).id,
      manifestSha256:backed.manifestSha256,stateSha256:prepared.origin.state.sha256},'new-restore',()=>{throw Error('must not run');});
    assert.equal((again as any).epoch,current.project.epoch);
  }finally{restored.close();dest.close();}
});

test('corrupt payloads and partial backups fail read-only verification; live work is never replaced',async t=>{
  const f=await fixture(t,1),output=join(f.root,'backup');await backupWork(f.store,f.workspace,output);
  const before=await readdir(output);
  const manifest=JSON.parse(await readFile(join(output,'manifest.json'),'utf8'));
  const ref=manifest.artifacts[0],payload=join(output,'artifacts',ref.sha256+(ref.kind==='input'?'.bin':'.gzf'));
  await chmod(payload,0o600);await writeFile(payload,'tampered');
  await assert.rejects(verifyWorkBackup(output),/hash|size|bounded/i);
  assert.deepEqual(await readdir(output),before);
  const partial=join(f.root,'partial');await import('node:fs/promises').then(fs=>fs.mkdir(partial));
  await assert.rejects(verifyWorkBackup(partial));
  const good=join(f.root,'good');await backupWork(f.store,f.workspace,good);
  const prepared=await prepareWorkRestore(f.store,f.workspace,good);
  try{assert.throws(()=>f.mutate(()=>f.store.restoreState(prepared.stage,prepared.targets,prepared.origin)),/empty work/);}
  finally{await prepared.cleanup();}
  assert.equal(f.store.snapshot('demo').trackedFunctions,1);
});

test('restore receipt survives lost post-COMMIT acknowledgment and does not repeat metadata changes',async t=>{
  const f=await fixture(t,1),output=join(f.root,'backup');await backupWork(f.store,f.workspace,output);
  const w=new Workspace(join(f.root,'restored'),'fresh'),s=new WorkStore(w);
  try{
    const prepared=await prepareWorkRestore(s,w,output),intent=prepared.intent;
    const original=w.administrationState.bind(w);let inject=true;
    w.administrationState=((...args:Parameters<Workspace['administrationState']>)=>{
      if(inject&&args[1]==='applied'){inject=false;throw Error('lost restore ACK after COMMIT');}
      return original(...args);
    });
    try{assert.throws(()=>s.mutate('restore',intent,'restore-lost',()=>s.restoreState(prepared.stage,prepared.targets,prepared.origin)),/lost restore ACK/);}
    finally{await prepared.cleanup();}
    const revision=s.snapshot('demo').project.revision,epoch=s.snapshot('demo').project.epoch;
    w.administrationState=original;
    const result=s.mutate('restore',intent,'restore-lost',()=>{throw Error('must not rerun restore');}) as any;
    assert.equal(result.epoch,epoch);assert.equal(s.snapshot('demo').project.revision,revision);
    const second=join(f.root,'second-generation');await backupWork(s,w,second);
    assert.ok((await verifyWorkBackup(second)).summary.artifacts>1);
  }finally{s.close();w.close();}
});

test('restore rejects a rehashed backup with an incomplete frozen version scope before metadata publication',async t=>{
  const f=await fixture(t,2),revision=f.store.snapshot('demo').project.revision;
  f.mutate(()=>f.store.plan('demo',revision,2,'reconstruct'));
  const output=join(f.root,'backup');await backupWork(f.store,f.workspace,output);
  const statePath=join(output,'state.jsonl'),manifestPath=join(output,'manifest.json');
  const rows=(await readFile(statePath,'utf8')).trim().split('\n').map(x=>JSON.parse(x));
  const taskRow=rows.find(x=>x.record==='row'&&x.table==='tasks'),task=JSON.parse(taskRow.row.data);
  delete task.versions[task.functions[0]];taskRow.row.data=JSON.stringify(task);
  const state=rows.map(x=>JSON.stringify(x)).join('\n')+'\n',manifest=JSON.parse(await readFile(manifestPath,'utf8'));
  await writeFile(statePath,state);manifest.state.size=Buffer.byteLength(state);
  manifest.state.sha256=createHash('sha256').update(state).digest('hex');await writeFile(manifestPath,JSON.stringify(manifest));
  const w=new Workspace(join(f.root,'restored'),'fresh'),s=new WorkStore(w);
  try{
    await assert.rejects(prepareWorkRestore(s,w,output),/versions do not close/);
    assert.equal(Number(s.db.prepare('SELECT count(*) n FROM projects').get()!.n),0);
    assert.deepEqual((await readdir(w.directory)).filter(x=>x.startsWith('work-restore-')),[]);
  }finally{s.close();w.close();}
});

test('legacy schema migration seeds only the retained current version and preserves original requests',async t=>{
  const f=await fixture(t,1),directory=f.workspace.directory,revision=f.store.snapshot('demo').project.revision;f.close();legacyFixture(directory);
  const w=new Workspace(directory,'default');
  const dbPath=join(directory,'work.sqlite'),prior=await readFile(dbPath);
  assert.throws(()=>new WorkStore(w,Date.now,true),/migrate/);
  assert.deepEqual(await readFile(dbPath),prior);
  const s=new WorkStore(w);
  try{
    const current=s.snapshot('demo');assert.equal(current.project.planningRevision,revision);
    const versions=s.history('demo',f.id(0),0,100);assert.equal(versions.items.length,1);
    assert.equal(versions.items[0]!.reason,'migration-current-only');
    assert.equal(s.request('fixture-1').receipt.project.binarySha256,f.target.binarySha256);
    assert.equal(Number(s.db.prepare('PRAGMA user_version').get()!.user_version),2);
  }finally{s.close();w.close();}
});

test('legacy graph migration backfills shared reservations and fences outstanding scopes',async t=>{
  const f=await fixture(t,3),g='global:'+f.target.binarySha256+':shared';
  f.mutate(()=>f.store.importGraph('demo',{schema:1,kind:'dependency-graph',binarySha256:f.target.binarySha256,
    nodes:[{id:g,kind:'global',label:'shared',confidence:'reported',evidence:'fixture'}],
    edges:[0,1].map(i=>({id:'shared-'+i,source:f.id(i),target:g,kind:'writes',confidence:'reported',evidence:'fixture'}))},f.attachment));
  let revision=f.store.snapshot('demo').project.revision;
  const task=f.mutate(()=>f.store.plan('demo',revision,1,'reconstruct',[f.id(0)])).task;
  const lease=f.mutate(()=>f.store.claim(task.id,'old-worker',600)).task;
  revision=f.store.snapshot('demo').project.revision;
  const queued=f.mutate(()=>f.store.plan('demo',revision,1,'reconstruct',[f.id(2)])).task;
  const directory=f.workspace.directory;f.close();legacyFixture(directory);
  const w=new Workspace(directory,'default'),s=new WorkStore(w);
  try{
    assert.equal(s.handoff(task.id).task.status,'cancelled');assert.equal(s.handoff(queued.id).task.status,'cancelled');
    assert.ok(s.handoff(task.id).task.fence>lease.fence);
    assert.throws(()=>s.mutate('heartbeat',{},'legacy-worker',()=>s.heartbeat(task.id,'old-worker',lease.fence,600)),(e:any)=>e.code==='work.taskCancelled');
    const brief=s.snapshot('demo');
    assert.ok(brief.functions.every(fn=>fn.invalidated));
    assert.equal(s.history('demo',f.id(0),0,100).items.length,2);
    const next=s.mutate('plan',{},'new-plan',()=>s.plan('demo',brief.project.revision,1,'reconstruct',[f.id(0)]));
    assert.ok(next.task.resources.includes(g));
    assert.throws(()=>s.mutate('plan',{},'conflicting-plan',()=>s.plan('demo',next.revision,1,'reconstruct',[f.id(1)])),/reserved/);
    assert.equal(Number(s.db.prepare('SELECT count(*) n FROM locks WHERE task IN (?,?)').get(task.id,queued.id)!.n),0);
  }finally{s.close();w.close();}
});

test('backup restores 5000 long project IDs with a bounded durable receipt and normal ACK/replay',async t=>{
  const f=await fixture(t,1);
  f.mutate(()=>{for(let i=0;i<4999;i++)f.store.create('p'+String(i).padStart(5,'0')+'x'.repeat(122),f.target.id,'Synthetic fixture');return {projects:4999};});
  const output=join(f.root,'many-projects');await backupWork(f.store,f.workspace,output);
  const w=new Workspace(join(f.root,'restored'),'fresh'),s=new WorkStore(w);
  try{
    const prepared=await prepareWorkRestore(s,w,output);
    let receipt;
    try{receipt=s.mutate('restore',prepared.intent,'restore-many',()=>s.restoreState(prepared.stage,prepared.targets,prepared.origin));}
    finally{await prepared.cleanup();}
    assert.equal(s.projects().length,5000);
    assert.equal(receipt.restoredProjects,5000);assert.equal(receipt.projects.length,100);assert.equal(receipt.projectsComplete,false);
    assert.ok(Buffer.byteLength(JSON.stringify(receipt))<64*1024);
    assert.equal(w.administrationByCaller('restore-many')!.state,'applied');
    assert.deepEqual(s.mutate('restore',prepared.intent,'restore-many',()=>{throw Error('must not rerun');}),receipt);
  }finally{s.close();w.close();}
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

test('restore binds preparation to the manifest reserved by the caller',async t=>{
  const f=await fixture(t,1),directory=join(f.root,'backup');
  await backupWork(f.store,f.workspace,directory);
  const pinned=await loadManifest(directory);
  await chmod(pinned.path,0o600);
  await writeFile(pinned.path,JSON.stringify({...pinned.manifest,id:'different-valid-backup'}));
  await assert.rejects(prepareWorkRestore(f.store,f.workspace,pinned),/Manifest changed/);
  assert.equal(f.store.context('demo').revision,2);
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

test('first writable open fences under-reserved assignments retained by older schema-2 builds',async t=>{
  const f=await fixture(t,2),s=f.store,g='global:'+f.target.binarySha256+':shared';
  f.mutate(()=>s.importGraph('demo',{schema:1,kind:'dependency-graph',binarySha256:f.target.binarySha256,
    nodes:[{id:g,kind:'global',label:'shared',confidence:'observed',evidence:'fixture'}],
    edges:[{id:'writer',source:f.id(0),target:g,kind:'writes',confidence:'observed',evidence:'fixture'}]},f.attachment));
  const task=f.mutate(()=>s.next('demo','old',1,'reconstruct',600)).task;
  task.resources=task.resources.filter(key=>key!==g);
  s.db.prepare('UPDATE tasks SET data=? WHERE id=?').run(JSON.stringify(task),task.id);
  s.db.prepare('DELETE FROM locks WHERE task=? AND resource=?').run(task.id,g);
  s.db.exec("DELETE FROM work_metadata WHERE key='writer_scope_check'");
  const reader=new WorkStore(f.workspace,Date.now,true);
  try{assert.equal(reader.snapshot('demo').tasks[0]?.status,'leased');}finally{reader.close();}
  const upgraded=new WorkStore(f.workspace);
  try{
    assert.equal(upgraded.snapshot('demo').tasks[0]?.status,'cancelled');
    assert.equal(Number(upgraded.db.prepare('SELECT count(*) n FROM locks WHERE task=?').get(task.id)!.n),0);
  }finally{upgraded.close();}
});
