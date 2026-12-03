import test,{type TestContext} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp,rm,writeFile,readFile,readdir} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {createCliFixture} from '@eyeauras/cli-factory/testing';
import {Workspace} from '../src/workspace.js';
import {WorkStore} from '../src/work/store.js';
import {createInsightCli} from '../src/cli.js';
import {discoverScope,functionIdentity,type Attachment} from '../src/work/model.js';

async function fixture(t:TestContext) {
  const root=await mkdtemp(join(tmpdir(),'insight-discover-'));
  const input=join(root,'fixture.bin');await writeFile(input,'Synthetic offline discovery fixture.');
  const workspace=new Workspace(join(root,'workspace'),'default');let now=1_700_000_000_000,serial=0;
  const store=new WorkStore(workspace,()=>now),target=await workspace.importTarget(input);
  const mutate=<T>(action:()=>T)=>store.mutate('fixture',{serial:++serial},'fixture-'+serial,action);
  mutate(()=>store.create('demo',target.id,'Discovery fixture'));
  mutate(()=>store.importInventory('demo',{schema:1,kind:'function-definitions',binarySha256:target.binarySha256,
    functions:Array.from({length:6},(_,i)=>({rva:0x1000+i*16,name:'fn_'+i}))},{...target.input,name:'fixture.bin'}));
  t.after(async()=>{store.close();workspace.close();await rm(root,{recursive:true,force:true});});
  const id=(i:number)=>functionIdentity(target.binarySha256,0x1000+i*16);
  const attach=async(value:unknown):Promise<Attachment>=>{const path=join(root,'report-'+(++serial)+'.json');await writeFile(path,JSON.stringify(value));
    return {...await workspace.artifacts.capture(path,'input'),name:'discovery-report.json'};};
  return {root,store,target,mutate,id,attach,tick:(ms:number)=>now+=ms};
}
type F=Awaited<ReturnType<typeof fixture>>;
const visit=(function_:string,depth:number,complete=true)=>({function:function_,depth,xrefs:{source:'ghidra references-from',complete}});
function report(f:F,task:string,patch:Record<string,unknown>={}) {
  return {schema:1,kind:'discovery-report',task,binarySha256:f.target.binarySha256,model:{source:'ghidra',revision:'R5'},
    visited:[visit(f.id(0),0),visit(f.id(1),0),visit(f.id(2),1),visit(f.id(3),2,false)],
    edges:[{source:f.id(0),target:f.id(2),kind:'direct',evidence:'CALL at 0x1008'},{source:f.id(2),target:f.id(3),kind:'direct',evidence:'CALL at 0x1028'},
      {source:f.id(3),target:f.id(0),kind:'direct',evidence:'cycle back to a root, visited once'}],
    frontier:[{reason:'depth-limit',from:f.id(3),function:f.id(4),evidence:'callee beyond depth 2'},
      {reason:'unresolved-indirect',from:f.id(2),evidence:'CALL [RAX+0x18]'},{reason:'external',from:f.id(1),function:'KERNEL32.dll!ReadFile',evidence:'import thunk'}],
    summary:'Two levels of callees.',recommended:[f.id(4)],...patch};
}
const plan=(f:F,worker='scout',scope=discoverScope({}))=>f.mutate(()=>f.store.next('demo',worker,10,'discover',600,undefined,[f.id(0),f.id(1)],scope));

test('a discover task carries its traversal, reserves nothing, keeps function stages and retains its report',async t=>{
  const f=await fixture(t),claimed=plan(f),task=claimed.task;
  assert.equal(task.kind,'discover');assert.deepEqual(task.discover,{strategy:'breadth',direction:'callees',maxDepth:2,maxFunctions:50});
  assert.deepEqual(task.resources,[]);
  // Reconstruction of the same roots continues meanwhile, and its new version does not make the discovery stale.
  const author=f.mutate(()=>f.store.next('demo','author',2,'reconstruct',600,undefined,[f.id(0)])).task;
  assert.deepEqual(author.functions,[f.id(0)]);
  const handoff=f.store.handoff(task.id);assert.deepEqual(handoff.discover,task.discover);assert.match(handoff.instructions.join(' '),/empty xrefs do not prove no calls/);
  const before=f.store.functions('demo',-1,10).items;
  const artifact=await f.attach(report(f,task.id));
  const result=f.mutate(()=>f.store.submitDiscovery(task.id,'scout',task.fence,report(f,task.id),artifact));
  assert.equal(result.task.status,'submitted');
  assert.deepEqual(result.task.result,{report:artifact,model:{source:'ghidra',revision:'R5'},visited:4,edges:3,frontier:3,maxDepthReached:2,recommended:[f.id(4)],submittedAt:1_700_000_000_000,accepted1to1:false});
  assert.deepEqual(f.store.functions('demo',-1,10).items,before,'Stages and packages are unchanged');
  assert.ok(f.store.events('demo',0,100).items.some((e:any)=>e.kind==='discovery.submitted'&&e.data.report===artifact.sha256));
  assert.throws(()=>f.mutate(()=>f.store.submit(task.id,'scout',task.fence,[])),/staleLease|expired|submitted/i);
  const timing=f.store.timing('demo') as unknown as {discovery:{task:string;visited:number;discoverMs:number}[]};
  assert.deepEqual(timing.discovery.map(row=>[row.task,row.visited,row.discoverMs]),[[task.id,4,0]]);
});

test('a cancelled discovery keeps its traversal in the retry, and only a root definition revision cancels it',async t=>{
  const f=await fixture(t),task=plan(f,'scout',discoverScope({strategy:'depth',direction:'callers',maxDepth:3,maxFunctions:4})).task;
  // New writer evidence on a root expands reconstruction reservations; the discovery holds none and stays.
  const author=f.mutate(()=>f.store.next('demo','author',1,'reconstruct',600,undefined,[f.id(0)])).task;
  f.mutate(()=>f.store.importGraph('demo',{schema:1,kind:'dependency-graph',binarySha256:f.target.binarySha256,
    nodes:[{id:'global:'+f.target.binarySha256+':5000',kind:'global',label:'state',confidence:'reported',evidence:'fixture'}],
    edges:[{id:'root-writes-state',source:f.id(0),target:'global:'+f.target.binarySha256+':5000',kind:'writes',confidence:'observed',evidence:'fixture store'}]},{...f.target.input,name:'graph.json'}));
  assert.equal(f.store.handoff(author.id).task.status,'cancelled');assert.equal(f.store.handoff(task.id).task.status,'leased');
  const revision=f.store.snapshot('demo').project.revision;f.mutate(()=>f.store.cancel(task.id,revision,'Owner changed the scope'));
  assert.throws(()=>f.mutate(()=>f.store.heartbeat(task.id,'scout',task.fence,600)),(error:any)=>{
    assert.equal(error.code,'work.taskCancelled');
    assert.match(error.result.retry,/--kind discover --functions \S+ --strategy depth --direction callers --max-depth 3 --max-functions 4$/);return true;});
});

test('discover leases are fenced: an expired lease is reclaimed with a higher fence and the old one cannot submit',async t=>{
  const f=await fixture(t),first=plan(f).task;
  f.tick(601_000);
  const second=f.mutate(()=>f.store.claim(first.id,'other',600)).task;assert.equal(second.fence,first.fence+1);
  const artifact=await f.attach(report(f,first.id));
  assert.throws(()=>f.mutate(()=>f.store.submitDiscovery(first.id,'scout',first.fence,report(f,first.id),artifact)),/Lease is expired, reclaimed/);
  f.mutate(()=>f.store.release(first.id,'other',second.fence));
  const third=f.mutate(()=>f.store.claim(first.id,'other',600)).task;
  assert.equal(f.mutate(()=>f.store.submitDiscovery(first.id,'other',third.fence,report(f,first.id),artifact)).task.status,'submitted');
  // Reconstruction submit refuses a discover lease, and a discovery report needs a discover lease.
  const other=plan(f,'scout2').task;
  assert.throws(()=>f.mutate(()=>f.store.submit(other.id,'scout2',other.fence,[])),/discovery report/);
  const author=f.mutate(()=>f.store.next('demo','author',1,'reconstruct',600,undefined,[f.id(5)])).task;
  assert.throws(()=>f.mutate(()=>f.store.submitDiscovery(author.id,'author',author.fence,report(f,author.id),artifact)),/Only a discover assignment/);
});

test('a discovery report is bounded and bound to its task, module, roots and traversal',async t=>{
  const f=await fixture(t),task=plan(f,'scout',discoverScope({maxDepth:2,maxFunctions:4})).task,artifact=await f.attach({});
  const refused=(patch:Record<string,unknown>,pattern:RegExp)=>assert.throws(()=>f.mutate(()=>f.store.submitDiscovery(task.id,'scout',task.fence,report(f,task.id,patch),artifact)),pattern);
  const other='f'.repeat(64);
  refused({task:'w_other'},/another task/);
  refused({binarySha256:other},/another module/);
  refused({model:{source:'ghidra'}},/single-line string/);
  refused({visited:[visit(f.id(0),0),visit(f.id(1),0),visit(f.id(2),1),visit(f.id(2),1)]},/visited once/);
  refused({visited:[visit(f.id(0),0),visit(f.id(1),0),visit(f.id(2),3)]},/integer 0\.\.2/);
  refused({visited:[visit(f.id(0),0),visit(f.id(1),0),visit(f.id(2),1),visit(f.id(3),1),visit(f.id(4),1)]},/at most 4/);
  refused({visited:[visit(f.id(0),0),visit(f.id(2),1)]},/root is visited at depth 0/);
  refused({visited:[visit(f.id(0),0),visit(f.id(1),0),visit(f.id(2),0)]},/Only the assigned roots/);
  refused({visited:[visit(f.id(0),0),visit(f.id(1),0),{function:f.id(2),depth:1,xrefs:{source:'ghidra'}}]},/complete must be a JSON boolean/);
  refused({edges:[{source:f.id(0),target:`fn:${other}:00001000`,kind:'direct',evidence:'x'}]},/another module/);
  refused({edges:[{source:f.id(4),target:f.id(5),kind:'direct',evidence:'x'}]},/touches no visited/);
  refused({edges:[{source:f.id(0),target:f.id(2),kind:'direct',evidence:'x'},{source:f.id(0),target:f.id(2),kind:'direct',evidence:'y'}]},/repeats an edge/);
  refused({frontier:[{reason:'guess',from:f.id(0),evidence:'x'}]},/reason is one of/);
  refused({frontier:[{reason:'external',from:f.id(5),evidence:'x'}]},/from must be a visited/);
  refused({recommended:['fn:nope']},/fn:<full module sha256>/);
  refused({frontier:[{reason:['function-limit'],from:f.id(0),evidence:'x'}]},/reason is one of/);
  // A non-root visit is reached from the level above, in the assigned direction.
  refused({visited:[visit(f.id(0),0),visit(f.id(1),0),visit(f.id(2),1)],edges:[{source:f.id(2),target:f.id(0),kind:'direct',evidence:'x'}],frontier:[]},/not reached by an edge/);
  refused({visited:[visit(f.id(0),0),visit(f.id(1),0),visit(f.id(2),2)],edges:[{source:f.id(1),target:f.id(2),kind:'direct',evidence:'x'}],frontier:[]},/not reached by an edge from depth 1/);
  const callers=plan(f,'caller-scout',discoverScope({direction:'callers'})).task;
  assert.throws(()=>f.mutate(()=>f.store.submitDiscovery(callers.id,'caller-scout',callers.fence,
    report(f,callers.id,{visited:[visit(f.id(0),0),visit(f.id(1),0),visit(f.id(2),1)],edges:[{source:f.id(0),target:f.id(2),kind:'direct',evidence:'callee, not caller'}],frontier:[]}),artifact)),/direction callers/);
  assert.equal(f.mutate(()=>f.store.submitDiscovery(callers.id,'caller-scout',callers.fence,
    report(f,callers.id,{visited:[visit(f.id(0),0),visit(f.id(1),0),visit(f.id(2),1)],edges:[{source:f.id(2),target:f.id(0),kind:'direct',evidence:'caller of root'}],frontier:[]}),artifact)).task.status,'submitted');
  assert.throws(()=>f.mutate(()=>f.store.next('demo','x',10,'discover',600,undefined,[f.id(4),f.id(5)],discoverScope({maxFunctions:1}))),/at least the number of roots/);
  // Breadth-first depths are the shortest reported distance; a depth-first walk may take the longer path.
  const shortcut={visited:[visit(f.id(0),0),visit(f.id(1),0),visit(f.id(2),1),visit(f.id(3),2)],frontier:[],
    edges:[{source:f.id(0),target:f.id(2),kind:'direct',evidence:'a'},{source:f.id(2),target:f.id(3),kind:'direct',evidence:'b'},{source:f.id(0),target:f.id(3),kind:'direct',evidence:'c'}]};
  refused(shortcut,/Breadth-first depth of .* is 1 by the reported edges, not 2/);
  // A shorter path through a function the report did not visit still counts: root→X→C makes C depth 2, not 3.
  const wide=plan(f,'wide-scout',discoverScope({maxDepth:3,maxFunctions:5})).task;
  assert.throws(()=>f.mutate(()=>f.store.submitDiscovery(wide.id,'wide-scout',wide.fence,report(f,wide.id,{frontier:[],
    visited:[visit(f.id(0),0),visit(f.id(1),0),visit(f.id(2),1),visit(f.id(3),2),visit(f.id(4),3)],
    edges:[{source:f.id(0),target:f.id(2),kind:'direct',evidence:'a'},{source:f.id(2),target:f.id(3),kind:'direct',evidence:'b'},{source:f.id(3),target:f.id(4),kind:'direct',evidence:'c'},
      {source:f.id(1),target:f.id(5),kind:'direct',evidence:'d'},{source:f.id(5),target:f.id(4),kind:'direct',evidence:'e'}]}),artifact)),/is 2 by the reported edges, not 3/);
  const deep=plan(f,'deep-scout',discoverScope({strategy:'depth'})).task;
  assert.equal(f.mutate(()=>f.store.submitDiscovery(deep.id,'deep-scout',deep.fence,report(f,deep.id,shortcut),artifact)).task.status,'submitted');
  refused({frontier:[{reason:'depth-limit',from:f.id(0),function:f.id(4),evidence:'x'}]},/only from depth 2/);
  refused({frontier:[{reason:'function-limit',from:f.id(2),function:f.id(5),evidence:'x'}],visited:[visit(f.id(0),0),visit(f.id(1),0),visit(f.id(2),1)],
    edges:[{source:f.id(0),target:f.id(2),kind:'direct',evidence:'x'}]},/only with 4 visited/);
  refused({frontier:[{reason:'external',from:f.id(1),evidence:'import thunk'}]},/single-line string/);
  assert.throws(()=>f.mutate(()=>f.store.submitDiscovery(task.id,'scout',task.fence,report(f,task.id),{...artifact,size:2*1024*1024+1})),/at most 2097152 bytes/);
  assert.throws(()=>discoverScope({strategy:'random'}),/breadth or depth/);
  assert.throws(()=>discoverScope({maxFunctions:501}),/1\.\.500/);
  assert.throws(()=>f.mutate(()=>f.store.next('demo','x',10,'discover',600,undefined,undefined,discoverScope({}))),/explicit root/);
  assert.throws(()=>f.mutate(()=>f.store.next('demo','x',10,'reconstruct',600,undefined,undefined,discoverScope({}))),/only to --kind discover/);
});

test('discover through the CLI: help, materialized report, export, backup and restore',async t=>{
  const f=await createCliFixture(t,{applicationId:'insight-cli',profiles:[{name:'default',permissions:['ReadOnly','Update']},{name:'restored',permissions:['ReadOnly','Update']}]});
  const app=f.createApplication(runtime=>createInsightCli({runtime,backend:()=>{throw Error('No native tools');}}));
  const help=await f.run(app,['work','next','--help']);assert.match(help.stdout,/--max-depth/);assert.match(help.stdout,/discover/);
  const input=join(f.root,'input.bin');await writeFile(input,'Offline fixture');
  const target=await f.json(app,['targets','add',input]) as any,sha=target.binarySha256,fn=(rva:number)=>functionIdentity(sha,rva);
  await f.json(app,['work','create','--project','demo','--target',target.target,'--name','Demo','--request-id','create']);
  const inventory=join(f.root,'inventory.json');
  await writeFile(inventory,JSON.stringify({schema:1,kind:'function-definitions',binarySha256:sha,functions:[{rva:'0x1000',name:'root'},{rva:'0x1010',name:'callee'}]}));
  await f.json(app,['work','import','--project','demo','--file',inventory,'--request-id','import']);
  const mixed=await f.run(app,['work','next','--project','demo','--worker','w','--max-depth','3','--request-id','mixed','--json']);
  assert.notEqual(mixed.exitCode,0);assert.match(mixed.stderr,/only to --kind discover/);
  const next=await f.json(app,['work','next','--project','demo','--worker','scout','--kind','discover','--functions',fn(0x1000),
    '--strategy','depth','--direction','both','--max-depth','1','--max-functions','10','--request-id','next']) as any;
  assert.deepEqual(next.result.task.discover,{strategy:'depth',direction:'both',maxDepth:1,maxFunctions:10});
  const directory=join(f.root,'discover');
  const handoff=await f.json(app,['work','handoff','--lease',next.result.lease,'--materialize',directory]) as any;
  const skeleton=JSON.parse(await readFile(handoff.materialized.manifest,'utf8'));
  assert.equal(skeleton.task,next.result.task.id);assert.deepEqual(skeleton.visited.map((v:any)=>[v.function,v.depth]),[[fn(0x1000),0]]);
  await writeFile(handoff.materialized.manifest,JSON.stringify({...skeleton,model:{source:'pinned graph inventory',revision:'R2'},
    visited:[{function:fn(0x1000),depth:0,xrefs:{source:'inventory',complete:true}},{function:fn(0x1010),depth:1,xrefs:{source:'inventory',complete:true}}],
    edges:[{source:fn(0x1000),target:fn(0x1010),kind:'direct',evidence:'inventory edge'}],frontier:[],summary:'One callee.'}));
  const submit=['work','submit','--lease',next.result.lease,'--file',handoff.materialized.manifest,'--request-id','submit'];
  const submitted=await f.json(app,submit) as any;assert.equal(submitted.result.task.status,'submitted');
  assert.deepEqual(await f.json(app,submit),submitted,'A lost reply is retrieved by its request ID');
  const report=submitted.result.task.result.report;
  assert.ok((await f.json(app,['work','evidence','--sha256',report.sha256,'--size',String(report.size)]) as any).path);
  const exported=join(f.root,'export.jsonl');await f.json(app,['work','export','--project','demo','--output',exported]);
  const lines=(await readFile(exported,'utf8')).trim().split('\n').map(line=>JSON.parse(line));
  assert.ok(lines.some(l=>l.record==='task'&&l.value.kind==='discover'&&l.value.result.report.sha256===report.sha256));
  const backup=join(f.root,'backup');await f.json(app,['work','backup','--output',backup]);
  const manifest=JSON.parse(await readFile(join(backup,'manifest.json'),'utf8'));
  assert.ok(manifest.artifacts.some((a:any)=>a.sha256===report.sha256),'The report payload travels with the backup');
  assert.ok((await readdir(backup)).includes('manifest.json'));
  const restored=await f.json(app,['work','restore','--profile','restored','--directory',backup,'--request-id','restore']) as any;
  assert.equal(restored.cleanup.state,'confirmed');
  const brief=await f.json(app,['work','brief','--project','demo','--profile','restored']) as any;
  assert.ok(brief.tasks.some((task:any)=>task.kind==='discover'&&task.result.report.sha256===report.sha256));
});
