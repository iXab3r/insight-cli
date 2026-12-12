import test from 'node:test';
import assert from 'node:assert/strict';
import {join} from 'node:path';
import {mkdir,mkdtemp,writeFile,readFile,rm,stat} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {createCliFixture} from '@eyeauras/cli-factory/testing';
import {type Snapshot} from '../src/work/model.js';
import {Hub} from '../src/hub/server.js';
import {createInsightCli} from '../src/cli.js';
import {HttpHubClient} from '../src/hub/client.js';
import {FakeGhidra,cliFixture,sha} from './ledger-fixture.js';

test('work is permission gated before input I/O and the hub',async t=>{
  const {f,app}=await cliFixture(t,24410,[{name:'default'}]);
  assert.equal((await f.run(app,['work','--help'])).exitCode,0);
  const denied=await f.run(app,['work','import','--plan','demo','--file','missing.json','--json']);
  assert.notEqual(denied.exitCode,0);assert.match(denied.stderr,/permission/i);
  await assert.rejects(stat(join(f.appArguments.AppDataDirectory,'workspace')));
});

test('CLI and Factory RPC share hub state, retain immutable source on the hub and render a passive view',async t=>{
  const {f,app,target}=await cliFixture(t,24411,[{name:'default',permissions:['ReadOnly','Update']},{name:'other'}]);
  const create=['work','create','--plan','demo','--target',target.target,'--name','Fixture'];
  const context=await f.json(app,['work','context']) as any;
  assert.equal(context.profile,'default');assert.ok(context.cliVersion);assert.equal(context.project,null);
  assert.equal(context.hubProject.name,'default');assert.equal(context.client,'tester.HOST');
  const first=await f.json(app,create) as any,again=await f.json(app,create) as any;assert.deepEqual(first.result,again.result,'create is idempotent by content');
  assert.equal(first.dashboard.state,'deferred');
  const renamed=await f.run(app,['work','create','--plan','demo','--target',target.target,'--name','Other','--json']);
  assert.notEqual(renamed.exitCode,0);assert.match(renamed.stderr,/work\.conflict/);
  const bound=await f.json(app,['work','context','--plan','demo']) as any;
  assert.equal(bound.project.binarySha256,target.binarySha256);assert.ok(bound.project.epoch);
  const inventory=join(f.root,'inventory.json');await writeFile(inventory,JSON.stringify({schema:1,kind:'function-definitions',binarySha256:target.binarySha256,reportedTotal:2,functions:[{rva:'0x1000',name:'fixture_a'},{rva:'0x1010',name:'fixture_b'}]}));
  await f.json(app,['work','import','--plan','demo','--file','inventory.json']);
  const brief=await f.json(app,['work','brief','--plan','demo']) as Snapshot;
  assert.equal(brief.trackedFunctions,2);assert.equal(brief.accepted1to1,0);assert.equal(brief.project.inventory.complete,false);
  const [rpc]=await f.rpc(app,[['work','brief','--plan','demo']]) as any[];assert.equal(rpc.result.project.revision,brief.project.revision);
  const planned=await f.json(app,['work','plan','--plan','demo','--expect-revision',String(brief.project.revision),'--count','1']) as any;
  const task=planned.result.task;
  const claimed=await f.json(app,['work','claim','--task',task.id,'--worker','author']) as any;
  const handoff=await f.json(app,['work','handoff','--task',task.id]) as any;assert.equal(handoff.task.worker,'author');assert.equal(handoff.functions.length,1);
  const source=join(f.root,'fixture.cpp'),contract=join(f.root,'contract.json'),submission=join(f.root,'submission.json');
  await writeFile(source,'// Synthetic fixture\nint fixture() { return 7; }\n');
  await writeFile(contract,JSON.stringify({signature:'int fixture()',abi:'fixture',inputs:'none',outputs:'int 7',memoryEffects:'none',errors:'none',threading:'fixture',nondeterminism:'none',recheck:'Run fixture test',unknowns:['Native behavior not reconstructed'],dependencies:[],observations:Array(200).fill('X'.repeat(2200)),inferences:Array(200).fill('Y'.repeat(2200)),rejectedIdeas:Array(200).fill('Z'.repeat(2200))}));
  await writeFile(submission,JSON.stringify({functions:[{id:handoff.functions[0].id,source:'fixture.cpp',contract:'contract.json'}]}));
  await f.json(app,['work','submit','--task',task.id,'--worker','author','--fence',String(claimed.result.task.fence),'--file','submission.json']);
  const after=await f.json(app,['work','brief','--plan','demo']) as Snapshot;assert.equal(after.counts.partial,1);
  const artifact=after.functions[0]!.source!;await writeFile(source,'changed after upload');
  const retained=await f.json(app,['work','evidence','--sha256',artifact.sha256,'--size',String(artifact.size)]) as {path:string};
  assert.match(await readFile(retained.path,'utf8'),/return 7/);
  // A cached attachment answers with its own size; another expected size is refused (#212).
  const wrong=await f.run(app,['work','evidence','--sha256',artifact.sha256,'--size',String(artifact.size+1),'--json']);
  assert.notEqual(wrong.exitCode,0);assert.match(wrong.stderr,new RegExp(`work\\.invalid.*has ${artifact.size} bytes, not ${artifact.size+1}`));
  assert.match(await readFile(retained.path,'utf8'),/return 7/,'the retained file is unchanged');
  const page=await f.json(app,['work','functions','--plan','demo','--limit','1']) as any;assert.equal(page.items.length,1);assert.equal(page.nextAfterRva,4096);
  assert.equal((await f.json(app,['work','functions','--plan','demo','--after-rva','0x1000']) as any).items.length,1);
  const view=await f.json(app,['work','dashboard','--plan','demo','--output','view.html']) as {path:string;revision:number};
  assert.equal(view.revision,after.project.revision);assert.match(await readFile(view.path,'utf8'),/READ ONLY/);
  assert.notEqual((await f.run(app,['work','dashboard','--plan','demo','--output','view.html','--json'])).exitCode,0);
  const exported=await f.json(app,['work','export','--plan','demo','--output','checkpoint.jsonl']) as any;
  const rows=(await readFile(exported.path,'utf8')).trim().split('\n').map(line=>JSON.parse(line));
  assert.equal(rows.at(-1).record,'end');assert.equal(rows.filter(r=>r.record==='function').length,2);
  assert.notEqual((await f.run(app,['work','certify','--json'])).exitCode,0);
  // Another profile names another hub project, so it sees another ledger.
  assert.deepEqual((await f.json(app,['work','list','--profile','other']) as any).items,[]);
  await f.profileStore.setPermissions('default',['ReadOnly']);
  assert.notEqual((await f.run(app,['work','cancel','--task',task.id,'--expect-revision',String(after.project.revision),'--reason','fixture','--json'])).exitCode,0);
  assert.equal((await f.json(app,['work','brief','--plan','demo']) as Snapshot).accepted1to1,0);
});

test('a fresh hub without a Ghidra runtime: work reads need no hub project, work create says to install the runtime',async t=>{
  const dataRoot=await mkdtemp(join(tmpdir(),'insight-work-fresh-hub-'));
  // The real Ghidra Server child: without a runtime it refuses before starting anything.
  const hub=await Hub.start({dataRoot,listen:'127.0.0.1',port:24412,version:'1.0.0-test',log:()=>{},autostartRegistered:async()=>false});
  t.after(async()=>{await hub.shutdown();await rm(dataRoot,{recursive:true,force:true});});
  const f=await createCliFixture(t,{applicationId:'insight-cli',profiles:[{name:'default',permissions:['ReadOnly','Update']}]});
  const roaming=f.appArguments.RoamingAppDataDirectory;await mkdir(roaming,{recursive:true});
  await writeFile(join(roaming,'hub.json'),JSON.stringify({schema:1,hub:'remote',remote:'127.0.0.1:24412',listen:'127.0.0.1',port:13100}));
  const app=f.createApplication(runtime=>createInsightCli({runtime,native:()=>{throw Error('No native tools');}}));
  const context=await f.json(app,['work','context']) as any;
  assert.equal(context.profile,'default');assert.equal(context.project,null);assert.deepEqual(context.hubProject,{id:null,name:'default'});
  assert.deepEqual((await f.json(app,['work','list']) as any).items,[]);
  for(const args of [['work','context','--plan','demo'],['work','brief','--plan','demo']]){
    const missing=await f.run(app,[...args,'--json']);assert.notEqual(missing.exitCode,0);assert.match(missing.stderr,/work\.notFound/);assert.match(missing.stderr,/does not exist yet/);
  }
  const content='Synthetic blob, not a binary.',digest=sha(content),file=join(f.root,'blob.txt');await writeFile(file,content);
  const evidence=await f.run(app,['work','evidence','--sha256',digest,'--size',String(content.length),'--json']);
  assert.notEqual(evidence.exitCode,0);assert.match(evidence.stderr,/hub\.not_found.*is not on the hub/,'a missing blob is reported, not a missing runtime');
  const create=await f.run(app,['work','create','--plan','demo','--target','t_'+'0'.repeat(32),'--name','Demo','--json']);
  assert.notEqual(create.exitCode,0);
  assert.match(create.stderr,/hub\.runtime_?[mM]issing/);assert.match(create.stderr,/insight-cli ghidra install/);assert.doesNotMatch(create.stderr,/mismatch/i);
  assert.deepEqual(await hub.store.projects(),[],'no hub project and no repository were created');
  assert.equal(hub.ghidra.running,false);
});

test('work commands connect once and look the hub project up once; a hub that went away is connected again',async t=>{
  const dataRoot=await mkdtemp(join(tmpdir(),'insight-work-reconnect-'));
  const start=()=>Hub.start({dataRoot,listen:'127.0.0.1',port:24414,version:'1.0.0-test',log:()=>{},autostartRegistered:async()=>false,
    runtime:{java:'/jdk/bin/java',ghidraHome:'/ghidra',fingerprint:'fp-1'},ghidraChild:o=>new FakeGhidra(o)});
  let hub=await start(),connects=0;
  t.after(async()=>{await hub.shutdown();await rm(dataRoot,{recursive:true,force:true});});
  const f=await createCliFixture(t,{applicationId:'insight-cli',profiles:[{name:'default',permissions:['ReadOnly','Update']}]});
  // The seam stands for connectHub: it starts the hub when nothing answers, like an on-demand local hub.
  const app=f.createApplication(runtime=>createInsightCli({runtime,native:()=>{throw Error('No native tools');},
    hub:async()=>{connects++;const client=new HttpHubClient('http://127.0.0.1:24414');if(!await client.status().catch(()=>undefined))hub=await start();return client;}}));
  const projects=hub.store.projects.bind(hub.store);let lookups=0;
  hub.store.projects=()=>{lookups++;return projects();};
  assert.deepEqual((await f.json(app,['work','list']) as any).items,[]);
  assert.deepEqual((await f.json(app,['work','list']) as any).items,[],'an absent hub project is looked up again');
  const content='Synthetic target.',file=join(f.root,'target.bin');await writeFile(file,content);
  const client=new HttpHubClient('http://127.0.0.1:24414');await client.putBlob(sha(content),file);
  const project=await client.project('default'),{target}=await client.registerTarget(project.id,{sha256:sha(content),name:'target.bin'});
  lookups=0;
  await f.json(app,['work','create','--plan','demo','--target',target.id,'--name','Demo']);
  await f.json(app,['work','brief','--plan','demo']);await f.json(app,['work','context','--plan','demo']);
  assert.deepEqual([connects,lookups],[1,0],'one connection; the hub project found once is kept');
  // The hub idles out: the next command reaches nothing, connects again (which starts the hub) and succeeds.
  await hub.shutdown();
  assert.equal((await f.json(app,['work','brief','--plan','demo']) as Snapshot).accepted1to1,0);
  assert.equal(connects,2);
});
