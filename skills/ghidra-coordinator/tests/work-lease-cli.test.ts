import test from 'node:test';
import assert from 'node:assert/strict';
import {createCliFixture} from '@eyeauras/cli-factory/testing';
import {writeFile,readFile} from 'node:fs/promises';
import {join} from 'node:path';
import {createInsightCli} from '../src/cli.js';

test('work commands share CLI/RPC state and restore requires the new project epoch',async t=>{
  const f=await createCliFixture(t,{applicationId:'insight-cli',profiles:[{name:'default',permissions:['ReadOnly','Update']},{name:'restored',permissions:['ReadOnly','Update']},{name:'second',permissions:['ReadOnly','Update']},{name:'reader'}]});
  const app=f.createApplication(runtime=>createInsightCli({runtime,backend:()=>{throw Error('No native tools');}}));
  const input=join(f.root,'input.bin');await writeFile(input,'Offline fixture');
  const target=await f.json(app,['targets','add',input]) as any;
  await f.json(app,['work','create','--project','demo','--target',target.target,'--name','Demo','--request-id','create']);
  const path=join(f.root,'inventory.json');await writeFile(path,JSON.stringify({schema:1,kind:'function-definitions',binarySha256:target.binarySha256,functions:[{rva:'0x1000',name:'one'},{rva:'0x1010',name:'two'}]}));
  await f.json(app,['work','import','--project','demo','--file',path,'--request-id','import']);
  const brief=await f.json(app,['work','brief','--project','demo']) as any;
  const first=await f.json(app,['work','plan','--project','demo','--count','1','--expect-revision',String(brief.project.revision),'--request-id','first']) as any;
  const lease=await f.json(app,['work','claim','--task',first.result.task.id,'--worker','a','--request-id','claim']) as any;
  await f.json(app,['work','heartbeat','--task',first.result.task.id,'--worker','a','--fence',String(lease.result.task.fence),'--request-id','renew']);
  await f.json(app,['work','plan','--project','demo','--count','1','--expect-revision',String(first.result.revision),'--request-id','second']);
  const inspected=await f.json(app,['work','brief','--project','demo']) as any,fn=inspected.functions[0];
  const revisedPath=join(f.root,'revision.json');
  await writeFile(revisedPath,JSON.stringify({schema:1,kind:'function-definition-revision',binarySha256:target.binarySha256,
    reason:'New observed shared resource',definition:{...fn.definition,resources:['type:'+target.binarySha256+':layout']}}));
  await f.json(app,['work','revise-definition','--project','demo','--function',fn.id,'--expect-version',String(fn.version),'--file',revisedPath,'--request-id','revise']);
  const history=await f.json(app,['work','history','--project','demo','--function',fn.id]) as any;
  assert.equal(history.items.length,2);
  const output=join(f.root,'backup');
  const backup=await f.json(app,['work','backup','--output',output]) as any;
  assert.equal(backup.accepted1to1,0);
  const denied=await f.run(app,['work','restore','--profile','reader','--directory','does-not-exist','--request-id','denied','--json']);
  assert.notEqual(denied.exitCode,0);assert.match(denied.stderr,/permission/i);
  const restore=['work','restore','--profile','restored','--directory',output,'--request-id','restore'];
  const restored=await f.json(app,restore) as any,again=await f.json(app,restore) as any;
  assert.deepEqual(again.result,restored.result);assert.equal(restored.result.cancelledTasks,1);
  const current=await f.json(app,['work','brief','--project','demo','--profile','restored']) as any;
  assert.equal(current.project.epochRequired,undefined);assert.equal(current.accepted1to1,0);
  const noEpoch=await f.run(app,['work','plan','--profile','restored','--project','demo','--count','1','--expect-revision',String(current.project.revision),'--epoch','wrong-epoch','--request-id','no-epoch','--json']);
  assert.notEqual(noEpoch.exitCode,0);assert.match(noEpoch.stderr,/epoch/i);
  const args=['work','plan','--profile','restored','--project','demo','--count','1','--expect-revision',String(current.project.revision),'--epoch',current.project.epoch,'--request-id','new-plan'];
  const [rpc]=await f.rpc(app,[args]) as any[];
  assert.equal(rpc.result.result.task.epoch,current.project.epoch);
  const historical=await f.json(app,['work','request','--profile','restored','--request-id','first']) as any;
  assert.equal(historical.historical,true);assert.equal(historical.receipt.task.id,first.result.task.id);
  const rejectedHistory=await f.run(app,['work','restore','--profile','restored','--directory',output,'--request-id','first','--json']);
  assert.notEqual(rejectedHistory.exitCode,0);assert.match(rejectedHistory.stderr,/histor/i);
  const exportedPath=join(f.root,'restored.jsonl');
  await f.json(app,['work','export','--profile','restored','--project','demo','--output',exportedPath]);
  const exported=(await readFile(exportedPath,'utf8')).trim().split('\n').map(x=>JSON.parse(x));
  assert.ok(exported.some(x=>x.record==='request'&&x.historical===true&&x.value.callerId==='first'));
  const secondOutput=join(f.root,'second-backup');
  await f.json(app,['work','backup','--profile','restored','--output',secondOutput]);
  const second=await f.json(app,['work','restore','--profile','second','--directory',secondOutput,'--request-id','second-restore']) as any;
  assert.notEqual(second.result.epoch,current.project.epoch);
  const grandparent=await f.json(app,['work','request','--profile','second','--request-id','first']) as any;
  assert.equal(grandparent.receipt.task.id,first.result.task.id);
  const verification=await f.json(app,['work','verify-backup','--profile','reader','--directory',output]) as any;
  assert.equal(verification.manifestSha256,backup.manifestSha256);
  const meta=JSON.parse(await readFile(join(output,'manifest.json'),'utf8'));
  assert.equal(meta.scope.includes('no native sessions'),true);
});

test('a failed fresh-destination historical restore ID remains inspectable through repeated backups',async t=>{
  const profiles=['default','restored','second','third'].map(name=>({name,permissions:['ReadOnly','Update']}));
  const f=await createCliFixture(t,{applicationId:'insight-cli',profiles});
  const app=f.createApplication(runtime=>createInsightCli({runtime,backend:()=>{throw Error('No native tools');}}));
  const input=join(f.root,'input.bin');await writeFile(input,'Offline collision fixture');
  const target=await f.json(app,['targets','add',input]) as any;
  await f.json(app,['work','create','--project','demo','--target',target.target,'--name','Demo','--request-id','create']);
  let backup=join(f.root,'backup-0');await f.json(app,['work','backup','--output',backup]);
  const rejected=await f.run(app,['work','restore','--profile','restored','--directory',backup,'--request-id','create','--json']);
  assert.notEqual(rejected.exitCode,0);assert.match(rejected.stderr,/collid/i);
  for(const [i,profile] of ['restored','second','third'].entries()){
    await f.json(app,['work','restore','--profile',profile,'--directory',backup,'--request-id','fresh-restore-'+i]);
    const history=await f.json(app,['work','request','--profile',profile,'--request-id','create']) as any;
    assert.equal(history.ambiguous,true);assert.equal(history.histories.length,2);
    assert.deepEqual(history.histories.map((x:any)=>x.request.operation).sort(),['work.create','work.restore']);
    assert.ok(history.histories.some((x:any)=>x.request.state==='failed'&&x.receipt===null));
    const exported=join(f.root,'export-'+i+'.jsonl');
    await f.json(app,['work','export','--profile',profile,'--project','demo','--output',exported]);
    const rows=(await readFile(exported,'utf8')).trim().split('\n').map(x=>JSON.parse(x));
    assert.ok(rows.some(x=>x.record==='request'&&x.historical===true&&x.value.operation==='work.create'));
    if(i<2){backup=join(f.root,'backup-'+(i+1));await f.json(app,['work','backup','--profile',profile,'--output',backup]);}
  }
});

test('work next issues a lease token accepted by handoff, heartbeat and release',async t=>{
  const f=await createCliFixture(t,{applicationId:'insight-cli',profiles:[{name:'default',permissions:['ReadOnly','Update']}]});
  const app=f.createApplication(runtime=>createInsightCli({runtime,backend:()=>{throw Error('No native tools');}}));
  const input=join(f.root,'input.bin');await writeFile(input,'Offline fixture');
  const target=await f.json(app,['targets','add',input]) as any;
  await f.json(app,['work','create','--project','demo','--target',target.target,'--name','Next','--request-id','create']);
  const path=join(f.root,'inventory.json');await writeFile(path,JSON.stringify({schema:1,kind:'function-definitions',binarySha256:target.binarySha256,functions:[{rva:'0x1000',name:'one'},{rva:'0x1010',name:'two'}]}));
  await f.json(app,['work','import','--project','demo','--file',path,'--request-id','import']);
  const next=await f.json(app,['work','next','--project','demo','--worker','agent-a','--count','1','--request-id','next-1']) as any;
  const lease=next.result.lease;assert.match(lease,/^wl1\./);assert.equal(next.result.task.status,'leased');
  const handoff=await f.json(app,['work','handoff','--lease',lease]) as any;assert.equal(handoff.task.id,next.result.task.id);
  await f.json(app,['work','heartbeat','--lease',lease,'--request-id','beat-1']);
  const mismatch=await f.run(app,['work','heartbeat','--lease',lease,'--worker','other','--request-id','beat-2','--json']);
  assert.notEqual(mismatch.exitCode,0);assert.match(mismatch.stderr,/disagrees/);
  const missing=await f.run(app,['work','heartbeat','--request-id','beat-3','--json']);
  assert.notEqual(missing.exitCode,0);assert.match(missing.stderr,/--lease/);
  await f.json(app,['work','release','--lease',lease,'--request-id','release-1']);
  const second=await f.json(app,['work','next','--project','demo','--worker','agent-b','--count','1','--request-id','next-2']) as any;
  assert.notEqual(second.result.task.functions[0],next.result.task.functions[0],'released scope stays reserved for its queued task');
});
