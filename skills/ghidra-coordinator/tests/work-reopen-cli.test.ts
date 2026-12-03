import test from 'node:test';
import assert from 'node:assert/strict';
import {createCliFixture} from '@eyeauras/cli-factory/testing';
import {writeFile,readFile} from 'node:fs/promises';
import {join} from 'node:path';
import {createInsightCli} from '../src/cli.js';

test('reopen-review CLI replays its receipt and materializes the prior review with the new reason',async t=>{
  const f=await createCliFixture(t,{applicationId:'insight-cli',profiles:[{name:'default',permissions:['ReadOnly','Update']}]});
  const app=f.createApplication(runtime=>createInsightCli({runtime,backend:()=>{throw Error('No native tools');}}));
  const input=join(f.root,'input.bin');await writeFile(input,'Offline fixture');
  const target=await f.json(app,['targets','add',input]) as any;
  await f.json(app,['work','create','--project','demo','--target',target.target,'--name','Reopening','--request-id','create']);
  const inv=join(f.root,'inventory.json');await writeFile(inv,JSON.stringify({schema:1,kind:'function-definitions',binarySha256:target.binarySha256,functions:[{rva:'0x1000',name:'fixture'}]}));
  await f.json(app,['work','import','--project','demo','--file',inv,'--request-id','import']);
  const author=await f.json(app,['work','next','--project','demo','--worker','author','--request-id','author-next']) as any;
  const work=join(f.root,'author'),material=await f.json(app,['work','handoff','--lease',author.result.lease,'--materialize',work]) as any;
  const submission=JSON.parse(await readFile(material.materialized.manifest,'utf8')),row=submission.functions[0];
  await writeFile(join(work,row.source),'// Synthetic reconstruction\n');
  await writeFile(join(work,row.contract),JSON.stringify({signature:'void f()',abi:'synthetic',inputs:'none',outputs:'none',memoryEffects:'none',errors:'none',threading:'single',nondeterminism:'none',recheck:'offline',unknowns:[],dependencies:[],observations:[],inferences:[],rejectedIdeas:[]}));
  await f.json(app,['work','submit','--lease',author.result.lease,'--file',material.materialized.manifest,'--request-id','submit']);
  const review=await f.json(app,['work','next','--project','demo','--kind','review','--worker','reviewer','--request-id','review-next']) as any;
  const folder=join(f.root,'review'),hand=await f.json(app,['work','handoff','--lease',review.result.lease,'--materialize',folder]) as any;
  const manifest=JSON.parse(await readFile(hand.materialized.manifest,'utf8'));manifest.functions[0].approved=true;
  await writeFile(join(folder,manifest.functions[0].note),'Original synthetic approval');await writeFile(hand.materialized.manifest,JSON.stringify(manifest));
  await f.json(app,['work','review','--lease',review.result.lease,'--file',hand.materialized.manifest,'--request-id','approve']);
  const before=await f.json(app,['work','functions','--project','demo']) as any,fn=before.items[0];
  const args=['work','reopen-review','--project','demo','--function',fn.id,'--source-sha256',fn.source.sha256,
    '--expect-version',String(fn.version),'--epoch',author.result.task.epoch,'--reason','New native unwind evidence','--request-id','reopen'];
  const opened=await f.json(app,args) as any,replayed=await f.json(app,args) as any;
  assert.deepEqual(opened.result,replayed.result);assert.equal(opened.result.reviewState,'stale');
  const next=await f.json(app,['work','next','--project','demo','--kind','review','--worker','other-reviewer','--request-id','review-again']) as any;
  const again=join(f.root,'again');await f.json(app,['work','handoff','--lease',next.result.lease,'--materialize',again]);
  const reason=JSON.parse(await readFile(join(again,'00001000','rework-reason.json'),'utf8'));
  assert.equal(reason.review.approved,true);assert.equal(reason.reviewRequired.reason,'New native unwind evidence');
  assert.equal(await readFile(join(again,'00001000','previous-review.md'),'utf8'),'Original synthetic approval');
});
