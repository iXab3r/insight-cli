import test from 'node:test';
import assert from 'node:assert/strict';
import {createCliFixture} from '@eyeauras/cli-factory/testing';
import {writeFile,readFile} from 'node:fs/promises';
import {join} from 'node:path';
import {createInsightCli} from '../src/cli.js';

const passport={signature:'void f()',abi:'x64',inputs:'none',outputs:'none',memoryEffects:'none',errors:'none',threading:'any',
  nondeterminism:'none',recheck:'offline',unknowns:['[tool] callee semantics'],dependencies:[],observations:[],inferences:[],rejectedIdeas:[]};

test('rework materialize carries the review note and reason; noWork names the released task that keeps the scope',async t=>{
  const f=await createCliFixture(t,{applicationId:'insight-cli',profiles:[{name:'default',permissions:['ReadOnly','Update']}]});
  const app=f.createApplication(runtime=>createInsightCli({runtime,backend:()=>{throw Error('No native tools');}}));
  const input=join(f.root,'input.bin');await writeFile(input,'Offline fixture');
  const target=await f.json(app,['targets','add',input]) as any;
  await f.json(app,['work','create','--project','demo','--target',target.target,'--name','Demo','--request-id','create']);
  const inventory=join(f.root,'inventory.json');
  await writeFile(inventory,JSON.stringify({schema:1,kind:'function-definitions',binarySha256:target.binarySha256,
    functions:[{rva:'0x1000',name:'one'},{rva:'0x1010',name:'two'}]}));
  await f.json(app,['work','import','--project','demo','--file',inventory,'--request-id','import']);
  // A released lease keeps its reservation; another worker is told who holds it and how to proceed.
  const held=await f.json(app,['work','next','--project','demo','--worker','author','--count','2','--request-id','next']) as any;
  await f.json(app,['work','release','--lease',held.result.lease,'--request-id','release']);
  const blocked=await f.run(app,['work','next','--project','demo','--worker','other','--request-id','other-next','--json']);
  assert.notEqual(blocked.exitCode,0);
  // Error code/message go to stderr, structured details to stdout.
  const error=JSON.parse(blocked.stderr).error,details=JSON.parse(blocked.stdout);
  assert.equal(error.code,'work.noWork');assert.match(error.message,/work claim --task/);
  assert.equal(details.reservedBy[0].task,held.result.task.id);assert.equal(details.reservedBy[0].status,'queued');
  // Author reclaims, submits; reviewer rejects with a note.
  const claimed=await f.json(app,['work','claim','--task',held.result.task.id,'--worker','author','--request-id','claim']) as any;
  const work=join(f.root,'author');
  const authored=await f.json(app,['work','handoff','--lease',claimed.result.lease,'--materialize',work]) as any;
  const submission=JSON.parse(await readFile(authored.materialized.manifest,'utf8'));
  for(const row of submission.functions){await writeFile(join(work,row.source),'// v1\n');await writeFile(join(work,row.contract),JSON.stringify(passport));}
  await f.json(app,['work','submit','--lease',claimed.result.lease,'--file',authored.materialized.manifest,'--request-id','submit']);
  const review=await f.json(app,['work','next','--project','demo','--worker','reviewer','--kind','review','--count','2','--request-id','review-next']) as any;
  const folder=join(f.root,'reviewer');
  const materialized=await f.json(app,['work','handoff','--lease',review.result.lease,'--materialize',folder]) as any;
  const manifest=JSON.parse(await readFile(materialized.materialized.manifest,'utf8'));
  manifest.functions.forEach((row:any,i:number)=>{row.approved=i===1;});
  for(const row of manifest.functions)await writeFile(join(folder,row.note),'Rejected: offset 0x18 should be 0x10.\n');
  await writeFile(materialized.materialized.manifest,JSON.stringify(manifest));
  await f.json(app,['work','review','--lease',review.result.lease,'--file',materialized.materialized.manifest,'--request-id','review']);
  // Rework worker sees the reason without work evidence.
  const rework=await f.json(app,['work','next','--project','demo','--worker','fixer','--request-id','rework-next']) as any;
  const redo=join(f.root,'fixer');
  const handed=await f.json(app,['work','handoff','--lease',rework.result.lease,'--materialize',redo]) as any;
  assert.match(handed.materialized.next,/rework-reason\.json/);
  assert.equal(await readFile(join(redo,'00001000','previous-review.md'),'utf8'),'Rejected: offset 0x18 should be 0x10.\n');
  const reason=JSON.parse(await readFile(join(redo,'00001000','rework-reason.json'),'utf8'));
  assert.equal(reason.review.approved,false);assert.equal(reason.review.worker,'reviewer');
  assert.equal(reason.review.note,'00001000/previous-review.md');assert.equal(reason.comparison,null);
});
