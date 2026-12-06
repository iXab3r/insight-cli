import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdir,writeFile,readFile} from 'node:fs/promises';
import {join} from 'node:path';
import {cliFixture} from './ledger-fixture.js';

const passport={signature:'void f()',abi:'x64',inputs:'none',outputs:'none',memoryEffects:'none',errors:'none',threading:'any',
  nondeterminism:'none',recheck:'offline',unknowns:['callee semantics'],dependencies:[],observations:[],inferences:[],rejectedIdeas:[]};

test('materialized handoff gives a reviewer a 4-command path; errors name fields; reviewState and noWork IDs are explicit',async t=>{
  const {f,app,target}=await cliFixture(t,24420);
  await f.json(app,['work','create','--plan','demo','--target',target.target,'--name','Demo']);
  const inventory=join(f.root,'inventory.json');
  await writeFile(inventory,JSON.stringify({schema:1,kind:'function-definitions',binarySha256:target.binarySha256,functions:[{rva:'0x1000',name:'one'},{rva:'0x1010',name:'two'}]}));
  await f.json(app,['work','import','--plan','demo','--file',inventory]);
  // Author: next, materialize, write files named by the manifest, submit.
  const next=await f.json(app,['work','next','--plan','demo','--worker','author','--count','2']) as any;
  // An existing empty directory is accepted (#185).
  const work=join(f.root,'author');await mkdir(work);
  const authored=await f.json(app,['work','handoff','--lease',next.result.lease,'--materialize',work]) as any;
  const submission=JSON.parse(await readFile(authored.materialized.manifest,'utf8'));
  assert.equal(submission.functions.length,2);assert.match(authored.materialized.next,/work submit --lease/);
  // Each passport arrives with every required field, so its shape is known before the first submit.
  assert.deepEqual(Object.keys(JSON.parse(await readFile(join(work,submission.functions[0].contract),'utf8'))).sort(),Object.keys(passport).sort());
  for(const row of submission.functions){
    await writeFile(join(work,row.source),'// reconstruction\n');
    await writeFile(join(work,row.contract),JSON.stringify({...passport,inputs:['array is not text']}));
  }
  const bad=await f.run(app,['work','submit','--lease',next.result.lease,'--file',authored.materialized.manifest,'--json']);
  assert.notEqual(bad.exitCode,0);assert.match(bad.stdout+bad.stderr,/functions\[0\]\.contract\.inputs/);
  for(const row of submission.functions)await writeFile(join(work,row.contract),JSON.stringify(passport));
  await f.json(app,['work','submit','--lease',next.result.lease,'--file',authored.materialized.manifest]);
  // Reviewer happy path: next, handoff --materialize, edit notes/decisions, review.
  const review=await f.json(app,['work','next','--plan','demo','--worker','reviewer','--kind','review','--count','2']) as any;
  const folder=join(f.root,'reviewer');
  const materialized=await f.json(app,['work','handoff','--lease',review.result.lease,'--materialize',folder]) as any;
  const manifest=JSON.parse(await readFile(materialized.materialized.manifest,'utf8'));
  assert.equal(manifest.functions[0].approved,null);assert.equal(await readFile(join(folder,manifest.functions[0].source),'utf8'),'// reconstruction\n');
  assert.deepEqual(JSON.parse(await readFile(join(folder,manifest.functions[0].contract),'utf8')).unknowns,['callee semantics']);
  manifest.functions.forEach((row:any,i:number)=>{row.approved=i===0;});
  for(const row of manifest.functions)await writeFile(join(folder,row.note),'decision\n');
  await writeFile(materialized.materialized.manifest,JSON.stringify(manifest));
  const reviewed=['work','review','--lease',review.result.lease,'--file',materialized.materialized.manifest];
  const accepted=await f.json(app,reviewed) as any;
  // An identical repeat returns the stored outcome; a changed decision on the finished lease is refused.
  assert.deepEqual((await f.json(app,reviewed) as any).result,accepted.result);
  await writeFile(join(folder,manifest.functions[0].note),'changed decision\n');
  const changed=await f.run(app,[...reviewed,'--json']);assert.notEqual(changed.exitCode,0);
  const rows=(await f.json(app,['work','functions','--plan','demo']) as any).items;
  assert.deepEqual(rows.map((row:any)=>[row.stage,row.reviewState]),[['partial','approved'],['partial','rejected']]);
  const brief=await f.json(app,['work','brief','--plan','demo']) as any;assert.equal(brief.functions[0].reviewState,'approved');
  const none=await f.run(app,['work','next','--plan','demo','--worker','other','--kind','review','--json']);
  assert.notEqual(none.exitCode,0);assert.match(none.stdout+none.stderr,new RegExp(rows[1].id.replace(/[:]/g,'.')));
  await assert.rejects(f.json(app,['work','handoff','--lease',review.result.lease,'--materialize',folder]));
});
