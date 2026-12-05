import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdir,readFile,rm,writeFile} from 'node:fs/promises';
import {join} from 'node:path';
import {DatabaseSync} from 'node:sqlite';
import {targetId} from '../src/hub/store.js';
import {legacyLedger} from './ledger-legacy-fixture.js';
import {cliFixture,sha} from './ledger-fixture.js';

/** Writes the 0.8.4 profile ledger and its captured input artifacts into the profile workspace. */
async function writeLegacy(workspace:string){
  await mkdir(join(workspace,'artifacts'),{recursive:true});
  for(const content of Object.values(legacyLedger.files))await writeFile(join(workspace,'artifacts',sha(content)+'.bin'),content);
  const path=join(workspace,'work.sqlite'),db=new DatabaseSync(path);
  try{
    db.exec('PRAGMA foreign_keys=OFF');for(const statement of legacyLedger.schema)db.exec(statement);
    for(const [table,rows] of Object.entries(legacyLedger.tables) as [string,Record<string,string|number|null>[]][])
      for(const row of rows)db.prepare(`INSERT INTO ${table}(${Object.keys(row).join(',')}) VALUES(${Object.keys(row).map(()=>'?').join(',')})`).run(...Object.values(row));
    db.exec(`PRAGMA user_version=${legacyLedger.userVersion}`);
  }finally{db.close();}
  return path;
}

test('work import-legacy copies the profile ledger into the hub project with ids and fences; repeats converge; the source is untouched',async t=>{
  const {f,app,h}=await cliFixture(t,24490);
  const target=await h.target('Synthetic legacy ledger fixture binary.');
  assert.equal(target.sha256,legacyLedger.target.binarySha256);
  const source=await writeLegacy(join(f.appArguments.AppDataDirectory,'workspace')),before=sha(await readFile(source));
  // The profile workspace database is never opened (not even writable for a dry run).
  const workspaceDb=join(f.appArguments.AppDataDirectory,'workspace','workspace.sqlite');
  {const db=new DatabaseSync(workspaceDb);db.exec('CREATE TABLE marker(x);');db.close();}
  const workspaceBefore=sha(await readFile(workspaceDb));
  const dry=await f.json(app,['work','import-legacy','--dry-run']) as any;
  assert.equal(dry.state,'import');assert.equal(dry.counts.tasks,3);assert.equal(dry.counts.events,legacyLedger.tables.events.length);
  assert.equal(dry.attachments.present,Object.keys(legacyLedger.files).length);assert.deepEqual(dry.attachments.missing,[]);
  assert.deepEqual((await f.json(app,['work','projects']) as any).projects,[],'a dry run writes nothing');
  assert.equal(sha(await readFile(workspaceDb)),workspaceBefore,'a dry run leaves workspace.sqlite byte-identical');
  assert.equal((await f.json(app,['work','import-legacy']) as any).state,'imported');
  assert.equal((await f.json(app,['work','import-legacy']) as any).state,'unchanged','a repeat of the same data converges');
  assert.equal((await f.json(app,['work','import-legacy','--dry-run']) as any).state,'unchanged');
  assert.equal(sha(await readFile(source)),before,'the profile ledger file is not changed');
  assert.equal(sha(await readFile(workspaceDb)),workspaceBefore,'an import leaves workspace.sqlite byte-identical');

  const brief=await f.json(app,['work','brief','--project','demo']) as any;
  assert.equal(brief.project.target,targetId(h.project.id,target.sha256));assert.equal(brief.project.target,target.id);
  assert.equal(brief.project.epoch,legacyLedger.tables.work_metadata[0]!.value);
  assert.deepEqual([brief.trackedFunctions,brief.counts.reviewed],[3,1]);
  const leased=brief.tasks.find((task:any)=>task.id===legacyLedger.leases.t2.id);
  assert.deepEqual([leased.status,leased.worker,leased.fence],['leased','second',2]);
  const events=(await f.json(app,['work','events','--project','demo','--limit','100']) as any).items;
  assert.deepEqual(events.map((e:any)=>e.seq),legacyLedger.tables.events.map(e=>e.seq));
  assert.ok(events.every((e:any)=>!('request' in e.data)),'request ids are not carried over');
  // Versions name the task that produced them, so timing still pairs the author with the review.
  const timing=await f.json(app,['work','timing','--project','demo']) as any;
  assert.equal(timing.rows.find((r:any)=>r.approved!==null)?.approved,true);
  const reviewed=brief.functions.find((fn:any)=>fn.stage==='reviewed');
  const evidence=await f.json(app,['work','evidence','--sha256',reviewed.source.sha256,'--size',String(reviewed.source.size)]) as any;
  assert.equal(await readFile(evidence.path,'utf8'),legacyLedger.files['legacy_0.cpp']);

  // Work continues on the hub with the imported fences.
  const stale=await f.run(app,['work','heartbeat','--task',leased.id,'--worker','author','--fence','1','--json']);
  assert.match(stale.stderr,/work\.staleFence/);
  await f.json(app,['work','heartbeat','--task',leased.id,'--worker','second','--fence','2']);
  await f.json(app,['work','release','--task',leased.id,'--worker','second','--fence','2']);
  assert.equal((await f.json(app,['work','claim','--task',leased.id,'--worker','third']) as any).result.task.fence,3);
  // The hub ledger now differs from the profile ledger, so another import is refused rather than merged.
  const refused=await f.run(app,['work','import-legacy','--json']);
  assert.notEqual(refused.exitCode,0);assert.match(refused.stderr,/work\.conflict/);
  assert.equal(sha(await readFile(source)),before);
});

test('work import-legacy refuses missing attachments by name unless --allow-missing accepts them',async t=>{
  const {f,app,h}=await cliFixture(t,24493);
  await h.target('Synthetic legacy ledger fixture binary.');
  const workspace=join(f.appArguments.AppDataDirectory,'workspace');await writeLegacy(workspace);
  const [name,content]=Object.entries(legacyLedger.files)[0]!;await rm(join(workspace,'artifacts',sha(content)+'.bin'));
  const dry=await f.json(app,['work','import-legacy','--dry-run']) as any;
  assert.deepEqual(dry.attachments.missing.map((a:any)=>a.sha256),[sha(content)]);
  const refused=await f.run(app,['work','import-legacy','--json']);
  assert.notEqual(refused.exitCode,0);assert.match(refused.stderr,/work\.notFound/);assert.match(refused.stderr,new RegExp(sha(content)));
  assert.deepEqual((await f.json(app,['work','projects']) as any).projects,[],'nothing was imported');
  assert.equal((await f.json(app,['work','import-legacy','--allow-missing']) as any).state,'imported');
  void name;
});
