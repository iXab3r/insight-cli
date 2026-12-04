// Hub administration through the command tree (#161): legacy dry run, GC and checkouts, storage move.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {mkdir,mkdtemp,readFile,readdir,rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {createCli} from '@eyeauras/cli-factory';
import {createCliFixture} from '@eyeauras/cli-factory/testing';
import {hubCommands} from '../src/hub/index.js';
import {hubPaths,hubSettingsPath} from '../src/core/layout.js';
import {Hub} from '../src/hub/server.js';
import {exists} from '../src/hub/repository.js';
import {writeLegacyProfile} from './hub-legacy-fixture.js';

test('hub import-legacy --dry-run, gc, checkouts and storage move through the command tree',async t=>{
  const temp=await mkdtemp(join(tmpdir(),'insight-hub-admin-cli-'));t.after(()=>rm(temp,{recursive:true,force:true}));
  const analysis=join(temp,'legacy analysis');
  const f=await createCliFixture(t,{applicationId:'insight-cli',profiles:[{name:'default',permissions:['ReadOnly','Update']},{name:'legacy',permissions:['ReadOnly','Update'],values:{analysisDirectory:analysis}}]});
  const app=f.createApplication(runtime=>createCli({name:'insight-cli',applicationId:'insight-cli',description:'hub admin test',runtime,permissions:{categories:[]},commands:[hubCommands()]}));
  const roaming=f.appArguments.RoamingAppDataDirectory,dataRoot=join(f.root,'hub data'),moved=join(f.root,'moved hub');

  const content='MZ',sha256=createHash('sha256').update(content).digest('hex'),target='t_'+'b'.repeat(32);
  const legacy=await writeLegacyProfile(analysis,{profile:'legacy',repository:'insight_'+'c'.repeat(32),port:24130,targets:[{id:target,name:'a.exe',sha256,size:2,content}],contexts:[]});
  await mkdir(legacy.repository,{recursive:true});
  const dry=await f.json(app,['hub','import-legacy','--dry-run','--profile','legacy']) as {dryRun:boolean;project:{name:string;id:string};targets:{id:string}[]};
  assert.deepEqual([dry.dryRun,dry.project.name,dry.project.id,dry.targets.map(x=>x.id)],[true,'legacy','c'.repeat(32),[target]]);

  await f.json(app,['hub','config','set','--port','24131','--data-root',dataRoot]);
  const hub=await Hub.start({dataRoot,listen:'127.0.0.1',port:24131,log:()=>{},autostartRegistered:async()=>false});
  try{
    assert.deepEqual(await f.json(app,['hub','gc','--dry-run']),{dryRun:true,items:[],versions:[],blobs:[],skipped:[]});
    assert.deepEqual(await f.json(app,['hub','checkouts','list']),{checkouts:[]});
    const missing=await f.run(app,['hub','checkouts','release','--project','nope','--target',target,'--checkout','1','--json']);
    assert.notEqual(missing.exitCode,0);assert.match(missing.stdout+missing.stderr,/does not exist/);
    // A running hub keeps its data root locked; the move stops it first (this one runs in-process, so stop it here).
    await hub.shutdown();
  }finally{await hub.shutdown();}

  const result=await f.json(app,['hub','storage','move','--to',moved]) as {moved:boolean;restarted:boolean;sourceDeleted:boolean;files:number};
  assert.deepEqual([result.moved,result.restarted,result.sourceDeleted],[true,false,true]);
  assert.equal(JSON.parse(await readFile(hubSettingsPath(roaming),'utf8')).dataRoot,moved);
  assert.equal(await exists(dataRoot),false);
  assert.ok((await readdir(moved)).includes('hub.db'));assert.equal(await exists(hubPaths(moved).lock),false);
  assert.deepEqual(await f.json(app,['hub','storage','move','--to',moved]),{moved:false,dataRoot:moved},'repeating the move converges');
});
