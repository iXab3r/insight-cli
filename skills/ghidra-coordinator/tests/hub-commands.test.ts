import test from 'node:test';
import assert from 'node:assert/strict';
import {join} from 'node:path';
import {readFile} from 'node:fs/promises';
import {createCli} from '@eyeauras/cli-factory';
import {createCliFixture} from '@eyeauras/cli-factory/testing';
import {hubCommands} from '../src/hub/index.js';
import {hubSettingsPath} from '../src/core/layout.js';
import {Hub} from '../src/hub/server.js';
import {readHubSettings,writeHubSettings} from '../src/hub/settings.js';

test('only selecting another hub directory clears the existing database requirement',async t=>{
  const f=await createCliFixture(t,{applicationId:'insight-cli',profiles:[{name:'default',permissions:['ReadOnly','Update']}]});
  const app=f.createApplication(runtime=>createCli({name:'insight-cli',applicationId:'insight-cli',description:'hub test',runtime,permissions:{categories:[]},commands:[hubCommands()]}));
  const roaming=f.appArguments.RoamingAppDataDirectory,dataRoot=join(f.root,'original');
  await writeHubSettings(roaming,{...await readHubSettings(roaming),port:23227,dataRoot,requireExistingDatabase:true});
  await f.json(app,['hub','config','set','--ghidra-idle-minutes','30']);
  assert.equal((await readHubSettings(roaming)).requireExistingDatabase,true);
  await f.json(app,['hub','config','set','--data-root',join(f.root,'new')]);
  assert.equal((await readHubSettings(roaming)).requireExistingDatabase,undefined);
});

test('hub config set/show, status of a running hub and stop through the command tree',async t=>{
  const f=await createCliFixture(t,{applicationId:'insight-cli',profiles:[{name:'default',permissions:['ReadOnly','Update']}]});
  const app=f.createApplication(runtime=>createCli({name:'insight-cli',applicationId:'insight-cli',description:'hub test',runtime,permissions:{categories:[]},commands:[hubCommands()]}));
  const roaming=f.appArguments.RoamingAppDataDirectory,dataRoot=join(f.root,'hub data');
  const shown=await f.json(app,['hub','config','show']) as {settings:{hub:string;port:number};dataRoot:string};
  assert.deepEqual([shown.settings.hub,shown.settings.port],['local',13100]);
  assert.ok(shown.dataRoot.endsWith('.hub'));
  const set=await f.json(app,['hub','config','set','--port','23220','--data-root',dataRoot]) as {changed:string[];restartRequired:boolean};
  assert.deepEqual(set,{...set,changed:['port','dataRoot']});assert.equal((set as {stopped?:boolean}).stopped,undefined);
  assert.equal(JSON.parse(await readFile(hubSettingsPath(roaming),'utf8')).port,23220);
  const refused=await f.run(app,['hub','config','set','--hub','remote','--json']);
  assert.notEqual(refused.exitCode,0);assert.match(refused.stderr+refused.stdout,/--remote/);
  // A refused runtime switch writes nothing; the Ghidra idle period is a setting.
  const noRuntime=await f.run(app,['hub','config','set','--port','23229','--runtime','profile','--json']);
  assert.notEqual(noRuntime.exitCode,0);assert.equal(JSON.parse(await readFile(hubSettingsPath(roaming),'utf8')).port,23220);
  const idle=await f.json(app,['hub','config','set','--ghidra-idle-minutes','120']) as {changed:string[];settings:{ghidraIdleMinutes:number}};
  assert.deepEqual([idle.changed,idle.settings.ghidraIdleMinutes],[['ghidraIdleMinutes'],120]);
  assert.notEqual((await f.run(app,['hub','config','set','--ghidra-idle-minutes','0','--json'])).exitCode,0);

  const stopped=await f.json(app,['hub','status']) as {running:boolean;mode:string;dataRoot:string};
  assert.deepEqual([stopped.running,stopped.mode,stopped.dataRoot],[false,'local',dataRoot]);

  const hub=await Hub.start({dataRoot,listen:'127.0.0.1',port:23220,log:()=>{},autostartRegistered:async()=>false});
  try{
    const running=await f.json(app,['hub','status']) as {running:boolean;status:{dataRoot:string;pid:number};pendingRestart:boolean};
    assert.deepEqual([running.running,running.status.dataRoot,running.status.pid,running.pendingRestart],[true,dataRoot,process.pid,false]);
    // Moving the running hub stops it; the next command would start it on the new address.
    const moved=await f.json(app,['hub','config','set','--port','23221']) as {changed:string[];stopped:boolean};
    assert.deepEqual([moved.changed,moved.stopped],[['port'],true]);
    await hub.done;
    assert.deepEqual(await f.json(app,['hub','stop','--force']),{stopped:false,running:false});
  }finally{await hub.shutdown();}
});
