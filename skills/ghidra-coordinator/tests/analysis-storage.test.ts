import test from 'node:test';
import assert from 'node:assert/strict';
import {createCliFixture} from '@eyeauras/cli-factory/testing';
import {command,type CommandContext} from '@eyeauras/cli-factory';
import {HubStore} from '../src/hub/store.js';
import {hubDataRoot,spawnDetachedHub} from '../src/hub/client.js';
import {Hub} from '../src/hub/server.js';
import {readHubSettings,writeHubSettings} from '../src/hub/settings.js';
import {mkdir,utimes,readFile,writeFile,lstat,realpath,rm,symlink,rename} from 'node:fs/promises';
import {join} from 'node:path';
import {AnalysisStorage,analysisDirectory} from '../src/analysis-storage.js';
import {cacheBase} from '../src/analysis-default.js';
import {createInsightCli} from '../src/cli.js';
import {Workspace} from '../src/workspace.js';
import type {NativeInputs} from '../src/native-inputs.js';
import {runtimeSelection} from '../src/runtime-selection.js';
import {atomicWrite} from '../src/tool-runtime/store.js';
import {runTool} from '../src/tool-runtime/run.js';

async function setup(t:Parameters<typeof createCliFixture>[0],checkpoint?:(phase:string)=>Promise<void>){
  const f=await createCliFixture(t,{applicationId:'insight-cli',profiles:[{name:'default',permissions:['ReadOnly','Update','Destructive']},{name:'other',permissions:['ReadOnly','Update']}]});
  const c={appArguments:f.appArguments,profile:await f.profileStore.get(),signal:new AbortController().signal,cwd:f.root,environment:{},fetch:globalThis.fetch} as unknown as CommandContext;
  const storage=new AnalysisStorage(f.profileStore,async()=>{},checkpoint),source=f.appArguments.AppDataDirectory;
  await mkdir(join(source,'workspace','native database'),{recursive:true});
  await writeFile(join(source,'workspace','native database','program.db'),'native database bytes');
  await mkdir(join(source,'runtime','checks'),{recursive:true});await writeFile(join(source,'runtime','checks','candidate'),'retained validation');
  const base=join(f.root,'new volume Ω'),destination=join(base,'insight-cli','default');
  return {f,c,storage,source,base,destination};
}

test('completed migration profile drift fails resume and explicit repair preserves newer data and other settings',async t=>{
  const {f,c,storage,source,base,destination}=await setup(t);
  await storage.migrate(c,base,false,false,true);
  await writeFile(join(destination,'workspace','newer-work'),'preserve later research');
  await f.profileStore.set('default',{analysisDirectory:undefined,nativeHosts:7});
  const stale={...c,profile:await f.profileStore.get()};
  await assert.rejects(storage.resume(stale),e=>(e as {code:string}).code==='storage.configuration');
  assert.equal((await f.profileStore.get()).values.analysisDirectory,undefined);
  const result=await storage.resume(stale,true) as {availability:string};
  assert.equal(result.availability,'available');
  assert.equal((await f.profileStore.get()).values.analysisDirectory,destination);
  assert.equal((await f.profileStore.get()).values.nativeHosts,7);
  assert.equal((await f.profileStore.get('other')).values.analysisDirectory,undefined);
  assert.equal(await readFile(join(destination,'workspace','newer-work'),'utf8'),'preserve later research');
  const j=JSON.parse(await readFile(join(source,'storage/migration.json'),'utf8'));
  assert.equal(await readFile(join(source,'.storage-retained',j.id,'workspace/native database/program.db'),'utf8'),'native database bytes');
  assert.equal((await storage.resume({...c,profile:await f.profileStore.get()},true) as {availability:string}).availability,'available');
});

for(const damage of ['alias','marker','foreign-profile','destination'] as const)test('profile repair refuses '+damage+' without discarding either copy',async t=>{
  const {f,c,storage,source,base,destination}=await setup(t);await storage.migrate(c,base);
  await f.profileStore.set('default',{analysisDirectory:undefined});
  if(damage==='alias'){
    await rm(join(source,'workspace'));await mkdir(join(source,'workspace'));await writeFile(join(source,'workspace','conflict'),'keep conflict');
  }else if(damage==='marker')await atomicWrite(join(destination,'.insight-analysis.json'),{schema:1,id:'foreign',binding:'foreign',profile:'other'});
  else if(damage==='foreign-profile')await f.profileStore.set('default',{analysisDirectory:join(f.root,'different-profile')});
  else {await rename(destination,destination+'-retained');await mkdir(destination);}
  const before=(await f.profileStore.get()).values.analysisDirectory;
  await assert.rejects(storage.resume({...c,profile:await f.profileStore.get()},true));
  assert.equal((await f.profileStore.get()).values.analysisDirectory,before);
  const retained=damage==='destination'?destination+'-retained':destination;
  assert.equal(await readFile(join(retained,'workspace/native database/program.db'),'utf8'),'native database bytes');
  if(damage==='alias')assert.equal(await readFile(join(source,'workspace','conflict'),'utf8'),'keep conflict');
});

test('public resume reports profile drift as failure and repair remains permission gated',async t=>{
  const {f,c,storage,base}=await setup(t);await storage.migrate(c,base,false,false,true);await f.profileStore.set('default',{analysisDirectory:undefined});
  const app=f.createApplication(runtime=>createInsightCli({runtime}));
  const result=await f.run(app,['storage','resume','--json']);assert.notEqual(result.exitCode,0);assert.match(result.stderr,/repair-profile/);
  const repaired=await f.json(app,['storage','resume','--repair-profile']) as {availability:string};assert.equal(repaired.availability,'available');
  await f.profileStore.set('default',{analysisDirectory:undefined});
  await f.profileStore.setPermissions('default',['ReadOnly']);
  const denied=await f.run(app,['storage','resume','--repair-profile','--json']);assert.notEqual(denied.exitCode,0);assert.match(denied.stderr,/permission/i);
  assert.equal((await f.profileStore.get()).values.analysisDirectory,undefined);
});

test('explicit repair supports cleaned migrations and refuses pending transactions without changing profile',async t=>{
  const a=await setup(t);await a.storage.migrate(a.c,a.base,false,false,true);
  await a.storage.cleanup({...a.c,profile:await a.f.profileStore.get()});
  await a.f.profileStore.set('default',{analysisDirectory:null});
  assert.equal((await a.storage.resume({...a.c,profile:await a.f.profileStore.get()},true) as {availability:string}).availability,'available');
  const b=await setup(t,async phase=>{if(phase==='reserved')throw Error('interrupted');});
  await assert.rejects(b.storage.migrate(b.c,b.base),/interrupted/);
  await assert.rejects(b.storage.resume(b.c,true),e=>(e as {code:string}).code==='storage.repair');
  assert.equal((await b.f.profileStore.get()).values.analysisDirectory,undefined);
});
test('public configuration preserves Factory profile isolation, old defaults and exact artifact readback',async t=>{
  const f=await createCliFixture(t,{applicationId:'insight-cli',profiles:[{name:'default',permissions:['ReadOnly','Update']},{name:'other',permissions:['ReadOnly']}]});
  const app=f.createApplication(runtime=>createInsightCli({runtime})),base=join(f.root,'storage Ω');
  assert.equal((await f.json(app,['storage','show']) as {directory:string}).directory,f.appArguments.AppDataDirectory);
  assert.equal(cacheBase({appArguments:f.appArguments} as unknown as CommandContext),f.appArguments.RoamingAppDataDirectory);
  const denied=await f.run(app,['--profile','other','storage','configure','--directory',base,'--json']);assert.notEqual(denied.exitCode,0);assert.match(denied.stderr,/permission/i);
  const configured=await f.json(app,['storage','configure','--directory',base]) as {state:string};assert.equal(configured.state,'committed');
  const profile=await f.profileStore.get();assert.equal(profile.values.analysisDirectory,join(base,'insight-cli','default'));
  assert.equal((await f.profileStore.get('other')).values.analysisDirectory,undefined);
  const input=join(f.root,'finding');await writeFile(input,'exact finding');
  const saved=await f.json(app,['artifacts','save',input]) as {path:string};assert.ok(saved.path.startsWith(join(base,'insight-cli','default','materials')));assert.equal(await readFile(saved.path,'utf8'),'exact finding');
  assert.equal(await realpath(join(f.appArguments.AppDataDirectory,'materials')),join(base,'insight-cli','default','materials'));
  // Binaries downloaded from the hub are cached on the same storage base, not in the installation directory.
  assert.equal(cacheBase({appArguments:f.appArguments} as unknown as CommandContext),join(base,'insight-cli'));
});
test('dry-run makes no migration; paths, nesting and existing destination are rejected before copying',async t=>{
  const {c,storage,source,base,destination}=await setup(t);
  const plan=await storage.migrate(c,base,true) as {state:string;bytes:number};assert.equal(plan.state,'preflight');assert.ok(plan.bytes>0);
  await assert.rejects(lstat(destination));await assert.rejects(lstat(join(source,'storage/migration.json')));
  await assert.rejects(storage.migrate(c,'relative',true),/absolute/);
  await assert.rejects(storage.migrate(c,source,true),/non-nested/);
  await mkdir(destination,{recursive:true});await writeFile(join(destination,'foreign'),'foreign data');
  await assert.rejects(storage.migrate(c,base,true),/empty/);assert.equal(await readFile(join(destination,'foreign'),'utf8'),'foreign data');
});
for(const phase of ['reserved','copied','source-retained','aliases-installed','profile-switched'])test('durable migration resumes after interruption at '+phase,async t=>{
  let stopped=false;const {f,c,storage,source,base,destination}=await setup(t,async at=>{if(at===phase&&!stopped){stopped=true;throw Error('disposable interruption');}});
  await assert.rejects(storage.migrate(c,base),/disposable interruption/);
  const app=f.createApplication(runtime=>createInsightCli({runtime}));
  assert.notEqual((await f.run(app,['targets','list','--json'])).exitCode,0,'Ordinary commands freeze during partial copy/activation');
  const resumed=await storage.resume({...c,profile:await f.profileStore.get()});assert.equal((resumed as {state:string}).state,'committed');
  assert.equal(await readFile(join(destination,'workspace/native database/program.db'),'utf8'),'native database bytes');
  assert.equal(await realpath(join(source,'workspace')),join(destination,'workspace'));
  const j=JSON.parse(await readFile(join(source,'storage/migration.json'),'utf8'));
  assert.equal(await readFile(join(source,'.storage-retained',j.id,'workspace/native database/program.db'),'utf8'),'native database bytes');
  assert.equal((await f.json(app,['storage','show']) as {availability:string}).availability,'available');
});
test('copy failure retains source and unknown intents; rollback never replays scripts/publications',async t=>{
  let once=true;const {f,c,storage,source,base}=await setup(t,async at=>{if(at==='copied'&&once){once=false;throw Error('partial-copy failure');}});
  const original=await readFile(join(source,'workspace/native database/program.db'));
  await assert.rejects(storage.migrate(c,base),/partial-copy/);assert.equal((await f.profileStore.get()).values.analysisDirectory,undefined);
  await storage.rollback(c);assert.deepEqual(await readFile(join(source,'workspace/native database/program.db')),original);
  assert.equal((await lstat(join(source,'workspace'))).isDirectory(),true);
});
test('rollback during interrupted activation restores original paths; cleanup is resumable and idempotent',async t=>{
  const first=await setup(t,async stage=>{if(stage==='profile-switched')throw Error('interrupted');});
  await assert.rejects(first.storage.migrate(first.c,first.base),/interrupted/);
  await first.storage.rollback({...first.c,profile:await first.f.profileStore.get()});
  assert.equal((await first.f.profileStore.get()).values.analysisDirectory,null);assert.equal((await lstat(join(first.source,'workspace'))).isDirectory(),true);
  let once=true;const second=await setup(t,async at=>{if(at==='cleanup-reserved'&&once){once=false;throw Error('cleanup interrupted');}});
  await second.storage.migrate(second.c,second.base);const selected={...second.c,profile:await second.f.profileStore.get()};
  await assert.rejects(second.storage.cleanup(selected),/cleanup interrupted/);assert.equal((await second.storage.resume(selected) as {state:string}).state,'cleaned');
  assert.equal((await second.storage.cleanup(selected) as {state:string}).state,'cleaned');
  assert.equal(await readFile(join(second.source,'workspace/native database/program.db'),'utf8'),'native database bytes');
});
test('resume never recreates a destination volume that is no longer mounted',async t=>{
  const {c,storage,base,destination}=await setup(t,async phase=>{if(phase==='reserved')throw Error('interrupted');});
  await mkdir(base);await assert.rejects(storage.migrate(c,base),/interrupted/);
  await rename(base,base+'-original');
  await assert.rejects(storage.resume(c),/volume|directory/);await assert.rejects(lstat(destination));
  await storage.rollback(c);
});
test('resume copies current source bytes and a committed migration cannot reactivate stale copies',async t=>{
  const {c,f,storage,source,base,destination}=await setup(t,async phase=>{if(phase==='reserved')throw Error('interrupted');});
  await assert.rejects(storage.migrate(c,base),/interrupted/);
  await writeFile(join(source,'workspace/native database/program.db'),'new source bytes');
  assert.equal((await storage.resume(c) as {rollback:unknown}).rollback,null);
  await assert.rejects(storage.rollback({...c,profile:await f.profileStore.get()}),/stale Ghidra checkouts/);
  assert.equal((await f.profileStore.get()).values.analysisDirectory,destination);
  assert.equal(await readFile(join(source,'workspace/native database/program.db'),'utf8'),'new source bytes');
});
test('the normal native launch gate accepts configured runtime storage without weakening child containment',async t=>{
  const {f,c,storage,source,base,destination}=await setup(t);await storage.migrate(c,base);
  const result=await runTool(c,{tool:'fixture',role:'storage-test',executable:process.execPath,arguments:['-e','process.stdout.write("owned native readback")'],timeoutMs:10000});
  assert.equal(result.stdout,'owned native readback');
  assert.equal(await readFile(join(destination,'runtime/runs',result.process,'stdout.log'),'utf8'),'owned native readback');
  const {processStatus}=await import('../src/tool-runtime/supervisor.js');
  const receipt=await processStatus(source,result.process);assert.equal(receipt.state,'exited');
  assert.equal(receipt.root,join(source,'runtime/runs',result.process),'Physical IO must preserve the logical ownership contract');
});
test('a missing retained source prevents rollback and cleanup intent permanently disables rollback',async t=>{
  const first=await setup(t,async stage=>{if(stage==='aliases-installed')throw Error('interrupted');});
  await assert.rejects(first.storage.migrate(first.c,first.base),/interrupted/);
  const j=JSON.parse(await readFile(join(first.source,'storage/migration.json'),'utf8'));
  await rm(join(first.source,'.storage-retained',j.id,'workspace'),{recursive:true});
  await assert.rejects(first.storage.rollback({...first.c,profile:await first.f.profileStore.get()}),/Retained source is missing/);
  const second=await setup(t,async phase=>{if(phase==='cleanup-reserved')throw Error('interrupted cleanup');});
  await second.storage.migrate(second.c,second.base);const selected={...second.c,profile:await second.f.profileStore.get()};
  await assert.rejects(second.storage.cleanup(selected),/interrupted/);await assert.rejects(second.storage.rollback(selected),/cleanup has begun/);
  await second.storage.resume(selected);assert.equal(await readFile(join(second.source,'workspace/native database/program.db'),'utf8'),'native database bytes');
});
test('active/unverified processes and escaping symlinks prevent migration without changing profile',async t=>{
  const {f,c,storage,source,base}=await setup(t);
  // A launch whose PID is not yet recorded, by a live owner, is an active process.
  const id='0b4c1c2e-6f0a-4f4e-9d6b-2a8c5f3e7d10',receipt=join(f.appArguments.AppDataDirectory,'runtime/processes',id+'.json');
  await atomicWrite(receipt,{schema:1,id,tool:'fixture',role:'starting',installation:'fixture',state:'starting',executable:process.execPath,root:join(f.appArguments.AppDataDirectory,'runtime/runs',id),ownerPid:process.pid,gated:false,createdAt:new Date().toISOString()});
  await assert.rejects(storage.migrate(c,base,true),/owned tool processes/);
  assert.equal((await f.profileStore.get()).values.analysisDirectory,undefined);
  await rm(receipt);
  await symlink(f.root,join(source,'workspace/escape'),'junction');await assert.rejects(storage.migrate(c,base,true),/escapes/);
});

test('resume reclaims its own incomplete file and preserves the source',async t=>{
  const {c,storage,source,base,destination}=await setup(t,async phase=>{if(phase==='copied')throw Error('interrupted');});
  await assert.rejects(storage.migrate(c,base),/interrupted/);
  const j=JSON.parse(await readFile(join(source,'storage/migration.json'),'utf8')),partial=join(destination,'workspace/native database/program.db.insight-copy-'+j.id);
  await mkdir(join(destination,'workspace/native database'),{recursive:true});await writeFile(partial,'incomplete disposable bytes');
  const replacement=new AnalysisStorage(undefined,async()=>{});await replacement.resume(c);
  await assert.rejects(lstat(partial));assert.equal(await readFile(join(destination,'workspace/native database/program.db'),'utf8'),'native database bytes');
});

async function emptySetup(t:Parameters<typeof createCliFixture>[0],checkpoint?:(phase:string)=>Promise<void>){
  const f=await createCliFixture(t,{applicationId:'insight-cli',profiles:[{name:'default',permissions:['ReadOnly','Update']},{name:'other',permissions:['ReadOnly','Update']}]});
  const c={appArguments:f.appArguments,profile:await f.profileStore.get(),signal:new AbortController().signal,cwd:f.root,environment:{},fetch:globalThis.fetch} as unknown as CommandContext;
  const storage=new AnalysisStorage(f.profileStore,async()=>{},checkpoint),base=join(f.root,'external volume Ω');await mkdir(base);
  const app=f.createApplication(runtime=>createInsightCli({runtime,native:()=>{throw Error('Storage must never request native authentication');}}));
  return {f,c,storage,base,app};
}
test('migration establishes an installation default inherited by newly created profiles after owner restart',async t=>{
  const {f,c,storage,base}=await setup(t);await storage.migrate(c,base);
  const app=f.createApplication(runtime=>createInsightCli({runtime}));
  await f.json(app,['profile','create','fresh']);await f.json(app,['--profile','fresh','permissions','grant','Update']);
  const show=await f.json(app,['--profile','fresh','storage','show']) as {directory:string;defaultBaseDirectory:string};
  const destination=join(base,'insight-cli','fresh');assert.equal(show.directory,destination);assert.equal(show.defaultBaseDirectory,base);
  assert.equal((await f.profileStore.get('fresh')).values.analysisDirectory,undefined,'Passive show does not initialize data');await assert.rejects(lstat(destination));
  const input=join(f.root,'fresh finding');await writeFile(input,'new profile finding');
  const saved=await f.json(app,['--profile','fresh','artifacts','save',input]) as {path:string};
  assert.ok(saved.path.startsWith(join(destination,'materials')));assert.equal(await readFile(saved.path,'utf8'),'new profile finding');
  assert.equal((await f.profileStore.get('fresh')).values.analysisDirectory,destination);
  const imported=await f.json(app,['--profile','fresh','targets','add',input]) as {target:string};assert.ok(imported.target);
  const reopened=f.createApplication(runtime=>createInsightCli({runtime}));
  assert.ok(JSON.stringify(await f.json(reopened,['--profile','fresh','targets','list'])).includes(imported.target));
  assert.equal(await readFile(join(base,'insight-cli','default','workspace/native database/program.db'),'utf8'),'native database bytes');
});
test('changing the default preserves initialized profiles and isolates subsequent profiles',async t=>{
  const {f,app,storage,c,base}=await emptySetup(t);await storage.setDefault(c,base);
  const input=join(f.root,'input');await writeFile(input,'isolated');
  const first=await f.json(app,['artifacts','save',input]) as {path:string};
  const second=join(f.root,'second disk');await mkdir(second);await storage.setDefault(c,second);
  const again=await f.json(app,['artifacts','save',input]) as {path:string};assert.ok(again.path.startsWith(join(base,'insight-cli','default','materials')));assert.equal(await readFile(first.path,'utf8'),'isolated');
  const other=await f.json(app,['--profile','other','artifacts','save',input]) as {path:string};
  assert.ok(other.path.startsWith(join(second,'insight-cli','other','materials')));assert.notEqual(other.path,first.path);
  assert.equal((await f.profileStore.get()).values.analysisDirectory,join(base,'insight-cli','default'));
});
for(const replacement of [false,true])test('missing or replaced shared storage blocks new writes without fallback: '+replacement,async t=>{
  const {f,app,storage,c,base}=await emptySetup(t);await storage.setDefault(c,base);await rename(base,base+'-original');if(replacement)await mkdir(base);
  const shown=await f.json(app,['storage','show']) as {availability:string};assert.equal(shown.availability,'storage.unavailable');
  const result=await f.run(app,['targets','list','--json']);assert.notEqual(result.exitCode,0);assert.match(result.stderr,/missing or changed/);
  assert.equal((await f.profileStore.get()).values.analysisDirectory,undefined);
  for(const tree of ['workspace','materials','temp','runtime'])await assert.rejects(lstat(join(c.appArguments.AppDataDirectory,tree)));
  await assert.rejects(lstat(join(base,'insight-cli')));
});
test('legacy AppData content and explicit AppData overrides remain readable after setting a default',async t=>{
  const {f,c,storage,source,base}=await setup(t);await mkdir(base);await storage.setDefault(c,base);
  const app=f.createApplication(runtime=>createInsightCli({runtime}));
  assert.equal((await f.json(app,['storage','show']) as {directory:string}).directory,source);
  await f.json(app,['targets','list']);assert.equal((await f.profileStore.get()).values.analysisDirectory,undefined);
  assert.equal(await readFile(join(source,'workspace/native database/program.db'),'utf8'),'native database bytes');
  await f.profileStore.set('other',{analysisDirectory:null});
  const other=await f.json(app,['--profile','other','storage','show']) as {directory:string};assert.ok(!other.directory.startsWith(base));
  await f.json(app,['--profile','other','targets','list']);assert.equal((await f.profileStore.get('other')).values.analysisDirectory,null);
});
test('profile-only migration and dry-run leave the shared default unchanged',async t=>{
  const {f,c,storage,base}=await setup(t),app=f.createApplication(runtime=>createInsightCli({runtime}));
  const plan=await f.json(app,['storage','migrate','--directory',base,'--dry-run']) as {setsInstallationDefault:boolean};assert.equal(plan.setsInstallationDefault,true);
  await assert.rejects(lstat(join(c.appArguments.RoamingAppDataDirectory,'.analysis-storage-default.json')));
  await f.json(app,['storage','migrate','--directory',base,'--profile-only']);
  await assert.rejects(lstat(join(c.appArguments.RoamingAppDataDirectory,'.analysis-storage-default.json')));
  assert.equal((await f.json(app,['--profile','other','storage','show']) as {defaultBaseDirectory:unknown}).defaultBaseDirectory,null);
});
test('a later default selection wins over an interrupted older migration',async t=>{
  const {c,storage,base,f}=await setup(t,async phase=>{if(phase==='reserved')throw Error('interrupted');});
  await assert.rejects(storage.migrate(c,base),/interrupted/);
  const newer=join(f.root,'newer disk');await mkdir(newer);await new AnalysisStorage(f.profileStore,async()=>{}).setDefault(c,newer);
  const resumed=await new AnalysisStorage(f.profileStore,async()=>{}).resume(c) as {installationDefault:string};assert.equal(resumed.installationDefault,'superseded');
  assert.equal((await storage.show({...c,profile:await f.profileStore.get()})).defaultBaseDirectory,newer);
});
for(const phase of ['reserved','aliases-installed','profile-switched'])test('interrupted empty-profile initialization resumes on the next ordinary command: '+phase,async t=>{
  let once=true;const {f,c,storage,base,app}=await emptySetup(t,async at=>{if(at===phase&&once){once=false;throw Error('disposable init interruption');}});
  await storage.setDefault(c,base);
  const entry=storage.wrap(command('probe','Disposable storage read',async()=>({ok:true})));
  await assert.rejects(async()=>entry.run!({args:{},options:{}},c),/disposable init interruption/);
  await f.json(app,['targets','list']);
  assert.equal((await f.profileStore.get()).values.analysisDirectory,join(base,'insight-cli','default'));
  const j=JSON.parse(await readFile(join(c.appArguments.AppDataDirectory,'storage/migration.json'),'utf8'));assert.equal(j.state,'cleaned');assert.equal(j.bytes,0);
});
test('a disk removed after automatic reservation is never recreated during recovery',async t=>{
  const {f,c,storage,base,app}=await emptySetup(t,async phase=>{if(phase==='reserved')throw Error('interrupted');});await storage.setDefault(c,base);
  const entry=storage.wrap(command('probe','Disposable storage read',async()=>({ok:true})));
  await assert.rejects(async()=>entry.run!({args:{},options:{}},c),/interrupted/);await rename(base,base+'-original');await mkdir(base);
  assert.notEqual((await f.run(app,['targets','list','--json'])).exitCode,0);await assert.rejects(lstat(join(base,'insight-cli')));
  await assert.rejects(lstat(join(c.appArguments.AppDataDirectory,'workspace')));
});
test('fresh initialization refuses foreign destination data and a storage root owned by another installation',async t=>{
  const {f,c,storage,base,app}=await emptySetup(t);await storage.setDefault(c,base);
  const destination=join(base,'insight-cli','default');await mkdir(destination,{recursive:true});await writeFile(join(destination,'foreign'),'preserve foreign bytes');
  assert.notEqual((await f.run(app,['targets','list','--json'])).exitCode,0);assert.equal(await readFile(join(destination,'foreign'),'utf8'),'preserve foreign bytes');
  const second=await emptySetup(t),foreign={...second.c,appArguments:{...second.c.appArguments,AppName:'another-cli'}} as CommandContext;
  await assert.rejects(second.storage.setDefault(foreign,base),/another application/);
});
test('an active command keeps its selected default while another profile changes the installation setting',async t=>{
  const {f,c,storage,base}=await emptySetup(t);await storage.setDefault(c,base);
  let ready!:()=>void,release!:()=>void;const started=new Promise<void>(r=>ready=r),pending=new Promise<void>(r=>release=r);
  const entry=storage.wrap(command('probe','Disposable storage read',async(_i,current)=>{const before=analysisDirectory(current);ready();await pending;return {before,after:analysisDirectory(current)};}));
  const result=entry.run!({args:{},options:{}},c);await started;
  const newer=join(f.root,'newer disk');await mkdir(newer);await storage.setDefault(c,newer);release();
  const value=await result as {before:string;after:string};assert.equal(value.before,join(base,'insight-cli','default'));assert.equal(value.after,value.before);
});

for(const laterSelection of [false,true])test('lost default-selection acknowledgement is idempotent and respects later intent: '+laterSelection,async t=>{
  const {f,c,storage,base}=await setup(t,async phase=>{if(phase==='default-selected')throw Error('lost default reply');});
  await assert.rejects(storage.migrate(c,base),/lost default reply/);
  const recovery=new AnalysisStorage(f.profileStore,async()=>{}),newer=join(f.root,'newer disk');
  if(laterSelection){await mkdir(newer);await recovery.setDefault(c,newer);}
  await recovery.resume(c);
  assert.equal((await recovery.show({...c,profile:await f.profileStore.get()})).defaultBaseDirectory,laterSelection?newer:base);
  assert.equal(await readFile(join(base,'insight-cli','default','workspace/native database/program.db'),'utf8'),'native database bytes');
});
test('lost default acknowledgement cannot adopt a replacement base on resume',async t=>{
  const {f,c,storage,base}=await setup(t,async phase=>{if(phase==='default-selected')throw Error('lost default reply');});
  const roaming=c.appArguments.RoamingAppDataDirectory;
  await writeHubSettings(roaming,{...await readHubSettings(roaming),dataRoot:join(f.root,'separate hub')});
  await assert.rejects(storage.migrate(c,base),/lost default reply/);await rename(base,base+'-original');await mkdir(base);
  const newer=join(f.root,'newer disk');await mkdir(newer);const recovery=new AnalysisStorage(f.profileStore,async()=>{});await recovery.setDefault(c,newer);
  await assert.rejects(recovery.resume(c),/replaced|volume|directory/);await assert.rejects(lstat(join(base,'insight-cli')));
});

test('migration accounts for saved VT, pooled and legacy copies and preserves lease age',async t=>{
  const {c,storage,source,base,destination}=await setup(t);
  const old=new Date(Date.now()-7*86400000);
  for(const tree of ['contexts/s/t','copies/t/id','version-tracking/s/t/vt_0']) {
    await mkdir(join(source,tree),{recursive:true});await writeFile(join(source,tree,'data'),'unpublished');
  }
  const record=join('contexts','s','t.json');
  await writeFile(join(source,record),JSON.stringify({copy:'copies/t/id'}));await utimes(join(source,record),old,old);
  assert.equal(((await storage.show(c,true)).usage as {files:number}).files,6);
  await storage.migrate(c,base);
  const copy=JSON.parse(await readFile(join(destination,record),'utf8')).copy;
  for(const path of [copy,'contexts/s/t','version-tracking/s/t/vt_0'])
    assert.equal(await readFile(join(destination,path,'data'),'utf8'),'unpublished');
  assert.ok(Math.abs((await lstat(join(destination,record))).mtimeMs-old.getTime())<2);
});

test('older four-tree journal resumes, repairs and rolls back without moving later data',async t=>{
  const {c,f,storage,source,base,destination}=await setup(t,async stage=>{if(stage==='reserved')throw Error('interrupted');});
  await assert.rejects(storage.migrate(c,base,false,false,true),/interrupted/);
  const path=join(source,'storage/migration.json'),j=JSON.parse(await readFile(path,'utf8'));
  j.trees=['workspace','materials','temp','runtime'];await atomicWrite(path,j);
  await mkdir(join(source,'copies'));await writeFile(join(source,'copies','data'),'old');
  await storage.resume(c);
  await mkdir(join(destination,'copies'));await writeFile(join(destination,'copies','data'),'new');
  await f.profileStore.set('default',{analysisDirectory:undefined});
  await storage.resume({...c,profile:await f.profileStore.get()},true);
  const selected={...c,profile:await f.profileStore.get()};
  assert.deepEqual((await storage.show(selected)).migration?.unmigrated,[{source:join(source,'copies'),destination:join(destination,'copies')}]);
  await storage.rollback(selected);
  assert.equal(await readFile(join(source,'copies/data'),'utf8'),'old');
  assert.equal(await readFile(join(destination,'copies/data'),'utf8'),'new');
});

for(const mode of ['migrate','profile-only','default','resume'])test(mode+' preserves an implicit local hub across restart',async t=>{
  const {c,storage,base}=await setup(t,async stage=>{if(mode==='resume'&&stage==='reserved')throw Error('interrupted');});
  const roaming=c.appArguments.RoamingAppDataDirectory;
  const root=async()=>hubDataRoot(c,await readHubSettings(roaming));
  const before=await root();await mkdir(before,{recursive:true});
  const hub=new HubStore(before),id=hub.hubId;
  hub.insertProject(HubStore.newProject('fixture'));hub.close();
  if(mode==='default'){await mkdir(base);await storage.setDefault(c,base);}
  else if(mode==='resume'){await assert.rejects(storage.migrate(c,base),/interrupted/);await storage.resume(c);}
  else await storage.migrate(c,base,false,false,mode==='profile-only');
  assert.equal(await root(),before);
  assert.equal((await readHubSettings(roaming)).dataRoot,mode==='profile-only'?undefined:before);
  const after=new HubStore(await root());
  try{assert.equal(after.hubId,id);assert.equal(after.projects()[0]?.name,'fixture');}finally{after.close();}
});

test('remote hub administration does not need the installation default volume',async t=>{
  const {f,c,storage,base}=await setup(t),roaming=c.appArguments.RoamingAppDataDirectory;
  await mkdir(base);await storage.setDefault(c,base);
  await f.profileStore.set('default',{analysisDirectory:null});
  await rename(base,base+'-away');
  const hub=await Hub.start({dataRoot:join(f.root,'remote'),listen:'127.0.0.1',port:23228,log:()=>{},autostartRegistered:async()=>false});
  try{
    hub.store.insertProject(HubStore.newProject('remote-project'));
    await writeHubSettings(roaming,{...await readHubSettings(roaming),hub:'remote',remote:'127.0.0.1:23228'});
    const app=f.createApplication(runtime=>createInsightCli({runtime}));
    const result=await f.json(app,['hub','projects','list']) as {items:{project:string}[]};
    assert.deepEqual(result.items.map(p=>p.project),['remote-project']);
  }finally{await hub.shutdown();}
});

test('changing default requires the previous volume when it may contain an implicit local hub',async t=>{
  const {f,c,storage,base}=await setup(t),roaming=c.appArguments.RoamingAppDataDirectory;
  const root=async()=>hubDataRoot(c,await readHubSettings(roaming));
  await mkdir(base);await storage.setDefault(c,base);
  const before=await root();await mkdir(before,{recursive:true});
  const db=new HubStore(before),id=db.hubId;
  db.insertProject(HubStore.newProject('fixture'));db.close();
  const next=join(f.root,'second volume');await mkdir(next);
  await rename(base,base+'-away');
  await assert.rejects(root(),/missing or changed/);
  await assert.rejects(storage.setDefault(c,next),/missing or changed/);
  await mkdir(base);
  await assert.rejects(root(),/missing or changed/);
  await assert.rejects(storage.setDefault(c,next),/missing or changed/);
  await assert.rejects(storage.setDefault(c,base),/missing or changed/);
  await rm(base,{recursive:true});await rename(base+'-away',base);
  assert.equal(await root(),before);
  await storage.setDefault(c,next);
  const saved=await readHubSettings(roaming);
  assert.equal(saved.dataRoot,before);
  assert.equal(saved.requireExistingDatabase,true);
  const start=()=>Hub.start({...saved,dataRoot:hubDataRoot(c,saved),port:0,log:()=>{},autostartRegistered:async()=>false});
  await rename(base,base+'-away');
  assert.throws(()=>spawnDetachedHub(['--data-root',before],before,saved.requireExistingDatabase),/original volume/);
  await assert.rejects(start(),/original volume/);
  await assert.rejects(lstat(base),{code:'ENOENT'});
  await mkdir(before,{recursive:true});
  await assert.rejects(start(),/original volume/);
  await rm(base,{recursive:true});await rename(base+'-away',base);
  const after=await start();
  try{assert.equal(after.store.hubId,id);assert.equal(after.store.projects()[0]?.name,'fixture');}finally{await after.shutdown();}
});

test('a default leaves a new installation, explicit hub and remote settings alone',async t=>{
  const {c,storage,base,f}=await setup(t),roaming=c.appArguments.RoamingAppDataDirectory;
  const local=await readHubSettings(roaming);
  const implicit=hubDataRoot(c,local);
  for(const [index,settings] of [local,{...local,dataRoot:f.root},{...local,hub:'remote' as const,remote:'localhost:13100'}].entries()){
    const root=join(base,String(index));await mkdir(root,{recursive:true});
    await writeHubSettings(roaming,settings);
    await storage.setDefault(c,root);assert.deepEqual(await readHubSettings(roaming),settings);
  }
  assert.notEqual(hubDataRoot(c,local),implicit);
});

test('configure recognizes a profile containing only pooled copies',async t=>{
  const {c,source,storage,base}=await setup(t);
  for(const name of ['workspace','runtime'])await rm(join(source,name),{recursive:true});
  await mkdir(join(source,'copies'));await writeFile(join(source,'copies','data'),'unpublished');
  await assert.rejects(storage.migrate(c,base,false,true),/already has analysis data/);
  await mkdir(base,{recursive:true});await storage.setDefault(c,base);
  assert.equal(analysisDirectory(c),source);
});
