import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp,mkdir,writeFile,readFile,readdir,rm,lstat} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {randomUUID} from 'node:crypto';
import {CliError,type CommandContext} from '@eyeauras/cli-factory';
import {createCliFixture} from '@eyeauras/cli-factory/testing';
import {GhidraServer} from '../src/server.js';
import {ownedServerCredentials,credentialSummary} from '../src/server-credentials.js';
import {AnalysisStorage} from '../src/analysis-storage.js';
import {administrationResult} from '../src/administration-results.js';

const fields=['readerSecret','publisherSecret','keySecret','tokenSecret'] as const;
function receipt(instance=`server_${randomUUID()}`,phase='stopped'){
  return {mode:'local',instance,port:28284,identityPort:28287,origin:'ghidra://127.0.0.1:28284',repository:'insight_'+'a'.repeat(32),readerUser:'reader',publisherUser:'publisher',
    readerSecret:instance+'-readerPassword',publisherSecret:instance+'-publisherPassword',keySecret:instance+'-keystorePassword',tokenSecret:instance+'-identityToken',phase};
}
/** A profile secret store double; `failing` makes reads throw like an unreadable DPAPI store. */
function store(initial:Record<string,string>={}){
  const values=new Map(Object.entries(initial)),writes:string[]=[];let failing=false;
  return {values,writes,fail(on:boolean){failing=on;},
    async get(name:string){if(failing)throw new Error('store offline');return values.get(name);},
    async require(name:string){const value=values.get(name);if(!value)throw new Error('missing '+name);return value;},
    async set(name:string,value:string){writes.push(name);values.set(name,value);},
    async delete(name:string){values.delete(name);}};
}
async function ownedServer(t:{after:(f:()=>Promise<void>)=>void},local:ReturnType<typeof receipt>,secrets:ReturnType<typeof store>,values:Record<string,unknown>={}){
  const root=await mkdtemp(join(tmpdir(),'insight-recover-'));t.after(()=>rm(root,{recursive:true,force:true}));
  await mkdir(join(root,'server','data'),{recursive:true});
  await writeFile(join(root,'server','local.json'),JSON.stringify(local));
  await writeFile(join(root,'server','data','users'),'original ghidra users');
  await mkdir(join(root,'server','data','~repository'),{recursive:true});await writeFile(join(root,'server','data','~repository','program.gbf'),'repository bytes');
  await writeFile(join(root,'server','owned-cert.p12'),'original certificate');
  const c={appArguments:{AppDataDirectory:root},profile:{name:'fixture',values},secrets,signal:new AbortController().signal} as unknown as CommandContext;
  const server=new GhidraServer(root,{} as never,c);
  const calls:{label:string;args:string[];environment:Record<string,string>}[]=[];
  return {root,server,calls,stub(behaviour:(label:string,args:string[])=>Promise<Record<string,unknown>>){
    (server as unknown as {run:unknown}).run=async(label:string,_main:string,args:string[],environment:Record<string,string>={})=>{calls.push({label,args,environment});return behaviour(label,args);};
  }};
}
const recover=(server:GhidraServer,parameters:Record<string,unknown>)=>server.recoverCredentials(parameters);

test('credential report lists unresolved receipt fields without reading values aloud or creating secrets',async t=>{
  const root=await mkdtemp(join(tmpdir(),'insight-credentials-'));t.after(()=>rm(root,{recursive:true,force:true}));
  const secrets=store();
  assert.deepEqual(await ownedServerCredentials(root,secrets),{state:'not_started'});
  assert.deepEqual(await ownedServerCredentials(root,secrets,true),{state:'external'});
  const local=receipt();await mkdir(join(root,'server'));await writeFile(join(root,'server','local.json'),JSON.stringify(local));
  const missing=await ownedServerCredentials(root,secrets);
  assert.equal(missing.state,'missing');assert.deepEqual(missing.missing,[...fields]);
  assert.deepEqual(missing.next,['ghidra','server','recover-credentials','--dry-run']);
  secrets.values.set(local.tokenSecret,'t'.repeat(64));
  const partial=await ownedServerCredentials(root,secrets);
  assert.deepEqual(partial.missing,['readerSecret','publisherSecret','keySecret']);assert.deepEqual(partial.resolved,['tokenSecret']);
  assert.ok(!('resolvedNames' in credentialSummary(partial)));
  for(const field of fields)secrets.values.set(local[field],'v'.repeat(64));
  assert.equal((await ownedServerCredentials(root,secrets)).state,'resolved');
  assert.deepEqual(secrets.writes,[]);
  secrets.fail(true);assert.equal((await ownedServerCredentials(root,secrets)).state,'unavailable');secrets.fail(false);
  await writeFile(join(root,'server','local.json'),JSON.stringify({...local,phase:'seeded'}));
  for(const field of fields)secrets.values.delete(local[field]);
  assert.equal((await ownedServerCredentials(root,secrets)).state,'seeded');
  await writeFile(join(root,'server','local.json'),JSON.stringify({...local,readerSecret:'foreign-readerPassword'}));
  assert.equal((await ownedServerCredentials(root,secrets)).state,'unreadable');
  await writeFile(join(root,'server','local.json'),'{not json');
  assert.equal((await ownedServerCredentials(root,secrets)).state,'unreadable');
});

test('recover-credentials dry run reports the plan and changes nothing',async t=>{
  const local=receipt(),secrets=store({[local.tokenSecret]:'kept-token'});
  const {root,server,calls}=await ownedServer(t,local,secrets);
  const plan=await recover(server,{dry_run:true});
  assert.equal(plan.state,'plan');assert.equal(plan.instance,local.instance);
  assert.deepEqual(plan.missing,['readerSecret','publisherSecret','keySecret']);
  assert.deepEqual(plan.next,['ghidra','server','recover-credentials','--instance',local.instance]);
  assert.equal(calls.length,0);assert.deepEqual(secrets.writes,[]);
  assert.equal(await readFile(join(root,'server','data','users'),'utf8'),'original ghidra users');
  await assert.rejects(lstat(join(root,'server','recoveries')));
  assert.doesNotThrow(()=>administrationResult('recover_credentials',{dry_run:true},plan));
});

test('recover-credentials requires the exact instance, a missing secret, an owned server and a stopped process',async t=>{
  const local=receipt(),secrets=store();
  const {server,calls}=await ownedServer(t,local,secrets);
  await assert.rejects(recover(server,{dry_run:false}),/Confirm the exact server instance/);
  await assert.rejects(recover(server,{dry_run:false,instance:`server_${randomUUID()}`}),/Confirm the exact server instance/);
  for(const field of fields)secrets.values.set(local[field],'present');
  await assert.rejects(recover(server,{dry_run:false,instance:local.instance}),/nothing needs recovery/);
  const external=await ownedServer(t,receipt(),store(),{server:'ghidra://example:13100'});
  await assert.rejects(recover(external.server,{dry_run:true}),/operator/);
  const seeded=receipt(undefined,'seeded'),fresh=await ownedServer(t,seeded,store());
  await assert.rejects(recover(fresh.server,{dry_run:false,instance:seeded.instance}),/never initialized/);
  const alive={...receipt(),pid:process.pid},running=await ownedServer(t,alive,store());
  const plan=await recover(running.server,{dry_run:true});assert.equal(plan.serverRunning,true);
  await assert.rejects(recover(running.server,{dry_run:false,instance:alive.instance}),/still alive/);
  assert.equal(calls.length+running.calls.length,0);
});

test('recover-credentials resets users, re-issues the certificate, rotates the token and stores fresh secrets',async t=>{
  const local=receipt(),secrets=store({[local.tokenSecret]:'stale-token'});
  const {root,server,calls,stub}=await ownedServer(t,local,secrets);
  stub(async(label,args)=>{
    if(label==='certificate'){await writeFile(args[0]!,'reissued certificate');return {state:'ready'};}
    assert.equal(label,'recover-credentials');assert.deepEqual(args,[join(root,'server','data'),local.repository,'publisher','reader']);
    await writeFile(join(root,'server','data','users'),'reset ghidra users');return {state:'reset',repository:local.repository,users:['publisher','reader']};
  });
  const result=await recover(server,{dry_run:false,instance:local.instance});
  assert.equal(result.state,'recovered');assert.deepEqual(result.missingBefore,['readerSecret','publisherSecret','keySecret']);
  assert.doesNotThrow(()=>administrationResult('recover_credentials',{instance:local.instance},result));
  for(const field of fields)assert.match(secrets.values.get(local[field])!,/^[a-f0-9]{64}$/);
  assert.notEqual(secrets.values.get(local.tokenSecret),'stale-token');
  // Each helper received exactly the secret now stored under its receipt name.
  assert.equal(calls[0]!.environment.INSIGHT_KEYSTORE_PASSWORD,secrets.values.get(local.keySecret));
  assert.equal(calls[1]!.environment.INSIGHT_PUBLISHER_PASSWORD,secrets.values.get(local.publisherSecret));
  assert.equal(calls[1]!.environment.INSIGHT_READER_PASSWORD,secrets.values.get(local.readerSecret));
  assert.equal(await readFile(join(root,'server','owned-cert.p12'),'utf8'),'reissued certificate');
  assert.equal(await readFile(join(root,'server','data','~repository','program.gbf'),'utf8'),'repository bytes');
  const journal=join(root,'server','recoveries',(await readdir(join(root,'server','recoveries')))[0]!);
  assert.equal(await readFile(join(journal,'users.before'),'utf8'),'original ghidra users');
  assert.equal(await readFile(join(journal,'owned-cert.p12.before'),'utf8'),'original certificate');
  const record=await readFile(join(journal,'recovery.json'),'utf8');assert.equal(JSON.parse(record).state,'completed');
  for(const field of fields)assert.ok(!record.includes(secrets.values.get(local[field])!),'journal never holds a secret value');
  const saved=JSON.parse(await readFile(join(root,'server','local.json'),'utf8'));
  assert.equal(saved.phase,'stopped');assert.equal(saved.instance,local.instance);assert.equal(saved.readerSecret,local.readerSecret);
  assert.equal((await ownedServerCredentials(root,secrets)).state,'resolved');
  assert.deepEqual((await readdir(join(root,'server'))).filter(name=>name.startsWith('owned-cert.p12.recover-')),[]);
});

for(const failure of ['reset','secret-write'] as const)test(`recover-credentials restores users, certificate and previous secrets when ${failure} fails`,async t=>{
  const local=receipt(),secrets=store({[local.tokenSecret]:'kept-token'});
  const {root,server,stub}=await ownedServer(t,local,secrets);
  stub(async(label,args)=>{
    if(label==='certificate'){await writeFile(args[0]!,'staged certificate');return {state:'ready'};}
    await writeFile(join(root,'server','data','users'),'partially reset users');
    if(failure==='reset')throw new CliError('helper failed',{code:'tool.failed'});
    return {state:'reset',repository:local.repository};
  });
  if(failure==='secret-write'){const set=secrets.set.bind(secrets);let count=0;secrets.set=async(name,value)=>{if(++count===3)throw new Error('store full');return set(name,value);};}
  await assert.rejects(recover(server,{dry_run:false,instance:local.instance}));
  assert.equal(await readFile(join(root,'server','data','users'),'utf8'),'original ghidra users');
  assert.equal(await readFile(join(root,'server','owned-cert.p12'),'utf8'),'original certificate');
  assert.equal(secrets.values.get(local.tokenSecret),'kept-token');
  for(const field of ['readerSecret','publisherSecret','keySecret'] as const)assert.equal(secrets.values.has(local[field]),false);
  assert.deepEqual((await readdir(join(root,'server'))).filter(name=>name.startsWith('owned-cert.p12.recover-')),[]);
  const journal=join(root,'server','recoveries',(await readdir(join(root,'server','recoveries')))[0]!);
  assert.equal(JSON.parse(await readFile(join(journal,'recovery.json'),'utf8')).state,'rolled_back');
});

test('recover-credentials leaves the user file alone when the server still holds its lock',async t=>{
  const local=receipt(),secrets=store();
  const {root,server,stub}=await ownedServer(t,local,secrets);
  stub(async(label,args)=>{if(label==='certificate'){await writeFile(args[0]!,'staged');return {state:'ready'};}return {state:'busy'};});
  await assert.rejects(recover(server,{dry_run:false,instance:local.instance}),/holds its lock/);
  assert.equal(await readFile(join(root,'server','data','users'),'utf8'),'original ghidra users');
  assert.equal(secrets.writes.length,0);
});

test('server status of a stopped owned server shows unresolved credentials before first use',async t=>{
  const local=receipt(),secrets=store();
  const {server}=await ownedServer(t,local,secrets);
  const status=await server.administration('status',{});
  assert.equal(status.connected,false);
  assert.equal((status.credentials as {state:string}).state,'missing');
});

async function storageSetup(t:Parameters<typeof createCliFixture>[0],checkpoint?:(phase:string)=>Promise<void>){
  const f=await createCliFixture(t,{applicationId:'insight-cli',profiles:[{name:'default',permissions:['ReadOnly','Update','Destructive']}]});
  const local=receipt(),secrets=store(Object.fromEntries(fields.map(field=>[local[field],'stored-'+field])));
  const c={appArguments:f.appArguments,profile:await f.profileStore.get(),signal:new AbortController().signal,cwd:f.root,environment:{},fetch:globalThis.fetch,secrets} as unknown as CommandContext;
  const storage=new AnalysisStorage(f.profileStore,async()=>{},checkpoint),source=f.appArguments.AppDataDirectory;
  await mkdir(join(source,'workspace','server'),{recursive:true});await writeFile(join(source,'workspace','server','local.json'),JSON.stringify(local));
  return {f,c,storage,source,secrets,local,base:join(f.root,'volume')};
}

test('storage migrate records resolving server secrets and commits only when they still resolve',async t=>{
  const {c,storage,source,base}=await storageSetup(t);
  const dry=await storage.migrate(c,base,true,false,true) as {serverCredentials:{state:string}};
  assert.equal(dry.serverCredentials.state,'resolved');
  const result=await storage.migrate(c,base,false,false,true) as {state:string};
  assert.equal(result.state,'committed');
  const journal=JSON.parse(await readFile(join(source,'storage','migration.json'),'utf8'));
  assert.equal(journal.secretNames.length,4);
});

test('storage migrate rolls back when a referenced server secret stops resolving before commit',async t=>{
  let secretsRef:ReturnType<typeof store>|undefined,lostName='';
  const {f,c,storage,source,base,secrets,local}=await storageSetup(t,async phase=>{if(phase==='profile-switched'){secretsRef!.values.delete(lostName);}});
  secretsRef=secrets;lostName=local.publisherSecret;
  await assert.rejects(storage.migrate(c,base,false,false,true),e=>(e as {code:string}).code==='storage.credentials');
  assert.equal((await f.profileStore.get()).values.analysisDirectory??null,null);
  assert.equal(JSON.parse(await readFile(join(source,'storage','migration.json'),'utf8')).state,'rolled_back');
  assert.ok((await lstat(join(source,'workspace'))).isDirectory()&&!(await lstat(join(source,'workspace'))).isSymbolicLink());
  assert.equal(JSON.parse(await readFile(join(source,'workspace','server','local.json'),'utf8')).instance,local.instance);
});

test('storage cleanup keeps the retained source while a recorded server secret is unresolved',async t=>{
  const {f,c,storage,source,base,secrets,local}=await storageSetup(t);
  await storage.migrate(c,base,false,false,true);
  const id=JSON.parse(await readFile(join(source,'storage','migration.json'),'utf8')).id;
  secrets.values.delete(local.keySecret);
  const after={...c,profile:await f.profileStore.get()} as CommandContext;
  await assert.rejects(storage.cleanup(after),e=>(e as {code:string}).code==='storage.credentials');
  assert.ok((await lstat(join(source,'.storage-retained',id,'workspace'))).isDirectory());
  secrets.values.set(local.keySecret,'restored');
  assert.equal((await storage.cleanup(after) as {state:string}).state,'cleaned');
});

test('ghidra server recover-credentials is Destructive, dry-runs without a ledger entry and needs the exact instance',async t=>{
  const {createInsightCli}=await import('../src/cli.js'),{SessionBackend}=await import('./fixtures/session-backend.js');
  const f=await createCliFixture(t,{applicationId:'insight-cli',profiles:[{name:'default',permissions:['ReadOnly','Update']},{name:'owner',permissions:['ReadOnly','Update','Destructive']}]});
  const instance=`server_${randomUUID()}`,calls:Record<string,unknown>[]=[];
  const app=f.createApplication(runtime=>createInsightCli({runtime,backend:workspace=>{const backend=new SessionBackend(workspace) as InstanceType<typeof SessionBackend>&{administration?:(operation:string,p:Record<string,unknown>)=>Promise<Record<string,unknown>>};
    backend.administration=async(operation:string,p:Record<string,unknown>)=>{calls.push({operation,...p});
      return {state:p.dry_run?'plan':'recovered',instance,repository:'insight_owned',missing:['readerSecret']};};return backend;}}));
  assert.notEqual((await f.run(app,['ghidra','server','recover-credentials','--dry-run','--json'])).exitCode,0,'Update alone cannot recover');
  assert.equal(calls.length,0);
  const plan=await f.run(app,['--profile','owner','ghidra','server','recover-credentials','--dry-run','--json']);
  assert.equal(plan.exitCode,0,plan.stderr);assert.deepEqual(calls.at(-1),{operation:'recover_credentials',dry_run:true});
  assert.notEqual((await f.run(app,['--profile','owner','ghidra','server','recover-credentials','--json'])).exitCode,0,'confirmation is required');
  assert.notEqual((await f.run(app,['--profile','owner','ghidra','server','recover-credentials','--instance','server_x','--json'])).exitCode,0);
  assert.equal(calls.length,1);
  const done=await f.run(app,['--profile','owner','ghidra','server','recover-credentials','--instance',instance,'--json']);
  assert.equal(done.exitCode,0,done.stderr);assert.deepEqual(calls.at(-1),{operation:'recover_credentials',dry_run:false,instance});
});
