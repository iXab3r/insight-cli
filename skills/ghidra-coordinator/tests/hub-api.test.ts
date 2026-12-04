import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {mkdtemp,readFile,rm,stat,writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {HUB_API_VERSION,defaultHubSettings,ghidraBasePort,hubPaths} from '../src/core/layout.js';
import {Hub,type HubOptions} from '../src/hub/server.js';
import {GhidraChild,type GhidraChildOptions} from '../src/hub/ghidra.js';
import {HttpHubClient,connect} from '../src/hub/client.js';
import {acquireHubLock,lockPid} from '../src/hub/lock.js';
import type {Autostart} from '../src/hub/autostart.js';

const sha=(value:string|Buffer)=>createHash('sha256').update(value).digest('hex');
const code=async(promise:Promise<unknown>)=>{try{await promise;}catch(error){return (error as {code?:string}).code;}return 'resolved';};

class FakeGhidra extends GhidraChild {
  started=0;stopped=0;repositories:string[]=[];up=false;
  constructor(o:GhidraChildOptions){super(o);}
  override get running(){return this.up;}
  override get pid(){return this.up?1234:undefined;}
  override async ensure(){this.touch();if(!this.runtime)throw Object.assign(new Error('no runtime'),{code:'hub.runtime_mismatch'});if(!this.up){this.up=true;this.started++;}}
  override async createRepository(name:string){await this.ensure();if(!this.repositories.includes(name))this.repositories.push(name);}
  override async stop(){if(this.up){this.up=false;this.stopped++;}}
}

async function startHub(port:number,extra:Partial<HubOptions>={}){
  const dataRoot=await mkdtemp(join(tmpdir(),'insight-hub-test-'));
  let fake!:FakeGhidra;
  const hub=await Hub.start({dataRoot,listen:'127.0.0.1',port,version:'1.0.0-test',log:()=>{},autostartRegistered:async()=>false,
    runtime:{java:'/jdk/bin/java',ghidraHome:'/ghidra',fingerprint:'fp-1'},ghidraChild:o=>fake=new FakeGhidra(o),...extra});
  return {hub,fake,dataRoot,client:new HttpHubClient(`http://127.0.0.1:${port}`,undefined,'tester.HOST'),
    async close(){await hub.shutdown();await rm(dataRoot,{recursive:true,force:true});}};
}

test('hub HTTP API: status, projects, idempotent targets and verified blobs',async()=>{
  const h=await startHub(23201);
  try{
    const status=await h.client.status();
    assert.equal(status.apiVersion,HUB_API_VERSION);assert.equal(status.version,'1.0.0-test');assert.equal(status.dataRoot,h.dataRoot);
    assert.equal(status.pid,process.pid);assert.equal(status.waitingForAddress,false);
    assert.deepEqual({running:status.ghidra.running,port:status.ghidra.port,fp:status.ghidra.runtimeFingerprint},{running:false,port:ghidraBasePort(23201),fp:'fp-1'});

    const project=await h.client.project('demo');
    assert.match(project.id,/^[a-f0-9]{32}$/);assert.equal(project.repository,'insight_'+project.id);
    assert.deepEqual(h.fake.repositories,[project.repository]);
    assert.deepEqual(await h.client.project('demo'),project,'creating a project is idempotent by name');
    assert.deepEqual(await h.client.projects(),[project]);
    assert.equal(await code(h.client.project('bad/name')),'hub.invalid');

    const dir=await mkdtemp(join(tmpdir(),'insight-hub-blob-'));
    try{
      const content='MZ binary content',hash=sha(content),file=join(dir,'a.exe');await writeFile(file,content);
      assert.equal(await h.client.hasBlob(hash),false);
      assert.equal(await code(h.client.registerTarget(project.id,{sha256:hash,name:'a.exe',size:content.length})),'hub.invalid','registering needs the blob');
      await h.client.putBlob(hash,file);await h.client.putBlob(hash,file);
      assert.equal(await h.client.hasBlob(hash),true);
      assert.equal(await readFile(hubPaths(h.dataRoot).blob(hash),'utf8'),content);

      const first=await h.client.registerTarget(project.id,{sha256:hash,name:'a.exe',size:content.length});
      assert.equal(first.created,true);
      assert.equal(first.target.id,'t_'+sha(project.id+':'+hash).slice(0,32));
      assert.deepEqual({by:first.target.createdBy,size:first.target.size,name:first.target.name},{by:'tester.HOST',size:content.length,name:'a.exe'});
      const second=await h.client.registerTarget(project.id,{sha256:hash,name:'renamed.exe',size:content.length});
      assert.deepEqual(second,{target:first.target,created:false});
      assert.deepEqual(await h.client.targets(project.id),[first.target]);
      assert.deepEqual(await h.client.target(project.id,first.target.id),first.target);
      assert.equal(await code(h.client.target(project.id,'t_missing')),'hub.not_found');
      assert.equal(await code(h.client.targets('nope')),'hub.not_found');
      assert.equal(await code(h.client.registerTarget(project.id,{sha256:hash,name:'a.exe',size:3})),'hub.invalid','size must match the blob');

      const copy=join(dir,'copy','a.exe');await h.client.getBlob(hash,copy);
      assert.equal(await readFile(copy,'utf8'),content);
      assert.equal(await code(h.client.getBlob(sha('absent'),join(dir,'absent'))),'hub.not_found');

      // Upload whose content does not match its address is refused and leaves nothing behind.
      const wrong=sha('other');
      const response=await fetch(`http://127.0.0.1:23201/blobs/${wrong}`,{method:'PUT',body:'not other'});
      assert.equal(response.status,400);assert.equal(((await response.json()) as {error:{code:string}}).error.code,'hub.invalid');
      assert.equal(await h.client.hasBlob(wrong),false);
      assert.equal((await fetch('http://127.0.0.1:23201/blobs/XYZ')).status,400);
      assert.equal((await fetch('http://127.0.0.1:23201/nothing')).status,404);
    }finally{await rm(dir,{recursive:true,force:true});}

    assert.equal(await code(h.client.ensureGhidra('fp-2')),'hub.runtime_mismatch');
    const endpoint=await h.client.ensureGhidra('fp-1');
    assert.deepEqual(endpoint,{host:'127.0.0.1',port:ghidraBasePort(23201),runtimeFingerprint:'fp-1'});
    assert.equal((await h.client.status()).ghidra.running,true);
  }finally{await h.close();}
});

test('hub without a runtime adopts one offered by a loopback client only while Ghidra Server is stopped',async()=>{
  const h=await startHub(23202,{runtime:undefined});
  try{
    assert.equal(await code(h.client.ensureGhidra('fp-9')),'hub.runtime_mismatch');
    const local=new HttpHubClient('http://127.0.0.1:23202',{java:'/j',ghidraHome:'/g',fingerprint:'fp-9'});
    assert.equal((await local.ensureGhidra('fp-9')).runtimeFingerprint,'fp-9');
    assert.equal((await h.client.status()).ghidra.runtimeFingerprint,'fp-9');
    const other=new HttpHubClient('http://127.0.0.1:23202',{java:'/j2',ghidraHome:'/g2',fingerprint:'fp-8'});
    assert.equal(await code(other.ensureGhidra('fp-8')),'hub.runtime_mismatch','a running server keeps its runtime');
  }finally{await h.close();}
});

test('hub.lock admits one hub per data root and records its PID',async()=>{
  const h=await startHub(23203);
  try{
    assert.equal(await lockPid(hubPaths(h.dataRoot).lock),process.pid);
    assert.equal(await acquireHubLock(hubPaths(h.dataRoot).lock),undefined);
    await assert.rejects(Hub.start({dataRoot:h.dataRoot,listen:'127.0.0.1',port:23204,log:()=>{},autostartRegistered:async()=>false}),/Another hub/);
    const shutdown=await fetch('http://127.0.0.1:23203/shutdown',{method:'POST'});
    assert.deepEqual(await shutdown.json(),{stopping:true});
    await h.hub.done;
    const again=await acquireHubLock(hubPaths(h.dataRoot).lock,4242);
    assert.ok(again);again.release();
    assert.equal(await lockPid(hubPaths(h.dataRoot).lock),4242);
  }finally{await h.close();}
});

test('idle: Ghidra Server stops without clients; the hub exits only without an OS autostart registration',async()=>{
  let registered=true,probes=0;
  const h=await startHub(23205,{idleExitMs:60_000,ghidraIdleStopMs:30_000,autostartRegistered:async()=>{probes++;return registered;}});
  try{
    await h.client.ensureGhidra('fp-1');
    const t0=Date.now();
    h.fake.clients=1;await h.hub.tick(t0+40_000);
    assert.equal(h.fake.running,true,'connected clients keep Ghidra Server');
    h.fake.clients=0;await h.hub.tick(h.fake.lastActive+10_000);
    assert.equal(h.fake.running,true);
    await h.hub.tick(h.fake.lastActive+30_000);
    assert.equal(h.fake.stopped,1);
    assert.equal(probes,0,'a hub with a running Ghidra Server never considered exiting');
    await h.hub.tick(Date.now()+120_000);
    assert.equal(probes,1);assert.ok(await h.client.status(),'registered: keeps running');
    registered=false;
    await h.hub.tick(Date.now()+10_000);
    assert.equal(probes,1,'a request-free period restarts after a registered check');
    await h.hub.tick(Date.now()+240_000);
    assert.equal(probes,2);
    await h.hub.done;
    assert.equal(await code(h.client.status()),'hub.unavailable');
  }finally{await h.close();}
});

test('connect starts a local hub through the OS registration or detached, restarts another idle version, and refuses an absent remote',async()=>{
  const settings={...defaultHubSettings(),port:23206};
  const hubs:Hub[]=[];const roots:string[]=[];
  const started=async(version:string)=>{const dataRoot=await mkdtemp(join(tmpdir(),'insight-hub-connect-'));roots.push(dataRoot);
    hubs.push(await Hub.start({dataRoot,listen:'127.0.0.1',port:23206,version,log:()=>{},autostartRegistered:async()=>false,ghidraChild:o=>new FakeGhidra(o)}));};
  const autostart=(installed:boolean,log:string[]):Autostart=>({name:'test',probe:async()=>({installed,name:'test',mechanism:'fake'}),
    install:async()=>{throw new Error('unused');},uninstall:async()=>{throw new Error('unused');},start:async()=>{log.push('os-start');await started('2.0.0');}});
  try{
    const log:string[]=[];
    const viaOs=await connect({settings,dataRoot:'/unused',version:'2.0.0',autostart:autostart(true,log),spawnHub:()=>log.push('spawn'),startTimeoutMs:5000});
    assert.deepEqual(log,['os-start']);assert.equal((await viaOs.status()).version,'2.0.0');
    await hubs[0]!.shutdown();

    const spawned:string[][]=[];
    const detached=await connect({settings,dataRoot:'/data',runtime:{java:'/j',ghidraHome:'/g',fingerprint:'fp'},version:'1.0.0',autostart:autostart(false,log),
      spawnHub:args=>{spawned.push(args);void started('1.0.0');},startTimeoutMs:5000});
    assert.deepEqual(spawned,[['--data-root','/data','--listen','127.0.0.1','--port','23206','--java','/j','--ghidra-home','/g','--fingerprint','fp']]);
    assert.equal((await detached.status()).version,'1.0.0');

    // An idle hub of another version is replaced by one of this CLI.
    const upgraded=await connect({settings,dataRoot:'/data',version:'1.1.0',autostart:autostart(false,log),spawnHub:()=>void started('1.1.0'),startTimeoutMs:5000});
    await hubs[1]!.done;
    assert.equal((await upgraded.status()).version,'1.1.0');
    // A hub of another version with the same API stays while it has connected clients.
    (hubs[2]!.ghidra as FakeGhidra).up=true;hubs[2]!.ghidra.clients=2;
    const kept=await connect({settings,dataRoot:'/data',version:'9.9.9',autostart:autostart(false,log),spawnHub:()=>assert.fail('must not start'),startTimeoutMs:5000});
    assert.equal((await kept.status()).version,'1.1.0');

    assert.equal(await code(connect({settings:{...settings,hub:'remote',remote:'127.0.0.1:23299'},dataRoot:'/unused'})),'hub.unavailable');
    assert.equal((await (await connect({settings:{...settings,hub:'remote',remote:'127.0.0.1:23206'},dataRoot:'/unused',spawnHub:()=>assert.fail('remote never starts')})).status()).version,'1.1.0');
  }finally{for(const hub of hubs)await hub.shutdown();for(const root of roots)await rm(root,{recursive:true,force:true});}
});

test('blob store leaves no partial file after a refused upload',async()=>{
  const h=await startHub(23207);
  try{
    const hash=sha('x');
    await fetch(`http://127.0.0.1:23207/blobs/${hash}`,{method:'PUT',body:'y'});
    await assert.rejects(stat(hubPaths(h.dataRoot).blob(hash)));
    const incoming=join(hubPaths(h.dataRoot).blobs,'.incoming');
    assert.deepEqual(await import('node:fs/promises').then(f=>f.readdir(incoming)),[]);
  }finally{await h.close();}
});
