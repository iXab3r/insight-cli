import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp,mkdir,readFile,rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join,dirname,delimiter} from 'node:path';
import {randomUUID} from 'node:crypto';
import {spawn,execFile} from 'node:child_process';
import {createServer} from 'node:http';
import {once} from 'node:events';
import {promisify} from 'node:util';
import {fileURLToPath} from 'node:url';
import type {NativeInputs} from '../src/native-inputs.js';
import {nativeHelpers,moduleJars,packagedMcpJar,nativeJvmDirectories} from '../src/native-inputs.js';
import {javaClasspathArguments} from '../src/tool-runtime/java-arguments.js';

// The worker's own lease listener and watchdog, run in a real JVM. Ghidra is on the classpath and is never started.
const home=process.env.INSIGHT_TEST_RECEIPTS_GHIDRA_HOME,java=process.env.INSIGHT_TEST_RECEIPTS_JAVA;
const skip=!home||!java?'Optional SDK-only lease controls: INSIGHT_TEST_RECEIPTS_GHIDRA_HOME and INSIGHT_TEST_RECEIPTS_JAVA':false;
async function freePort(){const probe=createServer();await new Promise<void>(ok=>probe.listen(0,'127.0.0.1',ok));const address=probe.address();await new Promise<void>(ok=>probe.close(()=>ok()));
  if(!address||typeof address==='string')throw Error('No port');return address.port;}
async function compiled(t:test.TestContext){
  const directory=await mkdtemp(join(tmpdir(),'insight lease controls '));t.after(()=>rm(directory,{recursive:true,force:true,maxRetries:5,retryDelay:200}));
  const jars=[packagedMcpJar,...await moduleJars(home!)],run=promisify(execFile);
  const inputs:NativeInputs={java:java!,ghidraHome:home!,mcpJar:packagedMcpJar,jars,classpath:jars.join(delimiter),ghidraVersion:'12.1.2',fingerprint:'pure-worker-lease',debuggerWheels:[]};
  const classes=await nativeHelpers(directory,inputs),cp=classes+delimiter+inputs.classpath,javac=join(dirname(java!),'javac'+(process.platform==='win32'?'.exe':''));
  const source=fileURLToPath(new URL('../../tests/fixtures/native-merge/WorkerLeaseFixture.java',import.meta.url)),call=join(directory,'compile');await mkdir(call);
  await run(javac,await javaClasspathArguments(call,'ghidra',javac,['-proc:none','-cp',cp,'-d',directory,source]),{windowsHide:true,timeout:60000});
  return {directory,cp:directory+delimiter+cp};
}
async function worker(t:test.TestContext,c:{directory:string;cp:string},idleMs:number){
  const root=join(c.directory,'worker-'+randomUUID());await mkdir(root);const port=await freePort(),token=randomUUID()+randomUUID();
  const child=spawn(java!,await javaClasspathArguments(root,'ghidra',java!,['-Djava.awt.headless=true',...nativeJvmDirectories(root),'-cp',c.cp,'WorkerLeaseFixture']),
    {windowsHide:true,stdio:['ignore','pipe','ignore'],env:{...process.env,INSIGHT_WORKER_LEASE_PORT:String(port),INSIGHT_WORKER_IDLE_MS:String(idleMs),GHIDRA_MCP_AUTH_TOKEN:token,GHIDRA_MCP_FILE_ROOT:root}});
  const exit=new Promise<number|null>(ok=>child.once('exit',code=>ok(code)));
  t.after(async()=>{if(child.exitCode===null&&child.signalCode===null){child.kill('SIGKILL');await exit;}});
  let output='';while(!output.includes('LEASE_READY')){const [chunk]=await once(child.stdout!,'data');output+=String(chunk);}
  const call=async(body:Record<string,unknown>,authorization='Bearer '+token)=>{
    const response=await fetch('http://127.0.0.1:'+port+'/insight/lease',{method:'POST',headers:{Authorization:authorization,'Content-Type':'application/json'},body:JSON.stringify(body),signal:AbortSignal.timeout(5000)});
    return {status:response.status,body:await response.json().catch(()=>({})) as Record<string,unknown>};
  };
  const within=async(ms:number)=>Promise.race([exit.then(code=>({ended:true,code})),new Promise<{ended:false;code:null}>(ok=>setTimeout(()=>ok({ended:false,code:null}),ms).unref())]);
  const receipt=async()=>JSON.parse(await readFile(join(root,'idle-exit.json'),'utf8')) as Record<string,unknown>;
  return {child,call,within,receipt};
}
test('the worker lease admits only its token, holds, refuses retirement while held and retires on request with its reason',{skip,timeout:180000},async t=>{
  const w=await worker(t,await compiled(t),600000),holder=randomUUID();
  assert.equal((await w.call({action:'status'},'Bearer other')).status,401);
  assert.equal((await w.call({action:'unknown'})).status,400);assert.equal((await w.call({action:'acquire'})).status,400);
  const idle=await w.call({action:'status'});assert.equal(idle.status,200);assert.equal(idle.body.state,'idle');assert.equal(idle.body.pid,w.child.pid);assert.equal(idle.body.idleMs,600000);
  const held=await w.call({action:'acquire',holder});assert.equal(held.body.state,'held');assert.equal(held.body.holders,1);
  const locked=await w.call({action:'retire',reason:'capacity_evicted'});assert.equal(locked.status,423);assert.equal(locked.body.state,'held');
  // Only the holder parks; a park ends with an explicit unpark.
  assert.equal((await w.call({action:'park_held',holder:randomUUID()})).status,423);assert.equal((await w.call({action:'park_held',holder})).status,200);
  assert.equal((await w.call({action:'unpark'})).status,200);
  assert.equal((await w.call({action:'release',holder})).body.state,'idle');
  // A late heartbeat of a released holder never holds the worker again.
  assert.equal((await w.call({action:'renew',holder})).body.state,'idle');
  assert.equal((await w.within(2500)).ended,false,'An idle worker inside its idle time keeps running');
  const retiring=await w.call({action:'retire',reason:'capacity_evicted'});assert.equal(retiring.status,200);assert.equal(retiring.body.state,'retiring');
  assert.deepEqual(await w.within(15000),{ended:true,code:0});
  const receipt=await w.receipt();assert.equal(receipt.reason,'capacity_evicted');assert.equal(receipt.pid,w.child.pid);assert.ok(Number.isFinite(Date.parse(String(receipt.at))));
});
test('the worker retires by itself only after its idle time without a holder',{skip,timeout:180000},async t=>{
  const w=await worker(t,await compiled(t),1000),holder=randomUUID();
  assert.equal((await w.call({action:'acquire',holder})).body.state,'held');
  // Three idle times pass under a holder: the worker stays.
  assert.equal((await w.within(3500)).ended,false);assert.equal((await w.call({action:'renew',holder})).body.state,'held');
  assert.equal((await w.call({action:'release',holder})).body.state,'idle');
  assert.deepEqual(await w.within(15000),{ended:true,code:0});
  const receipt=await w.receipt();assert.equal(receipt.reason,'idle_timeout');assert.equal(receipt.idleMs,1000);
});
