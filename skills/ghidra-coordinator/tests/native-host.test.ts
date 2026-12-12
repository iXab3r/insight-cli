import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp,rm,writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {NativeHost} from '../src/native/host.js';
import {mergeAudit} from '../src/merge-audit.js';
import {JvmNativeGhidra} from '../src/native/ghidra.js';

// The host protocol against a stand-in process: what InsightNativeHost does, without Ghidra.
const STAND_IN=`
const rl=require('node:readline').createInterface({input:process.stdin});let running=0,closing=false,imports=0;const cancellable=new Map();
const send=v=>process.stdout.write('INSIGHT_HOST '+JSON.stringify(v)+'\\n');
console.log('INSIGHT_HOST_READY');
rl.on('line',line=>{
  const q=JSON.parse(line),mode=q.request?.mode;
  if(q.kind==='cancel'){cancellable.get(q.id)?.();return;}
  running++;
  const done=v=>{send({id:q.id,...v});running--;if(closing&&!running)process.exit(0);};
  if(mode==='cancellable'){send({id:q.id,phase:'correlating',data:{traced:q.request.traceMerge===true}});return cancellable.set(q.id,()=>done({error:'failed',message:'cancelled'}));}
  if(mode==='crash'){process.stderr.write('java.lang.OutOfMemoryError: boom\\n');process.exit(3);}
  if(mode==='hang')return;
  if(q.request?.traceMerge)setTimeout(()=>send({id:q.id,phase:'checkin',data:{baseVersion:q.request.value}}),q.request.delay/2);
  if(q.request?.operation==='import')return setTimeout(()=>done({value:{state:'published',version:++imports}}),300);
  if(mode==='refuse')return done({error:'busy',message:'open in a worker'});
  if(mode==='doubt')return done({value:{echo:'conflict',pid:process.pid},recycle:true});
  setTimeout(()=>done({value:{echo:q.request.value,pid:process.pid}}),q.request.delay??0);
});
rl.on('close',()=>{closing=true;if(!running)process.exit(0);});
`;
const runtime=(temp:string)=>({java:'unused',ghidraHome:'unused',classpath:'',jvm:[],user:'u',temp});

test('concurrent check-in progress follows the request that sent it',async t=>{
  const {op}=await fixture(t);
  const check=async(value:number,delay:number)=>{
    const seen:unknown[]=[];
    await mergeAudit.run((phase,data)=>seen.push([phase,data]),()=>op({operation:'checkin',value,delay}));
    assert.deepEqual(seen,[['checkin',{baseVersion:value}]]);
  };
  await Promise.all([check(1,60),check(2,10)]);
});

test('a cancelled caller cancels its request in the host, which answers; other requests run on (#220)',async t=>{
  const {host,op}=await fixture(t);
  const abort=new AbortController(),seen:unknown[]=[];
  const running=host.call({kind:'helper',main:'InsightVersionTracking',request:{mode:'cancellable'}},{signal:abort.signal,progress:(phase,data)=>{seen.push([phase,data]);abort.abort();}});
  const cancelled=assert.rejects(running,/cancelled/);
  assert.equal((await op({value:'other'})).echo,'other');
  await cancelled;
  assert.deepEqual(seen,[['correlating',{traced:true}]]);
  await assert.rejects(host.call({kind:'op',request:{value:1}},{signal:abort.signal}),{name:'AbortError'});
});

async function fixture(t:{after:(f:()=>Promise<void>)=>void},idleMs=60_000){
  const dir=await mkdtemp(join(tmpdir(),'insight-host-')),script=join(dir,'stand-in.cjs');await writeFile(script,STAND_IN);
  const host=new NativeHost(runtime(join(dir,'temp')),idleMs,()=>({command:process.execPath,args:[script]}));
  t.after(async()=>{await host.close();await rm(dir,{recursive:true,force:true,maxRetries:5,retryDelay:200});});
  const op=(request:Record<string,unknown>)=>host.call({kind:'op',request}) as Promise<{echo:unknown;pid:number}>;
  return {host,op,dir};
}

test('one host answers concurrent requests in completion order, each to its caller',async t=>{
  const {host,op}=await fixture(t);
  const [slow,fast]=await Promise.all([op({value:'slow',delay:300}),op({value:'fast'})]);
  assert.deepEqual([slow.echo,fast.echo],['slow','fast']);
  assert.equal(slow.pid,fast.pid,'both ran in the same process');
  assert.equal((await op({value:'again'})).pid,slow.pid,'later requests reuse it');assert.equal(host.pid,slow.pid);
});

test('a refusal keeps its code; a crash fails what was running and the next request starts a new host',async t=>{
  const {op}=await fixture(t);
  const first=(await op({value:1})).pid;
  await assert.rejects(op({mode:'refuse'}),(e:{code?:string;message:string})=>e.code==='native.busy'&&e.message==='open in a worker');
  const waiting=op({value:'pending',delay:5_000});
  await assert.rejects(op({mode:'crash'}),(e:{code?:string;message:string})=>e.code==='native.failed'&&/OutOfMemoryError: boom/.test(e.message));
  await assert.rejects(waiting,(e:{code?:string})=>e.code==='native.failed');
  assert.notEqual((await op({value:2})).pid,first);
});

test('a host in doubt answers, then takes no new requests; the next one starts a new host',async t=>{
  const {op}=await fixture(t);
  const slow=op({value:'still running',delay:400}),doubt=await op({mode:'doubt'});
  assert.equal(doubt.echo,'conflict');
  const next=await op({value:'new'});assert.notEqual(next.pid,doubt.pid);
  assert.equal((await slow).echo,'still running','requests already running in the retired host finish');
});

test('the pool spreads requests over its hosts, least busy first',async t=>{
  const {op}=await fixture(t);
  const first=(await op({value:1})).pid;
  const busy=op({value:'busy',delay:1_500});
  await op({value:'starts a second host'});await new Promise(r=>setTimeout(r,500));
  const spread=await op({value:'least busy'});assert.notEqual(spread.pid,first,'a second host answers while the first is busy');
  assert.equal((await busy).pid,first);
});

test('an idle host exits by itself; close lets running requests finish',async t=>{
  const {host,op}=await fixture(t,100);
  const first=(await op({value:1})).pid;
  await new Promise(r=>setTimeout(r,600));
  assert.equal(host.pid,undefined,'the idle host has exited');
  const second=op({value:'finishes',delay:300});await new Promise(r=>setTimeout(r,50));
  const closed=host.close();
  assert.equal((await second).echo,'finishes');assert.notEqual((await second).pid,first);
  await closed;assert.equal(host.pid,undefined);
});

test('concurrent imports of one program in a layer share one import; the others see it as existing',async t=>{
  const {host,dir}=await fixture(t);
  const native=new JvmNativeGhidra(runtime(join(dir,'temp')),host);
  const repository={host:'h',port:13100,repository:'r',runtimeFingerprint:'f'},input=(programPath:string)=>({repository,file:'in.exe',programPath,name:'in.exe',analysis:false});
  const results=await Promise.all([native.importPublish(input('/a')),native.importPublish(input('/a')),native.importPublish(input('/a'))]);
  assert.deepEqual(results,[{state:'published',version:1},{state:'exists',version:1},{state:'exists',version:1}]);
  assert.deepEqual(await native.importPublish(input('/b')),{state:'published',version:2},'one import ran for /a; a later import runs again');
});
