import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp,rm,writeFile,readFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {randomUUID} from 'node:crypto';
import {setTimeout as delay} from 'node:timers/promises';
import {NativeServices,type ServiceLaunch} from '../src/native-service.js';

/**
 * A stand-in for InsightNativeService with the same line protocol. Each request file names a delay, a result
 * and optionally raw output; every received request id is appended to RECEIVED so tests wait on facts, not time.
 */
const fake=`const fs=require('node:fs');const mode=process.argv[1];
if(mode==='fail'){console.log(JSON.stringify({state:'failed'}));process.exit(1);}
console.log(JSON.stringify({state:'ready',pid:process.pid}));fs.appendFileSync(process.env.RECEIVED,'pid:'+process.pid+'\\n');let buffer='',chain=Promise.resolve();
process.stdin.on('data',chunk=>{buffer+=chunk;let index;while((index=buffer.indexOf('\\n'))>=0){const line=buffer.slice(0,index);buffer=buffer.slice(index+1);
  const q=JSON.parse(line),r=JSON.parse(fs.readFileSync(q.request,'utf8'));fs.appendFileSync(process.env.RECEIVED,r.name+'\\n');
  if(r.stderr)process.stderr.write(r.stderr+'\\n');if(r.die)process.exit(3);
  chain=chain.then(()=>new Promise(ok=>setTimeout(()=>{
    if(r.raw!==undefined)console.log(r.raw);
    else console.log(JSON.stringify({id:q.id,result:{...r.result,pid:process.pid,account:process.env.ACCOUNT,password:process.env.GHIDRA_SERVER_PASSWORD?'set':'unset'},...(r.closing?{closing:true}:{})}));
    if(r.closing)process.exit(0);ok();},r.delay??0)));}});
process.stdin.on('end',()=>process.exit(0));`;

async function fixture(t:test.TestContext,options:{queueMs?:number}={}){
  const root=await mkdtemp(join(tmpdir(),'insight-native-service-'));const services=new NativeServices({readyMs:30000,...options});
  t.after(async()=>{await services.stop();await rm(root,{recursive:true,force:true,maxRetries:5});});
  const launches:string[]=[],received=join(root,'received.log');await writeFile(received,'');
  const launch=(mode='ok',account='A')=>async():Promise<ServiceLaunch>=>{launches.push(mode+':'+account);return {directory:root,installation:'fixture',executable:process.execPath,arguments:['-e',fake,mode],
    environment:{PATH:process.env.PATH,SystemRoot:process.env.SystemRoot,GHIDRA_SERVER_PASSWORD:'synthetic-password',ACCOUNT:account,RECEIVED:received},root:join(root,'service-'+randomUUID())};};
  const request=async(body:Record<string,unknown>)=>{const name=String(body.name??randomUUID());const path=join(root,name+'-'+randomUUID()+'.json');await writeFile(path,JSON.stringify({...body,name}));return path;};
  const until=async(name:string)=>{for(let i=0;i<600;i++){if((await readFile(received,'utf8')).split('\n').includes(name))return;await delay(50);}throw Error('Not received: '+name);};
  const busy=()=>[...(services as unknown as {pools:Map<string,{busy:number}[]>}).pools.values()].flat().reduce((n,s)=>n+s.busy,0);
  return {root,services,launch,launches,request,until,received,busy};
}
const signal=new AbortController().signal;

test('one warm service answers requests in order and is reused',async t=>{
  const f=await fixture(t);
  const first=await f.services.call('publisher','k',f.launch(),await f.request({result:{n:1}}),5000,signal);
  const second=await f.services.call('publisher','k',f.launch(),await f.request({result:{n:2}}),5000,signal);
  assert.equal(first!.n,1);assert.equal(second!.n,2);assert.equal(first!.pid,second!.pid);assert.equal(first!.password,'set');assert.equal(f.launches.length,1);
});

test('requests of different credential keys never share a service, even while one is starting',async t=>{
  const f=await fixture(t);
  const [a,b]=await Promise.all([f.services.call('publisher','keyA',f.launch('ok','A'),await f.request({result:{}}),5000,signal),
    f.services.call('publisher','keyB',f.launch('ok','B'),await f.request({result:{}}),5000,signal)]);
  assert.equal(a!.account,'A');assert.equal(b!.account,'B');
});

test('a key change lets the old key finish its in-flight request',async t=>{
  const f=await fixture(t);
  const slow=f.services.call('publisher','keyA',f.launch('ok','A'),await f.request({name:'slow',delay:1500,result:{done:true}}),10000,signal);
  await f.until('slow');
  assert.equal((await f.services.call('publisher','keyB',f.launch('ok','B'),await f.request({result:{}}),5000,signal))!.account,'B');
  assert.equal((await slow)!.done,true);
});

test('stopping idle services awaits their exit, never touches a busy one and leaves it in service',async t=>{
  const f=await fixture(t);
  const warm=await f.services.call('reader','k',f.launch(),await f.request({result:{}}),5000,signal);
  const slow=f.services.call('reader','k',f.launch(),await f.request({name:'busy',delay:60000,result:{done:true}}),120000,signal);
  await f.until('busy');
  assert.equal(await f.services.stopIdle(),false,'A busy service refuses maintenance and keeps running');
  assert.equal(f.busy(),1);
  await f.services.stop();await assert.rejects(slow);
  // Stopped in the body: after-hooks run in registration order and the fixture removes its directory first.
  const fresh=new NativeServices({readyMs:30000});
  const idle=await fresh.call('reader','k',f.launch(),await f.request({result:{}}),5000,signal);
  assert.equal(await fresh.stopIdle(),true);
  const after=await fresh.call('reader','k',f.launch(),await f.request({result:{}}),5000,signal);
  assert.notEqual(after!.pid,idle!.pid,'Idle services were stopped and proved gone');assert.notEqual(warm!.pid,idle!.pid);
  await fresh.stop();
});

test('a service that announces its exit never receives the request queued behind it',async t=>{
  const f=await fixture(t,{queueMs:60000});
  const a1=f.services.call('publisher','k',f.launch(),await f.request({name:'a1',delay:1500,closing:true,result:{n:1}}),20000,signal);
  const a2=f.services.call('publisher','k',f.launch(),await f.request({name:'a2',delay:3000,result:{n:2}}),20000,signal);
  await f.until('a1');await f.until('a2');
  const queued=f.services.call('publisher','k',f.launch(),await f.request({name:'queued',result:{n:3}}),20000,signal);
  const [one,two,three]=await Promise.all([a1,a2,queued]);
  assert.equal(one!.n,1);assert.equal(two!.n,2);assert.equal(three!.n,3);assert.notEqual(three!.pid,one!.pid);
  assert.equal((await readFile(f.received,'utf8')).split('\n').filter(line=>line==='queued').length,1,'Sent exactly once');
});

test('services that retire one after another are released once their exit is proved',async t=>{
  const f=await fixture(t);
  for(let i=0;i<8;i++)assert.equal((await f.services.call('publisher','k',f.launch(),await f.request({name:'r'+i,closing:true,result:{n:i}}),20000,signal))!.n,i);
  const retired=()=>(f.services as unknown as {retired:Set<{exitedNow():boolean}>}).retired;
  for(let i=0;i<100&&[...retired()].some(service=>!service.exitedNow());i++)await delay(50);
  await f.services.call('publisher','k',f.launch(),await f.request({name:'last',result:{n:9}}),20000,signal);
  assert.ok(retired().size<=1,`At most the service retired just now remains, not ${retired().size}`);
});
test('a timed-out request stops its service and reports the timeout; the next request starts a new one',async t=>{
  const f=await fixture(t);
  const warm=await f.services.call('publisher','k',f.launch(),await f.request({result:{}}),5000,signal);
  await assert.rejects(f.services.call('publisher','k',f.launch(),await f.request({delay:60000,result:{}}),300,signal),(error:{code?:string})=>error.code==='tool.timeout');
  assert.notEqual((await f.services.call('publisher','k',f.launch(),await f.request({result:{}}),5000,signal))!.pid,warm!.pid);
});

test('a request that waited too long in the queue is not sent and falls back to a one-shot helper',async t=>{
  const f=await fixture(t,{queueMs:200});
  const slow=[1,2].map(async n=>f.services.call('publisher','k',f.launch(),await f.request({name:'slow'+n,delay:3000,result:{}}),20000,signal));
  await f.until('slow1');await f.until('slow2');
  assert.equal(await f.services.call('publisher','k',f.launch(),await f.request({name:'late',result:{}}),5000,signal),undefined);
  await Promise.all(slow);assert.equal((await readFile(f.received,'utf8')).includes('late'),false,'Never sent to a service');
});

test('cancellation is "not sent" while queued and a termination after dispatch',async t=>{
  const f=await fixture(t,{queueMs:60000});
  const queued=new AbortController(),inflight=new AbortController();
  const slow=[1,2].map(async n=>f.services.call('publisher','k',f.launch(),await f.request({name:'hold'+n,delay:2000,result:{}}),20000,signal));
  await f.until('hold1');await f.until('hold2');
  const waiting=f.services.call('publisher','k',f.launch(),await f.request({name:'queued',result:{}}),20000,queued.signal);
  queued.abort();await assert.rejects(waiting,(error:{code?:string})=>error.code==='tool.notSent');
  await Promise.all(slow);
  const running=f.services.call('publisher','k',f.launch(),await f.request({name:'running',delay:60000,result:{}}),60000,inflight.signal);
  await f.until('running');inflight.abort();await assert.rejects(running,(error:{code?:string})=>error.code==='tool.cancelled');
  assert.equal((await readFile(f.received,'utf8')).includes('queued'),false);
});

test('malformed service output ends the service and reports a malformed result',async t=>{
  const f=await fixture(t);
  await assert.rejects(f.services.call('publisher','k',f.launch(),await f.request({raw:'not json'}),5000,signal),(error:{code?:string})=>error.code==='coordinator.malformed');
  assert.equal(f.busy(),0);
});

test('start failures leave one-shot helpers in charge only after repeated failures, and a stopped pool accepts nothing',async t=>{
  const f=await fixture(t);
  assert.equal(await f.services.call('publisher','k',f.launch('fail'),await f.request({result:{}}),5000,signal),undefined);
  assert.equal((await f.services.call('publisher','k',f.launch(),await f.request({result:{ok:true}}),5000,signal))!.ok,true,'One failure does not disable services');
  await f.services.stop();
  assert.equal(await f.services.call('publisher','k',f.launch(),await f.request({result:{}}),5000,signal),undefined);
  const disabled=new NativeServices({readyMs:30000});
  for(let i=0;i<3;i++)assert.equal(await disabled.call('publisher','k',f.launch('fail'),await f.request({result:{}}),5000,signal),undefined);
  const before=f.launches.length;assert.equal(await disabled.call('publisher','k',f.launch(),await f.request({result:{}}),5000,signal),undefined);
  assert.equal(f.launches.length,before,'Disabled for a while after repeated failures');
  await disabled.stop();
});

test('maintenance and new requests racing never drop a running service from tracking',async t=>{
  const f=await fixture(t);
  // Two idle services (the old code dropped the busy one when a racing request took the second).
  await Promise.all([1,2].map(async n=>f.services.call('publisher','k',f.launch(),await f.request({name:'warm'+n,delay:500,result:{}}),10000,signal)));
  const racing=f.services.call('publisher','k',f.launch(),await f.request({name:'racing',delay:3000,result:{}}),20000,signal);racing.catch(()=>{});
  const idle=await f.services.stopIdle();
  assert.equal(idle,false,'A racing request keeps the profile busy');
  await f.services.stop();await racing.catch(()=>{});
  const pids=(await readFile(f.received,'utf8')).split('\n').filter(line=>line.startsWith('pid:')).map(line=>Number(line.slice(4)));
  assert.ok(pids.length>=2);
  for(const pid of pids)assert.throws(()=>process.kill(pid,0),(error:NodeJS.ErrnoException)=>error.code==='ESRCH','Service '+pid+' outlived its pool');
});

test('a service that dies mid-request reports only that request\'s output',async t=>{
  const f=await fixture(t);
  await f.services.call('publisher','k',f.launch(),await f.request({stderr:'OutOfMemoryError from an earlier request',result:{}}),5000,signal);
  await assert.rejects(f.services.call('publisher','k',f.launch(),await f.request({stderr:'this request output',die:true}),5000,signal),
    (error:{code?:string;result?:{stderr?:string}})=>error.code==='tool.exit.code'&&/this request output/.test(error.result!.stderr!)&&!/earlier/.test(error.result!.stderr!));
});
