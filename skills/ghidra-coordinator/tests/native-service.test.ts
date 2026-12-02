import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp,rm,writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {randomUUID} from 'node:crypto';
import {NativeServices,type ServiceLaunch} from '../src/native-service.js';

/** A stand-in for InsightNativeService: same line protocol; each request file names a delay and a result. */
const fake=`const fs=require('node:fs');const mode=process.argv[1];
if(mode==='fail'){console.log(JSON.stringify({state:'failed'}));process.exit(1);}
console.log(JSON.stringify({state:'ready',pid:process.pid}));let buffer='',chain=Promise.resolve();
process.stdin.on('data',chunk=>{buffer+=chunk;let index;while((index=buffer.indexOf('\\n'))>=0){const line=buffer.slice(0,index);buffer=buffer.slice(index+1);
  const q=JSON.parse(line),r=JSON.parse(fs.readFileSync(q.request,'utf8'));
  chain=chain.then(()=>new Promise(ok=>setTimeout(()=>{console.log(JSON.stringify({id:q.id,result:{...r.result,pid:process.pid,password:process.env.GHIDRA_SERVER_PASSWORD?'set':'unset'}}));ok();},r.delay??0)));}});
process.stdin.on('end',()=>process.exit(0));`;

async function fixture(t:test.TestContext){
  const root=await mkdtemp(join(tmpdir(),'insight-native-service-'));const services=new NativeServices();
  t.after(async()=>{await services.stop();await rm(root,{recursive:true,force:true,maxRetries:5});});
  const launches:string[]=[];
  const launch=(mode='ok')=>async():Promise<ServiceLaunch>=>{launches.push(mode);return {directory:root,installation:'fixture',executable:process.execPath,arguments:['-e',fake,mode],
    environment:{PATH:process.env.PATH,SystemRoot:process.env.SystemRoot,GHIDRA_SERVER_PASSWORD:'synthetic-password'},root:join(root,'service-'+randomUUID())};};
  const request=async(body:Record<string,unknown>)=>{const path=join(root,randomUUID()+'.json');await writeFile(path,JSON.stringify(body));return path;};
  return {root,services,launch,launches,request};
}
const signal=new AbortController().signal;

test('one warm service answers requests in order and is reused',async t=>{
  const f=await fixture(t);
  const first=await f.services.call('publisher','k',f.launch(),await f.request({result:{state:'ready',n:1}}),5000,signal);
  const second=await f.services.call('publisher','k',f.launch(),await f.request({result:{state:'ready',n:2}}),5000,signal);
  assert.equal(first!.n,1);assert.equal(second!.n,2);assert.equal(first!.pid,second!.pid);assert.equal(first!.password,'set');assert.equal(f.launches.length,1);
});

test('a timed-out request stops its service with a timeout outcome; the next request starts a new one',async t=>{
  const f=await fixture(t);
  const warm=await f.services.call('publisher','k',f.launch(),await f.request({result:{}}),5000,signal);
  await assert.rejects(f.services.call('publisher','k',f.launch(),await f.request({delay:10000,result:{}}),300,signal),(error:{code?:string})=>error.code==='tool.timeout');
  const next=await f.services.call('publisher','k',f.launch(),await f.request({result:{}}),5000,signal);
  assert.notEqual(next!.pid,warm!.pid);
});

test('a request queued behind a stopped service is never lost or reported as an unknown outcome',async t=>{
  const f=await fixture(t);
  // Both pool slots busy: the third request queues behind one of them, whose in-flight request then times out.
  const slow=await f.request({delay:10000,result:{}}),quick=await f.request({result:{ok:true}});
  const a=f.services.call('reader','k',f.launch(),slow,400,signal),b=f.services.call('reader','k',f.launch(),slow,400,signal);
  await new Promise(resolve=>setTimeout(resolve,200));
  const queued=f.services.call('reader','k',f.launch(),quick,5000,signal);
  await Promise.allSettled([a,b]);
  assert.equal((await queued)!.ok,true,'The unsent request ran elsewhere');
});

test('a service that cannot start leaves the one-shot helper in charge',async t=>{
  const f=await fixture(t);
  assert.equal(await f.services.call('publisher','k',f.launch('fail'),await f.request({result:{}}),5000,signal),undefined);
  assert.equal(await f.services.call('publisher','k',f.launch(),await f.request({result:{}}),5000,signal),undefined,'Disabled for this owner');
});

test('a service bound to other credentials is replaced',async t=>{
  const f=await fixture(t);
  const one=await f.services.call('publisher','first',f.launch(),await f.request({result:{}}),5000,signal);
  const two=await f.services.call('publisher','second',f.launch(),await f.request({result:{}}),5000,signal);
  assert.notEqual(one!.pid,two!.pid);assert.equal(f.launches.length,2);
});

test('cancellation of the issuing command stops the service and reports cancellation',async t=>{
  const f=await fixture(t),controller=new AbortController();
  const call=f.services.call('publisher','k',f.launch(),await f.request({delay:10000,result:{}}),30000,controller.signal);
  await new Promise(resolve=>setTimeout(resolve,1500));controller.abort();
  await assert.rejects(call,(error:{code?:string})=>error.code==='tool.cancelled');
});
