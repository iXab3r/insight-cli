import test from 'node:test';
import assert from 'node:assert/strict';
import {randomBytes} from 'node:crypto';
import {mkdir,mkdtemp,readdir,rm,stat,writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {nativeInputs} from '../src/native-inputs.js';
import {JvmNativeGhidra,nativeRuntime} from '../src/native/index.js';
import type {NativeWorker,RepositoryRef,WorkingCopy} from '../src/native/contract.js';
import {compileTestServer,startTestServer,tinyPe,type TestServer} from './native-wc-fixture.js';

// #201 on real Ghidra and disposable data: a pooled copy is taken over with one native `adopt` (refuse what is not
// clean, else Ghidra's Update), and how that compares with a new checkout of the same program.
const home=process.env.INSIGHT_TEST_GHIDRA_HOME,java=process.env.INSIGHT_TEST_JAVA;
const skip=!home||!java?'Native pool test: set INSIGHT_TEST_GHIDRA_HOME and INSIGHT_TEST_JAVA':false;
const PORT=23370,REPOSITORY='insight_pool_test',PROGRAM='/t_pool.bin',MB=64;

async function size(path:string):Promise<number>{
  let total=0;
  for(const entry of await readdir(path,{withFileTypes:true})){const p=join(path,entry.name);total+=entry.isDirectory()?await size(p):(await stat(p)).size;}
  return total;
}
/** tinyPe with a second, initialized data section of random bytes at 0x402000: a program database of that size. */
function bigPe(bytes:number):Buffer{
  const pe=tinyPe(),o=0x58,s=o+0xe0+40,size=Math.ceil(bytes/0x1000)*0x1000;
  pe.writeUInt16LE(2,0x46);pe.writeUInt32LE(0x2000+size,o+56);
  pe.write('.data',s,'latin1');pe.writeUInt32LE(size,s+8);pe.writeUInt32LE(0x2000,s+12);pe.writeUInt32LE(size,s+16);pe.writeUInt32LE(0x400,s+20);pe.writeUInt32LE(0xc0000040,s+36);
  return Buffer.concat([pe,randomBytes(size)]);
}
async function timed<T>(action:()=>Promise<T>):Promise<{value:T;ms:number}>{const start=performance.now(),value=await action();return {value,ms:Math.round(performance.now()-start)};}

test('a clean pooled copy is adopted with Ghidra Update; one with unpublished changes or local files is refused (#201)',{skip,timeout:1_800_000},async t=>{
  const directory=await mkdtemp(join(tmpdir(),'insight-pool-'));
  let server:TestServer|undefined;const layers:JvmNativeGhidra[]=[];
  t.after(async()=>{await Promise.all(layers.map(l=>l.close()));await server?.stop();await rm(directory,{recursive:true,force:true,maxRetries:5,retryDelay:500});});
  const inputs=await nativeInputs({java,ghidraHome:home});
  server=await startTestServer(inputs,await compileTestServer(inputs,join(directory,'server')),join(directory,'data'),PORT,REPOSITORY,join(directory,'server-home'));
  const client=async(user:string)=>{const layer=new JvmNativeGhidra(await nativeRuntime(inputs,join(directory,'helpers'),join(directory,'temp-'+user),undefined,user));layers.push(layer);return layer;};
  const alice=await client('alice.HOSTA'),bob=await client('bob.HOSTB');
  const repo:RepositoryRef={host:'127.0.0.1',port:PORT,runtimeFingerprint:inputs.fingerprint,repository:REPOSITORY};
  const copy=(name:string):WorkingCopy=>({root:join(directory,'copies',name),programPath:PROGRAM});
  const pooled=copy('pooled'),writer=copy('writer'),fresh=copy('fresh');
  const comment=async(n:JvmNativeGhidra,c:WorkingCopy,address:string,text:string)=>{
    const w:NativeWorker=await n.startWorker(c,'headless');
    try{assert.equal((await w.request('POST','/set_comment',{program:PROGRAM,address,comment:text,type:'eol'}) as {status?:string}).status,'success');await w.save();}
    finally{await w.stop();}
  };
  const readComment=async(n:JvmNativeGhidra,c:WorkingCopy,address:string)=>{
    const w=await n.startWorker(c,'headless');
    try{return (await w.request('GET','/get_comment',{program:PROGRAM,address}) as {eol?:string}).eol??null;}finally{await w.stop();}
  };

  // A binary big enough for the comparison to mean something: the program database holds all of its bytes.
  const big=join(directory,'big.exe');await writeFile(big,bigPe(MB*1024*1024));
  assert.equal((await alice.importPublish({repository:repo,file:big,programPath:PROGRAM,name:'big.exe',analysis:false})).state,'published');
  const checkedOut=await alice.checkout(repo,pooled);await bob.checkout(repo,writer);

  // Another client publishes a few small changes: the pooled copy falls behind.
  for(let i=0;i<5;i++){await comment(bob,writer,'0x'+(0x402000+0x1000*(i+1)).toString(16),'v'+(i+2));assert.equal((await bob.checkin(repo,writer,'v'+(i+2))).state,'published');}

  const adopted=await timed(()=>alice.adopt(repo,pooled));
  assert.deepEqual([adopted.value.version,adopted.value.latestVersion,adopted.value.modified,adopted.value.checkoutId],[6,6,false,checkedOut.checkoutId],'the same checkout, at the latest version');
  assert.equal(await readComment(alice,pooled,'0x407000'),'v6');
  const checkout=await timed(()=>alice.checkout(repo,fresh));
  assert.equal(checkout.value.version,6);
  t.diagnostic(`program ${MB} MB raw; adopt after 5 publications ${adopted.ms} ms; new checkout ${checkout.ms} ms; copy ${Math.round(await size(fresh.root)/1048576)} MB on disk`);

  // Unpublished changes stay with their session.
  await comment(alice,pooled,'0x40b000','local');
  await assert.rejects(alice.adopt(repo,pooled),(e:{code?:string})=>{assert.equal(e.code,'native.modified');return true;});
  assert.equal(await alice.checkin(repo,pooled,'local').then(r=>r.state),'published');
  // So do files only the copy holds (context scripts).
  await mkdir(join(pooled.root,'ghidra_scripts'),{recursive:true});await writeFile(join(pooled.root,'ghidra_scripts','Mine.java'),'// local');
  await assert.rejects(alice.adopt(repo,pooled),(e:{code?:string;message?:string})=>{assert.equal(e.code,'native.modified');assert.match(String(e.message),/Mine\.java/);return true;});
  await rm(join(pooled.root,'ghidra_scripts'),{recursive:true});
  assert.equal((await alice.adopt(repo,pooled)).version,7);
});
