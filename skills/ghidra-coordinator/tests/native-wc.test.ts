import test from 'node:test';
import assert from 'node:assert/strict';
import {jvmArguments,jvmEnvironment,parseReply,repositoryRequest,type NativeRuntime} from '../src/native/jvm.js';
import {bridgeRequest} from '../src/native/worker.js';
import {checkoutStatus,versionResult} from '../src/native/ghidra.js';
import {tinyPe} from './native-wc-fixture.js';

const runtime:NativeRuntime={java:'/jdk/bin/java',ghidraHome:'/ghidra',classpath:'/classes:/ghidra.jar',jvm:['-Dextension=1'],user:'alice.HOSTA',temp:'/temp'};

test('every Ghidra JVM runs as the client user with private directories and no password',()=>{
  const args=jvmArguments(runtime,'/temp/op-1','InsightWcOps');
  assert.ok(args.includes('-Duser.name=alice.HOSTA'));
  assert.ok(args.includes('-Djava.awt.headless=true'));
  assert.ok(args.includes('-Duser.home=/temp/op-1')&&args.some(a=>a.startsWith('-Dapplication.settingsdir=')));
  assert.deepEqual(args.slice(-4),['-Dextension=1','-cp','/classes:/ghidra.jar','InsightWcOps']);
  assert.ok(!args.some(a=>/password|token|GHIDRA_SERVER/i.test(a)));
  assert.equal(jvmArguments(runtime,'/t','InsightWcWorker',{gui:true,args:['{}']}).includes('-Djava.awt.headless=false'),true);
  assert.equal(jvmArguments(runtime,'/t','InsightWcWorker',{args:['{}']}).at(-1),'{}');
});

test('JVM environment keeps platform essentials and drops caller secrets',()=>{
  const env=jvmEnvironment('/temp/w',{GHIDRA_MCP_FILE_ROOT:'/copy'},{PATH:'/bin',GHIDRA_MCP_AUTH_TOKEN:'secret',GHIDRA_SERVER_PASSWORD:'p',SystemRoot:'C:\\Windows'});
  assert.equal(env.PATH,'/bin');assert.equal(env.SystemRoot,'C:\\Windows');assert.equal(env.HOME,'/temp/w');assert.equal(env.GHIDRA_MCP_FILE_ROOT,'/copy');
  assert.equal(env.GHIDRA_MCP_AUTH_TOKEN,undefined);assert.equal(env.GHIDRA_SERVER_PASSWORD,undefined);
  assert.deepEqual(repositoryRequest({host:'h',port:13101,runtimeFingerprint:'fp',repository:'insight_1'}),{host:'h',port:13101,repository:'insight_1'});
});

test('helper replies: the last tagged line wins and refusals keep their code',()=>{
  assert.deepEqual(parseReply('noise\nINSIGHT_WC {"state":"x"}\nINSIGHT_WC {"state":"published","version":2}\n'),{state:'published',version:2});
  for(const code of ['busy','not_found','modified','invalid','unavailable'])
    assert.throws(()=>parseReply(`INSIGHT_WC {"error":"${code}","message":"m"}`),(e:{code?:string;message?:string})=>e.code==='native.'+code&&e.message==='m');
  assert.throws(()=>parseReply('INSIGHT_WC {"error":"weird","message":"m"}'),(e:{code?:string})=>e.code==='native.failed');
  assert.throws(()=>parseReply('',"line\nException: boom\n"),(e:{code?:string;message?:string})=>e.code==='native.failed'&&/boom/.test(e.message!));
});

test('results are mapped to the contract',()=>{
  assert.deepEqual(checkoutStatus({checkedOut:true,version:3,latestVersion:4,modified:true,checkoutId:'7'}),{checkedOut:true,version:3,latestVersion:4,modified:true,checkoutId:'7'});
  assert.deepEqual(versionResult({state:'unchanged',version:4},['published','unchanged']),{state:'unchanged',version:4});
  assert.deepEqual(versionResult({state:'conflict',conflicts:1,summary:'s'},['published','unchanged']),{state:'conflict',conflicts:1,summary:'s'});
});

test('bridge parameters follow the observed schema',()=>{
  const descriptor={path:'/save_program',method:'GET',params:[{name:'program',source:'query'}]};
  const save=bridgeRequest('http://127.0.0.1:5000/','POST','/save_program',{program:'/t.bin'},descriptor);
  assert.equal(save.init.method,'GET');assert.equal(save.url.searchParams.get('program'),'/t.bin');assert.equal('body' in save.init,false);
  const rename=bridgeRequest('http://127.0.0.1:5000/','POST','/rename_function',{program:'/t.bin',old_name:'a',new_name:'b'},
    {path:'/rename_function',method:'POST',params:[{name:'old_name',source:'body'},{name:'new_name',source:'body'},{name:'program',source:'query'}]});
  assert.equal(rename.url.search,'?program=%2Ft.bin');assert.deepEqual(JSON.parse(String((rename.init as {body:string}).body)),{old_name:'a',new_name:'b'});
  assert.equal(bridgeRequest('http://127.0.0.1:5000/','GET','/x',{n:2}).url.search,'?n=2');
});

test('the native fixture is a well-formed PE32',()=>{
  const pe=tinyPe();
  assert.equal(pe.toString('latin1',0,2),'MZ');assert.equal(pe.toString('latin1',pe.readUInt32LE(0x3c),pe.readUInt32LE(0x3c)+4),'PE\0\0');
  assert.equal(pe.readUInt16LE(0x44),0x14c);assert.equal(pe[0x200],0xe8);
});

test('worker startup waits for a complete UTF-8 line and detaches before normal replies',async()=>{
  const {PassThrough}=await import('node:stream'),{EventEmitter}=await import('node:events');
  const {workerReady}=await import('../src/native/worker.js'),{Tail}=await import('../src/native/jvm.js');
  const proc=Object.assign(new EventEmitter(),{stdout:new PassThrough()});
  const ready=workerReady(proc as unknown as import('node:child_process').ChildProcess,new Tail());
  const bytes=Buffer.from('log\nINSIGHT_WC_READY {"name":"Ω"}\r\n'),at=bytes.indexOf('Ω')+1;
  proc.stdout.write(bytes.subarray(0,at));proc.stdout.write(bytes.subarray(at,-1));
  assert.equal(proc.stdout.listenerCount('data'),1);
  proc.stdout.write('\n');assert.deepEqual(await ready,{name:'Ω'});
  assert.equal(proc.stdout.listenerCount('data'),0);assert.equal(proc.listenerCount('close'),0);
  const early=workerReady(proc as unknown as import('node:child_process').ChildProcess,new Tail());
  proc.stdout.write('INSIGHT_WC {"error":"invalid","message":"early failure"}\n');
  await assert.rejects(early,/early failure/);assert.equal(proc.stdout.listenerCount('data'),0);
});
