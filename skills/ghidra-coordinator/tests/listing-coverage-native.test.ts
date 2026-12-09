import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdir,mkdtemp,rm,writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {nativeInputs} from '../src/native-inputs.js';
import {mergeAudit,type MergeAudit} from '../src/merge-audit.js';
import {JvmNativeGhidra,nativeRuntime} from '../src/native/index.js';
import type {NativeWorker,RepositoryRef,WorkingCopy} from '../src/native/contract.js';
import {nativeQuery} from '../src/research.js';
import {compileTestServer,dumpPe,startTestServer,type TestServer} from './native-wc-fixture.js';

// Real Ghidra on disposable data (#213): an unanalyzed dump-shaped PE, analyzed in one working copy without its
// packer-like block, published, and received by another client.
const home=process.env.INSIGHT_TEST_GHIDRA_HOME,java=process.env.INSIGHT_TEST_JAVA;
const skip=!home||!java?'Native listing coverage: set INSIGHT_TEST_GHIDRA_HOME and INSIGHT_TEST_JAVA':false;
const PORT=23390,REPOSITORY='insight_coverage_test',PROGRAM='/t_dump.bin';

type Row=Record<string,any>;
const query=async(w:NativeWorker,operation:string,parameters:Record<string,unknown>={})=>await nativeQuery(w,operation,parameters) as Row;

test('an unanalyzed dump reports sparse coverage; analysis of selected blocks defines them only and merge delivers it',{skip,timeout:1_800_000},async t=>{
  const directory=await mkdtemp(join(tmpdir(),'insight-coverage-'));
  let server:TestServer|undefined;const layers:JvmNativeGhidra[]=[];
  t.after(async()=>{await Promise.all(layers.map(l=>l.close()));await server?.stop();await rm(directory,{recursive:true,force:true,maxRetries:5,retryDelay:500});});
  const inputs=await nativeInputs({java,ghidraHome:home});
  server=await startTestServer(inputs,await compileTestServer(inputs,join(directory,'server')),join(directory,'data'),PORT,REPOSITORY,join(directory,'server-home'));
  const client=async(user:string)=>{
    const layer=new JvmNativeGhidra({...await nativeRuntime(inputs,join(directory,'helpers'),join(directory,'temp-'+user),undefined,user),heap:'768m',hostHeap:'512m'});
    layers.push(layer);return layer;
  };
  const alice=await client('alice.HOSTA'),bob=await client('bob.HOSTB');
  const repo:RepositoryRef={host:'127.0.0.1',port:PORT,runtimeFingerprint:inputs.fingerprint,repository:REPOSITORY};
  const a:WorkingCopy={root:join(directory,'copies','a'),programPath:PROGRAM},b:WorkingCopy={root:join(directory,'copies','b'),programPath:PROGRAM};
  const pe=join(directory,'dump.exe');await writeFile(pe,dumpPe());
  assert.deepEqual(await alice.importPublish({repository:repo,file:pe,programPath:PROGRAM,name:'dump.exe',analysis:false}),{state:'published',version:1});
  await alice.checkout(repo,a);

  const wa=await alice.startWorker(a,'headless');
  try{
    // As imported: no analysis, so Listing reads see almost nothing and say so.
    const raw=await query(wa,'/listing_coverage');
    assert.deepEqual([raw.state,raw.analyzed,raw.instructions,raw.executable_bytes],['sparse',false,0,8192],JSON.stringify(raw));
    // The loader made functions of the .pdata entries without bodies.
    const navigation=await query(wa,'/navigation_diagnostic');
    assert.deepEqual([navigation.functions.sampled,navigation.functions.oneByteBodies],[3,3],JSON.stringify(navigation.functions));
    const before=await query(wa,'/search_instructions',{operand_pattern:'0x1234'});
    assert.deepEqual([before.count,before.scan.complete,before.scan.reason],[0,false,'listing-sparse'],JSON.stringify(before));
    assert.match(before.next,/analysis run/);

    // Ghidra's auto-analysis of everything but the packer section; the stages are traced while it runs.
    const phases:string[]=[];const trace:MergeAudit=phase=>phases.push(phase);
    const analyzed=await mergeAudit.run(trace,()=>wa.analyze!({include:[],exclude:['.vmp0']})) as Row;
    assert.deepEqual(phases,['analyzing','analyzed','saved'],JSON.stringify(analyzed));
    assert.ok(analyzed.instructions.after>=analyzed.instructions.before+12,JSON.stringify(analyzed.instructions));
    assert.equal(analyzed.outside.instructionsCreated,0,'nothing was disassembled in the excluded block');
    assert.deepEqual(analyzed.selected.exclude,['.vmp0']);

    const after=await query(wa,'/listing_coverage');
    assert.deepEqual([after.state,after.analyzed,after.instructions],['analyzed',true,12],JSON.stringify(after));
    assert.equal((await query(wa,'/navigation_diagnostic')).functions.oneByteBodies,0);
    const stores=await query(wa,'/search_instructions',{operand_pattern:'0x1234'});
    assert.deepEqual([stores.count,stores.scan.complete,stores.coverage.state],[2,true,'analyzed'],JSON.stringify(stores));
    assert.deepEqual(stores.matches.map((m:Row)=>m.address),['140001040','140001084']);
    const inF2=await query(wa,'/search_instructions',{function:'0x140001080',operand_pattern:'0x1234'});
    assert.deepEqual([inF2.count,inF2.scan.complete],[1,true],JSON.stringify(inF2));
    const callers=await wa.request('GET','/get_xrefs_to',{program:PROGRAM,address:'0x140001040',limit:10,offset:0}) as Row;
    assert.ok((callers.references as Row[]).some(r=>/140001004/.test(String(r.from_address))),JSON.stringify(callers));

    // An agent's script runs in the worker: its edit lands in the open program, its output and a failure come back.
    const rename=`import ghidra.app.script.GhidraScript;
public class RenameStore extends GhidraScript { public void run() throws Exception {
  getFunctionAt(toAddr(0x140001040L)).setName(getScriptArgs()[0],ghidra.program.model.symbol.SourceType.USER_DEFINED);
  println("renamed "+getScriptArgs()[0]);
} }`;
    const ran=await wa.script!({code:rename,args:'store_a',timeoutMinutes:60}) as Row;
    assert.deepEqual([ran.success,/renamed store_a/.test(String(ran.console_output))],[true,true],JSON.stringify(ran));
    const broken=await wa.script!({code:'public class Broken extends ghidra.app.script.GhidraScript { public void run() { throw new IllegalStateException("boom"); } }',args:'',timeoutMinutes:60}) as Row;
    assert.equal(broken.success,false);assert.match(String(broken.failure),/boom/);
    await assert.rejects(wa.script!({code:'class NotAScript {}',args:'',timeoutMinutes:60}),/extends GhidraScript/);
    // A script that does not compile: the compiler's error reaches the agent.
    const uncompiled=await wa.script!({code:'public class Uncompiled extends ghidra.app.script.GhidraScript { public void run() { undefinedCall(); } }',args:'',timeoutMinutes:60}) as Row;
    assert.equal(uncompiled.success,false);assert.match(String(uncompiled.console_output)+String(uncompiled.failure),/undefinedCall/,JSON.stringify(uncompiled));
    // A script file in a directory Ghidra does not know yet (as a context's ghidra_scripts).
    const scripts=join(directory,'context-scripts');await mkdir(scripts,{recursive:true});
    await writeFile(join(scripts,'CountFunctions.java'),`import ghidra.app.script.GhidraScript;
public class CountFunctions extends GhidraScript { public void run() throws Exception {
  println("functions="+currentProgram.getFunctionManager().getFunctionCount()+" arg="+getScriptArgs()[0]);
} }`);
    const counted=await wa.script!({path:join(scripts,'CountFunctions.java'),args:'x',timeoutMinutes:60}) as Row;
    assert.deepEqual([counted.success,/functions=3 arg=x/.test(String(counted.console_output))],[true,true],JSON.stringify(counted));
    // The fail-safe: at its limit a script's monitor is cancelled; one that checks it stops and the worker stays.
    const waits=`public class Waits extends ghidra.app.script.GhidraScript { public void run() throws Exception {
  while(true){monitor.checkCancelled();Thread.sleep(200);}
} }`;
    const cancelled=await wa.script!({code:waits,args:'',timeoutMinutes:1}) as Row;
    assert.equal(cancelled.success,false);assert.match(String(cancelled.failure),/1-minute limit/);
    assert.ok(cancelled.execution_time_seconds>=59&&cancelled.execution_time_seconds<90,String(cancelled.execution_time_seconds));
    assert.equal(wa.running,true);
  }finally{await wa.stop();}
  assert.deepEqual(await alice.checkin(repo,a,'analyze without .vmp0'),{state:'published',version:2});

  // Another client receives the analyzed Listing with the program.
  assert.equal((await bob.checkout(repo,b)).version,2);
  const wb=await bob.startWorker(b,'headless');
  try{
    const coverage=await query(wb,'/listing_coverage');
    assert.equal(coverage.state,'analyzed',JSON.stringify(coverage));
    assert.equal((await query(wb,'/navigation_diagnostic')).functions.oneByteBodies,0);
    const stores=await query(wb,'/search_instructions',{operand_pattern:'0x1234'});
    assert.deepEqual([stores.count,stores.scan.complete],[2,true]);
    const functions=(await wb.request('GET','/find_functions',{program:PROGRAM}) as Row).functions as Row[];
    assert.equal(functions.find(f=>/140001040/.test(String(f.address)))?.name,'store_a','the script edit was published');
    // A script that ignores its monitor holds the worker until it is killed; the pending script then fails.
    const spins=wb.script!({code:'public class Spins extends ghidra.app.script.GhidraScript { public void run() { while(true){} } }',args:'',timeoutMinutes:60})
      .then(()=>'answered',(error:Error)=>error.message);
    await new Promise(r=>setTimeout(r,5000));
    await wb.kill!();
    assert.match(await spins,/exited before answering/);
    assert.equal(wb.running,false);
  }finally{await wb.stop();}
});
