import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp,rm,writeFile} from 'node:fs/promises';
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
const block=(coverage:Row,name:string)=>(coverage.blocks as Row[]).find(b=>b.name===name)!;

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
    const raw=await query(wa,'/listing_coverage',{blocks:true});
    assert.deepEqual([raw.state,raw.analyzed],['sparse',false],JSON.stringify(raw));
    assert.deepEqual([block(raw,'.text').permissions,block(raw,'.vmp0').permissions],['r-x','rwx']);
    const before=await query(wa,'/search_instructions',{operand_pattern:'0x1234'});
    assert.deepEqual([before.count,before.scan.complete,before.scan.reason],[0,false,'listing-sparse'],JSON.stringify(before));
    assert.match(before.next,/analysis run/);

    // Ghidra's auto-analysis of everything but the packer section; the stages are traced while it runs.
    const phases:string[]=[];const trace:MergeAudit=phase=>phases.push(phase);
    const analyzed=await mergeAudit.run(trace,()=>wa.analyze!({include:[],exclude:['.vmp0']})) as Row;
    assert.deepEqual(phases,['analyzing','analyzed','saved'],JSON.stringify(analyzed));
    assert.ok(analyzed.instructions.after>=analyzed.instructions.before+12,JSON.stringify(analyzed.instructions));
    assert.equal(analyzed.functions.degenerate,0,JSON.stringify(analyzed.functions));
    assert.equal(analyzed.outside.instructionsCreated,0,'nothing was disassembled in the excluded block');
    assert.deepEqual(analyzed.selected.exclude,['.vmp0']);

    const after=await query(wa,'/listing_coverage',{blocks:true});
    assert.deepEqual([after.state,after.analyzed,after.degenerate_functions,block(after,'.vmp0').instructions],['analyzed',true,0,0],JSON.stringify(after));
    const stores=await query(wa,'/search_instructions',{operand_pattern:'0x1234'});
    assert.deepEqual([stores.count,stores.scan.complete,stores.coverage.state],[2,true,'analyzed'],JSON.stringify(stores));
    assert.deepEqual(stores.matches.map((m:Row)=>m.address),['140001040','140001084']);
    const inF2=await query(wa,'/search_instructions',{function:'0x140001080',operand_pattern:'0x1234'});
    assert.deepEqual([inF2.count,inF2.scan.complete],[1,true],JSON.stringify(inF2));
    const callers=await wa.request('GET','/get_xrefs_to',{program:PROGRAM,address:'0x140001040',limit:10,offset:0}) as Row;
    assert.ok((callers.references as Row[]).some(r=>/140001004/.test(String(r.from_address))),JSON.stringify(callers));
  }finally{await wa.stop();}
  assert.deepEqual(await alice.checkin(repo,a,'analyze without .vmp0'),{state:'published',version:2});

  // Another client receives the analyzed Listing with the program.
  assert.equal((await bob.checkout(repo,b)).version,2);
  const wb=await bob.startWorker(b,'headless');
  try{
    const coverage=await query(wb,'/listing_coverage');
    assert.deepEqual([coverage.state,coverage.degenerate_functions],['analyzed',0],JSON.stringify(coverage));
    const stores=await query(wb,'/search_instructions',{operand_pattern:'0x1234'});
    assert.deepEqual([stores.count,stores.scan.complete],[2,true]);
  }finally{await wb.stop();}
});
