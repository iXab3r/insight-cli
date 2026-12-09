// Unanalyzed shared targets (#213): Listing reads report their coverage, open shows the state, analysis runs in the worker.
import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdir,mkdtemp,rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {createCliFixture} from '@eyeauras/cli-factory/testing';
import {createInsightCli} from '../src/cli.js';
import {AuditStore,auditCommand} from '../src/activity-audit.js';
import {mergeAudit} from '../src/merge-audit.js';
import {regions,sparseListing} from '../src/listing-coverage.js';
import {FakeHub,FakeNative,fakeFile} from './hub-fakes.js';
import {Coordinator} from '../src/core/coordinator.js';
import {FeatureNative,isHelperCall,scriptArgs,scriptClass} from './wave2-fakes.js';

const sparse={state:'sparse',analyzed:false,instructions:225,executable_bytes:52_428_800};

async function world(t:Parameters<typeof createCliFixture>[0]) {
  const f=await createCliFixture(t,{applicationId:'insight-cli',profiles:[{name:'default',permissions:['ReadOnly','Update']}]});
  const home=join(f.root,'ghidra');await mkdir(home,{recursive:true});
  const hub=new FakeHub(),native=new FeatureNative(home);
  const app=f.createApplication(runtime=>createInsightCli({runtime,hub:async()=>hub,native:async()=>({native,runtimeFingerprint:'fp-1'})}));
  const json=(args:string[])=>f.json(app,args) as Promise<Record<string,any>>;
  const open=async(name:string)=>{
    const input=await fakeFile(f.root,name,'bytes of '+name);
    const opened=await json(['ghidra','open',input.path,'--session','new']);
    return {opened,selected:['--session',opened.session,'--target',opened.target]};
  };
  const coverageCalls=()=>native.requests.filter(r=>isHelperCall(r.path,r.parameters)&&scriptClass(r.parameters)==='InsightResearchQueries'&&scriptArgs(r.parameters).operation==='/listing_coverage');
  return {f,app,native,json,open,coverageCalls};
}

test('open shows an unanalyzed program and the next step; an analyzed one adds nothing',async t=>{
  const w=await world(t);
  const analyzed=await w.open('analyzed.exe');
  assert.equal('listing' in analyzed.opened,false);
  w.native.listing=sparse;
  const dump=await w.open('dump.exe');
  const listing=dump.opened.listing;
  assert.deepEqual([listing.state,listing.analyzed,listing.instructions,listing.executableBytes],['sparse',false,225,52_428_800]);
  assert.match(listing.warning,/not evidence of absence/);
  assert.match(listing.next,new RegExp(`analysis run --session ${dump.opened.session} --target ${dump.opened.target}`));
});

test('an empty xrefs page on a sparse program is incomplete; a non-empty page reads no coverage',async t=>{
  const w=await world(t),{selected}=await w.open('dump.exe');
  w.native.listing=sparse;const before=w.coverageCalls().length;
  w.native.replies.set('/get_xrefs_to',()=>({references:[],total:0}));
  const empty=await w.json(['ghidra','xrefs','to',...selected,'--address','0x140001000']);
  assert.deepEqual([empty.total,empty.complete,empty.listing.state],[0,false,'sparse']);
  assert.equal(w.coverageCalls().length,before+1);
  w.native.replies.set('/get_xrefs_to',()=>({references:[{from_address:'140002000',type:'UNCONDITIONAL_CALL'}],total:1}));
  const found=await w.json(['ghidra','xrefs','to',...selected,'--address','0x140001000']);
  assert.deepEqual([found.total,'complete' in found,'listing' in found],[1,false,false]);
  assert.equal(w.coverageCalls().length,before+1,'a found reference needs no coverage read');
  // Analyzed: an empty page is an ordinary answer.
  w.native.listing={state:'analyzed',analyzed:true};w.native.replies.set('/get_xrefs_to',()=>({references:[],total:0}));
  const plain=await w.json(['ghidra','xrefs','to',...selected,'--address','0x140001000']);
  assert.deepEqual(['complete' in plain,'listing' in plain],[false,false]);
});

test('analysis run runs in the worker on the selection and leaves publishing to merge',async t=>{
  const w=await world(t),{selected}=await w.open('dump.exe');
  const analyzed=await w.json(['ghidra','analysis','run',...selected,'--include','.text, 0x140100000-0x1401fffff','--exclude','.vmp0,.vmp1']);
  assert.deepEqual(w.native.analyses,[{include:['.text','0x140100000-0x1401fffff'],exclude:['.vmp0','.vmp1']}]);
  assert.deepEqual([analyzed.state,analyzed.sharedState,analyzed.value],['analyzed','unpublished',{instructions:{before:0,after:10}}]);
  assert.match(analyzed.next,/ghidra merge/);
  await w.json(['ghidra','analysis','run',...selected]);
  assert.deepEqual(w.native.analyses[1],{include:[],exclude:[]},'no selection: the whole program');
  const refused=await w.f.run(w.app,['ghidra','analysis','run',...selected,'--exclude','my block','--json']);
  assert.notEqual(refused.exitCode,0);assert.match(refused.stderr,/neither a memory block name/);
  assert.equal(w.native.analyses.length,2);
});

test('region lists take block names and inclusive ranges; the sparse summary is only for a sparse state',()=>{
  assert.deepEqual(regions(undefined,'--include'),[]);
  assert.deepEqual(regions('.text,  .vmp0 ,140001000-140002fff',''),['.text','.vmp0','140001000-140002fff']);
  assert.throws(()=>regions(' , ','--exclude'),/memory blocks or START-END/);
  assert.throws(()=>regions('my block','--exclude'),/neither a memory block name nor/);
  const s={session:'s_000000000001',target:'t_'+'a'.repeat(32)};
  assert.equal(sparseListing({state:'analyzed'},s),undefined);
  assert.equal(sparseListing({state:'defined'},s),undefined,'an earlier analyzed import without the flag');
  assert.equal(sparseListing(sparse,s)?.state,'sparse');
});

test('analysis stages are recorded in the audit while it runs; other phases are not',async t=>{
  const root=await mkdtemp(join(tmpdir(),'insight-analysis-audit-')),store=new AuditStore(join(root,'audit'));
  t.after(async()=>{store.close();await rm(root,{recursive:true,force:true});});
  const target='t_'+'b'.repeat(32);
  await auditCommand(store,'ghidra analysis run',{session:'s_000000000001',target},async()=>{
    const progress=mergeAudit.getStore()!;
    progress('analyzing',{bytes:52_428_800});
    progress('analyzed',{durationMs:5400});
    progress('checkin',{baseVersion:1});
    return {state:'analyzed'};
  });
  const events=store.list({target}).items.reverse();
  assert.deepEqual(events.map(e=>e.event),['analysis.analyzing','analysis.analyzed','command.succeeded']);
  assert.deepEqual([events[0]!.bytes,events[1]!.durationMs,events[2]!.state],[52_428_800,5400,'analyzed']);
});

test('close --kill ends a worker that does not answer; plain close would wait behind its step',async t=>{
  const root=await mkdtemp(join(tmpdir(),'insight-kill-'));
  const hub=new FakeHub(),native=new FakeNative();
  const core=new Coordinator({hub:async()=>hub,native:async()=>({native,runtimeFingerprint:'fp-1'}),analysis:join(root,'a'),cacheBase:join(root,'r'),project:'demo',gcIntervalMinutes:0});
  t.after(async()=>{await core.dispose();await rm(root,{recursive:true,force:true});});
  const file=await fakeFile(join(root,'in'),'dump.exe','dump');
  const opened=await core.open({file:file.path,session:'new'}),s={session:opened.session,target:opened.target};
  await core.request(s,'POST','/set',{field:'x',value:'unsaved'});
  // Its rejection is taken at once: it settles while close runs.
  const stuck=core.request(s,'GET','/hang').then(()=>'answered',(error:Error)=>error.message);
  await new Promise(resolve=>setTimeout(resolve,100));// the step is running in the worker
  assert.deepEqual(await core.close(s,{kill:true}),{...s,state:'closed',released:false});
  assert.match(await stuck,/exited before answering/);
  assert.equal((await core.contexts()).find(r=>r.session===s.session)?.worker,'stopped');
});
