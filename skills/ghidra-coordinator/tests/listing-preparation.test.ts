// Unanalyzed shared targets (#213): Listing reads report their coverage, open shows the state, prepare runs in the worker.
import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdir,mkdtemp,rm,writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {createCliFixture} from '@eyeauras/cli-factory/testing';
import {createInsightCli} from '../src/cli.js';
import {AuditStore,auditCommand} from '../src/activity-audit.js';
import {mergeAudit} from '../src/merge-audit.js';
import {regions,sparseListing} from '../src/listing-preparation.js';
import {FakeHub,fakeFile} from './hub-fakes.js';
import {FeatureNative,isHelperCall,scriptArgs,scriptClass} from './wave2-fakes.js';
import {cliFixture} from './ledger-fixture.js';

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

test('open and status show an unanalyzed program and the prepare step; an analyzed one adds nothing',async t=>{
  const w=await world(t);
  const analyzed=await w.open('analyzed.exe');
  assert.equal('listing' in analyzed.opened,false);
  w.native.listing=sparse;
  const dump=await w.open('dump.exe');
  const listing=dump.opened.listing;
  assert.deepEqual([listing.state,listing.analyzed,listing.instructions,listing.executableBytes],['sparse',false,225,52_428_800]);
  assert.match(listing.warning,/not evidence of absence/);
  assert.match(listing.next,new RegExp(`analysis prepare --session ${dump.opened.session} --target ${dump.opened.target}`));
  assert.equal((await w.json(['ghidra','status',...dump.selected])).listing?.state,'sparse');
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

test('analysis coverage reads the native state; analysis prepare runs in the worker and leaves publishing to merge',async t=>{
  const w=await world(t),{opened,selected}=await w.open('dump.exe');
  w.native.listing={...sparse,blocks:[{name:'.text'}]};
  const coverage=await w.json(['ghidra','analysis','coverage',...selected,'--blocks']);
  assert.deepEqual([coverage.state,coverage.target,coverage.request],['sparse',opened.target,{blocks:true}]);
  const prepared=await w.json(['ghidra','analysis','prepare',...selected,'--include','.text, 0x140100000-0x1401fffff','--exclude','.vmp0,.vmp1','--analysis','none']);
  assert.deepEqual(w.native.prepares,[{include:['.text','0x140100000-0x1401fffff'],exclude:['.vmp0','.vmp1'],analysis:'none'}]);
  assert.deepEqual([prepared.state,prepared.sharedState,prepared.value],['prepared','unpublished',{instructions:{before:0,after:10}}]);
  assert.match(prepared.next,/ghidra merge/);
  await w.json(['ghidra','analysis','prepare',...selected]);
  assert.deepEqual(w.native.prepares[1],{include:[],exclude:[],analysis:'default'});
  const refused=await w.f.run(w.app,['ghidra','analysis','prepare',...selected,'--analysis','all','--json']);
  assert.notEqual(refused.exitCode,0);assert.match(refused.stderr,/default or none/);
  assert.equal(w.native.prepares.length,2);
});

test('region lists take block names and inclusive ranges; the sparse summary is only for a sparse state',()=>{
  assert.deepEqual(regions(undefined,'--include'),[]);
  assert.deepEqual(regions('.text,  .vmp0 ,140001000-140002fff',''),['.text','.vmp0','140001000-140002fff']);
  assert.throws(()=>regions(' , ','--exclude'),/memory blocks or START-END/);
  assert.throws(()=>regions('my block','--exclude'),/neither a memory block name nor/);
  const s={session:'s_000000000001',target:'t_'+'a'.repeat(32)};
  assert.equal(sparseListing({state:'prepared'},s),undefined);
  assert.equal(sparseListing({state:'analyzed'},s),undefined);
  assert.equal(sparseListing(sparse,s)?.state,'sparse');
});

test('prepare stages are recorded in the audit while it runs',async t=>{
  const root=await mkdtemp(join(tmpdir(),'insight-prepare-audit-')),store=new AuditStore(join(root,'audit'));
  t.after(async()=>{store.close();await rm(root,{recursive:true,force:true});});
  const target='t_'+'b'.repeat(32);
  await auditCommand(store,'ghidra analysis prepare',{session:'s_000000000001',target},async()=>{
    const progress=mergeAudit.getStore()!;
    progress('seeds',{pdataFunctions:22000,pdataChained:12,addresses:22012});
    progress('disassembled',{instructions:1_500_000});
    progress('checkin',{baseVersion:1});
    return {state:'prepared'};
  });
  const events=store.list({target}).items.reverse();
  assert.deepEqual(events.map(e=>e.event),['prepare.seeds','prepare.disassembled','command.succeeded']);
  assert.deepEqual([events[0]!.pdataFunctions,events[0]!.pdataChained,events[1]!.instructions,events[2]!.state],[22000,12,1_500_000,'prepared']);
});

test('work submit warns when this machine published no ghidra merge since the task was planned',async t=>{
  const {f,app,target}=await cliFixture(t,24520);
  await f.json(app,['work','create','--plan','demo','--target',target.target,'--name','Fixture']);
  await writeFile(join(f.root,'inventory.json'),JSON.stringify({schema:1,kind:'function-definitions',binarySha256:target.binarySha256,reportedTotal:2,
    functions:[{rva:'0x1000',name:'fixture_a'},{rva:'0x1010',name:'fixture_b'}]}));
  await f.json(app,['work','import','--plan','demo','--file','inventory.json']);
  const submit=async()=>{
    const next=await f.json(app,['work','next','--plan','demo','--worker','author','--count','1']) as any,lease=next.result.lease;
    const handoff=await f.json(app,['work','handoff','--lease',lease]) as any;
    await writeFile(join(f.root,'fixture.cpp'),'int fixture() { return 7; }\n');
    await writeFile(join(f.root,'contract.json'),JSON.stringify({signature:'int fixture()',abi:'fixture',inputs:'none',outputs:'int 7',memoryEffects:'none',errors:'none',
      threading:'fixture',nondeterminism:'none',recheck:'fixture',unknowns:[],dependencies:[],observations:[],inferences:[],rejectedIdeas:[]}));
    await writeFile(join(f.root,'submission.json'),JSON.stringify({functions:[{id:handoff.functions[0].id,source:'fixture.cpp',contract:'contract.json'}]}));
    return await f.json(app,['work','submit','--lease',lease,'--file','submission.json']) as any;
  };
  const first=await submit();
  assert.equal(first.result.task.status,'submitted');
  assert.equal(first.warning?.code,'work.noGhidraPublication');
  // A published merge recorded by this profile's audit after the next task was planned: no warning.
  const next=await f.json(app,['work','next','--plan','demo','--worker','author','--count','1']) as any;
  await f.json(app,['work','release','--lease',next.result.lease]);
  const store=new AuditStore(join(f.appArguments.AppDataDirectory,'audit'));
  try{await auditCommand(store,'ghidra merge',{},async()=>({state:'published',version:2}));}finally{store.close();}
  const second=await submit();
  assert.equal(second.result.task.status,'submitted');
  assert.equal(second.warning,undefined);
});
