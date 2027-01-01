import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdir,readdir,readFile,stat,writeFile} from 'node:fs/promises';
import {dirname,join} from 'node:path';
import {createCliFixture} from '@eyeauras/cli-factory/testing';
import {createInsightCli} from '../src/cli.js';
import {FakeHub,fakeFile} from './hub-fakes.js';
import {FeatureNative,helperArgs,isHelperCall,scriptArgs,scriptClass} from './wave2-fakes.js';
import {hostError} from '../src/native/host.js';
import {loaderRequest} from '../src/native/ghidra.js';
import {debuggerEnvironment} from '../src/native/worker.js';

type App=Parameters<Awaited<ReturnType<typeof createCliFixture>>['json']>[0];
async function world(t:Parameters<typeof createCliFixture>[0]) {
  const f=await createCliFixture(t,{applicationId:'insight-cli',profiles:[{name:'default',permissions:['ReadOnly','Update','Destructive']}]});
  const home=join(f.root,'ghidra');await mkdir(join(home,'Ghidra','Features','Base','ghidra_scripts'),{recursive:true});
  await writeFile(join(home,'Ghidra','Features','Base','ghidra_scripts','HelloScript.java'),'//@category Examples\nclass HelloScript {}');
  const hub=new FakeHub(),native=new FeatureNative(home);
  const app=f.createApplication(runtime=>createInsightCli({runtime,hub:async()=>hub,native:async()=>({native,runtimeFingerprint:'fp-1'})}));
  const open=async(name:string,extra:string[]=[])=>{
    const input=await fakeFile(f.root,name,'bytes of '+name);
    const opened=await f.json(app,['ghidra','open',input.path,'--session','new',...extra]) as {session:string;target:string};
    return {...opened,selected:['--session',opened.session,'--target',opened.target]};
  };
  const failure=async(args:string[])=>{const r=await f.run(app,[...args,'--json']);assert.notEqual(r.exitCode,0,r.stdout);return JSON.parse(r.stderr).error as {code:string;message:string};};
  return {f,app:app as App,hub,native,home,open,failure,json:(args:string[])=>f.json(app,args) as Promise<Record<string,any>>};
}

test('open --analysis publishes the raw first import, then analyzes the working copy and merges it (#219)',async t=>{
  const w=await world(t);
  const opened=await w.open('a.exe',['--analysis']) as Record<string,unknown>;
  // The fake analysis changes nothing, so the merge is Ghidra's `unchanged`; the answer reports the merge's own state.
  assert.deepEqual([opened.published,opened.analysis],[true,'unchanged']);
  assert.deepEqual(w.native.analyses,[{include:[],exclude:[]}],'the whole program, in the working copy');
  assert.equal([...w.native.base.items.values()][0]!.versions[0]!.analysis,'false','version 1 is the raw import');
  // Not this machine's import: nothing to analyze.
  assert.equal((await w.json(['ghidra','open','--target',String(opened.target),'--session','new','--analysis'])).analysis,'skipped');
  assert.equal(w.native.analyses.length,1);
  // A failed analysis keeps version 1 and says how to finish.
  w.native.analyzeReply=new Error('Ghidra ran out of memory.');
  const input=await fakeFile(w.f.root,'b.exe','bytes of b');
  const failed=await w.failure(['ghidra','open',input.path,'--session','new','--analysis']);
  assert.match(failed.message,/out of memory\. Version 1 \(the raw import\) is published\. Initial analysis failed .*Run ghidra analysis run --session s_\w+ --target t_\w+, then ghidra merge/);
});

test('open passes explicit loader inputs to the first import and validates them',async t=>{
  const w=await world(t);
  await w.open('a.exe',['--language','x86:LE:32:default','--compiler-spec','windows','--image-base','0x10000000','--loader','PeLoader','--loader-options','{"Load System Libraries From Disk":false}']);
  assert.deepEqual(w.native.loaders,[{language:'x86:LE:32:default',compilerSpec:'windows',imageBase:'10000000',loader:'PeLoader',loaderOptions:{'Load System Libraries From Disk':false}}]);
  await w.open('b.exe');assert.equal(w.native.loaders[1],undefined);
  const input=await fakeFile(w.f.root,'c.exe','c');
  for(const [args,message] of [[['--compiler-spec','windows'],/needs --language/],[['--loader-options','{}'],/needs --loader/],
    [['--image-base','xyz'],/hexadecimal/],[['--loader','PeLoader','--loader-options','[1]'],/JSON object|wrong/i],[['--loader','PeLoader','--loader-options','{"a":{}}'],/string, number or boolean/]] as const){
    const error=await w.failure(['ghidra','open',input.path,'--session','new',...args]);
    assert.match(error.message,message);
  }
  assert.equal(w.native.loaders.length,2);
});

test('program export writes a GZF of the saved working copy and never overwrites',async t=>{
  const w=await world(t),a=await w.open('a.exe'),output=join(w.f.root,'out','a.gzf');
  const result=await w.json(['ghidra','program','export',...a.selected,'--output',output]);
  assert.equal(result.state,'exported');assert.equal(result.format,'GZF');assert.equal(await readFile(output,'utf8'),'gzf of /'+a.target+'.bin');
  assert.equal(result.sha256,undefined);
  assert.equal((await w.failure(['ghidra','program','export',...a.selected,'--output',output])).code,'coordinator.exists');
  const exported=w.native.requests.filter(r=>r.path==='/export_program');
  assert.equal(exported.length,1);assert.equal(exported[0]!.parameters.program_name,'/'+a.target+'.bin');
});

test('formats, type archives, libraries and capabilities run file-level helpers on a working-copy GZF',async t=>{
  const w=await world(t),a=await w.open('a.exe'),input=await fakeFile(w.f.root,'probe.bin','probe');
  w.native.helperReply=(main,request)=>request.operation==='loaders'?{supported:[{name:'PE'}]}:request.output?{state:'exported',main}:{items:[{name:'Ascii'}],snapshot:request.snapshot};
  const loaders=await w.json(['ghidra','formats','loaders','--input',input.path]);
  assert.deepEqual(loaders.supported,[{name:'PE'}]);
  const exporters=await w.json(['ghidra','formats','exporters',...a.selected]);
  assert.deepEqual(exporters.value.items,[{name:'Ascii'}]);
  await assert.rejects(stat(String(exporters.value.snapshot)),'the GZF snapshot is removed after the helper');
  const out=join(w.f.root,'export');
  const exported=await w.json(['ghidra','formats','export',...a.selected,'--exporter','Ascii','--output-directory',out,'--ranges','[{"start":"0x401000","end":"0x401010"}]']);
  assert.equal(exported.state,'exported');assert.deepEqual(exported.files,['program.out']);
  const call=w.native.helpers.find(h=>h.request.operation==='export')!;
  assert.equal(call.main,'InsightSdkFiles');assert.deepEqual(call.request.ranges,[{start:'0x401000',end:'0x401010'}]);assert.equal(call.request.exporter,'Ascii');
  assert.equal((await w.failure(['ghidra','formats','export',...a.selected,'--exporter','Ascii','--output-directory',out])).code,'coordinator.exists');
  const types=await w.json(['ghidra','types','archive-export',...a.selected,'--types','["/MyStruct"]','--output-directory',join(w.f.root,'types')]);
  assert.deepEqual(types.files,['types.gdt']);
  assert.equal((await w.failure(['ghidra','types','archive-export',...a.selected,'--types','["MyStruct"]','--output-directory',join(w.f.root,'t2')])).code,'coordinator.invalid');
  const fid=await w.json(['ghidra','libraries','build-fid',...a.selected,'--library','libc','--library-version','1','--output-directory',join(w.f.root,'fid')]);
  assert.deepEqual(fid.files,['database.fidb']);assert.equal(w.native.helpers.at(-1)!.main,'InsightFunctionDatabases');
  const query=await w.json(['ghidra','libraries','fid-query',...a.selected,'--database',input.path]);
  assert.equal(w.native.helpers.at(-1)!.request.operation,'fid-query');assert.equal(w.native.helpers.at(-1)!.request.database,input.path);assert.equal(query.target,a.target);
  // A failing helper leaves no half-written output directory, so the same command can run again.
  w.native.helperReply=()=>{throw Object.assign(new Error('exporter refused'),{code:'native.invalid'});};
  const failed=join(w.f.root,'failed');
  assert.equal((await w.failure(['ghidra','formats','export',...a.selected,'--exporter','Bad','--output-directory',failed])).code,'native.invalid');
  await assert.rejects(stat(failed));
  w.native.helperReply=(_m,request)=>({kind:request.kind,items:[]});
  const capabilities=await w.json(['ghidra','extensions','capabilities','--kind','languages','--limit','5']);
  assert.equal(capabilities.kind,'languages');assert.equal(w.native.helpers.at(-1)!.request.operation,'extension-inventory');
  assert.equal((await w.failure(['ghidra','extensions','capabilities','--kind','compilers'])).code,'coordinator.invalid');
});

test('changes compare diffs the working copy against its base version, or another context, inside the worker',async t=>{
  const w=await world(t),a=await w.open('a.exe'),b=await w.open('b.exe');
  // An unchanged copy equals its base: the worker is not asked.
  const before=w.native.requests.length;
  const clean=(await w.json(['ghidra','changes','compare',...a.selected])).value;
  assert.equal(clean.scope.categories.length,8);
  assert.deepEqual({...clean,scope:undefined},{base_version:1,modified:false,categories:[],complete:true,read_only:true,scope:undefined});
  assert.equal(w.native.requests.length,before);
  for(const copy of w.native.base.copies.values())copy.modified=true;
  // A changed copy: the worker opens the base version from its repository (no export, no imported peer) and diffs there.
  const base=await w.json(['ghidra','changes','compare',...a.selected,'--categories','["bytes"]']);
  const value=base.value as Record<string,any>;
  assert.deepEqual(value.categories,[]);assert.equal(value.modified,true);assert.deepEqual(value.scope.categories,['bytes']);
  assert.equal(value.helper,'InsightSdkScript');assert.equal(value.operation,'/sdk/changes');assert.equal(value.base_version,1);
  assert.deepEqual(value.parameters,{categories:['bytes'],base_version:1});assert.equal(base.other,'base');
  assert.deepEqual(w.native.requests.map(r=>r.path).filter(p=>['/export_program','/import_program','/open_program','/close_program','/delete_file'].includes(p)),[]);
  const other=await w.json(['ghidra','changes','compare',...a.selected,'--other-target',b.target,'--other-session',b.session]);
  assert.deepEqual(other.other,{session:b.session,target:b.target});
  assert.ok(w.native.requests.some(r=>r.path==='/export_program'&&r.program==='/'+b.target+'.bin'),'the other context exports its working copy');
  assert.equal((await w.failure(['ghidra','changes','compare',...a.selected,'--other-target',a.target])).code,'coordinator.invalid');
});

test('research routes facade-owned queries and inline-script leaves through fixed helpers in the worker',async t=>{
  const w=await world(t),a=await w.open('a.exe');
  // The fake helper echoes its request: the routing is what is checked here.
  await w.json(['ghidra','listing','get-entry-points',...a.selected]);
  const query=w.native.requests.at(-1)!;
  assert.equal(scriptClass(query.parameters),'InsightResearchQueries');assert.equal(scriptArgs(query.parameters).operation,'/get_entry_points');
  await w.json(['ghidra','types','clone-data-type',...a.selected,'--source-type','Foo','--new-name','Bar']);
  const clone=w.native.requests.filter(r=>isHelperCall(r.path,r.parameters)).at(-1)!;
  assert.equal(scriptClass(clone.parameters),'InsightCopyType');
  assert.deepEqual(helperArgs(clone.parameters).map(v=>Buffer.from(v,'base64').toString()),['Foo','Bar']);
  await w.json(['ghidra','documentation','apply',...a.selected,'--document','{"target_address":"0x401000"}']);
  const documentation=w.native.requests.filter(r=>isHelperCall(r.path,r.parameters)).at(-1)!;
  assert.equal(scriptClass(documentation.parameters),'InsightApplyDocumentation');assert.deepEqual(scriptArgs(documentation.parameters),{target_address:'0x401000'});
  const scripts=await w.json(['ghidra','scripts','list',...a.selected,'--filter','hello']);
  assert.deepEqual(scripts.value.items,[{script:'installation:Features/Base/HelloScript.java',name:'HelloScript.java',language:'Java',origin:'installation',category:'Examples'}]);
  // Agent scripts run in the worker without the bridge's time limit (#213); the bridge is not asked.
  const ran=await w.json(['ghidra','scripts','run',...a.selected,'--script-name','installation:Features/Base/HelloScript.java','--args','a b','--timeout-minutes','240']);
  assert.deepEqual(w.native.scripts.at(-1),{path:join(w.home,'Ghidra','Features','Base','ghidra_scripts','HelloScript.java'),args:'a b',timeoutMinutes:240});
  assert.equal(w.native.requests.some(r=>r.path==='/run_ghidra_script'&&!isHelperCall(r.path,r.parameters)),false);
  assert.deepEqual([ran.value.script_name,ran.value.console_output],['installation:Features/Base/HelloScript.java','ran']);
  const inline=await w.json(['ghidra','scripts','run-inline',...a.selected,'--code','class X extends GhidraScript { public void run() {} }']);
  assert.deepEqual(w.native.scripts.at(-1),{code:'class X extends GhidraScript { public void run() {} }',args:'',timeoutMinutes:60},'60 minutes by default');
  assert.equal((await w.failure(['ghidra','scripts','run-inline',...a.selected,'--code','class Z extends GhidraScript {}','--timeout-minutes','0'])).code,'coordinator.invalid');assert.equal(inline.value.console_output,'ran');
  for(const script of [ran,inline]){assert.equal(script.state,'completed');assert.equal('sharedState' in script,false);}
  w.native.scriptReply={success:false,console_output:'',failure:'java.lang.IllegalStateException: boom'};
  assert.match((await w.failure(['ghidra','scripts','run-inline',...a.selected,'--code','class Y extends GhidraScript {}'])).message,/rejected or incomplete/);
  w.native.scriptReply={success:true,console_output:'ran'};
  assert.equal((await w.failure(['ghidra','scripts','run',...a.selected,'--script-name','../../evil.java'])).code,'coordinator.invalid');
  w.native.extensionRoots=[join(w.f.root,'module')];
  await w.json(['ghidra','analysis','configure-analyzer',...a.selected,'--name','Stack','--enabled','true']);
  assert.ok(w.native.requests.some(r=>isHelperCall(r.path,r.parameters)&&scriptClass(r.parameters)==='InsightAnalyzerOptions'),'managed analyzer options are registered first');
  const archive=join(w.f.root,'types.gdt');await writeFile(archive,'gdt');
  const imported=await w.json(['ghidra','types','archive-import',...a.selected,'--input',archive,'--types','["/T"]']);
  assert.equal(imported.state,'applied');
  const sdk=w.native.requests.filter(r=>isHelperCall(r.path,r.parameters)).at(-1)!;
  assert.equal(scriptClass(sdk.parameters),'InsightSdkScript');assert.equal((scriptArgs(sdk.parameters).parameters as Record<string,unknown>).input_path,archive);
});

test('save-all saves running contexts of a session and diagnostics report hub, runtime and workers',async t=>{
  const w=await world(t),a=await w.open('a.exe'),saved=await w.json(['ghidra','save-all','--session',a.session]);
  assert.deepEqual(saved.items,[{target:a.target,state:'saved'}]);
  await w.json(['ghidra','close',...a.selected]);
  assert.deepEqual((await w.json(['ghidra','save-all','--session',a.session])).items,[]);
  const d=await w.json(['ghidra','diagnostics','lifecycle']);
  assert.equal(d.hub.state,'available');assert.equal(d.native.state,'ready');assert.equal(d.native.ghidraHome,w.home);
  assert.deepEqual(d.contexts.map((c:{target:string;state:string;worker:string})=>[c.target,c.state,c.worker]),[[a.target,'closed','stopped']]);
  w.hub.available=false;
  assert.equal((await w.json(['ghidra','diagnostics','lifecycle','--session',a.session])).hub.state,'unavailable');
});

test('UI commands switch the context to a GUI worker and shape the bridge answers',async t=>{
  const w=await world(t),a=await w.open('a.exe'),program='/'+a.target+'.bin';
  w.native.replies.set('/tool/running_tools',()=>({count:1,tools:[{name:'CodeBrowser',has_program_manager:true,current_program:program,open_programs:[program]}]}));
  const tools=await w.json(['ghidra','ui','tools',...a.selected]);
  assert.deepEqual(tools.value.tools,[{name:'CodeBrowser',hasProgramManager:true,current:{session:a.session,target:a.target},open:[{session:a.session,target:a.target}]}]);
  assert.equal(w.native.requests.at(-1)!.mode,'gui');
  assert.equal((await w.json(['sessions','status',a.session])).contexts[0].mode,'gui');
  const plugins=await w.json(['ghidra','plugins','set',...a.selected,'--plugin','my.Plugin','--enabled','true']);
  assert.deepEqual(plugins.value.request,{plugin:'my.Plugin',enabled:true,operation:'set'});
  assert.equal((await w.failure(['ghidra','plugins','set',...a.selected,'--plugin','x','--enabled','yes'])).code,'coordinator.invalid');
  w.native.replies.set('/tool/goto_address',p=>({success:true,address:p.address}));
  assert.equal((await w.json(['ghidra','ui','goto',...a.selected,'--address','0x401000'])).value.address,'0x401000');
});

test('version tracking correlates two working copies and keeps its native session under the destination',async t=>{
  const w=await world(t),a=await w.open('a.exe'),b=await w.open('b.exe');
  w.native.helperReply=(_m,request)=>request.operation==='decide'&&request.decision==='rejected'?{state:'rejected'}:{operation:request.operation,root:request.root};
  const created=await w.json(['ghidra','version-tracking','create',...a.selected,'--source-target',b.target,'--source-session',b.session,'--correlators','Exact Function Bytes Match']);
  assert.match(created.tracking,/^vt_[a-f0-9]{16}$/);assert.deepEqual(created.source,{session:b.session,target:b.target});
  const call=w.native.helpers.at(-1)!;assert.equal(call.main,'InsightVersionTracking');
  assert.ok(String(call.request.root).includes(created.tracking));
  const listed=await w.json(['ghidra','version-tracking','list',...a.selected]);
  assert.deepEqual(listed.items.map((i:{tracking:string})=>i.tracking),[created.tracking]);
  assert.deepEqual((await w.json(['ghidra','version-tracking','list',...b.selected])).items,[]);
  const matches=await w.json(['ghidra','version-tracking','matches',...a.selected,'--tracking',created.tracking]);
  assert.equal(matches.value.operation,'matches');assert.equal(w.native.helpers.at(-1)!.request.limit,100);
  const decided=await w.json(['ghidra','version-tracking','decide',...a.selected,'--tracking',created.tracking,'--source-address','0x401000','--destination-address','0x401000','--decision','accepted']);
  assert.equal(decided.state,'applied');
  assert.equal((await w.failure(['ghidra','version-tracking','decide',...a.selected,'--tracking',created.tracking,'--source-address','0x401000','--destination-address','0x401000','--decision','rejected'])).code,'coordinator.rejected');
  assert.equal((await w.failure(['ghidra','version-tracking','matches',...b.selected,'--tracking',created.tracking])).code,'coordinator.notFound');
  assert.equal((await w.failure(['ghidra','version-tracking','create',...a.selected,'--source-target',a.target,'--correlators','Exact Function Bytes Match'])).code,'coordinator.invalid');
  const parent=String(call.request.root).replace(/[\\/]vt$/,'').replace(/[\\/][^\\/]+$/,'');
  assert.deepEqual(await readdir(parent),[created.tracking],'nothing is left from the refused create');
  assert.equal(created.workflow,'saved-snapshots');
  assert.ok((await w.json(['ghidra','version-tracking','list',...a.selected,'--usage'])).items[0].bytes>0);
  await w.json(['ghidra','version-tracking','matches',...a.selected,'--tracking',created.tracking,'--summary']);
  assert.equal(w.native.helpers.at(-1)!.request.summary,true);
  const remove=['ghidra','version-tracking','delete',...a.selected,'--tracking',created.tracking];
  assert.equal((await w.failure([...remove,'--project','another'])).code,'coordinator.invalid');
  assert.deepEqual(await readdir(parent),[created.tracking]);
  const project=(await w.hub.projects())[0]!;
  assert.equal((await w.json(['ghidra','version-tracking','list',...a.selected,'--project',project.id])).items.length,1);
  await w.json(['ghidra','close',...a.selected,'--release']);
  assert.equal((await w.failure([...remove,'--project',project.name])).code,'coordinator.notFound');
  await w.json(remove);
  assert.deepEqual(await readdir(parent),[]);
});

test('version tracking passes correlators and options to Ghidra by Ghidra\'s names (#220)',async t=>{
  const w=await world(t),a=await w.open('a.exe'),b=await w.open('b.exe');
  const source=['--source-target',b.target,'--source-session',b.session];
  // No correlator is chosen for the caller: Ghidra's names, in the caller's order, with the caller's options only.
  assert.equal((await w.failure(['ghidra','version-tracking','create',...a.selected,...source])).code,'usage');
  await w.json(['ghidra','version-tracking','create',...a.selected,...source,'--correlators','Exact Function Bytes Match, Exact Function Mnemonics Match',
    '--options','{"Exact Function Bytes Match":{"Function Minimum Size":4}}','--limit','5']);
  const call=w.native.helpers.at(-1)!.request;
  assert.deepEqual([call.operation,call.correlators,call.options,call.limit,call.offset],
    ['create',['Exact Function Bytes Match','Exact Function Mnemonics Match'],{'Exact Function Bytes Match':{'Function Minimum Size':4}},5,0]);
  assert.equal((await w.failure(['ghidra','version-tracking','create',...a.selected,...source,'--correlators','X','--options','[1]'])).code,'coordinator.invalid');
  // The catalog is Ghidra's; apply passes Auto Version Tracking options through unchanged.
  w.native.helperReply=(_m,request)=>({operation:request.operation});
  assert.equal((await w.json(['ghidra','version-tracking','options'])).value.operation,'options');
  // A failed create leaves nothing behind.
  w.native.helperReply=()=>{throw new Error('Version Tracking was cancelled; nothing was stored.');};
  await w.failure(['ghidra','version-tracking','create',...a.selected,...source,'--correlators','Exact Function Bytes Match']);
  assert.deepEqual((await w.json(['ghidra','version-tracking','list',...a.selected])).items.length,1);
});

test('archive and sync-policy are gone',async t=>{
  const w=await world(t);
  for(const args of [['ghidra','archive','ingest-program'],['ghidra','sync-policy','get']]){const r=await w.f.run(w.app,[...args,'--session','s_1','--target','t_1']);assert.notEqual(r.exitCode,0);assert.match(r.stderr,/unknown (command|option)/i);}
});

test('the debugger runs in the GUI worker and launches the hub binary staged inside the working copy',async t=>{
  const w=await world(t),a=await w.open('a.exe'),original=await readFile(join(w.f.root,'a.exe'));
  let connected=false;
  w.native.replies.set('/debugger/status',()=>connected?{debugger_active:true,trace_active:true,open_traces:1,target_connected:true,module_count:1,execution_state:'STOPPED',snap:'1'}:{debugger_active:true,trace_active:false,open_traces:0});
  w.native.replies.set('/debugger/launch',p=>{connected=true;return {status:'launched',offer_title:'dbgeng',trace_name:'image.exe',executable_path:p.executable_path,program:p.program};});
  w.native.replies.set('/debugger/registers',()=>({rax:'0x1',rip:'0x401000'}));
  const launched=await w.json(['ghidra','debugger','launch',...a.selected,'--offer','dbgeng']);
  assert.equal(launched.state,'applied');assert.equal(launched.value.trace_name,'image.exe');assert.equal(launched.value.executable_path,undefined);
  const launch=w.native.requests.find(r=>r.path==='/debugger/launch')!;
  assert.equal(launch.mode,'gui');assert.equal(launch.parameters.offer,'dbgeng');assert.equal(launch.parameters.program,'/'+a.target+'.bin');
  const executable=String(launch.parameters.executable_path);
  assert.ok(executable.includes(join('copies',a.target))&&executable.includes('debugger-run'),executable);
  assert.deepEqual(await readFile(executable),original);
  assert.deepEqual((await w.json(['ghidra','debugger','registers',...a.selected])).value,{rax:'0x1',rip:'0x401000'});
  assert.equal((await w.failure(['ghidra','debugger','write-memory',...a.selected,'--address','0x401000','--expect-hex','00','--bytes-hex','0000'])).code,'coordinator.invalid');
  assert.equal((await w.failure(['ghidra','debugger','step',...a.selected,'--kind','sideways'])).code,'coordinator.invalid');
  // Staged copies go away when the debugger stopped (status without a target) and when a new launch replaces them.
  const runs=dirname(dirname(executable));
  connected=false;await w.json(['ghidra','debugger','status',...a.selected]);
  assert.deepEqual(await readdir(runs),[],'a stopped debugger leaves no staged binary');
  await w.json(['ghidra','debugger','launch',...a.selected,'--offer','dbgeng']);connected=false;
  await mkdir(join(runs,'r_000000000000'),{recursive:true});
  await w.json(['ghidra','debugger','launch',...a.selected,'--offer','dbgeng']);
  assert.equal((await readdir(runs)).length,1,'a new launch removes the previous run directory');
});

test('native wave 2 arguments: helper errors, loader requests and GUI debugger environment',async()=>{
  const invalid=hostError({error:'invalid',message:'java.lang.IllegalArgumentException: Unknown loader/exporter option'},'InsightSdkFiles');
  assert.equal((invalid as {code?:string}).code,'native.invalid');assert.match(invalid.message,/^InsightSdkFiles failed: .*Unknown loader\/exporter option/);
  assert.equal((hostError({error:'something_else'}) as {code?:string}).code,'native.failed');
  assert.equal((hostError({error:'busy',message:'open in a worker'}) as {code?:string}).code,'native.busy');
  assert.deepEqual(loaderRequest(undefined),{});
  assert.deepEqual(loaderRequest({language:'x86:LE:32:default',imageBase:'400000',loaderOptions:{a:true}}),{language:'x86:LE:32:default',imageBase:'400000',loaderOptions:{a:true}});
  const runtime={java:'/jdk/bin/java',ghidraHome:'/ghidra',classpath:'/c',jvm:[],user:'u',temp:'/t'};
  assert.deepEqual(await debuggerEnvironment(runtime,'/t/w'),{},'without the pinned agent wheels a GUI worker gets no debugger Python');
});

test('fresh Auto VT reports partial and cancelled outcomes without publication advice',async t=>{
  const w=await world(t),a=await w.open('a.exe'),b=await w.open('b.exe');
  const args=['ghidra','version-tracking','apply',...a.selected,'--source-target',b.target,'--source-session',b.session,'--summary'];
  for(const [reply,state] of [
    [{cancelled:true},'cancelled'],
    [{status:'Auto Version Tracking completed successfully with some apply markup errors. See the log'},'partial'],
    [{status:'Unknown future status'},'completed'],
  ] as const){
    w.native.trackReply=reply;
    const result=await w.json(args);
    assert.equal(result.workflow,'fresh-auto-vt');assert.equal(result.state,state);
    assert.equal(result.next,undefined);assert.deepEqual(result.value,reply);
  }
  w.native.trackReply=new Error('primary failure [suppressed: cleanup]');
  const failed=await w.failure(args);
  assert.match(failed.message,/destination apply .*primary failure .*cleanup/);
  assert.ok(failed.message.includes(a.target));
});

test('derive reads the saved source copy in the worker of the new build and publishes nothing (#224)',async t=>{
  const w=await world(t),now=await w.open('new.exe'),old=await w.open('old.exe');
  const args=['ghidra','derive',...now.selected,'--source-target',old.target,'--source-session',old.session];
  const derived=await w.json(args),request=w.native.derived.at(-1)!;
  assert.equal(derived.state,'derived');assert.deepEqual(derived.carried,{functions:3});assert.match(derived.next,/ghidra merge/);
  assert.equal(request.program,'/'+now.target+'.bin');assert.equal(request.sourceProgram,'/'+old.target+'.bin');
  assert.ok(request.sourceRoot.includes(join('copies',old.target)),request.sourceRoot);
  assert.ok(request.report.includes(join('copies',now.target)),request.report);
  assert.equal(request.mapOnly,false);assert.equal(request.mapOut,undefined);
  // The map alone: a file where the caller wants it, and no advice to publish.
  const mapped=await w.json([...args,'--map-only','--map-out','map.tsv']);
  assert.equal(mapped.state,'mapped');assert.equal(mapped.next,undefined);
  assert.equal(w.native.derived.at(-1)!.mapOnly,true);assert.equal(mapped.map,w.native.derived.at(-1)!.mapOut);assert.match(String(mapped.map),/map\.tsv$/);
  // The two contexts must differ and be open.
  assert.equal((await w.failure(['ghidra','derive',...now.selected,'--source-target',now.target])).code,'coordinator.invalid');
  assert.equal((await w.failure(['ghidra','derive',...now.selected,'--source-target','t_0000'])).code,'coordinator.notFound');
  w.native.deriveReply=Object.assign(new Error('The target has code already'),{code:'native.invalid'});
  assert.match((await w.failure(args)).message,/has code already/);
});
