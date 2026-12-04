import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdir,readdir,readFile,stat,writeFile} from 'node:fs/promises';
import {dirname,join} from 'node:path';
import {createCliFixture} from '@eyeauras/cli-factory/testing';
import {createInsightCli} from '../src/cli.js';
import {FakeHub,fakeFile} from './hub-fakes.js';
import {FeatureNative,scriptArgs,scriptClass} from './wave2-fakes.js';
import {parseHelperReply} from '../src/native/jvm.js';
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
  assert.match(result.sha256,/^[a-f0-9]{64}$/);assert.equal(result.size,(await stat(output)).size);
  assert.equal((await w.failure(['ghidra','program','export',...a.selected,'--output',output])).code,'coordinator.exists');
  const exported=w.native.requests.filter(r=>r.path==='/export_program');
  assert.equal(exported.length,1);assert.equal(exported[0]!.parameters.program_name,'/'+a.target+'.bin');
});

test('formats, type archives, libraries and capabilities run file-level helpers on a working-copy GZF',async t=>{
  const w=await world(t),a=await w.open('a.exe'),input=await fakeFile(w.f.root,'probe.bin','probe');
  w.native.helperReply=(main,request)=>request.operation==='loaders'?{supported:[{name:'PE'}]}:request.output?{state:'exported',main}:{items:[{name:'Ascii'}],snapshot:request.snapshot};
  const loaders=await w.json(['ghidra','formats','loaders','--input',input.path]);
  assert.deepEqual(loaders.supported,[{name:'PE'}]);assert.equal(loaders.sha256,input.sha256);
  const exporters=await w.json(['ghidra','formats','exporters',...a.selected]);
  assert.deepEqual(exporters.value.items,[{name:'Ascii'}]);
  await assert.rejects(stat(String(exporters.value.snapshot)),'the GZF snapshot is removed after the helper');
  const out=join(w.f.root,'export');
  const exported=await w.json(['ghidra','formats','export',...a.selected,'--exporter','Ascii','--output-directory',out,'--ranges','[{"start":"0x401000","end":"0x401010"}]']);
  assert.equal(exported.state,'exported');assert.deepEqual(exported.files.map((f:{name:string})=>f.name),['program.out']);
  const call=w.native.helpers.find(h=>h.request.operation==='export')!;
  assert.equal(call.main,'InsightSdkFiles');assert.deepEqual(call.request.ranges,[{start:'0x401000',end:'0x401010'}]);assert.equal(call.request.exporter,'Ascii');
  assert.equal((await w.failure(['ghidra','formats','export',...a.selected,'--exporter','Ascii','--output-directory',out])).code,'coordinator.exists');
  const types=await w.json(['ghidra','types','archive-export',...a.selected,'--types','["/MyStruct"]','--output-directory',join(w.f.root,'types')]);
  assert.deepEqual(types.files.map((f:{name:string})=>f.name),['types.gdt']);
  assert.equal((await w.failure(['ghidra','types','archive-export',...a.selected,'--types','["MyStruct"]','--output-directory',join(w.f.root,'t2')])).code,'coordinator.invalid');
  const fid=await w.json(['ghidra','libraries','build-fid',...a.selected,'--library','libc','--library-version','1','--output-directory',join(w.f.root,'fid')]);
  assert.deepEqual(fid.files.map((f:{name:string})=>f.name),['database.fidb']);assert.equal(w.native.helpers.at(-1)!.main,'InsightFunctionDatabases');
  const query=await w.json(['ghidra','libraries','fid-query',...a.selected,'--database',input.path]);
  assert.equal(w.native.helpers.at(-1)!.request.operation,'fid-query');assert.equal(query.databaseSha256,input.sha256);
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
  const base=await w.json(['ghidra','changes','compare',...a.selected,'--categories','["bytes"]']);
  assert.deepEqual(w.native.exported.map(e=>[e.programPath,e.version]),[['/'+a.target+'.bin',1]]);
  const value=base.value as Record<string,any>;
  assert.equal(value.helper,'InsightSdkScript');assert.equal(value.operation,'/sdk/changes');assert.match(value.parameters.peer_program,/^\/__insight_peer_[a-f0-9]{32}$/);
  assert.deepEqual(value.parameters.categories,['bytes']);assert.equal(base.other,'base');
  const peer=value.parameters.peer_program,paths=w.native.requests.map(r=>r.path);
  assert.deepEqual(paths.filter(p=>['/import_program','/open_program','/close_program','/delete_file'].includes(p)),['/import_program','/open_program','/close_program','/delete_file']);
  assert.equal(w.native.requests.find(r=>r.path==='/delete_file')!.parameters.filePath,peer);
  const other=await w.json(['ghidra','changes','compare',...a.selected,'--other-target',b.target,'--other-session',b.session]);
  assert.deepEqual(other.other,{session:b.session,target:b.target});
  assert.ok(w.native.requests.some(r=>r.path==='/export_program'&&r.program==='/'+b.target+'.bin'),'the other context exports its working copy');
  assert.equal((await w.failure(['ghidra','changes','compare',...a.selected,'--other-target',a.target])).code,'coordinator.invalid');
});

test('research routes facade-owned queries and inline-script leaves through fixed helpers in the worker',async t=>{
  const w=await world(t),a=await w.open('a.exe');
  // The fake helper echoes its request, which result shaping then refuses: the routing is what is checked here.
  assert.equal((await w.failure(['ghidra','listing','get-entry-points',...a.selected])).code,'coordinator.partial');
  const query=w.native.requests.at(-1)!;
  assert.equal(scriptClass(query.parameters),'InsightResearchQueries');assert.equal(scriptArgs(query.parameters).operation,'/get_entry_points');
  await w.json(['ghidra','types','clone-data-type',...a.selected,'--source-type','Foo','--new-name','Bar']);
  const clone=w.native.requests.filter(r=>r.path==='/run_script_inline').at(-1)!;
  assert.equal(scriptClass(clone.parameters),'InsightCopyType');
  assert.deepEqual(String(clone.parameters.args).split(' ').map(v=>Buffer.from(v,'base64').toString()),['Foo','Bar']);
  await w.json(['ghidra','documentation','apply',...a.selected,'--document','{"target_address":"0x401000"}']);
  const documentation=w.native.requests.filter(r=>r.path==='/run_script_inline').at(-1)!;
  assert.equal(scriptClass(documentation.parameters),'InsightApplyDocumentation');assert.deepEqual(scriptArgs(documentation.parameters),{target_address:'0x401000'});
  const scripts=await w.json(['ghidra','scripts','list',...a.selected,'--filter','hello']);
  assert.deepEqual(scripts.value.items,[{script:'installation:Features/Base/HelloScript.java',name:'HelloScript.java',language:'Java',origin:'installation',category:'Examples'}]);
  w.native.replies.set('/run_ghidra_script',p=>({success:true,script_path:p.script_name,output:'ran'}));
  const ran=await w.json(['ghidra','scripts','run',...a.selected,'--script-name','installation:Features/Base/HelloScript.java']);
  const call=w.native.requests.find(r=>r.path==='/run_ghidra_script')!;
  assert.equal(call.parameters.script_name,join(w.home,'Ghidra','Features','Base','ghidra_scripts','HelloScript.java'));
  assert.equal(ran.value.script_name,'installation:Features/Base/HelloScript.java');assert.equal(ran.value.script_path,undefined);
  assert.equal((await w.failure(['ghidra','scripts','run',...a.selected,'--script-name','../../evil.java'])).code,'coordinator.invalid');
  w.native.extensionRoots=[join(w.f.root,'module')];
  await w.json(['ghidra','analysis','configure-analyzer',...a.selected,'--name','Stack','--enabled','true']);
  assert.ok(w.native.requests.some(r=>r.path==='/run_script_inline'&&scriptClass(r.parameters)==='InsightAnalyzerOptions'),'managed analyzer options are registered first');
  const archive=join(w.f.root,'types.gdt');await writeFile(archive,'gdt');
  const imported=await w.json(['ghidra','types','archive-import',...a.selected,'--input',archive,'--types','["/T"]']);
  assert.equal(imported.state,'applied');
  const sdk=w.native.requests.filter(r=>r.path==='/run_script_inline').at(-1)!;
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
  w.native.replies.set('/tool/running_tools',()=>({count:1,tools:[{name:'CodeBrowser',has_program_manager:true,current_program:'/other.bin',open_programs:[]}]}));
  assert.equal((await w.failure(['ghidra','ui','tools',...a.selected])).code,'coordinator.binding');
  const plugins=await w.json(['ghidra','plugins','set',...a.selected,'--plugin','my.Plugin','--enabled','true']);
  assert.deepEqual(plugins.value.request,{plugin:'my.Plugin',enabled:true,operation:'set'});
  assert.equal((await w.failure(['ghidra','plugins','set',...a.selected,'--plugin','x','--enabled','yes'])).code,'coordinator.invalid');
  w.native.replies.set('/tool/goto_address',p=>({success:true,address:p.address}));
  w.native.replies.set('/get_ui_cursor',()=>({address:{program,address:'401000'},function_unavailable:'none',selection_unavailable:'none',program_unavailable:'none'}));
  assert.equal((await w.json(['ghidra','ui','goto',...a.selected,'--address','0x401000'])).value.address,'0x401000');
  assert.equal((await w.failure(['ghidra','ui','goto',...a.selected,'--address','0x402000'])).code,'coordinator.partial');
});

test('version tracking correlates two working copies and keeps its native session under the destination',async t=>{
  const w=await world(t),a=await w.open('a.exe'),b=await w.open('b.exe');
  w.native.helperReply=(_m,request)=>request.operation==='decide'&&request.decision==='rejected'?{state:'rejected'}:{operation:request.operation,root:request.root};
  const created=await w.json(['ghidra','version-tracking','create',...a.selected,'--source-target',b.target,'--source-session',b.session]);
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
  assert.equal((await w.failure(['ghidra','version-tracking','create',...a.selected,'--source-target',a.target])).code,'coordinator.invalid');
  const parent=String(call.request.root).replace(/[\\/]vt$/,'').replace(/[\\/][^\\/]+$/,'');
  assert.deepEqual(await readdir(parent),[created.tracking],'nothing is left from the refused create');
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
  assert.equal((await w.failure(['ghidra','debugger','resume',...a.selected])).code,'coordinator.disconnected');
  const launched=await w.json(['ghidra','debugger','launch',...a.selected,'--offer','dbgeng']);
  assert.equal(launched.state,'applied');assert.equal(launched.value.trace_name,'image.exe');assert.equal(launched.value.executable_path,undefined);
  const launch=w.native.requests.find(r=>r.path==='/debugger/launch')!;
  assert.equal(launch.mode,'gui');assert.equal(launch.parameters.offer,'dbgeng');assert.equal(launch.parameters.program,'/'+a.target+'.bin');
  const executable=String(launch.parameters.executable_path);
  assert.ok(executable.includes(join('contexts',a.session,a.target,'debugger-run')),executable);
  assert.deepEqual(await readFile(executable),original);
  assert.deepEqual(w.native.traces.at(-1),{operation:'bind_new',name:'image.exe',target:a.target,context:a.session+'/'+a.target,owned_root:dirname(dirname(dirname(executable)))});
  assert.equal((await w.failure(['ghidra','debugger','launch',...a.selected])).code,'coordinator.busy');
  assert.deepEqual((await w.json(['ghidra','debugger','registers',...a.selected])).value,{rax:'0x1',rip:'0x401000'});
  w.native.replies.set('/debugger/registers',()=>({rax:'one'}));
  assert.equal((await w.failure(['ghidra','debugger','registers',...a.selected])).code,'coordinator.partial');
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

test('native wave 2 arguments: helper replies, loader requests and GUI debugger environment',async()=>{
  assert.deepEqual(parseHelperReply('InsightSdkFiles','log line\n{"value":{"items":[1]}}\n',''),{items:[1]});
  assert.throws(()=>parseHelperReply('InsightSdkFiles','{"error":"native_sdk_file_failed"}','INFO noise\njava.lang.IllegalArgumentException: Unknown loader/exporter option\n\tat X'),
    (e:{code?:string;message:string})=>e.code==='native.invalid'&&/Unknown loader\/exporter option/.test(e.message));
  assert.throws(()=>parseHelperReply('InsightVersionTracking','','INFO only'),(e:{code?:string})=>e.code==='native.failed');
  assert.deepEqual(loaderRequest(undefined),{});
  assert.deepEqual(loaderRequest({language:'x86:LE:32:default',imageBase:'400000',loaderOptions:{a:true}}),{language:'x86:LE:32:default',imageBase:'400000',loaderOptions:{a:true}});
  const runtime={java:'/jdk/bin/java',ghidraHome:'/ghidra',classpath:'/c',jvm:[],user:'u',temp:'/t'};
  assert.deepEqual(await debuggerEnvironment(runtime,'/t/w'),{},'without the pinned agent wheels a GUI worker gets no debugger Python');
});
