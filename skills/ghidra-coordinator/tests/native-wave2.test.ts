import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp,readFile,rm,stat,writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {nativeInputs} from '../src/native-inputs.js';
import {JvmNativeGhidra,nativeRuntime} from '../src/native/index.js';
import {Coordinator} from '../src/core/coordinator.js';
import {Research} from '../src/research.js';
import {ProgramFiles} from '../src/program-files.js';
import {Debugger} from '../src/debugger.js';
import {VersionTracking} from '../src/version-tracking.js';
import {FakeHub} from './hub-fakes.js';
import {createCliFixture} from '@eyeauras/cli-factory/testing';
import type {CommandContext} from '@eyeauras/cli-factory';
import {AnalysisStorage,analysisDirectory} from '../src/analysis-storage.js';
import {compileTestServer,startTestServer,tinyPe,type TestServer} from './native-wc-fixture.js';

// Real Ghidra on disposable data: loader inputs at the first import, research through helper scripts in the worker,
// program export, file-level helpers on the GZF and changes compare against the base version.
// INSIGHT_TEST_GUI=1 also starts a GUI worker (it opens a window).
const home=process.env.INSIGHT_TEST_GHIDRA_HOME,java=process.env.INSIGHT_TEST_JAVA;
const skip=!home||!java?'Native wave 2 test: set INSIGHT_TEST_GHIDRA_HOME and INSIGHT_TEST_JAVA':false;
const PORT=24210;

test('loader inputs, export, helpers and changes compare work on a native working copy',{skip,timeout:1_800_000},async t=>{
  const directory=await mkdtemp(join(tmpdir(),'insight-wave2-'));
  let server:TestServer|undefined,core:Coordinator|undefined;
  const layers:JvmNativeGhidra[]=[];
  t.after(async()=>{await core?.dispose();await Promise.all(layers.map(l=>l.close()));await server?.stop();await rm(directory,{recursive:true,force:true,maxRetries:5,retryDelay:500});});
  const inputs=await nativeInputs({java,ghidraHome:home});
  const hub=new FakeHub('tester.HOST',inputs.fingerprint),project=await hub.project('demo');
  hub.ensureGhidra=async fingerprint=>({host:'127.0.0.1',port:PORT,runtimeFingerprint:fingerprint});
  const hubStatus=hub.status.bind(hub);
  hub.status=async()=>{const value=await hubStatus();value.ghidra.port=PORT;return value;};
  server=await startTestServer(inputs,await compileTestServer(inputs,join(directory,'server')),join(directory,'data'),PORT,project.repository,join(directory,'server-home'));
  const native=new JvmNativeGhidra(await nativeRuntime(inputs,join(directory,'helpers'),join(directory,'temp'),undefined,'alice.HOSTA'));layers.push(native);
  core=new Coordinator({hub:async()=>hub,native:async()=>({native,runtimeFingerprint:inputs.fingerprint}),analysis:join(directory,'analysis'),cacheBase:join(directory,'roaming'),project:'demo'});
  const research=new Research(core),files=new ProgramFiles(core);
  const pe=join(directory,'tiny.exe');await writeFile(pe,tinyPe());

  // Explicit loader inputs reach Ghidra's loader: language, compiler spec and image base.
  const opened=await core.open({file:pe,session:'new',analysis:true,loader:{language:'x86:LE:32:default',compilerSpec:'windows',imageBase:'10000000',loader:'PeLoader'}});
  assert.equal(opened.published,true);assert.deepEqual([(opened as {analysis?:unknown}).analysis,(opened as {version?:unknown}).version],['published',2],'raw version 1, then the analysis as version 2 (#219)');
  assert.equal(opened.latestVersion,undefined);assert.equal(opened.modified,undefined);
  const s={session:opened.session,target:opened.target};
  const readScript={code:'import ghidra.app.script.GhidraScript; public class ReadOnlyCount extends GhidraScript {public void run(){ println(""+currentProgram.getFunctionManager().getFunctionCount()); }}'};
  const read=await research.mutate(s,'/run_script_inline',readScript);
  assert.equal(read.state,'completed');assert.equal('sharedState' in read,false);
  const afterRead=await core.status(s);assert.ok('modified' in afterRead&&!afterRead.modified);
  const view=await research.read(s,'/research_view',{}) as Record<string,unknown>;
  assert.equal(view.language,'x86:LE:32:default');assert.equal(view.compiler,'windows');
  const renamed=await research.edit(s,'10001010','function.name','alpha');
  assert.equal(renamed.value,'alpha');

  // Auto Version Tracking carries the unpublished rename into another working copy of version 1 (#195).
  const other=await core.open({target:s.target,session:'new'});
  const t2={session:other.session,target:other.target};
  assert.notEqual((await research.function(t2,'10001010')).name,'alpha');
  // Correlation for review (#220): Ghidra's correlators by Ghidra's names, with Ghidra's options, in the caller's order.
  const tracking=new VersionTracking(core),stages:string[]=[];
  type Option={type:string;default:unknown;choices?:string[]};
  const catalog=(await tracking.options()).value as {correlators:{name:string;options:Record<string,Option>}[];auto_version_tracking_options:string[];auto_version_tracking_details:Record<string,Option>};
  const bytes=catalog.correlators.find(c=>c.name==='Exact Function Bytes Match');
  assert.deepEqual(bytes?.options['Function Minimum Size'],{type:'int',default:10},JSON.stringify(catalog).slice(0,2000));
  // An enum option is set by the name of one of its constants.
  const enumerated=catalog.correlators.find(c=>Object.values(c.options).some(o=>o.choices))!;
  const [enumName,enumOption]=Object.entries(enumerated.options).find(([,o])=>o.choices)!;
  const withEnum=await tracking.create(t2,s,{summary:true,correlators:[enumerated.name],options:{[enumerated.name]:{[enumName]:enumOption.choices!.at(-1)}}});
  assert.ok((withEnum.value as {match_sets:{correlator:string}[]}).match_sets.some(m=>m.correlator===enumerated.name),JSON.stringify(withEnum.value).slice(0,1000));
  assert.equal('items' in (withEnum.value as object),false);
  const duplicates='Auto Version Tracking Options.Run Duplicate Function Correlator';
  assert.ok(catalog.auto_version_tracking_options.includes(duplicates),JSON.stringify(catalog.auto_version_tracking_options));
  const abortCreate=new AbortController();
  await assert.rejects(tracking.create(t2,s,{correlators:['Exact Function Bytes Match','Exact Function Mnemonics Match']},
    {signal:abortCreate.signal,progress:()=>abortCreate.abort()}),/cancelled|aborted/i);
  assert.equal((await tracking.list(t2)).items.length,1);
  const created=await tracking.create(t2,s,{correlators:['Exact Function Bytes Match','Exact Function Mnemonics Match'],options:{'Exact Function Bytes Match':{'Function Minimum Size':1}}},{progress:line=>stages.push(line)});
  const sets=(created.value as {match_sets:{correlator:string}[]}).match_sets.map(m=>m.correlator).filter(n=>/Exact/.test(n));
  assert.deepEqual(sets,['Exact Function Bytes Match','Exact Function Mnemonics Match'],JSON.stringify(created.value).slice(0,2000));
  assert.ok(stages.some(l=>/^Correlator 1\/2 Exact Function Bytes Match: \d+ matches/.test(l)),stages.join('\n'));
  await assert.rejects(tracking.create(t2,s,{correlators:['No Such Correlator']}),/Unknown correlator No Such Correlator/);
  const functionName='Apply Markup Options.Function Name';
  assert.ok(catalog.auto_version_tracking_options.includes(functionName));
  assert.ok(catalog.auto_version_tracking_details[functionName]?.choices?.includes('ADD_AS_PRIMARY'));
  assert.equal(catalog.auto_version_tracking_details[duplicates]?.default,true);
  const counts=await tracking.read(t2,created.tracking,'matches',{summary:true});
  assert.equal((counts.value as {total:number}).total,(created.value as {total:number}).total);
  const pair=(created.value as {items:{source:string;destination:string}[]}).items[0]!;
  const addresses={source_address:pair.source,destination_address:pair.destination};
  await tracking.read(t2,created.tracking,'markup',addresses);
  await tracking.decide(t2,created.tracking,{...addresses,decision:'accepted'});
  await assert.rejects(tracking.apply(t2,s,{[functionName]:'INVALID_ENUM_VALUE'}),/takes one of/);
  await assert.rejects(tracking.apply(t2,s,{[duplicates]:'true'}),/needs a boolean/);
  const ac=new AbortController(),worker=await core.withWorker(t2,async w=>w),track=worker.track!.bind(worker);
  worker.track=(...args)=>{const sent=track(...args);ac.abort();return sent;};
  const cancelled=await tracking.apply(t2,s,undefined,{signal:ac.signal});
  worker.track=track;
  assert.equal(cancelled.state,'cancelled');assert.equal('next' in cancelled,false);
  assert.notEqual((await research.function(t2,'10001010')).name,'alpha');
  assert.equal((await research.mutate(t2,'/run_script_inline',readScript)).state,'completed');
  const applied=await tracking.apply(t2,s,{[duplicates]:false,[functionName]:'ADD_AS_PRIMARY'});
  assert.equal(applied.state,'applied');assert.ok(Number(applied.value.accepted)>0,JSON.stringify(applied.value));
  assert.match(String(applied.value.status),/completed successfully/);
  assert.notEqual(applied.value.withAppliedMarkup,0);
  const used=applied.value.options as Record<string,unknown>;
  assert.equal(used[duplicates],false);assert.equal(used[functionName],'ADD_AS_PRIMARY');assert.ok(Object.keys(used).length>5,JSON.stringify(used));
  assert.ok(!(applied.value.matchSets as {correlator:string}[]).some(m=>/Duplicate/.test(m.correlator)),JSON.stringify(applied.value));
  await assert.rejects(tracking.apply(t2,s,{'Run Everything':true}),/Unknown Auto Version Tracking option/);
  assert.equal((await research.function(t2,'10001010')).name,'alpha');
  // A script can fail after modifying the copy. A cancelled script must not poison the next request.
  for(const [name,body] of [
    ['FailAfterEdit','setEOLComment(toAddr(0x10001010L),"partial edit"); throw new IllegalStateException("fixture");'],
    ['CancelScript','monitor.cancel(); monitor.checkCancelled();'],
  ]){
    const code=`import ghidra.app.script.GhidraScript; public class ${name} extends GhidraScript {public void run() throws Exception { ${body} }}`;
    await assert.rejects(research.mutate(t2,'/run_script_inline',{code}),/Edits may remain/);
  }
  assert.equal((await research.mutate(t2,'/run_script_inline',readScript)).state,'completed');
  await core.close(t2,{release:true,force:true});
  // Both contexts in one session (the #220 report): another target of the session takes the names.
  const pe2=join(directory,'tiny2.exe');await writeFile(pe2,Buffer.concat([tinyPe(),Buffer.from('overlay')]));
  const second=await core.open({file:pe2,session:s.session,analysis:true,loader:{language:'x86:LE:32:default',compilerSpec:'windows',imageBase:'10000000',loader:'PeLoader'}});
  const t4={session:s.session,target:second.target};
  assert.notEqual((await research.function(t4,'10001010')).name,'alpha');
  await core.dispose(); // Restart both workers from the saved copies in the same session.
  const cold=await new VersionTracking(core).apply(t4,s,undefined,{},true);
  assert.equal(cold.state,'applied');assert.equal(cold.value.accepted,undefined);
  assert.equal((await research.function(t4,'10001010')).name,'alpha');
  await core.close(t4,{release:true,force:true});

  // Program export: a GZF of the working copy, including the unpublished rename.
  const gzf=join(directory,'out','program.gzf');
  await files.exportProgram(s,gzf);
  assert.ok((await stat(gzf)).size>1000);
  assert.equal((await readFile(gzf)).subarray(0,2).length,2);
  const exporters=await files.exporters(s) as unknown as {value:{items:{name:string}[]}};
  assert.ok(exporters.value.items.some(e=>/Ascii|C\/C\+\+|Binary/i.test(e.name)),JSON.stringify(exporters.value.items.map(e=>e.name)));
  const loaders=await files.loaders(pe) as unknown as {supported:{name:string}[]};
  assert.ok(loaders.supported.some(l=>/Portable Executable/.test(l.name)),JSON.stringify(loaders.supported.map(l=>l.name)));

  // FID and BSim on one long-lived helper host: repeated queries open the caller's database each time and leave nothing behind.
  const fid=await files.write(s,'fid-build',{library:'tiny',version:'1'},join(directory,'fid')) as unknown as {value:Record<string,unknown>};
  assert.equal(fid.value.format,'FID');
  for(let i=0;i<2;i++){
    const query=await files.databaseQuery(s,'fid-query',join(directory,'fid','database.fidb'),{threshold:14.6}) as unknown as {value:Record<string,unknown>};
    assert.ok(Array.isArray(query.value.items),JSON.stringify(query.value));
  }
  const bsim=await files.write(s,'bsim-build',{library:'tiny'},join(directory,'bsim')) as unknown as {value:Record<string,unknown>};
  assert.equal(bsim.value.format,'BSim/H2');
  for(let i=0;i<2;i++){
    const query=await files.databaseQuery(s,'bsim-query',join(directory,'bsim','database.mv.db'),{function:'10001010',limit:20,similarity:0.7,significance:0}) as unknown as {value:Record<string,unknown>};
    assert.ok(Array.isArray(query.value.items),JSON.stringify(query.value));
  }

  // Changes compare: the working copy against version 1 shows the rename; the worker keeps no comparison program.
  const changes=await research.crossRead(s,'base','/sdk/changes',{categories:['symbols']}) as Record<string,unknown>;
  assert.ok(JSON.stringify(changes).includes('10001010'),JSON.stringify(changes).slice(0,2000));
  const programs=await research.read(s,'/list_open_programs',{}).catch(()=>undefined);
  if(programs)assert.ok(!JSON.stringify(programs).includes('__insight_peer'));
  // After an IO failure (#198): Ghidra's next-save preparation failed, as when the disk filled up. The merge still
  // saves and publishes. A second copy at version 1 with its own edit is refreshed later.
  const third=await core.open({target:s.target,session:'new'}),t3={session:third.session,target:third.target};
  const behind=await core.open({target:s.target,session:'new'});
  await research.edit(t3,'10001000','comment.eol','edit of another copy');
  const broken=`import ghidra.app.script.GhidraScript;
public class Broken extends GhidraScript { public void run() throws Exception {
  var handle=db.DBHandle.class.getDeclaredField("bufferMgr");handle.setAccessible(true);
  var source=db.buffers.BufferMgr.class.getDeclaredField("sourceFile");source.setAccessible(true);
  var file=(db.buffers.LocalManagedBufferFile)source.get(handle.get(((ghidra.program.database.ProgramDB)currentProgram).getDBHandle()));
  var task=db.buffers.LocalManagedBufferFile.class.getDeclaredField("preSaveTask");task.setAccessible(true);
  var wait=db.buffers.LocalManagedBufferFile.class.getDeclaredMethod("waitForPreSave",ghidra.util.task.TaskMonitor.class);wait.setAccessible(true);wait.invoke(file,monitor);
  var pre=db.buffers.LocalManagedBufferFile.class.getDeclaredField("preSaveFile");pre.setAccessible(true);
  var failed=db.buffers.LocalManagedBufferFile.class.getDeclaredField("preSaveFailed");failed.setAccessible(true);
  pre.set(file,null);failed.set(file,true);task.set(file,null);
  if(file.canSave())throw new IllegalStateException("pre-save still available");
} }`;
  const ran=await core.request(s,'POST','/run_script_inline',{code:broken}) as {success?:unknown};
  assert.equal(ran.success,true,JSON.stringify(ran));
  await research.edit(s,'10001010','comment.eol','after an IO failure');
  assert.deepEqual(await core.merge(s),{...s,state:'published',version:3});
  const lagging={session:behind.session,target:behind.target};
  assert.deepEqual(await core.merge(lagging),{...lagging,state:'unchanged',version:2});
  await core.close(lagging,{release:true});

  // A merge that failed part-way leaves Ghidra's hidden index entry ".ghidra.<name>.merge"; the refresh still merges.
  const leftover=`import ghidra.app.script.GhidraScript;
public class Leftover extends GhidraScript { public void run() throws Exception {
  var df=currentProgram.getDomainFile();
  var fs=((ghidra.framework.data.DefaultProjectData)df.getParent().getProjectData()).getPrivateFileSystem();
  var allocate=ghidra.framework.store.local.LocalFileSystem.class.getDeclaredMethod("allocateItemStorage",String.class,String.class);allocate.setAccessible(true);
  allocate.invoke(fs,df.getParent().getPathname(),ghidra.framework.store.local.LocalFileSystem.HIDDEN_ITEM_PREFIX+df.getName()+".merge");
} }`;
  const planted=await core.request(t3,'POST','/run_script_inline',{code:leftover}) as {success?:unknown};
  assert.equal(planted.success,true,JSON.stringify(planted));
  assert.equal((await core.refresh(t3) as {state:string}).state,'updated');
  await core.close(t3,{release:true,force:true});
  const unchanged=await research.crossRead(s,'base','/sdk/changes',{categories:['symbols']});
  assert.ok(!JSON.stringify(unchanged).includes('10001010'),JSON.stringify(unchanged).slice(0,2000));

  if(process.env.INSIGHT_TEST_GUI==='1'){
    await core.setMode(s,'gui');
    const info=await core.request(s,'GET','/mcp/instance_info',{}) as Record<string,unknown>;
    assert.ok(info&&typeof info==='object',JSON.stringify(info));
    assert.equal((await research.function(s,'10001010')).name,'alpha');
    // A check-in from the GUI worker with a newer version on the server goes through Ghidra's own merge window, which
    // closes by itself when nothing conflicts.
    const beside=await core.open({target:s.target,session:'new'}),u={session:beside.session,target:beside.target};
    await research.edit(u,'10001000','comment.eol','published beside the window');
    const published=await core.merge(u) as {state:string;version:number};assert.equal(published.state,'published');
    await research.edit(s,'10001010','comment.plate','from the window');
    assert.deepEqual(await core.merge(s),{...s,state:'published',version:published.version+1});
    assert.match(JSON.stringify((await research.function(s,'10001000')).comments),/published beside the window/);
    assert.match(JSON.stringify((await research.function(s,'10001010')).comments),/from the window/);
    // Ghidra's Debugger tool starts in the same GUI worker with its Python agents prepared.
    const debug=new Debugger(core);
    const status=await debug.read(s,'status',{}) as {value:Record<string,unknown>};
    assert.equal(status.value.debugger_active,true);
    const offers=await debug.read(s,'launch_offers',{limit:100,offset:0}) as {value:{items:{title:string}[]}};
    assert.ok(offers.value.items.length>0,JSON.stringify(offers.value));
    // Opening the program in a GUI tool writes tool/program state into the copy, so it is released with force.
    await core.close(s,{release:true,force:true});return;
  }
  await core.close(s,{release:true});

  // A restored copy of the same checkout can reuse its local check-in counter and lose the next edit.
  const fixture=await createCliFixture(t,{applicationId:'insight-cli',profiles:[{name:'default',permissions:['ReadOnly','Update']}]});
  const context=async()=>({appArguments:fixture.appArguments,profile:await fixture.profileStore.get(),signal:new AbortController().signal,
    cwd:fixture.root,environment:{},fetch:globalThis.fetch} as unknown as CommandContext);
  const machine=(c:CommandContext)=>new Coordinator({hub:async()=>hub,native:async()=>({native,runtimeFingerprint:inputs.fingerprint}),
    analysis:analysisDirectory(c),cacheBase:fixture.root,project:'demo',gcIntervalMinutes:0});
  const storage=new AnalysisStorage(fixture.profileStore,async()=>core!.dispose());
  const original=await context(),input=join(fixture.root,'move.exe');
  await writeFile(input,Buffer.concat([tinyPe(),Buffer.from('storage fixture')]));
  core=machine(original);
  const openedForMove=await core.open({file:input,session:'new',analysis:true});
  const moved={session:openedForMove.session,target:openedForMove.target};
  assert.equal(openedForMove.version,2);
  await storage.migrate(original,join(fixture.root,'new disk'),false,false,true);
  const selected=await context();
  core=machine(selected);
  await new Research(core).edit(moved,'00401010','comment.eol','first text');
  assert.equal((await core.merge(moved)).version,3);
  await assert.rejects(storage.rollback(selected),/stale Ghidra checkouts/);
  core=machine(await context());
  const afterMove=new Research(core);
  await afterMove.edit(moved,'00401010','comment.eol','second text');
  assert.equal((await core.merge(moved)).version,4);
  const independent=await core.open({target:moved.target,session:'new'});
  const note=await afterMove.comment({session:independent.session,target:moved.target},'00401010','eol');
  assert.ok('text' in note&&note.text==='second text',JSON.stringify(note));
});
