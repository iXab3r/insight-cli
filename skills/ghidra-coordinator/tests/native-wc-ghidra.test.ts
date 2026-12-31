import test from 'node:test';
import assert from 'node:assert/strict';
import {cp,mkdir,mkdtemp,rm,stat,writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {nativeInputs} from '../src/native-inputs.js';
import {mergeAudit,type MergeAudit} from '../src/merge-audit.js';
import {JvmNativeGhidra,nativeRuntime} from '../src/native/index.js';
import type {NativeWorker,RepositoryRef,WorkingCopy} from '../src/native/contract.js';
import {compileTestServer,startTestServer,dumpPe,tinyPe,type TestServer} from './native-wc-fixture.js';

// Real Ghidra on disposable data: a no-auth Ghidra Server started here, two clients with their own user names.
const home=process.env.INSIGHT_TEST_GHIDRA_HOME,java=process.env.INSIGHT_TEST_JAVA;
const skip=!home||!java?'Native working-copy test: set INSIGHT_TEST_GHIDRA_HOME and INSIGHT_TEST_JAVA':false;
const PORT=23350,MOVED=23360,REPOSITORY='insight_wc_test',PROGRAM='/t_wc.bin';

const brief=(s:{version:number;latestVersion:number;modified:boolean})=>({version:s.version,latestVersion:s.latestVersion,modified:s.modified});
async function rejectsWith(promise:Promise<unknown>,code:string){await assert.rejects(promise,(e:{code?:string})=>{assert.equal(e.code,code);return true;});}

test('working copies publish, merge, refuse conflicts, re-bind and release with native Ghidra',{skip,timeout:1_800_000},async t=>{
  const directory=await mkdtemp(join(tmpdir(),'insight-wc-'));
  let server:TestServer|undefined;
  const layers:JvmNativeGhidra[]=[];
  t.after(async()=>{await Promise.all(layers.map(l=>l.close()));await server?.stop();await rm(directory,{recursive:true,force:true,maxRetries:5,retryDelay:500});});
  const inputs=await nativeInputs({java,ghidraHome:home});
  const classes=await compileTestServer(inputs,join(directory,'server'));
  server=await startTestServer(inputs,classes,join(directory,'data'),PORT,REPOSITORY,join(directory,'server-home-1'));
  const client=async(user:string)=>{
    const runtime=await nativeRuntime(inputs,join(directory,'helpers'),join(directory,'temp-'+user),undefined,user);
    const layer=new JvmNativeGhidra({...runtime,heap:'512m',hostHeap:'512m'});layers.push(layer);return layer;
  };
  const alice=await client('alice.HOSTA'),bob=await client('bob.HOSTB');
  let repo:RepositoryRef={host:'127.0.0.1',port:PORT,runtimeFingerprint:inputs.fingerprint,repository:REPOSITORY};
  const a:WorkingCopy={root:join(directory,'copies','a'),programPath:PROGRAM},b:WorkingCopy={root:join(directory,'copies','b'),programPath:PROGRAM};
  const call=(w:NativeWorker,method:'GET'|'POST',path:string,p:Record<string,unknown>={})=>w.request(method,path,{program:PROGRAM,...p}) as Promise<Record<string,unknown>>;
  const edit=async(n:JvmNativeGhidra,copy:WorkingCopy,action:(w:NativeWorker)=>Promise<unknown>)=>{
    // Unsaved edits are reported by the worker until a save writes them into the copy.
    const w=await n.startWorker(copy,'headless');try{await action(w);assert.equal(await w.changed?.(),true);await w.save();assert.equal(await w.changed?.(),false);}finally{await w.stop();}
  };
  const rename=(n:JvmNativeGhidra,copy:WorkingCopy,from:string,to:string)=>edit(n,copy,async w=>assert.equal((await call(w,'POST','/rename_function',{old_name:from,new_name:to})).status,'success'));
  const view=async(n:JvmNativeGhidra,copy:WorkingCopy)=>{
    const w=await n.startWorker(copy,'headless');
    try{
      const functions=(await call(w,'GET','/find_functions')).functions as {name:string;address:string}[];
      const comment=(await call(w,'GET','/get_comment',{address:'0x401000'})).eol??null;
      return {names:Object.fromEntries(functions.map(f=>[f.address,f.name])),comment};
    }finally{await w.stop();}
  };

  // First writer wins; the second import is discarded.
  const pe=join(directory,'tiny.exe');await writeFile(pe,tinyPe());
  assert.equal(await alice.exists(repo,PROGRAM),false);
  assert.deepEqual(await alice.importPublish({repository:repo,file:pe,programPath:PROGRAM,name:'tiny.exe',analysis:true}),{state:'published',version:1});
  assert.deepEqual(await bob.importPublish({repository:repo,file:pe,programPath:PROGRAM,name:'tiny.exe',analysis:false}),{state:'exists',version:1});
  assert.equal(await bob.exists(repo,PROGRAM),true);

  // Checkouts are idempotent and owned by each client's user.
  const first=await alice.checkout(repo,a);
  assert.deepEqual({...first,checkoutId:null},{checkedOut:true,version:1,latestVersion:1,modified:false,checkoutId:null});
  assert.equal((await alice.checkout(repo,a)).checkoutId,first.checkoutId);
  assert.equal((await bob.checkout(repo,b)).version,1);
  assert.equal((await view(alice,a)).names['00401010'],'FUN_00401010');

  // Non-conflicting edits on both sides: the second check-in merges natively.
  await rename(alice,a,'FUN_00401010','alpha_from_alice');
  await edit(bob,b,async w=>assert.equal((await call(w,'POST','/set_comment',{address:'0x401000',comment:'note from bob',type:'eol'})).status,'success'));
  assert.equal((await alice.status(repo,a)).modified,true);
  assert.deepEqual(await alice.checkin(repo,a,'alice renames'),{state:'published',version:2});
  assert.deepEqual(await alice.checkin(repo,a,'alice renames'),{state:'unchanged',version:2});
  assert.deepEqual(brief(await bob.status(repo,b)),{version:1,latestVersion:2,modified:true});
  const phases:{phase:string;data?:Record<string,unknown>}[]=[];
  const trace:MergeAudit=(phase,data)=>phases.push({phase,data});
  await assert.rejects(mergeAudit.run(trace,()=>bob.checkin(repo,{...b,root:join(directory,'absent-copy')},'fixture')));
  assert.ok(phases.some(e=>e.phase==='nativeFailure'&&typeof e.data?.exception==='string'));
  phases.length=0;
  assert.deepEqual(await mergeAudit.run(trace,()=>bob.checkin(repo,b,'bob comments')),{state:'published',version:3});
  const checkin=phases.find(e=>e.phase==='checkin')?.data;
  assert.deepEqual([checkin?.baseVersion,checkin?.latestVersion],[1,2]);
  assert.ok(Number(checkin?.nativePid)>0&&Number(checkin?.javaThreadId)>0&&Number(checkin?.nativeAtMs)>0);
  assert.ok(phases.some(e=>e.phase==='resolverDone'&&typeof e.data?.resolver==='string'),JSON.stringify(phases));
  const merged=await view(bob,b);
  assert.equal(merged.names['00401010'],'alpha_from_alice');assert.equal(merged.comment,'note from bob');
  assert.deepEqual(await alice.update(repo,a),{state:'updated',version:3});
  assert.deepEqual(await alice.update(repo,a),{state:'current',version:3});
  assert.equal((await view(alice,a)).comment,'note from bob');

  // Conflicting renames: Ghidra would ask a person, so nothing is decided and the copy keeps its work.
  await rename(alice,a,'FUN_00401020','gamma_from_alice');
  await rename(bob,b,'FUN_00401020','gamma_from_bob');
  assert.deepEqual(await alice.checkin(repo,a,'alice gamma'),{state:'published',version:4});
  phases.length=0;
  const refused=await mergeAudit.run(trace,()=>bob.checkin(repo,b,'bob gamma'));
  assert.equal(refused.state,'conflict');
  assert.ok(phases.some(e=>e.phase==='resolverFailed'&&e.data?.exception));
  assert.deepEqual(brief(await bob.status(repo,b)),{version:3,latestVersion:4,modified:true});
  assert.equal((await bob.update(repo,b)).state,'conflict');
  assert.equal((await view(bob,b)).names['00401020'],'gamma_from_bob');
  const discarded=await bob.discard(repo,b);
  assert.deepEqual({...discarded,checkoutId:null},{checkedOut:true,version:4,latestVersion:4,modified:false,checkoutId:null});
  assert.equal((await view(bob,b)).names['00401020'],'gamma_from_alice');

  // A running worker holds its copy through Ghidra's project lock.
  const worker=await alice.startWorker(a,'headless');
  try{
    await rejectsWith(alice.checkin(repo,a,'busy'),'native.busy');
    const other=new JvmNativeGhidra(alice.runtime);layers.push(other);await rejectsWith(other.update(repo,a),'native.busy');
    assert.equal((await alice.status(repo,a)).version,4);
    await assert.rejects(alice.startWorker(a,'headless'));
  }finally{await worker.stop();}

  // The server moves to another port: the copy re-binds and keeps its unpublished edits.
  await rename(alice,a,'entry','entry_from_alice');
  await server.stop();server=undefined;
  server=await startTestServer(inputs,classes,join(directory,'data'),MOVED,REPOSITORY,join(directory,'server-home-2'));
  repo={...repo,port:MOVED};
  assert.deepEqual(brief(await alice.status(repo,a)),{version:4,latestVersion:4,modified:true});
  assert.equal((await alice.checkout(repo,a)).modified,true);
  assert.deepEqual(await alice.checkin(repo,a,'after move'),{state:'published',version:5});
  assert.deepEqual(await bob.update(repo,b),{state:'updated',version:5});
  assert.equal((await view(bob,b)).names['00401000'],'entry_from_alice');

  // A check-in whose reply was lost after the server committed it: the copy still has its old base and its changes
  // (simulated by restoring the copy as it was before the check-in). Repeating merge finds its own version and
  // publishes nothing again.
  await rename(alice,a,'entry_from_alice','entry_lost_reply');
  const before=join(directory,'before-checkin');await cp(a.root,before,{recursive:true});
  assert.deepEqual(await alice.checkin(repo,a,'lost reply'),{state:'published',version:6});
  await rm(a.root,{recursive:true,force:true});await cp(before,a.root,{recursive:true});
  // (The server's checkout record names version 6, as after a real lost reply: the server advances it when it creates the version. The copy's own base is 5.)
  assert.deepEqual([(await alice.status(repo,a)).latestVersion,(await alice.status(repo,a)).modified],[6,true]);
  assert.deepEqual(await alice.checkin(repo,a,'lost reply'),{state:'published',version:6});
  assert.deepEqual(brief(await alice.status(repo,a)),{version:6,latestVersion:6,modified:false});
  assert.deepEqual(await alice.checkin(repo,a,'lost reply'),{state:'unchanged',version:6});
  assert.equal((await view(alice,a)).names['00401000'],'entry_lost_reply');

  // Files only the copy holds stop an unforced release too: a context script, and another program in its project
  // (as saved with Save As in the GUI). Without them the unmodified copy is released.
  await mkdir(join(b.root,'ghidra_scripts'));await writeFile(join(b.root,'ghidra_scripts','Mine.java'),'// context script\n');
  await assert.rejects(bob.release(repo,b,false),(e:{code?:string;message?:string})=>{assert.equal(e.code,'native.modified');assert.match(String(e.message),/ghidra_scripts\/Mine\.java/);return true;});
  await rm(join(b.root,'ghidra_scripts'),{recursive:true});
  // Another program published to the repository is a server file, not the copy's own; a preview changes nothing.
  assert.deepEqual(await bob.importPublish({repository:repo,file:pe,programPath:'/t_second.bin',name:'second.exe',analysis:false}),{state:'published',version:1});
  assert.deepEqual(await bob.release(repo,b,false,true),{modified:false});
  assert.equal((await bob.status(repo,b)).checkedOut,true);(await stat(b.root)).isDirectory();
  const saveAs=`import ghidra.app.script.GhidraScript;
public class SaveAs extends GhidraScript { public void run() throws Exception {
  var other=new ghidra.program.database.ProgramDB("other",currentProgram.getLanguage(),currentProgram.getLanguage().getDefaultCompilerSpec(),this);
  try{currentProgram.getDomainFile().getParent().createFile("other.bin",other,monitor);}finally{other.release(this);}
} }`;
  const wb=await bob.startWorker(b,'headless');
  try{const saved=await call(wb,'POST','/run_script_inline',{code:saveAs});assert.equal(saved.success,true,JSON.stringify(saved));}finally{await wb.stop();}
  await assert.rejects(bob.release(repo,b,false),(e:{code?:string;message?:string})=>{assert.equal(e.code,'native.modified');assert.match(String(e.message),/\/other\.bin/);return true;});
  assert.equal((await bob.status(repo,b)).modified,false,'the program itself has no unpublished changes');
  // Release refuses unpublished work unless forced, ends the checkout and deletes the copy; repeating is a no-op.
  assert.deepEqual(await bob.release(repo,b,true),{modified:false});
  await assert.rejects(stat(b.root));
  await rename(alice,a,'entry_lost_reply','entry_unpublished');
  await rejectsWith(alice.release(repo,a,false),'native.modified');
  assert.deepEqual(await alice.release(repo,a,true),{modified:true},'a forced release says it dropped changes');
  await assert.rejects(stat(a.root));
  assert.deepEqual(await alice.release(repo,a,true),{modified:false});
  // Without a project, context scripts left in the directory still stop an unforced release; a preview changes nothing.
  await mkdir(join(a.root,'ghidra_scripts'),{recursive:true});await writeFile(join(a.root,'ghidra_scripts','Mine.java'),'// context script\n');
  await rejectsWith(alice.release(repo,a,false),'native.modified');await rejectsWith(alice.release(repo,a,false,true),'native.modified');
  await rm(a.root,{recursive:true});
  assert.deepEqual(await alice.release(repo,a,false,true),{modified:false});
  assert.deepEqual(await alice.status(repo,a),{checkedOut:false,version:0,latestVersion:6,modified:false,checkoutId:null});

  // Inside running workers: check-in and Update run on the open program, which stays open and shows the new version.
  const c:WorkingCopy={root:join(directory,'copies','c'),programPath:PROGRAM},d:WorkingCopy={root:join(directory,'copies','d'),programPath:PROGRAM};
  await alice.checkout(repo,c);await bob.checkout(repo,d);
  const names=async(w:NativeWorker)=>Object.fromEntries(((await call(w,'GET','/find_functions')).functions as {name:string;address:string}[]).map(f=>[f.address,f.name]));
  const renameIn=async(w:NativeWorker,from:string,to:string)=>assert.equal((await call(w,'POST','/rename_function',{old_name:from,new_name:to})).status,'success');
  const wc=await alice.startWorker(c,'headless');
  let wd:NativeWorker|undefined;
  try{
    wd=await bob.startWorker(d,'headless');
    await renameIn(wc,'entry_lost_reply','entry_in_worker');await wc.save();
    phases.length=0;
    assert.deepEqual(await mergeAudit.run(trace,()=>wc.checkin!(repo,'in worker')),{state:'published',version:7});
    assert.ok(phases.some(e=>e.phase==='creatingVersion'),JSON.stringify(phases));
    assert.deepEqual(phases.filter(e=>e.phase==='copyStarted').map(e=>e.data?.part),['programBlocks','changeData']);
    assert.ok(phases.filter(e=>e.phase==='copyStarted').every(e=>Number(e.data?.blocks)>=0));
    assert.deepEqual(phases.filter(e=>e.phase==='copyFinished').map(e=>e.data?.part),['programBlocks','changeData']);
    assert.deepEqual(await wc.checkin!(repo,'in worker'),{state:'unchanged',version:7});
    assert.deepEqual(await wd.update!(repo),{state:'updated',version:7});
    assert.deepEqual(await wd.update!(repo),{state:'current',version:7});
    assert.equal((await names(wd))['00401000'],'entry_in_worker');
    // Conflicting edits: the worker's check-in is refused and its open program keeps the local change.
    await renameIn(wc,'gamma_from_alice','gamma_c');await wc.save();
    assert.deepEqual(await wc.checkin!(repo,'gamma c'),{state:'published',version:8});
    await renameIn(wd,'gamma_from_alice','gamma_d');await wd.save();
    assert.equal((await wd.checkin!(repo,'gamma d'))?.state,'conflict');
    assert.equal((await names(wd))['00401020'],'gamma_d');
    // Unsaved changes or another repository address: the worker declines and changes nothing.
    await renameIn(wc,'entry_in_worker','entry_unsaved');
    assert.equal(await wc.checkin!(repo,'unsaved'),undefined);
    await wc.save();
    assert.equal(await wc.checkin!({...repo,port:repo.port+1},'elsewhere'),undefined);
    assert.equal((await names(wc))['00401000'],'entry_unsaved');
  }finally{await Promise.all([wc.stop(),wd?.stop()]);}
  assert.deepEqual(brief(await alice.status(repo,c)),{version:8,latestVersion:8,modified:true});
  assert.deepEqual(brief(await bob.status(repo,d)),{version:7,latestVersion:8,modified:true});
  assert.deepEqual(await alice.checkin(repo,c,'after worker'),{state:'published',version:9});

  // A worker's cached item can still name its base right after another client's check-in (#172). Bob's worker stops
  // taking repository events, so the cache stays behind deterministically: its check-in must still merge onto the
  // newer version instead of writing its buffers over it.
  const e:WorkingCopy={root:join(directory,'copies','e'),programPath:PROGRAM},f:WorkingCopy={root:join(directory,'copies','f'),programPath:PROGRAM};
  await alice.checkout(repo,e);await bob.checkout(repo,f);
  const plate=async(w:NativeWorker,address:string)=>(await call(w,'GET','/get_comment',{address})).plate??null;
  const setPlate=async(w:NativeWorker,address:string,comment:string)=>assert.equal((await call(w,'POST','/set_comment',{address,comment,type:'plate'})).status,'success');
  const deaf=`import ghidra.app.script.GhidraScript;
public class Deaf extends GhidraScript { public void run() throws Exception {
  var repository=((ghidra.framework.data.DefaultProjectData)currentProgram.getDomainFile().getParent().getProjectData()).getRepository();
  var field=repository.getClass().getDeclaredField("changeDispatcher");field.setAccessible(true);
  var dispatcher=field.get(repository);var stop=dispatcher.getClass().getDeclaredMethod("stop");stop.setAccessible(true);stop.invoke(dispatcher);
} }`;
  const wf=await bob.startWorker(f,'headless');
  try{
    // A save refreshes the cached item, so Bob saves before Alice publishes, as when two check-ins meet.
    await setPlate(wf,'0x401020','plate from bob');await wf.save();
    await call(wf,'POST','/run_script_inline',{code:deaf});
    await edit(alice,e,w=>setPlate(w,'0x401010','plate from alice'));
    assert.deepEqual(await alice.checkin(repo,e,'alice plate'),{state:'published',version:10});
    assert.deepEqual(await wf.checkin!(repo,'bob plate'),{state:'published',version:11});
    // The same edit by both: Bob's check-in creates no version and must not call Alice's version its own. Update asks the
    // server, so it takes a version the open project has not heard of.
    await setPlate(wf,'0x401000','the same plate');await wf.save();
    assert.deepEqual(await alice.update(repo,e),{state:'updated',version:11});
    await edit(alice,e,w=>setPlate(w,'0x401000','the same plate'));
    assert.deepEqual(await alice.checkin(repo,e,'the same'),{state:'published',version:12});
    const same=await wf.checkin!(repo,'the same');assert.ok(same&&same.state!=='conflict');
    assert.deepEqual([same.state,same.version,same.notes?.length],['unchanged',12,1]);
    await edit(alice,e,w=>setPlate(w,'0x401000','another plate'));
    assert.deepEqual(await alice.checkin(repo,e,'another'),{state:'published',version:13});
    assert.deepEqual(await wf.update!(repo),{state:'updated',version:13});
    assert.equal(await plate(wf,'0x401000'),'another plate');
    // Alice's bookmark is a new database table and bookmark type. Bob's open program takes that version in and then makes
    // tables of its own: neither may take the other's number, which would destroy Alice's.
    const script=(body:string)=>({code:`import ghidra.app.script.GhidraScript;
public class Tables extends GhidraScript { public void run() throws Exception { ${body} } }`});
    const run=async(w:NativeWorker,body:string)=>{const r=await w.request('POST','/run_script_inline',{program:PROGRAM,...script(body)}) as {success?:boolean};assert.equal(r.success,true,JSON.stringify(r));};
    const bookmark=(type:string,address:string)=>`currentProgram.getBookmarkManager().setBookmark(toAddr(0x${address}L),"${type}","c","by ${type}");`;
    await alice.update(repo,e);await edit(alice,e,w=>run(w,bookmark('Analysis','401000')));
    assert.deepEqual(await alice.checkin(repo,e,'new table'),{state:'published',version:14});
    assert.deepEqual(await wf.update!(repo),{state:'updated',version:14});
    await run(wf,bookmark('Note','401010')+'currentProgram.getUsrPropertyManager().createStringPropertyMap("bob").add(toAddr(0x401010L),"v");');await wf.save();
    assert.deepEqual(await wf.checkin!(repo,'more tables'),{state:'published',version:15});
    assert.deepEqual(await alice.update(repo,e),{state:'updated',version:15});
    const reader=await alice.startWorker(e,'headless');
    try{await run(reader,`var all=new java.util.TreeSet<String>();currentProgram.getBookmarkManager().getBookmarksIterator().forEachRemaining(b->all.add(b.getTypeString()+b.getAddress()+b.getComment()));
      if(!all.toString().equals("[Analysis00401000by Analysis, Note00401010by Note]"))throw new Exception(all.toString());
      if(!"v".equals(currentProgram.getUsrPropertyManager().getStringPropertyMap("bob").getString(toAddr(0x401010L))))throw new Exception("map");`);}finally{await reader.stop();}
  }finally{await wf.stop();}
  const latest=await alice.startWorker(e,'headless');
  try{
    assert.equal(await plate(latest,'0x401010'),'plate from alice');
    assert.equal(await plate(latest,'0x401020'),'plate from bob');
    assert.equal(Object.keys(await names(latest)).length,3);
  }finally{await latest.stop();}

  // A lost answer again.
  const lose=async(comment:string,version:number)=>{
    const kept=join(directory,'before-'+version);await edit(alice,e,w=>setPlate(w,'0x401000',comment));await cp(e.root,kept,{recursive:true});
    assert.deepEqual(await alice.checkin(repo,e,comment),{state:'published',version});
    await rm(e.root,{recursive:true,force:true});await cp(kept,e.root,{recursive:true});
  };
  await lose('taken over',16);const taken=await alice.update(repo,e);assert.ok(taken.state!=='conflict');assert.deepEqual([taken.state,taken.version],['updated',16]);
  // Edited after it, a merge would undo what others change in the edits that version published.
  await lose('published again',17);await edit(alice,e,w=>setPlate(w,'0x401010','later'));
  for(const step of [()=>alice.checkin(repo,e,'later'),()=>alice.update(repo,e)])
    await assert.rejects(step,(error:{code?:string;message?:string})=>error.code==='native.modified'&&/published version 17, .* in a new session/.test(error.message!));
  assert.deepEqual(brief(await alice.status(repo,e)),{version:16,latestVersion:17,modified:true});
});

/** Two copies of one version edit the program; the second check-in must publish both edits or refuse and keep its own (#225). */
test('a check-in never drops an edit that Ghidra would ask a person about',{skip,timeout:1_800_000},async t=>{
  const directory=await mkdtemp(join(tmpdir(),'insight-wc-'));
  let server:TestServer|undefined;
  const layers:JvmNativeGhidra[]=[];
  t.after(async()=>{await Promise.all(layers.map(l=>l.close()));await server?.stop();await rm(directory,{recursive:true,force:true,maxRetries:5,retryDelay:500});});
  const inputs=await nativeInputs({java,ghidraHome:home});
  server=await startTestServer(inputs,await compileTestServer(inputs,join(directory,'server')),join(directory,'data'),PORT,REPOSITORY,join(directory,'server-home'));
  const repo:RepositoryRef={host:'127.0.0.1',port:PORT,runtimeFingerprint:inputs.fingerprint,repository:REPOSITORY};
  const client=async(user:string)=>{
    const layer=new JvmNativeGhidra({...await nativeRuntime(inputs,join(directory,'helpers'),join(directory,'temp-'+user),undefined,user),heap:'512m',hostHeap:'512m'});layers.push(layer);return layer;
  };
  const alice=await client('alice.HOSTA'),bob=await client('bob.HOSTB');
  const pe=join(directory,'dump.exe');await writeFile(pe,dumpPe());

  // A raw import gives every .pdata function a one-byte body, which an analysis then extends.
  const body='f.setBody(new AddressSet(toAddr(0x140001040L),toAddr(0x14000104aL)));';
  const name=(n:string)=>`f.setName("${n}",SourceType.USER_DEFINED);`;
  const label=(n:string)=>`currentProgram.getSymbolTable().getPrimarySymbol(toAddr(0x140002100L)).setName("${n}",SourceType.USER_DEFINED);`;
  const start='createLabel(toAddr(0x140002100L),"start",true);f.addTag("start");';
  const tag='currentProgram.getFunctionManager().getFunctionTagManager().getFunctionTag("start")';
  const state=`var out=new StringBuilder("STATE");for(var g:currentProgram.getFunctionManager().getFunctions(true))out.append(" "+g.getName()+":"+g.getBody().getNumAddresses()+g.getTags());
    for(var s:currentProgram.getSymbolTable().getSymbols(toAddr(0x140002100L)))out.append(" "+s.getName());println(out.toString());`;
  const register='var c=currentProgram.getProgramContext();c.setValue(c.getRegister("RSI"),toAddr(0x140001000L),toAddr(0x140001000L),java.math.BigInteger.valueOf(';
  const external='currentProgram.getExternalManager().addExtFunction("LIB","both",toAddr(';
  const parameter=(index:number)=>`f.updateFunction("__fastcall",null,ghidra.program.model.listing.Function.FunctionUpdateType.DYNAMIC_STORAGE_ALL_PARAMS,true,SourceType.USER_DEFINED,
    new ghidra.program.model.listing.ParameterImpl("${index===0?'same':'pa'}",new ghidra.program.model.data.IntegerDataType(),currentProgram),
    new ghidra.program.model.listing.ParameterImpl("${index===1?'same':'pb'}",new ghidra.program.model.data.IntegerDataType(),currentProgram));`;
  const other='getFunctionAt(toAddr(0x140001080L)).setName("from_bob",SourceType.USER_DEFINED);';
  const bookmark=(category:string)=>`currentProgram.getBookmarkManager().setBookmark(toAddr(0x140002100L),"Note","${category}","${category}");`;
  const type=(name:string)=>`currentProgram.getDataTypeManager().getDataType("/${name}")`;
  const structure=(name:string,field:string)=>`{var made=new ghidra.program.model.data.StructureDataType("${name}",0);made.add(new ghidra.program.model.data.IntegerDataType(),"${field}",null);currentProgram.getDataTypeManager().addDataType(made,null);}`;
  const analyzed=(time:number)=>`{var times=new ghidra.app.plugin.core.analysis.StoredAnalyzerTimes();times.addTime("analyzer",${time});ghidra.app.plugin.core.analysis.StoredAnalyzerTimes.setStoredAnalyzerTimes(currentProgram,times);}`;
  const cases:{title:string;alice:string;bob:string;conflict?:RegExp;back?:string;start?:string;notes?:RegExp;unchanged?:boolean;check?:string[]}[]=[
    {title:'body and name',alice:body,bob:name('from_bob'),conflict:/ conflict/},
    {title:'body with name and name',alice:body+name('from_alice'),bob:name('from_bob'),conflict:/Function conflict at 140001040 /},
    // The refusal names the item and its three values; setting it back to the original one publishes the rest.
    {title:'comment changed twice',start:'setEOLComment(toAddr(0x140002100L),"base note");',alice:'setEOLComment(toAddr(0x140002100L),"alice note");',
      bob:'setEOLComment(toAddr(0x140002100L),"bob note");getFunctionAt(toAddr(0x140001080L)).setName("from_bob",SourceType.USER_DEFINED);',
      conflict:/Comment conflict at 140002100.*'Latest'.* alice note .*'Checked Out'.* bob note .*'Original' version base note/,back:'setEOLComment(toAddr(0x140002100L),"base note");'},
    {title:'overlapping bodies',alice:'f.setBody(new AddressSet(toAddr(0x140001040L),toAddr(0x140001070L)));',bob:'createFunction(toAddr(0x140001060L),"from_bob");',conflict:/ conflict/},
    {title:'label renamed twice',alice:label('from_alice'),bob:label('from_bob'),conflict:/Symbol conflict at 140002100 .* from_alice .* from_bob .*'Original' version start /},
    {title:'register value set twice',alice:register+'6));',bob:register+'7));',conflict:/Register.*0x6.*0x7.*RSI/},
    {title:'external function added twice',alice:external+'0x140005000L),SourceType.USER_DEFINED);',bob:external+'0x140006000L),SourceType.USER_DEFINED);',conflict:/LIB::both was added by both/},
    {title:'label renamed and removed',alice:label('from_alice'),bob:'currentProgram.getSymbolTable().getPrimarySymbol(toAddr(0x140002100L)).delete();',conflict:/ conflict/},
    {title:'tag deleted and assigned',alice:tag+'.delete();',bob:'getFunctionAt(toAddr(0x140001080L)).addTag("start");',conflict:/ conflict/},
    {title:'body and another function',alice:body,bob:other},
    // Ghidra keeps both parameters and renames one, which it tells in a window.
    {title:'one name for two parameters',start:body+parameter(2),alice:parameter(0),bob:parameter(1)+other,notes:/'same' was merged as 'same_conflict1'/},
    {title:'the same comment twice',alice:'setEOLComment(toAddr(0x140002100L),"same note");',bob:'setEOLComment(toAddr(0x140002100L),"same note");',unchanged:true,notes:/nothing of them is left to publish/},
    // Edits Ghidra's own merge drops or undoes: native-merge-patches.ts corrects it, or the check-in is refused.
    {title:'edits Ghidra leaves out',start:body+name('start_f')+bookmark('one')+'currentProgram.getSymbolTable().createClass(null,"C",SourceType.USER_DEFINED);currentProgram.getOptions("Solo").setString("only","x");currentProgram.getUsrPropertyManager().createStringPropertyMap("old").add(toAddr(0x140002100L),"v");'+
        'var made=new ghidra.program.model.data.StructureDataType("S",0);made.add(new ghidra.program.model.data.IntegerDataType(),"a",null);currentProgram.getDataTypeManager().addDataType(made,null);',
      alice:'f.setParentNamespace(currentProgram.getSymbolTable().getNamespace("C",null));currentProgram.getExternalManager().setExternalPath("A.DLL","/a.dll",true);',
      bob:'f.setNoReturn(true);f.removeTag("start");currentProgram.getUsrPropertyManager().removePropertyMap("old");currentProgram.getOptions("Solo").removeOption("only");currentProgram.getOptions("Program Information").setFloat("ratio",0.5f);'+
        'currentProgram.getExternalManager().setExternalPath("B.DLL","/b.dll",true);((ghidra.program.model.data.Structure)currentProgram.getDataTypeManager().getDataType("/S")).setDescription("from bob");'+bookmark('two')+other,
      check:['f.getName(true).equals("C::start_f")','f.hasNoReturn()','f.getTags().isEmpty()','currentProgram.getUsrPropertyManager().getPropertyMap("old")==null','currentProgram.getBookmarkManager().getBookmarks(toAddr(0x140002100L)).length==2',
        '!currentProgram.getOptions("Solo").contains("only")','currentProgram.getOptions("Program Information").getFloat("ratio",0f)==0.5f',
        '"/a.dll".equals(currentProgram.getExternalManager().getExternalLibraryPath("A.DLL"))','"/b.dll".equals(currentProgram.getExternalManager().getExternalLibraryPath("B.DLL"))',
        '"from bob".equals(currentProgram.getDataTypeManager().getDataType("/S").getDescription())']},
    {title:'tag assigned and deleted',alice:'getFunctionAt(toAddr(0x140001080L)).addTag("start");',bob:tag+'.delete();',conflict:/Function Tags conflict at 140001080 /},
    // Bob uses a type whose definition Alice changed, replaces another one, and renames a library.
    {title:'types and libraries used while they change',start:body+structure('S','a')+structure('R','r')+'currentProgram.getExternalManager().setExternalPath("OLD.DLL","/old.dll",true);',
      alice:'((ghidra.program.model.data.Structure)'+type('S')+').add(new ghidra.program.model.data.IntegerDataType(),"from_alice",null);createLabel(toAddr(0x140002130L),"from_alice",true);',
      bob:'f.setReturnType('+type('S')+',SourceType.USER_DEFINED);var made=new ghidra.program.model.data.StructureDataType("R",0);made.add(new ghidra.program.model.data.IntegerDataType(),"from_bob",null);'+
        'currentProgram.getDataTypeManager().replaceDataType('+type('R')+',made,true);var libraries=currentProgram.getExternalManager();libraries.updateExternalLibraryName("OLD.DLL","NEW.DLL",SourceType.USER_DEFINED);'+
        'libraries.setExternalPath("B1.DLL","/b1.dll",true);libraries.setExternalPath("B2.DLL","/b2.dll",true);'+other,
      check:['((ghidra.program.model.data.Structure)'+type('S')+').getNumComponents()==2','"from_bob".equals(((ghidra.program.model.data.Structure)'+type('R')+').getComponent(0).getFieldName())',type('R.conflict')+'==null',
        ...[['NEW','old'],['B1','b1'],['B2','b2']].map(([name,path])=>`"/${path}.dll".equals(currentProgram.getExternalManager().getExternalLibraryPath("${name}.DLL"))`)]},
    {title:'tag assigned and described',start:body,alice:'getFunctionAt(toAddr(0x140001080L)).addTag("start");',bob:tag+'.setComment("from bob");'+other,
      check:['"from bob".equals('+tag+'.getComment())','getFunctionAt(toAddr(0x140001080L)).getTags().size()==1']},
    {title:'moved by both',start:'currentProgram.getSymbolTable().createClass(null,"C",SourceType.USER_DEFINED);currentProgram.getSymbolTable().createClass(null,"D",SourceType.USER_DEFINED);',
      alice:'f.setParentNamespace(currentProgram.getSymbolTable().getNamespace("C",null));',bob:'f.setParentNamespace(currentProgram.getSymbolTable().getNamespace("D",null));f.setNoReturn(true);',conflict:/Symbol conflict at 140001040 /},
    // The change set does not list the function whose type Alice replaced. Both copies ran an analysis.
    {title:'renamed function of a replaced type',start:body+structure('S','a')+structure('T','t')+`f.setReturnType(currentProgram.getDataTypeManager().getPointer(${type('S')}),SourceType.USER_DEFINED);`,
      alice:`currentProgram.getDataTypeManager().replaceDataType(${type('S')},${type('T')},false);`+analyzed(1),bob:name('from_bob')+analyzed(2),
      check:['f.getReturnType().getName().equals("T *")',type('S')+'==null']},
    {title:'type replaced by an existing one',start:body+structure('S','a')+structure('T','t'),alice:'setEOLComment(toAddr(0x140002100L),"alice note");',
      bob:`currentProgram.getDataTypeManager().replaceDataType(${type('S')},${type('T')},false);`+other,notes:/are back with their uses: \/S\. /},
    {title:'data behind a type that grew',start:structure('S','a'),alice:'((ghidra.program.model.data.Structure)'+type('S')+').add(new ghidra.program.model.data.IntegerDataType(),"from_alice",null);',
      bob:`createData(toAddr(0x140002130L),${type('S')});createDWord(toAddr(0x140002134L));`,conflict:/The code unit at 14000213[04] .* does not fit into the merged program/},
    // Alice renames an import that Bob begins to use; Bob gives a new type the name of one he renamed.
    {title:'renamed import with a new use',start:body+structure('S','a')+external+'0x140005000L),SourceType.IMPORTED);',
      alice:'currentProgram.getExternalManager().getUniqueExternalLocation("LIB","both").getSymbol().setName("from_alice",SourceType.USER_DEFINED);',
      bob:'currentProgram.getReferenceManager().addExternalReference(toAddr(0x140001040L),0,currentProgram.getExternalManager().getUniqueExternalLocation("LIB","both"),SourceType.USER_DEFINED,RefType.DATA);'+
        type('S')+'.setName("S_old");'+structure('S','b')+other,
      check:['currentProgram.getExternalManager().getUniqueExternalLocation("LIB","from_alice")!=null','((ExternalReference)getReferencesFrom(toAddr(0x140001040L))[0]).getLabel().equals("from_alice")',
        '"b".equals(((ghidra.program.model.data.Structure)'+type('S')+').getComponent(0).getFieldName())',type('S_old')+'!=null',type('S.conflict')+'==null']},
    {title:'equate renamed',start:'currentProgram.getEquateTable().createEquate("OLD",4).addReference(toAddr(0x140001040L),0);',alice:'setEOLComment(toAddr(0x140002100L),"alice note");',
      bob:'currentProgram.getEquateTable().getEquate("OLD").renameEquate("NEW");',conflict:/does not carry these equate changes of the copy: added NEW = 4 at 140001040 operand 0 removed OLD = 4 /},
  ];
  for(const [index,c] of cases.entries()){
    const program=`/t_case${index}.bin`,a:WorkingCopy={root:join(directory,'copies','a'+index),programPath:program},b:WorkingCopy={root:join(directory,'copies','b'+index),programPath:program};
    const run=async(n:JvmNativeGhidra,copy:WorkingCopy,code:string)=>{
      const w=await n.startWorker(copy,'headless');
      try{
        const r=await w.request('POST','/run_script_inline',{program,code:`import ghidra.app.script.GhidraScript;import ghidra.program.model.address.*;import ghidra.program.model.symbol.*;
public class Edit extends GhidraScript { public void run() throws Exception { var f=getFunctionAt(toAddr(0x140001040L)); ${code}${state} } }`}) as {success?:boolean;console_output?:string};
        assert.equal(r.success,true,c.title+': '+JSON.stringify(r));if(await w.changed?.())await w.save();
        return r.console_output!.match(/STATE.*/)![0];
      }finally{await w.stop();}
    };
    await alice.importPublish({repository:repo,file:pe,programPath:program,name:'dump.exe',analysis:false});
    await alice.checkout(repo,a);await run(alice,a,start+(c.start??''));await alice.checkin(repo,a,'start');await bob.checkout(repo,b);
    await run(alice,a,c.alice);const mine=await run(bob,b,c.bob);
    assert.deepEqual(await alice.checkin(repo,a,'alice'),{state:'published',version:3},c.title);
    const second=await bob.checkin(repo,b,'bob');
    if(c.conflict){
      assert.ok(second.state==='conflict',c.title);assert.match(second.summary,c.conflict,c.title);
      assert.deepEqual(brief(await bob.status(repo,b)),{version:2,latestVersion:3,modified:true},c.title);
      assert.equal(await run(bob,b,''),mine,c.title);
      if(!c.back)continue;
      await run(bob,b,c.back);
      assert.deepEqual(await bob.checkin(repo,b,'bob'),{state:'published',version:4},c.title);
      assert.match(await run(bob,b,'println(getEOLComment(toAddr(0x140002100L)));if(!"alice note".equals(getEOLComment(toAddr(0x140002100L))))throw new Exception("lost");'),/ from_bob:/,c.title);
    }else{
      const {notes,...result}=second as {state:string;version:number;notes?:string[]};
      assert.deepEqual(result,c.unchanged?{state:'unchanged',version:3}:{state:'published',version:4},c.title);
      assert.match((notes??[]).join(' '),c.notes??/^$/,c.title);
      const merged=await run(bob,b,'');if(!c.unchanged){assert.match(merged,/:11\[/,c.title);assert.match(merged,/ from_bob:/,c.title);}
      if(c.check)await run(bob,b,c.check.map(kept=>`if(!(${kept}))throw new Exception(${JSON.stringify(kept)});`).join(''));
    }
  }
});
