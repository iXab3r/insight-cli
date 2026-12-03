import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp,rm,readFile,readdir,stat,writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {setTimeout as delay} from 'node:timers/promises';
import {spawn} from 'node:child_process';
import {launchProcess as startProcess,type TrackedChild,processStatus,listProcesses,terminateProcess} from '../src/tool-runtime/supervisor.js';
import {atomicWrite,assertUnused} from '../src/tool-runtime/store.js';
import {otherBirth} from './birth-fixture.js';
const children=new Map<string,TrackedChild[]>();
async function launchProcess(...args:Parameters<typeof startProcess>){const child=await startProcess(...args);children.set(args[0],[...(children.get(args[0])??[]),child]);return child;}
async function fixture(t:test.TestContext){const root=await mkdtemp(join(tmpdir(),'tool-supervisor-'));t.after(async()=>{for(const child of children.get(root)??[]){if(child.exitCode===null&&child.signalCode===null)child.kill('SIGKILL');await child.toolClosed.catch(()=>{});}children.delete(root);await rm(root,{recursive:true,force:true});});return root;}
test('persistent tool is durably registered before execution and stop/kill verify ownership',async t=>{
 const root=await fixture(t),marker=join(root,'started');
 const child=await launchProcess(root,{tool:'fixture',role:'service',installation:'fixture',session:'s_a',target:'t_a'},process.execPath,['-e','require("node:fs").writeFileSync(process.argv[1],"started");setInterval(()=>{},1000)',marker],{detached:process.platform!=='win32',stdio:'ignore'});
 t.after(()=>{if(child.exitCode===null&&child.signalCode===null)child.kill('SIGKILL');});
 for(let i=0;i<100;i++){try{await stat(marker);break;}catch{await delay(20);}}
 assert.equal(await readFile(marker,'utf8'),'started');const record=await processStatus(root,child.toolProcessId);assert.equal(record.state,'running');assert.equal(record.pid,child.pid);assert.ok(record.identity);assert.equal((await listProcesses(root,{session:'s_a'})).length,1);
 await assert.rejects(terminateProcess(root,'../foreign',true),/Invalid/);
 const path=join(root,'runtime/processes',record.id+'.json');await atomicWrite(path,{...record,identity:'synthetic-reused-birth'});
 await assert.rejects(terminateProcess(root,record.id,true),/unverified/);await assert.rejects(assertUnused(root,'fixture'),/active or unverified/);assert.equal(child.exitCode,null);
 await atomicWrite(path,record);assert.equal((await terminateProcess(root,record.id,true)).state,'killed');await child.toolClosed;assert.equal((await processStatus(root,record.id)).state,'exited');
});
test('replacement owner verifies a live tool identity without replaying execution',async t=>{
 const root=await fixture(t),marker=join(root,'identity.json'),token='synthetic-'+Math.random().toString(16).slice(2),module=new URL('../src/tool-runtime/supervisor.js',import.meta.url).href;
 const server='const h=require("node:http"),f=require("node:fs");const s=h.createServer((q,r)=>{if(q.headers.authorization!=="Bearer "+process.env.TOOL_TOKEN){r.writeHead(403);r.end();return;}r.setHeader("content-type","application/json");r.end(JSON.stringify({pid:process.pid}));});s.listen(0,"127.0.0.1",()=>f.writeFileSync(process.argv[1],JSON.stringify({pid:process.pid,port:s.address().port})));';
 const source=`import {launchProcess} from ${JSON.stringify(module)};const c=await launchProcess(${JSON.stringify(root)},{tool:'fixture',role:'recover',installation:'fixture'},process.execPath,['-e',${JSON.stringify(server)},${JSON.stringify(marker)}],{detached:true,stdio:'ignore',env:{PATH:process.env.PATH,TOOL_TOKEN:process.env.FIXTURE_TOKEN}});c.unref();console.log(JSON.stringify({id:c.toolProcessId,pid:c.pid}));setTimeout(()=>process.exit(0),10);`;
 const parent=spawn(process.execPath,['--input-type=module','-e',source],{env:{...process.env,FIXTURE_TOKEN:token},stdio:['ignore','pipe','pipe']});let output='';parent.stdout.on('data',b=>output+=b);let errors='';parent.stderr.on('data',b=>errors+=b);
 const code=await new Promise<number|null>(ok=>parent.once('close',ok));assert.equal(code,0,errors);const result=JSON.parse(output);
 let identity:{pid:number;port:number}|undefined;for(let i=0;i<200;i++){try{identity=JSON.parse(await readFile(marker,'utf8'));break;}catch{await delay(25);}}
 assert.ok(identity);assert.equal(identity.pid,result.pid);
 const verify=async(record:{pid?:number})=>{try{const r=await fetch('http://127.0.0.1:'+identity!.port,{headers:{Authorization:'Bearer '+token},signal:AbortSignal.timeout(1000)});return r.ok&&(await r.json() as {pid:number}).pid===record.pid;}catch{return false;}};
 t.after(async()=>{try{await terminateProcess(root,result.id,true,verify);}catch{try{process.kill(result.pid,'SIGKILL');}catch{}}});
 const before=await readFile(marker,'utf8');assert.equal((await processStatus(root,result.id,verify)).state,'running');assert.equal((await processStatus(root,result.id,async()=>false)).state,'unverified');assert.equal(await readFile(marker,'utf8'),before);
 await assert.rejects(terminateProcess(root,result.id,true,async()=>false),/unverified/);
 assert.equal((await terminateProcess(root,result.id,true,verify)).state,'killed');
});
test('public process list/show/stop/kill use the Factory command tree and permission gates',async t=>{
 const {createCli}=await import('@eyeauras/cli-factory'),{createCliFixture}=await import('@eyeauras/cli-factory/testing');const {toolProcessCommands}=await import('../src/tool-runtime/commands.js');
 const f=await createCliFixture(t,{applicationId:'tool-cli-fixture'}),app=f.createApplication(runtime=>createCli({name:'tool-cli-fixture',description:'Process fixture',runtime,permissions:{categories:[{name:'Destructive',description:'Kill an owned process',enabledByDefault:false}]},commands:toolProcessCommands()}));
 assert.equal((await f.json(app,['tools','processes']) as any).items.length,0);
 const child=await launchProcess(f.appArguments.AppDataDirectory,{tool:'fixture',role:'cli',installation:'fixture'},process.execPath,['-e','setInterval(()=>{},1000)'],{detached:process.platform!=='win32',stdio:'ignore'});
 t.after(()=>{if(child.exitCode===null&&child.signalCode===null)child.kill('SIGKILL');});
 const replies=await f.rpc(app,[['tools','processes'],['tools','processes','show',child.toolProcessId]]);assert.equal((replies[0] as any).result.items[0].id,child.toolProcessId);assert.equal((replies[1] as any).result.state,'running');
 const denied=await f.run(app,['tools','processes','kill',child.toolProcessId,'--json']);assert.notEqual(denied.exitCode,0);assert.equal(child.exitCode,null);
 await f.run(app,['permissions','grant','Destructive']);assert.equal((await f.json(app,['tools','processes','kill',child.toolProcessId]) as any).state,'killed');
});
test('a copied process record cannot grant another profile control of the original child',async t=>{
 const root=await fixture(t),other=await fixture(t),child=await launchProcess(root,{tool:'fixture',role:'profile',installation:'fixture'},process.execPath,['-e','setInterval(()=>{},1000)'],{detached:process.platform!=='win32',stdio:'ignore'});
 t.after(()=>{if(child.exitCode===null&&child.signalCode===null)child.kill('SIGKILL');});
 const record=await processStatus(root,child.toolProcessId);await atomicWrite(join(other,'runtime/processes',record.id+'.json'),{...record,root:join(other,'runtime/runs',record.id)});
 await assert.rejects(terminateProcess(other,record.id,true),/unverified/);assert.equal(child.exitCode,null);await terminateProcess(root,record.id,true);
});

test('an exited collector does not permit removal while its native deadline children remain present',async t=>{
 const root=await fixture(t),parent=await launchProcess(root,{tool:'fixture',role:'collector',installation:'fixture',metadata:{nativeChildDeadlines:true}},process.execPath,['-e','process.exit(0)'],{stdio:'ignore'});await parent.toolClosed;
 const helper=spawn(process.execPath,['-e','setInterval(()=>{},1000)'],{stdio:'ignore'}),closed=new Promise<void>(ok=>helper.once('close',()=>ok()));t.after(async()=>{if(helper.exitCode===null&&helper.signalCode===null)helper.kill('SIGKILL');await closed;});assert.ok(helper.pid);
 const {processIdentity}=await import('../src/tool-runtime/identity.js'),birth=await processIdentity(helper.pid);const birthSeconds=process.platform==='darwin'?Date.parse(birth!.birth+' GMT')/1000:1;
 const {mkdir}=await import('node:fs/promises'),directory=join(root,'runtime/runs',parent.toolProcessId,'native-deadlines');await mkdir(directory);
 await atomicWrite(join(directory,helper.pid+'.json'),{protocol:1,pid:helper.pid,parentPid:parent.pid,birthSeconds,birthMicroseconds:0,deadlineUnixSeconds:Math.ceil(Date.now()/1000)+10});
 const receiptPath=join(directory,helper.pid+'.json'),validReceipt=JSON.parse(await readFile(receiptPath,'utf8'));const invalidReceipt={...validReceipt};delete invalidReceipt.birthSeconds;await atomicWrite(receiptPath,invalidReceipt);assert.equal((await processStatus(root,parent.toolProcessId)).phase,'native_children_unverified');assert.equal((await listProcesses(root))[0]!.state,'unverified');await assert.rejects(assertUnused(root,'fixture'),/active or unverified/);await atomicWrite(receiptPath,validReceipt);
 const before=await processStatus(root,parent.toolProcessId);assert.equal(before.state,'unverified');assert.equal(before.phase,'native_children_pending');await assert.rejects(assertUnused(root,'fixture'),/active or unverified/);await assert.rejects(terminateProcess(root,parent.toolProcessId,true),/unverified/);assert.equal(helper.exitCode,null);
 helper.kill('SIGTERM');await closed;assert.equal((await processStatus(root,parent.toolProcessId)).state,'exited');await assertUnused(root,'fixture');
});

test('terminal receipts retain their outcome through a proven profile alias, ignoring a reused PID',async t=>{
 const {mkdir,symlink}=await import('node:fs/promises'),{randomUUID}=await import('node:crypto'),{digest}=await import('../src/model.js');
 const root=await fixture(t),profile=join(root,'profile'),alias=join(root,'alias'),id=randomUUID();await mkdir(profile);await symlink(profile,alias,'junction');
 const row={schema:1,id,tool:'fixture',role:'completed',installation:'fixture',state:'exited',outcome:'completed',exitCode:0,executable:process.execPath,root:join(alias,'runtime/runs',id),profileBinding:digest(alias),pid:process.pid,ownerPid:process.pid,gated:false,createdAt:'fixture',endedAt:'fixture'};
 await atomicWrite(join(profile,'runtime/processes',id+'.json'),row);
 assert.equal((await processStatus(profile,id)).state,'exited');await assertUnused(profile,'fixture');
 const other=join(root,'other');await mkdir(other);await atomicWrite(join(other,'runtime/processes',id+'.json'),row);
 assert.equal((await processStatus(other,id)).state,'unverified');await assert.rejects(assertUnused(other,'fixture'),/active or unverified/);
 for(const malformed of [null,undefined,42]){await atomicWrite(join(profile,'runtime/processes',id+'.json'),{...row,root:malformed});assert.equal((await processStatus(profile,id)).state,'unverified');}
});

async function staleRow(root:string,patch:Record<string,unknown>={}){
 const {randomUUID}=await import('node:crypto'),{digest}=await import('../src/model.js'),{resolve}=await import('node:path'),id=randomUUID();
 // The PID is alive (this test process) but the recorded birth differs: the recorded process ended long ago.
 const row={schema:1,id,tool:'fixture',role:'context',installation:'fixture',state:'running',executable:process.execPath,root:join(root,'runtime/runs',id),
  profileBinding:digest(resolve(root)),pid:process.pid,ownerPid:2147483646,identity:await otherBirth(),strongIdentity:true,gated:false,createdAt:'fixture',...patch};
 const path=join(root,'runtime/processes',id+'.json');await atomicWrite(path,row);return {id,row,path};
}

test('a reused PID settles its record as ended with an unknown outcome and is never signalled',async t=>{
 const root=await fixture(t),{id,row,path}=await staleRow(root);
 const status=await processStatus(root,id);assert.equal(status.state,'exited');assert.equal(status.outcome,'unknown');assert.equal(status.phase,'pid_identity_changed');
 await assertUnused(root,'fixture');assert.equal((await listProcesses(root)).filter(r=>!['exited','failed'].includes(r.state)).length,0);
 assert.equal((await terminateProcess(root,id,true)).state,'already_exited');process.kill(process.pid,0);
 // Placeholders, malformed values and a missing birth prove nothing.
 for(const identity of ['unavailable','unverified','synthetic-reused-birth','Foo Bar 99 99:99:99 9999','-'.repeat(36)+':1','0042','9'.repeat(100),'01234567-89ab-cdef-0123-456789abcdef:'+'9'.repeat(100),undefined]){
  await atomicWrite(path,{...row,identity});assert.equal((await processStatus(root,id)).state,'unverified');
  await assert.rejects(assertUnused(root,'fixture'),/active or unverified/);await assert.rejects(terminateProcess(root,id,true),/unverified/);
 }
});

test('pending native helpers keep a reused-PID collector unresolved',async t=>{
 const {mkdir}=await import('node:fs/promises');
 const root=await fixture(t),{id,row}=await staleRow(root,{role:'collector',metadata:{nativeChildDeadlines:true}});
 const helper=spawn(process.execPath,['-e','setInterval(()=>{},1000)'],{stdio:'ignore'}),closed=new Promise<void>(ok=>helper.once('close',()=>ok()));
 t.after(async()=>{if(helper.exitCode===null&&helper.signalCode===null)helper.kill('SIGKILL');await closed;});
 const {processIdentity}=await import('../src/tool-runtime/identity.js'),birth=(await processIdentity(helper.pid!))!.birth,parsed=Date.parse(birth+' GMT')/1000;
 const directory=join(row.root,'native-deadlines');await mkdir(directory,{recursive:true});
 await atomicWrite(join(directory,helper.pid+'.json'),{protocol:1,pid:helper.pid,parentPid:process.pid,birthSeconds:Number.isFinite(parsed)?parsed:1,birthMicroseconds:0,deadlineUnixSeconds:Math.ceil(Date.now()/1000)+60});
 const status=await processStatus(root,id);assert.equal(status.state,'unverified');assert.equal(status.phase,'native_children_pending');
 await assert.rejects(assertUnused(root,'fixture'),/active or unverified native helper/);
 // A moved collector cannot have its helpers inspected, so it stays unresolved as well.
 const other=join(root,'other');await atomicWrite(join(other,'runtime/processes',id+'.json'),row);
 assert.equal((await processStatus(other,id)).state,'unverified');await assert.rejects(assertUnused(other,'fixture'),/native helpers cannot be inspected/);
});

test('a live child held by this owner stays unresolved through a profile alias even when its record disagrees',async t=>{
 const {symlink}=await import('node:fs/promises');
 const root=await fixture(t),child=await launchProcess(root,{tool:'fixture',role:'service',installation:'fixture'},process.execPath,['-e','setInterval(()=>{},1000)'],{stdio:'ignore'});
 const record=await processStatus(root,child.toolProcessId);assert.equal(record.state,'running');
 const alias=root+'-alias';await symlink(root,alias,'junction');t.after(()=>rm(alias,{recursive:true,force:true}));
 const {birth}=(await (await import('../src/tool-runtime/identity.js')).processIdentity(child.pid!))!;
 const different=await otherBirth(birth);await atomicWrite(join(root,'runtime/processes',record.id+'.json'),{...record,identity:different});
 for(const directory of [root,alias]){assert.equal((await processStatus(directory,record.id)).state,'unverified');await assert.rejects(assertUnused(directory,'fixture'),/active or unverified/);}
 assert.equal(child.exitCode,null);
});

test('runtime inventory trusts only a matching Ghidra receipt that proves the same PID ended',async t=>{
 const {mkdir,writeFile:write,symlink}=await import('node:fs/promises'),{runtimeProcesses}=await import('../src/runtime-manager.js');
 // Receipts stay in the control directory; the inventory scans a separate analysis directory linked from it.
 const control=await fixture(t),analysis=control+'-analysis';await mkdir(join(analysis,'workspace/ghidra-native/context/fixture'),{recursive:true});
 t.after(()=>rm(analysis,{recursive:true,force:true}));await symlink(join(analysis,'workspace'),join(control,'workspace'),'junction');
 const context=join(analysis,'workspace/ghidra-native/context/fixture');
 const {id,path,row}=await staleRow(control,{tool:'ghidra',role:'context',metadata:{contextRoot:context}});
 const binding={kind:'context',mode:'headless',pid:process.pid,root:context,context:'c_fixture',session:'s_fixture',target:'t_fixture',tokenSecret:'context-fixture'};
 const count=async()=>(await runtimeProcesses(analysis,control)).length;
 await write(join(context,'process.json'),JSON.stringify(binding));assert.equal(await count(),1,'A binding without a receipt stays conservative');
 await write(join(context,'process.json'),JSON.stringify({...binding,toolProcessId:id}));assert.equal(await count(),0);
 assert.equal((await runtimeProcesses(control)).length,0,'The control directory sees the same answer');
 for(const [patch,reason] of [[{identity:undefined},'unproved'],[{tool:'fixture'},'another tool'],[{role:'gui'},'another role'],
  [{metadata:{contextRoot:control}},'another root'],[{pid:process.pid+1,identity:undefined},'another PID']] as const){
  await atomicWrite(path,{...row,...patch});assert.equal(await count(),1,reason);
 }
 // A terminal state without a recorded end or a reuse proof is not terminal evidence.
 const {processIdentity}=await import('../src/tool-runtime/identity.js');
 await atomicWrite(path,{...row,state:'exited',identity:(await processIdentity(process.pid))!.birth});assert.equal(await count(),1,'exited without endedAt');
 for(const endedAt of ['','2026-02-31T12:00:00.000Z','2026-12-03','yesterday'])
  {await atomicWrite(path,{...row,state:'exited',endedAt,identity:(await processIdentity(process.pid))!.birth});assert.equal(await count(),1,'exited with an invalid end '+endedAt);}
 await atomicWrite(path,{...row,state:'failed',identity:(await processIdentity(process.pid))!.birth});assert.equal(await count(),1,'failed without an end');
 // A GUI worker stays blocking even with a reuse proof: its debugger cleanup is not established here.
 await atomicWrite(path,{...row,role:'gui'});await write(join(context,'process.json'),JSON.stringify({...binding,mode:'gui',toolProcessId:id}));
 assert.equal(await count(),1,'GUI binding');await write(join(context,'process.json'),JSON.stringify({...binding,toolProcessId:id}));
 // A binding and receipt that both name a different root do not settle the scanned binding.
 await atomicWrite(path,{...row,metadata:{contextRoot:control}});
 await write(join(context,'process.json'),JSON.stringify({...binding,toolProcessId:id,root:control}));assert.equal(await count(),1,'another scanned root');
});

test('server retirement follows only the supervisor decision, never a held live child',async t=>{
 const {mkdir,writeFile:write,readdir:list}=await import('node:fs/promises'),{retireReusedServer}=await import('../src/server.js'),{processIdentity}=await import('../src/tool-runtime/identity.js');
 const control=await fixture(t),workspace=join(control,'workspace');await mkdir(join(workspace,'server'),{recursive:true});
 const local=(pid:number,toolProcessId:string)=>({mode:'local',instance:'server_fixture',origin:'ghidra://127.0.0.1:1',repository:'r',readerUser:'reader',publisherUser:'publisher',
  readerSecret:'reader-ref',publisherSecret:'publisher-ref',keySecret:'key-ref',tokenSecret:'token-ref',port:1,identityPort:2,phase:'running',pid,toolProcessId});
 // A live child this owner holds: a conflicting canonical birth in its receipt does not retire it.
 const child=await launchProcess(control,{tool:'ghidra',role:'server',installation:'fixture',metadata:{serverDirectory:workspace}},process.execPath,['-e','setInterval(()=>{},1000)'],{stdio:'ignore'});
 const recordPath=join(control,'runtime/processes',child.toolProcessId+'.json'),record=JSON.parse(await readFile(recordPath,'utf8'));
 await atomicWrite(recordPath,{...record,identity:await otherBirth((await processIdentity(child.pid!))!.birth)});
 assert.equal(await retireReusedServer(workspace,control,local(child.pid!,child.toolProcessId) as never),false);assert.equal(child.exitCode,null);
 // Not even a terminal receipt with a valid recorded end retires a child this owner holds.
 await atomicWrite(recordPath,{...record,state:'exited',endedAt:new Date().toISOString(),identity:await otherBirth((await processIdentity(child.pid!))!.birth)});
 assert.equal(await retireReusedServer(workspace,control,local(child.pid!,child.toolProcessId) as never),false);assert.equal(child.exitCode,null);
 // A proven reuse is retired without authenticating or signalling the new holder.
 const {id}=await staleRow(control,{tool:'ghidra',role:'server',metadata:{serverDirectory:workspace}});
 await write(join(workspace,'server/local.json'),JSON.stringify(local(process.pid,id)));
 assert.equal(await retireReusedServer(workspace,control,local(process.pid,id) as never),true);
 const after=JSON.parse(await readFile(join(workspace,'server/local.json'),'utf8'));assert.equal(after.phase,'stopped');assert.equal(after.pid,undefined);
 assert.ok((await list(join(workspace,'server'))).some(name=>name.startsWith('retired-local-')));process.kill(process.pid,0);
 // A finalized receipt with a valid recorded end retires too, once the PID's holder is proven to be another process.
 const finalized=await staleRow(control,{tool:'ghidra',role:'server',state:'exited',phase:'exec_authorized',endedAt:new Date().toISOString(),metadata:{serverDirectory:workspace}});
 await write(join(workspace,'server/local.json'),JSON.stringify(local(process.pid,finalized.id)));
 assert.equal(await retireReusedServer(workspace,control,local(process.pid,finalized.id) as never),true);
 assert.equal(JSON.parse(await readFile(join(workspace,'server/local.json'),'utf8')).phase,'stopped');
 // The same receipt naming this live process's own birth proves nothing: retirement is refused.
 await atomicWrite(finalized.path,{...finalized.row,identity:(await processIdentity(process.pid))!.birth});
 assert.equal(await retireReusedServer(workspace,control,local(process.pid,finalized.id) as never),false);
 // A stored reuse phase proves nothing while the PID still holds the recorded birth.
 await atomicWrite(finalized.path,{...finalized.row,phase:'pid_identity_changed',endedAt:undefined,identity:(await processIdentity(process.pid))!.birth});
 assert.equal(await retireReusedServer(workspace,control,local(process.pid,finalized.id) as never),false);
 // Runtime admission agrees: a terminal receipt whose PID still holds the recorded birth keeps the server listed.
 const {runtimeProcesses}=await import('../src/runtime-manager.js');
 await atomicWrite(finalized.path,{...finalized.row,identity:(await processIdentity(process.pid))!.birth});
 await write(join(workspace,'server/local.json'),JSON.stringify(local(process.pid,finalized.id)));
 assert.deepEqual((await runtimeProcesses(control)).map(p=>p.kind),['server']);
 // A receipt copied from another profile proves nothing, even with a different birth at the PID.
 const {recordedProcessGone}=await import('../src/tool-runtime/supervisor.js'),other=control+'-other';t.after(()=>rm(other,{recursive:true,force:true}));
 const copied=await staleRow(control,{tool:'ghidra',role:'server',metadata:{serverDirectory:workspace}});
 await atomicWrite(join(other,'runtime/processes',copied.id+'.json'),copied.row);
 assert.equal((await recordedProcessGone(control,copied.id))?.id,copied.id);assert.equal(await recordedProcessGone(other,copied.id),undefined);
 await write(join(workspace,'server/local.json'),JSON.stringify(local(process.pid,copied.id)));
 assert.equal(await retireReusedServer(workspace,other,local(process.pid,copied.id) as never),false);
 assert.deepEqual((await runtimeProcesses(control,other)).map(p=>p.kind),['server']);
 // A PID stored as a string proves nothing, even though the live process answers a liveness probe.
 const stringPid=await staleRow(control,{tool:'ghidra',role:'server',pid:String(process.pid),metadata:{serverDirectory:workspace}});
 assert.equal(await recordedProcessGone(control,stringPid.id),undefined);
 // A missing historical server directory proves nothing and does not throw; authenticated stop decides instead.
 const missing=await staleRow(control,{tool:'ghidra',role:'server',metadata:{serverDirectory:join(control,'removed-workspace')}});
 assert.equal(await retireReusedServer(workspace,control,local(process.pid,missing.id) as never),false);
});

test('headless worker retirement needs an exact end with strong identity or a fresh reuse proof',async t=>{
 const {GhidraContexts}=await import('../src/contexts.js'),{processIdentity}=await import('../src/tool-runtime/identity.js');
 const root=await fixture(t),context=join(root,'workspace/ghidra-native/context/fixture');
 const binding={toolProcessId:'',pid:process.pid,root:context,target:'t_fixture',session:'s_fixture',kind:'context',mode:'headless',runtimeFingerprint:'fixture',endpoint:'http://127.0.0.1:1',program:'/p',tokenSecret:'context-fixture'};
 const {id,path,row}=await staleRow(root,{tool:'ghidra',role:'context',target:'t_fixture',session:'s_fixture',metadata:{contextRoot:context}});binding.toolProcessId=id;
 const backend=new GhidraContexts({directory:join(root,'workspace')} as never,{} as never,{appArguments:{AppDataDirectory:root}} as never) as unknown as {retiredInventoryWorker:(b:unknown)=>Promise<boolean>};
 assert.equal(await backend.retiredInventoryWorker(binding),true,'fresh reuse proof');
 const own=(await processIdentity(process.pid))!.birth;
 for(const patch of [{state:'exited',strongIdentity:false,endedAt:'2026-02-31T12:00:00.000Z'},{state:'exited',strongIdentity:true,endedAt:'2026-02-31T12:00:00.000Z'},
  {state:'exited',strongIdentity:false,endedAt:new Date().toISOString()},{state:'exited',phase:'pid_identity_changed'}]){
  await atomicWrite(path,{...row,...patch,identity:own});assert.equal(await backend.retiredInventoryWorker(binding),false,JSON.stringify(patch));
 }
 await atomicWrite(path,{...row,state:'exited',strongIdentity:true,endedAt:new Date().toISOString(),identity:own});assert.equal(await backend.retiredInventoryWorker(binding),true,'exact end, strong identity');
});

test('a PID proven reused between the two status reads of a stop is not signalled or recorded as stopped',async t=>{
 const {processIdentity}=await import('../src/tool-runtime/identity.js');
 const root=await fixture(t),holder=spawn(process.execPath,['-e','setInterval(()=>{},1000)'],{stdio:'ignore'}),closed=new Promise<void>(ok=>holder.once('close',()=>ok()));
 t.after(async()=>{if(holder.exitCode===null&&holder.signalCode===null)holder.kill('SIGKILL');await closed;});
 const birth=(await processIdentity(holder.pid!))!.birth,{id,path}=await staleRow(root,{pid:holder.pid,identity:birth});
 // An authenticated verifier proves the first read; the PID is then found to hold another process's birth.
 const result=await terminateProcess(root,id,false,async()=>true,async record=>{await atomicWrite(path,{...record,identity:await otherBirth(birth)});});
 assert.equal(result.state,'already_exited');assert.equal(holder.exitCode,null);assert.equal(holder.signalCode,null);
 const after=JSON.parse(await readFile(path,'utf8'));assert.equal(after.outcome,undefined);assert.equal(after.requestedStop,undefined);
});

test('a moved collector keeps blocking even after its own PID disappeared',async t=>{
 const root=await fixture(t),dead=spawn(process.execPath,['-e',''],{stdio:'ignore'});await new Promise<void>(ok=>dead.once('close',()=>ok()));
 const {id,row}=await staleRow(root,{role:'collector',pid:dead.pid,metadata:{nativeChildDeadlines:true}});
 const other=join(root,'other');await atomicWrite(join(other,'runtime/processes',id+'.json'),row);
 assert.equal((await processStatus(other,id)).phase,'profile_binding_changed');await assert.rejects(assertUnused(other,'fixture'),/native helpers cannot be inspected/);
});
