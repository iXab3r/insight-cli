import {migrateLegacy,migrationProcessBlockers} from './legacy-migration.js';
import {collectStorage} from './storage-gc.js';
import {peerStage,peerStages} from './cross-peer.js';
import {ownedDirectory,projectPathWithin,sameDirectory} from './directory-identity.js';
import {releaseStoppedContextCredential,launchContextCredential} from './context-credential.js';
import {recordLifecycle,type StopReason} from './context-diagnostics.js';
import {ghidraBudget} from './budgets.js';
import {launchProcess,terminateProcess,processStatus} from './tool-runtime/supervisor.js';
import {runTool} from './tool-runtime/run.js';
import {verifyGhidraProcess} from './ghidra-processes.js';
import {processIdentity} from './tool-runtime/identity.js';
import { CliError, type CommandContext } from '@eyeauras/cli-factory';
import {runtimeProcesses} from './runtime-manager.js';
import { type ChildProcess } from 'node:child_process';
import { randomUUID, randomBytes } from 'node:crypto';
import { mkdir,mkdtemp, open, readFile, readdir, lstat, rename, link, realpath,copyFile,chmod,writeFile,unlink,rm,stat } from 'node:fs/promises';
import {constants} from 'node:fs';
import { join, delimiter, sep, resolve, dirname, basename } from 'node:path';
import { createServer } from 'node:net';
import { setTimeout as delay } from 'node:timers/promises';
import { nativeHelpers, helperSourcesKey, nativeInputs,nativeJvmDirectories,nativeExtensionArguments, type NativeInputs } from './native-inputs.js';
import { GhidraServer, type ServerBinding } from './server.js';
import { Workspace, type ResearchTarget, type Scope, type GhidraContext, type ScalarChange, type Publication,type DebuggerState,type NativeCheckout } from './workspace.js';
import { type Artifact } from './artifacts.js';
import { object, fail, text, version, stable, digest } from './model.js';
import {failUnresolved} from './unresolved-guidance.js';
import { oversizedReplies, HttpBridge } from './transport.js';
import {scriptInventory,scriptPath} from './scripts.js';
import {logicalPrograms} from './cross-results.js';
import {uiResult} from './ui-results.js';
import {fileURLToPath} from 'node:url';
import {readCallerGoal,awaitCaller} from './debugger-caller.js';
import {debuggerProgramMetadata,debuggerMetadataFingerprint} from './debugger-results.js';
import {nativeQueries} from './query-policy.js';
import {nativeQuery} from './native-queries.js';
import {runInline} from './inline-script.js';
import {researchView} from './research-view.js';
import {sdkWrites} from './sdk-contracts.js';
import {initialRoot,initialIntent,initializeModel,validateInitialIntent} from './initial-model.js';
import {initialProgress} from './initial-progress.js';
import {managedGhidraDebugger,prepareGhidraDebugger} from './ghidra-debugger-runtime.js';
import type {SelectedTool} from './tool-runtime/installer.js';
import {timed} from './internal-timing.js';
import {holdWorkerLease,dropWorkerLease,inWorkerLeaseScope,workerLeaseHeld,workerLeaseHolder,releaseWorkerLease} from './worker-lease.js';

export type ToolMode = 'headless' | 'gui';
interface ProcessBinding {
  toolProcessId?:string; pid: number; endpoint: string; root: string; target: string; context?: string; session?:string;
  mode: ToolMode; debuggerPython?:string; debuggerRuntime?:SelectedTool; program: string; tokenSecret: string; runtimeFingerprint: string;
  kind: 'context' | 'shared' | 'bootstrap' | 'candidate'; baseRevision?:number;viewEpoch?:number;
  /** Loopback idle-lease endpoint of a headless context worker that cools down by itself. */
  leasePort?:number;idleMs?:number;
}
interface Running {binding: ProcessBinding; http: HttpBridge; child?: ChildProcess}
const alive = (pid: number) => {
  try { process.kill(pid,0); return true; }
  catch (error) { if ((error as NodeJS.ErrnoException).code === 'ESRCH') return false; throw error; }
};
const programPath = (target: string) => '/' + target + '.bin';
async function durable(path: string, value: unknown) {
  const temporary=path+'.new-'+randomUUID(),handle=await open(temporary,'wx',0o600);
  try {await handle.writeFile(stable(value));await handle.sync();}finally{await handle.close();}
  await rename(temporary,path);
}
async function exists(path:string){
  try{await lstat(path);return true;}catch(error){if((error as NodeJS.ErrnoException).code==='ENOENT')return false;throw error;}
}
async function port() {
  const listener=createServer();await new Promise<void>((ok,bad)=>{listener.once('error',bad);listener.listen(0,'127.0.0.1',ok);});
  const address=listener.address();if(!address||typeof address==='string')fail('launch','Owned context port allocation failed.');
  await new Promise<void>(ok=>listener.close(()=>ok()));return address.port;
}

/** Isolated native contexts. This layer has no agent-facing instance/worker selector. */
/** Device and file identity of a real directory (not a link), or undefined when it cannot be proved. */
async function directoryIdentity(path:string){
  try{const value=await lstat(path,{bigint:true});return value.isDirectory()&&!value.isSymbolicLink()&&value.ino!==0n?value.dev+':'+value.ino:undefined;}
  catch(error){if((error as NodeJS.ErrnoException).code==='ENOENT')return undefined;throw error;}
}
/** Failures of a private save whose effect in the worker is not proved either way. */
const unprovedSaves=new WeakSet<object>();
/** Failures to prove the end of a worker that was already asked to end. */
const unprovedStops=new WeakSet<object>();
export class GhidraContexts {
  readonly nativeEngine='native-checkout-v1' as const;
  constructor(private readonly workspace: Workspace, private readonly inputs: NativeInputs,
    private readonly c: CommandContext, private readonly running = new Map<string,Running>(),
    private readonly modelTasks = new Map<string,Promise<void>>(),
    private readonly ownedServer = new GhidraServer(workspace.directory,inputs,c),
    private readonly capacity: {slots: Set<string>; inventory?: Promise<void>} = {slots:new Set()}) {}
  /** Post-checkout observations of creations made by this command instance, consumed by the first launch. */
  private readonly created=new Map<string,Record<string,unknown>>();
  fork(c: CommandContext) {return new GhidraContexts(this.workspace,this.inputs,c,this.running,this.modelTasks,this.ownedServer.fork(c),this.capacity);}
  private directory() {return join(this.workspace.directory,'ghidra-native');}
  private server() {return this.ownedServer;}
  async migrate(target:string|undefined,dryRun:boolean){
    const server=this.server(),binding=await server.ensure();
    const stopped=await server.nativeMigration(binding,{operation:'quiescence',nativeRoot:this.directory()});
    if(stopped.state!=='verified')fail('busy','Retained native worker or initial-model lock is unproved; migration is refused.');
    return migrateLegacy(this.workspace,{
      binding:async()=>({origin:binding.origin,repository:binding.repository,runtimeFingerprint:this.inputs.fingerprint}),
      probe:(t,revision)=>server.nativeRead(binding,{operation:'migration-probe',path:programPath(t.id),sourceSha:t.binarySha256,...(revision?{version:revision}:{})}),
      write:q=>server.nativeMigration(binding,q),
      snapshots:async paths=>{const value=await server.nativeMigration(binding,{operation:'snapshots',snapshots:paths});return Array.isArray(value.items)?value.items.map(object):[];},
      verify:async(t,owner,candidate)=>{
        const result=await server.nativeRead(binding,{operation:'verify',path:programPath(t.id),sourceSha:t.binarySha256,fileId:owner.fileId,version:Number(owner.version)+1,marker:owner.marker,fingerprint:candidate.fingerprint});
        if(result.state!=='verified'||result.version!==Number(owner.version)+1)fail('unknown','Migration independent exact-version readback is unproved; check-in will not be retried.');
        const exact=await server.nativeRead(binding,{operation:'migration-probe',path:programPath(t.id),sourceSha:t.binarySha256,version:Number(owner.version)+1,fileId:owner.fileId});
        if(exact.programIdentity!==owner.programIdentity)fail('binding','Migrated program bytes or load identity differ.');
        const original=await server.nativeRead(binding,{operation:'migration-probe',path:programPath(t.id),sourceSha:t.binarySha256,version:owner.version,fileId:owner.fileId});
        if(original.engine!==''||original.fingerprint!==owner.fingerprint||original.programIdentity!==owner.programIdentity)fail('binding','Pre-migration repository version changed.');
      },
      adopt:async t=>{const view=await this.serverView(t),model=this.workspace.model(t);if(model.state==='ready')this.observeNativeShared(t,view);else this.workspace.establishModel(t,view.revision,view.snapshot);},
      knownCheckouts:async(t,rows)=>{
        for(const row of rows){const id=object(row).id;let checkout:NativeCheckout|undefined;
          for(let offset=0;;offset+=100){const sessions=this.workspace.sessions(100,offset);for(const s of sessions)for(let at=0;;at+=100){const contexts=this.workspace.contexts(s.id,100,at);for(const c of contexts)if(c.target===t.id&&c.nativeCheckout?.state==='active'&&c.nativeCheckout.checkoutId===id)checkout=c.nativeCheckout;if(contexts.length<100)break;}if(sessions.length<100)break;}
          if(!checkout)return false;const status=await this.nativeOperation(checkout,'status');
          if(status.state!=='ready'||status.checkedOut!==true||status.checkoutId!==id||status.fileId!==checkout.fileId)return false;
        }return true;
      },
      recoverOpen:async c=>{
        const parent=join(this.directory(),'context',c.id),pending=join(parent,'checkout.json');let intent:Record<string,unknown>;
        try{intent=object(JSON.parse(await readFile(pending,'utf8')));}catch(e){if((e as NodeJS.ErrnoException).code==='ENOENT')return;throw e;}
        const root=await realpath(text(intent.root)),owner=object(intent.owner);
        if(!ownedDirectory(root,this.directory(),['context',c.id,basename(root)])||owner.context!==c.id||owner.target!==c.target||owner.sourceSha!==this.workspace.target(c.target).binarySha256||owner.origin!==binding.origin||owner.repository!==binding.repository||owner.path!==programPath(c.target)||stable(JSON.parse(await readFile(join(root,'native-owner.json'),'utf8')))!==stable(owner))fail('binding','Failed open creation intent changed; its project is retained.');
        const retained=join(this.workspace.directory,'legacy-migrations',c.target,'recovered-opens',c.id);await mkdir(retained,{recursive:true,mode:0o700});
        await durable(join(retained,'recovery.json'),{schema:1,context:c.id,intent,requests:this.workspace.unresolved(c),reason:'No acknowledged private work; all server checkouts independently accounted. Failed creation project retained; next open uses a fresh native checkout in the same session/target.'});
        await rename(pending,join(retained,'checkout-'+randomUUID()+'.json'));
      },
      closed:c=>this.neverStartedOrClosed(c),convert:async c=>{this.workspace.resetMigratedContext(c);}
    },target,dryRun);
  }
  async administration(operation:string,parameters:Record<string,unknown>) {
    if(operation==='stop'){
      if(this.c.profile.values.server)fail('authorization','External server lifecycle is owned by its operator. Use server disconnect.');
      const processes=await runtimeProcesses(dirname(this.workspace.directory));if(processes.some(p=>p.kind!=='server'))fail('busy','Close active Ghidra contexts before stopping their server.');
    }
    return this.server().administration(operation,parameters);
  }
  async sdkFile(operation:string,parameters:Record<string,unknown>){return this.server().sdkFile(operation,parameters);}
  private async prepareRoot(kind: ProcessBinding['kind'], target: string, context?: string) {
    const parent=join(this.directory(),kind,context??target);await mkdir(parent,{recursive:true,mode:0o700});
    // Atomic short suffix: Windows CreateProcess rejects long cwd even when filesystem APIs accept it.
    return mkdtemp(join(parent,'w-'));
  }
  private async launch(root: string, target: ResearchTarget, kind: ProcessBinding['kind'], program: string,
    mode: ToolMode, context?: string, credentials: Record<string,string> = {}): Promise<Running> {
    return timed('worker.launch',kind+'.'+mode,()=>this.launchWorker(root,target,kind,program,mode,context,credentials));
  }
  /** The worker's own retirement receipt: when and why it stopped by itself. */
  private async idleExit(binding:ProcessBinding):Promise<{at:string;reason:StopReason}|undefined>{
    try{const receipt=object(JSON.parse(await readFile(join(binding.root,'idle-exit.json'),'utf8')));
      if(receipt.pid===binding.pid&&typeof receipt.at==='string'&&Number.isFinite(Date.parse(receipt.at)))
        return {at:receipt.at,reason:['capacity_evicted','runtime_changed','maintenance'].includes(String(receipt.reason))?receipt.reason as StopReason:'idle_timeout'};}
    catch{/* Absent or unreadable: the stop reason stays unknown. */}
  }
  private idleMs(){
    const configured=this.c.profile.values.contextIdleMinutes,minutes=configured===undefined?15:Number(configured);
    if(!Number.isSafeInteger(minutes)||minutes<1||minutes>1440)fail('configuration','contextIdleMinutes must be an integer from 1 to 1440.');
    return minutes*60000;
  }
  /** The process behind a receipt PID is gone or is no longer the recorded worker (PID reuse). */
  private async workerGone(binding:ProcessBinding){return !alive(binding.pid)||await this.retiredWorker(binding)||await this.retiredInventoryWorker(binding);}
  /** Wait up to `ms` for a worker that is retiring to exit. */
  private async awaitExit(binding:ProcessBinding,ms=30000){
    for(const deadline=Date.now()+ms;Date.now()<deadline;await delay(250))if(await this.workerGone(binding))return true;
    return this.workerGone(binding);
  }
  /**
   * One idle-lease request. `held`/`idle`: the worker accepts work; `retiring`: it is stopping by itself and
   * refuses new holders; `locked`: a retirement request was refused because a command holds it; `gone`: the
   * recorded worker no longer exists (including PID reuse); `absent`: a worker without cool-down (GUI or older).
   */
  private async lease(binding:ProcessBinding,action:'acquire'|'renew'|'release'|'status'|'retire'|'park_held'|'unpark',holder?:string,reason?:StopReason)
    :Promise<{state:'held'|'idle'|'retiring'|'locked'|'gone'|'absent';holders?:number;idleForMs?:number;scripts?:number}>{
    if(!binding.leasePort)return {state:'absent'};
    if(await this.idleExit(binding)&&await this.workerGone(binding))return {state:'gone'};
    const token=await this.c.secrets.require(binding.tokenSecret);
    let response:Response;
    try{response=await (this.c.fetch??globalThis.fetch)('http://127.0.0.1:'+binding.leasePort+'/insight/lease',{method:'POST',redirect:'error',
      headers:{Authorization:'Bearer '+token,'Content-Type':'application/json'},body:JSON.stringify({action,...(holder?{holder}:{}),...(reason?{reason}:{})}),signal:AbortSignal.timeout(5000)});}
    catch{
      // A closed lease listener is a worker in retirement or gone; it never received this command.
      if(await this.awaitExit(binding,10000))return {state:'gone'};
      fail('busy','Context worker lease is unreachable while its process is alive; it is retained.');
    }
    const value=object(await response.json().catch(()=>({})));
    if(response.status===409)return {state:'retiring'};
    if(response.status===423)return {state:'locked',holders:Number(value.holders)};
    if(response.status!==200||value.pid!==binding.pid||!['held','idle','retiring'].includes(String(value.state))){
      // Another process now owns the port or PID: the recorded worker is gone only if its identity changed.
      if(await this.workerGone(binding))return {state:'gone'};
      fail('binding','Context worker lease belongs to a different process.');
    }
    return {state:value.state as 'held'|'idle'|'retiring',holders:Number(value.holders),idleForMs:Number(value.idleForMs),...(Number.isSafeInteger(value.scripts)?{scripts:Number(value.scripts)}:{})};
  }
  /** Hold a worker for the rest of the current command; outside a command nothing is acquired. */
  private async holdLease(binding:ProcessBinding):Promise<'held'|'retiring'|'gone'|'absent'>{
    if(!binding.leasePort)return 'absent';
    if(!inWorkerLeaseScope()||workerLeaseHeld(binding.root))return 'held';
    const holder=randomUUID(),result=await this.lease(binding,'acquire',holder);
    if(result.state!=='held')return result.state==='gone'?'gone':'retiring';
    holdWorkerLease(binding.root,{holder,
      renew:async()=>{if(alive(binding.pid))await this.lease(binding,'renew',holder);},
      release:async()=>{if(alive(binding.pid))await this.lease(binding,'release',holder);},
    });
    return 'held';
  }
  /**
   * A worker that stopped by itself becomes an ordinary stop: its stop receipt, lifecycle reason and the
   * release of its credential. Returns the reason when the worker ended this way.
   */
  private async settleRetired(binding:ProcessBinding,requested?:StopReason):Promise<StopReason|undefined>{
    // A worker asked to stop that exited before writing its own receipt is settled with the requested reason.
    const exit=await this.idleExit(binding)??(requested?{at:new Date().toISOString(),reason:requested}:undefined);
    if(!exit||!await this.workerGone(binding))return;
    const path=join(binding.root,'stopped.json');
    if(!await exists(path)){
      await durable(path,{pid:binding.pid,tokenSecret:binding.tokenSecret,at:exit.at,reason:exit.reason});
      if(binding.context)await recordLifecycle(this.workspace,binding.context,{at:exit.at,event:'stop',reason:exit.reason,pid:binding.pid});
    }
    if(binding.context)this.capacity.slots.delete(binding.context);
    this.running.delete(binding.root);dropWorkerLease(binding.root);
    await releaseStoppedContextCredential(this.directory(),binding,this.c.secrets,alive,()=>this.workerGone(binding));
    return exit.reason;
  }
  /** Ask an unheld leased worker to stop now and settle it; false when a command holds it. */
  private async retireWorker(binding:ProcessBinding,reason:'capacity_evicted'|'runtime_changed'|'maintenance'):Promise<boolean>{
    // The worker accepts a retirement before it answers: a request without a usable answer may have been accepted.
    const result=await this.lease(binding,'retire',undefined,reason).catch(error=>{if(error&&typeof error==='object')unprovedStops.add(error);throw error;});
    if(result.state==='locked'||result.state==='absent')return false;
    if(!await this.awaitExit(binding)){
      try{fail('busy','A context worker asked to stop has not exited yet; it is retained.');}
      catch(error){unprovedStops.add(error as object);throw error;}
    }
    await this.settleRetired(binding,reason);return true;
  }
  private async launchWorker(root: string, target: ResearchTarget, kind: ProcessBinding['kind'], program: string,
    mode: ToolMode, context: string|undefined, credentials: Record<string,string>): Promise<Running> {
    if((await nativeInputs(this.c.profile.values,this.workspace.directory,this.c)).fingerprint!==this.inputs.fingerprint)
      fail('binding','Native runtime inputs changed while this owner runs; stop the CLI owner (ipc-server stop) and repeat the command. Workers of the previous runtime stop when their contexts are next used.');
    // A launch follows the proved end of the root's previous worker: its marker, readable or not, names nothing now.
    // A worker this owner still runs here, or a marker that cannot be cleared, would make the new worker ambiguous.
    const previous=this.running.get(root);
    if(previous&&alive(previous.binding.pid)&&!(previous.child&&(previous.child.exitCode!==null||previous.child.signalCode!==null)))fail('busy','This checkout still has a running worker; it is retained.');
    await rm(join(root,'parked.json'),{recursive:true,force:true}).catch(()=>{fail('binding','The parking marker of the previous worker in this checkout cannot be cleared; remove parked.json from the context directory.');});
    const endpointPort=await port(),tokenSecret='context-'+randomUUID(),token=randomBytes(32).toString('hex');
    // Headless context workers outlive their Factory owner and cool down after the configured idle time.
    const lease=kind==='context'&&mode==='headless'?{leasePort:await port(),idleMs:this.idleMs()}:undefined;
    const classes=await nativeHelpers(this.workspace.directory,this.inputs,this.c);
    let debuggerEnvironment:Record<string,string>={},debuggerPython:string|undefined,debuggerRuntime:SelectedTool|undefined;
    if(mode==='gui'){
      if(managedGhidraDebugger())debuggerRuntime=await prepareGhidraDebugger(this.c);
      const python=join(root,'debug-python-'+randomUUID());await mkdir(python,{mode:0o700});debuggerPython=python;
      const prepared=await runTool(this.c,{tool:'ghidra',role:'debugger-wheels',installation:this.inputs.fingerprint,executable:this.inputs.java,arguments:['-cp',classes,'InsightPythonWheels',python,...this.inputs.debuggerWheels],timeoutMs:30000,maxOutputBytes:65536});
      if(object(JSON.parse(prepared.stdout)).state!=='prepared')fail('configuration','Owned debugger Python dependencies could not be prepared.');
      debuggerEnvironment={INSIGHT_DEBUGGER_PYTHON:python,PYTHONPATH:python,PYTHONNOUSERSITE:'1',PYTHONDONTWRITEBYTECODE:'1',PYTHONPYCACHEPREFIX:join(python,'isolated-cache')};
      if(process.platform==='darwin'){
        const bin=join(root,'debug-bin-'+randomUUID());await mkdir(bin,{mode:0o700});
        const quote=(value:string)=>"'"+value.replaceAll("'","'\\''")+"'",launch=join(root,'debugger-run','current.json');
        await writeFile(join(bin,'lldb'),'#!/bin/sh\n'+
          'directory='+quote(root)+'\nif [ -f '+quote(launch)+' ]; then\n directory=$(/usr/bin/plutil -extract cwd raw -o - '+quote(launch)+') || exit 1\nfi\n'+
          'cd "$directory" || exit 1\nexec '+quote(process.execPath)+' '+quote(fileURLToPath(new URL('./debugger-supervisor.js',import.meta.url)))+' '+quote(root)+' "$@"\n',{mode:0o500});
        debuggerEnvironment.PATH=bin+delimiter+(this.c.environment.PATH??process.env.PATH??'/usr/bin:/bin');
      }
    }
    const main=mode==='gui'?'InsightGuiMain':'InsightHeadlessMain';
    const args=mode==='gui'?[root,'view',String(endpointPort)]:['--bind','127.0.0.1','--port',String(endpointPort)];
    const log=await open(join(root,'runtime.log'),'a',0o600);
    let binding!:ProcessBinding;
    let child:Awaited<ReturnType<typeof launchProcess>>;
    try{
    child=await launchContextCredential(this.c.secrets,tokenSecret,token,onSpawn=>launchProcess(this.c.appArguments.AppDataDirectory,{tool:'ghidra',role:mode==='gui'?'gui':kind,installation:this.inputs.fingerprint,target:target.id,session:context?this.workspace.contextById(context).session:undefined,metadata:{contextRoot:root}},this.inputs.java,['-Xmx768m','-Djava.awt.headless='+String(mode!=='gui'),'-Dghidra.home='+this.inputs.ghidraHome,
      ...nativeJvmDirectories(root),...nativeExtensionArguments(this.inputs),'-cp',classes+delimiter+this.inputs.classpath,main,...args],
      {cwd:root,detached:true,windowsHide:true,stdio:['ignore',log.fd,log.fd],
        env:{PATH:this.c.environment.PATH??process.env.PATH,HOME:root,TMPDIR:root,XDG_RUNTIME_DIR:root,
          ...(process.platform==='win32'?{SystemRoot:process.env.SystemRoot,WINDIR:process.env.WINDIR,ComSpec:process.env.ComSpec,TEMP:root,TMP:root,USERPROFILE:root,LOCALAPPDATA:root,APPDATA:root}:{}),
          INSIGHT_TOOL_APPDATA:this.c.appArguments.AppDataDirectory,GHIDRA_MCP_AUTH_TOKEN:token,GHIDRA_MCP_FILE_ROOT:root,GHIDRA_MCP_SHARED_PROJECT_DIR:root,
          GHIDRA_MCP_ALLOW_SCRIPTS:'1',...(lease?{INSIGHT_WORKER_LEASE_PORT:String(lease.leasePort),INSIGHT_WORKER_IDLE_MS:String(lease.idleMs)}:{}),...debuggerEnvironment,...credentials}},{signal:this.c.signal,onSpawn}),async spawned=>{
        if(!spawned.pid)fail('launch','Owned context did not obtain a PID.');
        binding={toolProcessId:spawned.toolProcessId,pid:spawned.pid,endpoint:`http://127.0.0.1:${endpointPort}`,root,...(debuggerPython?{debuggerPython}:{}),...(debuggerRuntime?{debuggerRuntime}:{}),target:target.id,
          ...(context?{context,session:this.workspace.contextById(context).session}:{}),kind,mode,program,tokenSecret,runtimeFingerprint:this.inputs.fingerprint,...(lease??{})};
        await durable(join(root,'process.json'),binding);
      },async spawned=>{
        if(binding)await this.stopRecord({binding,child:spawned,http:new HttpBridge(binding.endpoint,this.c.fetch,this.c.signal,token)},false,true,'startup_failed');
      });
    }finally{await log.close();}
    child.on('error',()=>{});child.unref();
    if(!child.pid)fail('launch','Owned Ghidra context could not be launched.');
    const record={binding,http:await this.bridge(binding,token),child};
    this.running.set(root,record);
    const deadline=Date.now()+90000;
    try {
      let ready=false;
      while(!ready&&Date.now()<deadline&&child.exitCode===null&&child.signalCode===null&&!this.c.signal.aborted) {
        try {
          const info=await record.http.instance();
          if(info.pid!==binding.pid||info.tcp_port!==endpointPort)fail('binding','Context endpoint belongs to a different native process.');
          ready=true;
        } catch {await delay(100);}
      }
      if(!ready)fail('launch','Owned Ghidra context did not become ready; its stage is retained.');
      if(context)await recordLifecycle(this.workspace,context,{at:new Date().toISOString(),event:'start',reason:'native_launch',pid:binding.pid});
      // A fresh worker is held by the command that launched it; a failure here is reported as is, never retried.
      if(context&&['retiring','gone'].includes(await this.holdLease(binding)))fail('launch','Owned context worker stopped right after its start; its stage is retained.');
      return record;
    } catch(error) {
      if(child.exitCode===null&&child.signalCode===null)child.kill('SIGTERM');
      for(let i=0;i<100&&child.exitCode===null&&child.signalCode===null;i++)await delay(50);
      if(child.exitCode!==null||child.signalCode!==null)
        await this.stopRecord(record,false,true,'startup_failed');
      this.running.delete(root);throw error;
    }
  }
  /** A bridge to a context worker. A leased worker also runs this package's helper scripts in-process. */
  private async bridge(binding:ProcessBinding,token:string|undefined){
    const http=new HttpBridge(binding.endpoint,this.c.fetch,this.c.signal,token,undefined,ghidraBudget(this.c.profile.values,'save'));
    if(binding.leasePort){
      // The worker serves only callers whose helper sources are the ones its classes were compiled from.
      // The worker decides admission first and then compares sources. Unreadable sources name no worker's classes:
      // the worker still admits or refuses, and only then leaves the script to the inline provider.
      http.owned={port:binding.leasePort,helpers:await helperSourcesKey().catch(()=>'')};
    }
    return http;
  }
  private async verified(binding: ProcessBinding, target: ResearchTarget, verifySource = true): Promise<Running> {
    const root=await realpath(binding.root);
    if(!ownedDirectory(root,this.directory(),[binding.kind,binding.context??binding.target,basename(root)])||binding.target!==target.id||binding.runtimeFingerprint!==this.inputs.fingerprint)
      fail('binding','Native context receipt does not match its profile, target or runtime.');
    if(stable(JSON.parse(await readFile(join(root,'process.json'),'utf8')))!==stable(binding))
      fail('binding','Native context receipt changed.');
    const token=await this.c.secrets.require(binding.tokenSecret);
    const http=await this.bridge(binding,token);
    const info=await http.instance();
    if(info.pid!==binding.pid||info.tcp_port!==Number(new URL(binding.endpoint).port)||
        !projectPathWithin(info.project_path,binding.root))fail('binding','Live context PID, endpoint or project no longer matches its receipt.');
    const record={...this.running.get(root),binding,http};this.running.set(root,record);
    if(verifySource)await this.source(record,target);return record;
  }
  private async source(record: Running, target: ResearchTarget) {
    const result=object(await record.http.call('/get_program_options',{program:record.binding.program,group:'Program Information'}));
    if(!Array.isArray(result.options)||object(result.options.find(value=>object(value).name==='Executable SHA256')??{}).value!==target.binarySha256)
      fail('binding','Opened native program does not match the target input bytes.');
    return object(await record.http.call('/get_metadata',{program:record.binding.program}));
  }
  private async stopRecord(record: Running, ready = true, releaseCapacity = true, reason:StopReason='temporary_complete') {
    return timed('worker.stop',reason,()=>this.stopWorker(record,ready,releaseCapacity,reason));
  }
  private async stopWorker(record: Running, ready: boolean, releaseCapacity: boolean, reason:StopReason) {
    const {binding,child}=record;
    const childFinished=child&&child.pid===binding.pid&&(child.exitCode!==null||child.signalCode!==null);
    if(!childFinished&&alive(binding.pid)) {
      if(ready)await this.verified(binding,this.workspace.target(binding.target),false);
      else if(!child||child.pid!==binding.pid)fail('binding','Unready process may only be stopped through its original child handle.');
      if(ready&&binding.mode==='gui'){
        const token=await this.c.secrets.require(binding.tokenSecret),http=new HttpBridge(binding.endpoint,this.c.fetch,new AbortController().signal,token,60000);
        await this.debuggerHelperRecord({...record,http},'Stop','INSIGHT_DEBUGGER_STOPPED');
      }
      // Once it is asked to end, the worker may save changed programs while it shuts down: a stop that is not
      // proved afterwards says nothing about the saved program.
      try{
        if(binding.toolProcessId)await terminateProcess(this.c.appArguments.AppDataDirectory,binding.toolProcessId,false,r=>verifyGhidraProcess(r,this.c));
        else process.kill(binding.pid,'SIGTERM');
        for(let i=0;i<100&&alive(binding.pid);i++)await delay(50);
        if(alive(binding.pid))fail('busy','Owned context did not stop; its stage is retained.');
      }catch(error){if(error&&typeof error==='object')unprovedStops.add(error);throw error;}
    }
    // Only a worker that is gone needs no release: a failed stop keeps the command's hold, which then ends with it.
    dropWorkerLease(binding.root);
    if(binding.mode==='gui')await this.debuggerReleased(binding);
    const at=new Date().toISOString();
    await durable(join(binding.root,'stopped.json'),{pid:binding.pid,tokenSecret:binding.tokenSecret,at,reason});
    if(binding.context)await recordLifecycle(this.workspace,binding.context,{at,event:'stop',reason,pid:binding.pid});
    if(releaseCapacity&&binding.context)this.capacity.slots.delete(binding.context);
    this.running.delete(binding.root);
    await releaseStoppedContextCredential(this.directory(),binding,this.c.secrets,alive,()=>this.retiredWorker(binding));
  }
  private async retiredWorker(binding:ProcessBinding):Promise<boolean>{
    if(!binding.toolProcessId)return false;
    try{
      const row=await processStatus(this.c.appArguments.AppDataDirectory,binding.toolProcessId);
      return ['exited','failed'].includes(row.state)&&row.strongIdentity===true&&
        typeof row.endedAt==='string'&&Number.isFinite(Date.parse(row.endedAt))&&
        row.id===binding.toolProcessId&&row.tool==='ghidra'&&row.pid===binding.pid&&
        row.target===binding.target&&row.session===binding.session&&
        row.role===(binding.mode==='gui'?'gui':binding.kind)&&row.installation===binding.runtimeFingerprint&&
        typeof row.metadata?.contextRoot==='string'&&sameDirectory(row.metadata.contextRoot,binding.root);
    }catch{return false;}
  }
  private async debuggerReleased(binding:ProcessBinding){
    const root=await realpath(binding.root);if(!ownedDirectory(root,this.directory(),[binding.kind,binding.context??binding.target,basename(root)])||
      stable(JSON.parse(await readFile(join(root,'process.json'),'utf8')))!==stable(binding))fail('binding','Debugger lifetime binding moved outside its owned context.');
    const directory=join(root,'debugger-supervisors'),deadline=Date.now()+15000;
    for(;;){let names:string[];try{names=await readdir(directory);}catch(error){if((error as NodeJS.ErrnoException).code==='ENOENT')return;throw error;}
      let pending=false;
      for(const name of names.filter(name=>/^[a-f0-9-]{36}\.json$/.test(name))){
        const path=join(directory,name);if(await realpath(path)!==resolve(path))fail('binding','Debugger lifetime receipt moved.');
        const row=object(JSON.parse(await readFile(path,'utf8')));
        if(row.schema!==1||row.id+'.json'!==name||row.root!==binding.root||row.context!==binding.context||row.target!==binding.target)fail('binding','Debugger lifetime receipt changed.');
        if(row.guiPid!==binding.pid||row.ownerToken!==binding.tokenSecret)continue;
        if(row.state==='closed'&&row.inferiorTerminated===true)continue;
        if(row.state==='failed')fail('blocked','Owned debugger termination remains unverified; its receipt and trace are retained.');
        pending=true;
      }
      if(!pending)return;if(Date.now()>=deadline)fail('busy','Owned debugger cleanup is still pending; its context is retained.');await delay(100);
    }
  }
  private async capture(record: Running): Promise<Artifact> {
    const context=record.binding.kind==='context'?this.workspace.contextById(record.binding.context!):undefined;
    // Never write a detached worker's project: its engine alone can capture that state.
    if(context&&(!context.nativeCheckout||context.nativeCheckout.root!==record.binding.root))fail('migration','This worker belongs to legacy detached work. Save and close it with the release that started it, then run ghidra migrate.');
    // A save that was not acknowledged, for whatever reason, may still have happened in the worker.
    try{
      const result=object(await record.http.call('/save_program',{program:record.binding.program}));
      if(result.success!==true)fail('save','Private program save was not acknowledged.');
    }catch(error){if(error&&typeof error==='object')unprovedSaves.add(error);throw error;}
    if(context?.nativeCheckout){
      // One inline pass fingerprints the saved bytes and inspects their debugger metadata.
      // A native receipt names mutable project bytes. Retain this small metadata witness while
      // those exact bytes are present; an older receipt cannot be inspected after the next save.
      const {inspected,...saved}=object(await this.nativeView(record,{operation:'capture',parameters:{kind:'debugger_bookmarks'}}));
      return this.nativeReceipt(context.nativeCheckout,{...saved,debuggerMetadata:debuggerMetadataFingerprint(inspected)});
    }
    const output=join(record.binding.root,'exports');await mkdir(output,{recursive:true,mode:0o700});
    const name='saved-'+randomUUID()+'.gzf';
    const exported=object(await record.http.call('/export_program',{program_name:record.binding.program,output_dir:output,output_name:name}));
    if(exported.success!==true)fail('save','Saved private snapshot export was not acknowledged.');
    return this.captureExport(join(output,name));
  }
  /** The captured artifact is the only retained copy of an export stage. */
  private async captureExport(path:string):Promise<Artifact>{
    const artifact=await this.workspace.captureSnapshot(path);await unlink(path).catch(()=>{});return artifact;
  }
  private async nativeView(record:Running,parameters:Record<string,unknown>){
    const response=object(await record.http.script(record.binding.program,'InsightNativeView',Buffer.from(JSON.stringify(parameters),'utf8').toString('base64')));
    if(response.success!==true||typeof response.console_output!=='string')fail('partial','Saved native view inspection did not complete.');
    const matches=[...response.console_output.matchAll(/^INSIGHT_NATIVE:(.+)$/gm)];if(matches.length!==1)fail('partial','Native saved-view result is missing.');
    return object(JSON.parse(matches[0]![1]!)).value;
  }
  private async nativeReceipt(checkout:NativeCheckout,saved:Record<string,unknown>):Promise<Artifact>{
    if(saved.fileId!==checkout.fileId||saved.version!==checkout.baseVersion||typeof saved.fingerprint!=='string'||!/^[a-f0-9]{64}$/.test(saved.fingerprint))fail('binding','Saved native view differs from its checkout identity/base.');
    const path=join(checkout.root,'saved-view.json');await durable(path,{schema:1,engine:this.nativeEngine,source:'checkout',checkout,...saved});return this.workspace.captureNative(path);
  }
  /** Exact server versions are immutable for one item: a verified reader view is reusable by this runtime and repository. */
  private versionCache(targetId:string,binding:ServerBinding,versionNumber:number,fileId:string){
    const target=this.workspace.target(targetId);
    const identity={schema:1,origin:binding.origin,repository:binding.repository,path:programPath(targetId),sourceSha:target.binarySha256,runtimeFingerprint:this.inputs.fingerprint,fileId,version:versionNumber};
    return {identity,path:join(this.directory(),'shared-views',targetId,'versions','v'+versionNumber+'-'+digest(identity).slice(0,32)+'.json')};
  }
  private async rememberVersion(targetId:string,binding:ServerBinding,value:Record<string,unknown>){
    if(value.state!=='verified'||!Number.isSafeInteger(value.version)||typeof value.fileId!=='string'||typeof value.fingerprint!=='string'||!/^[a-f0-9]{64}$/.test(value.fingerprint))return;
    const {identity,path}=this.versionCache(targetId,binding,Number(value.version),value.fileId);
    // Only the immutable identity of the version is kept; live checkout lists are never served from the cache.
    await mkdir(dirname(path),{recursive:true,mode:0o700});await durable(path,{identity,value:{state:'verified',version:value.version,fileId:value.fileId,fingerprint:value.fingerprint}});
    await this.pruneVersions(dirname(path),identity);
  }
  /** Keep only views of the current server, repository, input and runtime, and at most the 64 most recent. */
  private async pruneVersions(directory:string,current:Record<string,unknown>){
    const keys=['origin','repository','path','sourceSha','runtimeFingerprint'],kept:{path:string;at:number}[]=[];
    for(const name of await readdir(directory)){
      const path=join(directory,name);
      if(!/^v\d+-[a-f0-9]{32}\.json$/.test(name)){continue;}
      try{
        const identity=object(object(JSON.parse(await readFile(path,'utf8'))).identity);
        if(keys.every(key=>identity[key]===current[key])){kept.push({path,at:(await stat(path)).mtimeMs});continue;}
      }catch(error){if((error as NodeJS.ErrnoException).code==='ENOENT')continue;}
      await rm(path,{force:true});
    }
    for(const stale of kept.sort((a,b)=>b.at-a.at).slice(64))await rm(stale.path,{force:true});
  }
  private async cachedVersion(targetId:string,binding:ServerBinding,versionNumber:number,fileId:string):Promise<Record<string,unknown>|undefined>{
    const {identity,path}=this.versionCache(targetId,binding,versionNumber,fileId);
    try{
      const entry=object(JSON.parse(await readFile(path,'utf8'))),value=object(entry.value);
      if(stable(entry.identity)===stable(identity)&&value.state==='verified'&&value.version===versionNumber&&value.fileId===fileId&&typeof value.fingerprint==='string')return value;
    }catch(error){if((error as NodeJS.ErrnoException).code!=='ENOENT'&&!(error instanceof SyntaxError))throw error;}
  }
  private async serverView(targetId:string,versionNumber?:number,fileId?:string):Promise<{revision:number;snapshot:Artifact;value:Record<string,unknown>}>{
    const server=this.server(),binding=await server.ensure(),target=this.workspace.target(targetId);
    let value=versionNumber&&fileId?await this.cachedVersion(targetId,binding,versionNumber,fileId):undefined;
    if(!value){
      value=await server.nativeRead(binding,{operation:'latest',path:programPath(targetId),sourceSha:target.binarySha256,...(versionNumber?{version:versionNumber}:{}),...(fileId?{fileId}:{})});
      await this.rememberVersion(targetId,binding,value);
    }
    if(value.state!=='verified'||typeof value.fileId!=='string'||typeof value.fingerprint!=='string')fail('binding','Native shared model is unverified or requires an explicit legacy migration.');
    const revision=version(value.version),root=join(this.directory(),'shared-views',targetId);await mkdir(root,{recursive:true,mode:0o700});
    const path=join(root,'current.json');await durable(path,{schema:1,engine:this.nativeEngine,source:'server',target:targetId,origin:binding.origin,repository:binding.repository,path:programPath(targetId),
      sourceSha:target.binarySha256,runtimeFingerprint:this.inputs.fingerprint,version:revision,fileId:value.fileId,fingerprint:value.fingerprint});
    return {revision,snapshot:await this.workspace.captureNative(path),value};
  }
  private observeNativeShared(target:string,shared:{revision:number;snapshot:Artifact}){
    const model=this.workspace.model(target);
    // A context's exact immutable base can predate another context's observation.
    if(model.state==='ready'&&shared.revision>=(model.sharedRevision??1))this.workspace.observeShared(target,shared.revision,shared.snapshot);
  }
  private async nativeOwner(checkout:NativeCheckout){
    const root=await realpath(checkout.root),context=this.workspace.contextById(checkout.context);
    if(!ownedDirectory(root,this.directory(),['context',context.id,basename(root)]))fail('binding','Native checkout moved.');
    // The creating runtime is provenance. Ghidra itself refuses a database that needs an upgrade.
    const owner=object(JSON.parse(await readFile(join(root,'native-owner.json'),'utf8'))),binding=await this.server().ensure();
    if(context.nativeCheckout?.root!==checkout.root||owner.context!==context.id||owner.target!==context.target||owner.origin!==binding.origin||owner.repository!==binding.repository||owner.path!==programPath(context.target)||owner.sourceSha!==this.workspace.target(context.target).binarySha256||owner.runtimeFingerprint!==checkout.runtimeFingerprint)
      fail('binding','Native checkout owner/server binding changed.');
    return {root,owner,binding};
  }
  private async nativeOperation(checkout:NativeCheckout,operation:string,parameters:Record<string,unknown>={}){
    // The owner and server binding are proved here, before dispatch: an unreachable server sends no Update or check-in.
    const {root,owner,binding}=await this.nativeOwner(checkout).catch(error=>operation==='update'||operation==='checkin'?this.unsent(operation,error):Promise.reject(error));
    return this.server().nativeCheckout(binding,{root,owner,operation,fileId:checkout.fileId,checkoutId:checkout.checkoutId,...parameters});
  }
  private async shared(target: ResearchTarget, binding: ServerBinding): Promise<Running> {
    const root=await this.prepareRoot('shared',target.id);
    const server=this.server();
    const record=await this.launch(root,target,'shared',programPath(target.id),'headless',undefined,await server.credentials(binding,'reader'));
    try {
      await record.http.call('/server/connect');
      await record.http.call('/open_project',{path:binding.origin+'/'+binding.repository});
      const opened=object(await record.http.call('/open_program',{path:record.binding.program}));
      if(opened.read_only!==true||opened.path!==record.binding.program)fail('authorization','Shared baseline must open through verified read-only authority.');
      await this.verified(record.binding,target);return record;
    } catch(error){await this.stopRecord(record,false);throw error;}
  }
  private async retireLegacyBootstrap(target:ResearchTarget){
    const parent=join(this.directory(),'bootstrap',target.id);
    let entries;try{entries=await readdir(parent,{withFileTypes:true});}catch(error){if((error as NodeJS.ErrnoException).code==='ENOENT')return;throw error;}
    for(const entry of entries){
      if(!entry.isDirectory())continue;
      const root=join(parent,entry.name);if(await realpath(root)!==resolve(root))fail('binding','Legacy initial-import stage moved outside owned storage.');
      const binding=JSON.parse(await readFile(join(root,'process.json'),'utf8')) as ProcessBinding;
      if(await realpath(binding.root)!==root||binding.target!==target.id||binding.kind!=='bootstrap'||binding.program!==programPath(target.id))fail('binding','Legacy bootstrap receipt changed.');
      let stopped=false;
      try{const receipt=object(JSON.parse(await readFile(join(root,'stopped.json'),'utf8')));stopped=receipt.pid===binding.pid&&receipt.tokenSecret===binding.tokenSecret;}
      catch(error){if((error as NodeJS.ErrnoException).code!=='ENOENT')throw error;}
      if(stopped)continue;
      if(alive(binding.pid))await this.stopRecord(await this.verified(binding,target,false));
    }
  }
  private async initialModel(target: ResearchTarget) {
    const model=this.workspace.model(target.id);if(model.state==='ready')return;
    const server=this.server(),binding=await server.ensure();
    const held=this.workspace.activePublication(target.id);
    if(held)failUnresolved(this.workspace,{session:held.session,target:target.id},'Shared publication requires reconciliation before initial-model recovery.');
    const intent=await initialIntent(this.workspace,target.id);
    if(intent){
      await validateInitialIntent(this.workspace,target,binding,this.inputs.fingerprint,undefined,true);
      if(intent.runtimeFingerprint!==this.inputs.fingerprint){
        const root=initialRoot(this.workspace,target.id);
        const result=await server.initialRecovery(binding,root,this.inputs.fingerprint);
        if(result.state==='busy')fail('busy','The retained initial-model worker is still active.');
        if(result.state==='candidate'){
          const receipt=text(result.receipt);if(!/^canonical-[a-f0-9-]{36}\.json$/.test(receipt))fail('binding','Invalid canonical recovery receipt.');
          const proof=await server.initialRecovery(binding,root,this.inputs.fingerprint,receipt);
          if(proof.state!=='verified'||proof.version!==result.version||proof.snapshotBuffersVerified!==true||proof.snapshot!==result.snapshot||
              typeof proof.snapshot!=='string'||!/^canonical-[a-f0-9-]{36}\.gzf$/.test(proof.snapshot))
            fail('unknown','Canonical model changed or independent recovery readback remains unproved.');
          const snapshot=await this.workspace.captureSnapshot(join(root,proof.snapshot));
          if(snapshot.sha256!==proof.snapshotSha256)fail('binding','Recovered canonical snapshot changed.');
          this.workspace.establishModel(target.id,version(proof.version),snapshot);
          await initialProgress(root,target.id,'complete','complete');return;
        }
        if(result.state!=='absent'||result.root!=='runtime-'+this.inputs.fingerprint)fail('unknown','Retained initial-model outcome requires reconciliation.');
        await initializeModel(this.workspace,target,binding,server,this.inputs.fingerprint,join(root,String(result.root)));return;
      }
    }
    if(!intent){
      // Old builds imported into an unversioned local shared-project stage. First stop
      // its authenticated worker; a failed probe is never treated as authoritative absence.
      if(model.state==='unknown')await this.retireLegacyBootstrap(target);
      const status=await server.programStatus(binding,programPath(target.id));
      if(status.state!=='absent')fail('unknown','Canonical initial target already exists or is reserved; retain its original stage for independent reconciliation.');
    }
    await initializeModel(this.workspace,target,binding,server,this.inputs.fingerprint);
  }
  private async model(target: ResearchTarget) {
    let task=this.modelTasks.get(target.id);
    if(!task) {
      task=this.initialModel(target).finally(()=>{if(this.modelTasks.get(target.id)===task)this.modelTasks.delete(target.id);});
      this.modelTasks.set(target.id,task);
    }
    await task;return this.workspace.model(target.id);
  }
  private async privateCopy(context: GhidraContext, snapshot: Artifact): Promise<Running&{generation?:number}> {
    // A failed inventory is never cached: the next open repeats it.
    if(!this.capacity.inventory)this.capacity.inventory=this.inventory().catch(error=>{this.capacity.inventory=undefined;throw error;});
    await timed('context.inventory','owned',async()=>{await this.capacity.inventory;});
    // Workers that stopped by themselves no longer hold capacity.
    for(const [root,record] of [...this.running])if(record.binding.kind==='context'&&record.binding.context&&await this.workerGone(record.binding)){
      if(!await this.settleRetired(record.binding)){this.running.delete(root);this.capacity.slots.delete(record.binding.context);}
    }
    const configured=this.c.profile.values.maxContexts,max=configured===undefined?4:Number(configured);
    if(!Number.isSafeInteger(max)||max<1||max>16)fail('configuration','maxContexts must be an integer from 1 to 16.');
    if(!this.capacity.slots.has(context.id)&&this.capacity.slots.size>=max)await this.evictIdle(context.id);
    if(!this.capacity.slots.has(context.id)&&this.capacity.slots.size>=max)
      fail('limit','Owned context capacity is occupied; close a saved context before opening another.');
    this.capacity.slots.add(context.id);
    let record: Running|undefined;
    try {
      const target=this.workspace.target(context.target),checkout=context.nativeCheckout;
      if(!checkout||checkout.state!=='active')fail('binding','An active native checkout is required.');
      await this.nativeOwner(checkout);const root=checkout.root;
      // Another runtime first proves, without an upgrade, that it can read the saved database.
      if(checkout.runtimeFingerprint!==this.inputs.fingerprint){
        const observed=await this.nativeOperation(checkout,'status');
        if(observed.state!=='ready'||observed.checkoutId!==checkout.checkoutId)fail('binding','This runtime cannot open the native checkout without changing it; the project is retained.');
      }
      const first=!await exists(join(root,'process.json'));
      // Missing process/control receipts are not evidence about the saved project. Prove its bytes before launch.
      const created=this.created.get(checkout.root);this.created.delete(checkout.root);
      const fresh=created&&created.checkoutId===checkout.checkoutId&&created.fileId===checkout.fileId?created:undefined;
      const continued=fresh?undefined:await this.continuedObservation(checkout);
      const pristine=(first||continued?await this.pristineNative(context,checkout,undefined,fresh??continued):undefined)??await this.discardedPristine(context,checkout);
      record=await this.launch(root,target,'context',checkout.path,'headless',context.id);
      const project=object(await record.http.call('/open_project',{path:join(root,'view.gpr')}));
      if(project.success===false)fail('launch','Native working project could not be reopened.');
      const opened=object(await record.http.call('/open_program',{path:record.binding.program}));
      if(opened.path!==record.binding.program||opened.read_only===true)fail('binding','Native checkout did not open its saved writable program.');
      await this.verified(record.binding,target);
      record.binding.baseRevision=context.baseRevision??this.workspace.model(context.target).sharedRevision;
      record.binding.viewEpoch=context.viewEpoch??0;
      await durable(join(root,'process.json'),record.binding);
      await durable(join(this.directory(),'context',context.id,'current.json'),record.binding);
      const generation=pristine?await this.recordOpened(context,checkout,record,pristine):undefined;
      // The post-publication proof covers exactly one launch.
      if(continued)await rm(join(checkout.root,'continued.json'),{force:true});
      if(context.workingSnapshot)await recordLifecycle(this.workspace,context.id,{at:new Date().toISOString(),event:'restore',reason:'saved_snapshot',pid:record.binding.pid});
      return generation===undefined?record:{...record,generation};
    } catch(error){if(record)await this.stopRecord(record,false,true,'startup_failed');else this.capacity.slots.delete(context.id);throw error;}
  }
  private async pristineNative(context:GhidraContext,checkout:NativeCheckout,discard?:{request:string;files:string[]},created?:Record<string,unknown>):Promise<Record<string,unknown>|undefined>{
    if(!context.workingSnapshot||!context.baseSnapshot||context.scalars.length||context.complexChanges.length||context.debugger?.traces.length||
      this.workspace.uncertainOutcome(context)||this.workspace.activePublication(context.target))return;
    const read=async(artifact:Artifact)=>object(JSON.parse(await readFile(await this.workspace.artifacts.verify(artifact),'utf8')));
    const [local,base]=[await read(context.workingSnapshot),await read(context.baseSnapshot)];
    if(base.source!=='server'||base.version!==checkout.baseVersion||base.fileId!==checkout.fileId||local.fingerprint!==base.fingerprint||
      base.origin!==checkout.origin||base.repository!==checkout.repository)return;
    // A creation in this command already observed the closed checkout from a helper that never ran agent code.
    const observed=created??await this.nativeOperation(checkout,'status');
    if(observed.state!=='ready'||observed.checkedOut!==true||observed.modified!==false||observed.recoverable!==false||observed.fileId!==checkout.fileId||
      observed.checkoutId!==checkout.checkoutId||observed.baseVersion!==checkout.baseVersion||!Array.isArray(observed.projectFiles)||
      stable([...observed.projectFiles].sort())!==stable([basename(checkout.path),...(discard?.files??[])].sort()))return;
    const saved=object(observed.saved);
    if(saved.fingerprint!==base.fingerprint||saved.fileId!==checkout.fileId||saved.version!==checkout.baseVersion)return;
    return {fingerprint:saved.fingerprint,fileId:checkout.fileId,checkoutId:checkout.checkoutId,baseVersion:checkout.baseVersion,
      ...(discard?{discardRequest:discard.request,projectFiles:observed.projectFiles}:{})};
  }
  /** A completed discard replaces its checkout inside the same root, retaining its process and backup receipts. */
  private async discardedPristine(context:GhidraContext,checkout:NativeCheckout):Promise<Record<string,unknown>|undefined>{
    if(!context.workingSnapshot||!context.baseSnapshot||context.scalars.length||context.complexChanges.length||context.debugger?.traces.length||
      this.workspace.unresolved(context).some(request=>request.operation!=='ghidra.open')||this.workspace.uncertainOutcome(context)||this.workspace.activePublication(context.target))return;
    const read=async(artifact:Artifact)=>object(JSON.parse(await readFile(await this.workspace.artifacts.verify(artifact),'utf8')));
    const [local,base]=await Promise.all([read(context.workingSnapshot),read(context.baseSnapshot)]);
    if(local.source!=='checkout'||stable(local.checkout)!==stable(checkout)||local.fileId!==checkout.fileId||local.version!==checkout.baseVersion||
      local.fingerprint!==base.fingerprint||base.source!=='server'||base.version!==checkout.baseVersion||base.fileId!==checkout.fileId||
      base.origin!==checkout.origin||base.repository!==checkout.repository)return;
    const directory=join(checkout.root,'operations');let names:string[];
    try{names=await readdir(directory);}catch(error){if((error as NodeJS.ErrnoException).code==='ENOENT')return;throw error;}
    const {owner}=await this.nativeOwner(checkout),proofs:{request:string;files:string[]}[]=[];
    for(const name of names.filter(name=>/^q_[a-f0-9-]{36}-discard\.json$/.test(name))){
      const journal=object(JSON.parse(await readFile(join(directory,name),'utf8'))),q=object(journal.request??{}),result=object(journal.result??{}),saved=object(result.saved??{}),before=object(journal.before??{});
      if(q.operation!=='discard'||q.request+'-discard.json'!==name||q.root!==checkout.root||q.fileId!==checkout.fileId||stable(q.owner)!==stable(owner)||
        !Number.isSafeInteger(q.checkoutId)||Number(q.checkoutId)<0||q.checkoutId===checkout.checkoutId||journal.checkoutId!==q.checkoutId||
        !Number.isSafeInteger(journal.baseVersion)||Number(journal.baseVersion)<1||Number(journal.baseVersion)>checkout.baseVersion||
        before.fileId!==checkout.fileId||before.version!==journal.baseVersion||typeof before.fingerprint!=='string'||!/^[a-f0-9]{64}$/.test(before.fingerprint)||
        result.state!=='discarded'||result.modified!==false||result.checkoutId!==checkout.checkoutId||result.baseVersion!==checkout.baseVersion||
        saved.fileId!==checkout.fileId||saved.version!==checkout.baseVersion||saved.fingerprint!==base.fingerprint||typeof result.retainedKeepFile!=='string')continue;
      // This inventory permits recapturing only the main program's open-time rewrite. It never grants backup disposal.
      const inventory=journal.backupFilesAfter??journal.backupFilesBefore;
      const files=Object.keys(object(inventory??result.disposableBackups??{}));
      if(files.some(file=>!this.nativeKeepName(checkout,file))||inventory!==undefined&&Object.values(object(inventory)).some(value=>typeof value!=='string'||!value)||
        result.retainedKeepFile!==''&&!files.includes(result.retainedKeepFile))continue;
      proofs.push({request:String(q.request),files});
    }
    if(proofs.length===1)return this.pristineNative(context,checkout,proofs[0]);
  }
  /**
   * Opening a checkout lets Ghidra rewrite its saved buffers before any caller runs. A proved pristine initial or
   * replacement checkout captures those bytes as its new receipt and a no-work state of that shared version.
   */
  private async recordOpened(scope:Scope,checkout:NativeCheckout,record:Running,preOpen:Record<string,unknown>):Promise<number|undefined>{
    const context=this.workspace.context(scope);if(!context.workingSnapshot||!context.baseSnapshot)return;
    const read=async(artifact:Artifact)=>object(JSON.parse(await readFile(await this.workspace.artifacts.verify(artifact),'utf8')));
    const [local,base]=[await read(context.workingSnapshot),await read(context.baseSnapshot)];
    if(base.source!=='server'||base.version!==checkout.baseVersion||base.fileId!==checkout.fileId||local.fingerprint!==base.fingerprint||base.origin!==checkout.origin||base.repository!==checkout.repository||
      preOpen.fingerprint!==base.fingerprint||preOpen.fileId!==checkout.fileId||preOpen.checkoutId!==checkout.checkoutId||preOpen.baseVersion!==checkout.baseVersion)return;
    const snapshot=await this.capture(record),saved=await read(snapshot),opened=text(saved.fingerprint);
    if(opened!==base.fingerprint){
      const root=join(this.directory(),'shared-views',context.target,'opened'),path=join(root,'v'+checkout.baseVersion+'-'+opened+'.json');
      await mkdir(root,{recursive:true,mode:0o700});
      await durable(path,{schema:2,target:context.target,origin:checkout.origin,repository:checkout.repository,version:checkout.baseVersion,fileId:checkout.fileId,base:base.fingerprint,opened,preOpen,
        runtimeFingerprint:this.inputs.fingerprint,context:context.id,at:new Date().toISOString()});
    }
    return this.workspace.saveContext(scope,context.generation,{workingSnapshot:snapshot}).generation;
  }
  private async createNative(scope:Scope):Promise<GhidraContext>{
    const context=this.workspace.context(scope),target=this.workspace.target(scope.target),server=this.server(),binding=await server.ensure();
    const parent=join(this.directory(),'context',context.id);await mkdir(parent,{recursive:true,mode:0o700});
    const pending=join(parent,'checkout.json');let intent:Record<string,unknown>|undefined;
    try{intent=object(JSON.parse(await readFile(pending,'utf8')));}catch(error){if((error as NodeJS.ErrnoException).code!=='ENOENT')throw error;}
    if(!intent||intent.root===context.nativeCheckout?.root){
      const root=await this.prepareRoot('context',target.id,context.id),owner={schema:1,protocol:this.nativeEngine,context:context.id,target:target.id,
        sourceSha:target.binarySha256,origin:binding.origin,repository:binding.repository,path:programPath(target.id),runtimeFingerprint:this.inputs.fingerprint};
      await durable(join(root,'native-owner.json'),owner);intent={root,owner};await durable(pending,intent);
    }
    const root=await realpath(text(intent.root,4096)),owner=object(intent.owner);
    if(!ownedDirectory(root,this.directory(),['context',context.id,basename(root)])||owner.context!==context.id||owner.target!==target.id||typeof owner.runtimeFingerprint!=='string'||
       owner.origin!==binding.origin||owner.repository!==binding.repository||owner.path!==programPath(target.id)||owner.sourceSha!==target.binarySha256)fail('binding','Retained checkout creation binding changed.');
    const value=await server.nativeCheckout(binding,{root,owner,operation:'create'});
    if(value.state!=='ready'||value.checkedOut!==true||!Number.isSafeInteger(value.checkoutId)||typeof value.fileId!=='string')fail('unknown','Native checkout creation remains unproved; its original project is retained.');
    this.created.set(root,value);
    const checkout:NativeCheckout={schema:1,context:context.id,root,fileId:value.fileId,checkoutId:Number(value.checkoutId),baseVersion:version(value.baseVersion),
      origin:binding.origin,repository:binding.repository,path:programPath(target.id),runtimeFingerprint:owner.runtimeFingerprint,state:'active'};
    const shared=await this.serverView(scope.target,checkout.baseVersion,checkout.fileId),snapshot=await this.nativeReceipt(checkout,object(value.saved));
    this.observeNativeShared(scope.target,shared);
    return this.workspace.saveContext(scope,context.generation,{state:'stopped',nativeCheckout:checkout,baseRevision:checkout.baseVersion,baseSnapshot:shared.snapshot,workingSnapshot:snapshot});
  }
  async updateNative(scope:Scope,request:string){
    // No Update has been sent until the native call below. A definite failure before it leaves the request not sent,
    // never an unknown outcome without a journal. A request whose own reply was lost (for example the private save)
    // keeps its outcome: that is an unresolved effect on the context itself.
    let context:GhidraContext,worker=true;
    try{
      await this.open(scope,request);context=this.workspace.context(scope);
      const record=await this.selected(scope);await this.capture(record);
      worker=false;
      // Park the warm worker instead of stopping its JVM; without a proved project release, stop it as before.
      // After the marker the project may be closed, so the worker cannot prove its open project any more: it is
      // stopped the way a parked worker is.
      if(!await this.park(record).catch(()=>false)){
        if(await this.parkedMarker(record.binding))await this.stopParked(record.binding);else await this.stopRecord(record,true,true,'view_replaced');
      }
    }catch(error){return this.unsent('update',error,worker);}
    const checkout=context.nativeCheckout!;
    const value=await this.notSent('update',checkout,request,()=>this.nativeOperation(checkout,'update',{request}));
    return this.applyNativeUpdate(scope,request,value,checkout.baseVersion);
  }
  /**
   * A failure before a native Update or check-in was dispatched: the request is settled as not sent and keeps the
   * cause, its memory diagnosis and its next step.
   *
   * While the context is opened and saved (`worker`), the worker may reopen or save the program, so only a refusal
   * that names itself as one settles the request: a busy, blocked or full worker pool. Every other failure there
   * (a lost, failed or unusable reply, a binding that no longer matches) may follow an effect in the worker and
   * keeps its own outcome. Parking, a stop that was refused and the owner and server check write nothing in the
   * program; a worker that was asked to end and is not proved gone may still save, so that failure keeps its outcome.
   */
  private unsent(phase:'update'|'checkin',error:unknown,worker=false):never{
    if(error instanceof CliError&&error.code==='coordinator.notSent')throw error;
    // A worker that was asked to end and is not proved gone may still be saving.
    if(error&&typeof error==='object'&&unprovedStops.has(error))throw error;
    if(worker){
      const refused=error instanceof CliError&&!unprovedSaves.has(error)&&(['coordinator.busy','coordinator.blocked','coordinator.capacity'].includes(error.code)||
        error.code==='coordinator.limit'&&!oversizedReplies.has(error));
      if(!refused)throw error;
    }
    const system=(error as NodeJS.ErrnoException)?.code,result=error instanceof CliError?object(error.result??{}):{};
    const cause=error instanceof CliError?{code:error.code,message:error.message}:
      {code:'coordinator.launch',message:'Its preparation failed'+(typeof system==='string'&&/^E[A-Z0-9]{2,24}$/.test(system)?' ('+system+')':'')+'.'};
    throw new CliError('Native '+phase+' was not sent. '+cause.message+(phase==='update'?' No Update or check-in was sent':' The check-in was not sent')+'; run the operation again with a new request ID.',
      {code:'coordinator.notSent',...(error instanceof CliError&&error.next?{next:error.next}:{}),
        result:{phase,cause,...(result.memory==='exhausted'?{memory:'exhausted',reason:'out_of_memory',memoryCause:result.memoryCause}:{})}});
  }
  private async applyNativeUpdate(scope:Scope,request:string,value:Record<string,unknown>,previousBase:number){
    let context=this.workspace.context(scope);const checkout=context.nativeCheckout!;
    if(value.state==='unknown')fail('unknown','Native Update outcome is unknown; retain this project and its operation journal.');
    if(value.state==='conflict'){
      const message=text(value.conflict,16000);this.workspace.saveContext(scope,context.generation,{state:'stopped',nativeCheckout:{...checkout,conflict:{request,message}}});
      return {state:'conflict' as const,conflict:message,revision:checkout.baseVersion};
    }
    if(value.state!=='updated'||value.checkoutId!==checkout.checkoutId)fail('binding','Native Update did not preserve checkout identity.');
    const next={...checkout,baseVersion:version(value.baseVersion)};delete next.conflict;
    const snapshot=await this.nativeReceipt(next,object(value.saved));
    const shared=await this.serverView(scope.target,next.baseVersion,next.fileId);this.observeNativeShared(scope.target,shared);
    context=this.workspace.saveContext(scope,context.generation,{nativeCheckout:next,state:'stopped',workingSnapshot:snapshot,baseSnapshot:shared.snapshot,baseRevision:next.baseVersion,viewEpoch:(context.viewEpoch??0)+1});
    // A dirty Update that left no private change keeps only a backup that its own journal proves disposable; remove it
    // now so a context that continues in this checkout can later be proved pristine and released. A refusal keeps it.
    if(value.modified===false&&Object.keys(object(value.disposableBackups??{})).length)
      await this.nativeOperation(next,'prune-backups',{verifiedVersion:next.baseVersion}).catch(()=>undefined);
    // A pristine open can mark Ghidra's checkout modified without caller work. Compare the saved buffers with the
    // independently read post-Update base and its proved opened states; diagnostic edit counts are not a work test.
    const empty=this.workspace.unchangedNative(context);
    return {state:value.modified===true&&!empty?'ready' as const:'empty' as const,revision:next.baseVersion,snapshot,sharedSnapshot:shared.snapshot,
      receivedChanges:Number(next.baseVersion!==previousBase),nativeMergeInvocations:Number(value.nativeMergeInvocations??0)};
  }
  async recoverUpdate(scope:Scope,request:string){
    const context=this.workspace.context(scope),checkout=context.nativeCheckout;
    if(!checkout||checkout.state!=='active'||!await this.closed(scope))return {state:'unknown' as const};
    let journal:Record<string,unknown>;
    try{journal=object(JSON.parse(await readFile(join(checkout.root,'operations',request+'-update.json'),'utf8')));}
    catch(error){
      if((error as NodeJS.ErrnoException).code==='ENOENT')return {state:'unknown' as const};throw error;
    }
    const q=object(journal.request),value=journal.result===undefined?undefined:object(journal.result),{owner}=await this.nativeOwner(checkout);
    if(q.request!==request||q.root!==checkout.root||q.fileId!==checkout.fileId||q.checkoutId!==checkout.checkoutId||stable(q.owner)!==stable(owner)||!value)return {state:'unknown' as const};
    const observed=await this.nativeOperation(checkout,'status');
    if(observed.state!=='ready'||observed.checkoutId!==checkout.checkoutId||observed.baseVersion!==value.baseVersion||object(observed.saved).fingerprint!==object(value.saved).fingerprint)return {state:'unknown' as const};
    return this.applyNativeUpdate(scope,request,value,version(journal.baseVersion));
  }
  async publishNative(publication:Publication){
    const context=this.workspace.context(publication),checkout=context.nativeCheckout;
    if(!checkout||checkout.state!=='active')fail('binding','Native publication has no active checkout.');
    const saved=object(JSON.parse(await readFile(await this.workspace.artifacts.verify(publication.snapshot),'utf8')));
    if(saved.engine!==this.nativeEngine||saved.source!=='checkout'||object(saved.checkout).root!==checkout.root||saved.fileId!==checkout.fileId)fail('binding','Publication differs from its prepared native project.');
    const value=await this.notSent('checkin',checkout,publication.id,()=>this.nativeOperation(checkout,'checkin',{request:publication.id,fingerprint:text(saved.fingerprint),expectedVersion:publication.expectedRevision}));
    if(value.state==='conflict')return {state:'conflict' as const,applied:0 as const,conflict:String(value.conflict)};
    if(value.state!=='checked_in'||value.baseVersion!==publication.expectedRevision+1)fail('unknown','Native check-in outcome requires independent reconciliation; the project is retained.');
    // Ghidra's check-in returned and the checkout now stands at the new version: that is the publication. The version
    // is not read back from the server; its view is the one that was checked in. Only a check-in whose answer was lost
    // is settled from history (`recover`).
    const revision=publication.expectedRevision+1,binding=await this.server().ensure();
    await this.rememberVersion(publication.target,binding,{state:'verified',version:revision,fileId:checkout.fileId,fingerprint:text(saved.fingerprint)});
    const shared=await this.serverView(publication.target,revision,checkout.fileId);
    return {state:'published' as const,revision,snapshot:shared.snapshot,observation:value};
  }
  /**
   * After a verified publication the check-in kept the checkout. When its own post-check-in observation proves
   * the project unchanged at exactly the published version (after removing backups proved disposable by this
   * checkout's journals), the context continues in it. That observation, made by a helper that never runs agent
   * code, also serves as the pre-launch proof for recording Ghidra's open-time rewrite on the next launch.
   */
  async continueNative(scope:Scope,observed:Record<string,unknown>):Promise<boolean>{
    const context=this.workspace.context(scope),checkout=context.nativeCheckout;
    if(!checkout||checkout.state!=='verified'||!context.baseSnapshot||context.debugger?.traces.length||this.workspace.uncertainOutcome(scope))return false;
    const base=object(JSON.parse(await readFile(await this.workspace.artifacts.verify(context.baseSnapshot),'utf8')));
    const program=basename(checkout.path);
    const valid=(value:Record<string,unknown>)=>{const saved=object(value.saved??{});
      return value.checkedOut===true&&value.modified===false&&value.recoverable===false&&value.fileId===checkout.fileId&&value.checkoutId===checkout.checkoutId&&
        value.baseVersion===checkout.baseVersion&&saved.fileId===checkout.fileId&&saved.version===checkout.baseVersion&&saved.fingerprint===base.fingerprint&&
        base.source==='server'&&base.version===checkout.baseVersion&&base.fileId===checkout.fileId&&Array.isArray(value.projectFiles);};
    if(observed.state!=='checked_in'||!valid(observed))return false;
    let observation=observed;const files=(value:Record<string,unknown>)=>(value.projectFiles as unknown[]).map(String);
    const {opened,conflict,...rest}=checkout,active:NativeCheckout={...rest,state:'active'};
    if(files(observation).some(name=>name!==program)){
      if(!files(observation).every(name=>name===program||this.nativeKeepName(checkout,name)))return false;
      observation=await this.nativeOperation(active,'prune-backups',{verifiedVersion:checkout.baseVersion});
      if(observation.state!=='pruned'||!valid(observation))return false;
    }
    if(stable(files(observation))!==stable([program]))return false;
    const saved=object(observation.saved);
    await durable(join(checkout.root,'continued.json'),{schema:1,fileId:checkout.fileId,checkoutId:checkout.checkoutId,baseVersion:checkout.baseVersion,fingerprint:saved.fingerprint,
      observation:{state:'ready',checkedOut:true,modified:false,recoverable:false,fileId:checkout.fileId,checkoutId:checkout.checkoutId,baseVersion:checkout.baseVersion,projectFiles:[program],saved}});
    const snapshot=await this.nativeReceipt(active,saved);
    this.workspace.saveContext(scope,context.generation,{nativeCheckout:active,state:'stopped',workingSnapshot:snapshot,scalars:[],complexChanges:[]});
    return true;
  }
  /** The post-publication observation of a continued checkout, valid only for that exact checkout and version. */
  private async continuedObservation(checkout:NativeCheckout):Promise<Record<string,unknown>|undefined>{
    try{const value=object(JSON.parse(await readFile(join(checkout.root,'continued.json'),'utf8')));
      if(value.schema===1&&value.fileId===checkout.fileId&&value.checkoutId===checkout.checkoutId&&value.baseVersion===checkout.baseVersion)return object(value.observation);}
    catch(error){if((error as NodeJS.ErrnoException).code!=='ENOENT'&&!(error instanceof SyntaxError))throw error;}
  }
  async dropNative(scope:Scope,request?:string){
    const context=this.workspace.context(scope),checkout=context.nativeCheckout;
    if(!checkout||checkout.state==='dropped')return;
    if(checkout.state!=='verified')fail('blocked','Only a verified native publication can dispose its project.');
    const shared=object(JSON.parse(await readFile(await this.workspace.artifacts.verify(context.baseSnapshot!),'utf8')));
    if(shared.source!=='server'||shared.version!==checkout.baseVersion||shared.fileId!==checkout.fileId)fail('binding','Verified native disposal reference changed.');
    const parameters={verifiedVersion:checkout.baseVersion,fingerprint:text(shared.fingerprint),...(checkout.opened?{opened:checkout.opened,
      openedVerified:this.workspace.unchangedBuffers(context.target,shared,checkout.opened)}:{})};
    let released:Record<string,unknown>;
    try{released=await this.nativeOperation(checkout,'release',parameters);}
    catch(error){await this.retainNative(scope,checkout,request);throw error;}
    if(released.state!=='released'){
      await this.retainNative(scope,checkout,request);
      fail('unknown','Checkout release remains unproved; its project and saved work are retained.');
    }
    const dropped=await this.nativeOperation(checkout,'drop',parameters);
    if(dropped.state!=='dropped')fail('unknown','Publication is verified but project deletion remains unproved.');
    this.workspace.saveContext(scope,context.generation,{nativeCheckout:{...checkout,state:'dropped'},state:'stopped',workingSnapshot:context.baseSnapshot,scalars:[],complexChanges:[]});
  }
  /** A lost release reply can mean undoCheckout succeeded. Only independent ownership readback permits reopening. */
  private async retainNative(scope:Scope,checkout:NativeCheckout,request?:string){
    let result:ReturnType<Workspace['retainNativeDisposal']>|undefined;
    try{
      const observed=await this.nativeOperation(checkout,'status');
      if(observed.state!=='ready'||observed.checkedOut!==true||observed.fileId!==checkout.fileId||observed.checkoutId!==checkout.checkoutId||observed.baseVersion!==checkout.baseVersion)return;
      const {opened,...binding}=checkout,active={...binding,state:'active' as const};
      const snapshot=await this.nativeReceipt(active,object(observed.saved)),context=this.workspace.context(scope);
      result=this.workspace.retainNativeDisposal(scope,context.generation,checkout,snapshot,request);
    }catch{/* Unproved release/ownership stays verified for journal-based recovery, never a new private launch. */}
    if(result)fail('conflict','Final native release was refused; saved private work is retained.',result);
  }
  async finishEmptyNative(scope:Scope,request?:string){
    const context=this.workspace.context(scope);if(!context.nativeCheckout)fail('binding','Native checkout is absent.');
    if(context.nativeCheckout.state==='verified'||context.nativeCheckout.state==='dropped'){await this.dropNative(scope,request);return;}
    // No new server version; the independent base view must equal all saved local buffers.
    const local=object(JSON.parse(await readFile(await this.workspace.artifacts.verify(context.workingSnapshot!),'utf8'))),base=object(JSON.parse(await readFile(await this.workspace.artifacts.verify(context.baseSnapshot!),'utf8')));
    if(!this.workspace.unchangedBuffers(context.target,base,local.fingerprint))fail('binding','An unchanged native checkout differs from its shared base.');
    // The release authorizes exactly these proved no-work bytes. Ghidra may flag a checkout modified while its
    // whole buffer file still equals the base, so the proof is passed even then.
    const opened={opened:text(local.fingerprint)};
    const {opened:previousOpened,...checkout}=context.nativeCheckout;
    // Keep the original saved view and diagnostics until release succeeds. A refused release is still private work.
    this.workspace.saveContext(scope,context.generation,{state:'stopped',nativeCheckout:{...checkout,...opened,state:'verified'}});
    await this.dropNative(scope,request);
  }
  /** Close and GC drop a working copy only when Ghidra itself reports no private change. */
  async releaseUnchanged(scope:Scope):Promise<boolean>{
    const context=this.workspace.context(scope),checkout=context.nativeCheckout;
    if(!checkout||checkout.state==='dropped'||checkout.conflict||context.scalars.length||context.complexChanges.length||context.debugger?.traces.length||context.debugger?.connected||
      this.workspace.activePublication(scope.target)?.session===scope.session||!this.workspace.unchangedNative(context)||this.workspace.uncertainOutcome(scope)||this.workspace.checkoutReferenced(context)||!await this.neverStartedOrClosed(context))return false;
    if(checkout.state==='verified'){await this.dropNative(scope);return true;}
    const base=object(JSON.parse(await readFile(await this.workspace.artifacts.verify(context.baseSnapshot!),'utf8'))),observed=await this.nativeOperation(checkout,'status');
    const fingerprint=observed.saved&&typeof observed.saved==='object'?(observed.saved as Record<string,unknown>).fingerprint:undefined;
    // Ghidra reports its own open rewrite as a modification; only exact no-work bytes (the base or a recorded
    // pristine-open state, compared over the whole buffer file) may carry it.
    if(base.source!=='server'||base.version!==checkout.baseVersion||observed.state!=='ready'||observed.checkedOut!==true||observed.recoverable!==false||observed.fileId!==checkout.fileId||
      observed.checkoutId!==checkout.checkoutId||observed.baseVersion!==checkout.baseVersion||!this.workspace.unchangedBuffers(context.target,base,fingerprint)||
      typeof observed.modified!=='boolean'||
      // Backups are checked by the native release itself: each must be proved disposable by this checkout's journals.
      !Array.isArray(observed.projectFiles)||observed.projectFiles.some(name=>name!==basename(checkout.path)&&!this.nativeKeepName(checkout,String(name))))return false;
    // The release accepts exactly the observed bytes, never the older receipt.
    if(fingerprint!==object(JSON.parse(await readFile(await this.workspace.artifacts.verify(context.workingSnapshot!),'utf8'))).fingerprint){
      const snapshot=await this.nativeReceipt(checkout,object(observed.saved));
      this.workspace.saveContext(scope,context.generation,{workingSnapshot:snapshot});
    }
    await this.finishEmptyNative(scope);return true;
  }
  /** Absence of the ready receipt alone says nothing about an interrupted first start. */
  private async neverStartedOrClosed(c:GhidraContext){
    if(await exists(join(this.directory(),'context',c.id,'current.json')))return this.closed(c);
    if(!(await this.lastWorker(c.id,c)).binding)return true;
    return this.closed(c);
  }
  /** A pending checkout intent may own a server checkout, so it is never treated as detached work. */
  async detachedStopped(scope:Scope):Promise<boolean>{
    const context=this.workspace.context(scope);let pending=true;
    try{await readFile(join(this.directory(),'context',context.id,'checkout.json'));}
    catch(error){if((error as NodeJS.ErrnoException).code!=='ENOENT')throw error;pending=false;}
    if(pending||context.nativeCheckout)fail('blocked','A native checkout belongs to this context; it is not detached work.');
    // A worker whose owner died before its current receipt is still found by its process receipt.
    if((await runtimeProcesses(dirname(this.workspace.directory))).some(p=>p.kind!=='server'&&(p.sessionContext??context.id)===context.id))return false;
    return this.neverStartedOrClosed(context);
  }
  /** Absence is proved by the owned storage that remains: nothing of the context may survive beside the lost root. */
  async missingCheckout(scope:Scope):Promise<NativeCheckout>{
    const context=this.workspace.context(scope),checkout=context.nativeCheckout,contexts=join(this.directory(),'context'),parent=join(contexts,context.id);
    if(!checkout||checkout.state==='dropped')fail('unsupported','This context has no retained native checkout.');
    const name=basename(checkout.root);
    if(basename(dirname(checkout.root))!==context.id)fail('binding','Native checkout receipt names a directory outside this context.');
    if(await realpath(contexts)!==join(await realpath(this.workspace.directory),'ghidra-native','context'))fail('binding','Owned context storage moved.');
    const absent=async(path:string)=>{try{await lstat(path);return false;}catch(error){if((error as NodeJS.ErrnoException).code==='ENOENT')return true;throw error;}};
    if(!await absent(checkout.root)||!await absent(join(parent,name)))fail('blocked','The native checkout project still exists; it is not lost.');
    // Only receipts of the lost root may remain beside it, and its last worker must be gone.
    if(!await absent(parent))for(const entry of await readdir(parent,{withFileTypes:true})){
      if(!entry.isFile()||!['checkout.json','current.json'].includes(entry.name))fail('blocked','Other retained data of this context still exists; its checkout is not proved lost.');
      const receipt=object(JSON.parse(await readFile(join(parent,entry.name),'utf8')));
      if(typeof receipt.root!=='string'||basename(receipt.root)!==name||basename(dirname(receipt.root))!==context.id)fail('blocked','A retained receipt names another project of this context.');
      if(entry.name==='current.json'&&(!Number.isSafeInteger(receipt.pid)||alive(Number(receipt.pid))))fail('busy','The last worker of this context is not proved stopped.');
    }
    // A project renamed inside owned storage keeps its owner receipt.
    for(const owner of await readdir(contexts,{withFileTypes:true}))if(owner.isDirectory())
      for(const root of await readdir(join(contexts,owner.name),{withFileTypes:true}))if(root.isDirectory()){
        let value:unknown;try{value=JSON.parse(await readFile(join(contexts,owner.name,root.name,'native-owner.json'),'utf8'));}
        catch(error){if((error as NodeJS.ErrnoException).code==='ENOENT')continue;throw error;}
        if(object(value).context===context.id)fail('blocked','A project of this context still exists under another name; restore its directory.');
      }
    // This owner's own idle native services are not foreign helpers; busy ones refuse.
    await this.requireIdleServices();
    const process=await runtimeProcesses(dirname(this.workspace.directory));
    if(this.capacity.slots.has(context.id)||process.some(p=>p.kind!=='server')||(await migrationProcessBlockers(this.c.appArguments.AppDataDirectory)).length)
      fail('busy','Stop or reconcile every Ghidra worker and native helper before giving up a missing checkout.');
    return checkout;
  }
  async abandonMissing(scope:Scope,check:boolean):Promise<void>{
    const checkout=await this.missingCheckout(scope),context=this.workspace.context(scope),server=this.server(),binding=await server.ensure();
    if(checkout.origin!==binding.origin||checkout.repository!==binding.repository||checkout.path!==programPath(scope.target))fail('binding','Native checkout server binding changed.');
    const value=await server.nativeCheckout(binding,{root:checkout.root,operation:'abandon',check,fileId:checkout.fileId,checkoutId:checkout.checkoutId,baseVersion:checkout.baseVersion,
      owner:{protocol:this.nativeEngine,context:context.id,target:scope.target,path:checkout.path,repository:checkout.repository}});
    if(value.state!==(check?'endable':'abandoned'))fail('unknown','The server checkout is not proved ended; repeat this command.');
    if(check)return;
    // Receipts of the lost root would otherwise be read as an unproved worker; they stay as evidence.
    const kept=join(this.workspace.directory,'native-discards',scope.target);await mkdir(kept,{recursive:true,mode:0o700});
    try{await rename(join(this.directory(),'context',context.id),join(kept,context.id+'-receipts-'+randomUUID()));}
    catch(error){if((error as NodeJS.ErrnoException).code!=='ENOENT')throw error;}
  }
  async collect(dryRun:boolean){
    return collectStorage(this.workspace,{closed:c=>this.neverStartedOrClosed(c),release:c=>this.releaseUnchanged(c)},dryRun,message=>this.c.progress(message));
  }
  async recoverEmptyNative(scope:Scope,request:string){
    const context=this.workspace.context(scope),checkout=context.nativeCheckout;
    if(!checkout||!['verified','dropped'].includes(checkout.state))return {state:'unknown' as const};
    let journal:Record<string,unknown>;
    try{journal=object(JSON.parse(await readFile(join(checkout.root,'operations',request+'-update.json'),'utf8')));}
    catch(error){if((error as NodeJS.ErrnoException).code==='ENOENT')return {state:'unknown' as const};throw error;}
    const q=object(journal.request),result=object(journal.result??{}),saved=object(result.saved??{}),{owner}=await this.nativeOwner(checkout);
    const shared=object(JSON.parse(await readFile(await this.workspace.artifacts.verify(context.baseSnapshot!),'utf8')));
    // An older opened proof cannot undo a live checkout. The native release guard can still reconcile an
    // already completed release, or independently establish that the original checkout survived refusal.
    const pendingOpened=typeof checkout.opened==='string'&&/^[a-f0-9]{64}$/.test(checkout.opened)&&checkout.opened===saved.fingerprint;
    if(q.request!==request||q.root!==checkout.root||q.fileId!==checkout.fileId||q.checkoutId!==checkout.checkoutId||stable(q.owner)!==stable(owner)||result.state!=='updated'||typeof result.modified!=='boolean'||
      result.checkoutId!==checkout.checkoutId||result.baseVersion!==checkout.baseVersion||saved.fileId!==checkout.fileId||saved.version!==checkout.baseVersion||
      shared.source!=='server'||shared.version!==checkout.baseVersion||shared.fileId!==checkout.fileId||shared.origin!==checkout.origin||shared.repository!==checkout.repository||
      !this.workspace.unchangedBuffers(context.target,shared,saved.fingerprint)&&!pendingOpened)return {state:'unknown' as const};
    await this.dropNative(scope,request);return {state:'verified' as const,revision:checkout.baseVersion};
  }
  async discardNative(scope:Scope,request:string){
    const context=this.workspace.context(scope),checkout=context.nativeCheckout;
    if(!checkout||checkout.state!=='active'||!await this.closed(scope))fail('busy','Native discard requires its saved, stopped working copy.');
    const value=await this.nativeOperation(checkout,'discard',{request});
    if(value.state!=='discarded'||!Number.isSafeInteger(value.checkoutId)||value.checkoutId===checkout.checkoutId)fail('unknown','Native discard is unproved; its project and journal remain retained.');
    return this.applyNativeDiscard(scope,value);
  }
  async recoverDiscardNative(scope:Scope,request:string,original:NativeCheckout){
    const context=this.workspace.context(scope),checkout=context.nativeCheckout;
    if(!original||!checkout||checkout.state!=='active'||checkout.root!==original.root||!await this.closed(scope))return {state:'unknown' as const};
    const binding=(c:NativeCheckout)=>{const {checkoutId,baseVersion,conflict,...rest}=c;return rest;};
    if(stable(binding(checkout))!==stable(binding(original)))return {state:'unknown' as const};
    let journal:Record<string,unknown>;
    try{journal=object(JSON.parse(await readFile(join(original.root,'operations',request+'-discard.json'),'utf8')));}
    catch(error){if((error as NodeJS.ErrnoException).code==='ENOENT')return {state:'unknown' as const};throw error;}
    const q=object(journal.request),value=object(journal.result??{}),{owner}=await this.nativeOwner(original);
    if(q.operation!=='discard'||q.request!==request||q.root!==original.root||q.fileId!==original.fileId||q.checkoutId!==original.checkoutId||stable(q.owner)!==stable(owner)||
      value.state!=='discarded'||!Number.isSafeInteger(value.checkoutId)||Number(value.checkoutId)<0||value.checkoutId===original.checkoutId||value.modified!==false||
      !Number.isSafeInteger(value.baseVersion)||Number(value.baseVersion)<original.baseVersion)return {state:'unknown' as const};
    if(checkout.checkoutId!==original.checkoutId&&checkout.checkoutId!==value.checkoutId||
      checkout.baseVersion!==(checkout.checkoutId===original.checkoutId?original.baseVersion:value.baseVersion))return {state:'unknown' as const};
    const next={...checkout,checkoutId:Number(value.checkoutId),baseVersion:Number(value.baseVersion)};
    const observed=await this.nativeOperation(next,'status'),checkouts=observed.checkouts;
    if(observed.state!=='ready'||observed.checkedOut!==true||observed.modified!==false||observed.recoverable!==false||observed.fileId!==next.fileId||observed.checkoutId!==next.checkoutId||observed.baseVersion!==next.baseVersion||
      object(observed.saved).fingerprint!==object(value.saved).fingerprint||!Array.isArray(checkouts)||
      checkouts.some(c=>object(c).id===original.checkoutId)||!checkouts.some(c=>object(c).id===next.checkoutId&&object(c).version===next.baseVersion)||
      typeof value.retainedKeepFile!=='string'||value.retainedKeepFile!==''&&(!this.nativeKeepName(next,value.retainedKeepFile)||!Array.isArray(observed.projectFiles)||!observed.projectFiles.includes(value.retainedKeepFile)))return {state:'unknown' as const};
    return {state:'verified' as const,...await this.applyNativeDiscard(scope,value)};
  }
  private nativeKeepName(checkout:NativeCheckout,name:string){
    const keep=basename(checkout.path)+'.keep';
    return name===keep||name.startsWith(keep+'.')&&/^[1-9][0-9]*$/.test(name.slice(keep.length+1));
  }
  private async applyNativeDiscard(scope:Scope,value:Record<string,unknown>){
    const context=this.workspace.context(scope),checkout=context.nativeCheckout!;
    if(value.modified!==false)fail('unknown','Native discard did not establish an unchanged checkout.');
    const next={...checkout,checkoutId:Number(value.checkoutId),baseVersion:version(value.baseVersion)};delete next.conflict;
    const shared=await this.serverView(scope.target,next.baseVersion,next.fileId),snapshot=await this.nativeReceipt(next,object(value.saved));
    if(shared.value.fingerprint!==object(value.saved).fingerprint)fail('unknown','Discarded checkout differs from independent server readback.');
    this.observeNativeShared(scope.target,shared);
    this.workspace.saveContext(scope,context.generation,{nativeCheckout:next,state:'stopped',baseRevision:next.baseVersion,baseSnapshot:shared.snapshot,workingSnapshot:snapshot,scalars:[],complexChanges:[],viewEpoch:(context.viewEpoch??0)+1});
    return {baseRevision:next.baseVersion,retainedKeepFile:String(value.retainedKeepFile)};
  }
  async open(scope: Scope, request?: string): Promise<GhidraContext> {
    const context=this.workspace.context(scope),target=this.workspace.target(scope.target);
    if(this.workspace.unresolved(scope).some(intent=>intent.id!==request&&intent.operation!=='ghidra.open'))
      failUnresolved(this.workspace,scope,'This context retains an unresolved operation.');
    let binding: ProcessBinding|undefined,unfinished=false;
    ({binding,unfinished}=await this.lastWorker(context.id,{...context,...scope}));
    if(binding)await this.workerReceipt(binding,context.id,{...context,...scope});
    let stopped=false;
    if(binding) {
      try {
        const receipt=object(JSON.parse(await readFile(join(binding.root,'stopped.json'),'utf8')));
        stopped=receipt.pid===binding.pid&&receipt.tokenSecret===binding.tokenSecret&&await this.workerEnded(binding);
      } catch(error){if((error as NodeJS.ErrnoException).code!=='ENOENT')throw error;}
    }
    if(context.workingSnapshot&&!context.nativeCheckout)fail('migration','This context contains legacy detached work; run ghidra migrate --target '+scope.target+' --dry-run, then ghidra migrate --target '+scope.target+'. Its data is retained.');
    if(binding&&unfinished&&!stopped&&alive(binding.pid)&&!await this.retiredWorker(binding))fail('busy','A worker of this context has not finished starting; it is retained.');
    // A leased worker is held before any use. One built for another runtime is asked to stop; one that is
    // retiring or already stopped by itself is settled, and its saved project is reopened below.
    let ended=false;const live=()=>!ended&&alive(binding!.pid);
    if(binding&&!unfinished&&!stopped&&binding.leasePort&&binding.context===context.id){
      if(alive(binding.pid)&&binding.runtimeFingerprint!==this.inputs.fingerprint&&!await this.workerGone(binding)&&!await this.retireWorker(binding,'runtime_changed'))
        fail('busy','A context worker of the previous runtime is still running a command; retry after it ends.');
      const held=await this.workerGone(binding)?'gone':await this.holdLease(binding);
      if(held!=='held'){
        if(held==='retiring'&&!await this.awaitExit(binding))fail('busy','A context worker that is stopping after its idle time has not exited yet; retry the command.');
        ended=true;if(await this.settleRetired(binding))stopped=true;
      }
    }
    // A worker left parked (its owner ended mid-merge) holds no project: stop it and relaunch below.
    if(binding&&!unfinished&&!stopped&&live()&&await this.parkedMarker(binding)){await this.stopParked(binding);stopped=true;}
    if(binding&&!unfinished&&!stopped&&live()&&((binding.viewEpoch??0)!==(context.viewEpoch??0)||
        binding.baseRevision!==context.baseRevision&&context.baseRevision!==undefined)) {
      await this.stopRecord(await this.verified(binding,target),true,false,'view_replaced');stopped=true;
    }
    if(binding&&!unfinished&&!stopped&&live()) {
      if(binding.context!==context.id)fail('binding','Native process belongs to a different working context.');
      try{await this.verified(binding,target);return context;}
      catch(error){if(!await this.retireUnresponsive(scope,binding,error))throw error;stopped=true;}
    }
    if(binding?.mode==='gui')await this.debuggerReleased(binding);
    if(!context.nativeCheckout)await this.model(target);
    if(binding&&!stopped&&!live()&&!await this.settleRetired(binding))
      await recordLifecycle(this.workspace,context.id,{at:new Date().toISOString(),event:'stop',reason:'unknown',pid:binding.pid});
    if(binding&&(stopped||unfinished||!live())){
      if(binding.context!==context.id||binding.target!==scope.target)fail('binding','Retired native credential belongs to another context.');
      await releaseStoppedContextCredential(this.directory(),binding,this.c.secrets,alive,()=>this.retiredWorker(binding));
      if(unfinished)await this.retainStartedWorker(binding);
    }
    let current=this.workspace.context(scope);
    if(current.nativeCheckout?.state==='verified'){await this.dropNative(scope);current=this.workspace.context(scope);}
    if(!current.nativeCheckout||current.nativeCheckout.state==='dropped')current=await this.createNative(scope);
    // A first open may replace the receipt; only that write advances the expected generation.
    const started=await this.privateCopy(current,current.workingSnapshot!);
    return this.workspace.saveContext(scope,started?.generation??current.generation,{state:'ready'});
  }

  private async retireUnresponsive(scope:Scope,binding:ProcessBinding,error:unknown):Promise<boolean>{
    const failure=error as {code?:string;result?:{operation?:string}};
    if(!['coordinator.timeout','coordinator.transport'].includes(failure.code??'')||failure.result?.operation!=='/mcp/instance_info'||
       binding.mode!=='headless'||!binding.toolProcessId)return false;
    const context=this.workspace.context(scope);
    if(!context.workingSnapshot||context.debugger?.connected||this.workspace.activePublication(scope.target)||
       this.workspace.unresolved(scope).some(intent=>intent.operation!=='ghidra.open'))return false;
    // Verify acknowledged bytes before retiring anything. Unknown mutations stay blocked.
    await this.workspace.artifacts.verify(context.workingSnapshot);
    const row=await processStatus(this.c.appArguments.AppDataDirectory,binding.toolProcessId,r=>verifyGhidraProcess(r,this.c));
    if(row.state!=='running'||row.pid!==binding.pid||row.tool!=='ghidra'||row.role!=='context'||row.session!==scope.session||
       row.target!==scope.target||row.installation!==binding.runtimeFingerprint||row.metadata?.contextRoot!==binding.root)return false;
    await terminateProcess(this.c.appArguments.AppDataDirectory,binding.toolProcessId,true,r=>verifyGhidraProcess(r,this.c));
    await this.stopRecord({binding,http:new HttpBridge(binding.endpoint)},false,true,'backend_unresponsive');
    return true;
  }
  private async selected(scope: Scope): Promise<Running> {
    const context=this.workspace.context(scope);
    const binding=JSON.parse(await readFile(join(this.directory(),'context',context.id,'current.json'),'utf8')) as ProcessBinding;
    if(binding.context!==context.id)fail('binding','Context process binding changed.');
    // A marked worker's project may be closing: nothing runs in it until it is reopened or stopped.
    if(await this.parkedMarker(binding))fail('busy','This context worker is being reopened or stopped after a native operation; run the command again.');
    return this.verified(binding,this.workspace.target(scope.target));
  }
  async observation(scope:Scope){
    const record=await this.selected(scope);
    return {...object(await this.call(scope,'/research_view')),incarnation:digest({pid:record.binding.pid,root:record.binding.root})};
  }
  async inspectObservation(scope:Scope){
    const record=await this.selected(scope);
    const view=researchView(await record.http.call('/insight/research-view/v1',{program:record.binding.program}));
    return {...view,incarnation:digest({pid:record.binding.pid,root:record.binding.root})};
  }
  async inlineScript(scope:Scope,parameters:Record<string,unknown>,requestId:string){
    const record=await this.selected(scope);
    // Agent-supplied code may leave threads or domain objects behind: this JVM is never parked, only stopped.
    await durable(join(record.binding.root,'agent-code.json'),{schema:1,pid:record.binding.pid,tokenSecret:record.binding.tokenSecret});
    return runInline(record.http,record.binding.program,record.binding.root,parameters,requestId);
  }
  async call(scope: Scope, operation: string, parameters: Record<string,unknown> = {}): Promise<unknown> {
    if(Object.hasOwn(parameters,'program'))fail('invalid','Program routing is owned by the session and target selectors.');
    if(operation==='/set_variables'&&typeof parameters.variables!=='string')parameters={...parameters,variables:JSON.stringify(parameters.variables)};
    if(operation==='/create_function_signature'&&typeof parameters.parameters!=='string')parameters={...parameters,parameters:JSON.stringify(parameters.parameters)};
    const record=await this.selected(scope);
    if(operation.startsWith('/sdk/')){
      if(operation==='/sdk/type-archive-import'){
        const root=join(record.binding.root,'sdk-archives',randomUUID());await mkdir(root,{recursive:true,mode:0o700});
        const path=join(root,'input.gdt');await link(await this.workspace.artifacts.verify(parameters.archive as Artifact),path);parameters={...parameters,input_path:path};
      }
      return nativeQuery(record.http,record.binding.program,operation,parameters,sdkWrites.has(operation));
    }
    if(nativeQueries.has(operation))return nativeQuery(record.http,record.binding.program,operation,parameters);
    if(operation==='/set_function_prototype'&&parameters.calling_convention==='default') {
      const validation=object(await nativeQuery(record.http,record.binding.program,'/validate_function_prototype',{
        function:parameters.function_address,prototype:parameters.prototype,calling_convention:'default'}));
      if(validation.valid!==true)fail('invalid','Prototype or default convention could not be resolved by Ghidra.');
      parameters={...parameters,calling_convention:object(validation.signature).calling_convention};
    }
    if(operation==='/apply_function_documentation') {
      return record.http.script(record.binding.program,'InsightApplyDocumentation',Buffer.from(JSON.stringify(parameters.json_body),'utf8').toString('base64'));
    }
    if(operation==='/configure_analyzer'&&(this.inputs.extensionRoots?.length??0)>0){
      // A packed program need not persist disabled/default analyzer option registrations.
      // Register this JVM's actual applicable extension analyzers before the pinned handler's
      // Options.contains check. The surrounding program request already owns its journal.
      const name='InsightAnalyzerOptions_'+randomUUID().replaceAll('-','');
      const code=`import ghidra.app.script.GhidraScript;
public class ${name} extends GhidraScript {public void run(){ghidra.app.plugin.core.analysis.AutoAnalysisManager.getAnalysisManager(currentProgram).initializeOptions();println("INSIGHT_ANALYZER_OPTIONS_READY");}}`;
      const initialized=object(await record.http.call('/run_script_inline',{program:record.binding.program,code}));
      if(initialized.success!==true||typeof initialized.console_output!=='string'||!initialized.console_output.includes('INSIGHT_ANALYZER_OPTIONS_READY'))fail('partial','Installed analyzer option registration could not be established.');
    }
    if(operation==='/run_ghidra_script') {
      // An agent-selected script is agent code: this JVM is never parked afterwards.
      await durable(join(record.binding.root,'agent-code.json'),{schema:1,pid:record.binding.pid,tokenSecret:record.binding.tokenSecret});
      const script=String(parameters.script_name),path=await scriptPath(this.inputs.ghidraHome,record.binding.root,script,this.inputs.extensionRoots);
      const value=object(await record.http.call(operation,{...parameters,script_name:path,program:record.binding.program}));
      delete value.script_path;value.script_name=script;return value;
    }
    if(operation==='/clone_data_type') {
      // The pinned handler calls clone(manager), which can return the source itself.
      // copy(manager) preserves that source while creating an independent type.
      const name='InsightCopyType_'+randomUUID().replaceAll('-','');
      const code=`import ghidra.app.script.GhidraScript;
import ghidra.program.model.data.*;
public class ${name} extends GhidraScript {
 public void run() throws Exception {
  String[] args=getScriptArgs();
  String original=new String(java.util.Base64.getDecoder().decode(args[0]),java.nio.charset.StandardCharsets.UTF_8);
  String desired=new String(java.util.Base64.getDecoder().decode(args[1]),java.nio.charset.StandardCharsets.UTF_8);
  DataTypeManager manager=currentProgram.getDataTypeManager();DataType source=null;
  var types=manager.getAllDataTypes();while(types.hasNext()){DataType value=types.next();if(value.getName().equals(original)||value.getPathName().equals(original)){if(source!=null)throw new IllegalArgumentException("Ambiguous source type");source=value;}}
  if(source==null)throw new IllegalArgumentException("Source type not found");
  int transaction=currentProgram.startTransaction("Copy data type");boolean committed=false;
  try {DataType copied=source.copy(manager);if(copied==source)throw new IllegalStateException("Copy reused its source");copied.setName(desired);
    manager.addDataType(copied,DataTypeConflictHandler.REPLACE_HANDLER);committed=true;}
  finally {currentProgram.endTransaction(transaction,committed);}
  println("insight-copy-type:completed");
 }
}`;
      return record.http.call('/run_script_inline',{program:record.binding.program,code,
        args:[parameters.source_type,parameters.new_name].map(value=>Buffer.from(text(value,512),'utf8').toString('base64')).join(' ')});
    }
    const descriptor=await record.http.descriptor(operation);
    return record.http.call(operation,{...parameters,...(descriptor.params.some(p=>p.name==='program')?{program:record.binding.program}:{})});
  }
  async saved(scope: Scope): Promise<Artifact> {return this.capture(await this.selected(scope));}
  async scripts(scope:Scope,filter:string,limit:number,offset:number) {
    const record=await this.selected(scope);
    return scriptInventory(this.inputs.ghidraHome,record.binding.root,filter,limit,offset,this.inputs.extensionRoots);
  }
  async inspect(snapshot:Artifact,parameters:Record<string,unknown>) {
    const root=join(this.directory(),'inspection',randomUUID());await mkdir(root,{recursive:true,mode:0o700});
    if(parameters.kind==='sdk'&&parameters.operation==='type-archive-import'){
      const p=object(parameters.parameters),path=join(root,'input.gdt');await link(await this.workspace.artifacts.verify(p.archive as Artifact),path);
      parameters={...parameters,parameters:{...p,input_path:path}};
    }
    const request=join(root,'request.json');await durable(request,parameters);
    if(snapshot.kind==='native')return object(await this.inspectNative(snapshot,'inspect',{parameters}));
    const result=await this.server().inspect(await this.workspace.artifacts.verify(snapshot),request);return object(result.value);
  }
  /** Full exports are explicit consumers (cross-program/VT/export/archive), never save/reopen/publication. */
  async snapshotFile(snapshot:Artifact):Promise<string>{
    if(snapshot.kind!=='native')return this.workspace.artifacts.verify(snapshot);
    const saved=object(JSON.parse(await readFile(await this.workspace.artifacts.verify(snapshot),'utf8'))),root=join(saved.source==='checkout'?text(object(saved.checkout).root,4096):this.directory(),'explicit-exports',randomUUID());
    await mkdir(root,{recursive:true,mode:0o700});const output=join(root,'program.gzf');
    if(saved.source==='server'){
      const binding=await this.server().ensure();
      if(saved.origin!==binding.origin||saved.repository!==binding.repository)fail('binding','Explicit native export binding changed.');
      const value=await this.server().nativeRead(binding,{...saved,operation:'export',output});if(value.state!=='verified')fail('binding','Exact native server export failed.');
    }else if(saved.source==='checkout'){
      const checkout=object(saved.checkout) as unknown as NativeCheckout,context=this.workspace.contextById(checkout.context);
      if(context.nativeCheckout?.root!==checkout.root||context.nativeCheckout.state!=='active')fail('binding','Explicit export requires the original active native view.');
      if(await this.closed(context)){
        const value=await this.nativeOperation(context.nativeCheckout,'export',{fingerprint:saved.fingerprint,output});if(value.state!=='ready')fail('save','Saved native export failed.');
      }else{
        const record=await this.selected(context);await this.nativeView(record,{operation:'fingerprint',expected:saved.fingerprint});
        const exported=object(await record.http.call('/export_program',{program_name:record.binding.program,output_dir:root,output_name:'program.gzf'}));
        if(exported.success!==true)fail('save','Explicit native export was not acknowledged.');
        await this.nativeView(record,{operation:'fingerprint',expected:saved.fingerprint});
      }
    }else fail('binding','Unknown native export source.');
    return this.workspace.artifacts.verify(await this.captureExport(output));
  }
  private async removePeer(record:Running,path:string) {
    // A cancelled invocation must still release its verified owned temporary program.
    const cleanup=this.fork({...this.c,signal:new AbortController().signal});
    const checked=await cleanup.verified(record.binding,this.workspace.target(record.binding.target));
    const closed=object(await checked.http.call('/close_program',{name:path,save:false}));
    if(closed.success!==true)fail('binding','Owned cross-target snapshot could not be closed.');
    const removed=object(await checked.http.call('/delete_file',{filePath:path}));
    if(removed.success!==true)fail('binding','Owned cross-target snapshot could not be removed.');
  }
  private async reconcilePeers(record:Running) {
    for(const stage of await peerStages(record.binding.root,record.binding)) {
      if('reason' in stage)fail('binding',stage.reason);
      if(stage.receipt.state==='preparing')await this.removePeer(record,stage.receipt.path);
      await this.completePeer(record,stage.receipt.path.slice(1));
    }
  }
  private async completePeer(record:Running,name:string){
    const stage=await peerStage(record.binding.root,name,record.binding);
    if('reason' in stage)fail('binding',stage.reason);
    if(stage.receipt.state!=='closed')await durable(join(stage.folder,'receipt.json'),{...stage.receipt,state:'closed'});
    const context=this.workspace.contextById(record.binding.context!);
    if(this.workspace.unresolved(context).length||this.workspace.uncertainOutcome(context)||this.workspace.checkoutReferenced(context,record.binding.root))return;
    if(stage.input)await unlink(stage.input);
  }
  private async withPeer<T>(record:Running,snapshot:Artifact,action:(path:string)=>Promise<T>,reconcile=true):Promise<T> {
    if(reconcile)await this.reconcilePeers(record);
    const name='__insight_peer_'+randomUUID().replaceAll('-',''),path='/'+name,
      folder=join(record.binding.root,'cross-peer',name);await mkdir(folder,{recursive:true,mode:0o700});
    const file=join(folder,'input.gzf');await link(await this.snapshotFile(snapshot),file);
    await durable(join(folder,'receipt.json'),{path,target:record.binding.target,context:record.binding.context,state:'preparing'});
    try {
      const imported=object(await record.http.call('/import_program',{gzf_path:file,target_folder:'/',target_name:name,overwrite:false}));
      if(imported.success!==true)fail('binding','Cross-target snapshot import was not acknowledged.');
      const opened=object(await record.http.call('/open_program',{path}));if(opened.path!==path)fail('binding','Cross-target snapshot opened another program.');
      return await action(path);
    }finally {
      await this.removePeer(record,path);
      await this.completePeer(record,name);
    }
  }
  async pair(selected:Scope,other:Scope,snapshot:Artifact,operation:string,parameters:Record<string,unknown>) {
    const record=await this.selected(selected);
    return this.withPeer(record,snapshot,async peer=>{
      if(operation==='/sdk/changes')return nativeQuery(record.http,record.binding.program,operation,{...parameters,peer_program:peer});
      let routing:Record<string,string>;
      if(operation==='/diff_functions')routing={program_a:record.binding.program,program_b:peer};
      else if(operation==='/compare_programs_documentation')routing={program:record.binding.program};
      else if(['/bulk_fuzzy_match','/find_similar_functions_fuzzy'].includes(operation))routing={source_program:record.binding.program,target_program:peer};
      else fail('invalid','Unsupported cross-target comparison.');
      const value=object(await record.http.call(operation,{...parameters,...routing}));
      if(operation==='/compare_programs_documentation') {
        if(!Array.isArray(value.programs))fail('partial','Comparison omitted its programs.');
        value.programs=value.programs.map(raw=>{const row=object(raw),who=row.path===record.binding.program?selected:row.path===peer?other:undefined;
          if(!who)fail('binding','Comparison included an undeclared context.');const {name,path,is_current,...counts}=row;
          return {...who,label:this.workspace.target(who.target).name,...counts};});
      }
      return logicalPrograms(value,new Map([[record.binding.program,selected],['program',selected],[peer,other],[peer.slice(1),other]]));
    });
  }
  async transfer(selected:Scope,source:Artifact,dryRun:boolean) {
    const record=await this.selected(selected);
    return this.withPeer(record,source,peer=>record.http.call('/merge_program_documentation',
      {source:peer,target:record.binding.program,dry_run:dryRun}));
  }
  async transferCheck(selected:Scope,source:Artifact,candidate:Artifact) {
    const record=await this.selected(selected);
    return this.withPeer(record,source,from=>this.withPeer(record,candidate,to=>record.http.call('/merge_program_documentation',
      {source:from,target:to,dry_run:true}),false));
  }
  async mode(scope: Scope, mode: ToolMode): Promise<void> {
    const record=await this.selected(scope);if(record.binding.mode===mode)return;
    const context=this.workspace.context(scope),snapshot=await this.capture(record);
    const debuggerState=record.binding.mode==='gui'&&context.debugger?.traces.length?await this.debuggerSaved(scope):context.debugger;
    const complexChanges=await this.debuggerMetadataChanges(context,snapshot);
    this.workspace.saveContext(scope,context.generation,{workingSnapshot:snapshot,complexChanges,...(debuggerState?{debugger:{...debuggerState,connected:false,traces:debuggerState.traces.map(trace=>({...trace,connected:false}))}}:{})});
    await this.stopRecord(record,true,false,'mode_changed');
    if(mode==='headless'){await this.privateCopy(this.workspace.context(scope),snapshot);return;}
    const gui=await this.launch(record.binding.root,this.workspace.target(scope.target),'context',record.binding.program,'gui',context.id);
    gui.binding.baseRevision=record.binding.baseRevision;gui.binding.viewEpoch=record.binding.viewEpoch;
    await durable(join(gui.binding.root,'process.json'),gui.binding);
    await gui.http.call('/open_program',{path:gui.binding.program});await this.verified(gui.binding,this.workspace.target(scope.target));
    await durable(join(this.directory(),'context',context.id,'current.json'),gui.binding);
  }
  async project(operation:string,parameters:Record<string,unknown>) {return this.server().project(operation,parameters);}
  async ui(scope:Scope,operation:string,p:Record<string,unknown>){
    const record=await this.selected(scope);await this.reconcilePeers(record);
    if(operation==='plugins_list'||operation==='plugins_set'){
      if(record.binding.mode!=='gui')fail('configuration','Managed plugins require the owned GUI context.');
      const base='InsightPlugins',name=base+'_'+randomUUID().replaceAll('-',''),source=await readFile(new URL('../../references/native/'+base+'.java',import.meta.url),'utf8');
      const result=object(await record.http.call('/run_script_inline',{program:record.binding.program,code:source.replace('class '+base+' ',`class ${name} `),args:Buffer.from(JSON.stringify({...p,operation:operation==='plugins_list'?'list':'set'})).toString('base64')}));
      const lines=typeof result.console_output==='string'?result.console_output.split(/\r?\n/).filter(line=>line.includes('INSIGHT_PLUGINS:')):[];
      if(result.success!==true||lines.length!==1)fail('partial','Managed plugin effect was not established.');
      return object(JSON.parse(lines[0]!.slice(lines[0]!.indexOf('INSIGHT_PLUGINS:')+16)));
    }
    const paths:Record<string,string>={cursor:'/get_ui_cursor',tools:'/tool/running_tools',goto:'/tool/goto_address',prompt_policy:'/prompt_policy'},path=paths[operation];
    if(!path)fail('invalid','Unsupported UI operation.');
    const target=this.workspace.target(scope.target),metadata=await this.source(record,target),name=text(metadata.program_name);
    const value=await record.http.call(path,operation==='cursor'?{type:'all'}:p);
    return uiResult(operation,p,value,scope,record.binding.program,target.name,name);
  }
  async archivePayloads(scope:Scope,p:Record<string,unknown>){
    const record=await this.selected(scope);
    const result=object(await record.http.script(record.binding.program,'InsightArchivePayloads',Buffer.from(JSON.stringify(p)).toString('base64')));
    if(result.success!==true||typeof result.console_output!=='string')fail('partial','Archive payload preparation failed.');
    const lines=result.console_output.split(/\r?\n/).filter(line=>line.includes('INSIGHT_ARCHIVE_PAYLOADS '));
    if(lines.length!==1)fail('partial','Archive payload preparation omitted its exact result.');
    return object(JSON.parse(lines[0]!.slice(lines[0]!.indexOf('INSIGHT_ARCHIVE_PAYLOADS ')+'INSIGHT_ARCHIVE_PAYLOADS '.length)));
  }
  async debuggerStart(scope:Scope){
    await this.debuggerHelper(scope,'Start','INSIGHT_DEBUGGER_READY');
    const saved=this.workspace.context(scope).debugger;
    if(saved?.traces.length){const record=await this.selected(scope),marker=join(record.binding.root,'traces-restored.json');
      try{const value=object(JSON.parse(await readFile(marker,'utf8')));if(value.pid===record.binding.pid&&value.tokenSecret===record.binding.tokenSecret)return;}
      catch(error){if((error as NodeJS.ErrnoException).code!=='ENOENT')throw error;}
      const traces=await Promise.all(saved.traces.map(async trace=>({id:trace.id,input:await this.workspace.artifacts.verify(trace.snapshot),snap:trace.snap,...(trace.thread?{thread:trace.thread}:{})})));
      await this.traceHelper(scope,{operation:'restore',traces,...(saved.active?{active:saved.active}:{})});
      await durable(marker,{pid:record.binding.pid,tokenSecret:record.binding.tokenSecret});
    }
  }
  async debuggerStop(scope:Scope){
    return this.debuggerHelper(scope,'Stop','INSIGHT_DEBUGGER_STOPPED');
  }
  private async debuggerHelper(scope:Scope,action:'Start'|'Stop',marker:string){
    const record=await this.selected(scope);if(record.binding.mode!=='gui')fail('configuration','Debugger requires the owned GUI context.');
    return this.debuggerHelperRecord(record,action,marker);
  }
  private async debuggerHelperRecord(record:Running,action:'Start'|'Stop',marker:string){
    const base='Insight'+action+'Debugger',name=base+'_'+randomUUID().replaceAll('-',''),source=await readFile(new URL('../../references/native/'+base+'.java',import.meta.url),'utf8');
    const result=object(await record.http.call('/run_script_inline',{program:record.binding.program,code:source.replace('class '+base+' ',`class ${name} `)}));
    if(result.success!==true||typeof result.console_output!=='string'||!result.console_output.includes(marker))fail('partial','Owned debugger lifecycle effect was not established.');
  }
  async debuggerCall(scope:Scope,operation:string,p:Record<string,unknown>={}){
    const allowed=['launch','launch_offers','status','traces','resume','interrupt','step','set_breakpoint','remove_breakpoint','list_breakpoints','registers','read_memory','stack_trace','modules','static_to_dynamic','dynamic_to_static','write_memory','write_register','timeline','objects','object_values','schedule'];
    if(!allowed.includes(operation)||Object.hasOwn(p,'program'))fail('invalid','Unsupported scoped debugger operation.');
    const record=await this.selected(scope);
    if(['write_memory','write_register','timeline','objects','object_values','schedule'].includes(operation))return this.traceHelper(scope,{...p,operation});
    if(operation==='list_breakpoints')return (await this.traceHelper(scope,{operation:'breakpoints'})).items;
    if(['resume','interrupt','step','set_breakpoint','remove_breakpoint'].includes(operation))await this.traceHelper(scope,{operation:'focus'});
    if(operation==='read_memory')await this.traceHelper(scope,{operation:'read_memory',address:p.address,size:p.size});
    const token=await this.c.secrets.require(record.binding.tokenSecret),timeout=operation==='launch'?(Number(p.timeout_seconds??60)+90)*1000:45000;
    const callerPython=process.platform==='darwin'&&operation==='step'&&p.kind==='out'?record.binding.debuggerPython:undefined;
    if(callerPython&&(dirname(callerPython)!==record.binding.root||await realpath(callerPython)!==callerPython))fail('binding','Native caller Python scope changed.');
    const priorCaller=callerPython?await readCallerGoal(callerPython):undefined;
    const raw=await new HttpBridge(record.binding.endpoint,this.c.fetch,this.c.signal,token,timeout).call('/debugger/'+operation,
      {...p,...(['launch','launch_offers','static_to_dynamic'].includes(operation)?{program:record.binding.program}:{})});
    if(callerPython){const goal=await readCallerGoal(callerPython);if(goal&&goal.id!==priorCaller?.id){
      const launch=object(JSON.parse(await readFile(join(record.binding.root,'debugger-run','current.json'),'utf8')));
      if(goal.executable!==launch.executable||launch.context!==record.binding.context||launch.target!==scope.target)fail('binding','Native caller belongs to another launch.');
      await awaitCaller(callerPython,goal,this.c.signal);
    }}
    const label=this.workspace.target(scope.target).name;
    if(operation==='modules'&&Array.isArray(raw))return raw.map(value=>{const row=object(value),{path,...rest}=row;return {...rest,...(typeof row.name==='string'&&(row.name.includes(record.binding.root)||['image','image.exe'].includes(row.name))?{name:label}:{})};});
    if(raw&&typeof raw==='object'&&!Array.isArray(raw)){
      const value=object(raw),{program,executable_path,target_description,...rest}=value;
      if(operation==='launch'){
        if(value.status!=='launched'||executable_path!==p.executable_path||typeof value.trace_name!=='string')fail('binding','Debugger launch did not verify its staged executable.');
        await this.traceHelper(scope,{operation:'bind_new',name:value.trace_name});
      }
      if(program!==undefined){const metadata=await this.source(record,this.workspace.target(scope.target));if(program!==metadata.program_name&&program!==record.binding.program)fail('binding','Debugger selected another static program.');}
      if(value.trace_name!==undefined)rest.trace_name=label;
      if(typeof value.module==='string'&&(value.module.includes(record.binding.root)||['image','image.exe'].includes(value.module)))rest.module=label;
      return rest;
    }
    return raw;
  }
  private async traceHelper(scope:Scope,p:Record<string,unknown>){
    const record=await this.selected(scope),context=this.workspace.context(scope),name='InsightTraceState_'+randomUUID().replaceAll('-','');
    const source=await readFile(new URL('../../references/native/InsightTraceState.java',import.meta.url),'utf8');
    const args=Buffer.from(JSON.stringify({...p,target:scope.target,context:context.id,owned_root:record.binding.root})).toString('base64');
    const result=object(await record.http.call('/run_script_inline',{program:record.binding.program,code:source.replace('class InsightTraceState ',`class ${name} `),args}));
    const output=result.console_output;if(result.success!==true||typeof output!=='string')fail('partial','Trace state action did not complete.');
    const lines=output.split(/\r?\n/).filter(line=>line.includes('INSIGHT_TRACE_STATE '));
    if(lines.length!==1)fail('partial','Trace action omitted its exact result marker.');
    return object(JSON.parse(lines[0]!.slice(lines[0]!.indexOf('INSIGHT_TRACE_STATE ')+'INSIGHT_TRACE_STATE '.length)));
  }
  async debuggerSaved(scope:Scope):Promise<DebuggerState>{
    const record=await this.selected(scope),context=this.workspace.context(scope);let value:Record<string,unknown>|undefined,output='';
    for(let attempt=0;attempt<12;attempt++){
      output=join(record.binding.root,'trace-exports',randomUUID());await mkdir(output,{recursive:true,mode:0o700});
      try{value=await this.traceHelper(scope,{operation:'checkpoint',output});break;}
      catch(error){if(attempt===11||!String((error as Error).message).includes('Unable to lock due to active transaction'))throw error;await delay(150);}
    }
    if(!value||!Array.isArray(value.traces)||value.traces.length>64)fail('partial','Trace checkpoint inventory is malformed.');
    const traces=[];for(const raw of value.traces){const row=object(raw),traceId=text(row.id);if(!/^trace_[a-f0-9-]{36}$/.test(traceId))fail('binding','Trace checkpoint identity changed.');
      const snapshot=await this.workspace.captureSnapshot(join(output,traceId+'.gzf')),observed=await this.server().traceInspect(await this.workspace.artifacts.verify(snapshot));
      if(observed.id!==traceId||observed.target!==scope.target||observed.context!==context.id)fail('binding','Packed trace belongs to another tool context.');
      if(typeof row.snap!=='string'||!/^\d+$/.test(row.snap)||!Number.isSafeInteger(observed.modules)||!Number.isSafeInteger(observed.threads))fail('partial','Packed trace metadata is incomplete.');
      if(typeof row.connected!=='boolean')fail('partial','Trace connection state is absent.');
      if(row.thread!==undefined&&(typeof row.thread!=='string'||!/^\d+$/.test(row.thread)))fail('partial','Trace checkpoint thread identity is invalid.');
      traces.push({id:traceId,name:text(observed.name),snapshot,snap:row.snap,modules:Number(observed.modules),threads:Number(observed.threads),connected:row.connected,...(row.thread?{thread:String(row.thread)}:{})});
    }
    const active=value.active===undefined?undefined:text(value.active);if(active&&!traces.some(trace=>trace.id===active))fail('binding','Active trace is absent from its checkpoint.');
    return {traces,...(active?{active}:{}),connected:traces.some(trace=>trace.connected)};
  }
  async debuggerSelect(scope:Scope,trace:string){await this.traceHelper(scope,{operation:'select',id:trace});}
  async debuggerLaunch(scope:Scope,p:Record<string,unknown>,request:string){
    if(!/^q_[a-f0-9-]{36}$/.test(request))fail('binding','Invalid internal debugger launch identity.');
    const record=await this.selected(scope);await this.debuggerReleased(record.binding);
    const target=this.workspace.target(scope.target),root=join(record.binding.root,'debugger-run',request);await mkdir(root,{recursive:true,mode:0o700});
    const executable=join(root,process.platform==='win32'?'image.exe':'image');await copyFile(await this.workspace.artifacts.verify(target.input),executable,constants.COPYFILE_EXCL);await chmod(executable,0o500);
    const copied=await this.workspace.artifacts.capture(executable,'input');if(copied.id!==target.input.id)fail('binding','Staged debug executable differs from the immutable target.');
    const cwd=p.cwd===undefined?root:text(p.cwd,4096);if(/[\r\n\0]/.test(cwd))fail('invalid','Debugger working directory must be a single filesystem path.');
    await durable(join(record.binding.root,'debugger-run','current.json'),{request,target:scope.target,context:record.binding.context,executable,cwd,...(p.stop_at_entry===true?{stopAtEntry:true}:{})});
    const {stop_at_entry,...parameters}=p;
    return this.debuggerCall(scope,'launch',{...parameters,executable_path:executable,cwd,
      ...(this.c.profile.values.debuggerPython?{python_executable:text(this.c.profile.values.debuggerPython,4096)}:{}),
      ...(this.c.profile.values.windbgDir?{windbg_dir:text(this.c.profile.values.windbgDir,4096)}:{})});
  }
  async projectOutcome(requestId:string,expected:Record<string,unknown>) {return this.server().projectOutcome(requestId,expected);}
  async debuggerMetadata(snapshot:Artifact):Promise<string>{
    const inspect={inspect:(artifact:Artifact,parameters:Record<string,unknown>)=>this.inspect(artifact,parameters)};
    if(snapshot.kind!=='native')return (await debuggerProgramMetadata(inspect,snapshot))!;
    const saved=object(JSON.parse(await readFile(await this.workspace.artifacts.verify(snapshot),'utf8')));
    if(saved.engine!==this.nativeEngine||!['checkout','server'].includes(String(saved.source)))fail('binding','Saved debugger metadata view uses a different engine or source.');
    if(saved.debuggerMetadata!==undefined){
      if(typeof saved.debuggerMetadata!=='string'||!/^[a-f0-9]{64}$/.test(saved.debuggerMetadata))fail('binding','Saved debugger metadata witness is malformed.');
      return saved.debuggerMetadata;
    }
    if(saved.source==='server')return (await debuggerProgramMetadata(inspect,snapshot))!;
    // Older receipts did not retain this witness. Compare actual metadata against their immutable
    // server base once, rather than interpreting mutable checkout bytes as a historical copy.
    const checkout=object(saved.checkout),context=this.workspace.contextById(text(checkout.context));
    if(context.nativeCheckout?.root!==checkout.root||context.baseSnapshot?.kind!=='native')fail('binding','Previous debugger metadata has no immutable witness.');
    const base=object(JSON.parse(await readFile(await this.workspace.artifacts.verify(context.baseSnapshot),'utf8')));
    if(base.source!=='server'||base.fileId!==saved.fileId||base.version!==saved.version||base.origin!==checkout.origin||base.repository!==checkout.repository)
      fail('binding','Previous debugger metadata base changed.');
    return (await debuggerProgramMetadata(inspect,context.baseSnapshot))!;
  }
  private async debuggerMetadataChanges(context:GhidraContext,snapshot:Artifact){
    if(!context.debugger?.traces.length||!context.workingSnapshot)return context.complexChanges;
    return await debuggerProgramMetadata(this,context.workingSnapshot)!==await debuggerProgramMetadata(this,snapshot)?[...context.complexChanges,'debugger-metadata-'+randomUUID()]:context.complexChanges;
  }
  async close(scope: Scope) {
    const context=this.workspace.context(scope),record=await this.selected(scope),snapshot=await this.capture(record);
    const debuggerState=record.binding.mode==='gui'&&context.debugger?.traces.length?await this.debuggerSaved(scope):context.debugger;
    const complexChanges=await this.debuggerMetadataChanges(context,snapshot);
    this.workspace.saveContext(scope,context.generation,{state:'stopped',workingSnapshot:snapshot,complexChanges,...(debuggerState?{debugger:{...debuggerState,connected:false,traces:debuggerState.traces.map(trace=>({...trace,connected:false}))}}:{})});await this.stopRecord(record,true,true,'explicit_close');
  }
  private async workerEnded(binding:ProcessBinding){return !alive(binding.pid)||await this.retiredWorker(binding);}
  private async retainStartedWorker(binding:ProcessBinding){
    if(!await this.workerEnded(binding))fail('busy','The interrupted start is not proved stopped; its receipt is retained.');
    const processReceipt=await readFile(join(binding.root,'process.json'),'utf8');
    if(stable(JSON.parse(processReceipt))!==stable(binding))fail('binding','Interrupted start receipt changed.');
    let stopped:string|undefined;
    try{stopped=await readFile(join(binding.root,'stopped.json'),'utf8');}catch(error){if((error as NodeJS.ErrnoException).code!=='ENOENT')throw error;}
    const directory=join(binding.root,'worker-history');await mkdir(directory,{recursive:true,mode:0o700});
    await durable(join(directory,digest(binding)+'.json'),{schema:1,process:processReceipt,...(stopped?{stopped}:{})});
  }
  private workerShape(binding:ProcessBinding,context:string,scope?:Scope,historicalLegacy=false){
    let endpoint:URL;try{endpoint=new URL(binding.endpoint);}catch{fail('binding','Context process receipt changed.');}
    let selected=scope as Partial<GhidraContext>|undefined;
    if(!selected)try{selected=this.workspace.contextById?.(context);}
    catch(error){if((error as {code?:string}).code!=='coordinator.notFound')throw error;}
    const checkout=selected?.nativeCheckout;
    const legacy=historicalLegacy&&checkout&&binding.program!==checkout.path&&
      (binding.program==='program'||binding.program==='/program');
    const program=checkout?binding.program===checkout.path||!!legacy:
      binding.program==='program'||binding.program==='/program'||binding.program===programPath(binding.target);
    if(!Number.isSafeInteger(binding.pid)||binding.pid<1||binding.kind!=='context'||binding.context!==context||
      typeof binding.root!=='string'||typeof binding.target!=='string'||!binding.target||!program||
      !['headless','gui'].includes(binding.mode)||typeof binding.runtimeFingerprint!=='string'||!binding.runtimeFingerprint||
      !/^context-[a-f0-9-]{36}$/.test(binding.tokenSecret)||endpoint.protocol!=='http:'||endpoint.hostname!=='127.0.0.1'||!endpoint.port||
      endpoint.username||endpoint.password||endpoint.pathname!=='/'||endpoint.search||endpoint.hash||
      selected&&(binding.target!==selected.target||binding.session!==undefined&&binding.session!==selected.session))
      fail('binding','Context process receipt changed.');
    return legacy?checkout:undefined;
  }
  private async workerReceipt(binding:ProcessBinding,context:string,scope?:Scope,historicalLegacy=false){
    const legacy=this.workerShape(binding,context,scope,historicalLegacy);
    const root=await realpath(binding.root);
    if(!ownedDirectory(root,this.directory(),['context',context,basename(root)])||(await lstat(join(root,'process.json'))).isSymbolicLink()||
      stable(JSON.parse(await readFile(join(root,'process.json'),'utf8')))!==stable(binding))fail('binding','Context process receipt changed.');
    if(legacy){
      // Migration retains legacy views; none can stand in for the active native root.
      if(await exists(legacy.root)&&sameDirectory(root,legacy.root))fail('binding','Context process receipt changed.');
      if(!await this.workerEnded(binding))fail('busy','Retained legacy worker is not proved stopped after migration.');
    }
    return !!legacy;
  }
  /** Discover interrupted starts independently of the ready pointer. Every other retained root must
   * be verifiably ended; no live or ambiguous start is adopted or overwritten by a replacement. */
  private async lastWorker(context:string,scope?:Scope):Promise<{binding?:ProcessBinding;unfinished:boolean}>{
    const parent=join(this.directory(),'context',context);
    let binding:ProcessBinding|undefined;
    try{binding=object(JSON.parse(await readFile(join(parent,'current.json'),'utf8'))) as unknown as ProcessBinding;}
    catch(error){if((error as NodeJS.ErrnoException).code!=='ENOENT')throw error;}
    if(binding&&this.workerShape(binding,context,scope,true)){
      await this.workerReceipt(binding,context,scope,true);
      binding=undefined;
    }
    let entries;
    try{entries=await readdir(parent,{withFileTypes:true});}
    catch(error){if((error as NodeJS.ErrnoException).code==='ENOENT'&&!binding)return {unfinished:false};throw error;}
    const candidates:ProcessBinding[]=[];
    for(const entry of entries){
      if(entry.isSymbolicLink())fail('binding','Context worker root moved; its evidence is retained.');
      if(!entry.isDirectory())continue;
      const root=join(parent,entry.name);if(binding?.root&&sameDirectory(binding.root,root))continue;
      let started:ProcessBinding;
      try{started=JSON.parse(await readFile(join(root,'process.json'),'utf8'));}
      catch(error){if((error as NodeJS.ErrnoException).code==='ENOENT')continue;throw error;}
      // Validate even ended historical roots. A foreign or unreadable receipt proves no absence.
      if(typeof started.root!=='string'||!sameDirectory(started.root,root))fail('binding','Context process receipt changed.');
      if(await this.workerReceipt(started,context,scope,true))continue;
      candidates.push(started);
    }
    if(candidates.length){
      const selected=this.workspace.contextById(context),checkout=selected.nativeCheckout;
      for(const candidate of candidates){
        if(candidate.target!==selected.target||candidate.session!==undefined&&candidate.session!==selected.session||
          checkout&&candidate.program!==checkout.path)fail('binding','Context process receipt changed.');
        if(checkout&&sameDirectory(candidate.root,checkout.root))continue;
        if(!await this.workerEnded(candidate))fail('busy','Another retained root of this context has a worker that is not proved stopped.');
      }
      const active=checkout?candidates.find(b=>sameDirectory(b.root,checkout.root)):candidates.length===1?candidates[0]:undefined;
      if(active){
        if(binding){await this.workerReceipt(binding,context,scope);if(!await this.workerEnded(binding))fail('busy','The previous context worker is not proved stopped.');}
        return {binding:active,unfinished:true};
      }
      if(!binding&&!checkout)fail('binding','Competing historical context roots have no authoritative current worker.');
    }
    if(!binding)return {unfinished:false};
    let started:ProcessBinding;
    try{started=JSON.parse(await readFile(join(binding.root,'process.json'),'utf8'));}
    catch(error){if((error as NodeJS.ErrnoException).code==='ENOENT')return {binding,unfinished:false};throw error;}
    const identity=(b:ProcessBinding)=>stable({context:b.context??null,target:b.target,session:b.session??null,kind:b.kind,root:b.root,program:b.program});
    if(stable(started)===stable(binding)||binding.context!==context||identity(started)!==identity(binding)||
      !Number.isSafeInteger(started.pid)||started.pid<1||!started.tokenSecret||started.tokenSecret===binding.tokenSecret||
      alive(binding.pid)&&!await this.retiredWorker(binding))return {binding,unfinished:false};
    return {binding:started,unfinished:true};
  }
  async closed(scope:Scope) {
    const context=this.workspace.context(scope);
    const {binding,unfinished}=await this.lastWorker(context.id,{...context,...scope});
    if(!binding)return true;
    // A marked worker's work is saved; recovery may stop it (only when no command holds it).
    // A marked worker that cannot be stopped is not closed; `selected` refuses it as a live one as well.
    // A PID alive again after this worker's proved end belongs to another process: its leftover marker means nothing.
    if(!await this.workerEnded(binding)&&await this.parkedMarker(binding)){try{await this.stopParked(binding);}catch{return false;}}
    await this.workerReceipt(binding,context.id,{...context,...scope});const root=await realpath(binding.root);
    if(!ownedDirectory(root,this.directory(),[binding.kind,binding.context??binding.target,basename(root)])||binding.context!==context.id||binding.target!==scope.target||
      stable(JSON.parse(await readFile(join(root,'process.json'),'utf8')))!==stable(binding))fail('binding','Closed context receipt changed.');
    try{const stopped=object(JSON.parse(await readFile(join(root,'stopped.json'),'utf8')));
      if(stopped.pid===binding.pid&&stopped.tokenSecret===binding.tokenSecret&&await this.workerEnded(binding))return true;
      // A GUI transition reuses the saved project root. Its earlier headless stop is not
      // evidence about this process; verify the current PID/binding independently below.
    }
    catch(error){if((error as NodeJS.ErrnoException).code!=='ENOENT')throw error;}
    if(!alive(binding.pid)||unfinished&&await this.retiredWorker(binding))return true;
    if(unfinished)return false;
    await this.verified(binding,this.workspace.target(scope.target));return false;
  }
  async latest(targetId:string):Promise<{revision:number;snapshot:Artifact}> {
    return this.serverView(targetId);
  }
  private async inspectNative(snapshot:Artifact,operation:'fields'|'inspect',parameters:Record<string,unknown>){
    const saved=object(JSON.parse(await readFile(await this.workspace.artifacts.verify(snapshot),'utf8')));
    if(saved.engine!==this.nativeEngine)fail('binding','Native view uses a different engine.');
    if(saved.source==='server'){
      const binding=await this.server().ensure();if(saved.origin!==binding.origin||saved.repository!==binding.repository)fail('binding','Native shared view binding changed.');
      const result=await this.server().nativeRead(binding,{...saved,operation,...parameters});
      if(result.state!=='verified')fail('binding','Immutable native server view could not be verified.');return operation==='fields'?result.fields:result.value;
    }
    if(saved.source!=='checkout')fail('binding','Unknown native view source.');
    const checkout=object(saved.checkout) as unknown as NativeCheckout,context=this.workspace.contextById(checkout.context);
    if(context.nativeCheckout?.root!==checkout.root||context.nativeCheckout.state!=='active')fail('binding','The retained native view is no longer the active working copy.');
    if(await this.closed(context)){
      const result=await this.nativeOperation(context.nativeCheckout,operation,{fingerprint:saved.fingerprint,...parameters});
      if(result.state!=='ready')fail('binding','Saved native project inspection failed.');return result.value;
    }
    return this.nativeView(await this.selected(context),{operation,expected:saved.fingerprint,...parameters});
  }
  async fields(snapshot:Artifact,changes:Pick<ScalarChange,'address'|'field'>[]):Promise<Record<string,{value:string|null;dependency:string;exists:boolean}>> {
    if(snapshot.kind==='native')return object(await this.inspectNative(snapshot,'fields',{selectors:changes})) as Record<string,{value:string|null;dependency:string;exists:boolean}>;
    const directory=join(this.directory(),'inspection',randomUUID());await mkdir(directory,{recursive:true,mode:0o700});
    const selectors=join(directory,'fields.json');await durable(selectors,changes.map(change=>({address:change.address,field:change.field})));
    const result=await this.server().fields(await this.workspace.artifacts.verify(snapshot),selectors),values=object(result.fields);
    for(const change of changes) {
      const item=object(values[change.address+'@'+change.field]);
      if(item.value!==null&&typeof item.value!=='string'||typeof item.exists!=='boolean'||typeof item.dependency!=='string'||!/^[a-f0-9]{64}$/.test(item.dependency))
        fail('partial','Saved field inspection returned an incomplete value or dependency.');
    }
    return values as Record<string,{value:string|null;dependency:string;exists:boolean}>;
  }
  /** Readback only: establishes an interrupted snapshot publication and never issues another check-in. */
  private async recoverLegacy(publication:Publication):Promise<{state:'verified';revision:number;snapshot:Artifact}|{state:'unknown'}> {
    const server=this.server(),binding=await server.ensure(),target=this.workspace.target(publication.target);
    const journal=join(this.directory(),'publications',publication.id,'native-intent.json');
    const result=await server.recoverPublication(binding,programPath(target.id),await this.workspace.artifacts.verify(publication.snapshot),
      publication.expectedRevision,publication.id,journal,target.binarySha256);
    if(result.state==='verified'&&result.version===publication.expectedRevision+1&&result.snapshotBuffersVerified===true&&result.ownedCheckoutReleased===true)
      return {state:'verified',revision:version(result.version),snapshot:publication.snapshot};
    return {state:'unknown'};
  }
  async recover(publication:Publication):Promise<{state:'verified';revision:number;snapshot:Artifact}|{state:'refused';revision:number;snapshot:Artifact;conflict:string}|{state:'unknown'}> {
    if(publication.snapshot.kind!=='native')return this.recoverLegacy(publication);
    const saved=object(JSON.parse(await readFile(await this.workspace.artifacts.verify(publication.snapshot),'utf8'))),checkout=object(saved.checkout) as unknown as NativeCheckout;
    if(saved.engine!==this.nativeEngine||saved.source!=='checkout')return {state:'unknown'};
    const {binding}=await this.nativeOwner(checkout),target=this.workspace.target(publication.target),revisionNumber=publication.expectedRevision+1;
    let value:Record<string,unknown>;
    try{value=await this.server().nativeRead(binding,{operation:'verify',path:checkout.path,sourceSha:target.binarySha256,fileId:checkout.fileId,
      version:revisionNumber,marker:'insight native '+publication.id,fingerprint:saved.fingerprint});}
    catch(error){
      const failure=error as {code?:string;message?:string;result?:{diagnostic?:string}};
      // The native reader transports a missing success marker as an error. Its negative
      // completion still needs every independent refusal proof below; other failures propagate.
      if(failure.code!=='coordinator.unknown'||failure.message!=='Native history marker is unresolved'||failure.result?.diagnostic!=='IllegalStateException')throw error;
      return this.recoverNativeRefusal(publication,checkout,saved);
    }
    if(value.state!=='verified'||value.version!==revisionNumber)return this.recoverNativeRefusal(publication,checkout,saved);
    // The marker-verified read already opened this exact version; its identity seeds the version view.
    if(value.fileId===checkout.fileId)await this.rememberVersion(publication.target,binding,value);
    const shared=await this.serverView(publication.target,revisionNumber,checkout.fileId);
    if(object(shared.value).fingerprint!==saved.fingerprint)return {state:'unknown'};
    return {state:'verified',revision:revisionNumber,snapshot:shared.snapshot};
  }
  /** Only the completed head-race branch before checkin() has this journal shape. */
  private async recoverNativeRefusal(publication:Publication,checkout:NativeCheckout,saved:Record<string,unknown>){
    const unknown={state:'unknown' as const},context=this.workspace.context(publication);
    if(context.generation!==publication.generation||context.workingSnapshot?.id!==publication.snapshot.id||
      checkout.state!=='active'||stable(context.nativeCheckout)!==stable(checkout)||saved.fileId!==checkout.fileId||saved.version!==checkout.baseVersion||
      checkout.baseVersion!==publication.expectedRevision||typeof saved.fingerprint!=='string'||!/^[a-f0-9]{64}$/.test(saved.fingerprint)||
      !await this.neverStartedOrClosed(context))return unknown;
    const {owner,binding}=await this.nativeOwner(checkout),path=join(checkout.root,'operations',publication.id+'-checkin.json');
    let journal:Record<string,unknown>;
    const q={root:checkout.root,owner,operation:'checkin',fileId:checkout.fileId,checkoutId:checkout.checkoutId,
      request:publication.id,fingerprint:saved.fingerprint,expectedVersion:publication.expectedRevision};
    try{if(await realpath(path)!==resolve(path))return unknown;journal=object(JSON.parse(await readFile(path,'utf8')));}
    catch(error){if((error as NodeJS.ErrnoException).code==='ENOENT')return unknown;throw error;}
    const result=object(journal.result??{}),before=object(journal.before??{});
    if(stable(journal.request)!==stable(q)||journal.marker!==undefined||journal.checkoutId!==checkout.checkoutId||journal.baseVersion!==checkout.baseVersion||
      !Number.isSafeInteger(journal.headVersion)||Number(journal.headVersion)<=publication.expectedRevision||result.state!=='conflict'||
      result.conflict!=='Shared head changed before native check-in'||result.nativeMergeInvocations!==0||!Array.isArray(result.nativePhases)||result.nativePhases.length!==0||
      result.checkoutId!==checkout.checkoutId||result.baseVersion!==checkout.baseVersion||typeof result.modified!=='boolean'||
      before.fingerprint!==saved.fingerprint||before.fileId!==checkout.fileId||before.version!==checkout.baseVersion||stable(result.saved)!==stable(before))return unknown;
    const observed=await this.nativeOperation(checkout,'status');
    if(observed.state!=='ready'||observed.checkedOut!==true||observed.recoverable!==false||observed.checkinActive!==false||
      observed.fileId!==checkout.fileId||observed.checkoutId!==checkout.checkoutId||observed.baseVersion!==checkout.baseVersion||
      observed.modified!==result.modified||stable(observed.saved)!==stable(before))return unknown;
    const server=this.server(),marker='insight native '+publication.id;
    const history=(value:Record<string,unknown>)=>{
      if(value.repository!==checkout.repository||value.path!==checkout.path||value.checkinActive!==false||!Number.isSafeInteger(value.version)||
        Number(value.version)<Number(journal.headVersion)||!Array.isArray(value.versions)||!value.versions.length||
        !Array.isArray(value.checkouts)||!value.checkouts.includes(checkout.checkoutId))return false;
      const rows=value.versions.map(object),versions=rows.map(v=>v.version);
      return rows.every(v=>Number.isSafeInteger(v.version)&&Number(v.version)>0&&typeof v.comment==='string'&&v.comment!==marker)&&
        new Set(versions).size===versions.length&&versions.includes(checkout.baseVersion)&&versions.includes(journal.headVersion)&&
        Math.max(...versions as number[])===value.version;
    };
    const prior=await server.programStatus(binding,checkout.path);if(!history(prior))return unknown;
    // A fresh reader opens the exact observed server version and checks source/file identity and all buffers.
    const shared=await this.serverView(publication.target,Number(prior.version));
    if(shared.revision!==prior.version||shared.value.fileId!==checkout.fileId||typeof shared.value.fingerprint!=='string')return unknown;
    const after=await server.programStatus(binding,checkout.path);
    if(!history(after)||after.version!==prior.version||stable(after.versions)!==stable(prior.versions)||
      !await this.neverStartedOrClosed(context)||stable((await this.nativeOperation(checkout,'status')))!==stable(observed)||
      stable(JSON.parse(await readFile(path,'utf8')))!==stable(journal))return unknown;
    return {state:'refused' as const,revision:shared.revision,snapshot:shared.snapshot,conflict:String(result.conflict)};
  }
  async recoverModel(targetId:string):Promise<boolean> {
    if(this.workspace.activePublication(targetId))return false;
    const model=this.workspace.model(targetId);if(model.state==='ready')return true;if(model.state==='opening')return true;
    const target=this.workspace.target(targetId),server=this.server(),binding=await server.ensure();
    if(await initialIntent(this.workspace,targetId)){await this.model(target);return this.workspace.model(targetId).state==='ready';}
    await this.retireLegacyBootstrap(target);
    let status;
    try{status=await server.programStatus(binding,programPath(targetId));}catch{return false;}
    if(status.state==='absent'){await this.model(target);return this.workspace.model(targetId).state==='ready';}
    if(status.version!==1||status.checkinActive!==false||!Array.isArray(status.versions)||status.versions.length!==1||
        object(status.versions[0]).comment!=='insight target '+targetId)return false;
    const record=await this.shared(target,binding);
    try {
      const metadata=await this.source(record,target);
      if(model.settings.language&&metadata.language!==model.settings.language||model.settings.compilerSpec&&metadata.compiler!==model.settings.compilerSpec||
          model.settings.imageBase&&String(metadata.base_address).replace(/^0+(?=.)/,'')!==model.settings.imageBase)return false;
      const output=join(record.binding.root,'exports');await mkdir(output,{recursive:true,mode:0o700});
      const exported=object(await record.http.call('/export_program',{program_name:record.binding.program,output_dir:output,output_name:'recovered.gzf'}));
      if(exported.success!==true)return false;
      const snapshot=await this.captureExport(join(output,'recovered.gzf'));
      const after=await server.programStatus(binding,programPath(targetId));if(after.version!==1||after.checkinActive!==false)return false;
      this.workspace.establishModel(targetId,1,snapshot);return true;
    }finally{await this.stopRecord(record);}
  }
  async dispose() {
    // Factory has cancelled invocation signals before resource drain. Cleanup still needs
    // bounded authenticated reads to establish ownership of previously orphaned children.
    const cleanup=this.fork({...this.c,signal:new AbortController().signal});
    let failures=0;
    try{await this.stopServices();}catch{failures++;}
    try {await cleanup.inventory();}catch {failures++;}
    for(const record of [...this.running.values()]) {
      try {
        // An opened headless context worker with an idle lease outlives its owner and stops by itself after
        // its idle time; the next owner adopts it through inventory. Starting or lease-less stages still stop.
        if(await this.detachable(record)){this.running.delete(record.binding.root);continue;}
        // Original child handles also permit cleanup of a failed, unready owned stage.
        await cleanup.stopRecord(record,!record.child,true,'owner_dispose');
      } catch {failures++;}
    }
    if(failures)fail('busy','Some owned native stages could not be stopped; their receipts and saved work are retained.');
  }
  /**
   * Free one slot by stopping the idle leased worker unused for longest. A worker held by a running command
   * refuses retirement atomically, so eviction never interrupts dispatched work; its saved project reopens
   * transparently on the next command of its context.
   */
  private async evictIdle(requesting:string){
    const candidates:{record:Running;idleForMs:number}[]=[];
    for(const record of this.running.values()){
      const {binding}=record;
      if(binding.kind!=='context'||binding.mode!=='headless'||!binding.leasePort||!binding.context||binding.context===requesting||!this.capacity.slots.has(binding.context))continue;
      try{const status=await this.lease(binding,'status');if(status.state==='idle')candidates.push({record,idleForMs:status.idleForMs??0});}
      catch{/* An unreachable worker is never evicted. */}
    }
    for(const {record} of candidates.sort((a,b)=>b.idleForMs-a.idleForMs))
      if(await this.retireWorker(record.binding,'capacity_evicted'))return;
  }
  /**
   * Before exclusive maintenance (GC, migration, runtime changes): stop this owner's native services and ask every
   * idle leased worker, including detached ones, to stop. Their work is saved; a worker held by a command stays
   * and the maintenance admission then refuses as before.
   */
  async quiesce(){
    // Like disposal, maintenance may follow a command whose signal Factory already cancelled.
    const worker=this.fork({...this.c,signal:new AbortController().signal});
    await worker.requireIdleServices();
    if(!this.capacity.inventory)this.capacity.inventory=worker.inventory().catch(error=>{this.capacity.inventory=undefined;throw error;});
    await this.capacity.inventory;
    for(const record of [...this.running.values()]){
      const {binding}=record;
      if(binding.kind==='context'&&binding.mode==='headless'&&binding.leasePort&&!await worker.workerGone(binding))await worker.retireWorker(binding,'maintenance');
    }
  }
  /**
   * Parking keeps a worker's JVM (and its warm Ghidra) while native Update/check-in own the project: the worker
   * closes its project and the release of Ghidra's project lock is proved on disk before anything else opens it.
   * The bridge reports success even when closing fails, so its answer alone is never the proof.
   */
  /**
   * A native Update or check-in that provably never reached the server is reported as not sent for that phase only:
   * either it never reached a helper, or the helper process ended without a result (crash, timeout, cancellation,
   * memory exhaustion) before writing the operation's journal intent, which always precedes the server call, and no
   * process that could still write it exists. A helper that answered keeps its own outcome (refusal, migration,
   * binding, unknown), so a check that held the lane is never turned into a reopened one.
   */
  private async notSent<T>(phase:'update'|'checkin',checkout:NativeCheckout,request:string,action:()=>Promise<T>):Promise<T>{
    // The journal directory is created and identified before dispatch: absence of the journal is evidence only in that
    // same directory. A moved or replaced checkout or directory proves nothing.
    const directory=join(checkout.root,'operations');let before:string|undefined;
    try{await mkdir(directory,{recursive:true});before=await directoryIdentity(directory);}catch(error){return this.unsent(phase,error);}
    try{return await action();}
    catch(error){
      // Already settled before dispatch, with its own cause.
      if(!(error instanceof CliError)||error.code==='coordinator.notSent')throw error;
      const memory=object(error.result??{}).memory==='exhausted';
      const ended=memory||error.code==='coordinator.malformed'||error.code.startsWith('tool.')&&error.code!=='tool.termination.unverified';
      if(error.code==='tool.notSent'||ended&&before!==undefined&&await this.journalAbsent(directory,before,request,phase))
        fail('notSent','Native '+phase+' was not sent; nothing changed on the server and this context stays usable.'+(memory?' '+error.message:'')+
          ' This request is settled as not sent; run the operation again with a new request ID'+(memory?' once memory is available.':'.'),
          {phase,cause:{code:error.code,message:error.message},...(memory?{memory:'exhausted',reason:'out_of_memory',memoryCause:object(error.result).memoryCause}:{})});
      throw error;
    }
  }
  /**
   * No writer that could still create the journal exists, the journal directory is still the one identified before
   * dispatch, and the journal is absent from it (checked in that order).
   */
  private async journalAbsent(directory:string,before:string,request:string,phase:'update'|'checkin'){
    if(!/^q_[a-f0-9-]{36}$/.test(request)||!await this.server().nativeWritersSettled()||await directoryIdentity(directory)!==before)return false;
    try{await lstat(join(directory,request+'-'+phase+'.json'));return false;}
    catch(error){if((error as NodeJS.ErrnoException).code==='ENOENT')return await directoryIdentity(directory)===before;throw error;}
  }
  /** How long a parked project may take to release Ghidra's lock files. */
  private parkWaitMs=10000;
  private async park(record:Running):Promise<boolean>{return timed('worker.park','close_project',()=>this.parkWorker(record));}
  private async parkWorker(record:Running):Promise<boolean>{
    const {binding}=record;if(binding.kind!=='context'||binding.mode!=='headless'||!binding.leasePort)return false;
    if(await this.ranAgentCode(binding))return false;
    // A helper script abandoned by a timed-out command may still run on the program: such a worker is stopped instead.
    // The worker refuses while a helper script runs or waits and admits none until this command reopens the project
    // or its hold ends; a worker without this request (an earlier build) or a command without a hold is stopped instead.
    const holder=workerLeaseHolder(binding.root);if(!holder)return false;
    try{if((await this.lease(binding,'park_held',holder)).state!=='held')return false;}catch{return false;}
    // The marker precedes the close and says only that a close may be under way: a worker left like that is stopped,
    // never reopened, because the close may still complete. Only the proved release of the project lock records the
    // project as closed, which is what lets a later command reopen it.
    const marker=join(binding.root,'parked.json'),mark={pid:binding.pid,tokenSecret:binding.tokenSecret,at:new Date().toISOString()};
    await durable(marker,{schema:2,closed:false,...mark});
    try{await record.http.call('/close_project');}catch{return false;}
    const locks=[join(binding.root,'view.lock'),join(binding.root,'view.lock~')];
    for(const deadline=Date.now()+this.parkWaitMs;Date.now()<deadline;await delay(100))
      if(!(await Promise.all(locks.map(exists))).some(Boolean)){await durable(marker,{schema:2,closed:true,...mark});return true;}
    return false;
  }
  /** This worker process executed agent-supplied script code. */
  private async ranAgentCode(binding:ProcessBinding){
    try{const value=object(JSON.parse(await readFile(join(binding.root,'agent-code.json'),'utf8')));return value.pid===binding.pid&&value.tokenSecret===binding.tokenSecret;}
    catch(error){return (error as NodeJS.ErrnoException).code!=='ENOENT';}
  }
  /** This worker's marker: `closed` once its project lock was proved released, `closing` while a close may be under way. */
  private async parkedState(binding:ProcessBinding):Promise<'closed'|'closing'|undefined>{
    // Only a leased headless worker is ever parked; a GUI or unleased worker is never stopped for a marker.
    if(binding.kind!=='context'||binding.mode!=='headless'||!binding.leasePort)return;
    // This never fails and decides one way when in doubt. A worker is unmarked only when the file is absent or
    // names another worker; an unreadable or damaged file may be this worker's own pending close, so the worker
    // counts as closing and is stopped. A new worker's launch clears whatever its predecessor left.
    let text:string;
    try{text=await readFile(join(binding.root,'parked.json'),'utf8');}
    catch(error){return (error as NodeJS.ErrnoException).code==='ENOENT'?undefined:'closing';}
    let value:Record<string,unknown>;
    try{value=object(JSON.parse(text));}catch{return 'closing';}
    if(!Number.isSafeInteger(value.pid)||Number(value.pid)<1||typeof value.tokenSecret!=='string'||!/^context-[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/.test(value.tokenSecret))return 'closing';
    if(value.pid!==binding.pid||value.tokenSecret!==binding.tokenSecret)return;
    // Only this explicit record proves the close. Earlier markers (schema 1) were written by some builds before the
    // close was sent, so they prove nothing and their worker is stopped.
    return value.schema===2&&value.closed===true?'closed':'closing';
  }
  private async parkedMarker(binding:ProcessBinding){return await this.parkedState(binding)!==undefined;}
  /** Stop a marked worker. Its work is saved; its project may be closed, closing or still open. */
  private async stopParked(binding:ProcessBinding){
    const record=this.running.get(binding.root);
    if(alive(binding.pid)){
      if(record?.child&&record.child.pid===binding.pid)await this.stopRecord(record,false,true,'view_replaced');
      else if((await releaseWorkerLease(binding.root),!await this.retireWorker(binding,'maintenance'))&&alive(binding.pid))fail('busy','A parked context worker is still held by a command; retry after it ends.');
    }else await this.stopRecord({binding,http:new HttpBridge(binding.endpoint)},false,true,'view_replaced');
    // The worker is gone; a marker that cannot be removed now is cleared by the next launch in this root.
    await rm(join(binding.root,'parked.json'),{force:true}).catch(()=>{});
  }
  /**
   * After a merge or refresh: reopen the parked worker's project at its new base, or stop it when the context
   * cannot continue in it (unresolved outcome, disposed checkout, failed reopen). Either way no parked worker
   * outlives the command that parked it.
   */
  async resumeParked(scope:Scope){
    // The command may already be cancelled; the reopen or stop must still complete.
    return timed('worker.resume','open_project',()=>this.fork({...this.c,signal:new AbortController().signal}).resumeWorker(scope));
  }
  private async resumeWorker(scope:Scope){
    const context=this.workspace.context(scope);let binding:ProcessBinding;
    try{binding=JSON.parse(await readFile(join(this.directory(),'context',context.id,'current.json'),'utf8')) as ProcessBinding;}catch{return;}
    if(binding.context!==context.id||!await this.parkedMarker(binding))return;
    const checkout=context.nativeCheckout;
    // A close that was never proved may still complete: such a worker is stopped, and stays marked until it is.
    const resumable=await this.parkedState(binding)==='closed'&&alive(binding.pid)&&checkout?.state==='active'&&checkout.root===binding.root&&!this.workspace.unresolved(scope).length&&!context.debugger?.connected;
    if(!resumable){await this.stopParked(binding);return;}
    const target=this.workspace.target(scope.target),token=await this.c.secrets.require(binding.tokenSecret);
    // Always a fresh bridge on this (uncancelled) fork's signal; a cached record may carry the command's own.
    const record:Running={...(this.running.get(binding.root)??{}),binding,http:await this.bridge(binding,token)};
    try{
      // Reopening saves: the worker must not retire under it. A replayed request has no hold yet, and a hold kept
      // from before a long native operation may have expired in the worker, so it is reaffirmed there.
      const kept=workerLeaseHolder(binding.root);
      if(kept&&(await this.lease(binding,'renew',kept)).state!=='held')dropWorkerLease(binding.root);
      if(await this.holdLease(binding)!=='held')fail('busy','Parked context worker is retiring.');
      const project=object(await record.http.call('/open_project',{path:join(binding.root,'view.gpr')}));
      if(project.success===false)fail('launch','Native working project could not be reopened.');
      const opened=object(await record.http.call('/open_program',{path:binding.program}));
      if(opened.path!==binding.program||opened.read_only===true)fail('binding','Native checkout did not reopen its saved writable program.');
      binding.baseRevision=context.baseRevision;binding.viewEpoch=context.viewEpoch??0;
      await durable(join(binding.root,'process.json'),binding);await durable(join(this.directory(),'context',context.id,'current.json'),binding);
      // Helper scripts are admitted again; a worker that cannot confirm it is stopped by the handler below.
      if(!['held','idle'].includes((await this.lease(binding,'unpark')).state))fail('binding','Resumed worker did not admit helper scripts again.');
      await rm(join(binding.root,'parked.json'),{force:true});
      const live=await this.verified(binding,target);
      await recordLifecycle(this.workspace,context.id,{at:new Date().toISOString(),event:'restore',reason:'saved_snapshot',pid:binding.pid});
      // A continued checkout records Ghidra's open-time rewrite exactly as a relaunch would.
      const continued=await this.continuedObservation(checkout);
      if(continued){
        const pristine=await this.pristineNative(this.workspace.context(scope),checkout,undefined,continued);
        if(pristine)await this.recordOpened(scope,checkout,live,pristine);
        await rm(join(checkout.root,'continued.json'),{force:true});
      }
      const settled=this.workspace.context(scope);this.workspace.saveContext(scope,settled.generation,{state:'ready'});
    }catch{
      // Reopen failed: the next command relaunches the worker on its saved project.
      if(await this.parkedMarker(binding)||alive(binding.pid))await this.stopParked(binding).catch(()=>{});
    }
  }
  /** This owner's native services; servers without them (tests, external adapters) have nothing to stop. */
  private async stopServices(){await (this.server() as Partial<GhidraServer>).stopServices?.();}
  /** Stop idle services; a service running another command's request refuses exclusive work instead of being killed. */
  private async requireIdleServices(){if(await (this.server() as Partial<GhidraServer>).stopIdleServices?.()===false)fail('busy','A native service is still running or starting for another command; retry when it ends.');}
  private async detachable(record:Running){
    const {binding}=record;
    if(!binding.leasePort||binding.kind!=='context'||binding.mode!=='headless'||!binding.context||!alive(binding.pid))return false;
    try{const current=object(JSON.parse(await readFile(join(this.directory(),'context',binding.context,'current.json'),'utf8')));
      return current.pid===binding.pid&&current.root===binding.root&&current.tokenSecret===binding.tokenSecret;}
    catch{return false;}
  }
  private async inventory() {
    const directory=join(this.directory(),'context');
    let entries;
    try {entries=await readdir(directory,{withFileTypes:true});}
    catch(error){if((error as NodeJS.ErrnoException).code==='ENOENT')return;throw error;}
    for(const entry of entries) {
      if(!entry.isDirectory())continue;
      let binding: ProcessBinding|undefined,unfinished=false;
      ({binding,unfinished}=await this.lastWorker(entry.name));
      if(!binding)continue;
      if(binding.context!==entry.name||binding.kind!=='context')fail('binding','Persisted context inventory has an inconsistent receipt.');
      let stopped=false;
      try {
        const receipt=object(JSON.parse(await readFile(join(binding.root,'stopped.json'),'utf8')));
        stopped=receipt.pid===binding.pid&&receipt.tokenSecret===binding.tokenSecret&&await this.workerEnded(binding);
      }catch(error){if((error as NodeJS.ErrnoException).code!=='ENOENT')throw error;}
      if(!stopped&&alive(binding.pid)) {
        // An unfinished start is never adopted; its own context reports it, others keep working.
        if(unfinished){if(!await this.retiredWorker(binding))this.capacity.slots.add(entry.name);continue;}
        if(binding.mode==='headless'&&await this.retiredInventoryWorker(binding))continue;
        if(binding.leasePort){
          // Detached workers stop on their own schedule: never adopt one that is retiring or gone, and ask an
          // unheld worker of a previous runtime to stop. A held one keeps its slot until its command ends.
          const status=await this.lease(binding,'status');
          if(status.state==='gone'||status.state==='retiring'&&await this.awaitExit(binding,10000)){await this.settleRetired(binding);continue;}
          if(binding.runtimeFingerprint!==this.inputs.fingerprint){
            if(!await this.retireWorker(binding,'runtime_changed'))this.capacity.slots.add(entry.name);
            continue;
          }
        }
        // A replacement owner must also release contexts it has not read yet.
        // PID existence alone grants no authority: authenticate the complete receipt.
        try{await this.verified(binding,this.workspace.target(binding.target),false);}
        catch(error){
          // A worker that exits meanwhile is not adopted; any other failure keeps the original refusal.
          if(binding.leasePort&&await this.awaitExit(binding,5000)){await this.settleRetired(binding);continue;}
          throw error;
        }
        this.capacity.slots.add(entry.name);
      }else if(!stopped)await this.settleRetired(binding);
      else if(binding.mode==='gui')await this.debuggerReleased(binding);
    }
  }
  private async retiredInventoryWorker(binding:ProcessBinding):Promise<boolean>{
    if(!binding.toolProcessId)return false;
    try{
      const row=await processStatus(this.c.appArguments.AppDataDirectory,binding.toolProcessId);
      // Read-only retirement evidence: old locators may no longer exist. Exact
      // persisted locator equality is sufficient here; it never authorizes a signal.
      if(row.id!==binding.toolProcessId||row.tool!=='ghidra'||row.role!==binding.kind||
        row.pid!==binding.pid||row.target!==binding.target||row.session!==binding.session||
        row.installation!==binding.runtimeFingerprint||row.strongIdentity!==true||
        typeof row.identity!=='string'||!row.identity||typeof row.metadata?.contextRoot!=='string'||
        resolve(row.metadata.contextRoot)!==resolve(binding.root))return false;
      if(['exited','failed'].includes(row.state)&&typeof row.endedAt==='string'&&Number.isFinite(Date.parse(row.endedAt)))return true;
      if(row.phase!=='pid_identity_changed')return false;
      const current=await processIdentity(binding.pid);
      return current?.strong===true&&current.birth!==row.identity;
    }catch{return false;}
  }
}
