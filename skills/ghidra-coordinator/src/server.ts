import {ghidraBudget} from './budgets.js';
import {CliError} from '@eyeauras/cli-factory';
import {launchProcess,terminateProcess,processStatus,listProcesses,recordedProcessGone} from './tool-runtime/supervisor.js';
import {processIdentity} from './tool-runtime/identity.js';
import {runTool} from './tool-runtime/run.js';
import type { CommandContext } from '@eyeauras/cli-factory';
import { randomUUID, randomBytes, createHash } from 'node:crypto';
import {type ChildProcess } from 'node:child_process';
import { readFile, mkdir, open, rename, readdir, stat, chmod, realpath, rm, copyFile, constants as fsConstants } from 'node:fs/promises';
import { basename, delimiter, dirname, join, resolve } from 'node:path';
import { createServer } from 'node:net';
import { setTimeout as delay } from 'node:timers/promises';
import { fail, object, stable, text, digest } from './model.js';
import { nativeHelpers,nativeJvmDirectories,nativeExtensionArguments, type NativeInputs } from './native-inputs.js';
import {parseDomainJson} from './json.js';
import {timed} from './internal-timing.js';
import {NativeServices,type ServiceRole} from './native-service.js';
import {ownedServerCredentials,credentialSummary,ownedServerSecretFields,type OwnedServerSecretField} from './server-credentials.js';

export interface ServerBinding {
  mode: 'local' | 'external'; origin: string; repository: string;
  readerUser: string; publisherUser: string;
  readerSecret: string; publisherSecret: string;
}
interface LocalServer extends ServerBinding {
  toolProcessId?:string; mode: 'local'; instance: string; port: number; identityPort: number;
  keySecret: string; tokenSecret: string; phase: 'seeded' | 'initialized' | 'running' | 'stopped'; pid?: number;
}
const live = (pid: number) => {
  try { process.kill(pid, 0); return true; }
  catch (error) { if ((error as NodeJS.ErrnoException).code === 'ESRCH') return false; throw error; }
};
/** A proven different process birth retires only the saved receipt, never the PID. */
/** A stopped or retired server's role proof never applies to another launch. */
async function forgetAuthority(directory:string){await rm(join(directory,'server','authority.json'),{force:true});}
export async function retireReusedServer(directory:string,control:string,local:LocalServer){
  if(!local.pid||!local.toolProcessId)return false;
  // Proved freshly from the PID's current holder on one validated receipt snapshot, never from its stored state or phase.
  const row=await recordedProcessGone(control,local.toolProcessId);
  if(!row||row.tool!=='ghidra'||row.role!=='server'||row.pid!==local.pid||typeof row.metadata?.serverDirectory!=='string')return false;
  // A missing historical directory proves nothing; the authenticated stop path decides instead.
  try{if(await realpath(row.metadata.serverDirectory)!==await realpath(directory))return false;}catch{return false;}
  const observed=await processIdentity(local.pid);
  await durable(join(directory,'server','retired-local-'+randomUUID()+'.json'),{schema:1,reason:'Original server birth is no longer alive; reused PID was not signaled.',local:{...local},process:row,observedBirth:observed?.birth??null});
  local.phase='stopped';delete local.pid;delete local.toolProcessId;
  await durable(join(directory,'server','local.json'),local);await forgetAuthority(directory);return true;
}
/** Native operation names are code-defined; anything else is reported as a fixed category. */
function operationLabel(value:unknown){return typeof value==='string'&&/^[a-z][a-z-]{0,39}$/.test(value)?value:'other';}
/** Shared interpretation of one native helper result, from a one-shot helper or a service. */
/** JVM and native allocation failures: launch-time heap reservation, Java heap, native threads and commit limits. */
const outOfMemoryText=/OutOfMemoryError|Could not reserve enough space|insufficient memory for the Java Runtime|Native memory allocation \((m?malloc|mmap)\) failed|unable to create (new )?native thread|paging file is too small|errno=1455|os::commit_memory\(.*\) failed/i;
/** Roles of the processes that can write native checkout journals: the one-shot helper and the publisher service. */
const nativeWriterRoles=['native-checkout','native-publisher'];
function interpret(result:Record<string,unknown>){
  if(result.state==='unknown'&&typeof result.reason==='string')fail(result.code==='migration'?'migration':'unknown',result.reason,{diagnostic:result.diagnostic});
  if(result.error||result.state==='failed')fail('authorization','Native server operation did not establish its outcome.');return result;
}
async function durable(path: string, value: unknown) {
  const temporary = path + '.new-' + randomUUID(), handle = await open(temporary, 'wx', 0o600);
  try { await handle.writeFile(stable(value)); await handle.sync(); } finally { await handle.close(); }
  await rename(temporary, path);
  if (process.platform !== 'win32') {
    const directory = await open(dirname(path), 'r'); try { await directory.sync(); } finally { await directory.close(); }
  }
}
async function ports(count: number): Promise<number> {
  for (let attempt = 0; attempt < 100; attempt++) {
    const base = 20000 + Math.floor(Math.random() * 30000), held: ReturnType<typeof createServer>[] = [];
    try {
      for (let index = 0; index < count; index++) {
        const listener = createServer(); held.push(listener);
        await new Promise<void>((resolve,reject) => { listener.once('error',reject); listener.listen(base + index, '127.0.0.1', resolve); });
      }
      return base;
    } catch { /* Collision is retried before any resource or process is published. */ }
    finally { await Promise.all(held.filter(listener => listener.listening).map(listener => new Promise<void>(resolve => listener.close(() => resolve())))); }
  }
  fail('launch', 'Could not reserve loopback ports for the owned server.');
}

/** Own local startup; external profiles connect without taking ownership of their server. */
export class GhidraServer {
  constructor(readonly directory: string, private readonly inputs: NativeInputs, private readonly c: CommandContext,
    private readonly state: {initializing?: Promise<ServerBinding>; child?: ChildProcess; services?: NativeServices; servicesClosed?: boolean} = {}) {}
  fork(c: CommandContext) {return new GhidraServer(this.directory,this.inputs,c,this.state);}
  private root() { return join(this.directory, 'server'); }
  private async run(label: string, main: string, args: string[], environment: Record<string,string> = {}, input?: string, acceptedCodes=[0],timeoutMilliseconds=120000): Promise<Record<string,unknown>> {
    // Each call is one cold helper JVM; its span attributes launch, Ghidra initialization and the native operation.
    return timed('native.helper',label,()=>this.runHelper(label,main,args,environment,input,acceptedCodes,timeoutMilliseconds).catch(error=>this.memoryExhausted(error)));
  }
  /**
   * A helper that failed for lack of memory keeps its failure code (and so its sent/unknown meaning), but is
   * reported as such: on a loaded machine it is retried once memory is available, not treated as a defect.
   */
  private async memoryExhausted(error:unknown):Promise<never>{
    if(!(error instanceof CliError)||error.code==='tool.notSent')throw error;
    const result=object(error.result??{});if(result.memory==='exhausted')throw error;
    // Only this call's own output: the one-shot helper's stdout/stderr (HotSpot prints its fatal memory banner to
    // stdout), or the service's output since this request was sent.
    const evidence=[result.diagnostic,result.reason,result.stderr,result.stdout].filter(value=>typeof value==='string').join('\n');
    if(!outOfMemoryText.test(evidence))throw error;
    // The most specific line names the cause (for example the commit failure), not only the generic banner.
    const lines=evidence.split(/\r?\n/).map(line=>line.replace(/^[#\s]+/,'').trim()).filter(line=>outOfMemoryText.test(line));
    const cause=(lines.find(line=>/paging file|commit_memory|errno=/i.test(line))??lines[0]??'').slice(0,300);
    throw new CliError(`The native helper ran out of memory (${cause}). Free memory or run fewer concurrent sessions.`,
      {code:error.code,cause:error,result:{...result,memory:'exhausted',reason:'out_of_memory',memoryCause:cause}});
  }
  /**
   * True when no process that could still write a native checkout journal exists: every one-shot helper and publisher
   * service launched for this profile has proved its exit, except publisher services this owner still tracks as
   * serving. Those receive requests only from callers holding their target's lane, so none of them can be working on
   * a request whose lane the caller holds. Profiles have one owner process; records of any other owner must be ended.
   */
  async nativeWritersSettled(){
    const serving=this.state.services?.servingPids('publisher')??new Set<number>();
    for(const record of await listProcesses(this.c.appArguments.AppDataDirectory,{tool:'ghidra'})){
      if(!nativeWriterRoles.includes(record.role)||['exited','failed'].includes(record.state))continue;
      if(record.role==='native-publisher'&&record.ownerPid===process.pid&&record.state==='running'&&record.pid!==undefined&&serving.has(record.pid))continue;
      return false;
    }
    return true;
  }
  private async runHelper(label: string, main: string, args: string[], environment: Record<string,string>, input: string|undefined, acceptedCodes: number[], timeoutMilliseconds: number): Promise<Record<string,unknown>> {
    const root = join(this.root(), 'calls', label + '-' + randomUUID()); await mkdir(root, {recursive:true,mode:0o700});
    const classes = await nativeHelpers(this.directory,this.inputs,this.c);
    if(this.c.signal.aborted)throw new CliError('Native operation was cancelled before it was sent.',{code:'tool.notSent'});
    let output:Awaited<ReturnType<typeof runTool>>;
    try{output=await runTool(this.c,{tool:'ghidra',role:label,installation:this.inputs.fingerprint,executable:this.inputs.java,arguments:['-Djava.awt.headless=true','-Dghidra.home='+this.inputs.ghidraHome,
      ...nativeJvmDirectories(root),...nativeExtensionArguments(this.inputs),'-cp',classes+delimiter+this.inputs.classpath,main,...args],cwd:root,environment, input,acceptedCodes,timeoutMs:timeoutMilliseconds,maxOutputBytes:1024*1024});}
    catch(error){if(await this.neverSpawned(error))throw new CliError('Native operation was cancelled before it was sent.',{code:'tool.notSent'});throw error;}
    let result;try{result=object(parseDomainJson(output.stdout));}catch{fail('malformed','Native server operation returned malformed content.');}
    return interpret(result);
  }
  /**
   * A cancelled one-shot helper whose process provably never started: no supervisor record at all, or a record
   * without a PID that never left its pre-spawn phases. Anything else may have run and keeps its cancellation.
   */
  private async neverSpawned(error:unknown){
    if(!(error instanceof CliError))return (error as {name?:string})?.name==='AbortError';
    if(error.code!=='tool.cancelled')return false;
    const id=object(error.result??{}).process;if(typeof id!=='string'||!/^[a-f0-9-]{36}$/.test(id))return false;
    try{const record=object(JSON.parse(await readFile(join(this.c.appArguments.AppDataDirectory,'runtime','processes',id+'.json'),'utf8')));
      return record.pid===undefined&&['reserved','preflight_failed','spawn_failed'].includes(String(record.phase));}
    catch(failure){return (failure as NodeJS.ErrnoException).code==='ENOENT';}
  }
  /**
   * Hot native operations run in a long-lived service of the same trusted helper code with the role's own
   * credentials; a service that cannot be used leaves the one-shot helper in charge (nothing was sent).
   */
  private async viaService(role:ServiceRole,label:string,main:string,requestFile:string,binding:ServerBinding,timeoutMilliseconds:number){
    const credentials=await this.credentials(binding,role);
    const key=digest({origin:binding.origin,repository:binding.repository,user:credentials.GHIDRA_SERVER_USER,secret:role==='reader'?binding.readerSecret:binding.publisherSecret,runtime:this.inputs.fingerprint});
    // After owner disposal no new service starts; such a late request runs as a one-shot helper.
    const services=this.state.servicesClosed?undefined:this.state.services??=new NativeServices();
    const value=await services?.call(role,key,async()=>{
      const root=join(this.root(),'services',role+'-'+randomUUID());
      const classes=await nativeHelpers(this.directory,this.inputs,this.c);
      return {directory:this.c.appArguments.AppDataDirectory,installation:this.inputs.fingerprint,executable:this.inputs.java,root,
        arguments:['-Djava.awt.headless=true','-Dghidra.home='+this.inputs.ghidraHome,...nativeJvmDirectories(root),...nativeExtensionArguments(this.inputs),'-cp',classes+delimiter+this.inputs.classpath,'InsightNativeService',role],
        environment:{PATH:this.c.environment.PATH??process.env.PATH,HOME:root,TMPDIR:root,...(process.platform==='win32'?{SystemRoot:process.env.SystemRoot,WINDIR:process.env.WINDIR,ComSpec:process.env.ComSpec,TEMP:root,TMP:root,USERPROFILE:root,LOCALAPPDATA:root,APPDATA:root}:{}),...credentials}};
    },requestFile,timeoutMilliseconds,this.c.signal);
    if(value===undefined)return this.run(label,main,[requestFile],credentials,undefined,[0],timeoutMilliseconds);
    try{return interpret(object(value));}catch(error){return this.memoryExhausted(error);}
  }
  /** Owner disposal: close the services for good (in-flight requests end with their termination outcome). */
  async stopServices(){this.state.servicesClosed=true;const services=this.state.services;this.state.services=undefined;await services?.stop();}
  /** Maintenance: stop idle services now; false while a service is still running a request. */
  async stopIdleServices(){return await this.state.services?.stopIdle()??true;}

  async credentials(binding: ServerBinding, role: 'reader' | 'publisher'): Promise<Record<string,string>> {
    const url = new URL(binding.origin);
    return {GHIDRA_SERVER_HOST:url.hostname,GHIDRA_SERVER_PORT:url.port || '13100',
      GHIDRA_SERVER_USER:role === 'reader' ? binding.readerUser : binding.publisherUser,
      GHIDRA_SERVER_PASSWORD:await this.c.secrets.require(role === 'reader' ? binding.readerSecret : binding.publisherSecret)};
  }
  async fields(snapshot:string,selectors:string) {
    return this.run('snapshot-fields','insight.nativecheckout.InsightSnapshotFields',[snapshot,selectors]);
  }
  async nativeCheckout(binding:ServerBinding,request:Record<string,unknown>){
    return timed('native.call','checkout.'+operationLabel(request.operation),()=>this.nativeCheckoutCall(binding,request));
  }
  private async nativeCheckoutCall(binding:ServerBinding,request:Record<string,unknown>){
    const root=join(this.root(),'native-calls',randomUUID());await mkdir(root,{recursive:true,mode:0o700});
    const input=join(root,'request.json');await durable(input,request);
    try{return await this.viaService('publisher','native-checkout','InsightNativeCheckout',input,binding,ghidraBudget(this.c.profile.values,'save'));}
    catch(error){return this.memoryExhausted(error);}
  }
  async nativeMigration(binding:ServerBinding,request:Record<string,unknown>){
    return timed('native.call','migration.'+operationLabel(request.operation),()=>this.nativeMigrationCall(binding,request));
  }
  private async nativeMigrationCall(binding:ServerBinding,request:Record<string,unknown>){
    const root=join(this.root(),'migration-calls',randomUUID());await mkdir(root,{recursive:true,mode:0o700});
    const input=join(root,'request.json');await durable(input,request);
    return this.run('native-migration','InsightNativeMigration',[input],['snapshot','snapshots','quiescence'].includes(String(request.operation))?{}:await this.credentials(binding,'publisher'),undefined,[0],ghidraBudget(this.c.profile.values,'save'));
  }
  async nativeRead(binding:ServerBinding,request:Record<string,unknown>){
    return timed('native.call','read.'+operationLabel(request.operation),()=>this.nativeReadCall(binding,request));
  }
  private async nativeReadCall(binding:ServerBinding,request:Record<string,unknown>){
    const root=join(this.root(),'native-reads',randomUUID());await mkdir(root,{recursive:true,mode:0o700});
    const input=join(root,'request.json');await durable(input,{...request,repository:binding.repository});
    return this.viaService('reader','native-read','InsightNativeRead',input,binding,ghidraBudget(this.c.profile.values,'save'));
  }
  async inspect(snapshot:string,request:string) {return this.run('snapshot-inspect','insight.nativecheckout.InsightSnapshotInspect',[snapshot,request]);}
  async sdkFile(operation:string,p:Record<string,unknown>){
    const root=join(this.root(),'sdk-files',randomUUID());await mkdir(root,{recursive:true,mode:0o700});
    const tracking=operation.startsWith('vt.');
    const request=join(root,'request.json');await durable(request,{...p,operation:tracking?operation.slice(3):operation});
    const main=tracking?'InsightVersionTracking':/^(fid|bsim)-(build|query)$/.test(operation)?'InsightFunctionDatabases':'InsightSdkFiles';
    const result=await this.run('sdk-file',main,[request]);return object(result.value);
  }
  async traceInspect(snapshot:string){return this.run('trace-inspect','InsightTraceInspect',[snapshot]);}
  async project(operation:string,parameters:Record<string,unknown>) {
    const requestId=text(parameters.request_id,128);if(!/^(?:a|read)_[a-zA-Z0-9-]+$/.test(requestId))fail('binding','Invalid internal project request identity.');
    const parent=join(this.directory,'project-calls');await mkdir(parent,{recursive:true,mode:0o700});
    if(await realpath(parent)!==resolve(parent))fail('binding','Project call container moved outside owned storage.');
    const root=join(parent,requestId);await mkdir(root,{mode:0o700});
    const request=join(root,'request.json');await durable(request,{...parameters,operation});
    return this.run('project-files','InsightProjectFiles',[request]);
  }
  async projectOutcome(requestId:string,expected:Record<string,unknown>) {
    if(!/^a_[a-zA-Z0-9-]+$/.test(requestId))fail('binding','Invalid retained project request identity.');
    const root=join(this.directory,'project-calls',requestId);
    try{
      if(await realpath(root)!==resolve(root))fail('binding','Retained project call moved outside owned storage.');
      const raw=await readFile(join(root,'request.json'),'utf8'),request=object(parseDomainJson(raw)),journal=object(parseDomainJson(await readFile(join(root,'result.json'),'utf8')));
      if(journal.schema!==1||journal.request!==requestId||journal.hash!==createHash('sha256').update(raw).digest('hex')||
        Object.entries(expected).some(([key,value])=>stable(request[key])!==stable(value)))fail('binding','Project completion journal differs from the retained request.');
      return object(journal.result);
    }catch(error){if((error as NodeJS.ErrnoException).code==='ENOENT')return;throw error;}
  }
  async administration(operation:string,parameters:Record<string,unknown>) {
    const connection=join(this.root(),'connection.json');
    if(operation==='status') {
      try{if(object(JSON.parse(await readFile(connection,'utf8'))).enabled===false)
        return {connected:false,mode:this.c.profile.values.server?'external':'local',state:'disconnected'};}
      catch(error){if((error as NodeJS.ErrnoException).code!=='ENOENT')throw error;}
    }
    if(operation==='recover_credentials')return this.recoverCredentials(parameters);
    if(operation==='connect'){await mkdir(this.root(),{recursive:true,mode:0o700});await durable(connection,{enabled:true});}
    if(operation==='stop'){await this.stop();return {connected:false,mode:this.c.profile.values.server?'external':'local',state:'stopped'};}
    if(operation==='disconnect') {
      await this.stop();await mkdir(this.root(),{recursive:true,mode:0o700});await durable(connection,{enabled:false});
      return {connected:false,mode:this.c.profile.values.server?'external':'local'};
    }
    if(operation==='status'&&!this.c.profile.values.server) {
      let local:LocalServer;try{local=JSON.parse(await readFile(join(this.root(),'local.json'),'utf8'));}
      catch(error){if((error as NodeJS.ErrnoException).code==='ENOENT')return {connected:false,mode:'local',state:'not_started'};throw error;}
      if(!local.pid||!live(local.pid))return {connected:false,mode:'local',repository:local.repository,credentials:credentialSummary(await ownedServerCredentials(this.directory,this.c.secrets))};
      await this.identity(local);await this.authority(local);return {connected:true,mode:'local',repository:local.repository};
    }
    const binding=await this.ensure();
    if(operation==='connect'||operation==='status')return {connected:true,mode:binding.mode,repository:binding.repository};
    if(operation==='set_permissions'&&parameters.repository===binding.repository&&
      (parameters.user===binding.readerUser&&parameters.access!==0||parameters.user===binding.publisherUser&&![1,2].includes(Number(parameters.access))))
      fail('authorization','Canonical reader/publisher authority cannot be changed by repository administration.');
    const root=join(this.root(),'administration',randomUUID());await mkdir(root,{recursive:true,mode:0o700});
    const request=join(root,'request.json');await durable(request,{operation,...parameters,protected_repository:binding.repository});
    return this.run('administration','InsightServerAdministration',[request],await this.credentials(binding,'publisher'));
  }
  async programStatus(binding:ServerBinding,path:string) {
    return this.run('program-status','InsightRepositoryProbe',[binding.repository,path,'reader'],await this.credentials(binding,'reader'));
  }
  async initialRecovery(binding:ServerBinding,root:string,fingerprint:string,receipt=''){
    return this.run('initial-recovery','db.InsightInitialRecovery',[root,fingerprint,receipt],await this.credentials(binding,'reader'));
  }
  async initialImport(root:string){
    const timeoutMilliseconds=ghidraBudget(this.c.profile.values,'import');
    const report=async()=>{try{const p=object(JSON.parse(await readFile(join(/^runtime-[a-f0-9]{64}$/.test(basename(root))?dirname(root):root,'progress.json'),'utf8')));
      const elapsed=Math.round((Date.now()-Date.parse(String(p.startedAt)))/1000);
      this.c.progress(`Ghidra ${String(p.phase)}: ${elapsed}s${typeof p.total==='number'?`; task ${String(p.completed)}/${p.total}`:''}${p.message?`; ${String(p.message).replace(/[\r\n\x00-\x1f]/g,' ')}`:''}`);
    }catch{/* Progress observation never changes the native operation's outcome. */}};
    const timer=setInterval(()=>{void report();},5000);timer.unref();
    try{return await this.run('initial-import','InsightInitialImport',[root],{},undefined,[0],timeoutMilliseconds);}
    catch(error){if(error instanceof CliError)throw new CliError(error.message+' Initial import remains unproved. Increase profile initialImportSeconds and continue the original scope; incomplete private analysis restarts from the retained input.',
      {code:error.code,result:{phase:'initial-import',timeoutMilliseconds,budgetSetting:'initialImportSeconds',outcome:'unknown',diagnostics:error.result}});throw error;}
    finally{clearInterval(timer);}
  }
  async initialPublication(binding:ServerBinding,root:string,operation:'stage'|'verify-stage'|'promote'|'verify'='stage'){
    this.c.progress('Ghidra initial publication: '+operation);
    return this.run('initial-publication','db.InsightInitialPublication',[root,operation],await this.credentials(binding,operation.startsWith('verify')?'reader':'publisher'));
  }
  async recoverPublication(binding:ServerBinding,path:string,snapshot:string,expected:number,request:string,journal:string,sourceSha:string) {
    return this.run('recover-publication','db.InsightPublicationRecovery',[binding.repository,path,snapshot,String(expected),'insight merge '+request,journal,sourceSha],
      {...await this.credentials(binding,'reader'),INSIGHT_PUBLISHER_USER:binding.publisherUser,
        INSIGHT_PUBLISHER_PASSWORD:await this.c.secrets.require(binding.publisherSecret)});
  }
  /**
   * Repository roles of an owned local server are fixed at initialization and canonical ACL changes are refused,
   * so one verification per authenticated server process suffices. Every native operation re-checks its role.
   */
  private async authority(binding: ServerBinding) {
    const local=binding.mode==='local'&&Number.isSafeInteger((binding as LocalServer).pid)?binding as LocalServer:undefined;
    const receipt=join(this.root(),'authority.json');
    // The launch identity (supervisor record) distinguishes a restarted server even when its PID is reused.
    const proof=local?.toolProcessId?{schema:2,instance:local.instance,pid:local.pid,toolProcessId:local.toolProcessId,repository:local.repository,readerUser:local.readerUser,publisherUser:local.publisherUser}:undefined;
    if(proof)try{if(stable(JSON.parse(await readFile(receipt,'utf8')))===stable(proof))return;}catch{/* Absent or unreadable proof only means verification runs. */}
    await timed('server.authority','verify',()=>this.verifyAuthority(binding));
    if(proof)await durable(receipt,proof);
  }
  private async verifyAuthority(binding: ServerBinding) {
    for (const role of ['reader','publisher'] as const) {
      const result = await this.run('verify-' + role, 'InsightServerProbe', [binding.repository,role], await this.credentials(binding,role));
      if (result.repository !== binding.repository || result.role !== role || (role === 'reader' ? result.permission !== 0 : ![1,2].includes(Number(result.permission))))
        fail('authorization', 'Actual repository permissions do not match the selected server profile.');
    }
  }
  async ensure(): Promise<ServerBinding> {
    try{if(object(JSON.parse(await readFile(join(this.root(),'connection.json'),'utf8'))).enabled===false)
      fail('blocked','Configured server is disconnected; use ghidra server connect before shared operations.');}
    catch(error){if((error as NodeJS.ErrnoException).code!=='ENOENT')throw error;}
    if (!this.state.initializing) this.state.initializing = this.initialize().catch(error => { this.state.initializing = undefined; throw error; });
    const binding=await this.state.initializing;
    if(binding.mode==='local') {
      const local=binding as LocalServer;
      if(local.pid&&!live(local.pid)){this.state.initializing=undefined;return this.ensure();}
      await this.identity(local);
    }
    return binding;
  }
  private async initialize(): Promise<ServerBinding> {
    const root = this.root(); await mkdir(root, {recursive:true,mode:0o700});
    const values = this.c.profile.values;
    const mode = values.server ? 'external' : 'local';
    const effective = mode === 'external' ? {mode,origin:text(values.server),repository:text(values.repository),
      readerUser:text(values.readerUser),publisherUser:text(values.publisherUser)} : {mode};
    if (mode === 'external' && (!/^ghidra:\/\/[^/?#@]+$/.test(text(values.server)) || /[\\/]/.test(text(values.repository)) ||
        text(values.repository).startsWith('.') || values.readerUser === values.publisherUser))
      fail('configuration', 'External server requires an origin, repository and distinct reader/publisher accounts.');
    const configuration = digest(effective), configured = join(root,'configuration.json');
    try {
      if (object(JSON.parse(await readFile(configured,'utf8'))).hash !== configuration)
        fail('binding', 'Server profile changed while its durable workspace remains; restore the original binding.');
    } catch (error) { if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error; await durable(configured,{hash:configuration}); }
    if (mode === 'external') {
      const origin = text(values.server), repository = text(values.repository), readerUser = text(values.readerUser), publisherUser = text(values.publisherUser);
      if (!/^ghidra:\/\/[^/?#@]+$/.test(origin) || new URL(origin).protocol !== 'ghidra:' || /[\\/]/.test(repository) || repository.startsWith('.') || readerUser === publisherUser)
        fail('configuration', 'External server requires an origin, repository and distinct reader/publisher accounts.');
      const binding: ServerBinding = {mode,origin,repository,readerUser,publisherUser,readerSecret:'readerPassword',publisherSecret:'publisherPassword'};
      await this.authority(binding); return binding;
    }
    const saved = join(root,'local.json'), data = join(root,'data');
    let local: LocalServer;
    try { local = JSON.parse(await readFile(saved,'utf8')); }
    catch (error) {
      if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error;
      await mkdir(data,{recursive:true,mode:0o700});
      if ((await readdir(data)).length) fail('binding', 'Unidentified server storage exists; it cannot be adopted.');
      const instance = 'server_' + randomUUID(), base = await ports(4);
      local = {mode:'local',instance,port:base,identityPort:base+3,origin:`ghidra://127.0.0.1:${base}`,
        repository:'insight_' + randomUUID().replaceAll('-',''),readerUser:'reader',publisherUser:'publisher',
        readerSecret:instance + '-readerPassword',publisherSecret:instance + '-publisherPassword',
        keySecret:instance + '-keystorePassword',tokenSecret:instance + '-identityToken',phase:'seeded'};
      await durable(saved,local);
    }
    if (local.mode !== 'local' || !/^server_[a-f0-9-]{36}$/.test(local.instance) || local.origin !== `ghidra://127.0.0.1:${local.port}` ||
        local.identityPort !== local.port+3 || !local.repository.startsWith('insight_') || local.readerUser !== 'reader' || local.publisherUser !== 'publisher')
      fail('binding','Owned local server receipt is inconsistent.');
    for (const key of [local.readerSecret,local.publisherSecret,local.keySecret,local.tokenSecret]) {
      if (!key.startsWith(local.instance + '-')) fail('binding','Owned local server secret reference is inconsistent.');
      if (!await this.c.secrets.get(key)) {
        if (local.phase !== 'seeded') throw new CliError('Owned local server credentials are missing; retain its storage and restore its credential store, or reset them with ghidra server recover-credentials.',
          {code:'coordinator.credentials',next:[['ghidra','server','recover-credentials','--dry-run']]});
        await this.c.secrets.set(key,randomBytes(32).toString('hex'));
      }
    }
    if (local.pid && live(local.pid))await retireReusedServer(this.directory,this.c.appArguments.AppDataDirectory,local);
    if (local.pid && live(local.pid)) {
      await this.identity(local); await this.authority(local); return local;
    }
    // A prior owner may have died after spawn and before recording its PID.
    if (!local.pid && await this.identity(local).then(() => true, () => false)) {
      const identity = await this.identity(local); local.pid = Number(identity.pid); local.phase = 'running';
      await durable(saved,local); await this.authority(local); return local;
    }
    const initialized = await this.run('initialize','ghidra.server.InsightServerInit',[data,local.repository,local.publisherUser,local.readerUser],{
      INSIGHT_PUBLISHER_PASSWORD:await this.c.secrets.require(local.publisherSecret),INSIGHT_READER_PASSWORD:await this.c.secrets.require(local.readerSecret)});
    if (initialized.state !== 'ready' || initialized.repository !== local.repository || initialized.readerReadOnly !== true || initialized.publisherAdmin !== true)
      fail('authorization','Owned local server initialization did not establish its permission boundary.');
    local.phase = 'initialized'; delete local.pid; await durable(saved,local);
    const keystore = join(root,'owned-cert.p12');
    try { await stat(keystore); }
    catch (error) {
      if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error;
      // keytool gets the random password through its documented environment input, never argv.
      await this.run('certificate','InsightKeytool',[keystore],{INSIGHT_KEYSTORE_PASSWORD:await this.c.secrets.require(local.keySecret)});
      await chmod(keystore,0o600);
    }
    const classes = await nativeHelpers(this.directory,this.inputs,this.c);
    const processRoot = join(root,'processes',randomUUID()); await mkdir(processRoot,{recursive:true,mode:0o700});
    const log = await open(join(processRoot,'runtime.log'),'a',0o600);
    const child = await launchProcess(this.c.appArguments.AppDataDirectory,{tool:'ghidra',role:'server',installation:this.inputs.fingerprint,metadata:{serverDirectory:this.directory}},this.inputs.java,['-Djava.awt.headless=true','-Dghidra.home='+this.inputs.ghidraHome,
      ...nativeJvmDirectories(processRoot),'-cp',classes+delimiter+(this.inputs.serverClasspath??this.inputs.classpath),
      'InsightServerMain',data,String(local.port),String(local.identityPort),local.instance,keystore],
      {cwd:processRoot,detached:true,windowsHide:true,env:{PATH:this.c.environment.PATH??process.env.PATH,HOME:processRoot,TMPDIR:processRoot,
        INSIGHT_KEYSTORE_PASSWORD:await this.c.secrets.require(local.keySecret),INSIGHT_SERVER_TOKEN:await this.c.secrets.require(local.tokenSecret)},stdio:['ignore',log.fd,log.fd]},{signal:this.c.signal});
    child.on('error',()=>{}); child.unref(); await log.close();
    if (!child.pid) fail('launch','Owned local Ghidra server could not be started.');
    this.state.child = child; local.toolProcessId=child.toolProcessId; local.pid = child.pid; local.phase = 'running'; await durable(saved,local);
    try {
      const deadline = Date.now()+60000;
      while (Date.now()<deadline && child.exitCode===null && child.signalCode===null && !this.c.signal.aborted) {
        try { await this.identity(local); await this.authority(local); return local; }
        catch { await delay(100); }
      }
      fail('launch','Owned local Ghidra server did not become ready; its storage and diagnostic stage are retained.');
    } catch (error) {
      // Only this newly-created child handle can be cleaned without a ready identity probe.
      if (child.exitCode===null && child.signalCode===null) child.kill('SIGTERM');
      for(let i=0;i<100 && child.exitCode===null && child.signalCode===null;i++) await delay(50);
      throw error;
    }
  }
  /**
   * Restore access to a stopped owned server whose referenced secrets are lost: reset the reader/publisher passwords
   * (svrAdmin -reset equivalent under the server lock), re-issue the owned certificate/keystore, rotate the identity
   * token and store all four new secrets. The repository, its users and permissions, checkouts and research data stay
   * untouched. The Ghidra user file and the previous certificate are retained beside a secret-free journal, and any
   * failure restores them and the previous secret-store contents.
   */
  async recoverCredentials(parameters:Record<string,unknown>):Promise<Record<string,unknown>>{
    if(this.c.profile.values.server)fail('authorization','External server credentials belong to its operator; store them with auth login.');
    const root=this.root(),saved=join(root,'local.json'),data=join(root,'data'),keystore=join(root,'owned-cert.p12');
    let local:LocalServer;
    try{local=JSON.parse(await readFile(saved,'utf8')) as LocalServer;}
    catch(error){if((error as NodeJS.ErrnoException).code==='ENOENT')fail('missing','This profile has no owned local server to recover.');throw error;}
    if(local.mode!=='local'||!/^server_[a-f0-9-]{36}$/.test(local.instance)||local.origin!==`ghidra://127.0.0.1:${local.port}`||local.identityPort!==local.port+3||
      !local.repository.startsWith('insight_')||local.readerUser!=='reader'||local.publisherUser!=='publisher'||
      ownedServerSecretFields.some(field=>typeof local[field]!=='string'||!local[field].startsWith(local.instance+'-')))
      fail('binding','Owned local server receipt is inconsistent; recovery was refused.');
    if(local.phase==='seeded')fail('state','The owned server was never initialized; its next start creates fresh credentials.');
    const report=await ownedServerCredentials(this.directory,this.c.secrets);
    if(report.state==='unavailable')fail('secrets','The profile credential store cannot be read; nothing was changed.');
    // A dry run only observes; a recovery first retires a receipt whose PID provably belongs to another process.
    const running=Boolean(local.pid&&live(local.pid)&&(parameters.dry_run===true||!await retireReusedServer(this.directory,this.c.appArguments.AppDataDirectory,local)));
    const plan={instance:local.instance,repository:local.repository,missing:report.missing??[],resolved:report.resolved??[],serverRunning:running,
      actions:['reset reader and publisher passwords','re-issue owned certificate and keystore','rotate identity token','store four new secrets'],
      untouched:['repository data','users and permissions','checkouts','research workspace and audit']};
    if(parameters.dry_run===true)return {state:'plan',...plan,...(plan.missing.length?{next:['ghidra','server','recover-credentials','--instance',local.instance]}:{})};
    if(parameters.instance!==local.instance)fail('confirmation','Confirm the exact server instance with --instance; inspect it with --dry-run first.');
    if(!plan.missing.length)fail('state','Every owned server credential resolves; nothing needs recovery.');
    if(running)fail('busy','The owned server process is still alive. Stop it before recovering credentials.');
    const users=join(data,'users');
    try{if(!(await stat(users)).isFile())fail('binding','Owned server user file is not a regular file; recovery was refused.');}
    catch(error){if((error as NodeJS.ErrnoException).code==='ENOENT')fail('binding','Owned server has no user file; recovery was refused.');throw error;}
    const id=randomUUID(),journalRoot=join(root,'recoveries',id);await mkdir(journalRoot,{recursive:true,mode:0o700});
    const journal=join(journalRoot,'recovery.json'),started=new Date().toISOString();
    const record=(state:string,extra:Record<string,unknown>={})=>durable(journal,{schema:1,id,instance:local.instance,repository:local.repository,state,startedAt:started,at:new Date().toISOString(),missing:plan.missing,...extra});
    await record('started');
    // Retained before any change; the restore path copies it back over a partially reset user file.
    const usersBefore=join(journalRoot,'users.before');await copyFile(users,usersBefore,fsConstants.COPYFILE_EXCL);
    const names:Record<OwnedServerSecretField,string>={readerSecret:local.readerSecret,publisherSecret:local.publisherSecret,keySecret:local.keySecret,tokenSecret:local.tokenSecret};
    const previous=new Map<string,string|undefined>();for(const name of Object.values(names))previous.set(name,await this.c.secrets.get(name));
    const fresh:Record<OwnedServerSecretField,string>={readerSecret:randomBytes(32).toString('hex'),publisherSecret:randomBytes(32).toString('hex'),
      keySecret:randomBytes(32).toString('hex'),tokenSecret:randomBytes(32).toString('hex')};
    const staged=join(root,'owned-cert.p12.recover-'+id),certificateBefore=join(journalRoot,'owned-cert.p12.before');
    let usersReset=false,secretsWritten=false,certificateMoved=false;
    try{
      await this.run('certificate','InsightKeytool',[staged],{INSIGHT_KEYSTORE_PASSWORD:fresh.keySecret});await chmod(staged,0o600);
      // A running server holds the lock: the helper refuses before reading or changing the user file.
      usersReset=true;
      const reset=await this.run('recover-credentials','ghidra.server.InsightServerRecover',[data,local.repository,local.publisherUser,local.readerUser],
        {INSIGHT_PUBLISHER_PASSWORD:fresh.publisherSecret,INSIGHT_READER_PASSWORD:fresh.readerSecret},undefined,[0,3]);
      if(reset.state==='busy'){usersReset=false;fail('busy','The owned server is running; it holds its lock. Stop it before recovering credentials.');}
      if(reset.state!=='reset'||reset.repository!==local.repository)fail('authorization','Owned server password reset did not establish its permission boundary.');
      await record('users_reset');
      secretsWritten=true;
      for(const field of ownedServerSecretFields){
        await this.c.secrets.set(names[field],fresh[field]);
        if(await this.c.secrets.get(names[field])!==fresh[field])fail('secrets','A recovered credential did not read back from the profile store.');
      }
      await record('secrets_written');
      try{await rename(keystore,certificateBefore);certificateMoved=true;}catch(error){if((error as NodeJS.ErrnoException).code!=='ENOENT')throw error;}
      await rename(staged,keystore);
      delete local.pid;delete local.toolProcessId;local.phase='stopped';await durable(saved,local);await forgetAuthority(this.directory);
      const verified=await ownedServerCredentials(this.directory,this.c.secrets);
      if(verified.state!=='resolved')fail('secrets','Recovered credentials do not resolve from the profile store.');
      await record('completed',{retained:{users:'users.before',...(certificateMoved?{certificate:'owned-cert.p12.before'}:{})}});
    }catch(error){
      const restore:string[]=[];
      if(certificateMoved){try{await rm(keystore,{force:true});await rename(certificateBefore,keystore);}catch{restore.push('certificate');}}
      await rm(staged,{force:true}).catch(()=>{restore.push('staged certificate');});
      if(usersReset){try{await copyFile(usersBefore,users);}catch{restore.push('users');}}
      if(secretsWritten)for(const [name,value] of previous){
        try{if(value===undefined)await this.c.secrets.delete(name);else await this.c.secrets.set(name,value);}catch{restore.push('secret');}
      }
      await record(restore.length?'restore_incomplete':'rolled_back',{failure:error instanceof CliError?error.code:'error',...(restore.length?{unrestored:restore}:{})}).catch(()=>{});
      if(restore.length)throw new CliError('Credential recovery failed and could not restore everything; the retained user file and certificate are kept beside its journal.',
        {code:'coordinator.recovery',cause:error,result:{journal:journalRoot,unrestored:restore}});
      throw error;
    }
    return {state:'recovered',instance:local.instance,repository:local.repository,reset:[local.readerUser,local.publisherUser],certificate:'reissued',identityToken:'rotated',
      secrets:ownedServerSecretFields.length,missingBefore:plan.missing,journal:journalRoot,untouched:plan.untouched,next:['ghidra','server','start']};
  }
  private identity(local:LocalServer){return serverIdentity(local,this.c);}
  async stop(){await stopLocalServer(this.directory,this.c);this.state.child=undefined;this.state.initializing=undefined;await forgetAuthority(this.directory);}
}

export async function serverIdentity(local:LocalServer,c:CommandContext):Promise<Record<string,unknown>>{
    const token = await c.secrets.require(local.tokenSecret);
    const response = await c.fetch(`http://127.0.0.1:${local.identityPort}/identity`,{redirect:'error',
      signal:AbortSignal.timeout(1000),headers:{Authorization:'Bearer '+token}});
    if (!response.ok || Number(response.headers.get('content-length')) > 4096) fail('binding','Owned server identity was not verified.');
    const reader = response.body?.getReader(); if (!reader) fail('binding','Owned server identity has no body.');
    const chunks: Uint8Array[] = []; let size = 0;
    try {
      for (;;) {
        const next = await reader.read(); if (next.done) break;
        size += next.value.byteLength; if (size > 4096) fail('binding','Owned server identity exceeded its bound.');
        chunks.push(next.value);
      }
    } finally { await reader.cancel().catch(()=>{}); }
    const value = Buffer.concat(chunks).toString('utf8');
    const result = object(JSON.parse(value));
    if (result.instance !== local.instance || result.port !== local.port || !Number.isSafeInteger(result.pid) || Number(result.pid)<1 ||
        local.pid !== undefined && result.pid !== local.pid) fail('binding','Server endpoint no longer belongs to the recorded owned process.');
    return result;
  }

/** Stop only the authenticated owned server recorded below this workspace/probe root. */
export async function stopLocalServer(directory:string,c:CommandContext){
    let local: LocalServer;
    try { local = JSON.parse(await readFile(join(directory,'server','local.json'),'utf8')); }
    catch (error) { if ((error as NodeJS.ErrnoException).code === 'ENOENT') return; throw error; }
    if (!local.pid) return;
    if (live(local.pid)) {
      await serverIdentity(local,c);
      if(local.toolProcessId)await terminateProcess(c.appArguments.AppDataDirectory,local.toolProcessId,false,async r=>Number((await serverIdentity(local,c)).pid)===r.pid);
      else process.kill(local.pid,'SIGTERM');
      for(let i=0;i<100 && live(local.pid);i++) await delay(50);
      if(live(local.pid)) fail('busy','Owned server did not stop; its receipt is retained.');
    }
    local.phase='stopped'; delete local.pid; await durable(join(directory,'server','local.json'),local);
  }
