// HubClient over HTTP and connectHub (docs/HUB.md, On-demand start and Upgrade).
import {runtimeIdentity} from '../runtime-identity.js';
import {spawn} from 'node:child_process';
import {randomUUID} from 'node:crypto';
import {closeSync,createReadStream,createWriteStream,mkdirSync,openSync} from 'node:fs';
import {mkdir,rename,rm} from 'node:fs/promises';
import {dirname,join} from 'node:path';
import {Readable} from 'node:stream';
import {pipeline} from 'node:stream/promises';
import type {CommandContext} from '@eyeauras/cli-factory';
import {HUB_API_VERSION,clientUserName,defaultHubDataRoot,type HubSettings} from '../core/layout.js';
import {packageVersion} from '../package-version.js';
import {storageDefault,validateStorageDefault} from '../analysis-default.js';
import {analysisDirectory} from '../analysis-storage.js';
import {runtimeSelection} from '../runtime-selection.js';
import type {GhidraEndpoint,HubClient,HubErrorCode,HubObject,HubObjectPage,HubProject,HubStatus,HubProjectChange,HubTarget,HubTargetChange} from './contract.js';
import {autostartName,hubCommandLine,platformAutostart,type Autostart} from './autostart.js';
import type {HubRuntime} from './ghidra.js';
import {hubError,hubUrl,objectKey,readHubSettings} from './settings.js';
import {send,type HttpReply} from '../http.js';

const codes=['hub.unavailable','hub.refused','hub.incompatible','hub.not_found','hub.invalid','hub.runtime_mismatch','hub.runtime_missing','hub.frozen','hub.moved'];

/** A value, or a function that computes it when it is first needed. */
export type Lazy<T>=T|(()=>T);
const resolveLazy=<T>(value:Lazy<T>):T=>typeof value==='function'?(value as ()=>T)():value;
/**
 * `hub.unavailable` for a request that never reached the hub (nothing listens: a local hub that idled out). Such a
 * request may be sent again after reconnecting, whatever it does.
 */
export function unreachableError(url:string,error:unknown){
  // A socket error carries its code itself; a fetch error (and an abort) carries it as its cause.
  const cause=((error as Error).cause??error) as Error&{code?:string},failure=hubError('hub.unavailable',`Hub at ${url} is unavailable: ${cause.message}`);
  if(cause?.code==='ECONNREFUSED')Object.defineProperty(failure,'notReached',{value:true});
  return failure;
}
/** True for an error of a request that did not reach the hub (see unreachableError). */
export const notReached=(error:unknown)=>(error as {notReached?:unknown})?.notReached===true;

export class HttpHubClient implements HubClient {
  connectedStatus?:HubStatus;
  private runtimeValue?:{value:HubRuntime|undefined};
  /** `runtime` is offered to a hub without one; a function is called only when it is needed. */
  constructor(readonly url:string,private readonly runtimeSource?:Lazy<HubRuntime|undefined>,readonly client=clientUserName()){}
  get runtime():HubRuntime|undefined{return (this.runtimeValue??={value:resolveLazy(this.runtimeSource)}).value;}
  /**
   * One request with no time limit (#191): a hub operation (an import, a transfer, a gc) takes as long as it takes. Only
   * the status probe is bounded, because it tells whether a hub answers at all.
   */
  private async request(method:string,path:string,init:{body?:unknown;raw?:Readable;missing?:boolean;probe?:boolean}={}):Promise<HttpReply>{
    let response:HttpReply;
    try{
      const sending=send(this.url+path,{method,headers:{'x-insight-client':this.client,...(init.body!==undefined?{'content-type':'application/json'}:{}),...(init.raw?{'content-type':'application/octet-stream'}:{})},
        body:init.raw??(init.body===undefined?undefined:JSON.stringify(init.body))});
      response=init.probe?await Promise.race([sending,new Promise<never>((_,reject)=>setTimeout(()=>reject(new Error('no answer within 30 seconds')),30_000).unref())]):await sending;
    }catch(error){throw unreachableError(this.url,error);}
    if(response.ok||init.missing&&response.status===404)return response;
    let code:string='hub.unavailable',message=`Hub ${method} ${path} failed with HTTP ${response.status}.`;
    try{const e=(await response.json() as {error?:{code?:string;message?:string}}).error;if(e?.code&&codes.includes(e.code))code=e.code;if(e?.message)message=e.message;}catch{}
    throw hubError(code as HubErrorCode,message);
  }
  private async json<T>(method:string,path:string,body?:unknown):Promise<T>{return await (await this.request(method,path,{body})).json() as T;}
  async status(){return await (await this.request('GET','/status',{probe:true})).json() as HubStatus;}
  ensureGhidra(runtimeFingerprint:string,offer?:{java:string;ghidraHome:string}){
    // A local hub without this runtime may adopt it; the paths are offered only when they belong to that fingerprint.
    const own=offer??(this.runtime?.fingerprint===runtimeFingerprint?this.runtime:undefined);
    return this.json<GhidraEndpoint>('POST','/ghidra/ensure',{runtimeFingerprint,...(own?{java:own.java,ghidraHome:own.ghidraHome}:{})});
  }
  projects(){return this.json<HubProject[]>('GET','/projects');}
  /**
   * The project, created when absent. A new project needs Ghidra Server for its repository: a local hub without a
   * runtime adopts this client's one first; without a runtime on either side the error says to install one.
   */
  async project(name:string){
    try{return await this.json<HubProject>('POST','/projects',{name});}
    catch(error){
      const code=(error as {code?:string}).code;
      // Creating a project fails on the runtime only when the hub has none (an older hub of this API calls that a mismatch).
      if(code!=='hub.runtime_missing'&&code!=='hub.runtime_mismatch')throw error;
      const runtime=this.runtime;
      if(!runtime){
        throw hubError('hub.runtime_missing',`Hub project ${name} does not exist yet, and creating it needs Ghidra Server. The hub has no Ghidra runtime and this profile has none installed: run \`insight-cli ghidra install\`, then retry.`);
      }
      await this.ensureGhidra(runtime.fingerprint);return this.json<HubProject>('POST','/projects',{name});
    }
  }
  /** The project when it exists; never creates it, so it needs no Ghidra Server. */
  async existingProject(name:string):Promise<HubProject|undefined>{return (await this.projects()).find(p=>p.name===name);}
  targets(projectId:string){return this.json<HubTarget[]>('GET',`/projects/${encodeURIComponent(projectId)}/targets`);}
  target(projectId:string,targetId:string){return this.json<HubTarget>('GET',`/projects/${encodeURIComponent(projectId)}/targets/${encodeURIComponent(targetId)}`);}
  registerTarget(projectId:string,input:{sha256:string;name:string;size?:number}){
    return this.json<{target:HubTarget;created:boolean;alsoIn?:string[]}>('POST',`/projects/${encodeURIComponent(projectId)}/targets`,{...input,createdBy:this.client});
  }
  updateProject(projectId:string,change:HubProjectChange){return this.json<HubProject>('PATCH',`/projects/${encodeURIComponent(projectId)}`,change);}
  updateTarget(projectId:string,targetId:string,change:HubTargetChange){
    return this.json<HubTarget>('PATCH',`/projects/${encodeURIComponent(projectId)}/targets/${encodeURIComponent(targetId)}`,change);
  }
  async hasBlob(sha256:string){const response=await this.request('HEAD','/blobs/'+sha256,{missing:true});response.body.resume();return response.status===200;}
  async shutdown(){await this.json('POST','/shutdown');}
  /** Hub administration (admin.ts): export, import, state, purge, remove-target, checkouts, release, gc. */
  admin<T=Record<string,unknown>>(operation:string,body:Record<string,unknown>){return this.json<T>('POST','/admin/'+operation,body);}
  async putBlob(sha256:string,file:string){
    if(await this.hasBlob(sha256))return false;
    await (await this.request('PUT','/blobs/'+sha256,{raw:createReadStream(file)})).text();
    return true;
  }
  async getBlob(sha256:string,destination:string){await this.download('/blobs/'+sha256,destination);}
  /** S3 subset (#189): bucket = project id. */
  /** A URL resolves . and .. segments before the hub sees them, so the key is checked here, where it is still whole. */
  private s3Path(projectId:string,key?:string){return '/s3/'+encodeURIComponent(projectId)+(key===undefined?'':'/'+objectKey(key).split('/').map(encodeURIComponent).join('/'));}
  /** The object's content sha256 (its ETag) and size, or undefined when the key is absent. */
  async headObject(projectId:string,key:string):Promise<{sha256:string;size:number}|undefined>{
    const response=await this.request('HEAD',this.s3Path(projectId,key),{missing:true});
    response.body.resume();
    return response.status===404?undefined:{sha256:String(response.header('etag')).replace(/"/g,''),size:Number(response.header('content-length'))};
  }
  /** Streams a file to the key; when the key already holds the same content nothing is sent (`unchanged`). */
  async putObject(projectId:string,key:string,file:string,sha256:string):Promise<HubObject&{state:'uploaded'|'unchanged'}>{
    const present=await this.headObject(projectId,key);
    if(present?.sha256===sha256)return {key,sha256,size:present.size,lastModified:'',modifiedBy:'',state:'unchanged'};
    const response=await this.request('PUT',this.s3Path(projectId,key),{raw:createReadStream(file)});
    return {...await response.json() as HubObject,state:'uploaded'};
  }
  async getObject(projectId:string,key:string,destination:string){await this.download(this.s3Path(projectId,key),destination);}
  async deleteObject(projectId:string,key:string){await (await this.request('DELETE',this.s3Path(projectId,key))).text();}
  listObjects(projectId:string,prefix:string,token?:string){
    const query=new URLSearchParams({'list-type':'2',prefix,...(token?{'continuation-token':token}:{})});
    return this.json<HubObjectPage>('GET',this.s3Path(projectId)+'?'+query);
  }
  /** Every object under `prefix`, all pages. */
  async allObjects(projectId:string,prefix:string):Promise<HubObject[]>{
    const all:HubObject[]=[];let token:string|undefined;
    do{const page=await this.listObjects(projectId,prefix,token);all.push(...page.Contents);token=page.NextContinuationToken;}while(token);
    return all;
  }
  private async download(path:string,destination:string){
    const response=await this.request('GET',path);
    await mkdir(dirname(destination),{recursive:true});
    const temporary=destination+'.download-'+randomUUID();
    try{
      await pipeline(response.body,createWriteStream(temporary,{flags:'wx'}));
      await rename(temporary,destination);
    }finally{await rm(temporary,{force:true});}
  }
}

/** Runtime of the calling profile, passed to a hub it starts (absent when Ghidra is not installed). */
export function profileRuntime(c:CommandContext):HubRuntime|undefined{
  try{const s=runtimeSelection(c.appArguments.AppDataDirectory,analysisDirectory(c));
    return s&&!s.uninstalledAt?{java:s.java,ghidraHome:s.ghidraHome,fingerprint:runtimeIdentity(s.ghidraHome)}:undefined;}catch{return;}
}
/** The configured hub data root, else the default below the installation storage base. A broken storage default is an error, never a different, empty hub. */
export function hubDataRoot(c:Pick<CommandContext,'appArguments'>,settings:HubSettings):string{
  if(settings.dataRoot)return settings.dataRoot;
  const binding=storageDefault(c as CommandContext);
  if(binding)validateStorageDefault(c as CommandContext,binding);
  return defaultHubDataRoot(c.appArguments.RoamingAppDataDirectory,binding?.base,c.appArguments.AppName);
}
/** Log of a hub started detached or by the OS (stdout/stderr and the hub's own log lines). */
export const hubLogPath=(dataRoot:string)=>join(dataRoot,'hub.log');

/** -1, 0 or 1 by semantic version precedence; undefined when either is not `major.minor.patch[-pre]`. */
export function compareVersions(a:string,b:string):number|undefined{
  const parse=(v:string)=>/^v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+.*)?$/.exec(v.trim());
  const x=parse(a),y=parse(b);if(!x||!y)return;
  for(let i=1;i<=3;i++){const d=Number(x[i])-Number(y[i]);if(d)return Math.sign(d);}
  if(!x[4]||!y[4])return x[4]?-1:y[4]?1:0;
  const p=x[4].split('.'),q=y[4].split('.');
  for(let i=0;i<Math.max(p.length,q.length);i++){
    if(p[i]===undefined)return -1;if(q[i]===undefined)return 1;
    const m=/^\d+$/.test(p[i]!),n=/^\d+$/.test(q[i]!);
    if(m&&n){const d=Number(p[i])-Number(q[i]);if(d)return Math.sign(d);}
    else if(m!==n)return m?-1:1;
    else if(p[i]!==q[i])return p[i]!<q[i]!?-1:1;
  }
  return 0;
}
/** `hub run` arguments that pin a started hub to these settings and runtime. */
export function hubRunArguments(settings:HubSettings,dataRoot:string,runtime?:HubRuntime):string[]{
  return ['--data-root',dataRoot,'--listen',settings.listen,'--port',String(settings.port),...runtimeArguments(runtime)];
}
/** `hub run` flags of an initial runtime (used only by a hub that has none recorded). */
export const runtimeArguments=(runtime?:HubRuntime)=>runtime?['--java',runtime.java,'--ghidra-home',runtime.ghidraHome,'--fingerprint',runtime.fingerprint]:[];

const connectedClients=(s:HubStatus)=>s.ghidra.running?Number((s.ghidra as {clients?:unknown}).clients??1):0;
/**
 * A local hub is restarted for this CLI only when this CLI is newer (never back and forth between two installations)
 * and nothing uses it: no Ghidra clients and no other request in progress.
 */
export const restartForUpgrade=(s:HubStatus,version:string)=>compareVersions(version,s.version)===1&&connectedClients(s)===0&&
  Number((s as {activeRequests?:unknown}).activeRequests??0)===0;
const delay=(ms:number)=>new Promise(r=>setTimeout(r,ms));

export interface ConnectOptions {
  settings:HubSettings;
  /** Data root and runtime of a hub this call starts; a function is called only when a hub is started. */
  dataRoot:Lazy<string>;
  runtime?:Lazy<HubRuntime|undefined>;
  version?:string;
  autostart?:Autostart;
  /** Starts a detached `hub run` with these arguments and data root; replaced in tests. */
  spawnHub?:(args:string[],dataRoot:string)=>void;
  startTimeoutMs?:number;
}
/** Starts `hub run` detached in its data root; its stdout and stderr go to hub.log there. */
export function spawnDetachedHub(args:string[],dataRoot:string,requireExistingDatabase=false){
  const {executable,arguments:base}=hubCommandLine();
  if(!requireExistingDatabase)mkdirSync(dataRoot,{recursive:true});
  let log:number;
  try{log=openSync(hubLogPath(dataRoot),'a');}
  catch(error){
    if(requireExistingDatabase&&(error as NodeJS.ErrnoException).code==='ENOENT')
      throw hubError('hub.unavailable',`Hub data root ${dataRoot} is unavailable. Mount its original volume before starting the hub.`);
    throw error;
  }
  try{const child=spawn(executable,[...base,...args],{detached:true,cwd:dataRoot,stdio:['ignore',log,log],windowsHide:true});child.on('error',()=>{});child.unref();}
  finally{closeSync(log);}
}

async function waitFor(client:HttpHubClient,until:(s:HubStatus|undefined)=>boolean,timeoutMs:number){
  const deadline=Date.now()+timeoutMs;
  for(;;){const s=await client.status().catch(()=>undefined);if(until(s))return {status:s};if(Date.now()>deadline)return;await delay(250);}
}
const incompatible=(url:string,s:HubStatus,version:string)=>hubError('hub.incompatible',
  `Hub at ${url} runs ${s.version} (API ${s.apiVersion}); this CLI is ${version} (API ${HUB_API_VERSION}).`);

/** Connects per settings, starting a local hub when needed. Exported for tests; connectHub supplies the context. */
export async function connect(o:ConnectOptions):Promise<HttpHubClient>{
  const version=o.version??packageVersion,client=new HttpHubClient(hubUrl(o.settings),o.runtime);
  let status=await client.status().catch(()=>undefined);
  if(o.settings.hub==='remote'){
    if(!status)throw hubError('hub.unavailable',`Remote hub ${o.settings.remote} is unavailable.`);
    if(status.apiVersion!==HUB_API_VERSION)throw incompatible(client.url,status,version);
    client.connectedStatus=status;return client;
  }
  if(status&&restartForUpgrade(status,version)){
    // Restart a local hub of another version while nobody uses it; the new one runs this CLI.
    await client.shutdown();
    if(!await waitFor(client,s=>!s,30_000))throw hubError('hub.unavailable','The local hub of version '+status.version+' did not stop for the upgrade.');
    status=undefined;
  }
  if(!status){
    // Only starting a hub needs its data root and the runtime it gets.
    const dataRoot=resolveLazy(o.dataRoot),autostart=o.autostart??platformAutostart(autostartName());
    if((await autostart.probe().catch(()=>({installed:false}))).installed)await autostart.start();
    else (o.spawnHub??spawnDetachedHub)(hubRunArguments(o.settings,dataRoot,client.runtime),dataRoot,o.settings.requireExistingDatabase&&dataRoot===o.settings.dataRoot);
    status=(await waitFor(client,s=>!!s,o.startTimeoutMs??60_000))?.status;
    if(!status)throw hubError('hub.unavailable',`The local hub did not answer on ${client.url} after it was started; see ${hubLogPath(dataRoot)}.`);
  }
  if(status.apiVersion!==HUB_API_VERSION)throw incompatible(client.url,status,version);
  client.connectedStatus=status;return client;
}

/** Connects to the configured hub; the data root and the profile runtime are read only when a local hub is started. */
export async function connectHub(c:CommandContext):Promise<HubClient>{
  const settings=await readHubSettings(c.appArguments.RoamingAppDataDirectory);
  return connect({settings,dataRoot:()=>hubDataRoot(c,settings),runtime:()=>profileRuntime(c),autostart:platformAutostart(autostartName(c.appArguments.AppName))});
}
