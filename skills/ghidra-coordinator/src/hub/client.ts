// HubClient over HTTP and connectHub (docs/HUB.md, On-demand start and Upgrade).
import {spawn} from 'node:child_process';
import {createHash,randomUUID} from 'node:crypto';
import {createReadStream,createWriteStream} from 'node:fs';
import {mkdir,rename,rm} from 'node:fs/promises';
import {dirname} from 'node:path';
import {Readable} from 'node:stream';
import {pipeline} from 'node:stream/promises';
import type {CommandContext} from '@eyeauras/cli-factory';
import {HUB_API_VERSION,clientUserName,defaultHubDataRoot,type HubSettings} from '../core/layout.js';
import {packageVersion} from '../package-version.js';
import {storageDefault} from '../analysis-default.js';
import {analysisDirectory} from '../analysis-storage.js';
import {runtimeSelection} from '../runtime-selection.js';
import type {GhidraEndpoint,HubClient,HubErrorCode,HubProject,HubStatus,HubTarget} from './contract.js';
import {autostartName,hubCommandLine,platformAutostart,type Autostart} from './autostart.js';
import type {HubRuntime} from './ghidra.js';
import {hubError,hubUrl,readHubSettings} from './settings.js';

const codes=['hub.unavailable','hub.incompatible','hub.not_found','hub.invalid','hub.runtime_mismatch','hub.frozen','hub.moved'];

export class HttpHubClient implements HubClient {
  constructor(readonly url:string,readonly runtime?:HubRuntime,readonly client=clientUserName(),private readonly timeoutMs=30_000){}
  private async request(method:string,path:string,init:{body?:unknown;raw?:BodyInit;timeoutMs?:number;missing?:boolean}={}):Promise<Response>{
    let response:Response;
    try{
      response=await fetch(this.url+path,{method,headers:{'x-insight-client':this.client,...(init.body!==undefined?{'content-type':'application/json'}:{}),...(init.raw?{'content-type':'application/octet-stream'}:{})},
        body:init.raw??(init.body===undefined?undefined:JSON.stringify(init.body)),signal:AbortSignal.timeout(init.timeoutMs??this.timeoutMs),...(init.raw?{duplex:'half'}:{})} as RequestInit);
    }catch(error){throw hubError('hub.unavailable',`Hub at ${this.url} is unavailable: ${(error as Error).cause instanceof Error?((error as Error).cause as Error).message:(error as Error).message}`);}
    if(response.ok||init.missing&&response.status===404)return response;
    let code:string='hub.unavailable',message=`Hub ${method} ${path} failed with HTTP ${response.status}.`;
    try{const e=(await response.json() as {error?:{code?:string;message?:string}}).error;if(e?.code&&codes.includes(e.code))code=e.code;if(e?.message)message=e.message;}catch{}
    throw hubError(code as HubErrorCode,message);
  }
  private async json<T>(method:string,path:string,body?:unknown,timeoutMs?:number):Promise<T>{return await (await this.request(method,path,{body,timeoutMs})).json() as T;}
  status(){return this.json<HubStatus>('GET','/status',undefined,5000);}
  ensureGhidra(runtimeFingerprint:string){
    // A local hub without this runtime may adopt it; the paths are offered only when they belong to that fingerprint.
    const offer=this.runtime?.fingerprint===runtimeFingerprint?{java:this.runtime.java,ghidraHome:this.runtime.ghidraHome}:{};
    return this.json<GhidraEndpoint>('POST','/ghidra/ensure',{runtimeFingerprint,...offer},300_000);
  }
  projects(){return this.json<HubProject[]>('GET','/projects');}
  async project(name:string){
    try{return await this.json<HubProject>('POST','/projects',{name},300_000);}
    catch(error){
      // A new project needs Ghidra Server; a local hub without a runtime adopts this client's one first.
      if((error as {code?:string}).code!=='hub.runtime_mismatch'||!this.runtime)throw error;
      await this.ensureGhidra(this.runtime.fingerprint);return this.json<HubProject>('POST','/projects',{name},300_000);
    }
  }
  targets(projectId:string){return this.json<HubTarget[]>('GET',`/projects/${encodeURIComponent(projectId)}/targets`);}
  target(projectId:string,targetId:string){return this.json<HubTarget>('GET',`/projects/${encodeURIComponent(projectId)}/targets/${encodeURIComponent(targetId)}`);}
  registerTarget(projectId:string,input:{sha256:string;name:string;size:number}){
    return this.json<{target:HubTarget;created:boolean}>('POST',`/projects/${encodeURIComponent(projectId)}/targets`,{...input,createdBy:this.client});
  }
  async hasBlob(sha256:string){return (await this.request('HEAD','/blobs/'+sha256,{missing:true})).status===200;}
  async shutdown(){await this.json('POST','/shutdown');}
  /** Hub administration (admin.ts): export, import, state, purge, remove-target, checkouts, release, gc. */
  admin<T=Record<string,unknown>>(operation:string,body:Record<string,unknown>){return this.json<T>('POST','/admin/'+operation,body,6*3_600_000);}
  async putBlob(sha256:string,file:string){
    if(await this.hasBlob(sha256))return;
    await (await this.request('PUT','/blobs/'+sha256,{raw:Readable.toWeb(createReadStream(file)) as ReadableStream,timeoutMs:3_600_000})).arrayBuffer();
  }
  async getBlob(sha256:string,destination:string){
    const response=await this.request('GET','/blobs/'+sha256,{timeoutMs:3_600_000});
    await mkdir(dirname(destination),{recursive:true});
    const temporary=destination+'.download-'+randomUUID(),hash=createHash('sha256');
    try{
      const body=Readable.fromWeb(response.body as import('node:stream/web').ReadableStream);
      body.on('data',(chunk:Buffer)=>hash.update(chunk));
      await pipeline(body,createWriteStream(temporary,{flags:'wx'}));
      const actual=hash.digest('hex');
      if(actual!==sha256)throw hubError('hub.invalid',`Downloaded binary hashes to ${actual}, not ${sha256}.`);
      await rename(temporary,destination);
    }finally{await rm(temporary,{force:true});}
  }
}

/** Runtime of the calling profile, passed to a hub it starts (absent when Ghidra is not installed). */
export function profileRuntime(c:CommandContext):HubRuntime|undefined{
  try{const s=runtimeSelection(c.appArguments.AppDataDirectory,analysisDirectory(c));
    return s&&!s.uninstalledAt?{java:s.java,ghidraHome:s.ghidraHome,fingerprint:s.fingerprint}:undefined;}catch{return;}
}
export function hubDataRoot(c:Pick<CommandContext,'appArguments'>,settings:HubSettings):string{
  if(settings.dataRoot)return settings.dataRoot;
  let base:string|undefined;try{base=storageDefault(c as CommandContext)?.base;}catch{}
  return defaultHubDataRoot(c.appArguments.RoamingAppDataDirectory,base,c.appArguments.AppName);
}
/** `hub run` arguments that pin a started hub to these settings and runtime. */
export function hubRunArguments(settings:HubSettings,dataRoot:string,runtime?:HubRuntime):string[]{
  return ['--data-root',dataRoot,'--listen',settings.listen,'--port',String(settings.port),
    ...(runtime?['--java',runtime.java,'--ghidra-home',runtime.ghidraHome,'--fingerprint',runtime.fingerprint]:[])];
}

const connectedClients=(s:HubStatus)=>s.ghidra.running?Number((s.ghidra as {clients?:unknown}).clients??1):0;
const delay=(ms:number)=>new Promise(r=>setTimeout(r,ms));

export interface ConnectOptions {
  settings:HubSettings;
  dataRoot:string;
  runtime?:HubRuntime;
  version?:string;
  autostart?:Autostart;
  /** Starts a detached `hub run`; replaced in tests. */
  spawnHub?:(args:string[])=>void;
  startTimeoutMs?:number;
}
export function spawnDetachedHub(args:string[]){
  const {executable,arguments:base}=hubCommandLine();
  const child=spawn(executable,[...base,...args],{detached:true,stdio:'ignore',windowsHide:true});
  child.on('error',()=>{});child.unref();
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
    return client;
  }
  if(status&&status.version!==version&&connectedClients(status)===0){
    // Restart a local hub of another version while nobody uses it; the new one runs this CLI.
    await client.shutdown();
    if(!await waitFor(client,s=>!s,30_000))throw hubError('hub.unavailable','The local hub of version '+status.version+' did not stop for the upgrade.');
    status=undefined;
  }
  if(!status){
    const autostart=o.autostart??platformAutostart(autostartName());
    if((await autostart.probe().catch(()=>({installed:false}))).installed)await autostart.start();
    else (o.spawnHub??spawnDetachedHub)(hubRunArguments(o.settings,o.dataRoot,o.runtime));
    status=(await waitFor(client,s=>!!s,o.startTimeoutMs??60_000))?.status;
    if(!status)throw hubError('hub.unavailable',`The local hub did not answer on ${client.url} after it was started.`);
  }
  if(status.apiVersion!==HUB_API_VERSION)throw incompatible(client.url,status,version);
  return client;
}

export async function connectHub(c:CommandContext):Promise<HubClient>{
  const settings=await readHubSettings(c.appArguments.RoamingAppDataDirectory);
  return connect({settings,dataRoot:hubDataRoot(c,settings),runtime:profileRuntime(c),autostart:platformAutostart(autostartName(c.appArguments.AppName))});
}
