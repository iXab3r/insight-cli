// Client of the hub ledger (`/ledger/<hub project>/<operation>`). Files travel as content-addressed hub blobs.
import {CliError,type CommandContext} from '@eyeauras/cli-factory';
import {createHash} from 'node:crypto';
import {createReadStream} from 'node:fs';
import {lstat} from 'node:fs/promises';
import {basename} from 'node:path';
import {HttpHubClient,notReached,unreachableError} from '../hub/client.js';
import {clientUserName} from '../core/layout.js';
import type {HubClient,HubErrorCode,HubProject} from '../hub/contract.js';
import {hubError} from '../hub/settings.js';
import {send,type HttpReply} from '../http.js';
import {type Attachment,fail} from './model.js';

const hubCodes=['hub.unavailable','hub.refused','hub.frozen','hub.incompatible','hub.not_found','hub.invalid','hub.runtime_mismatch','hub.runtime_missing','hub.moved'];
export const fileSha256=async(path:string)=>{const hash=createHash('sha256');for await(const chunk of createReadStream(path))hash.update(chunk);return hash.digest('hex');};

/** How a cached ledger client gets a hub again: `reconnect` connects anew (starting a local hub), `stale` drops the cache. */
interface LedgerSource {reconnect():Promise<HttpHubClient>;stale():void}

export class LedgerClient {
  constructor(public hub:HubClient,public url:string,readonly client:string,readonly project:HubProject,private readonly source?:LedgerSource){}
  /**
   * Runs one hub request. A request that never reached the hub of a cached client (a local hub that idled out) runs
   * once more after reconnecting, which starts the hub; an unknown or moved project drops the cached client.
   */
  private async reached<T>(action:()=>Promise<T>):Promise<T>{
    try{return await action();}
    catch(error){
      const code=(error as {code?:unknown})?.code;
      if(code==='hub.not_found'||code==='hub.moved')this.source?.stale();
      if(!this.source||!notReached(error))throw error;
      const hub=await this.source.reconnect();this.hub=hub;this.url=hub.url;
      return action();
    }
  }
  /** One ledger operation; a refused one throws its `work.*` code, an unreachable hub `hub.unavailable`. */
  async call<T=any>(operation:string,body:Record<string,unknown>={}):Promise<T>{
    const path=`/ledger/${encodeURIComponent(this.project.id)}/${operation}`;
    return this.reached(async()=>{
      // No time limit (#191): a ledger operation over a large plan takes as long as it takes.
      let response:HttpReply;
      try{response=await send(this.url+path,{method:'POST',headers:{'x-insight-client':this.client,'content-type':'application/json'},body:JSON.stringify(body)});}
      catch(error){throw unreachableError(this.url,error);}
      let reply:{value?:T;failure?:{code:string;message:string;result?:unknown};error?:{code?:string;message?:string}}|undefined;
      try{reply=await response.json() as typeof reply;}catch{}
      if(!response.ok){
        const code=reply?.error?.code&&hubCodes.includes(reply.error.code)?reply.error.code:'hub.unavailable';
        throw hubError(code as HubErrorCode,reply?.error?.message??`Hub POST ${path} failed with HTTP ${response.status}.`);
      }
      if(reply?.failure)throw new CliError(reply.failure.message,{code:reply.failure.code,...(reply.failure.result===undefined?{}:{result:reply.failure.result})});
      if(!reply||!('value' in reply))throw hubError('hub.incompatible','The hub does not serve the work ledger.');
      return reply.value as T;
    });
  }
  /** Uploads one ordinary file as a hub blob and returns its attachment. */
  async upload(path:string,max=8*1024*1024):Promise<Attachment>{
    const info=await lstat(path).catch(()=>fail('notFound','Input file does not exist: '+path));
    if(!info.isFile()||info.isSymbolicLink()||info.size<1||info.size>max)fail('limit',`An ordinary nonempty file of at most ${max} bytes is required.`);
    const sha256=await fileSha256(path);
    await this.reached(()=>this.hub.putBlob(sha256,path));
    return {id:'input:'+sha256,sha256,size:info.size,name:basename(path)};
  }
  /** Writes a retained attachment to `destination`. */
  async download(attachment:{sha256:string},destination:string){await this.reached(()=>this.hub.getBlob(attachment.sha256,destination));}
}

/** The hub project of this profile: profile setting `project`, default the profile name. */
export const hubProjectName=(c:CommandContext)=>typeof c.profile.values.project==='string'&&c.profile.values.project?c.profile.values.project:c.profile.name;

async function httpHub(c:CommandContext,connect:(c:CommandContext)=>Promise<HubClient>):Promise<HttpHubClient>{
  const hub=await connect(c);
  if(!(hub instanceof HttpHubClient))throw hubError('hub.incompatible','The work ledger needs an HTTP hub client.');
  return hub;
}

/**
 * Hub clients and ledgers of the work commands, kept across commands of one CLI owner: a command connects to the hub
 * and looks its hub project up only the first time (per installation, client user name and hub project). A hub that
 * went away is connected again on the first request that cannot reach it.
 */
export class WorkHubs {
  private readonly hubs=new Map<string,Promise<HttpHubClient>>();
  private readonly ledgers=new Map<string,LedgerClient>();
  constructor(private readonly connect:(c:CommandContext)=>Promise<HubClient>){}
  private key(c:CommandContext){return c.appArguments.RoamingAppDataDirectory+'\0'+clientUserName();}
  /** The hub client of this installation and client user; `fresh` connects anew. */
  private client(c:CommandContext,fresh=false):Promise<HttpHubClient>{
    const key=this.key(c);
    if(!fresh){const cached=this.hubs.get(key);if(cached)return cached;}
    const pending=httpHub(c,this.connect);this.hubs.set(key,pending);
    pending.catch(()=>{if(this.hubs.get(key)===pending)this.hubs.delete(key);});
    return pending;
  }
  /** Runs `action` on the hub client; a cached client whose request did not reach the hub is connected again once. */
  private async withHub<T>(c:CommandContext,action:(hub:HttpHubClient)=>Promise<T>):Promise<T>{
    const cached=this.hubs.has(this.key(c)),hub=await this.client(c);
    try{return await action(hub);}
    catch(error){if(!cached||!notReached(error))throw error;return action(await this.client(c,true));}
  }
  private ledger(c:CommandContext,hub:HttpHubClient,project:HubProject){
    const key=this.key(c)+'\0'+project.name;
    const ledger=new LedgerClient(hub,hub.url,hub.client,project,{reconnect:()=>this.client(c,true),stale:()=>{if(this.ledgers.get(key)===ledger)this.ledgers.delete(key);}});
    this.ledgers.set(key,ledger);return ledger;
  }
  private cached(c:CommandContext,name=hubProjectName(c)){return this.ledgers.get(this.key(c)+'\0'+name);}
  /** The ledger of the profile hub project, creating the hub project when absent (that needs Ghidra Server). For changes only. */
  async open(c:CommandContext,name=hubProjectName(c)):Promise<LedgerClient>{
    return this.cached(c,name)??this.withHub(c,async hub=>this.ledger(c,hub,await hub.project(name)));
  }
  /**
   * The hub and, when the hub project exists, its ledger; `name` defaults to the profile hub project. Reads never create
   * a hub project or start Ghidra Server.
   */
  async find(c:CommandContext,name=hubProjectName(c)):Promise<{hub:HttpHubClient;ledger?:LedgerClient}>{
    const known=this.cached(c,name);if(known)return {hub:known.hub as HttpHubClient,ledger:known};
    return this.withHub(c,async hub=>{
      const project=await hub.existingProject(name);
      return {hub,...(project?{ledger:this.ledger(c,hub,project)}:{})};
    });
  }
  /** Downloads a hub blob; blobs belong to the hub, not to a project, so no hub project is needed (or created). */
  download(c:CommandContext,sha256:string,destination:string){return this.withHub(c,hub=>hub.getBlob(sha256,destination));}
  /** The ledger of an existing profile hub project; work.notFound when there is none yet. */
  async read(c:CommandContext,name=hubProjectName(c)):Promise<LedgerClient>{
    const {ledger}=await this.find(c,name);
    return ledger??fail('notFound',`Hub project ${name} does not exist yet, so it has no plans; work create starts one.`);
  }
}
