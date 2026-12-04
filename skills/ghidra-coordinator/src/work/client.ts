// Client of the hub ledger (`/ledger/<hub project>/<operation>`). Files travel as content-addressed hub blobs.
import {CliError,type CommandContext} from '@eyeauras/cli-factory';
import {createHash} from 'node:crypto';
import {createReadStream} from 'node:fs';
import {lstat} from 'node:fs/promises';
import {basename} from 'node:path';
import {HttpHubClient} from '../hub/client.js';
import type {HubClient,HubErrorCode,HubProject} from '../hub/contract.js';
import {hubError} from '../hub/settings.js';
import {type Attachment,fail} from './model.js';

const hubCodes=['hub.unavailable','hub.incompatible','hub.not_found','hub.invalid','hub.runtime_mismatch','hub.runtime_missing'];
export const fileSha256=async(path:string)=>{const hash=createHash('sha256');for await(const chunk of createReadStream(path))hash.update(chunk);return hash.digest('hex');};

export class LedgerClient {
  constructor(readonly hub:HubClient,readonly url:string,readonly client:string,readonly project:HubProject){}
  /** One ledger operation; a refused one throws its `work.*` code, an unreachable hub `hub.unavailable`. */
  async call<T=any>(operation:string,body:Record<string,unknown>={}):Promise<T>{
    const path=`/ledger/${encodeURIComponent(this.project.id)}/${operation}`;
    let response:Response;
    try{response=await fetch(this.url+path,{method:'POST',headers:{'x-insight-client':this.client,'content-type':'application/json'},
      body:JSON.stringify(body),signal:AbortSignal.timeout(300_000)});}
    catch(error){throw hubError('hub.unavailable',`Hub at ${this.url} is unavailable: ${(error as Error).cause instanceof Error?((error as Error).cause as Error).message:(error as Error).message}`);}
    let reply:{value?:T;failure?:{code:string;message:string;result?:unknown};error?:{code?:string;message?:string}}|undefined;
    try{reply=await response.json() as typeof reply;}catch{}
    if(!response.ok){
      const code=reply?.error?.code&&hubCodes.includes(reply.error.code)?reply.error.code:'hub.unavailable';
      throw hubError(code as HubErrorCode,reply?.error?.message??`Hub POST ${path} failed with HTTP ${response.status}.`);
    }
    if(reply?.failure)throw new CliError(reply.failure.message,{code:reply.failure.code,...(reply.failure.result===undefined?{}:{result:reply.failure.result})});
    if(!reply||!('value' in reply))throw hubError('hub.incompatible','The hub does not serve the work ledger.');
    return reply.value as T;
  }
  /** Uploads one ordinary file as a hub blob and returns its attachment. */
  async upload(path:string,max=8*1024*1024):Promise<Attachment>{
    const info=await lstat(path).catch(()=>fail('notFound','Input file does not exist: '+path));
    if(!info.isFile()||info.isSymbolicLink()||info.size<1||info.size>max)fail('limit',`An ordinary nonempty file of at most ${max} bytes is required.`);
    const sha256=await fileSha256(path);
    await this.hub.putBlob(sha256,path);
    return {id:'input:'+sha256,sha256,size:info.size,name:basename(path)};
  }
  /** Writes a retained attachment to `destination` (hash verified). */
  async download(attachment:{sha256:string},destination:string){await this.hub.getBlob(attachment.sha256,destination);}
}

/** The hub project of this profile: profile setting `project`, default the profile name. */
export const hubProjectName=(c:CommandContext)=>typeof c.profile.values.project==='string'&&c.profile.values.project?c.profile.values.project:c.profile.name;

async function httpHub(c:CommandContext,connect:(c:CommandContext)=>Promise<HubClient>):Promise<HttpHubClient>{
  const hub=await connect(c);
  if(!(hub instanceof HttpHubClient))throw hubError('hub.incompatible','The work ledger needs an HTTP hub client.');
  return hub;
}
/** The ledger of the profile hub project, creating the hub project when absent (that needs Ghidra Server). For changes only. */
export async function openLedger(c:CommandContext,connect:(c:CommandContext)=>Promise<HubClient>):Promise<LedgerClient>{
  const hub=await httpHub(c,connect);
  return new LedgerClient(hub,hub.url,hub.client,await hub.project(hubProjectName(c)));
}
/** The hub and, when the profile hub project exists, its ledger. Reads never create a hub project or start Ghidra Server. */
export async function findLedger(c:CommandContext,connect:(c:CommandContext)=>Promise<HubClient>):Promise<{hub:HttpHubClient;ledger?:LedgerClient}>{
  const hub=await httpHub(c,connect),project=await hub.existingProject(hubProjectName(c));
  return {hub,...(project?{ledger:new LedgerClient(hub,hub.url,hub.client,project)}:{})};
}
/** The ledger of an existing profile hub project; work.notFound when there is none yet. */
export async function readLedger(c:CommandContext,connect:(c:CommandContext)=>Promise<HubClient>):Promise<LedgerClient>{
  const {ledger}=await findLedger(c,connect);
  return ledger??fail('notFound',`Hub project ${hubProjectName(c)} does not exist yet, so it has no work projects; work create starts one.`);
}
