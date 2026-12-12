// The hub process (`hub run`): HTTP API from contract.ts over hub.db, blobs/ and a Ghidra Server child.
import {currentIdentity} from '../runtime-identity.js';
import {createServer,type IncomingMessage,type Server,type ServerResponse} from 'node:http';
import {existsSync} from 'node:fs';
import {CliError} from '@eyeauras/cli-factory';
import {GHIDRA_IDLE_STOP_MS,HUB_API_VERSION,HUB_IDLE_EXIT_MS,ghidraBasePort,hubPaths} from '../core/layout.js';
import {packageVersion} from '../package-version.js';
import type {GhidraEndpoint,HubErrorCode,HubProject,HubStatus} from './contract.js';
import {acquireHubLock,type HubLock} from './lock.js';
import {BlobStore,HubStore,isSha256,objectKey,projectDescription,projectName,targetTag,versionLabel,type ProjectChange,type ProjectState,type TargetChange} from './store.js';
import {GhidraChild,type GhidraChildOptions,type HubRuntime} from './ghidra.js';
import {hubError,invalid,listenAddress,localDialHost} from './settings.js';
import {hubExtensionFactories,type HubExtension} from './extensions.js';
import {adminRoute,gate} from './admin.js';

export interface HubOptions {
  dataRoot:string;
  requireExistingDatabase?:boolean;
  listen:string;
  port:number;
  /**
   * Initial Ghidra runtime: used only when the hub has none recorded in hub.db. A hub keeps its runtime across restarts;
   * a different one is taken only explicitly (admin `runtime`, `hub config set --runtime profile`).
   */
  runtime?:HubRuntime;
  version?:string;
  idleExitMs?:number;
  ghidraIdleStopMs?:number;
  /** Whether the OS has an autostart registration of this installation, read at the moment of an idle exit. */
  autostartRegistered:()=>Promise<boolean>;
  log?:(message:string)=>void;
  /** Offline test seam for the Ghidra Server child. */
  ghidraChild?:(o:GhidraChildOptions)=>GhidraChild;
  /** Test seam: whether a recorded runtime's Java still exists (default: the file exists); false skips the check. */
  javaExists?:((path:string)=>boolean)|false;
}

/** Contract codes plus 'hub.frozen' (project frozen for a move) and 'hub.moved' (project tombstone). */
const statusOf:Record<HubErrorCode|'hub.frozen'|'hub.moved',number>={'hub.invalid':400,'hub.not_found':404,'hub.runtime_mismatch':409,'hub.runtime_missing':409,'hub.incompatible':409,'hub.unavailable':503,'hub.refused':409,
  'hub.frozen':409,'hub.moved':410};
/** Hub project ids (HubStore.newProject, bundles and legacy imports): only such path segments are looked up as projects. */
const projectIdPattern=/^[a-f0-9]{32}$/;
const loopback=(address:string|undefined)=>!!address&&/^(?:127\.|::1$|::ffff:127\.)/.test(address);
/** `addTags` and `removeTags` of a metadata edit, normalized by the tag rules; one change cannot add and remove a tag. */
function tagChange(b:Record<string,unknown>):{addTags?:string[];removeTags?:string[]}{
  const change:{addTags?:string[];removeTags?:string[]}={};
  for(const field of ['addTags','removeTags'] as const){
    if(b[field]===undefined)continue;if(!Array.isArray(b[field]))invalid(field+' must be an array of tags.');
    change[field]=[...new Set((b[field] as unknown[]).map(targetTag))];
  }
  if(change.addTags?.some(t=>change.removeTags?.includes(t)))invalid('A tag cannot be added and removed in one change.');
  return change;
}
/** Addresses a hub on `listen` binds: the configured one and the loopback of its family, where local clients dial (settings.ts localDialHost). */
export function hubAddresses(listen:string):string[]{
  const local=localDialHost(listen);
  return listen==='localhost'||listen===local?[local]:[listen,local];
}

export class Hub {
  readonly store:HubStore;
  readonly extensions:HubExtension[];
  readonly blobs:BlobStore;
  readonly ghidra:GhidraChild;
  waitingForAddress=false;
  private servers:Server[]=[];
  private lastRequest=Date.now();
  /** Requests in progress (a long blob transfer counts until its response closes). */
  private active=0;
  private timer?:NodeJS.Timeout;
  private bindTimer?:NodeJS.Timeout;
  private stopped?:Promise<void>;
  private resolveDone!:()=>void;
  /** Resolves after shutdown completed. */
  readonly done=new Promise<void>(resolve=>{this.resolveDone=resolve;});
  private projectQueue:Promise<unknown>=Promise.resolve();
  private readonly log:(message:string)=>void;

  private constructor(readonly o:HubOptions,private readonly lock:HubLock){
    this.log=o.log??(m=>process.stderr.write(new Date().toISOString()+' '+m+'\n'));
    this.store=new HubStore(o.dataRoot);this.blobs=new BlobStore(o.dataRoot);
    this.extensions=hubExtensionFactories.map(f=>f({db:this.store.db,dataRoot:o.dataRoot})).filter((e):e is HubExtension=>!!e);
    const child:GhidraChildOptions={dataRoot:o.dataRoot,host:o.listen,port:ghidraBasePort(o.port),log:this.log,
      frozen:()=>this.store.projects().filter(p=>this.store.projectState(p.id).state!=='active').map(p=>p.repository)};
    this.ghidra=o.ghidraChild?.(child)??new GhidraChild(child);
    const recorded=this.store.runtime();
    // A recorded runtime whose Java is gone (uninstalled) no longer binds the hub; the next local client offers its own.
    if(recorded&&o.javaExists!==false&&!(o.javaExists??existsSync)(recorded.java))this.log(`Recorded Ghidra runtime ${recorded.fingerprint} is no longer installed (${recorded.java}).`);
    else if(recorded)this.ghidra.runtime={...recorded,fingerprint:currentIdentity(recorded)};
    if(!this.ghidra.runtime&&o.runtime)this.adopt(o.runtime);
  }
  /** Records the runtime the hub runs Ghidra Server with; only while it has none, or on an explicit replacement. */
  private adopt(runtime:HubRuntime){
    this.ghidra.runtime={java:runtime.java,ghidraHome:runtime.ghidraHome,fingerprint:runtime.fingerprint};this.store.setRuntime(this.ghidra.runtime);
    this.log(`Ghidra runtime ${runtime.fingerprint} (${runtime.ghidraHome}).`);
  }
  /** Explicit runtime replacement from a local caller (`hub config set --runtime profile`): Ghidra Server must be free. */
  async replaceRuntime(body:Record<string,unknown>){
    const value=(name:string)=>{const v=body[name];if(typeof v!=='string'||!v)invalid(name+' is required.');return v as string;};
    const next={java:value('java'),ghidraHome:value('ghidraHome'),fingerprint:value('fingerprint')},previous=this.ghidra.runtime?.fingerprint??null;
    if(previous===next.fingerprint&&this.ghidra.runtime?.java===next.java&&this.ghidra.runtime.ghidraHome===next.ghidraHome)return {runtime:next,previous,changed:false};
    if(this.ghidra.running&&this.ghidra.clients>0)throw hubError('hub.unavailable',`Ghidra Server has ${this.ghidra.clients} connected client(s); switch the runtime when they are done.`);
    await this.ghidra.stop();this.adopt(next);
    return {runtime:next,previous,changed:true};
  }

  /** Takes hub.lock and starts serving; fails when another hub owns the data root. */
  static async start(o:HubOptions):Promise<Hub>{
    o={...o,listen:listenAddress(o.listen)};
    if(o.requireExistingDatabase&&!existsSync(hubPaths(o.dataRoot).db))
      throw hubError('hub.unavailable',`The existing hub database at ${o.dataRoot} is unavailable. Mount its original volume before starting the hub.`);
    const lock=await acquireHubLock(hubPaths(o.dataRoot).lock);
    if(!lock)throw hubError('hub.unavailable','Another hub already runs on data root '+o.dataRoot+'.');
    let hub:Hub;
    try{hub=new Hub(o,lock);}catch(error){lock.release();throw error;}
    try{await hub.bind();}catch(error){for(const s of hub.servers)s.close();hub.store.close();lock.release();throw error;}
    const idle=Math.min(o.idleExitMs??HUB_IDLE_EXIT_MS,o.ghidraIdleStopMs??GHIDRA_IDLE_STOP_MS);
    hub.timer=setInterval(()=>void hub.tick().catch(e=>hub.log('Idle check failed: '+(e as Error).message)),Math.max(50,Math.min(60_000,Math.floor(idle/4))));
    hub.log(`Hub ${hub.store.hubId} ${hub.version} on ${o.listen}:${o.port}, data root ${o.dataRoot}.`);
    return hub;
  }
  get version(){return this.o.version??packageVersion;}

  private addresses(){return hubAddresses(this.o.listen);}
  private listenOn(address:string){
    return new Promise<Server>((resolve,reject)=>{
      // No overall request timeout: a long blob upload is not cut. An idle kept-alive connection stays open far longer than
      // clients keep it (Node's agent drops it at 5 s, or 1 s before the server's announced timeout): with the old 5 s a
      // hub event loop stalled for a second under load closed connections a client was about to reuse (ECONNRESET, #198).
      const server=createServer({requestTimeout:0,keepAliveTimeout:65_000,headersTimeout:66_000},(q,s)=>void this.handle(q,s));
      server.once('error',reject);
      server.listen(this.o.port,address,()=>{server.off('error',reject);resolve(server);});
    });
  }
  private async bind(){
    const [primary,...others]=this.addresses();
    for(const address of others)this.servers.push(await this.listenOn(address));
    try{this.servers.push(await this.listenOn(primary!));this.waitingForAddress=false;}
    catch(error){
      const code=(error as NodeJS.ErrnoException).code;
      if(code!=='EADDRNOTAVAIL'||!others.length)throw error;
      if(!this.waitingForAddress)this.log(`Listen address ${primary} is not available yet; retrying.`);
      this.waitingForAddress=true;
      this.bindTimer=setTimeout(()=>void this.retryBind(primary!),2000);
    }
  }
  private async retryBind(address:string){
    if(this.stopped)return;
    try{this.servers.push(await this.listenOn(address));this.waitingForAddress=false;this.log(`Listening on ${address}:${this.o.port}.`);}
    catch{this.bindTimer=setTimeout(()=>void this.retryBind(address),2000);}
  }

  status():HubStatus{
    const r=this.ghidra.runtime;
    return {hubId:this.store.hubId,version:this.version,apiVersion:HUB_API_VERSION,dataRoot:this.o.dataRoot,pid:process.pid,listen:this.o.listen,port:this.o.port,
      waitingForAddress:this.waitingForAddress,
      // Not in HubStatus: other requests in progress besides the asking one; a version restart waits for none.
      ...{activeRequests:Math.max(0,this.active-1)},
      ghidra:{running:this.ghidra.running,host:this.o.listen,port:ghidraBasePort(this.o.port),runtimeFingerprint:r?.fingerprint??null,
        // Not in HubStatus: connected Ghidra clients, used by clients to decide whether a version restart is safe.
        ...{clients:this.ghidra.clients}}};
  }

  /** Idle decisions: Ghidra Server stops without clients; the hub exits unless the OS has an autostart registration. */
  async tick(now=Date.now()){
    if(this.stopped)return;
    if(this.ghidra.running&&this.ghidra.clients===0&&now-this.ghidra.lastActive>=(this.o.ghidraIdleStopMs??GHIDRA_IDLE_STOP_MS)){
      this.log('Ghidra Server idle; stopping it.');await this.ghidra.stop();
    }
    // Idle means no request in progress and none for the idle period.
    if(this.active>0){this.lastRequest=now;return;}
    if(this.ghidra.running||this.ghidra.pid!==undefined||now-this.lastRequest<(this.o.idleExitMs??HUB_IDLE_EXIT_MS))return;
    if(await this.o.autostartRegistered()){this.lastRequest=now;return;}
    this.log('Hub idle and not registered for autostart; exiting.');
    await this.shutdown();
  }

  shutdown():Promise<void>{
    return this.stopped??=(async()=>{
      clearInterval(this.timer);clearTimeout(this.bindTimer);
      try{await this.ghidra.stop();}catch(error){this.log('Stopping Ghidra Server failed: '+(error as Error).message);}
      await Promise.all(this.servers.map(s=>new Promise(r=>{s.close(r);s.closeAllConnections();})));
      for(const e of this.extensions)try{e.close?.();}catch(error){this.log('Closing extension '+e.prefix+' failed: '+(error as Error).message);}
      this.store.close();this.lock.release();
      this.log('Hub stopped.');
      this.resolveDone();
    })();
  }

  private async ensureGhidra(body:Record<string,unknown>,remote:string|undefined):Promise<GhidraEndpoint>{
    const fingerprint=body.runtimeFingerprint;
    if(typeof fingerprint!=='string'||!fingerprint)invalid('runtimeFingerprint is required.');
    if(this.waitingForAddress)throw hubError('hub.unavailable',`Listen address ${this.o.listen} is not available yet; Ghidra Server cannot bind it.`);
    const current=this.ghidra.runtime;
    if(current&&current.fingerprint!==fingerprint)
      // Never switched silently: other machines work against this runtime.
      throw hubError('hub.runtime_mismatch',`Hub Ghidra runtime ${current.fingerprint} differs from the client runtime ${fingerprint}. `+
        'Use the hub runtime on this machine, or switch the hub on its own machine with `insight-cli hub config set --runtime profile`.');
    if(!current){
      // A hub without a runtime adopts the one a local client offers; paths of remote machines mean nothing here.
      const offered=typeof body.java==='string'&&!!body.java&&typeof body.ghidraHome==='string'&&!!body.ghidraHome&&loopback(remote);
      if(!offered)throw hubError('hub.runtime_missing',`The hub has no Ghidra runtime yet and the client runtime ${fingerprint} cannot be used remotely; run an insight-cli Ghidra command on the hub machine first.`);
      this.adopt({java:String(body.java),ghidraHome:String(body.ghidraHome),fingerprint:fingerprint as string});
    }
    await this.ghidra.ensure();
    return {host:this.o.listen,port:ghidraBasePort(this.o.port),runtimeFingerprint:fingerprint as string};
  }

  private createProject(name:string):Promise<HubProject>{
    const task=this.projectQueue.then(async()=>{
      const existing=this.store.projectByName(name);if(existing)return existing;
      // The repository exists before the row that refers to it.
      const project=HubStore.newProject(name);
      await this.ghidra.createRepository(project.repository);
      return this.store.insertProject(project);
    });
    this.projectQueue=task.catch(()=>{});return task;
  }

  /**
   * Changes that add blob references (target registration, extension writes) run concurrently (shared); hub gc's blob
   * removal runs alone (exclusive). SQLite serializes the writes themselves.
   */
  private shared=0;
  private exclusive?:Promise<unknown>;
  private sharedDrained?:()=>void;
  async blobReferences<T>(action:()=>Promise<T>):Promise<T>{
    while(this.exclusive)await this.exclusive.catch(()=>{});
    this.shared++;
    try{return await action();}
    finally{if(--this.shared===0)this.sharedDrained?.();}
  }
  blobRemoval<T>(action:()=>Promise<T>):Promise<T>{
    const previous=this.exclusive;
    const task=(async()=>{
      if(previous)await previous.catch(()=>{});
      if(this.shared)await new Promise<void>(r=>{this.sharedDrained=r;});
      this.sharedDrained=undefined;
      return action();
    })();
    const held=task.finally(()=>{if(this.exclusive===held)this.exclusive=undefined;});
    this.exclusive=held;return task;
  }

  /** Admin operations run one at a time: they read and change repositories as a whole. */
  private adminQueue:Promise<unknown>=Promise.resolve();
  private admin(operation:string,body:Record<string,unknown>,local:boolean){
    const task=this.adminQueue.then(()=>adminRoute(this,operation,body,local));
    this.adminQueue=task.catch(()=>{});return task;
  }

  /**
   * S3 subset (#189): bucket = project id, key = the remaining path. Objects of a frozen project are read-only, of a
   * moved one gone (gate). A put streams the body into the content store first; only recording the key takes the
   * blob lock, so a slow upload does not hold hub gc, and new content is younger than gc's grace period.
   */
  private async s3(q:IncomingMessage,s:ServerResponse,method:string,parts:string[],params:URLSearchParams,send:(status:number,value:unknown)=>void){
    const bucket=parts[0]??'';
    if(!projectIdPattern.test(bucket)||!this.store.findProjectState(bucket))throw hubError('hub.not_found','NoSuchBucket: project '+bucket+' does not exist on this hub.');
    if(parts.length===1){
      if(method!=='GET'||params.get('list-type')!=='2')throw hubError('hub.not_found',`No route ${method} /s3/${bucket}.`);
      gate(this,bucket,false);
      const prefix=params.get('prefix')??'',limit=Math.min(Math.max(Number(params.get('max-keys')??1000)||1000,1),1000);
      const token=params.get('continuation-token'),rows=this.store.listObjects(bucket,prefix,token?Buffer.from(token,'base64url').toString('utf8'):'',limit);
      const contents=rows.slice(0,limit),truncated=rows.length>limit;
      return send(200,{Name:bucket,Prefix:prefix,KeyCount:contents.length,MaxKeys:limit,IsTruncated:truncated,Contents:contents,
        ...(truncated?{NextContinuationToken:Buffer.from(contents.at(-1)!.key,'utf8').toString('base64url')}:{})});
    }
    const key=objectKey(parts.slice(1).join('/'));
    if(method==='PUT'){
      gate(this,bucket,true);
      const stored=await this.blobs.putStream(q);
      return send(200,await this.blobReferences(async()=>this.store.putObject(bucket,{key,...stored,modifiedBy:String(q.headers['x-insight-client']??'unknown-client')})));
    }
    if(method==='DELETE'){gate(this,bucket,true);this.store.deleteObject(bucket,key);s.writeHead(204);return s.end();}
    if(method!=='GET'&&method!=='HEAD')throw hubError('hub.not_found',`No route ${method} /s3/${bucket}/${key}.`);
    gate(this,bucket,false);
    const o=this.store.object(bucket,key);
    if(!o){if(method==='HEAD'){s.writeHead(404);return s.end();}throw hubError('hub.not_found','NoSuchKey: '+key+' is not in project '+bucket+'.');}
    s.writeHead(200,{'content-type':'application/octet-stream','content-length':o.size,etag:'"'+o.sha256+'"','last-modified':new Date(o.lastModified).toUTCString(),'x-amz-meta-modified-by':o.modifiedBy});
    if(method==='HEAD')return s.end();
    this.blobs.read(o.sha256).on('error',()=>s.destroy()).pipe(s);
  }

  private async handle(q:IncomingMessage,s:ServerResponse){
    this.lastRequest=Date.now();this.active++;
    s.once('close',()=>{this.active--;this.lastRequest=Date.now();});
    const send=(status:number,value:unknown)=>{const body=Buffer.from(JSON.stringify(value));s.writeHead(status,{'content-type':'application/json','content-length':body.length});s.end(body);};
    try{
      const url=new URL(q.url??'/','http://hub'),parts=url.pathname.split('/').filter(Boolean).map(decodeURIComponent),method=q.method??'GET';
      const json=async()=>{const chunks:Buffer[]=[];let size=0;for await(const c of q){size+=c.length;if(size>1<<20)invalid('Request body is too large.');chunks.push(c);}
        if(!size)return {};try{const v=JSON.parse(Buffer.concat(chunks).toString('utf8'));if(v&&typeof v==='object'&&!Array.isArray(v))return v as Record<string,unknown>;}catch{}return invalid('Request body must be a JSON object.');};
      const route=method+' /'+parts.map((p,i)=>i%2?':':p).join('/');
      const extension=this.extensions.find(e=>e.prefix===parts[0]);
      if(extension){
        // Extension data of a moved project is refused; writes of a frozen one too (project id in the path or as body.projectId).
        // The extension tells reads from writes (ledger reads are POSTs too); reads of a frozen project work.
        // Each project id is looked up once per request; the extension learns from the same lookup whether it exists.
        const write=extension.isWrite?extension.isWrite({method,parts:parts.slice(1)}):method!=='GET'&&method!=='HEAD',states=new Map<string,ProjectState|undefined>();
        const project=(id:string)=>{if(!states.has(id))states.set(id,projectIdPattern.test(id)?this.store.findProjectState(id):undefined);return states.get(id);};
        const check=(value:unknown)=>{if(typeof value==='string'&&project(value))gate(this,value,write,project(value));};
        parts.slice(1).forEach(check);
        // A write's body is read before it takes the blob lock: a slow upload does not hold hub gc.
        const read=write?await json():undefined;
        const handle=()=>extension.handle({method,parts:parts.slice(1),body:async()=>{const b=read??await json();check(b.projectId);return b;},client:String(q.headers['x-insight-client']??'unknown-client'),
          exists:id=>project(id)!==undefined});
        // A write may reference blobs, so it does not interleave with the blob removal of hub gc.
        return send(200,await (write?this.blobReferences(handle):handle()));
      }
      if(parts[0]==='s3')return await this.s3(q,s,method,parts.slice(1),url.searchParams,send);
      switch(route){
        case 'GET /status':return send(200,this.status());
        case 'POST /shutdown':send(200,{stopping:true});setImmediate(()=>void this.shutdown());return;
        case 'POST /ghidra/:':if(parts[1]!=='ensure')break;return send(200,await this.ensureGhidra(await json(),q.socket.remoteAddress));
        case 'GET /projects':return send(200,this.store.projects());
        case 'POST /projects':{
          const name=projectName((await json()).name),existing=this.store.projectByName(name);
          if(existing){gate(this,existing.id,false);return send(200,existing);}
          return send(200,await this.createProject(name));
        }
        case 'GET /projects/:/targets':gate(this,parts[1]!,false);return send(200,this.store.targets(parts[1]!));
        case 'GET /projects/:/targets/:':gate(this,parts[1]!,false);return send(200,this.store.target(parts[1]!,parts[3]!));
        case 'PATCH /projects/:/targets/:':{
          const b=await json(),change:TargetChange=tagChange(b);
          if('versionLabel' in b)change.versionLabel=versionLabel(b.versionLabel);
          if(!('versionLabel' in change)&&!change.addTags?.length&&!change.removeTags?.length)invalid('Supply versionLabel, addTags or removeTags.');
          gate(this,parts[1]!,true);
          return send(200,this.store.updateTarget(parts[1]!,parts[3]!,change));
        }
        case 'PATCH /projects/:':{
          const b=await json(),change:ProjectChange=tagChange(b);
          if('description' in b)change.description=projectDescription(b.description);
          if(!('description' in change)&&!change.addTags?.length&&!change.removeTags?.length)invalid('Supply description, addTags or removeTags.');
          gate(this,parts[1]!,true);
          return send(200,this.store.updateProject(parts[1]!,change));
        }
        case 'POST /admin/:':return send(200,await this.admin(parts[1]!,await json(),loopback(q.socket.remoteAddress)));
        case 'POST /projects/:/targets':{
          // A `size` field of older clients is ignored: the target records the stored binary's size.
          const b=await json(),sha256=b.sha256,name=b.name;
          if(!isSha256(sha256))invalid('sha256 must be 64 lowercase hex characters.');
          if(typeof name!=='string'||!name||name.length>260||/[\0-\x1f]/.test(name))invalid('Target name must be 1-260 printable characters.');
          gate(this,parts[1]!,true);
          const createdBy=typeof b.createdBy==='string'&&b.createdBy?b.createdBy:String(q.headers['x-insight-client']??'unknown-client');
          // The blob check and the registration do not interleave with hub gc removing unreferenced blobs.
          const registered=await this.blobReferences(async()=>{
            const size=await this.blobs.size(sha256 as string);
            return size===undefined?undefined:this.store.registerTarget(parts[1]!,{sha256:sha256 as string,name:name as string,size,createdBy});
          });
          if(!registered){s.writeHead(409,{'content-type':'application/json'});return s.end(JSON.stringify({error:{code:'hub.invalid',message:`Binary ${sha256} is not on the hub; upload it first.`}}));}
          return send(200,registered);
        }
        case 'HEAD /blobs/:':case 'GET /blobs/:':case 'PUT /blobs/:':{
          const sha256=parts[1];if(!isSha256(sha256))invalid('sha256 must be 64 lowercase hex characters.');
          if(method==='PUT')return send(200,await this.blobs.put(sha256,q));
          const size=await this.blobs.size(sha256);
          if(size===undefined){if(method==='HEAD'){s.writeHead(404);return s.end();}throw hubError('hub.not_found','Binary '+sha256+' is not on the hub.');}
          s.writeHead(200,{'content-type':'application/octet-stream','content-length':size});
          if(method==='HEAD')return s.end();
          this.blobs.read(sha256).on('error',()=>s.destroy()).pipe(s);return;
        }
      }
      throw hubError('hub.not_found',`No route ${method} ${url.pathname}.`);
    }catch(error){
      const code=error instanceof CliError&&error.code in statusOf?error.code as keyof typeof statusOf:undefined;
      if(!code)this.log(`${q.method} ${q.url} failed: ${(error as Error).stack??error}`);
      if(s.headersSent){s.destroy();return;}
      send(code?statusOf[code]:500,{error:{code:code??'hub.unavailable',message:(error as Error).message}});
      if(!q.complete)q.resume();
    }
  }
}
