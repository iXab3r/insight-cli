// The hub process (`hub run`): HTTP API from contract.ts over hub.db, blobs/ and a Ghidra Server child.
import {createServer,type IncomingMessage,type Server,type ServerResponse} from 'node:http';
import {mkdir} from 'node:fs/promises';
import {isIP} from 'node:net';
import {CliError} from '@eyeauras/cli-factory';
import {GHIDRA_IDLE_STOP_MS,HUB_API_VERSION,HUB_IDLE_EXIT_MS,ghidraBasePort,hubPaths} from '../core/layout.js';
import {packageVersion} from '../package-version.js';
import type {GhidraEndpoint,HubErrorCode,HubProject,HubStatus} from './contract.js';
import {acquireHubLock,type HubLock} from './lock.js';
import {BlobStore,HubStore,isSha256,projectName} from './store.js';
import {GhidraChild,type GhidraChildOptions,type HubRuntime} from './ghidra.js';
import {hubError,invalid} from './settings.js';
import {hubExtensionFactories,type HubExtension} from './extensions.js';
import {adminRoute,gate} from './admin.js';

export interface HubOptions {
  dataRoot:string;
  listen:string;
  port:number;
  runtime?:HubRuntime;
  version?:string;
  idleExitMs?:number;
  ghidraIdleStopMs?:number;
  /** Whether the OS has an autostart registration of this installation, read at the moment of an idle exit. */
  autostartRegistered:()=>Promise<boolean>;
  log?:(message:string)=>void;
  /** Offline test seam for the Ghidra Server child. */
  ghidraChild?:(o:GhidraChildOptions)=>GhidraChild;
}

/** Contract codes plus 'hub.frozen' (project frozen for a move) and 'hub.moved' (project tombstone). */
const statusOf:Record<HubErrorCode|'hub.frozen'|'hub.moved',number>={'hub.invalid':400,'hub.not_found':404,'hub.runtime_mismatch':409,'hub.incompatible':409,'hub.unavailable':503,
  'hub.frozen':409,'hub.moved':410};
const loopback=(address:string|undefined)=>!!address&&/^(?:127\.|::1$|::ffff:127\.)/.test(address);
const wildcard=(address:string)=>address==='0.0.0.0'||address==='::';

export class Hub {
  readonly store:HubStore;
  readonly extensions:HubExtension[];
  readonly blobs:BlobStore;
  readonly ghidra:GhidraChild;
  waitingForAddress=false;
  private servers:Server[]=[];
  private lastRequest=Date.now();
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
    this.ghidra.runtime=o.runtime;
  }

  /** Takes hub.lock and starts serving; fails when another hub owns the data root. */
  static async start(o:HubOptions):Promise<Hub>{
    await mkdir(o.dataRoot,{recursive:true});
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

  /** The configured address, plus loopback when that address is neither loopback nor wildcard. */
  private addresses(){const a=this.o.listen;return wildcard(a)||loopback(a)||a==='localhost'?[a]:[a,isIP(a)===6?'::1':'127.0.0.1'];}
  private listenOn(address:string){
    return new Promise<Server>((resolve,reject)=>{
      const server=createServer((q,s)=>void this.handle(q,s));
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
    if(current?.fingerprint!==fingerprint){
      // A local client may supply its runtime while Ghidra Server is stopped; paths of remote machines mean nothing here.
      const offered=typeof body.java==='string'&&typeof body.ghidraHome==='string'&&loopback(remote);
      if(!offered||this.ghidra.running||this.ghidra.pid!==undefined)
        throw hubError('hub.runtime_mismatch',current?`Hub Ghidra runtime ${current.fingerprint} differs from the client runtime ${fingerprint}.`:
          `The hub has no Ghidra runtime and the client runtime ${fingerprint} cannot be used remotely.`);
      this.ghidra.runtime={java:String(body.java),ghidraHome:String(body.ghidraHome),fingerprint:fingerprint as string};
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

  /** Admin operations run one at a time: they read and change repositories as a whole. */
  private adminQueue:Promise<unknown>=Promise.resolve();
  private admin(operation:string,body:Record<string,unknown>,local:boolean){
    const task=this.adminQueue.then(()=>adminRoute(this,operation,body,local));
    this.adminQueue=task.catch(()=>{});return task;
  }

  private async handle(q:IncomingMessage,s:ServerResponse){
    this.lastRequest=Date.now();
    const send=(status:number,value:unknown)=>{const body=Buffer.from(JSON.stringify(value));s.writeHead(status,{'content-type':'application/json','content-length':body.length});s.end(body);};
    try{
      const url=new URL(q.url??'/','http://hub'),parts=url.pathname.split('/').filter(Boolean).map(decodeURIComponent),method=q.method??'GET';
      const json=async()=>{const chunks:Buffer[]=[];let size=0;for await(const c of q){size+=c.length;if(size>1<<20)invalid('Request body is too large.');chunks.push(c);}
        if(!size)return {};try{const v=JSON.parse(Buffer.concat(chunks).toString('utf8'));if(v&&typeof v==='object'&&!Array.isArray(v))return v as Record<string,unknown>;}catch{}return invalid('Request body must be a JSON object.');};
      const route=method+' /'+parts.map((p,i)=>i%2?':':p).join('/');
      const extension=this.extensions.find(e=>e.prefix===parts[0]);
      if(extension){
        // Extension data of a moved project is refused; writes of a frozen one too (project id in the path or as body.projectId).
        const write=method!=='GET'&&method!=='HEAD',known=new Set(this.store.projects().map(p=>p.id));
        const check=(value:unknown)=>{if(typeof value==='string'&&known.has(value))gate(this,value,write);};
        parts.slice(1).forEach(check);
        return send(200,await extension.handle({method,parts:parts.slice(1),body:async()=>{const b=await json();check(b.projectId);return b;},client:String(q.headers['x-insight-client']??'unknown-client')}));
      }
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
        case 'POST /admin/:':return send(200,await this.admin(parts[1]!,await json(),loopback(q.socket.remoteAddress)));
        case 'POST /projects/:/targets':{
          const b=await json(),sha256=b.sha256,name=b.name,size=b.size;
          if(!isSha256(sha256))invalid('sha256 must be 64 lowercase hex characters.');
          if(typeof name!=='string'||!name||name.length>260||/[\0-\x1f]/.test(name))invalid('Target name must be 1-260 printable characters.');
          if(typeof size!=='number'||!Number.isSafeInteger(size)||size<0)invalid('size must be a non-negative integer.');
          gate(this,parts[1]!,true);
          const stored=await this.blobs.size(sha256 as string);
          if(stored===undefined){s.writeHead(409,{'content-type':'application/json'});return s.end(JSON.stringify({error:{code:'hub.invalid',message:`Binary ${sha256} is not on the hub; upload it first.`}}));}
          if(stored!==size)invalid(`size ${size} differs from the stored binary size ${stored}.`);
          const createdBy=typeof b.createdBy==='string'&&b.createdBy?b.createdBy:String(q.headers['x-insight-client']??'unknown-client');
          return send(200,this.store.registerTarget(parts[1]!,{sha256:sha256 as string,name:name as string,size:size as number,createdBy}));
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
