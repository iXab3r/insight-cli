// The long-lived Ghidra JVMs of a native layer (#161): working-copy operations and file-level helpers run here, so a
// command pays no JVM start. A small pool per JvmNativeGhidra; hosts start on demand and exit when idle or when their owner goes.
import {spawn,type ChildProcess} from 'node:child_process';
import {mkdir,mkdtemp,rm} from 'node:fs/promises';
import {join} from 'node:path';
import {javaClasspathArguments} from '../tool-runtime/java-arguments.js';
import {jvmArguments,jvmEnvironment,nativeError,Tail,type NativeCode,type NativeRuntime} from './jvm.js';

/** A host stops this long after its last answer; the next request starts it again. */
export const NATIVE_HOST_IDLE_MS=10*60_000;
/** Hosts per native layer unless the profile says otherwise (`nativeHosts`). */
export const NATIVE_HOSTS=2;
/** Time limit of one operation or helper unless the profile says otherwise (`operationMinutes`). */
export const OPERATION_MINUTES=30;
/** A JVM that has not reported ready by then is stopped. */
export const JVM_START_MS=15*60_000;

export type HostRequest={kind:'op';request:Record<string,unknown>}|{kind:'helper';main:string;request:Record<string,unknown>}|{kind:'wheels';args:string[]};
interface Pending {resolve:(value:unknown)=>void;reject:(error:Error)=>void;timer:NodeJS.Timeout}
interface Running {child:ChildProcess;temp:string;stderr:Tail;pending:Map<number,Pending>;exited:Promise<void>;idle?:NodeJS.Timeout;
  /** A request of this host exceeded its time limit: it takes no new requests and is stopped once the others are done. */
  doomed?:boolean}

const codes:readonly NativeCode[]=['busy','not_found','modified','invalid','unavailable','failed'];
/** An `{error,message}` answer as a native error; `prefix` names a helper. */
export function hostError(reply:{error?:unknown;message?:unknown},prefix=''){
  const code=codes.find(c=>c===reply.error)??'failed',message=String(reply.message??reply.error);
  return nativeError(code,prefix?prefix+' failed: '+message.slice(0,1000):message);
}

export class NativeHost {
  /** Hosts that take new requests. */
  private readonly live=new Set<Running>();
  private readonly launching=new Set<Promise<Running>>();
  private next=1;
  private retiring?:Promise<void>;
  /** `launch` is a test seam: the command that runs the host (default: InsightNativeHost in the runtime's Java). */
  constructor(private readonly runtime:NativeRuntime,private readonly idleMs=NATIVE_HOST_IDLE_MS,
    private readonly launch?:(temp:string)=>{command:string;args:string[]},private readonly size=runtime.hosts??NATIVE_HOSTS){}

  /** PID of a running host, if any (diagnostics and tests). */
  get pid(){return [...this.live][0]?.child.pid;}
  /** The profile's time limit of one operation or helper. */
  get operationMs(){return (this.runtime.operationMinutes??OPERATION_MINUTES)*60_000;}

  /**
   * Sends one request to the least busy host and returns its value. A request over `timeoutMs` fails alone: a Java thread
   * cannot be stopped safely, so its host takes no new requests and is stopped once its other requests are done.
   */
  async call(request:HostRequest,timeoutMs:number):Promise<unknown>{
    const host=this.pick()??await this.launched();
    if(host.idle){clearTimeout(host.idle);host.idle=undefined;}
    const id=this.next++;
    const answer=new Promise<unknown>((resolve,reject)=>{
      const timer=setTimeout(()=>{
        const late=host.pending.get(id);if(!late)return;
        host.pending.delete(id);late.reject(nativeError('timeout',`The Ghidra operation exceeded ${Math.round(timeoutMs/1000)} seconds; its native host is replaced once its other requests finish.`));
        this.doom(host);
      },timeoutMs);
      host.pending.set(id,{resolve,reject,timer});
    });
    this.reference(host);
    host.child.stdin!.write(JSON.stringify({id,...request})+'\n');
    return answer;
  }

  /** Ends every host: running operations finish, then they exit. */
  async close(){
    const started=await Promise.all([...this.launching].map(p=>p.catch(()=>undefined)));
    const hosts=new Set([...this.live,...started.filter((h):h is Running=>h!==undefined)]);
    for(const host of hosts){if(host.idle){clearTimeout(host.idle);host.idle=undefined;}this.live.delete(host);host.child.stdin?.end();}
    await Promise.all([...hosts].map(h=>h.exited));
  }

  /** The least busy host; while every host is busy and the pool has room another one starts for later requests. */
  private pick():Running|undefined{
    let best:Running|undefined;
    for(const host of this.live)if(host.child.exitCode===null&&host.child.signalCode===null&&(!best||host.pending.size<best.pending.size))best=host;
    if(best?.pending.size&&this.live.size+this.launching.size<this.size)this.launched(true).catch(()=>{});
    return best;
  }
  /** A host being started, or a new one. */
  private launched(fresh=false):Promise<Running>{
    const [first]=this.launching;if(first&&!fresh)return first;
    const started:Promise<Running>=this.start().finally(()=>this.launching.delete(started));
    this.launching.add(started);return started;
  }
  private async start():Promise<Running>{
    if(this.retiring){const previous=this.retiring;this.retiring=undefined;await previous;}
    const r=this.runtime;await mkdir(r.temp,{recursive:true});const temp=await mkdtemp(join(r.temp,'host-'));
    let child:ChildProcess|undefined;
    try{
      const {command,args}=this.launch?.(temp)??{command:r.java,args:await javaClasspathArguments(temp,'ghidra',r.java,jvmArguments(r,temp,'InsightNativeHost',{heap:r.hostHeap??'4g'}))};
      child=spawn(command,args,{cwd:temp,windowsHide:true,stdio:['pipe','pipe','pipe'],env:jvmEnvironment(temp)});
      const proc=child,stderr=new Tail(),pending=new Map<number,Pending>();
      proc.stdin!.on('error',()=>{});proc.stderr!.on('data',c=>stderr.push(c));
      const exited=new Promise<void>(resolve=>proc.once('close',()=>resolve()));
      const host:Running={child:proc,temp,stderr,pending,exited};
      let lines='',ready:(()=>void)|undefined,timer:NodeJS.Timeout|undefined;
      const readyLine=new Promise<void>((resolve,reject)=>{
        ready=()=>{clearTimeout(timer);resolve();};
        timer=setTimeout(()=>reject(nativeError('timeout',`The Ghidra native host did not start in ${JVM_START_MS/60_000} minutes.`)),JVM_START_MS);
        void exited.then(()=>{clearTimeout(timer);reject(this.died(host,'The Ghidra native host exited during startup'));});
      });
      proc.stdout!.on('data',(chunk:Buffer)=>{
        const parts=(lines+chunk.toString()).split(/\r?\n/);lines=parts.pop()??'';
        for(const line of parts){
          if(line==='INSIGHT_HOST_READY'){ready?.();continue;}
          if(!line.startsWith('INSIGHT_HOST '))continue;
          let reply:{id?:unknown;value?:unknown;error?:unknown;message?:unknown;recycle?:unknown};
          try{reply=JSON.parse(line.slice(13));}catch{continue;}
          const waiting=pending.get(Number(reply.id));if(!waiting)continue;
          pending.delete(Number(reply.id));clearTimeout(waiting.timer);
          if(reply.error!==undefined){const error=hostError(reply);if(process.env.INSIGHT_NATIVE_DEBUG)error.message+='\n'+host.stderr.text.slice(-4000);waiting.reject(error);}
          else waiting.resolve(reply.value);
          if(reply.recycle===true)this.retire(host);
          this.settled(host);
        }
      });
      void exited.then(()=>{
        this.live.delete(host);if(host.idle)clearTimeout(host.idle);
        const failure=this.died(host,'The Ghidra native host exited');
        for(const [id,waiting] of pending){pending.delete(id);clearTimeout(waiting.timer);waiting.reject(failure);}
        return rm(temp,{recursive:true,force:true}).catch(()=>{});
      });
      proc.once('error',()=>{});
      await readyLine;
      this.live.add(host);this.settled(host);return host;
    }catch(error){
      if(child&&child.exitCode===null&&child.signalCode===null){child.kill('SIGKILL');await new Promise(r=>child!.once('close',r));}
      await rm(temp,{recursive:true,force:true}).catch(()=>{});throw error;
    }
  }
  private died(host:Running,what:string){
    const tail=host.stderr.text.split(/\r?\n/).map(l=>l.trim()).filter(Boolean).slice(-6).join(' | ');
    const error=nativeError('failed',what+(tail?': '+tail.slice(-1500):'.'));
    if(process.env.INSIGHT_NATIVE_DEBUG)error.message+='\n'+host.stderr.text.slice(-4000);
    return error;
  }
  /** A host in doubt takes no new requests and exits once its running requests are done; they are never cut off. */
  private retire(host:Running){
    if(!this.live.delete(host))return;
    // Its leftovers (open files of a working copy) end with its process: the next host starts after it is gone,
    // unless it still runs other requests (those may take hours and must not hold everyone else up).
    if(!host.pending.size)this.retiring=host.exited;
    host.child.stdin?.end();
  }
  /** A host with a request over its time limit: no new requests; stopped once its other requests are answered. */
  private doom(host:Running){
    this.live.delete(host);host.doomed=true;
    if(!host.pending.size&&host.child.exitCode===null&&host.child.signalCode===null)host.child.kill('SIGKILL');
  }
  /** While requests are pending the host keeps the owner process alive; an idle host does not. */
  private reference(host:Running){
    host.child.ref();
    for(const stream of [host.child.stdin,host.child.stdout,host.child.stderr])(stream as {ref?:()=>void}|null)?.ref?.();
  }
  private settled(host:Running){
    if(host.pending.size)return;
    if(host.doomed){this.doom(host);return;}
    host.child.unref();
    for(const stream of [host.child.stdin,host.child.stdout,host.child.stderr])(stream as {unref?:()=>void}|null)?.unref?.();
    if(!this.live.has(host))return;
    if(host.idle)clearTimeout(host.idle);
    host.idle=setTimeout(()=>{host.idle=undefined;if(this.live.has(host)&&!host.pending.size){this.live.delete(host);host.child.stdin?.end();}},this.idleMs);host.idle.unref();
  }
}

/** Operations that stage files (a temporary Ghidra project, the input copy) in a private scratch directory. */
const scratchOperations=new Set(['import','export']);
/** Runs one InsightWcOps request in the host; import and export get a private scratch directory. */
export async function runOperation(host:NativeHost,r:NativeRuntime,request:Record<string,unknown>,timeoutMs=host.operationMs):Promise<Record<string,unknown>>{
  let temp:string|undefined;
  if(scratchOperations.has(String(request.operation))){await mkdir(r.temp,{recursive:true});temp=await mkdtemp(join(r.temp,'op-'));}
  try{
    const value=await host.call({kind:'op',request:temp?{...request,temp}:request},timeoutMs);
    if(!value||typeof value!=='object'||Array.isArray(value))throw nativeError('failed','Malformed native answer.');
    return value as Record<string,unknown>;
  }finally{if(temp)await rm(temp,{recursive:true,force:true}).catch(()=>{});}
}
/** Runs one file-level helper (`<main>.run(request)`) in the host; returns its value. */
export async function runHelper(host:NativeHost,main:string,request:Record<string,unknown>,timeoutMs=host.operationMs):Promise<unknown>{
  if(!/^Insight[A-Za-z]+$/.test(main))throw nativeError('invalid','Unsupported native helper.');
  try{return await host.call({kind:'helper',main,request},timeoutMs);}
  catch(error){(error as Error).message=main+' failed: '+(error as Error).message;throw error;}
}
