// The long-lived Ghidra JVMs of a native layer (#161): working-copy operations and file-level helpers run here, so a
// command pays no JVM start. A small pool per JvmNativeGhidra; hosts start on demand and exit when idle or when their owner goes.
import {spawn,type ChildProcess} from 'node:child_process';
import {mergeAudit,type MergeAudit} from '../merge-audit.js';
import {mkdir,mkdtemp,rm} from 'node:fs/promises';
import {join} from 'node:path';
import {javaClasspathArguments} from '../tool-runtime/java-arguments.js';
import {jvmArguments,jvmEnvironment,nativeError,Tail,type NativeCode,type NativeRuntime} from './jvm.js';
import type {NativeCall} from './contract.js';

/** A host stops this long after its last answer; the next request starts it again. */
export const NATIVE_HOST_IDLE_MS=10*60_000;
/** Hosts per native layer unless the profile says otherwise (`nativeHosts`). */
export const NATIVE_HOSTS=2;

export type HostRequest={kind:'op';request:Record<string,unknown>}|{kind:'helper';main:string;request:Record<string,unknown>}|{kind:'wheels';args:string[]};
interface Pending {resolve:(value:unknown)=>void;reject:(error:Error)=>void;progress?:MergeAudit}
interface Running {child:ChildProcess;temp:string;stderr:Tail;pending:Map<number,Pending>;exited:Promise<void>;idle?:NodeJS.Timeout}

const codes:readonly NativeCode[]=['busy','not_found','modified','invalid','unavailable','failed'];
/** An `{error,message}` answer as a native error; `prefix` names a helper. */
export function hostError(reply:{error?:unknown;message?:unknown},prefix=''){
  const code=codes.find(c=>c===reply.error)??'failed',message=String(reply.message??reply.error);
  return nativeError(code,prefix?prefix+' failed: '+message:message);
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
  /**
   * Sends one request to the least busy host and returns its value. There is no time limit (#191): a Ghidra operation
   * takes as long as it takes, and the host's exit fails what it still holds.
   */
  async call(request:HostRequest,call:NativeCall={}):Promise<unknown>{
    call.signal?.throwIfAborted();
    const host=this.pick()??await this.launched();
    if(host.idle){clearTimeout(host.idle);host.idle=undefined;}
    const id=this.next++;
    let progress:MergeAudit|undefined=call.progress;
    if(!progress&&request.kind==='op'&&request.request.operation==='checkin')progress=mergeAudit.getStore();
    if(progress&&request.kind!=='wheels')request={...request,request:{...request.request,traceMerge:true}};
    const answer=new Promise<unknown>((resolve,reject)=>{host.pending.set(id,{resolve,reject,progress});});
    this.reference(host);
    host.child.stdin!.write(JSON.stringify({id,...request})+'\n');
    // A cancelled caller (#220): the host cancels the request's monitor, and the request answers soon after.
    const cancel=()=>{if(host.pending.has(id))host.child.stdin!.write(JSON.stringify({id,kind:'cancel'})+'\n');};
    call.signal?.addEventListener('abort',cancel,{once:true});
    // Aborted while a host started: the listener above never fires.
    if(call.signal?.aborted)cancel();
    return answer.finally(()=>call.signal?.removeEventListener('abort',cancel));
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
      let lines='',ready:(()=>void)|undefined;
      const readyLine=new Promise<void>((resolve,reject)=>{
        ready=resolve;
        void exited.then(()=>{reject(this.died(host,'The Ghidra native host exited during startup'));});
      });
      proc.stdout!.setEncoding('utf8').on('data',(chunk:string)=>{
        const parts=(lines+chunk.toString()).split(/\r?\n/);lines=parts.pop()??'';
        for(const line of parts){
          if(line==='INSIGHT_HOST_READY'){ready?.();continue;}
          if(!line.startsWith('INSIGHT_HOST '))continue;
          let reply:{id?:unknown;value?:unknown;error?:unknown;message?:unknown;recycle?:unknown;phase?:string;data?:Record<string,unknown>};
          try{reply=JSON.parse(line.slice(13));}catch{continue;}
          const waiting=pending.get(Number(reply.id));if(!waiting)continue;
          if(reply.phase){waiting.progress?.(reply.phase,reply.data);continue;}
          pending.delete(Number(reply.id));
          if(reply.error!==undefined){const error=hostError(reply);if(process.env.INSIGHT_NATIVE_DEBUG)error.message+='\n'+host.stderr.text;waiting.reject(error);}
          else waiting.resolve(reply.value);
          if(reply.recycle===true)this.retire(host);
          this.settled(host);
        }
      });
      void exited.then(()=>{
        this.live.delete(host);if(host.idle)clearTimeout(host.idle);
        const failure=this.died(host,'The Ghidra native host exited');
        for(const [id,waiting] of pending){pending.delete(id);waiting.reject(failure);}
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
    const tail=host.stderr.text.trim();
    return nativeError('failed',what+(tail?': '+tail:'.'));
  }
  /** A host in doubt takes no new requests and exits once its running requests are done; they are never cut off. */
  private retire(host:Running){
    if(!this.live.delete(host))return;
    // Its leftovers (open files of a working copy) end with its process: the next host starts after it is gone,
    // unless it still runs other requests (those may take hours and must not hold everyone else up).
    if(!host.pending.size)this.retiring=host.exited;
    host.child.stdin?.end();
  }
  /** While requests are pending the host keeps the owner process alive; an idle host does not. */
  private reference(host:Running){
    host.child.ref();
    for(const stream of [host.child.stdin,host.child.stdout,host.child.stderr])(stream as {ref?:()=>void}|null)?.ref?.();
  }
  private settled(host:Running){
    if(host.pending.size)return;
    host.child.unref();
    for(const stream of [host.child.stdin,host.child.stdout,host.child.stderr])(stream as {unref?:()=>void}|null)?.unref?.();
    if(!this.live.has(host))return;
    if(host.idle)clearTimeout(host.idle);
    host.idle=setTimeout(()=>{host.idle=undefined;if(this.live.has(host)&&!host.pending.size){this.live.delete(host);host.child.stdin?.end();}},this.idleMs);host.idle.unref();
  }
}

/** Operations that stage files (a temporary Ghidra project, the input copy) in a private scratch directory. */
const scratchOperations=new Set(['import']);
/** Runs one InsightWcOps request in the host; import and export get a private scratch directory. */
export async function runOperation(host:NativeHost,r:NativeRuntime,request:Record<string,unknown>):Promise<Record<string,unknown>>{
  let temp:string|undefined;
  if(scratchOperations.has(String(request.operation))){await mkdir(r.temp,{recursive:true});temp=await mkdtemp(join(r.temp,'op-'));}
  try{
    return await host.call({kind:'op',request:temp?{...request,temp}:request}) as Record<string,unknown>;
  }finally{if(temp)await rm(temp,{recursive:true,force:true}).catch(()=>{});}
}
/** Runs one file-level helper (`<main>.run(request)`) in the host; returns its value. */
export async function runHelper(host:NativeHost,main:string,request:Record<string,unknown>,call?:NativeCall):Promise<unknown>{
  try{return await host.call({kind:'helper',main,request},call);}
  catch(error){(error as Error).message=main+' failed: '+(error as Error).message;throw error;}
}
