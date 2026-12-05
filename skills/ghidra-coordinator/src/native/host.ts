// The long-lived Ghidra JVM of a native layer (#161): working-copy operations and file-level helpers run here, so a
// command pays no JVM start. One host per JvmNativeGhidra; it starts on demand and exits when idle or when its owner goes.
import {spawn,type ChildProcess} from 'node:child_process';
import {mkdir,mkdtemp,rm} from 'node:fs/promises';
import {join} from 'node:path';
import {javaClasspathArguments} from '../tool-runtime/java-arguments.js';
import {jvmArguments,jvmEnvironment,nativeError,Tail,type NativeCode,type NativeRuntime} from './jvm.js';

/** A host stops this long after its last answer; the next request starts it again. */
export const NATIVE_HOST_IDLE_MS=10*60_000;

export type HostRequest={kind:'op';request:Record<string,unknown>}|{kind:'helper';main:string;request:Record<string,unknown>}|{kind:'wheels';args:string[]};
interface Pending {resolve:(value:unknown)=>void;reject:(error:Error)=>void;timer:NodeJS.Timeout}
interface Running {child:ChildProcess;temp:string;stderr:Tail;pending:Map<number,Pending>;exited:Promise<void>}

const codes:readonly NativeCode[]=['busy','not_found','modified','invalid','unavailable','failed'];
/** An `{error,message}` answer as a native error; `prefix` names a helper. */
export function hostError(reply:{error?:unknown;message?:unknown},prefix=''){
  const code=codes.find(c=>c===reply.error)??'failed',message=String(reply.message??reply.error);
  return nativeError(code,prefix?prefix+' failed: '+message.slice(0,1000):message);
}

export class NativeHost {
  private current?:Running;
  private starting?:Promise<Running>;
  private next=1;
  private idle?:NodeJS.Timeout;
  private retiring?:Promise<void>;
  /** `launch` is a test seam: the command that runs the host (default: InsightNativeHost in the runtime's Java). */
  constructor(private readonly runtime:NativeRuntime,private readonly idleMs=NATIVE_HOST_IDLE_MS,
    private readonly launch?:(temp:string)=>{command:string;args:string[]}){}

  /** PID of the running host, if any (diagnostics and tests). */
  get pid(){return this.current?.child.pid;}

  /**
   * Sends one request and returns its value. A host that exceeds `timeoutMs` is stopped (with every request it was
   * running) because a Java thread cannot be stopped safely; the next request starts a new host.
   */
  async call(request:HostRequest,timeoutMs:number):Promise<unknown>{
    const host=await this.host();
    if(this.idle){clearTimeout(this.idle);this.idle=undefined;}
    const id=this.next++;
    const answer=new Promise<unknown>((resolve,reject)=>{
      const timer=setTimeout(()=>{
        const late=host.pending.get(id);if(!late)return;
        host.pending.delete(id);late.reject(nativeError('timeout',`The Ghidra operation exceeded ${Math.round(timeoutMs/1000)} seconds; the native host was stopped.`));
        this.kill(host);
      },timeoutMs);
      host.pending.set(id,{resolve,reject,timer});
    });
    this.reference(host);
    host.child.stdin!.write(JSON.stringify({id,...request})+'\n');
    return answer;
  }

  /** Ends the host: running operations finish, then it exits. */
  async close(){
    if(this.idle){clearTimeout(this.idle);this.idle=undefined;}
    const host=this.current??await this.starting?.catch(()=>undefined);
    if(!host)return;
    host.child.stdin?.end();await host.exited;
  }

  private host():Promise<Running>{
    if(this.current&&this.current.child.exitCode===null&&this.current.child.signalCode===null)return Promise.resolve(this.current);
    return this.starting??=this.start().finally(()=>{this.starting=undefined;});
  }
  private async start():Promise<Running>{
    if(this.retiring){const previous=this.retiring;this.retiring=undefined;await previous;}
    const r=this.runtime;await mkdir(r.temp,{recursive:true});const temp=await mkdtemp(join(r.temp,'host-'));
    let child:ChildProcess|undefined;
    try{
      const {command,args}=this.launch?.(temp)??{command:r.java,args:await javaClasspathArguments(temp,'ghidra',r.java,jvmArguments(r,temp,'InsightNativeHost'))};
      child=spawn(command,args,{cwd:temp,windowsHide:true,stdio:['pipe','pipe','pipe'],env:jvmEnvironment(temp)});
      const proc=child,stderr=new Tail(),pending=new Map<number,Pending>();
      proc.stdin!.on('error',()=>{});proc.stderr!.on('data',c=>stderr.push(c));
      const exited=new Promise<void>(resolve=>proc.once('close',()=>resolve()));
      const host:Running={child:proc,temp,stderr,pending,exited};
      let lines='',ready:(()=>void)|undefined,timer:NodeJS.Timeout|undefined;
      const readyLine=new Promise<void>((resolve,reject)=>{
        ready=()=>{clearTimeout(timer);resolve();};
        timer=setTimeout(()=>reject(nativeError('timeout','The Ghidra native host did not start in 3 minutes.')),180_000);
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
        if(this.current===host)this.current=undefined;
        const failure=this.died(host,'The Ghidra native host exited');
        for(const [id,waiting] of pending){pending.delete(id);clearTimeout(waiting.timer);waiting.reject(failure);}
        return rm(temp,{recursive:true,force:true}).catch(()=>{});
      });
      proc.once('error',()=>{});
      await readyLine;
      this.current=host;this.settled(host);return host;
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
  /** A host in doubt takes no new requests and exits once its running requests are done. */
  private retire(host:Running){
    if(this.current===host)this.current=undefined;
    // Its leftovers (open files of a working copy) end with its process: the next host starts after it is gone,
    // unless it still runs other requests (those may take hours and must not hold everyone else up).
    if(!host.pending.size)this.retiring=host.exited;
    host.child.stdin?.end();
  }
  /** A stopped host takes no new requests, even before its process is gone. */
  private kill(host:Running){
    if(this.current===host)this.current=undefined;
    if(host.child.exitCode===null&&host.child.signalCode===null)host.child.kill('SIGKILL');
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
    if(this.current!==host)return;
    if(this.idle)clearTimeout(this.idle);
    this.idle=setTimeout(()=>{this.idle=undefined;if(this.current===host&&!host.pending.size)host.child.stdin?.end();},this.idleMs);this.idle.unref();
  }
}

/** Operations that stage files (a temporary Ghidra project, the input copy) in a private scratch directory. */
const scratchOperations=new Set(['import','export']);
/** Runs one InsightWcOps request in the host; import and export get a private scratch directory. */
export async function runOperation(host:NativeHost,r:NativeRuntime,request:Record<string,unknown>,timeoutMs=1_800_000):Promise<Record<string,unknown>>{
  let temp:string|undefined;
  if(scratchOperations.has(String(request.operation))){await mkdir(r.temp,{recursive:true});temp=await mkdtemp(join(r.temp,'op-'));}
  try{
    const value=await host.call({kind:'op',request:temp?{...request,temp}:request},timeoutMs);
    if(!value||typeof value!=='object'||Array.isArray(value))throw nativeError('failed','Malformed native answer.');
    return value as Record<string,unknown>;
  }finally{if(temp)await rm(temp,{recursive:true,force:true}).catch(()=>{});}
}
/** Runs one file-level helper (`<main>.run(request)`) in the host; returns its value. */
export async function runHelper(host:NativeHost,main:string,request:Record<string,unknown>,timeoutMs=1_800_000):Promise<unknown>{
  if(!/^Insight[A-Za-z]+$/.test(main))throw nativeError('invalid','Unsupported native helper.');
  try{return await host.call({kind:'helper',main,request},timeoutMs);}
  catch(error){(error as Error).message=main+' failed: '+(error as Error).message;throw error;}
}
