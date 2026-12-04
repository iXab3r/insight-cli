import {mkdir,writeFile} from 'node:fs/promises';
import {dirname,join} from 'node:path';
import {randomUUID} from 'node:crypto';
import {CliError} from '@eyeauras/cli-factory';
import {launchProcess,type TrackedChild} from './tool-runtime/supervisor.js';
import {withToolUse} from './tool-runtime/store.js';
import {timed} from './internal-timing.js';
import {parseDomainJson} from './json.js';

export type ServiceRole='publisher'|'reader';
export interface ServiceLaunch {directory:string;installation:string;executable:string;arguments:string[];environment:Record<string,string|undefined>;root:string}
export interface ServiceOptions {readyMs?:number;queueMs?:number;terminateMs?:number}
interface Pending {id:string;resolve:(value:Record<string,unknown>)=>void;reject:(error:Error)=>void;timer:NodeJS.Timeout;stderrFrom:number;requestFile:string}
const maximumPerKey=2,lineLimit=1024*1024,stderrLimit=65536,failureLimit=3,disabledMs=300000;
/** A request that was never written to a service; it may run elsewhere without any outcome ambiguity. */
class NotSent extends Error {}
/** A start that failed; its process (possibly with an unproved exit) stays tracked until its exit is proved. */
class StartFailed extends Error {service?:Service;}
const failure=(message:string,code:string,result?:unknown)=>new CliError(message,{code,...(result?{result}:{})});

/**
 * One long-lived trusted native service JVM (InsightNativeService.java). Requests name an owned request file
 * and are answered in order. A dispatched request that times out, is cancelled, breaks the protocol or loses
 * its service terminates the whole service first (with escalation, like a one-shot helper); only then is it
 * reported, and an unproved termination is reported as such. A request still queued is never sent elsewhere
 * silently: it is reported as not sent, which callers may retry on another service or a one-shot helper.
 */
class Service {
  busy=0;dead=false;draining=false;
  private buffer='';private stderr:Buffer[]=[];private stderrTotal=0;private stderrStart=0;
  private inflight:Pending|undefined;private queue:Promise<unknown>=Promise.resolve();
  private terminating:Promise<'exited'|'unverified'>|undefined;
  private constructor(readonly role:ServiceRole,readonly key:string,private readonly child:TrackedChild,private readonly launch:ServiceLaunch,private readonly secrets:string[]){
    this.exited=new Promise<void>(resolve=>child.once('exit',()=>resolve()));this.drained=new Promise<void>(resolve=>child.once('close',()=>resolve()));
  }
  static async start(role:ServiceRole,key:string,launch:ServiceLaunch,readyMs:number):Promise<Service>{
    await mkdir(launch.root,{recursive:true,mode:0o700});
    const child=await launchProcess(launch.directory,{tool:'ghidra',role:'native-'+role,installation:launch.installation},launch.executable,launch.arguments,
      {cwd:launch.root,env:launch.environment,windowsHide:true,stdio:['pipe','pipe','pipe']});
    const secrets=Object.entries(launch.environment).filter(([name,value])=>/TOKEN|PASSWORD|SECRET|KEY/i.test(name)&&value&&value.length>=4).map(([,value])=>value!);
    const service=new Service(role,key,child,launch,secrets);
    try{await service.ready(readyMs);return service;}
    catch(error){await service.terminate();throw Object.assign(new StartFailed(error instanceof Error?error.message:'Native service start failed.'),{service,cause:error});}
  }
  private redact(text:string){for(const secret of this.secrets)text=text.split(secret).join('[redacted]');return text;}
  private ready(readyMs:number){
    const child=this.child;
    return new Promise<void>((resolve,reject)=>{
      let started=false;
      const timer=setTimeout(()=>reject(failure('Native service did not become ready.','tool.timeout')),readyMs);timer.unref();
      child.stderr!.on('data',(chunk:Buffer)=>{this.stderr.push(chunk);this.stderrTotal+=chunk.length;
        while(this.stderr.length>1&&this.stderrTotal-this.stderrStart-this.stderr[0]!.length>stderrLimit){this.stderrStart+=this.stderr.shift()!.length;}});
      child.stdout!.setEncoding('utf8');
      child.stdout!.on('data',(chunk:string)=>{
        this.buffer+=chunk;let index;
        while((index=this.buffer.indexOf('\n'))>=0){
          const line=this.buffer.slice(0,index).trim();this.buffer=this.buffer.slice(index+1);if(!line)continue;
          if(line.length>lineLimit){void this.abort('tool.output.limit');return;}
          // Same number handling as one-shot helper output: unsafe integers stay exact strings.
          let message:Record<string,unknown>;try{message=parseDomainJson(line) as Record<string,unknown>;}catch{void this.abort('coordinator.malformed');return;}
          if(!started){
            if(message.state==='ready'){started=true;clearTimeout(timer);resolve();continue;}
            clearTimeout(timer);reject(failure('Native service could not initialize.','tool.exit.code'));void this.terminate();return;
          }
          const waiter=this.inflight;
          if(!waiter||message.id!==waiter.id||!message.result||typeof message.result!=='object'){void this.abort('coordinator.malformed');return;}
          // A service that announces its exit takes no further request: queued ones are then never sent.
          if(message.closing===true)this.dead=true;
          this.inflight=undefined;clearTimeout(waiter.timer);void this.retain(waiter);waiter.resolve(message.result as Record<string,unknown>);
        }
        if(this.buffer.length>lineLimit)void this.abort('tool.output.limit');
      });
      child.once('exit',()=>{clearTimeout(timer);this.dead=true;if(!started)reject(failure('Native service exited before it was ready.','tool.exit.code'));void this.abortDrained();});
      child.stdin!.on('error',()=>{void this.abortDrained();});
    });
  }
  private readonly exited:Promise<void>;private readonly drained:Promise<void>;
  /**
   * A service whose process ended (or whose input broke) fails its request only after its output drained: exit,
   * then closed stdio, each bounded, so the failure carries all of that request's output.
   */
  private async abortDrained(){
    this.dead=true;
    const bounded=(promise:Promise<void>)=>Promise.race([promise,new Promise<void>(resolve=>setTimeout(resolve,1000).unref())]);
    if(!this.exitedNow())await bounded(this.exited);
    await bounded(this.drained);
    return this.abort('tool.exit.code');
  }
  /** Per-request stderr beside its request file, bounded and redacted, as one-shot helpers retained it. */
  private requestStderr(waiter:Pending){return this.redact(Buffer.concat(this.stderr).subarray(Math.max(0,waiter.stderrFrom-this.stderrStart)).toString('utf8')).slice(-stderrLimit);}
  private async retain(waiter:Pending){
    try{
      const text=this.requestStderr(waiter);
      if(text)await writeFile(join(dirname(waiter.requestFile),'service-stderr.log'),text.slice(-stderrLimit),{mode:0o600});
    }catch{/* Diagnostics never change an outcome. */}
  }
  /** The process ID while this service can still serve requests (not dead or draining). */
  get servingPid(){return this.dead||this.draining?undefined:this.child.pid;}
  /** The process has exited by now (a termination once reported unverified may have completed since). */
  exitedNow(){return this.child.exitCode!==null||this.child.signalCode!==null;}
  /** Terminate with escalation; the result says whether the exit was proved. */
  terminate():Promise<'exited'|'unverified'>{
    this.dead=true;
    return this.terminating??=(async()=>{
      const exited=()=>this.child.exitCode!==null||this.child.signalCode!==null;
      const closed=async(ms:number)=>{if(exited())return true;await Promise.race([this.child.toolClosed?.catch(()=>{}),new Promise(resolve=>setTimeout(resolve,ms).unref())]);return exited();};
      if(!exited()){try{this.child.stdin!.end();}catch{/* Closed. */}try{this.child.kill('SIGTERM');}catch{/* Gone. */}}
      if(!await closed(5000)){try{this.child.kill('SIGKILL');}catch{/* Gone. */}}
      const proved=await closed(5000);
      try{await writeFile(join(this.launch.root,'stderr.log'),this.redact(Buffer.concat(this.stderr).toString('utf8')),{mode:0o600});}catch{/* Diagnostics only. */}
      return proved?'exited':'unverified';
    })();
  }
  /** End the service; its dispatched request (if any) is reported only after the termination result. */
  private async abort(code:string){
    const waiter=this.inflight;this.inflight=undefined;
    const result=await this.terminate();
    if(waiter){clearTimeout(waiter.timer);void this.retain(waiter);
      // Only this request's own output is attached, so a failure is never classified by an earlier request's output.
      const stderr=this.requestStderr(waiter);
      waiter.reject(result==='unverified'?failure('Tool termination could not be verified; its process record blocks removal.','tool.termination.unverified',{diagnostics:this.launch.root,stderr}):
        failure(code==='coordinator.malformed'?'Native server operation returned malformed content.':'Tool execution did not complete successfully: '+code.replace(/^tool\./,'').replaceAll('.','_')+'.',code,{diagnostics:this.launch.root,stderr}));}
  }
  call(requestFile:string,timeoutMs:number,signal:AbortSignal,queueMs:number):Promise<Record<string,unknown>>{
    this.busy++;
    let dispatched=false,cancelled=false,queued:NodeJS.Timeout|undefined,queuedAbort:(()=>void)|undefined;
    // Waiting in the queue is bounded and cancellable; such a request was never sent.
    const notSent=new Promise<never>((_ok,reject)=>{
      queued=setTimeout(()=>{if(!dispatched){cancelled=true;reject(new NotSent('queue'));}},queueMs);queued.unref();
      queuedAbort=()=>{if(!dispatched){cancelled=true;reject(new NotSent('cancelled'));}};signal.addEventListener('abort',queuedAbort,{once:true});
    });
    notSent.catch(()=>{});
    const run=this.queue.then(async()=>{
      clearTimeout(queued);signal.removeEventListener('abort',queuedAbort!);
      if(cancelled)throw new NotSent('abandoned');
      if(this.dead)throw new NotSent('dead');
      const lease=await withToolUse(this.launch.directory,'ghidra',async()=>undefined);
      try{
        // Until its line is written the request is not sent: a cancellation or a dead service here is safe.
        if(signal.aborted)throw new NotSent('cancelled');
        if(this.dead)throw new NotSent('dead');
        dispatched=true;
        return await new Promise<Record<string,unknown>>((resolve,reject)=>{
          const id=randomUUID();
          const timer=setTimeout(()=>{void this.abort('tool.timeout');},timeoutMs);timer.unref();
          const abort=()=>{void this.abort('tool.cancelled');};signal.addEventListener('abort',abort,{once:true});
          const done=<T>(settle:(value:T)=>void)=>(value:T)=>{signal.removeEventListener('abort',abort);settle(value);};
          this.inflight={id,timer,requestFile,stderrFrom:this.stderrTotal,resolve:done(resolve),reject:done(reject)};
          try{this.child.stdin!.write(JSON.stringify({id,request:requestFile})+'\n');}catch{void this.abortDrained();}
        });
      }finally{lease.release();}
    });
    this.queue=run.catch(()=>{});
    return Promise.race([run,notSent]).finally(()=>{this.busy--;if(this.draining&&this.busy===0)void this.terminate();});
  }
  /** Retire after the queued requests finish (credential key replaced). */
  drain(){if(this.busy===0)void this.terminate();else this.draining=true;}
}

/**
 * Long-lived native services of one profile owner: per role and credential key at most two services, requests
 * per service in order. Undefined from `call` means nothing was sent and a one-shot helper must run it.
 */
export class NativeServices {
  private readonly pools=new Map<string,Service[]>();
  private readonly starting=new Map<string,Promise<Service>[]>();
  private closed=false;private failures=0;private disabledUntil=0;
  /** Services out of rotation (dead, draining) whose exit is not proved yet; still tracked until it is. */
  private readonly retired=new Set<Service>();
  constructor(private readonly options:ServiceOptions={}){}
  async call(role:ServiceRole,key:string,launch:()=>Promise<ServiceLaunch>,requestFile:string,timeoutMs:number,signal:AbortSignal):Promise<Record<string,unknown>|undefined>{
    // Services of a previous credential key drain and stop; they never take requests of another key.
    for(const [name,pool] of this.pools)if(name.startsWith(role+':')&&name!==role+':'+key)for(const service of pool)service.drain();
    for(let attempt=0;attempt<3;attempt++){
      if(this.closed||Date.now()<this.disabledUntil)return;
      const service=await this.pick(role,key,launch);if(!service)return;
      try{return await timed('native.service',role,()=>service.call(requestFile,timeoutMs,signal,this.options.queueMs??5000));}
      catch(error){
        if(!(error instanceof NotSent))throw error;
        // Distinct from a cancelled dispatched request: this one provably never reached a service.
        if(error.message==='cancelled')throw failure('Native operation was cancelled before it was sent.','tool.notSent');
        // Both services stayed busy: run it in parallel as a one-shot helper, as before services existed.
        if(error.message==='queue')return;
      }
    }
  }
  private async pick(role:ServiceRole,key:string,launch:()=>Promise<ServiceLaunch>):Promise<Service|undefined>{
    const name=role+':'+key;let pool=this.pools.get(name);if(!pool){pool=[];this.pools.set(name,pool);}
    // A retired service whose exit is proved holds nothing more: release it rather than keep it until maintenance.
    for(const service of [...this.retired])if(service.busy===0&&service.exitedNow())this.retired.delete(service);
    for(let index=pool.length-1;index>=0;index--)if(pool[index]!.dead||pool[index]!.draining){this.retired.add(pool[index]!);pool.splice(index,1);}
    const idle=pool.find(service=>service.busy===0);if(idle)return idle;
    const starting=this.starting.get(name)??[];this.starting.set(name,starting);
    if(pool.length+starting.length<maximumPerKey){
      // No idle service and room in the pool: this caller starts its own.
      const start=timed('native.service.start',role,async()=>Service.start(role,key,await launch(),this.options.readyMs??180000));
      starting.push(start);const current=pool;
      try{
        const service=await start;this.failures=0;
        if(this.closed){void service.terminate();return;}
        current.push(service);return service;
      }catch(error){
        if(error instanceof StartFailed&&error.service)this.retired.add(error.service);
        // Repeated start failures leave one-shot helpers in charge for a while, never for the owner's lifetime.
        if(++this.failures>=failureLimit){this.disabledUntil=Date.now()+disabledMs;this.failures=0;}
        return;
      }finally{starting.splice(starting.indexOf(start),1);}
    }
    const live=pool.filter(service=>!service.dead&&!service.draining);
    if(live.length)return live.reduce((best,service)=>service.busy<best.busy?service:best,live[0]!);
    // Both members are still starting: wait for one of them.
    try{const service=await Promise.any(starting);return this.closed||service.dead?undefined:service;}catch{return;}
  }
  /**
   * Stop idle services now and await their proved exit; true only when nothing remains running or starting.
   * Busy services are left untouched (no draining), so a refused maintenance attempt costs nothing later.
   */
  /** Process IDs of this owner's services that are tracked and still serving; every other service must prove its exit. */
  servingPids(role:ServiceRole){return new Set([...this.pools.entries()].filter(([name])=>name.startsWith(role+':')).flatMap(([,pool])=>pool.map(service=>service.servingPid)).filter((pid):pid is number=>pid!==undefined));}
  async stopIdle():Promise<boolean>{
    for(const pool of this.pools.values())for(const service of [...pool])if(service.busy===0){
      // Concurrent picks may have moved it meanwhile; never remove by a missing index.
      const index=pool.indexOf(service);if(index>=0)pool.splice(index,1);this.retired.add(service);
    }
    for(const service of [...this.retired])if(service.busy===0&&(await service.terminate()==='exited'||service.exitedNow()))this.retired.delete(service);
    // Recount after the awaits: anything busy, starting, or with an unproved exit keeps the profile busy.
    return [...this.starting.values()].every(list=>list.length===0)&&[...this.pools.values()].every(pool=>pool.length===0)&&this.retired.size===0;
  }
  /** Close for good: no further requests are accepted and every service terminates. */
  async stop(){
    this.closed=true;
    const all=[...this.pools.values()].flat().concat([...this.retired]);this.pools.clear();this.retired.clear();
    for(const start of [...this.starting.values()].flat())try{all.push(await start);}catch{/* Never started. */}
    this.starting.clear();
    await Promise.all(all.map(service=>service.terminate()));
  }
}
