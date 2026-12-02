import {mkdir,writeFile} from 'node:fs/promises';
import {join} from 'node:path';
import {randomUUID} from 'node:crypto';
import {CliError} from '@eyeauras/cli-factory';
import {launchProcess,type TrackedChild} from './tool-runtime/supervisor.js';
import {withToolUse} from './tool-runtime/store.js';
import {timed} from './internal-timing.js';
import {parseDomainJson} from './json.js';

export type ServiceRole='publisher'|'reader';
export interface ServiceLaunch {directory:string;installation:string;executable:string;arguments:string[];environment:Record<string,string|undefined>;root:string}
interface Pending {resolve:(value:Record<string,unknown>)=>void;reject:(error:Error)=>void;timer:NodeJS.Timeout}
const maximumPerRole=2,readyMs=180000,stderrLimit=65536;
/** A request that was never written to a service; it may be sent elsewhere without any outcome ambiguity. */
class NotSent extends Error {}

/**
 * One long-lived trusted native service JVM (see InsightNativeService.java). Requests are written as one line
 * naming an owned request file and answered in order. A timeout, cancellation or exit kills the service: its
 * in-flight request then has exactly the outcome a killed one-shot helper had, and the next call starts anew.
 */
class Service {
  busy=0;dead=false;private buffer='';private stderr:Buffer[]=[];private stderrBytes=0;
  private readonly pending=new Map<string,Pending>();private queue:Promise<unknown>=Promise.resolve();
  private constructor(readonly role:ServiceRole,readonly key:string,private readonly child:TrackedChild,private readonly root:string,private readonly secrets:string[],private readonly release:()=>void){}
  static async start(role:ServiceRole,key:string,launch:ServiceLaunch,signal:AbortSignal):Promise<Service>{
    await mkdir(launch.root,{recursive:true,mode:0o700});
    const lease=await withToolUse(launch.directory,'ghidra',async()=>undefined,signal);
    let service:Service|undefined;
    try{
      const child=await launchProcess(launch.directory,{tool:'ghidra',role:'native-'+role,installation:launch.installation},launch.executable,launch.arguments,
        {cwd:launch.root,env:launch.environment,windowsHide:true,stdio:['pipe','pipe','pipe']});
      const secrets=Object.entries(launch.environment).filter(([key,value])=>/TOKEN|PASSWORD|SECRET|KEY/i.test(key)&&value&&value.length>=4).map(([,value])=>value!);
      service=new Service(role,key,child,launch.root,secrets,lease.release);
      await service.ready();return service;
    }catch(error){if(service)await service.stop();else lease.release();throw error;}
  }
  private ready(){
    const child=this.child;
    return new Promise<void>((resolve,reject)=>{
      const timer=setTimeout(()=>reject(new CliError('Native service did not become ready.',{code:'tool.timeout'})),readyMs);timer.unref();
      child.stderr!.on('data',(chunk:Buffer)=>{if(this.stderrBytes<stderrLimit){this.stderr.push(chunk);this.stderrBytes+=chunk.length;}});
      child.stdout!.setEncoding('utf8');
      child.stdout!.on('data',(chunk:string)=>{
        this.buffer+=chunk;let index;
        while((index=this.buffer.indexOf('\n'))>=0){
          const line=this.buffer.slice(0,index).trim();this.buffer=this.buffer.slice(index+1);if(!line)continue;
          // Same number handling as one-shot helper output: unsafe integers stay exact strings.
          let message:Record<string,unknown>;try{message=parseDomainJson(line) as Record<string,unknown>;}catch{continue;}
          if(message.state==='ready'){clearTimeout(timer);resolve();continue;}
          if(message.state==='failed'){clearTimeout(timer);reject(new CliError('Native service could not initialize.',{code:'tool.exit.code'}));continue;}
          const waiter=typeof message.id==='string'?this.pending.get(message.id):undefined;
          if(waiter&&message.result&&typeof message.result==='object'){this.pending.delete(message.id as string);clearTimeout(waiter.timer);waiter.resolve(message.result as Record<string,unknown>);}
        }
      });
      child.once('exit',()=>{clearTimeout(timer);this.dead=true;reject(new CliError('Native service exited before it was ready.',{code:'tool.exit.code'}));this.fail(new CliError('Native service exited during a request.',{code:'tool.exit.code'}));void this.retain();this.release();});
      child.stdin!.on('error',()=>{void this.stop();});
    });
  }
  private fail(error:Error){for(const [id,waiter] of this.pending){this.pending.delete(id);clearTimeout(waiter.timer);waiter.reject(error);}}
  /** Bounded stderr diagnostics with credentials redacted, as for one-shot helpers. */
  private async retain(){
    try{let text=Buffer.concat(this.stderr).toString('utf8');for(const secret of this.secrets)text=text.split(secret).join('[redacted]');await writeFile(join(this.root,'stderr.log'),text,{mode:0o600});}
    catch{/* Diagnostics never change an outcome. */}
  }
  call(requestFile:string,timeoutMs:number,signal:AbortSignal):Promise<Record<string,unknown>>{
    this.busy++;
    const run=this.queue.then(()=>new Promise<Record<string,unknown>>((resolve,reject)=>{
      if(this.dead){reject(new NotSent());return;}
      if(signal.aborted){reject(new CliError('Native operation was cancelled before it was sent.',{code:'tool.cancelled'}));return;}
      const id=randomUUID();let reason:'timeout'|'cancelled'|undefined;
      // The in-flight request cannot be interrupted alone: the whole service stops, as a killed helper did.
      const abort=()=>{reason??='cancelled';void this.stop();};signal.addEventListener('abort',abort,{once:true});
      const timer=setTimeout(()=>{reason??='timeout';void this.stop();},timeoutMs);timer.unref();
      this.pending.set(id,{timer,resolve:value=>{signal.removeEventListener('abort',abort);resolve(value);},
        reject:error=>{signal.removeEventListener('abort',abort);
          reject(reason?new CliError('Tool execution did not complete successfully: '+reason+'.',{code:'tool.'+reason,result:{diagnostics:this.root}}):error);}});
      try{this.child.stdin!.write(JSON.stringify({id,request:requestFile})+'\n');}catch{void this.stop();}
    }));
    this.queue=run.catch(()=>{});
    return run.finally(()=>{this.busy--;});
  }
  async stop(){
    if(this.child.exitCode===null&&this.child.signalCode===null){try{this.child.stdin!.end();}catch{/* Already closed. */}try{this.child.kill();}catch{/* Already gone. */}}
    this.dead=true;this.fail(new CliError('Native service stopped.',{code:'tool.exit.code'}));
    await Promise.race([this.child.toolClosed?.catch(()=>{}),new Promise(resolve=>setTimeout(resolve,10000).unref())]);
  }
}

/** Long-lived native services of one profile owner, at most two per role; requests per service run in order. */
export class NativeServices {
  private readonly pools=new Map<ServiceRole,Service[]>();
  private readonly starting=new Map<ServiceRole,Promise<Service>>();
  private disabled=false;
  /**
   * Run one request on a service bound to `key` (server origin, repository and account). Undefined means no
   * service took the request and nothing was sent, so the caller uses a one-shot helper.
   */
  async call(role:ServiceRole,key:string,launch:()=>Promise<ServiceLaunch>,requestFile:string,timeoutMs:number,signal:AbortSignal):Promise<Record<string,unknown>|undefined>{
    for(let attempt=0;attempt<3&&!this.disabled;attempt++){
      const service=await this.pick(role,key,launch,signal);if(!service)return;
      try{return await timed('native.service',role,()=>service.call(requestFile,timeoutMs,signal));}
      catch(error){if(!(error instanceof NotSent))throw error;}
    }
  }
  private async pick(role:ServiceRole,key:string,launch:()=>Promise<ServiceLaunch>,signal:AbortSignal):Promise<Service|undefined>{
    let pool=this.pools.get(role);if(!pool){pool=[];this.pools.set(role,pool);}
    // A service bound to another server, repository or account is never reused.
    for(const service of pool)if(service.key!==key)void service.stop();
    for(let index=pool.length-1;index>=0;index--)if(pool[index]!.dead||pool[index]!.key!==key)pool.splice(index,1);
    const idle=pool.find(service=>service.busy===0);if(idle)return idle;
    if(pool.length+(this.starting.has(role)?1:0)<maximumPerRole){
      let start=this.starting.get(role);
      if(!start){
        start=timed('native.service.start',role,async()=>Service.start(role,key,await launch(),signal));this.starting.set(role,start);
        const current=pool;void start.then(service=>{current.push(service);},()=>{}).finally(()=>{if(this.starting.get(role)===start)this.starting.delete(role);});
      }
      try{const started=await start;if(started.key===key)return started;}
      catch{
        // A service that cannot start leaves the one-shot helpers in charge for this owner.
        if(!pool.length){this.disabled=true;return;}
      }
    }
    // Both services are busy: queue on the less loaded one (a request still waiting there is never sent twice).
    return pool.length?pool.reduce((best,service)=>service.busy<best.busy?service:best,pool[0]!):undefined;
  }
  async stop(){
    const all=[...this.pools.values()].flat();this.pools.clear();
    const starting=[...this.starting.values()];this.starting.clear();
    for(const start of starting)try{all.push(await start);}catch{/* Never started. */}
    await Promise.all(all.map(service=>service.stop()));
  }
}
