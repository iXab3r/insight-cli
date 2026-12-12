// Ghidra Server as a child of the hub (docs/HUB.md, Lifecycle and Identity). Started on demand, stopped when idle,
// restarted after an unexpected exit. The child exits when its stdin pipe closes, so it never outlives the hub.
import {execFile,spawn,type ChildProcess} from 'node:child_process';
import {createHash,randomUUID} from 'node:crypto';
import {mkdir,readFile,rename,rm,stat,writeFile} from 'node:fs/promises';
import {delimiter,dirname,join} from 'node:path';
import {createInterface} from 'node:readline';
import {fileURLToPath} from 'node:url';
import {promisify} from 'node:util';
import {moduleJars,nativeJvmDirectories} from '../native-inputs.js';
import {javaClasspathArguments} from '../tool-runtime/java-arguments.js';
import {hubPaths} from '../core/layout.js';
import {jvmEnvironment} from '../native/jvm.js';
import {hubError} from './settings.js';

const run=promisify(execFile);
export interface HubRuntime {java:string;ghidraHome:string;fingerprint:string}
export const wrapperSource=fileURLToPath(new URL('../../../references/native/InsightHubServer.java',import.meta.url));
/** Derived, rebuildable state of the hub process (compiled wrapper, JVM home). */
export const hubRuntimeRoot=(dataRoot:string)=>join(dataRoot,'runtime');

async function compileWrapper(dataRoot:string,runtime:HubRuntime,jars:string[]):Promise<string>{
  const source=await readFile(wrapperSource);
  const key=createHash('sha256').update(source).update('\0'+runtime.java+'\0'+runtime.ghidraHome+'\0'+runtime.fingerprint).digest('hex').slice(0,32);
  const classes=join(hubRuntimeRoot(dataRoot),'classes',key);
  // The marker is written last: its presence means a complete compilation of this key.
  if(await stat(join(classes,'complete')).then(()=>true,()=>false))return classes;
  const temporary=join(hubRuntimeRoot(dataRoot),'classes','compiling-'+randomUUID());await mkdir(temporary,{recursive:true});
  try{
    const javac=join(dirname(runtime.java),'javac'+(process.platform==='win32'?'.exe':''));
    const args=['-proc:none','-nowarn','-cp',jars.join(delimiter),'-d',temporary,wrapperSource];
    try{await run(javac,await javaClasspathArguments(temporary,'ghidra',javac,args),{maxBuffer:Infinity,windowsHide:true});}
    catch(error){const e=error as {stderr?:string;message:string};throw hubError('hub.unavailable','Compiling the hub Ghidra Server wrapper failed: '+(e.stderr||e.message));}
    await writeFile(join(temporary,'complete'),'');
    await rm(classes,{recursive:true,force:true});await rename(temporary,classes);return classes;
  }finally{await rm(temporary,{recursive:true,force:true});}
}

export interface GhidraChildOptions {
  dataRoot:string;host:string;port:number;log:(message:string)=>void;
  /** Repositories that start frozen (read-only for every client). */
  frozen?:()=>string[];
  /** Test seam: module jars and the compiled wrapper classes of a runtime (default: Ghidra's jars, javac). */
  prepare?:(runtime:HubRuntime)=>Promise<{jars:string[];classes:string}>;
}
/** What Ghidra Server holds for one item (InsightHubServer `inspect`). */
export interface GhidraItem {
  path:string;fileId:string;checkinActive:boolean;
  versions:{version:number;user:string;time:number}[];
  checkouts:{id:string;user:string;version:number;time:number;project:string}[];
}

/** Lines of the server's output kept for the log when it exits. */
const TAIL_LINES=40;
export class GhidraChild {
  clients=0;
  lastActive=Date.now();
  runtime?:HubRuntime;
  private child?:ChildProcess;
  private starting?:Promise<void>;
  private stopping=false;
  private ready=false;
  private startedAt=0;
  private tail:string[]=[];
  private calls=new Map<number,{resolve:(v:Record<string,unknown>)=>void;reject:(e:Error)=>void}>();
  private nextCall=1;
  /** Bumped by stop(): a start still compiling the wrapper sees it and never spawns a late JVM. */
  private generation=0;
  constructor(private readonly o:GhidraChildOptions){}
  get running(){return this.ready&&!!this.child;}
  get pid(){return this.child?.pid;}
  touch(){this.lastActive=Date.now();}

  /** Starts the server unless it is running; resolves when it accepts clients. */
  ensure():Promise<void>{
    this.touch();
    if(this.running)return Promise.resolve();
    if(!this.runtime)return Promise.reject(hubError('hub.runtime_missing','The hub has no Ghidra runtime; start it from a CLI with an installed Ghidra runtime.'));
    return this.starting??=this.start(this.runtime,this.generation).finally(()=>{this.starting=undefined;});
  }

  private async start(runtime:HubRuntime,generation:number){
    this.stopping=false;this.ready=false;this.tail=[];
    const {jars,classes}=await (this.o.prepare??(async(r:HubRuntime)=>{const jars=await moduleJars(r.ghidraHome);return {jars,classes:await compileWrapper(this.o.dataRoot,r,jars)};}))(runtime);
    const home=join(hubRuntimeRoot(this.o.dataRoot),'jvm');await rm(home,{recursive:true,force:true});await mkdir(home,{recursive:true});
    const repositories=hubPaths(this.o.dataRoot).ghidra;await mkdir(repositories,{recursive:true});
    // A JVM crash report outlives the restart, which clears `home` (#219).
    const crashes=join(hubRuntimeRoot(this.o.dataRoot),'crash');await mkdir(crashes,{recursive:true});
    // Clients that vanish without disconnecting (killed workers) release their server handle after a 1-minute RMI lease.
    const args=['-Djava.awt.headless=true','-Djava.rmi.dgc.leaseValue=60000','-Dsun.rmi.dgc.checkInterval=15000','-XX:ErrorFile='+join(crashes,'hs_err_pid%p.log'),'-Dghidra.home='+runtime.ghidraHome,...nativeJvmDirectories(home),'-cp',classes+delimiter+jars.join(delimiter),
      'ghidra.server.InsightHubServer',repositories,String(this.o.port),this.o.host,...this.o.frozen?.()??[]];
    const argv=await javaClasspathArguments(home,'ghidra',runtime.java,args);
    if(generation!==this.generation)throw hubError('hub.unavailable','Ghidra Server start was cancelled: the hub stopped it.');
    // Only what the JVM needs (private home and temp directories, platform essentials), never the hub's own environment.
    const child=spawn(runtime.java,argv,{cwd:home,stdio:['pipe','pipe','pipe'],windowsHide:true,env:jvmEnvironment(home)});
    this.child=child;this.startedAt=Date.now();
    child.stdin!.on('error',()=>{});
    const ready=new Promise<void>((resolve,reject)=>{
      const lines=(stream:NodeJS.ReadableStream)=>createInterface({input:stream}).on('line',line=>{
        // The last lines say why a server stopped, at startup or hours later (#219).
        this.tail.push(line);if(this.tail.length>TAIL_LINES)this.tail.shift();
        if(!line.startsWith('INSIGHT-HUB '))return;
        const [word,...rest]=line.slice(12).split(' ');
        if(word==='ready'){this.ready=true;this.touch();resolve();}
        else if(word==='clients'){this.clients=Number(rest[0])||0;if(this.clients)this.touch();}
        else if(word==='reply'){const id=Number(rest[0]),call=this.calls.get(id);if(!call)return;this.calls.delete(id);
          try{const value=JSON.parse(rest.slice(1).join(' ')) as Record<string,unknown>;
            if(typeof value.error==='string')call.reject(hubError('hub.refused','Ghidra Server refused: '+value.error));else call.resolve(value);}
          catch(error){call.reject(error as Error);}}
      });
      lines(child.stdout!);lines(child.stderr!);
      child.once('error',error=>reject(hubError('hub.unavailable','Ghidra Server could not be started: '+error.message)));
      child.once('exit',(code,signal)=>{
        const expected=this.stopping,wasReady=this.ready,lived=Date.now()-this.startedAt;
        if(this.child===child){this.child=undefined;this.ready=false;this.clients=0;}
        for(const call of this.calls.values())call.reject(hubError('hub.unavailable','Ghidra Server exited.'));this.calls.clear();
        reject(hubError('hub.unavailable',`Ghidra Server exited (${signal??code}) before it was ready: `+this.tail.join(' | ')));
        if(expected)return;
        this.o.log(`Ghidra Server exited unexpectedly (${signal??code}); a JVM crash report would be in ${crashes}. Last output: `+(this.tail.join(' | ')||'none'));
        if(wasReady&&lived>30_000)this.ensure().catch(error=>this.o.log('Ghidra Server restart failed: '+(error as Error).message));
      });
    });
    await ready;
    this.o.log(`Ghidra Server ${runtime.fingerprint} ready on ${this.o.host}:${this.o.port} (pid ${child.pid}).`);
  }

  /** One InsightHubServer call (create, adopt, drop, freeze, inspect, release, deleteItem, deleteVersion); starts the server if needed. */
  async call(op:string,args:{repository:string}&Record<string,unknown>):Promise<Record<string,unknown>>{
    await this.ensure();
    const id=this.nextCall++,child=this.child!;
    const reply=new Promise<Record<string,unknown>>((resolve,reject)=>this.calls.set(id,{resolve,reject}));
    child.stdin!.write('call '+id+' '+JSON.stringify({op,...args})+'\n');
    try{return await reply;}finally{this.touch();}
  }
  /** Creates the repository if absent and grants every known user write access. */
  async createRepository(name:string){await this.call('create',{repository:name});}
  async inspect(repository:string):Promise<GhidraItem[]>{return (await this.call('inspect',{repository})).items as GhidraItem[];}

  async stop(){
    this.generation++;
    // A start that has not spawned its JVM yet (wrapper compile) is cancelled; wait for it to give up.
    const pending=this.starting;if(pending&&!this.child)await pending.catch(()=>{});
    const child=this.child;if(!child)return;
    this.stopping=true;
    const exited=new Promise(resolve=>child.once('exit',resolve));
    child.stdin!.end();
    await exited;
    this.o.log('Ghidra Server stopped.');
  }
}
