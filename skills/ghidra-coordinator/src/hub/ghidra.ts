// Ghidra Server as a child of the hub (docs/HUB.md, Lifecycle and Identity). Started on demand, stopped when idle,
// restarted after an unexpected exit. The child exits when its stdin pipe closes, so it never outlives the hub.
import {execFile,spawn,type ChildProcess} from 'node:child_process';
import {createHash,randomUUID} from 'node:crypto';
import {mkdir,readFile,rename,rm,writeFile} from 'node:fs/promises';
import {delimiter,dirname,join} from 'node:path';
import {createInterface} from 'node:readline';
import {fileURLToPath} from 'node:url';
import {promisify} from 'node:util';
import {moduleJars,nativeJvmDirectories} from '../native-inputs.js';
import {javaClasspathArguments} from '../tool-runtime/java-arguments.js';
import {hubPaths} from '../core/layout.js';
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
  try{if(await readFile(join(classes,'complete'),'utf8')===key)return classes;}catch{}
  const temporary=join(hubRuntimeRoot(dataRoot),'classes','compiling-'+randomUUID());await mkdir(temporary,{recursive:true});
  try{
    const javac=join(dirname(runtime.java),'javac'+(process.platform==='win32'?'.exe':''));
    const args=['-proc:none','-nowarn','-cp',jars.join(delimiter),'-d',temporary,wrapperSource];
    try{await run(javac,await javaClasspathArguments(temporary,'ghidra',javac,args),{timeout:120000,maxBuffer:1<<20,windowsHide:true});}
    catch(error){const e=error as {stderr?:string;message:string};throw hubError('hub.unavailable','Compiling the hub Ghidra Server wrapper failed: '+(e.stderr||e.message).slice(0,2000));}
    await writeFile(join(temporary,'complete'),key);
    await rm(classes,{recursive:true,force:true});await rename(temporary,classes);return classes;
  }finally{await rm(temporary,{recursive:true,force:true});}
}

export interface GhidraChildOptions {dataRoot:string;host:string;port:number;log:(message:string)=>void}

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
  private waiter?:{name:string;resolve:()=>void;reject:(e:Error)=>void};
  private queue:Promise<unknown>=Promise.resolve();
  constructor(private readonly o:GhidraChildOptions){}
  get running(){return this.ready&&!!this.child;}
  get pid(){return this.child?.pid;}
  touch(){this.lastActive=Date.now();}

  /** Starts the server unless it is running; resolves when it accepts clients. */
  ensure():Promise<void>{
    this.touch();
    if(this.running)return Promise.resolve();
    if(!this.runtime)return Promise.reject(hubError('hub.runtime_mismatch','The hub has no Ghidra runtime; start it from a CLI with an installed Ghidra runtime.'));
    return this.starting??=this.start(this.runtime).finally(()=>{this.starting=undefined;});
  }

  private async start(runtime:HubRuntime){
    this.stopping=false;this.ready=false;this.tail=[];
    const jars=await moduleJars(runtime.ghidraHome),classes=await compileWrapper(this.o.dataRoot,runtime,jars);
    const home=join(hubRuntimeRoot(this.o.dataRoot),'jvm');await rm(home,{recursive:true,force:true});await mkdir(home,{recursive:true});
    const repositories=hubPaths(this.o.dataRoot).ghidra;await mkdir(repositories,{recursive:true});
    const args=['-Djava.awt.headless=true','-Dghidra.home='+runtime.ghidraHome,...nativeJvmDirectories(home),'-cp',classes+delimiter+jars.join(delimiter),
      'ghidra.server.InsightHubServer',repositories,String(this.o.port),this.o.host];
    const child=spawn(runtime.java,await javaClasspathArguments(home,'ghidra',runtime.java,args),{cwd:home,stdio:['pipe','pipe','pipe'],windowsHide:true});
    this.child=child;this.startedAt=Date.now();
    child.stdin!.on('error',()=>{});
    const ready=new Promise<void>((resolve,reject)=>{
      const lines=(stream:NodeJS.ReadableStream)=>createInterface({input:stream}).on('line',line=>{
        this.tail.push(line);if(this.tail.length>40)this.tail.shift();
        if(!line.startsWith('INSIGHT-HUB '))return;
        const [word,...rest]=line.slice(12).split(' ');
        if(word==='ready'){this.ready=true;this.touch();resolve();}
        else if(word==='clients'){this.clients=Number(rest[0])||0;if(this.clients)this.touch();}
        else if((word==='created'||word==='failed')&&this.waiter?.name===rest[0]){const w=this.waiter!;this.waiter=undefined;
          if(word==='created')w.resolve();else w.reject(hubError('hub.unavailable','Ghidra Server could not create repository '+rest[0]+': '+rest.slice(1).join(' ')));}
      });
      lines(child.stdout!);lines(child.stderr!);
      child.once('error',error=>reject(hubError('hub.unavailable','Ghidra Server could not be started: '+error.message)));
      child.once('exit',(code,signal)=>{
        const expected=this.stopping,wasReady=this.ready,lived=Date.now()-this.startedAt;
        if(this.child===child){this.child=undefined;this.ready=false;this.clients=0;}
        this.waiter?.reject(hubError('hub.unavailable','Ghidra Server exited.'));this.waiter=undefined;
        reject(hubError('hub.unavailable',`Ghidra Server exited (${signal??code}) before it was ready: `+this.tail.slice(-8).join(' | ')));
        if(expected)return;
        this.o.log(`Ghidra Server exited unexpectedly (${signal??code}).`);
        if(wasReady&&lived>30_000)this.ensure().catch(error=>this.o.log('Ghidra Server restart failed: '+(error as Error).message));
      });
    });
    const timeout=setTimeout(()=>{if(!this.ready)child.kill();},180_000);
    try{await ready;}finally{clearTimeout(timeout);}
    this.o.log(`Ghidra Server ${runtime.fingerprint.slice(0,12)} ready on ${this.o.host}:${this.o.port} (pid ${child.pid}).`);
  }

  /** Creates the repository if absent and grants every known user write access. */
  createRepository(name:string):Promise<void>{
    const task=this.queue.then(async()=>{
      await this.ensure();
      await new Promise<void>((resolve,reject)=>{this.waiter={name,resolve,reject};this.child!.stdin!.write('create '+name+'\n');});
      this.touch();
    });
    this.queue=task.catch(()=>{});return task;
  }

  async stop(){
    const child=this.child;if(!child)return;
    this.stopping=true;
    const exited=new Promise(resolve=>child.once('exit',resolve));
    child.stdin!.end();
    const timer=setTimeout(()=>child.kill(),20_000);
    await exited;clearTimeout(timer);
    this.o.log('Ghidra Server stopped.');
  }
}
