// Workers on a working copy (#161): the GhidraMCP bridge on loopback without a token.
import {spawn,type ChildProcess} from 'node:child_process';
import {copyFile,mkdir,mkdtemp,rm} from 'node:fs/promises';
import {fileURLToPath} from 'node:url';
import {createServer} from 'node:net';
import {join} from 'node:path';
import type {NativeConflict,NativeWorker,RepositoryRef,WorkingCopy} from './contract.js';
import {javaClasspathArguments} from '../tool-runtime/java-arguments.js';
import {JVM_START_MS,type NativeHost} from './host.js';
import {send,type HttpReply} from '../http.js';
import {jvmArguments,jvmEnvironment,nativeError,parseReply,repositoryRequest,Tail,versionResult,type NativeRuntime} from './jvm.js';

export const freePort=()=>new Promise<number>((resolve,reject)=>{
  const server=createServer();server.once('error',reject);
  server.listen(0,'127.0.0.1',()=>{const address=server.address();server.close(()=>typeof address==='object'&&address?resolve(address.port):reject(new Error('no port')));});
});

/**
 * The fixed script through which a worker runs this package's helpers (references/native/InsightHelperCall.java).
 * It is placed in the worker's private ~/ghidra_scripts at start, so Ghidra compiles it once per worker; the helpers
 * themselves are already compiled on the worker classpath.
 */
export const helperEntry='InsightHelperCall.java';
const helperEntrySource=fileURLToPath(new URL('../../../references/native/'+helperEntry,import.meta.url));

interface Descriptor {path:string;method:string;params:{name:string;source:string}[]}
/** Splits parameters into query and body as the bridge schema says; without a descriptor GET uses the query and POST the body. */
export function bridgeRequest(endpoint:string,method:'GET'|'POST',path:string,parameters:Record<string,unknown>,descriptor?:Descriptor){
  // The bridge serves each path with one method; its schema decides when it lists the path.
  method=descriptor?.method==='GET'||descriptor?.method==='POST'?descriptor.method:method;
  const url=new URL(path,endpoint),body:Record<string,unknown>={};
  for(const [name,value] of Object.entries(parameters)){
    const source=descriptor?.params.find(p=>p.name===name)?.source??(method==='GET'?'query':'body');
    if(source==='body')body[name]=value;else url.searchParams.set(name,typeof value==='string'?value:JSON.stringify(value));
  }
  return {url,init:{method,...(method==='POST'?{headers:{'Content-Type':'application/json'},body:JSON.stringify(body)}:{})}};
}

export class JvmWorker implements NativeWorker {
  private schema?:Map<string,Descriptor>;
  /** Requests on stdin, answered in order by `INSIGHT_WC_REPLY` lines. */
  private readonly pending:{resolve:(value:Record<string,unknown>)=>void;reject:(error:Error)=>void}[]=[];
  private lines='';
  readonly exited:Promise<void>;
  constructor(private readonly child:ChildProcess,readonly pid:number,readonly endpoint:string,readonly program:string,
    private readonly temp:string){
    this.exited=new Promise(resolve=>{if(child.exitCode!==null||child.signalCode!==null)resolve();else child.once('close',()=>resolve());});
    void this.exited.then(()=>{
      for(const p of this.pending.splice(0))p.reject(nativeError('failed','The worker exited before answering.'));
      return rm(temp,{recursive:true,force:true}).catch(()=>{});
    });
    child.stdout?.on('data',(chunk:Buffer)=>{
      const parts=(this.lines+chunk.toString()).split(/\r?\n/);this.lines=parts.pop()??'';
      for(const line of parts.filter(l=>l.startsWith('INSIGHT_WC_REPLY '))){
        const next=this.pending.shift();if(!next)continue;
        try{next.resolve(parseReply(line,'','INSIGHT_WC_REPLY'));}catch(error){next.reject(error as Error);}
      }
    });
  }
  private operate(request:Record<string,unknown>):Promise<Record<string,unknown>>{
    if(!this.running||!this.child.stdin)return Promise.reject(nativeError('failed','The worker has stopped.'));
    return new Promise((resolve,reject)=>{this.pending.push({resolve,reject});this.child.stdin!.write(JSON.stringify(request)+'\n');});
  }
  private async versioned<S extends string>(request:Record<string,unknown>,states:readonly S[]):Promise<{state:S;version:number}|NativeConflict|undefined>{
    const value=await this.operate(request);return value.state==='reopen'?undefined:versionResult(value,states);
  }
  checkin(repository:RepositoryRef,comment:string){return this.versioned({operation:'checkin',...repositoryRequest(repository),comment},['published','unchanged'] as const);}
  update(repository:RepositoryRef){return this.versioned({operation:'update',...repositoryRequest(repository)},['updated','current'] as const);}
  async changed(){return (await this.operate({operation:'changed'})).changed===true;}
  track(source:string,root:string){return this.operate({operation:'track',source,root});}
  get running(){return this.child.exitCode===null&&this.child.signalCode===null;}
  private async descriptor(path:string):Promise<Descriptor|undefined>{
    if(!this.schema){
      const tools=((await this.fetch(new URL('/mcp/schema',this.endpoint),{method:'GET'})) as {tools?:Descriptor[]}).tools;
      this.schema=new Map((Array.isArray(tools)?tools:[]).map(t=>[t.path,t]));
    }
    return this.schema.get(path);
  }
  /** One request to the worker with no time limit (#191): a Ghidra operation takes as long as it takes. */
  private async fetch(url:URL,init:{method:string;headers?:Record<string,string>;body?:string}):Promise<unknown>{
    if(!this.running)throw nativeError('failed','The worker has stopped.');
    let response:HttpReply;
    try{response=await send(url,init);}
    catch(error){throw nativeError('remote',`Worker request ${url.pathname} failed: ${(error as Error).message}`);}
    const text=await response.text();let value:unknown;try{value=JSON.parse(text);}catch{value=text;}
    if(!response.ok)throw nativeError('remote',`Worker request ${url.pathname} answered ${response.status}: ${text}`);
    return value;
  }
  async request(method:'GET'|'POST',path:string,parameters:Record<string,unknown>){
    const {url,init}=bridgeRequest(this.endpoint,method,path,parameters,await this.descriptor(path));
    return this.fetch(url,init);
  }
  async save(){
    const result=await this.request('GET','/save_program',{program:this.program}) as {success?:unknown;error?:unknown};
    if(!result||typeof result!=='object'||result.success!==true)throw nativeError('remote','Ghidra did not acknowledge saving the working copy'+(result&&typeof result==='object'&&result.error?': '+String(result.error):'.'));
  }
  /** Asks the worker to save changed programs into the working copy and exit; kills it if it does not within 10 minutes. */
  async stop(){
    if(this.running){
      this.child.stdin?.end('stop\n');
      let timer:NodeJS.Timeout|undefined;
      const exited=await Promise.race([this.exited.then(()=>true),new Promise<boolean>(r=>{timer=setTimeout(()=>r(false),600_000);})]);
      clearTimeout(timer);
      if(!exited){this.child.kill('SIGKILL');await this.exited;}
    }
    await this.exited;await rm(this.temp,{recursive:true,force:true}).catch(()=>{});
  }
}

/**
 * Environment of a GUI worker's debugger: Ghidra's pure Python trace agents extracted into the worker's private
 * directory (InsightPythonWheels), so launchers find them without touching the user's Python.
 */
export async function debuggerEnvironment(r:NativeRuntime,temp:string,host?:NativeHost):Promise<Record<string,string>>{
  if(r.debuggerWheels?.length!==3||!host)return {};
  const python=join(temp,'python');await mkdir(python,{recursive:true});
  let prepared:unknown;
  try{prepared=await host.call({kind:'wheels',args:[python,...r.debuggerWheels]});}
  catch(error){throw nativeError('failed','Ghidra debugger Python agents could not be prepared: '+(error as Error).message);}
  if((prepared as {state?:unknown}|null)?.state!=='prepared')throw nativeError('failed','Ghidra debugger Python agents could not be prepared.');
  return {INSIGHT_DEBUGGER_PYTHON:python,PYTHONPATH:python,PYTHONNOUSERSITE:'1',PYTHONDONTWRITEBYTECODE:'1',PYTHONPYCACHEPREFIX:join(python,'isolated-cache')};
}

export async function startWorker(r:NativeRuntime,copy:WorkingCopy,mode:'headless'|'gui',host:NativeHost|undefined):Promise<JvmWorker>{
  await mkdir(r.temp,{recursive:true});const temp=await mkdtemp(join(r.temp,'worker-')),port=await freePort();
  let child:ChildProcess|undefined;const stdout=new Tail(),stderr=new Tail();
  try{
    const request={root:copy.root,programPath:copy.programPath,mode,bridgePort:String(port)};
    // The JVM's user.home is `temp` (jvmArguments), so this is the ~/ghidra_scripts the bridge resolves helperEntry in.
    await mkdir(join(temp,'ghidra_scripts'));await copyFile(helperEntrySource,join(temp,'ghidra_scripts',helperEntry));
    const agents=mode==='gui'?await debuggerEnvironment(r,temp,host):{};
    const args=await javaClasspathArguments(temp,'ghidra',r.java,jvmArguments(r,temp,'InsightWcWorker',{gui:mode==='gui',args:[JSON.stringify(request)]}));
    const proc=child=spawn(r.java,args,{cwd:temp,windowsHide:mode!=='gui',stdio:['pipe','pipe','pipe'],
      env:jvmEnvironment(temp,{GHIDRA_MCP_FILE_ROOT:copy.root,GHIDRA_MCP_SHARED_PROJECT_DIR:copy.root,GHIDRA_MCP_ALLOW_SCRIPTS:'1',...agents})});
    proc.stdin.on('error',()=>{});
    proc.stderr.on('data',c=>stderr.push(c));
    const ready=await new Promise<Record<string,unknown>>((resolve,reject)=>{
      let buffer='';const timer=setTimeout(()=>{proc.kill('SIGKILL');reject(nativeError('timeout',`The worker did not become ready in ${JVM_START_MS/60_000} minutes.`));},JVM_START_MS);
      proc.stdout.on('data',chunk=>{
        stdout.push(chunk);buffer+=chunk.toString();
        const line=buffer.split(/\r?\n/).find(l=>l.startsWith('INSIGHT_WC_READY ')||l.startsWith('INSIGHT_WC '));
        if(!line)return;clearTimeout(timer);
        try{resolve(line.startsWith('INSIGHT_WC_READY ')?JSON.parse(line.slice(17)):parseReply(line));}catch(error){reject(error);}
      });
      proc.once('error',error=>{clearTimeout(timer);reject(error);});
      proc.once('close',()=>{clearTimeout(timer);try{parseReply(stdout.text,stderr.text);reject(nativeError('failed','The worker exited during startup.'));}catch(error){reject(error);}});
    });
    const worker=new JvmWorker(proc,proc.pid!,`http://127.0.0.1:${port}/`,copy.programPath,temp);
    if(mode==='gui'){
      for(const deadline=Date.now()+120_000;;){
        try{await worker.request('GET','/mcp/instance_info',{});break;}
        catch(error){if(Date.now()>deadline||!worker.running)throw error;await new Promise(r=>setTimeout(r,250));}
      }
      await worker.request('POST','/open_program',{path:copy.programPath});
    }else if(ready.readOnly===true){await worker.stop();throw nativeError('invalid','The worker opened the working copy read-only.');}
    return worker;
  }catch(error){if(process.env.INSIGHT_NATIVE_DEBUG&&child)(error as Error).message+='\n'+stderr.text.slice(-4000);
    if(child&&child.exitCode===null&&child.signalCode===null){child.kill('SIGKILL');await new Promise(r=>child!.once('close',r));}
    await rm(temp,{recursive:true,force:true}).catch(()=>{});throw error;}
}
