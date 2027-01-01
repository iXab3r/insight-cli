// Workers on a working copy (#161): the GhidraMCP bridge on loopback without a token.
import {spawn,type ChildProcess} from 'node:child_process';
import {mergeAudit,type MergeAudit} from '../merge-audit.js';
import {copyFile,mkdir,mkdtemp,rm} from 'node:fs/promises';
import {fileURLToPath} from 'node:url';
import {createServer} from 'node:net';
import {join} from 'node:path';
import type {NativeCall,NativeConflict,NativeWorker,AnalyzeRequest,DeriveRequest,RepositoryRef,ScriptRequest,TrackingOptions,WorkingCopy} from './contract.js';
import {randomUUID} from 'node:crypto';
import {javaClasspathArguments} from '../tool-runtime/java-arguments.js';
import type {NativeHost} from './host.js';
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
  private readonly pending:{resolve:(value:Record<string,unknown>)=>void;reject:(error:Error)=>void;progress?:MergeAudit}[]=[];
  private lines='';
  reopened=0;
  readonly exited:Promise<void>;
  constructor(private readonly child:ChildProcess,readonly pid:number,readonly endpoint:string,readonly program:string,
    private readonly temp:string){
    this.exited=new Promise(resolve=>{if(child.exitCode!==null||child.signalCode!==null)resolve();else child.once('close',()=>resolve());});
    void this.exited.then(()=>{
      for(const p of this.pending.splice(0))p.reject(nativeError('failed','The worker exited before answering.'));
      return rm(temp,{recursive:true,force:true}).catch(()=>{});
    });
    child.stdout?.setEncoding('utf8').on('data',(chunk:string)=>{
      const parts=(this.lines+chunk.toString()).split(/\r?\n/);this.lines=parts.pop()??'';
      for(const line of parts){
        if(line.startsWith('INSIGHT_WC_PROGRESS ')){
          const progress=this.pending[0]?.progress;
          if(progress){
            try{const {phase,data}=JSON.parse(line.slice('INSIGHT_WC_PROGRESS '.length));progress(phase,data);}
            catch{/* An unreadable progress record does not consume the pending reply. */}
          }
          continue;
        }
        if(!line.startsWith('INSIGHT_WC_REPLY '))continue;
        const next=this.pending.shift();if(!next)continue;
        try{next.resolve(parseReply(line,'','INSIGHT_WC_REPLY'));}catch(error){next.reject(error as Error);}
      }
    });
  }
  private operate(request:Record<string,unknown>,call:NativeCall={}):Promise<Record<string,unknown>>{
    if(!this.running||!this.child.stdin)return Promise.reject(nativeError('failed','The worker has stopped.'));
    call.signal?.throwIfAborted();
    const progress=call.progress??(request.operation==='checkin'||request.operation==='save'||request.operation==='analyze'?mergeAudit.getStore():undefined);
    // A cancellable request names itself, so a late cancel never reaches the next request (#220).
    const key=call.signal?randomUUID():undefined;
    const answer=new Promise<Record<string,unknown>>((resolve,reject)=>{
      this.pending.push({resolve,reject,progress});
      this.child.stdin!.write(JSON.stringify({...request,...(progress?{traceMerge:true}:{}),...(key?{cancelKey:key}:{})})+'\n');
    });
    if(!key)return answer;
    const cancel=()=>{if(this.running)this.child.stdin?.write(JSON.stringify({cancel:key})+'\n');};
    call.signal!.addEventListener('abort',cancel,{once:true});
    return answer.finally(()=>call.signal!.removeEventListener('abort',cancel));
  }
  private async versioned<S extends string>(request:Record<string,unknown>,states:readonly S[]):Promise<{state:S;version:number;notes?:string[]}|NativeConflict|undefined>{
    const value=await this.operate(request);if(value.reopened)this.reopened++;
    return value.state==='reopen'?undefined:versionResult(value,states);
  }
  checkin(repository:RepositoryRef,comment:string){return this.versioned({operation:'checkin',...repositoryRequest(repository),comment},['published','unchanged'] as const);}
  update(repository:RepositoryRef){return this.versioned({operation:'update',...repositoryRequest(repository)},['updated','current'] as const);}
  async changed(){return (await this.operate({operation:'changed'})).changed===true;}
  track(source:string,root:string,options:TrackingOptions={},call?:NativeCall){return this.operate({operation:'track',source,root,...options},call);}
  derive(request:DeriveRequest,call?:NativeCall){return this.operate({operation:'derive',...request},call);}
  analyze(request:AnalyzeRequest){return this.operate({operation:'analyze',...request});}
  /** The fail-safe of an agent's script: its monitor is cancelled at the limit, the worker killed a minute later. */
  async script(request:ScriptRequest){
    let killed=false;
    const timer=setTimeout(()=>{killed=true;void this.kill();},(request.timeoutMinutes+1)*60_000);timer.unref();
    try{return await this.operate({operation:'script',...request});}
    catch(error){
      if(killed)throw nativeError('failed',`The script did not stop at its ${request.timeoutMinutes}-minute limit; the worker was killed and edits since its last save are lost. Check monitor.checkCancelled() in long loops, or raise --timeout-minutes.`);
      throw error;
    }finally{clearTimeout(timer);}
  }
  async kill(){if(this.running)this.child.kill('SIGKILL');await this.exited;}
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
  /** Saves the open program into the working copy; after an IO failure Ghidra's next-save preparation is restarted (#198). */
  async save(){await this.operate({operation:'save'});}
  /** Asks the worker to save changed programs into the working copy and waits until it exits. */
  async stop(){
    if(this.running)this.child.stdin?.end('stop\n');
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

/** Only startup consumes READY. Hand the stream to JvmWorker once the full line has arrived. */
export function workerReady(proc:ChildProcess,stderr:Tail){
  const stdout=proc.stdout!.setEncoding('utf8'),tail=new Tail();
  return new Promise<Record<string,unknown>>((resolve,reject)=>{
    let buffer='';
    function detach(){stdout.off('data',data);proc.off('error',failed);proc.off('close',closed);}
    function failed(error:Error){detach();reject(error);}
    function closed(){
      detach();
      try{parseReply(tail.text,stderr.text);reject(nativeError('failed','The worker exited during startup.'));}
      catch(error){reject(error);}
    }
    function data(chunk:string){
      tail.push(chunk);
      const lines=(buffer+chunk).split(/\r?\n/);buffer=lines.pop()!;
      for(const line of lines){
        if(!line.startsWith('INSIGHT_WC_READY ')&&!line.startsWith('INSIGHT_WC '))continue;
        detach();
        try{resolve(line.startsWith('INSIGHT_WC_READY ')?JSON.parse(line.slice(17)):parseReply(line));}
        catch(error){reject(error);}
        return;
      }
    }
    stdout.on('data',data);proc.once('error',failed);proc.once('close',closed);
  });
}

export async function startWorker(r:NativeRuntime,copy:WorkingCopy,mode:'headless'|'gui',host:NativeHost|undefined):Promise<JvmWorker>{
  await mkdir(r.temp,{recursive:true});const temp=await mkdtemp(join(r.temp,'worker-')),port=await freePort();
  let child:ChildProcess|undefined;const stderr=new Tail();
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
    const ready=await workerReady(proc,stderr);
    const worker=new JvmWorker(proc,proc.pid!,`http://127.0.0.1:${port}/`,copy.programPath,temp);
    if(mode==='gui'){
      for(;;){
        try{await worker.request('GET','/mcp/instance_info',{});break;}
        catch(error){if(!worker.running)throw error;await new Promise(r=>setTimeout(r,250));}
      }
      await worker.request('POST','/open_program',{path:copy.programPath});
    }else if(ready.readOnly===true){await worker.stop();throw nativeError('invalid',`The worker opened the working copy read-only (canSave=${ready.canSave}, changeable=${ready.changeable}).`);}
    return worker;
  }catch(error){if(process.env.INSIGHT_NATIVE_DEBUG&&child)(error as Error).message+='\n'+stderr.text;
    if(child&&child.exitCode===null&&child.signalCode===null){child.kill('SIGKILL');await new Promise(r=>child!.once('close',r));}
    await rm(temp,{recursive:true,force:true}).catch(()=>{});throw error;}
}
