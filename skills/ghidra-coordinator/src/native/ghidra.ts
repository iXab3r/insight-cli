// NativeGhidra over one long-lived Ghidra JVM plus one worker JVM per open context (#161). Every answer comes from Ghidra's own state.
import {rm} from 'node:fs/promises';
import {resolve} from 'node:path';
import type {CheckoutStatus,LoaderInputs,NativeGhidra,NativeWorker,RepositoryRef,WorkingCopy} from './contract.js';
import {NativeHost,runHelper,runOperation} from './host.js';
import {nativeError,repositoryRequest,versionResult,type NativeRuntime} from './jvm.js';
import {startWorker,type JvmWorker} from './worker.js';

export function checkoutStatus(value:Record<string,unknown>):CheckoutStatus{
  const number=(key:string)=>{const v=value[key];if(typeof v!=='number'||!Number.isSafeInteger(v))throw nativeError('failed','Malformed native status.');return v;};
  if(typeof value.checkedOut!=='boolean'||typeof value.modified!=='boolean'||!(value.checkoutId===null||typeof value.checkoutId==='string'))throw nativeError('failed','Malformed native status.');
  return {checkedOut:value.checkedOut,version:number('version'),latestVersion:number('latestVersion'),modified:value.modified,checkoutId:value.checkoutId};
}
export {versionResult};

/** Loader choices as InsightWcOps reads them. */
export function loaderRequest(l:LoaderInputs|undefined):Record<string,unknown>{
  if(!l)return {};
  return {...(l.language?{language:l.language}:{}),...(l.compilerSpec?{compilerSpec:l.compilerSpec}:{}),...(l.imageBase?{imageBase:l.imageBase}:{}),
    ...(l.loader?{loader:l.loader}:{}),...(l.loaderOptions?{loaderOptions:l.loaderOptions}:{})};
}

export class JvmNativeGhidra implements NativeGhidra {
  /** Workers started by this instance, by working-copy root. Other processes' workers hold Ghidra's project lock. */
  private readonly workers=new Map<string,JvmWorker>();
  /** Imports in flight, by server, repository and program path. */
  private readonly imports=new Map<string,Promise<{state:'published'|'exists';version:number}>>();
  /** Runs every operation and helper of this layer: one JVM start per idle period, not per call. */
  readonly host:NativeHost;
  constructor(readonly runtime:NativeRuntime,host?:NativeHost){this.host=host??new NativeHost(runtime);}
  /** Stops the native host after its running operations; workers are stopped by their owner. */
  close(){return this.host.close();}
  get ghidraHome(){return this.runtime.ghidraHome;}
  get java(){return this.runtime.java;}
  get extensionRoots(){return this.runtime.extensionRoots??[];}
  helper(main:string,request:Record<string,unknown>,timeoutMs?:number){return runHelper(this.host,main,request,timeoutMs);}
  async exportVersion(repository:RepositoryRef,programPath:string,version:number,output:string){
    const result=await runOperation(this.host,this.runtime,{operation:'export',...repositoryRequest(repository),programPath,version,output:resolve(output)});
    if(typeof result.version!=='number')throw nativeError('failed','Malformed native export result.');
    return {version:result.version};
  }
  private key(copy:WorkingCopy){const root=resolve(copy.root);return process.platform==='win32'?root.toLowerCase():root;}
  private idle(copy:WorkingCopy){if(this.workers.get(this.key(copy))?.running)throw nativeError('busy','A worker is running on this working copy; stop it first.');}
  private copy(operation:string,repository:RepositoryRef,copy:WorkingCopy,extra:Record<string,unknown>={}){
    return runOperation(this.host,this.runtime,{operation,...repositoryRequest(repository),root:resolve(copy.root),programPath:copy.programPath,...extra});
  }
  async exists(repository:RepositoryRef,programPath:string){
    return (await runOperation(this.host,this.runtime,{operation:'exists',...repositoryRequest(repository),programPath})).exists===true;
  }
  /**
   * Imports of the same program by several agents of this layer share one import and analysis: the first caller's
   * answer is its own, the others see the program as existing. Other machines race through the server (first writer wins).
   */
  async importPublish(input:{repository:RepositoryRef;file:string;programPath:string;name:string;analysis:boolean;timeoutSeconds?:number;loader?:LoaderInputs}){
    const r=input.repository,key=`${r.host}:${r.port}/${r.repository}/${input.programPath}`,running=this.imports.get(key);
    if(running)return {state:'exists' as const,version:(await running).version};
    const started=this.importOnce(input).finally(()=>this.imports.delete(key));
    this.imports.set(key,started);return started;
  }
  private async importOnce(input:{repository:RepositoryRef;file:string;programPath:string;name:string;analysis:boolean;timeoutSeconds?:number;loader?:LoaderInputs}){
    const timeout=input.timeoutSeconds===undefined?undefined:Math.max(1,Math.floor(input.timeoutSeconds));
    const result=await runOperation(this.host,this.runtime,{operation:'import',...repositoryRequest(input.repository),file:resolve(input.file),programPath:input.programPath,
      name:input.name,analysis:input.analysis,...(timeout===undefined?{}:{timeoutSeconds:timeout}),...loaderRequest(input.loader)},timeout===undefined?6*3_600_000:timeout*1000+this.host.operationMs);
    if((result.state!=='published'&&result.state!=='exists')||typeof result.version!=='number')throw nativeError('failed','Malformed native import result.');
    return {state:result.state,version:result.version} as {state:'published'|'exists';version:number};
  }
  async checkout(repository:RepositoryRef,copy:WorkingCopy){this.idle(copy);return checkoutStatus(await this.copy('checkout',repository,copy));}
  async status(repository:RepositoryRef,copy:WorkingCopy){return checkoutStatus(await this.copy('status',repository,copy));}
  async startWorker(copy:WorkingCopy,mode:'headless'|'gui'):Promise<NativeWorker>{
    const key=this.key(copy);this.idle(copy);
    let worker:JvmWorker|undefined;
    worker=await startWorker(this.runtime,copy,mode,this.host,()=>{if(worker&&this.workers.get(key)===worker)this.workers.delete(key);});
    if(worker.running)this.workers.set(key,worker);return worker;
  }
  async checkin(repository:RepositoryRef,copy:WorkingCopy,comment:string){
    this.idle(copy);return versionResult(await this.copy('checkin',repository,copy,{comment}),['published','unchanged'] as const);
  }
  async update(repository:RepositoryRef,copy:WorkingCopy){this.idle(copy);return versionResult(await this.copy('update',repository,copy),['updated','current'] as const);}
  async discard(repository:RepositoryRef,copy:WorkingCopy){this.idle(copy);return checkoutStatus(await this.copy('discard',repository,copy));}
  async release(repository:RepositoryRef,copy:WorkingCopy,force:boolean){
    this.idle(copy);const result=await this.copy('release',repository,copy,{force});
    await rm(resolve(copy.root),{recursive:true,force:true,maxRetries:10,retryDelay:200});
    return {modified:result.modified===true};
  }
}
