// NativeGhidra over one long-lived Ghidra JVM plus one worker JVM per open context (#161). Every answer comes from Ghidra's own state;
// the coordinator stops a context's worker before any step on its working copy.
import {rm} from 'node:fs/promises';
import {resolve} from 'node:path';
import type {CheckoutStatus,LoaderInputs,NativeGhidra,NativeWorker,RepositoryRef,WorkingCopy} from './contract.js';
import {NativeHost,runHelper,runOperation} from './host.js';
import {repositoryRequest,versionResult,type NativeRuntime} from './jvm.js';
import {startWorker} from './worker.js';

export function checkoutStatus(value:Record<string,unknown>):CheckoutStatus{
  return {checkedOut:value.checkedOut as boolean,version:value.version as number,latestVersion:value.latestVersion as number,
    modified:value.modified as boolean,checkoutId:value.checkoutId as string|null};
}
export {versionResult};

/** Loader choices as InsightWcOps reads them. */
export function loaderRequest(l:LoaderInputs|undefined):Record<string,unknown>{
  if(!l)return {};
  return {...(l.language?{language:l.language}:{}),...(l.compilerSpec?{compilerSpec:l.compilerSpec}:{}),...(l.imageBase?{imageBase:l.imageBase}:{}),
    ...(l.loader?{loader:l.loader}:{}),...(l.loaderOptions?{loaderOptions:l.loaderOptions}:{})};
}

export class JvmNativeGhidra implements NativeGhidra {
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
    return {version:result.version as number};
  }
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
    return {state:result.state,version:result.version} as {state:'published'|'exists';version:number};
  }
  async checkout(repository:RepositoryRef,copy:WorkingCopy){return checkoutStatus(await this.copy('checkout',repository,copy));}
  async status(repository:RepositoryRef,copy:WorkingCopy){return checkoutStatus(await this.copy('status',repository,copy));}
  startWorker(copy:WorkingCopy,mode:'headless'|'gui'):Promise<NativeWorker>{return startWorker(this.runtime,copy,mode,this.host);}
  async checkin(repository:RepositoryRef,copy:WorkingCopy,comment:string){
    return versionResult(await this.copy('checkin',repository,copy,{comment}),['published','unchanged'] as const);
  }
  async update(repository:RepositoryRef,copy:WorkingCopy){return versionResult(await this.copy('update',repository,copy),['updated','current'] as const);}
  async discard(repository:RepositoryRef,copy:WorkingCopy){return checkoutStatus(await this.copy('discard',repository,copy));}
  async release(repository:RepositoryRef,copy:WorkingCopy,force:boolean,preview=false){
    const result=await this.copy('release',repository,copy,{force,preview});
    if(preview)return {modified:result.modified===true};
    await rm(resolve(copy.root),{recursive:true,force:true,maxRetries:10,retryDelay:200});
    return {modified:result.modified===true};
  }
}
