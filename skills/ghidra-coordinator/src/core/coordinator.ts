// Coordinator core on the hub (#161, docs/HUB.md). State is the filesystem, Ghidra and the hub; no journals,
// receipts, request ids or tokens. Every command reads that truth and acts on it, so repeating one converges.
import {createHash,randomBytes} from 'node:crypto';
import {createReadStream} from 'node:fs';
import {copyFile,mkdir,mkdtemp,readdir,readFile,rename,rm,stat,writeFile} from 'node:fs/promises';
import {basename,dirname,join} from 'node:path';
import {CliError} from '@eyeauras/cli-factory';
import type {HubClient,HubProject,HubTarget} from '../hub/contract.js';
import type {CheckoutStatus,LoaderInputs,NativeGhidra,NativeWorker,RepositoryRef,WorkingCopy} from '../native/contract.js';
import {localPaths,programPath} from './layout.js';

export interface Scope {session:string;target:string}
export type ToolMode='headless'|'gui';
export interface CoordinatorOptions {
  hub:()=>Promise<HubClient>;
  native:()=>Promise<{native:NativeGhidra;runtimeFingerprint:string}>;
  /** Profile analysis directory and installation roaming directory (layout.ts localPaths). */
  analysis:string;
  roaming:string;
  /** Hub project name: profile setting `project`, default the profile name. */
  project:string;
  /** Idle minutes after the last call before a context worker stops (default 15). */
  idleMinutes?:number;
}
/** Minimal local context list: what was opened, nothing about operations. */
interface ContextRecord {session:string;target:string;name:string;sha256:string;mode:ToolMode;openedAt:string;closedAt?:string}
interface Running {worker:NativeWorker;mode:ToolMode;timer?:NodeJS.Timeout}

function failure(code:string,message:string,result?:unknown):never {throw new CliError(message,{code,...(result===undefined?{}:{result})});}
/** Hub and native failures keep their own code (`hub.unavailable`, `native.modified`); Factory codes are camelCase (`hub.notFound`). */
function surfaced(error:unknown):unknown {
  if(error instanceof CliError)return error;
  const raw=(error as {code?:unknown})?.code;
  if(typeof raw==='string'&&/^(hub|native)\.[a-z_]+$/.test(raw)){const code=raw.replace(/_([a-z])/g,(_,c:string)=>c.toUpperCase());
    const message=error instanceof Error?error.message:String(error);
    return new CliError(code==='hub.unavailable'?'Hub unavailable: '+message+'. Merge, refresh, new targets and binary downloads need the hub.':message,{code});
  }
  return error;
}
export async function fileSha256(path:string):Promise<string> {
  const hash=createHash('sha256');for await(const chunk of createReadStream(path))hash.update(chunk as Buffer);return hash.digest('hex');
}
const newSession=()=>'s_'+randomBytes(6).toString('hex');

export class Coordinator {
  private readonly running=new Map<string,Running>();
  private readonly queues=new Map<string,Promise<unknown>>();
  private readonly paths;
  constructor(private readonly o:CoordinatorOptions){this.paths=localPaths(o.analysis,o.roaming);}

  private key(s:Scope){return s.session+'/'+s.target;}
  private copy(s:Scope):WorkingCopy{return {root:this.paths.context(s.session,s.target),programPath:programPath(s.target)};}
  private recordPath(s:Scope){return join(this.paths.contexts,s.session,s.target+'.json');}
  /** Commands on one context run one at a time; other contexts are independent. */
  private async ordered<T>(s:Scope,action:()=>Promise<T>):Promise<T> {
    const key=this.key(s),previous=this.queues.get(key),task=(previous??Promise.resolve()).catch(()=>{}).then(action);
    this.queues.set(key,task);
    try{return await task;}catch(error){throw surfaced(error);}finally{if(this.queues.get(key)===task)this.queues.delete(key);}
  }
  private async hub():Promise<HubClient>{try{return await this.o.hub();}catch(error){throw surfaced(error);}}
  private async project(hub:HubClient):Promise<HubProject>{return hub.project(this.o.project);}
  /** Hub project, Ghidra endpoint and native layer for one changing step. */
  private async repository(){
    const hub=await this.hub(),{native,runtimeFingerprint}=await this.o.native(),project=await this.project(hub);
    const ref:RepositoryRef={...await hub.ensureGhidra(runtimeFingerprint),repository:project.repository};
    return {hub,native,project,ref};
  }
  private async record(s:Scope):Promise<ContextRecord|undefined> {
    try{return JSON.parse(await readFile(this.recordPath(s),'utf8')) as ContextRecord;}
    catch(error){if((error as NodeJS.ErrnoException).code==='ENOENT')return;throw error;}
  }
  private async save(record:ContextRecord){
    const path=this.recordPath(record),temporary=path+'.'+process.pid+'.tmp';
    await mkdir(dirname(path),{recursive:true});await writeFile(temporary,JSON.stringify(record,null,1));await rename(temporary,path);
  }
  private async context(s:Scope):Promise<ContextRecord> {
    const record=await this.record(s);
    if(!record)failure('coordinator.notFound','No context for this session and target; run `ghidra open --session <id> --target <id>`.',{...s});
    if(record.closedAt)failure('coordinator.closed','This context is closed; reopen it with `ghidra open --session '+s.session+' --target '+s.target+'`.',{...s});
    return record;
  }

  async targets():Promise<HubTarget[]>{try{const hub=await this.hub();return await hub.targets((await this.project(hub)).id);}catch(error){throw surfaced(error);}}

  /**
   * Opens a file or a registered target in a session. A new file is uploaded once and registered by its sha256;
   * the first machine to find the program absent imports and publishes version 1. Others only check out.
   */
  async open(input:{file?:string;target?:string;session:string|'new';analysis?:boolean;mode?:ToolMode;timeoutSeconds?:number;loader?:LoaderInputs}) {
    if(Boolean(input.file)===Boolean(input.target))failure('coordinator.invalid','Supply exactly one input file or --target.');
    try{
      const {hub,native,project,ref}=await this.repository();
      let target:HubTarget,uploaded=false,registered=false,file=input.file;
      if(file){
        const sha256=await fileSha256(file),size=(await stat(file)).size;
        if(!await hub.hasBlob(sha256)){await hub.putBlob(sha256,file);uploaded=true;}
        const result=await hub.registerTarget(project.id,{sha256,name:basename(file),size});target=result.target;registered=result.created;
      }else target=await hub.target(project.id,input.target!);
      const path=programPath(target.id);let published=false;
      if(!await native.exists(ref,path)){
        file??=await this.download(hub,target);
        published=(await native.importPublish({repository:ref,file,programPath:path,name:target.name,analysis:Boolean(input.analysis),
          ...(input.timeoutSeconds?{timeoutSeconds:input.timeoutSeconds}:{}),...(input.loader?{loader:input.loader}:{})})).state==='published';
      }
      const session=input.session==='new'?newSession():input.session,s={session,target:target.id};
      return await this.ordered(s,async()=>{
        const previous=await this.record(s),status=await native.checkout(ref,this.copy(s));
        const mode=input.mode??previous?.mode??'headless';
        await this.save({session,target:target.id,name:target.name,sha256:target.sha256,mode,openedAt:previous&&!previous.closedAt?previous.openedAt:new Date().toISOString()});
        const current=this.running.get(this.key(s));
        if(current&&current.mode!==mode)await this.stopWorker(s);
        if(!this.running.has(this.key(s)))await this.startWorker(s,native,ref,mode);
        return {session,target:target.id,name:target.name,sha256:target.sha256,uploaded,registered,published,mode,...this.view(status)};
      });
    }catch(error){throw surfaced(error);}
  }

  /** The native layer alone (no hub): file-level helpers and installation facts. */
  async nativeLayer():Promise<NativeGhidra>{try{return (await this.o.native()).native;}catch(error){throw surfaced(error);}}
  /** Runs one file-level native helper in a fresh JVM (no hub, no worker). */
  async helper(main:string,request:Record<string,unknown>):Promise<unknown>{
    const native=await this.nativeLayer();if(!native.helper)failure('coordinator.unsupported','This native layer cannot run file-level helpers.');
    try{return await native.helper(main,request);}catch(error){throw surfaced(error);}
  }
  /** A new private scratch directory on this machine; the caller removes it. */
  async scratch(prefix='work'):Promise<string>{const parent=join(this.o.analysis,'temp',prefix);await mkdir(parent,{recursive:true});return mkdtemp(join(parent,'x-'));}
  /** A machine-local directory below the profile analysis directory (e.g. version-tracking sessions). */
  localDirectory(...parts:string[]){return join(this.o.analysis,...parts);}
  /** A new scratch directory inside the working copy: the worker's bridge reads and writes files only below the copy root. */
  async copyScratch(s:Scope):Promise<string>{const parent=join(this.copy(s).root,'tmp');await mkdir(parent,{recursive:true});return mkdtemp(join(parent,'x-'));}
  /** Root of a context's working copy (scripts and other context-local files). */
  copyRoot(s:Scope){return this.copy(s).root;}
  /** Mode of an open context. */
  async mode(s:Scope):Promise<ToolMode>{return (await this.context(s)).mode;}
  /** Restarts the context's worker in another mode (the worker saves first). Opening with --mode does the same. */
  async setMode(s:Scope,mode:ToolMode){
    return this.ordered(s,async()=>{
      const record=await this.context(s);if(record.mode===mode&&this.running.has(this.key(s)))return;
      await this.save({...record,mode});await this.stopWorker(s);
      const {native,ref}=await this.repository();await this.startWorker(s,native,ref,mode);
    });
  }
  /** Saves the worker's program and writes it as a packed GZF at `output` (the working copy, not the server). */
  exportProgram(s:Scope,output:string){
    return this.withWorker(s,async worker=>{
      await worker.save();const scratch=await this.copyScratch(s);
      try{
        const result=await worker.request('POST','/export_program',{program_name:worker.program??programPath(s.target),output_dir:scratch,output_name:'program.gzf'}) as {success?:unknown;error?:unknown};
        if(!result||typeof result!=='object'||result.success!==true)failure('coordinator.failed','Ghidra did not export the working copy'+(result&&typeof result==='object'&&result.error?': '+String(result.error):'.'),{...s});
        await mkdir(dirname(output),{recursive:true});await copyFile(join(scratch,'program.gzf'),output);return output;
      }finally{await rm(scratch,{recursive:true,force:true}).catch(()=>{});}
    });
  }
  /** Writes the version the working copy is based on (or `version`) from the repository as a GZF at `output`. Needs the hub. */
  async exportBase(s:Scope,output:string,version?:number):Promise<{version:number;output:string}> {
    try{
      await this.context(s);const {native,ref}=await this.repository();
      if(!native.exportVersion)failure('coordinator.unsupported','This native layer cannot export repository versions.');
      const base=version??(await native.status(ref,this.copy(s))).version;
      if(!base)failure('coordinator.notFound','The working copy has no checkout to compare with.',{...s});
      await mkdir(dirname(output),{recursive:true});
      return {version:(await native.exportVersion(ref,programPath(s.target),base,output)).version,output};
    }catch(error){throw surfaced(error);}
  }
  /** Saves every running worker of a session into its working copy. */
  async saveAll(session:string){
    const items=[];
    for(const r of (await this.contexts(session)).filter(r=>!r.closedAt)){
      const s={session:r.session,target:r.target};
      if(r.worker!=='running'){items.push({target:r.target,state:'idle'});continue;}
      try{await this.saveWorkingCopy(s);items.push({target:r.target,state:'saved'});}
      catch(error){items.push({target:r.target,state:'failed',reason:error instanceof Error?error.message:String(error)});}
    }
    return {session,items,saved:items.filter(i=>i.state==='saved').length,failed:items.filter(i=>i.state==='failed').length};
  }
  /** Hub, native runtime and worker state; nothing about past operations. */
  async diagnostics(s?:Scope){
    const hub=await this.hub().then(h=>h.status()).then(status=>({state:'available',...status}),error=>{const e=surfaced(error);return {state:'unavailable',reason:e instanceof Error?e.message:String(e)};});
    const native=await this.o.native().then(n=>({state:'ready',runtimeFingerprint:n.runtimeFingerprint,ghidraHome:n.native.ghidraHome??null}),error=>({state:'unavailable',reason:error instanceof Error?error.message:String(error)}));
    const contexts=(await this.contexts(s?.session)).filter(r=>!s?.target||r.target===s.target)
      .map(r=>({session:r.session,target:r.target,name:r.name,mode:r.mode,state:r.closedAt?'closed':'open',worker:r.worker,pid:this.running.get(this.key(r))?.worker.pid??null}));
    return {hub,native,contexts,runningWorkers:this.running.size};
  }

  /** Runs a research step on the context's worker. A stopped worker starts again, which needs the hub. */
  async withWorker<T>(s:Scope,action:(worker:NativeWorker)=>Promise<T>):Promise<T> {
    return this.ordered(s,async()=>{
      const record=await this.context(s);
      let current=this.running.get(this.key(s));
      if(!current){
        let repository;
        try{repository=await this.repository();}
        catch(error){const surfacedError=surfaced(error);
          if(surfacedError instanceof CliError&&surfacedError.code==='hub.unavailable')
            failure('hub.unavailable','Hub unavailable and this context has no running worker; its working copy can be read again once the hub is back.',{...s});
          throw surfacedError;}
        await this.startWorker(s,repository.native,repository.ref,record.mode);current=this.running.get(this.key(s))!;
      }
      this.touch(s);
      return action(current.worker);
    });
  }
  request(s:Scope,method:'GET'|'POST',path:string,parameters:Record<string,unknown>={}){return this.withWorker(s,worker=>worker.request(method,path,parameters));}
  /** Saves the worker's program into the working copy (not to the server). */
  saveWorkingCopy(s:Scope){return this.withWorker(s,async worker=>{await worker.save();return {...s,state:'saved'};});}

  private async startWorker(s:Scope,native:NativeGhidra,ref:RepositoryRef,mode:ToolMode){
    const worker=await native.startWorker(ref,this.copy(s),mode);this.running.set(this.key(s),{worker,mode});this.touch(s);
  }
  private touch(s:Scope){
    const current=this.running.get(this.key(s));if(!current)return;
    if(current.timer)clearTimeout(current.timer);
    current.timer=setTimeout(()=>{void this.ordered(s,()=>this.stopWorker(s)).catch(()=>{});},(this.o.idleMinutes??15)*60_000);current.timer.unref();
  }
  private async stopWorker(s:Scope){
    const current=this.running.get(this.key(s));if(!current)return;
    if(current.timer)clearTimeout(current.timer);
    try{await current.worker.save();}finally{this.running.delete(this.key(s));await current.worker.stop();}
  }
  /** Stops the worker and runs one native step that needs the server. */
  private native<T>(s:Scope,action:(native:NativeGhidra,ref:RepositoryRef,copy:WorkingCopy)=>Promise<T>,closedOk=false):Promise<T> {
    return this.ordered(s,async()=>{
      if(closedOk){if(!await this.record(s))failure('coordinator.notFound','No context for this session and target.',{...s});}
      else await this.context(s);
      const {native,ref}=await this.repository();
      await this.stopWorker(s);
      return action(native,ref,this.copy(s));
    });
  }
  private view(status:CheckoutStatus){return {version:status.version,latestVersion:status.latestVersion,modified:status.modified,checkedOut:status.checkedOut};}
  private conflict(s:Scope,result:{conflicts:number;summary:string},action:string):never {
    return failure('coordinator.conflict',action+' found '+result.conflicts+' conflict(s): '+result.summary+'. The working copy keeps its changes; resolve them in Ghidra or discard them.',{...s,state:'conflict',conflicts:result.conflicts,summary:result.summary});
  }

  /** Publishes the working copy with Ghidra's merge. An unmodified copy returns `unchanged`, so repeating is safe. */
  async merge(s:Scope,options:{comment?:string;close?:boolean}={}) {
    const result=await this.native(s,async(native,ref,copy)=>{
      const outcome=await native.checkin(ref,copy,options.comment??'insight-cli merge');
      if(outcome.state==='conflict')this.conflict(s,outcome,'Merge');
      if(options.close){await native.release(ref,copy,false);await rm(this.recordPath(s),{force:true});}
      return outcome as {state:'published'|'unchanged';version:number};
    });
    return {...s,state:result.state,version:result.version,...(options.close?{closed:true,released:true}:{})};
  }
  /** Merges newer server versions into the working copy. */
  async refresh(s:Scope) {
    const result=await this.native(s,async(native,ref,copy)=>{
      const outcome=await native.update(ref,copy);if(outcome.state==='conflict')this.conflict(s,outcome,'Refresh');
      return outcome as {state:'updated'|'current';version:number};
    });
    return {...s,state:result.state,version:result.version};
  }
  /** Drops local changes and checks out the latest version again. */
  async discard(s:Scope) {
    const status=await this.native(s,(native,ref,copy)=>native.discard(ref,copy));
    return {...s,state:'discarded',...this.view(status)};
  }
  /** Stops the worker. `release` also ends the checkout and deletes the copy; a modified copy needs `force`. */
  async close(s:Scope,options:{release?:boolean;force?:boolean}={}) {
    if(!options.release)return this.ordered(s,async()=>{
      const record=await this.record(s);if(!record)failure('coordinator.notFound','No context for this session and target.',{...s});
      await this.stopWorker(s);if(!record.closedAt)await this.save({...record,closedAt:new Date().toISOString()});
      return {...s,state:'closed',released:false};
    });
    return this.native(s,async(native,ref,copy)=>{
      const status=await native.status(ref,copy);
      if(status.modified&&!options.force)failure('coordinator.modified','The working copy has unpublished changes; merge them, discard them, or close with --force.',{...s,state:'modified',...this.view(status)});
      await native.release(ref,copy,Boolean(options.force));await rm(this.recordPath(s),{force:true});
      return {...s,state:'closed',released:true,discardedChanges:status.modified};
    },true);
  }
  async status(s:Scope) {
    return this.ordered(s,async()=>{
      const record=await this.record(s);if(!record)failure('coordinator.notFound','No context for this session and target.',{...s});
      const base={...s,name:record.name,sha256:record.sha256,mode:record.mode,state:record.closedAt?'closed':'open',worker:this.running.has(this.key(s))?'running':'stopped'};
      try{const {native,ref}=await this.repository();return {...base,hub:'available',...this.view(await native.status(ref,this.copy(s)))};}
      catch(error){const e=surfaced(error);if(e instanceof CliError&&e.code==='hub.unavailable')return {...base,hub:'unavailable'};throw e;}
    });
  }
  /** Contexts on this machine, from the working copy records. */
  async contexts(session?:string):Promise<(ContextRecord&{worker:'running'|'stopped'})[]> {
    const sessions=session?[session]:await readdir(this.paths.contexts).catch(error=>{if(error.code==='ENOENT')return [] as string[];throw error;});
    const result=[];
    for(const name of sessions.sort()){
      const files=await readdir(join(this.paths.contexts,name)).catch(error=>{if(error.code==='ENOENT'||error.code==='ENOTDIR')return [] as string[];throw error;});
      for(const file of files.filter(f=>f.endsWith('.json')).sort()){
        const record=await this.record({session:name,target:file.slice(0,-5)});
        if(record)result.push({...record,worker:this.running.has(this.key(record))?'running' as const:'stopped' as const});
      }
    }
    return result;
  }
  /** The original input of a target, downloaded from the hub into the installation cache and hash verified. */
  async targetFile(targetId:string):Promise<string> {
    try{const hub=await this.hub();return await this.download(hub,await hub.target((await this.project(hub)).id,targetId));}
    catch(error){throw surfaced(error);}
  }
  private async download(hub:HubClient,target:HubTarget):Promise<string> {
    const path=this.paths.blobCache(target.sha256);
    try{if(await fileSha256(path)===target.sha256)return path;}catch(error){if((error as NodeJS.ErrnoException).code!=='ENOENT')throw error;}
    await mkdir(dirname(path),{recursive:true});await hub.getBlob(target.sha256,path);
    if(await fileSha256(path)!==target.sha256){await rm(path,{force:true});failure('hub.invalid','Downloaded binary does not match its sha256.');}
    return path;
  }
  /** Releases unmodified copies of closed contexts and cached binaries no open context uses. */
  async gc(options:{dryRun?:boolean}={}) {
    const records=await this.contexts(),released:Scope[]=[],retained:(Scope&{reason:string})[]=[],removedBlobs:string[]=[];
    const closed=records.filter(r=>r.closedAt);
    if(closed.length){
      const {native,ref}=await this.repository().catch(error=>{throw surfaced(error);});
      for(const r of closed){const s={session:r.session,target:r.target};
        await this.ordered(s,async()=>{
          const status=await native.status(ref,this.copy(s));
          if(status.modified){retained.push({...s,reason:'modified'});return;}
          if(!options.dryRun){await native.release(ref,this.copy(s),false);await rm(this.recordPath(s),{force:true});}
          released.push(s);
        });
      }
    }
    const used=new Set(records.filter(r=>!r.closedAt).map(r=>r.sha256)),cache=dirname(dirname(this.paths.blobCache('00')));
    for(const prefix of await readdir(cache).catch(()=>[] as string[]))
      for(const blob of await readdir(join(cache,prefix)).catch(()=>[] as string[]))
        if(!used.has(blob)){if(!options.dryRun)await rm(join(cache,prefix,blob),{force:true});removedBlobs.push(blob);}
    return {state:options.dryRun?'preview':'collected',released,retained,removedBlobs};
  }
  /** Stops every worker of this owner (IPC owner shutdown or profile change). Working copies stay. */
  async dispose(){
    await Promise.allSettled([...this.running.keys()].map(key=>{const [session,target]=key.split('/') as [string,string];return this.ordered({session,target},()=>this.stopWorker({session,target}));}));
  }
}
