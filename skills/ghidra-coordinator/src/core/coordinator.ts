// Coordinator core on the hub (#161, docs/HUB.md). State is the filesystem, Ghidra and the hub; no journals,
// receipts, request ids or tokens. Every command reads that truth and acts on it, so repeating one converges.
import {createHash,randomBytes} from 'node:crypto';
import {createReadStream} from 'node:fs';
import {copyFile,mkdir,mkdtemp,readdir,readFile,rename,rm,stat,utimes,writeFile} from 'node:fs/promises';
import {uptime} from 'node:os';
import {mergeAudit} from '../merge-audit.js';
import {basename,dirname,join} from 'node:path';
import {CliError} from '@eyeauras/cli-factory';
import type {HubClient,HubProject,HubStatus,HubTarget,HubTargetChange} from '../hub/contract.js';
import type {CheckoutStatus,LoaderInputs,NativeCall,NativeConflict,NativeGhidra,NativeWorker,RepositoryRef,WorkingCopy} from '../native/contract.js';
import {targetTag,versionLabel} from '../hub/settings.js';
import {localPaths,programPath} from './layout.js';

/** A context: session and target; `project`, when given, must be the hub project the context was opened in (#198). */
export interface Scope {session:string;target:string;project?:string}
export type ToolMode='headless'|'gui';
export interface CoordinatorOptions {
  hub:()=>Promise<HubClient>;
  native:()=>Promise<{native:NativeGhidra;runtimeFingerprint:string}>;
  /** Profile analysis directory and the directory of the installation-wide cache (layout.ts localPaths). */
  analysis:string;
  cacheBase:string;
  /** Hub project name: profile setting `project`, default the profile name. */
  project:string;
  /** Idle minutes after the last call before a context worker stops (default 15). */
  idleMinutes?:number;
  /** `open` starts a background gc at most this often per profile, across owners (default 60; 0 never). */
  gcIntervalMinutes?:number;
  /** When this machine booted (ms since epoch); a lease last used before it has ended. Default: from the OS uptime. */
  bootedAt?:()=>number;
}
/** Minimal local context list: what was opened, nothing about operations. */
interface ContextRecord {session:string;target:string;name:string;sha256:string;mode:ToolMode;openedAt:string;closedAt?:string;
  /** Hub project the context was opened in (#191); absent in records of older versions, which used the profile's. */
  project?:string;
  /** Its id, so --project may name the project either way (#198). */
  projectId?:string;
  /**
   * The working copy, relative to the analysis directory (#201): `copies/<target>/<id>`, kept when the copy is handed to
   * another session. Absent in records of older versions, whose copy is `contexts/<session>/<target>` and is never handed out.
   */
  copy?:string;
  /** Ghidra refused to hand this copy to another session (unpublished changes, local files); it stays with this one. */
  keptAside?:{reason:string;at:string}}
/** A pooled copy's lease and, when Ghidra kept it aside, why (#201); nothing for a copy of an older version. */
export const pooled=(r:{lease?:LeaseState;keptAside?:{reason:string}})=>r.lease?{lease:r.lease,...(r.keptAside?{keptAsideReason:r.keptAside.reason}:{})}:{};
/** Lease of a pooled copy, derived from its record and never stored (#201). */
export type LeaseState='leased'|'free'|'expired'|'aside';
interface Running {worker:NativeWorker;mode:ToolMode;timer?:NodeJS.Timeout;killed?:boolean}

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
/** A cached binary unused for this long and not used by an open context of this profile may be collected (other profiles share the cache). */
export const BLOB_CACHE_GRACE_MS=24*3_600_000;
/**
 * An open context without a running worker and not used for this long is collected like a closed one (#177). Its record's
 * modification time is its last use: every command on the context sets it. Copies are created by opens, so `open` is
 * where gc starts by itself.
 */
export const CONTEXT_IDLE_MS=24*3_600_000;
/**
 * An open pooled copy not used for this long, or not used since the machine booted, is handed to the next
 * `open --session new` (#201). Holders are expected to close; this is the safety net for one that did not.
 */
export const LEASE_IDLE_MS=4*3_600_000;
const isUnavailable=(error:unknown)=>error instanceof CliError&&error.code==='hub.unavailable';
const hubCode=(error:unknown)=>{const code=(error as {code?:unknown})?.code;return typeof code==='string'?code.replace(/_([a-z])/g,(_,c:string)=>c.toUpperCase()):undefined;};

export class Coordinator {
  private readonly running=new Map<string,Running>();
  private readonly queues=new Map<string,Promise<unknown>>();
  private readonly paths;
  /** The hub client, connected once and again only after the hub was unavailable. */
  private hubClient?:Promise<HubClient>;
  /** Hub projects by name, each looked up once; dropped with the client, or when the hub no longer knows one here. */
  private readonly hubProjects=new Map<string,HubProject>();
  /** The background gc started by `open`, while it runs. */
  private collecting?:Promise<unknown>;
  constructor(private readonly o:CoordinatorOptions){this.paths=localPaths(o.analysis,o.cacheBase);}

  private key(s:Scope){return s.session+'/'+s.target;}
  /** The record's working copy; a record of an older version keeps its copy at `contexts/<session>/<target>`. */
  private copy(r:Scope&{copy?:string}):WorkingCopy{return {root:r.copy?join(this.o.analysis,r.copy):this.paths.context(r.session,r.target),programPath:programPath(r.target)};}
  /** The working copy of a context, from its record. */
  private async copyOf(s:Scope):Promise<WorkingCopy>{
    const record=await this.record(s);if(!record)failure('coordinator.notFound','No context for this session and target.',{...s});
    return this.copy(record);
  }
  private recordPath(s:Scope){return join(this.paths.contexts,s.session,s.target+'.json');}
  /** Commands on one context run one at a time; other contexts are independent. */
  private async ordered<T>(s:Scope,action:()=>Promise<T>):Promise<T> {
    const key=this.key(s),previous=this.queues.get(key),task=(previous??Promise.resolve()).catch(()=>{}).then(action);
    const current=this.running.get(key);
    if(current?.timer){clearTimeout(current.timer);current.timer=undefined;}
    this.queues.set(key,task);
    try{return await task;}catch(error){throw this.surface(error);}finally{
      if(this.queues.get(key)===task){
        this.queues.delete(key);
        // Only a drained queue is idle. A failed save also leaves its worker eligible for a later stop.
        // In a GUI worker a person may be at work, whose steps are not commands: it stays until closed.
        const entry=this.running.get(key);
        if(entry&&entry.mode!=='gui'){
          const timer=setTimeout(()=>{
            if(entry.timer===timer)void this.ordered(s,()=>this.stopWorker(s)).catch(()=>{});
          },(this.o.idleMinutes??15)*60_000);
          entry.timer=timer;timer.unref();
        }
      }
    }
  }
  /** A failure as the user sees it; an unavailable hub drops the cached client and project, an unknown or moved project the project. */
  private surface(error:unknown):unknown{
    const code=hubCode(error);
    if(code==='hub.unavailable'){this.hubClient=undefined;this.hubProjects.clear();}
    else if(code==='hub.notFound'||code==='hub.moved')this.hubProjects.clear();
    return surfaced(error);
  }
  /** The hub client; `fresh` when this call connected it (its connectedStatus is current). */
  private async hub():Promise<{hub:HubClient;fresh:boolean}>{
    const fresh=!this.hubClient,pending=this.hubClient??=this.o.hub();
    try{return {hub:await pending,fresh};}catch(error){if(this.hubClient===pending)this.hubClient=undefined;throw this.surface(error);}
  }
  /**
   * Runs idempotent hub requests. A cached client whose hub went away (a local hub that idled out, a restarted hub) is
   * connected again, which starts a local hub, and the requests run once more.
   */
  private async withHub<T>(action:(hub:HubClient,fresh:boolean)=>Promise<T>):Promise<T>{
    const first=await this.hub();
    try{return await action(first.hub,first.fresh);}
    catch(error){
      const e=this.surface(error);if(first.fresh||!isUnavailable(e))throw e;
      const again=await this.hub();
      try{return await action(again.hub,again.fresh);}catch(retry){throw this.surface(retry);}
    }
  }
  /**
   * Hub project (`name`, default the profile's), Ghidra endpoint and native layer for one changing step. Ghidra Server
   * idles out, so it is ensured every time.
   */
  private repository(name=this.o.project){
    return this.withHub(async hub=>{
      const {native,runtimeFingerprint}=await this.o.native();
      const offer=native.java&&native.ghidraHome?{java:native.java,ghidraHome:native.ghidraHome}:undefined;
      const endpoint=await hub.ensureGhidra(runtimeFingerprint,offer),project=await this.project(hub,name);
      const ref:RepositoryRef={...endpoint,repository:project.repository};
      return {hub,native,project,ref};
    });
  }
  private async record(s:Scope):Promise<ContextRecord|undefined> {
    let record:ContextRecord;
    try{record=JSON.parse(await readFile(this.recordPath(s),'utf8')) as ContextRecord;}
    catch(error){if((error as NodeJS.ErrnoException).code==='ENOENT')return;throw error;}
    const own=record.project??this.o.project;
    if(s.project!==undefined&&s.project!==own&&s.project!==record.projectId)
      failure('coordinator.invalid',`Session ${s.session} target ${s.target} is in hub project ${own}, not ${s.project}; omit --project or pass --project ${own}.`,{session:s.session,target:s.target,project:own});
    // Session and target are the record's path: a copy handed to another session is renamed first, then rewritten.
    return {...record,session:s.session,target:s.target};
  }
  private async save(record:ContextRecord){
    const path=this.recordPath(record),temporary=path+'.'+process.pid+'.tmp';
    await mkdir(dirname(path),{recursive:true});await writeFile(temporary,JSON.stringify(record,null,1));await rename(temporary,path);
  }
  private async context(s:Scope):Promise<ContextRecord> {
    const record=await this.record(s);
    if(!record)failure('coordinator.notFound','No context for this session and target; run `ghidra open --session <id> --target <id>`.',{...s});
    if(record.closedAt)failure('coordinator.closed','This context is closed; reopen it with `ghidra open --session '+s.session+' --target '+s.target+'`.',{...s});
    await this.used(s);
    return record;
  }

  /** A hub project by name, created when absent (a changing step). */
  private async project(hub:HubClient,name:string):Promise<HubProject>{
    let p=this.hubProjects.get(name);if(!p){p=await hub.project(name);this.hubProjects.set(name,p);}return p;
  }
  /** The project on the hub without creating it (read-only commands never create projects or start Ghidra Server). */
  private async existingProject(hub:HubClient,name=this.o.project):Promise<HubProject|undefined>{
    const cached=this.hubProjects.get(name);if(cached)return cached;
    const p=(await hub.projects()).find(x=>x.name===name);if(p)this.hubProjects.set(name,p);return p;
  }
  /** This profile's hub project, or the one named (by name or id), when it exists. */
  private async namedProject(hub:HubClient,name?:string):Promise<HubProject|undefined>{
    return name===undefined?this.existingProject(hub):(await hub.projects()).find(p=>p.name===name||p.id===name);
  }
  /** Targets of this profile's hub project, or of `project`; none when the project does not exist. */
  async targets(project?:string):Promise<HubTarget[]>{
    return this.withHub(async hub=>{const p=await this.namedProject(hub,project);return p?await hub.targets(p.id):[];});
  }
  /**
   * Uploads a binary and registers it as a target of a hub project without importing it into Ghidra (#193); a later
   * `open --target` imports it when first needed. Repeating it changes nothing; a version label and tags may be set at once.
   */
  async addTarget(file:string,o:{project?:string;change?:HubTargetChange}={}){
    const change=o.change??{};
    if('versionLabel' in change)versionLabel(change.versionLabel);
    change.addTags?.forEach(targetTag);
    return this.withHub(async hub=>{
      const p=await this.project(hub,o.project??this.o.project),sha256=await fileSha256(file),uploaded=await hub.putBlob(sha256,file);
      const registered=await hub.registerTarget(p.id,{sha256,name:basename(file)});
      const changed='versionLabel' in change||change.addTags?.length;
      const target=changed?await hub.updateTarget(p.id,registered.target.id,change):registered.target;
      return {project:p.name,target,uploaded,registered:registered.created,alsoIn:registered.alsoIn??[]};
    });
  }
  /** Sets or clears a target's version label and adds or removes its tags on the hub (#182). */
  async updateTarget(targetId:string,change:HubTargetChange,project?:string):Promise<HubTarget>{
    return this.withHub(async hub=>{
      const p=await this.namedProject(hub,project);if(!p)failure('hub.notFound','Hub project '+(project??this.o.project)+' does not exist yet.');
      return hub.updateTarget(p.id,targetId,change);
    });
  }

  /**
   * Opens a file or a registered target in a session. A new file is uploaded once and registered by its sha256;
   * the first machine to find the program absent imports and publishes version 1. Others only check out.
   */
  async open(input:{file?:string;target?:string;session:string|'new';analysis?:boolean;mode?:ToolMode;loader?:LoaderInputs;project?:string}) {
    if(Boolean(input.file)===Boolean(input.target))failure('coordinator.invalid','Supply exactly one input file or --target.');
    try{
      const projectName=input.project??this.o.project,{hub,native,project,ref}=await this.repository(projectName);
      let alsoIn:string[]=[];
      let target:HubTarget,uploaded=false,registered=false,file=input.file;
      if(file){
        const sha256=await fileSha256(file);
        uploaded=await hub.putBlob(sha256,file);
        const result=await hub.registerTarget(project.id,{sha256,name:basename(file)});target=result.target;registered=result.created;alsoIn=result.alsoIn??[];
      }else target=await hub.target(project.id,input.target!);
      const path=programPath(target.id);let published=false;
      // A given file is imported unless the program exists (importPublish answers 'exists'); a target by id is checked
      // first, so its binary is downloaded only when the program is absent.
      if(input.file||!await native.exists(ref,path)){
        file??=await this.download(hub,target);
        // Version 1 is the raw import, published over a short connection; analysis follows in the working copy (#219).
        published=(await native.importPublish({repository:ref,file,programPath:path,name:target.name,analysis:false,
          ...(input.loader?{loader:input.loader}:{})})).state==='published';
      }
      const session=input.session==='new'?newSession():input.session,s={session,target:target.id};
      const initial=input.analysis&&published;
      let stage:'checkout'|'start'|'analysis'|'merge'='checkout';
      const opened=await this.ordered(s,async()=>{
        // A new session takes a free pooled copy of this program when there is one; otherwise it checks out (#201).
        const handed=input.session==='new'?await this.handOut(s,project.id,native,ref):undefined;
        // A handed-out copy brings only its copy: mode and openedAt are the new session's own.
        const previous=await this.record(s),own=handed?undefined:previous,mode=input.mode??own?.mode??'headless',key=this.key(s),current=this.running.get(key);
        if(current&&current.mode!==mode)await this.stopWorker(s);
        const copy=previous?previous.copy:'copies/'+target.id+'/'+randomBytes(6).toString('hex');
        // Reopening clears keptAside: the holder publishes or discards, and its next close returns the copy to the pool.
        const record:ContextRecord={session,target:target.id,name:target.name,sha256:target.sha256,mode,openedAt:own&&!own.closedAt?own.openedAt:new Date().toISOString(),
          project:projectName,projectId:project.id,...(copy===undefined?{}:{copy})};
        // A running worker holds the copy, which is checked out already: reopening only reads its status and keeps the worker.
        const reuse=this.running.has(key),status=reuse?await this.modified(s,await native.status(ref,this.copy(record))):handed??await native.checkout(ref,this.copy(record));
        await this.save(record);
        stage='start';
        if(!reuse)await this.startWorker(record,native,mode);
        const info={session,target:target.id,name:target.name,sha256:target.sha256,project:projectName,
          ...(uploaded?{uploaded}:{}),...(registered?{registered}:{}),...(published?{published}:{}),mode,
          ...(alsoIn.length?{alsoIn,note:'This binary is also registered in '+alsoIn.join(', ')+'; Ghidra analysis is kept per project.'}:{})};
        if(!initial)return {...info,...this.view(status),...(input.analysis?{analysis:'skipped',reason:'The program already exists. Use ghidra analysis run for explicit analysis.'}:{})};

        // Keep the queue through publication so no later command can add edits to the initial analysis.
        stage='analysis';
        mergeAudit.getStore()?.('initialAnalysis',s);
        const worker=this.running.get(key)!.worker;
        if(!worker.analyze)failure('coordinator.unsupported','This native layer cannot run analysis in the worker.');
        await worker.analyze({include:[],exclude:[]});
        stage='merge';
        const merged=await this.checkin(s,'insight-cli initial analysis',record);
        const outcome:{version:number;checkedOut:boolean;modified?:boolean;latestVersion?:number}={
          version:merged.version,checkedOut:status.checkedOut};
        return {...info,analysis:merged.state,...outcome};
      }).catch(error=>{
        if(initial&&error instanceof Error){
          const scope=`--session ${session} --target ${target.id}`;
          error.message+=` Version 1 (the raw import) is published. Initial ${stage} failed for ${scope}.`;
          if(stage==='merge'){
            if(!(error instanceof CliError&&error.code==='coordinator.conflict'))
              error.message+=` Analysis was saved. Retry ghidra merge ${scope}.`;
          }else{
            if(stage!=='analysis')error.message+=` First run ghidra open ${scope} --project "${projectName}".`;
            error.message+=` Run ghidra analysis run ${scope}, then ghidra merge ${scope}.`;
          }
        }
        throw error;
      });
      this.collectInBackground();
      return opened;
    }catch(error){throw this.surface(error);}
  }
  /**
   * Hands a free pooled copy of `s.target` in hub project `projectId` to the new session `s` (#201): closed, or open and
   * not used for LEASE_IDLE_MS or since the machine booted, most recently used first (the smallest Update). Ghidra
   * decides in one native step, in the copy's own order: a copy with unpublished changes or local files is kept aside
   * with its session; a clean one is updated to the latest version, and its record moves to `s`, so the session that
   * held it finds no context. No copy: undefined, and the caller checks out as before.
   */
  private async handOut(s:Scope,projectId:string,native:NativeGhidra,ref:RepositoryRef):Promise<CheckoutStatus|undefined>{
    if(!native.adopt)return;
    const free=(r:{lease?:LeaseState})=>r.lease==='free'||r.lease==='expired';
    // The pool never blocks work: anything but an unavailable hub (which a checkout needs too) moves on to the next
    // candidate, and in the end to a new checkout.
    const onward=(error:unknown)=>{if(hubCode(error)==='hub.unavailable')throw error;return undefined;};
    const candidates=await this.contexts().then(all=>all.filter(r=>r.target===s.target&&r.projectId===projectId&&free(r)&&!this.queues.has(this.key(r)))
      .sort((x,y)=>y.lastUse.localeCompare(x.lastUse)),onward)??[];
    for(const candidate of candidates){
      const status=await this.ordered(candidate,async()=>{
        // Another open may have taken it, or its holder used it, while this one waited.
        const record=await this.record(candidate);if(!record)return;
        const lastUse=await stat(this.recordPath(candidate)).then(st=>st.mtimeMs,()=>undefined);
        if(lastUse===undefined||!free({lease:this.lease(record,lastUse)}))return;
        const copy=this.copy(record);let adopted:CheckoutStatus;
        try{adopted=await native.adopt!(ref,copy);}
        catch(error){
          // Ghidra's refusal (unpublished changes or local files, no checkout or project, an Update it could not do)
          // keeps the copy with its session; a transient failure leaves it free for the next open.
          if(!['native.modified','native.invalid','native.not_found'].includes(String((error as {code?:unknown}).code)))throw error;
          await this.save({...record,keptAside:{reason:error instanceof Error?error.message:String(error),at:new Date().toISOString()}});return;
        }
        await mkdir(dirname(this.recordPath(s)),{recursive:true});await rename(this.recordPath(candidate),this.recordPath(s));
        // The previous session's scratch and staged debugger runs are not the new holder's.
        for(const leftover of ['tmp','debugger-run'])await rm(join(copy.root,leftover),{recursive:true,force:true}).catch(()=>{});
        return adopted;
      }).catch(onward);
      if(status)return status;
    }
  }
  /** The lease of a pooled copy: its worker runs or it was used within LEASE_IDLE_MS since the machine booted (#201). */
  private lease(r:ContextRecord,lastUse:number):LeaseState{
    if(this.running.has(this.key(r)))return 'leased';
    if(r.keptAside)return 'aside';
    if(r.closedAt)return 'free';
    const booted=this.o.bootedAt?.()??Date.now()-uptime()*1000;
    return lastUse<booted||Date.now()-lastUse>=LEASE_IDLE_MS?'expired':'leased';
  }
  /**
   * Starts gc without waiting for it, when none runs here and the profile's last start (the stamp's modification time,
   * so a new owner keeps the interval) is older than the interval. A failed run is left to the next one.
   */
  private collectInBackground(){
    const minutes=this.o.gcIntervalMinutes??60;if(!minutes||this.collecting)return;
    const stamp=join(this.o.analysis,'contexts.gc');
    this.collecting=(async()=>{
      const last=await stat(stamp).then(st=>st.mtimeMs,()=>0);if(Date.now()-last<minutes*60_000)return;
      await mkdir(this.o.analysis,{recursive:true});await writeFile(stamp,'');await this.gc();
    })().catch(()=>{}).finally(()=>{this.collecting=undefined;});
  }
  /** Records a use of the context: its record's modification time is what idle collection reads. */
  private async used(s:Scope){const now=new Date();await utimes(this.recordPath(s),now,now);}

  /** The native layer alone (no hub): file-level helpers and installation facts. */
  async nativeLayer():Promise<NativeGhidra>{try{return (await this.o.native()).native;}catch(error){throw this.surface(error);}}
  /** Runs one file-level native helper in the native host (no hub, no worker). */
  async helper(main:string,request:Record<string,unknown>,call?:NativeCall):Promise<unknown>{
    const native=await this.nativeLayer();if(!native.helper)failure('coordinator.unsupported','This native layer cannot run file-level helpers.');
    try{return await native.helper(main,request,call);}catch(error){throw this.surface(error);}
  }
  /** A new private scratch directory on this machine; the caller removes it. */
  async scratch(prefix='work'):Promise<string>{const parent=join(this.o.analysis,'temp',prefix);await mkdir(parent,{recursive:true});return mkdtemp(join(parent,'x-'));}
  /** A machine-local directory below the profile analysis directory (e.g. version-tracking sessions). */
  localDirectory(...parts:string[]){return join(this.o.analysis,...parts);}
  /** A new scratch directory inside the working copy: the worker's bridge reads and writes files only below the copy root. */
  async copyScratch(s:Scope):Promise<string>{const parent=join((await this.copyOf(s)).root,'tmp');await mkdir(parent,{recursive:true});return mkdtemp(join(parent,'x-'));}
  /**
   * Marks a use of an open context in its order, for a command that works on the copy outside a worker: a gc releasing
   * the copy finishes first (the command then finds no context), and after this use gc keeps the copy for a day.
   */
  async use(s:Scope){return this.ordered(s,()=>this.context(s));}
  /** The hub project a context was opened in (undefined: the profile's). */
  async contextProject(s:Scope){
    const record=await this.record(s);
    if(!record&&s.project!==undefined)failure('coordinator.notFound','No context to resolve --project for this session and target.',{...s});
    return record?.project;
  }
  /** Root of a context's working copy (scripts and other context-local files). */
  async copyRoot(s:Scope){return (await this.copyOf(s)).root;}
  /** Mode of an open context. */
  async mode(s:Scope):Promise<ToolMode>{return (await this.context(s)).mode;}
  /** Restarts the context's worker in another mode (the worker saves first). Opening with --mode does the same. */
  async setMode(s:Scope,mode:ToolMode){
    return this.ordered(s,async()=>{
      const record=await this.context(s);if(record.mode===mode&&this.running.has(this.key(s)))return;
      await this.stopWorker(s);await this.save({...record,mode});
      await this.startWorker(record,await this.localNative(),mode);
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
  /** Compare the same checkout whose state we report, without starting a worker for a clean copy. */
  async compareCheckout<T>(s:Scope,diff:(worker:NativeWorker,version:number)=>Promise<T>){
    return this.ordered(s,async()=>{
      const record=await this.context(s),{native,ref}=await this.repository(record.project);
      const {version,modified}=await this.modified(s,await native.status(ref,this.copy(record)));
      if(!version)failure('coordinator.notFound','The working copy has no checkout to compare with.',{...s});
      return {version,modified,value:modified?await diff(await this.workerFor(record),version):undefined};
    });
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
    const hub=await this.withHub(async(h,fresh)=>fresh&&h.connectedStatus?h.connectedStatus:h.status())
      .then(status=>({state:'available',...status}),e=>({state:'unavailable',reason:e instanceof Error?e.message:String(e)}));
    const native=await this.o.native().then(n=>({state:'ready',runtimeFingerprint:n.runtimeFingerprint,ghidraHome:n.native.ghidraHome??null}),error=>({state:'unavailable',reason:error instanceof Error?error.message:String(error)}));
    const contexts=(await this.contexts(s?.session)).filter(r=>!s?.target||r.target===s.target)
      .map(r=>({session:r.session,target:r.target,name:r.name,mode:r.mode,state:r.closedAt?'closed':'open',worker:r.worker,pid:this.running.get(this.key(r))?.worker.pid??null,lastUse:r.lastUse,...pooled(r)}));
    return {hub,native,contexts,runningWorkers:this.running.size};
  }

  /** Runs a research step on the context's worker. A stopped worker starts again from the working copy alone, without the hub. */
  async withWorker<T>(s:Scope,action:(worker:NativeWorker)=>Promise<T>):Promise<T> {
    return this.ordered(s,async()=>action(await this.workerFor(await this.context(s))));
  }
  /**
   * Runs a step on a context's worker that reads another context's working copy: that one is saved first and no command
   * changes it meanwhile. Both queues are taken in one order, so that two such steps cannot wait for each other.
   */
  async withSource<T>(s:Scope,source:Scope,action:(worker:NativeWorker,from:WorkingCopy)=>Promise<T>):Promise<T> {
    const [first,second]=this.key(source)<this.key(s)?[source,s]:[s,source];
    return this.ordered(first,()=>this.ordered(second,async()=>{
      const from=await this.context(source),record=await this.context(s);
      await this.running.get(this.key(source))?.worker.save();
      return action(await this.workerFor(record),this.copy(from));
    }));
  }
  private async workerFor(record:ContextRecord){
    const key=this.key(record);
    if(!this.running.has(key))await this.startWorker(record,await this.localNative(),record.mode);
    return this.running.get(key)!.worker;
  }
  request(s:Scope,method:'GET'|'POST',path:string,parameters:Record<string,unknown>={}){return this.withWorker(s,worker=>worker.request(method,path,parameters));}
  /** Saves the worker's program into the working copy (not to the server). */
  saveWorkingCopy(s:Scope){return this.withWorker(s,async worker=>{await worker.save();return {...s,state:'saved'};});}

  /** The native layer for work on a local copy alone (no hub, no server). */
  private async localNative():Promise<NativeGhidra>{
    try{return (await this.o.native()).native;}catch(error){throw this.surface(error);}
  }
  private async startWorker(s:Scope&{copy?:string},native:NativeGhidra,mode:ToolMode){
    const key=this.key(s),worker=await native.startWorker(this.copy(s),mode),entry:Running={worker,mode};
    this.running.set(key,entry);
    // A worker that exits on its own (crash, killed) is forgotten: the next call starts a new one, and merge or close do not save through it.
    void worker.exited?.then(()=>{if(this.running.get(key)===entry){if(entry.timer)clearTimeout(entry.timer);this.running.delete(key);}});
  }
  private async stopWorker(s:Scope,dropEdits=false){
    const current=this.running.get(this.key(s));if(!current)return;
    if(current.timer)clearTimeout(current.timer);
    // Saved first, in both modes: a save that fails keeps the worker and the edits only it holds, and the step that
    // needed the stop (close, release, a closed-copy step) fails with the reason instead of losing them (#198). A worker
    // that already exited has nothing left to save; discard and a forced release drop the edits anyway.
    if(!dropEdits)try{await current.worker.save();}
    catch(error){if(current.worker.running!==false)throw error;}
    this.running.delete(this.key(s));await current.worker.stop();
  }
  /**
   * Stops the worker and runs one native step that needs the server. With `inWorker`, a running worker that can do the
   * step does it on its open program, which stays open (no JVM start, no program reopen); `undefined` falls back.
   */
  private native<T>(s:Scope,action:(native:NativeGhidra,ref:RepositoryRef,copy:WorkingCopy)=>Promise<T>,closedOk=false,
    inWorker?:(worker:NativeWorker,ref:RepositoryRef)=>Promise<T|undefined>,dropEdits=false):Promise<T> {
    return this.ordered(s,()=>this.nativeInContext(s,action,closedOk,inWorker,dropEdits));
  }
  private async nativeInContext<T>(s:Scope,action:(native:NativeGhidra,ref:RepositoryRef,copy:WorkingCopy)=>Promise<T>,closedOk=false,
    inWorker?:(worker:NativeWorker,ref:RepositoryRef)=>Promise<T|undefined>,dropEdits=false,saved?:ContextRecord):Promise<T> {
      const progress=mergeAudit.getStore();
      progress?.('preparing');
      const record=saved??(closedOk?await this.record(s):await this.context(s));
      if(saved)await this.used(s);
      if(!record)failure('coordinator.notFound','No context for this session and target.',{...s});
      const {native,ref}=await this.repository(record.project);
      const current=this.running.get(this.key(s));
      if(inWorker&&current){
        if(!saved){progress?.('saving');await current.worker.save();}
        let result:T|undefined;
        // A refused native merge can leave Ghidra objects open in the worker, and one that failed half-way an open program
        // that no longer matches its file: the worker stops (its copy keeps the work, saved above) and the next call starts
        // another. A failed step is repeated on the closed copy. A conflict in the GUI was shown to the person there, whose window stays.
        try{result=await inWorker(current.worker,ref);}
        catch(error){
          const code=(error as {code?:string}).code;
          if(code==='native.failed'||code==='coordinator.conflict'&&current.mode!=='gui')await this.stopWorker(s,code==='native.failed').catch(()=>{});
          if(code!=='native.failed'||current.killed)throw error;
        }
        if(result!==undefined)return result;
        progress?.('reopen');
      }
      await this.stopWorker(s,dropEdits||!!saved);
      return action(native,ref,this.copy(record));
  }
  private view(status:CheckoutStatus){return {version:status.version,latestVersion:status.latestVersion,modified:status.modified,checkedOut:status.checkedOut};}
  /** The checkout's modified flag, or-ed with the running worker's unsaved edits (they reach the copy on save, stop or merge). */
  private async modified(s:Scope,status:CheckoutStatus):Promise<CheckoutStatus>{
    const worker=this.running.get(this.key(s))?.worker;
    return !status.modified&&worker?.changed&&await worker.changed()?{...status,modified:true}:status;
  }
  private conflict(s:Scope,result:{conflicts:number;summary:string},action:string):never {
    return failure('coordinator.conflict',action+' found a conflict: '+result.summary+(/[.!?]$/.test(result.summary)?'':'.')+' `Checked Out` is this copy, `Latest` the published version, `Original` the version both started from. '+
      'The working copy keeps all its changes and nothing was published. Set this one item back to its `Original` value and run ghidra merge again: the rest is published. Then make your edit of this item again if it should replace the published one. '+
      'Setting back does not help for an item this copy deleted and for the program tree: made again, it is a new item. Then a person resolves the conflict in a Ghidra window (ghidra open --mode gui), or you note every edit of the copy, run ghidra changes discard and make them again; '+
      'discard drops all of them, also those ghidra changes compare does not list.',{...s,state:'conflict',conflicts:result.conflicts,summary:result.summary});
  }

  /** Publishes the working copy with Ghidra's merge. An unmodified copy returns `unchanged`, so repeating is safe. */
  async merge(s:Scope,options:{comment?:string;close?:boolean}={}) {
    const progress=mergeAudit.getStore();
    progress?.('queued');
    const result=await this.ordered(s,()=>this.checkin(s,options.comment??'insight-cli merge'));
    if(options.close){progress?.('closing');await this.close(s);}
    return {...s,state:result.state,version:result.version,...(result.notes?{notes:result.notes}:{}),...(options.close?{closed:true,released:false}:{})};
  }
  private checkin(s:Scope,comment:string,saved?:ContextRecord){
    const progress=mergeAudit.getStore();let failed=false;
    const published=(outcome:{state:'published'|'unchanged';version:number;notes?:string[]}|NativeConflict)=>{
      if(outcome.state==='conflict'){
        progress?.('conflict',{conflicts:outcome.conflicts});
        this.conflict(s,outcome,'Merge');
      }
      // Without a note there was nothing to publish: the failed attempt had done it.
      if(failed&&outcome.state==='unchanged'&&!outcome.notes)return {...outcome,state:'published' as const,notes:['The first answer of this merge was lost, with any notes it had.']};
      return outcome as {state:'published'|'unchanged';version:number;notes?:string[]};
    };
    return this.nativeInContext(s,async(native,ref,copy)=>{
      progress?.('host');
      try{return published(await native.checkin(ref,copy,comment));}
      catch(error){
        // The server may have made the version before the answer was lost: repeated at once, before the next edit, the
        // check-in finds it. A worker's failed one is repeated here already.
        if(failed||(error as {code?:unknown}).code!=='native.failed')throw error;
        failed=true;return published(await native.checkin(ref,copy,comment));
      }
    },false,async(worker,ref)=>{
      // Merging keeps the context: the worker publishes from its open program and goes on serving it.
      progress?.('worker');
      try{const outcome=await worker.checkin?.(ref,comment);return outcome&&published(outcome);}
      catch(error){failed=true;throw error;}
    },false,saved);
  }
  /** Merges newer server versions into the working copy. */
  async refresh(s:Scope) {
    const updated=(outcome:{state:'updated'|'current';version:number;notes?:string[]}|NativeConflict)=>{
      if(outcome.state==='conflict')this.conflict(s,outcome,'Refresh');
      return outcome as {state:'updated'|'current';version:number;notes?:string[]};
    };
    let failed=false;
    const result=await this.native(s,async(native,ref,copy)=>updated(await native.update(ref,copy)),false,async(worker,ref)=>{
      try{const outcome=await worker.update?.(ref);return outcome&&updated(outcome);}catch(error){failed=true;throw error;}
    });
    // A failed attempt that the repeat finds done had updated the copy.
    return {...s,state:failed?'updated':result.state,version:result.version,...(result.notes?{notes:result.notes}:{})};
  }
  /** Drops local changes and checks out the latest version again. */
  async discard(s:Scope) {
    const status=await this.native(s,(native,ref,copy)=>native.discard(ref,copy),false,undefined,true);
    return {...s,state:'discarded',...this.view(status)};
  }
  /**
   * Stops the worker. `release` also ends the checkout and deletes the copy; a modified copy needs `force`. `kill` first
   * ends a worker that does not answer (a script that does not stop) at once, without waiting for its queued step and
   * without saving: edits since its last save are lost, the copy keeps what was saved.
   */
  async close(s:Scope,options:{release?:boolean;force?:boolean;kill?:boolean}={}) {
    const current=this.running.get(this.key(s));
    if(options.kill&&current){current.killed=true;await current.worker.kill?.();}
    if(!options.release)return this.ordered(s,async()=>{
      const record=await this.record(s);if(!record)failure('coordinator.notFound','No context for this session and target.',{...s});
      await this.stopWorker(s);if(!record.closedAt)await this.save({...record,closedAt:new Date().toISOString()});
      return {...s,state:'closed',released:false};
    });
    return this.native(s,async(native,ref,copy)=>{
      // Ghidra refuses to release a modified copy without force, and says whether a forced release dropped changes.
      let released:{modified:boolean};
      try{released=await native.release(ref,copy,Boolean(options.force));}
      catch(error){
        // Ghidra's unpublished changes, or files only the copy holds (context scripts, other programs); the message names them.
        if((error as {code?:unknown}).code==='native.modified')failure('coordinator.modified',(error as Error).message+'. Merge or discard changes, move local files, or close with --force.',{...s,state:'modified'});
        throw error;
      }
      await rm(this.recordPath(s),{force:true});
      return {...s,state:'closed',released:true,discardedChanges:released.modified};
    },true,undefined,Boolean(options.force));
  }
  async status(s:Scope) {
    return this.ordered(s,async()=>{
      const record=await this.record(s);if(!record)failure('coordinator.notFound','No context for this session and target.',{...s});
      await this.used(s);
      const base={...s,name:record.name,sha256:record.sha256,mode:record.mode,state:record.closedAt?'closed':'open',worker:this.running.has(this.key(s))?'running':'stopped'};
      // Read-only: the checkout is compared with a Ghidra Server that already runs; nothing is created or started.
      let server:{running:HubStatus['ghidra'];project?:HubProject|undefined};
      try{server=await this.withHub(async(hub,fresh)=>({running:(fresh&&hub.connectedStatus?hub.connectedStatus:await hub.status()).ghidra,project:await this.existingProject(hub,record.project)}));}
      catch(error){if(isUnavailable(error))return {...base,hub:'unavailable'};throw error;}
      const {native,runtimeFingerprint}=await this.o.native(),{running,project}=server;
      if(!running.running||running.runtimeFingerprint!==runtimeFingerprint||!project)return {...base,hub:'available',server:'stopped'};
      const ref:RepositoryRef={host:running.host,port:running.port,runtimeFingerprint,repository:project.repository};
      return {...base,hub:'available',server:'running',...this.view(await this.modified(s,await native.status(ref,this.copy(record))))};
    });
  }
  /**
   * Contexts on this machine, from the working copy records: `lastUse` is the record's modification time, and a pooled
   * copy (#201) shows its lease. A record removed meanwhile (released, handed out) is left out.
   */
  async contexts(session?:string):Promise<(ContextRecord&{worker:'running'|'stopped';lastUse:string;lease?:LeaseState})[]> {
    const result=[];
    for(const s of await this.scopes(session)){
      const record=await this.record(s),lastUse=record&&await stat(this.recordPath(s)).then(st=>st.mtimeMs,()=>undefined);
      if(!record||lastUse===undefined)continue;
      result.push({...record,worker:this.running.has(this.key(record))?'running' as const:'stopped' as const,lastUse:new Date(lastUse).toISOString(),
        ...(record.copy?{lease:this.lease(record,lastUse)}:{})});
    }
    return result;
  }
  /** Session and target of each context record on this machine, from file names alone. */
  private async scopes(session?:string):Promise<Scope[]> {
    const sessions=session?[session]:await readdir(this.paths.contexts).catch(error=>{if(error.code==='ENOENT')return [] as string[];throw error;});
    const result:Scope[]=[];
    for(const name of sessions.sort()){
      const files=await readdir(join(this.paths.contexts,name)).catch(error=>{if(error.code==='ENOENT'||error.code==='ENOTDIR')return [] as string[];throw error;});
      for(const file of files.filter(f=>f.endsWith('.json')).sort())result.push({session:name,target:file.slice(0,-5)});
    }
    return result;
  }
  /** The original input of a target, downloaded from the hub into the installation cache. */
  async targetFile(targetId:string,project?:string):Promise<string> {
    const {hub,target}=await this.withHub(async hub=>({hub,target:await hub.target((await this.project(hub,project??this.o.project)).id,targetId)}));
    try{return await this.download(hub,target);}catch(error){throw this.surface(error);}
  }
  private async download(hub:HubClient,target:HubTarget):Promise<string> {
    const path=this.paths.blobCache(target.sha256);
    if((await stat(path).catch(()=>undefined))?.isFile()){const now=new Date();await utimes(path,now,now).catch(()=>{});return path;}
    await mkdir(dirname(path),{recursive:true});await hub.getBlob(target.sha256,path);
    return path;
  }
  /**
   * Releases unmodified copies of closed contexts and of open contexts without a running worker that were not used for
   * CONTEXT_IDLE_MS (a copy holding unpublished changes, context scripts or other local project files is kept), and cached binaries that
   * no open context of this profile uses and that were not used for BLOB_CACHE_GRACE_MS (the cache is shared by every
   * profile of the installation; a removed binary is downloaded again when needed). Files in use are skipped and
   * reported; a copy that cannot be released is reported and the others are still collected. The server is contacted
   * only when a copy is to be released.
   */
  async gc(options:{dryRun?:boolean;now?:number}={}) {
    const released:Scope[]=[],retained:(Scope&{reason:string})[]=[],removedBlobs:string[]=[],skippedBlobs:{sha256:string;reason:string}[]=[];
    const now=options.now??Date.now(),servers=new Map<string,Promise<{native:NativeGhidra;ref:RepositoryRef}>>();
    for(const s of await this.scopes()){
      // A GC scan is not worker activity. Leave running workers and their idle deadlines alone.
      if(this.running.has(this.key(s)))continue;
      await this.ordered(s,async()=>{
        // Decided in the context's order: an open or a call queued before this step keeps the context.
        const record=await this.record(s);if(!record||this.running.has(this.key(s)))return;
        // Closed copies too: a closed copy is a free pooled one that the next `open --session new` can take (#201).
        if(now-(await stat(this.recordPath(s))).mtimeMs<CONTEXT_IDLE_MS)return;
        const name=record.project??this.o.project;if(!servers.has(name))servers.set(name,this.repository(name));
        const {native,ref}=await servers.get(name)!;
        // A copy with unpublished changes, context scripts or other local project files is refused and kept; a preview
        // asks the same release without changing anything.
        try{await native.release(ref,this.copy(record),false,options.dryRun);}
        catch(error){retained.push({...s,reason:(error as {code?:unknown}).code==='native.modified'?'modified':error instanceof Error?error.message:String(error)});return;}
        if(!options.dryRun)await rm(this.recordPath(s),{force:true});released.push(s);
      }).catch(error=>{retained.push({...s,reason:error instanceof Error?error.message:String(error)});});
    }
    // Contexts as they are now (a context opened again after its release counts); a preview leaves out those it would release.
    const gone=new Set(options.dryRun?released.map(s=>this.key(s)):[]);
    const used=new Set((await this.contexts()).filter(r=>!r.closedAt&&!gone.has(this.key(r))).map(r=>r.sha256)),cache=dirname(dirname(this.paths.blobCache('00')));
    for(const prefix of (await readdir(cache).catch(()=>[] as string[])).filter(p=>/^[a-f0-9]{2}$/.test(p)))
      // Only finished entries: `.download-*` temporaries belong to a download in progress.
      for(const blob of (await readdir(join(cache,prefix)).catch(()=>[] as string[])).filter(b=>/^[a-f0-9]{64}$/.test(b)&&b.startsWith(prefix))){
        if(used.has(blob))continue;
        const path=join(cache,prefix,blob),modified=await stat(path).then(st=>st.isFile()?st.mtimeMs:undefined,()=>undefined);
        if(modified===undefined||now-modified<BLOB_CACHE_GRACE_MS)continue;
        if(!options.dryRun)try{await rm(path,{force:true});}
          catch(error){skippedBlobs.push({sha256:blob,reason:(error as NodeJS.ErrnoException).code==='EBUSY'||(error as NodeJS.ErrnoException).code==='EPERM'?'in use':(error as Error).message});continue;}
        removedBlobs.push(blob);
      }
    return {state:options.dryRun?'preview':'collected',released,retained,removedBlobs,skippedBlobs};
  }
  /**
   * Stops every worker of this owner (IPC owner shutdown or profile change). Working copies stay. A worker whose save
   * fails is kept for a profile change, which then fails; when the owner exits (`final`) it is stopped anyway: it saves
   * once more on stop, and once the owner is gone no command could reach it (an orphan holding its copy, #216).
   */
  async dispose(final=false){
    await this.collecting;
    const keys=[...this.running.keys()];
    const results=await Promise.allSettled(keys.map(key=>{const [session,target]=key.split('/') as [string,string];return this.ordered({session,target},async()=>{
      try{await this.stopWorker({session,target});}
      catch(error){const current=this.running.get(key);if(final&&current){this.running.delete(key);await current.worker.stop();}throw error;}
    });}));
    // A worker whose save fails is kept with its edits; the profile change or storage step that needed the stop waits.
    const unsaved=keys.filter((_,i)=>results[i]!.status==='rejected');
    if(unsaved.length)failure('coordinator.busy',`Could not save the working copies of ${unsaved.join(', ')}: ${(results.find(r=>r.status==='rejected') as PromiseRejectedResult).reason?.message}. Free space or close those contexts, then retry.`,{contexts:unsaved});
  }
}
