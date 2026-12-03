import {sameDirectory} from '../directory-identity.js';
import {spawn,type ChildProcess,type SpawnOptions} from 'node:child_process';
import {access,mkdir,readdir} from 'node:fs/promises';
import {constants} from 'node:fs';
import {join,isAbsolute,resolve} from 'node:path';
import {fileURLToPath} from 'node:url';
import {randomUUID} from 'node:crypto';
import {Writable} from 'node:stream';
import {setTimeout as delay} from 'node:timers/promises';
import {CliError} from '@eyeauras/cli-factory';
import {atomicWrite,readJson,toolRoot,withToolLock,prepareRunRoot} from './store.js';
import {processIdentity,birthChanged} from './identity.js';
import {javaClasspathArguments} from './java-arguments.js';
import {digest} from '../model.js';
import {timed} from '../internal-timing.js';
import type {ToolProcess} from './definition.js';
export interface ProcessRecord extends ToolProcess {
 root:string;ownerPid:number;profileBinding:string;phase?:string;strongIdentity?:boolean;processGroup?:number;gated:boolean;
 metadata?:Record<string,unknown>;outcome?:string;requestedStop?:'stop'|'kill';launchError?:string;
}
export interface ProcessSpec {tool:string;role:string;installation:string;session?:string;target?:string;metadata?:Record<string,unknown>}
interface Owned {child:ChildProcess;closed:Promise<void>;record:ProcessRecord}
const owned=new Map<string,Owned>();
const ownedKey=(directory:string,id:string)=>resolve(directory)+'\0'+id;
export interface TrackedChild extends ChildProcess {toolProcessId:string;toolClosed:Promise<void>}
export type OwnershipVerifier=(record:ProcessRecord)=>Promise<boolean|undefined>;
/**
 * The process a receipt recorded is gone from its PID, proved freshly and never from the receipt's stored state or
 * phase: no process holds the PID, or its holder has a different canonical birth. A child this owner still holds
 * alive is never gone. Grants no authority over the PID's current holder.
 */
export async function recordedProcessGone(directory:string,id:string):Promise<ProcessRecord|undefined>{
 if(!/^[a-f0-9-]{36}$/.test(id))return undefined;
 // One snapshot: the receipt whose profile is checked is the one whose birth is compared, and callers validate
 // their own fields (tool, role, PID, root) on this returned snapshot.
 const stored=await readJson<ProcessRecord>(join(directory,'runtime/processes',id+'.json'));
 if(!stored||stored.id!==id||!Number.isSafeInteger(stored.pid)||Number(stored.pid)<1||heldByThisOwner(id)||!ownedByProfile(directory,id,stored))return undefined;
 // A stored terminal state without its exact recorded end is ambiguous; a stored phase is never proof.
 if(['exited','failed'].includes(stored.state)&&!validEnd(stored.endedAt))return undefined;
 const current=await processIdentity(Number(stored.pid));return !current||birthChanged(stored.identity,current)?stored:undefined;
}
/** The receipt belongs to this profile directory, directly or through a proven alias of it. */
function ownedByProfile(directory:string,id:string,record:ProcessRecord){
 if(record.root===join(directory,'runtime/runs',id)&&record.profileBinding===digest(resolve(directory)))return true;
 try{const recorded=resolve(record.root,'../../..');return record.root===join(recorded,'runtime/runs',id)&&record.profileBinding===digest(recorded)&&sameDirectory(recorded,directory);}
 catch{return false;}
}
/** Exactly what the receipt writer emits (`Date#toISOString`); impossible dates are not normalized into evidence. */
export function validEnd(value:unknown){
 if(typeof value!=='string')return false;const at=Date.parse(value);
 return Number.isFinite(at)&&new Date(at).toISOString()===value;
}
/** This owner launched the record's process and still holds it alive, whatever the record or its path spelling now says. */
function heldByThisOwner(id:string){
 for(const current of owned.values())if(current.record.id===id&&current.child.exitCode===null&&current.child.signalCode===null)return true;
 return false;
}
/** Receipts report pending lifetime only; they never authorize a signal to another PID. */
async function nativeChildren(record:ProcessRecord){
 if(record.metadata?.nativeChildDeadlines!==true)return [];
 let names:string[];try{names=await readdir(join(record.root,'native-deadlines'));}catch(e){if((e as NodeJS.ErrnoException).code==='ENOENT')return [];throw e;}
 if(names.length>100)throw new CliError('Native helper receipt count exceeds its bound.',{code:'tool.process.unverified'});
 return Promise.all(names.map(async name=>{
  const value=await readJson<{protocol:number;pid:number;parentPid:number;birthSeconds:number;birthMicroseconds:number;deadlineUnixSeconds:number}>(join(record.root,'native-deadlines',name));
  if(!/^\d+\.json$/.test(name)||!value||value.protocol!==1||!Number.isSafeInteger(value.pid)||value.pid<1||value.pid>2147483647||name!==value.pid+'.json'||!Number.isSafeInteger(value.parentPid)||value.parentPid<1||!Number.isSafeInteger(value.birthSeconds)||value.birthSeconds<1||!Number.isSafeInteger(value.birthMicroseconds)||value.birthMicroseconds<0||value.birthMicroseconds>=1000000||!Number.isSafeInteger(value.deadlineUnixSeconds)||value.deadlineUnixSeconds<=0)throw new CliError('Native helper receipt is invalid; no cleanup was assumed.',{code:'tool.process.unverified'});
  const receiptDigest=digest(value),acknowledgment=join(record.root,'native-deadline-exits',name),previous=await readJson<{receiptDigest:string}>(acknowledgment);
  if(previous?.receiptDigest===receiptDigest)return {...value,state:'exited'};
  const identity=await processIdentity(value.pid),seconds=identity&&process.platform==='darwin'?Date.parse(identity.birth+' GMT')/1000:NaN;
  // A different observable birth proves reuse, without granting permission to signal that PID.
  const exited=!identity||Number.isFinite(seconds)&&seconds!==value.birthSeconds;
  if(exited)await atomicWrite(acknowledgment,{receiptDigest,observedAt:new Date().toISOString()});
  return {...value,state:exited?'exited':'pending'};
 }));
}
export async function launchProcess(directory:string,spec:ProcessSpec,executable:string,args:string[],options:SpawnOptions={},control:{id?:string;finalize?:boolean;onSpawn?:(child:TrackedChild)=>void|Promise<void>;signal?:AbortSignal}={}):Promise<TrackedChild>{
 // tool.launch minus tool.locked is the wait for the profile-wide tool lock.
 return timed('tool.launch',spec.role,()=>withToolLock(directory,spec.tool,()=>timed('tool.locked',spec.role,async()=>{
  control.signal?.throwIfAborted();toolRoot(directory,spec.tool);if(!isAbsolute(executable))throw new CliError('Tool executable must be absolute.',{code:'tool.configuration'});
  const id=control.id??randomUUID();if(!/^[a-f0-9-]{36}$/.test(id))throw Error('Invalid process identity');
  const root=join(directory,'runtime/runs',id),path=join(directory,'runtime/processes',id+'.json');await prepareRunRoot(directory,id);
  const gated=process.platform!=='win32'&&typeof process.execve==='function';
  const record:ProcessRecord={schema:1,id,...spec,state:'starting',executable,root,ownerPid:process.pid,profileBinding:digest(resolve(directory)),gated,phase:'reserved',createdAt:new Date().toISOString()};
  await atomicWrite(path,record);try{control.signal?.throwIfAborted();await access(executable,process.platform==='win32'?constants.F_OK:constants.X_OK);}catch(error){Object.assign(record,{state:'failed',phase:'preflight_failed'});await atomicWrite(path,record);throw error;}
  const environment=options.env??{PATH:process.env.PATH,HOME:root,TMPDIR:root};
  const stdio=Array.isArray(options.stdio)?[...options.stdio]:Array(3).fill(options.stdio??'pipe'),fd=stdio.length,nonce=randomUUID();if(gated)stdio.push('pipe');
  let child:TrackedChild;try{args=await javaClasspathArguments(root,spec.tool,executable,args);control.signal?.throwIfAborted();child=spawn(gated?process.execPath:executable,gated?['--no-warnings',fileURLToPath(new URL('./launch-worker.js',import.meta.url)),directory,id,String(fd)]:args,
   {cwd:root,...options,stdio,windowsHide:true,env:gated?{PATH:environment.PATH,HOME:root,TMPDIR:root}:environment}) as TrackedChild;}catch(error){Object.assign(record,{state:'failed',phase:'spawn_failed'});await atomicWrite(path,record);throw error;}
  // Node can emit errors on the pipes as well as on the child (including a failed
  // Windows spawn with no PID). Observe them before any adapter/identity await.
  let childError:Error|undefined,streamError:Error|undefined,didSpawn=false,didClose=false,startupSucceeded=false,startupError:unknown;
  const failure=()=>childError??streamError;
  const spawned=new Promise<void>((ok,bad)=>{
   child.once('spawn',()=>{didSpawn=true;ok();});
   child.on('error',error=>{childError??=error;if(!didSpawn)bad(error);});
  });
  for(const stream of child.stdio)stream?.on('error',error=>{
   // A tool may close its input without consuming it; retain the existing EPIPE policy.
   if(stream!==child.stdin||(error as NodeJS.ErrnoException).code!=='EPIPE')streamError??=error;
  });
  const closed=new Promise<void>((ok,bad)=>{child.once('close',()=>{didClose=true;const error=failure();if(error)bad(error);else ok();});});void closed.catch(()=>{});
  let finishLaunch!:()=>void;const launchFinished=new Promise<void>(ok=>finishLaunch=ok);
  const handle:Owned={child,closed,record};owned.set(ownedKey(directory,id),handle);
  const finalized=control.finalize===false?closed:closed.catch(()=>{}).then(async()=>{
   // A fast exit must not finalize a reservation while startup is still writing it.
   await launchFinished;
   const current=await readJson<ProcessRecord>(path)??record;
   const failed=!startupSucceeded||Boolean(failure()),error=failure()??startupError;
   if(current.state!=='failed'&&current.state!=='unverified')Object.assign(current,{state:failed?'failed':'exited',exitCode:child.exitCode,signal:child.signalCode,endedAt:new Date().toISOString(),outcome:failed?'launch_failed':current.requestedStop==='kill'?'killed':current.requestedStop==='stop'?'stopped':'completed',...(failed?{phase:'launch_failed',launchError:(error as NodeJS.ErrnoException|undefined)?.code??(failure()?'stdio':'launch')}:{})});
   await atomicWrite(path,current);
  });
  handle.closed=finalized.finally(()=>{owned.delete(ownedKey(directory,id));});void handle.closed.catch(()=>{});
  Object.assign(child,{toolProcessId:id,toolClosed:handle.closed});
  try{
   await spawned;if(failure())throw failure();
   await control.onSpawn?.(child);if(failure())throw failure();if(!child.pid)throw Error('Owned tool spawn did not obtain a PID');
   if(gated){
    const channel=child.stdio[fd] as Writable;channel.on('error',()=>{});channel.end(JSON.stringify({executable,arguments:args,environment:Object.fromEntries(Object.entries(environment).filter(([,v])=>v!==undefined)),nonce}));
    let armed=false;
    for(let i=0;i<400;i++){
     control.signal?.throwIfAborted();if(failure())throw failure();const ready=await readJson<{pid:number;nonce:string}>(join(root,'armed.json'));
     if(ready&&ready.pid===child.pid&&ready.nonce===nonce){armed=true;break;}
     if(child.exitCode!==null||child.signalCode!==null)break;await delay(25);
    }
    if(!armed)throw Error('Owned launch did not become armed');
    if(failure())throw failure();Object.assign(record,await readJson(path),{state:'running',phase:'exec_authorized'});await atomicWrite(path,record);if(failure())throw failure();await atomicWrite(join(root,'go.json'),{nonce});
   }else{
    if(!child.pid)throw Error('No child process');const identity=await processIdentity(child.pid);Object.assign(record,{pid:child.pid,identity:identity?.birth,strongIdentity:identity?.strong,processGroup:identity?.group,state:'running',phase:'direct_child_only'});await atomicWrite(path,record);
   }
   if(failure())throw failure();
   startupSucceeded=true;
   return child;
  }catch(error){
   // Keep rejection independent of the failure receipt: its atomic write may fail.
   startupError=error;
   if(child.pid&&child.exitCode===null&&child.signalCode===null)try{child.kill('SIGKILL');}catch{}
   await Promise.race([closed.catch(()=>{}),delay(2000)]);
   const ended=didClose||child.exitCode!==null||child.signalCode!==null||!child.pid&&Boolean(childError);
   Object.assign(record,await readJson(path),{state:ended?'failed':'unverified',phase:'launch_failed',launchError:((failure()??error) as NodeJS.ErrnoException|undefined)?.code??'launch',...(ended?{endedAt:new Date().toISOString(),exitCode:child.exitCode,signal:child.signalCode,outcome:'launch_failed'}:{})});await atomicWrite(path,record);throw failure()??error;
  }finally{finishLaunch();}
 }),control.signal));
}
export async function processStatus(directory:string,id:string,verify?:OwnershipVerifier):Promise<ProcessRecord>{
 if(!/^[a-f0-9-]{36}$/.test(id))throw new CliError('Invalid process identity.',{code:'tool.process.invalid'});
 const record=await readJson<ProcessRecord>(join(directory,'runtime/processes',id+'.json'));if(!record||record.id!==id)throw new CliError('Unknown tool process.',{code:'tool.process.missing'});
 if(record.root!==join(directory,'runtime/runs',id)||record.profileBinding!==digest(resolve(directory))){
  // Retain the recorded spelling/digest, but prove its owner is this same directory.
  // A moved or copied receipt grants no authority and stays unresolved; storage migration has its own stricter proof.
  if(!ownedByProfile(directory,id,record))return {...record,state:'unverified',phase:'profile_binding_changed'};
 }
 const finishing=owned.get(ownedKey(directory,id));if(finishing&&(finishing.child.exitCode!==null||finishing.child.signalCode!==null)){await finishing.closed;return processStatus(directory,id,verify);}
 let children:Awaited<ReturnType<typeof nativeChildren>>;
 try{children=await nativeChildren(record);}catch{return {...record,state:'unverified',phase:'native_children_unverified'};}
 const pending=children.some(c=>c.state==='pending');
 const observed={...record,...(children.length?{nativeChildren:children}:{})};
 if(['exited','failed'].includes(record.state))return pending?{...observed,state:'unverified',phase:'native_children_pending'}:observed;
 if(!record.pid){
  try{process.kill(record.ownerPid,0);return record;}catch{return {...record,state:record.gated?'failed':'unverified',phase:'owner_lost_before_pid'};}
 }
 const identity=await processIdentity(record.pid);if(!identity)return {...observed,state:pending?'unverified':'exited',phase:pending?'native_children_pending':'observed_exit',outcome:'unknown'};
 if(identity.birth!==record.identity){
  // A different comparable birth proves the recorded process ended and its PID was reused. The new holder is never
  // adopted or signalled; pending native helpers keep the record unresolved.
  if(!pending&&!heldByThisOwner(record.id)&&birthChanged(record.identity,identity))return {...observed,state:'exited',phase:'pid_identity_changed',outcome:record.outcome??'unknown'};
  return {...observed,state:'unverified',phase:pending?'native_children_pending':'pid_identity_changed'};
 }
 const current=owned.get(ownedKey(directory,id)),local=current?.child.pid===record.pid&&current.record.identity===record.identity&&current.child.exitCode===null&&current.child.signalCode===null;
 const proof=verify?await verify(record):undefined;
 if(local||proof===true||proof===undefined&&record.strongIdentity&&identity.strong)return {...observed,state:'running'};
 return {...observed,state:'unverified',phase:'tool_identity_required'};
}
export async function listProcesses(directory:string,filter:{tool?:string;session?:string;target?:string}={},verify?:OwnershipVerifier){
 let names:string[];try{names=await readdir(join(directory,'runtime/processes'));}catch(e){if((e as NodeJS.ErrnoException).code==='ENOENT')return [];throw e;}
 const items:ProcessRecord[]=[];
 for(const name of names){if(!/^[a-f0-9-]{36}\.json$/.test(name))continue;const record=await processStatus(directory,name.slice(0,-5),verify);
  if(filter.tool&&record.tool!==filter.tool||filter.session&&record.session!==filter.session||filter.target&&record.target!==filter.target)continue;items.push(record);
 }
 return items.sort((a,b)=>b.createdAt.localeCompare(a.createdAt));
}
export async function terminateProcess(directory:string,id:string,force:boolean,verify?:OwnershipVerifier,graceful?:(record:ProcessRecord)=>Promise<void>){
 const path=join(directory,'runtime/processes',id+'.json'),record=await processStatus(directory,id,verify);
 if(['exited','failed'].includes(record.state))return {process:id,state:'already_exited'};
 if(record.state!=='running'||!record.pid)throw new CliError('Process ownership is unverified; no signal was sent.',{code:'tool.process.unverified'});
 if(!force&&graceful)await graceful(record);
 let current=await processStatus(directory,id,verify);
 // The PID was proven reused before any signal: report the ended process without claiming a stop or kill.
 if(current.state==='exited'&&current.phase==='pid_identity_changed')return {process:id,state:'already_exited'};
 if(!['exited','failed'].includes(current.state)){
  if(current.state!=='running'||current.pid!==record.pid)throw new CliError('Process identity changed during stop.',{code:'tool.process.unverified'});
  current.requestedStop=force?'kill':'stop';await atomicWrite(path,current);
  const identity=await processIdentity(record.pid);if(!identity||identity.birth!==record.identity)throw new CliError('Process identity changed before signalling.',{code:'tool.process.unverified'});
  try{if(process.platform!=='win32'&&record.processGroup===record.pid&&identity.group===record.pid)process.kill(-record.pid,force?'SIGKILL':'SIGTERM');else process.kill(record.pid,force?'SIGKILL':'SIGTERM');}
  catch(error){if((error as NodeJS.ErrnoException).code!=='ESRCH')throw error;}
  // Time-bounded: termination latency, not probe latency, decides how long a signalled process may take to exit.
  for(const deadline=Date.now()+30000;Date.now()<deadline;await delay(50))if(!await processIdentity(record.pid))break;
  if(await processIdentity(record.pid))throw new CliError('Owned process did not stop; its record is retained.',{code:'tool.process.busy'});
 }
 await owned.get(ownedKey(directory,id))?.closed;
 current={...(await readJson<ProcessRecord>(path)??record),state:'exited',outcome:force?'killed':'stopped',endedAt:new Date().toISOString()};await atomicWrite(path,current);
 return {process:id,state:force?'killed':'stopped',interrupted:force,tool:record.tool,session:record.session,target:record.target};
}
/** Migration/reconnection only: an adapter must authenticate a known existing tool before registration. */
export async function registerExistingProcess(directory:string,spec:ProcessSpec,executable:string,pid:number,verify:OwnershipVerifier):Promise<string>{
 toolRoot(directory,spec.tool);const identity=await processIdentity(pid);if(!identity)throw new CliError('Existing tool process has exited.',{code:'tool.process.missing'});
 const hex=digest({profile:resolve(directory),...spec,pid,identity:identity.birth}).slice(0,32),id=[hex.slice(0,8),hex.slice(8,12),hex.slice(12,16),hex.slice(16,20),hex.slice(20)].join('-');
 const root=join(directory,'runtime/runs',id),path=join(directory,'runtime/processes',id+'.json');
 const record:ProcessRecord={schema:1,id,...spec,root,ownerPid:process.pid,profileBinding:digest(resolve(directory)),gated:false,state:'running',phase:'adopted_verified',createdAt:new Date().toISOString(),executable,pid,identity:identity.birth,strongIdentity:identity.strong,processGroup:identity.group};
 if(!await verify(record))throw new CliError('Existing process did not authenticate as the owned tool.',{code:'tool.process.unverified'});
 if((await processIdentity(pid))?.birth!==identity.birth)throw new CliError('Existing process identity changed during registration.',{code:'tool.process.unverified'});
 const previous=await readJson<ProcessRecord>(path);if(previous)return id;
 await prepareRunRoot(directory,id);await atomicWrite(path,record);return id;
}
