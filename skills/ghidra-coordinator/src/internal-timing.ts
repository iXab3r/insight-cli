import {AsyncLocalStorage} from 'node:async_hooks';
import {randomUUID} from 'node:crypto';
import {mkdir,appendFile,stat,rename} from 'node:fs/promises';
import {join} from 'node:path';
import {performance} from 'node:perf_hooks';
import {CliError} from '@eyeauras/cli-factory';
import {diagnosticFailure} from './diagnostic-error.js';

interface Correlation {session?:unknown;target?:unknown}
interface Trace {id:string;command:string;started:number;rows:Record<string,unknown>[];parent?:string;overflow:{count:number};scope:Record<string,string>}
const current=new AsyncLocalStorage<Trace>(),writes=new Map<string,Promise<void>>();
export function currentTraceId(){return current.getStore()?.id;}
function withTrace(error:CliError,traceId:string):CliError{
 try{return new CliError(error.message,{code:error.code,exitCode:error.exitCode,next:error.next,result:{...error.result as Record<string,unknown>,traceId}});}
 catch{return error;}
}
function correlation(value:unknown):Record<string,string>{
 const result:Record<string,string>={};
 try{if(value&&typeof value==='object'){
  const {session,target}=value as Correlation;
  if(typeof session==='string'&&/^s_[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(session))result.session=session;
  if(typeof target==='string'&&/^t_[0-9a-f]{32}$/i.test(target))result.target=target;
 }}catch{}return result;
}
/** Internal diagnostics: fixed operations and validated machine categories, never raw exception text or payloads. */
export async function timed<T>(phase:string,operation:string,action:()=>Promise<T>):Promise<T>{
 const trace=current.getStore();if(!trace)return action();
 const span=randomUUID(),started=performance.now();let outcome='success',failure:Record<string,unknown>|undefined;
 try{return await current.run({...trace,parent:span},action);}catch(error){outcome='failure';failure=diagnosticFailure(error);throw error;}
 finally{if(trace.rows.length<1024)trace.rows.push({trace:trace.id,span,parent:trace.parent??null,command:trace.command,phase,operation,startedMs:started-trace.started,durationMs:performance.now()-started,outcome,...(failure?{failure}:{})});else trace.overflow.count++;}
}
export async function traceCommand<T>(root:string,command:string,action:()=>Promise<T>,selected?:Correlation):Promise<T>{
 const trace:Trace={id:randomUUID(),command,started:performance.now(),rows:[],overflow:{count:0},scope:correlation(selected)},at=new Date().toISOString();
 try{const value=await current.run(trace,()=>timed('facade.command',command,action));Object.assign(trace.scope,correlation(value));return value;}
 catch(error){
  let reported=error;
  try{if(error instanceof CliError){
   Object.assign(trace.scope,correlation(error.result));
   // Domain replays keep their recorded envelope; only a transport attempt gains a trace link.
   if((['coordinator.transport','coordinator.timeout','coordinator.cancelled'].includes(error.code)||error.code==='coordinator.remote'&&diagnosticFailure(error)?.transport)&&
      (error.result===undefined||error.result&&typeof error.result==='object'&&!Array.isArray(error.result))){
    reported=withTrace(error,trace.id);
   }
  }}catch{}
  throw reported;
 }
 finally{
  const directory=join(root,'diagnostics'),path=join(directory,'timings.jsonl'),previous=writes.get(path)??Promise.resolve();
  const pending=previous.catch(()=>{}).then(async()=>{
   await mkdir(directory,{recursive:true,mode:0o700});
   if(await stat(path).then(s=>s.size,()=>0)>8*1024**2)await rename(path,path+'.previous');
   await appendFile(path,trace.rows.map(row=>JSON.stringify({schema:1,at,...trace.scope,...row,droppedSpans:trace.overflow.count})).join('\n')+'\n',{mode:0o600});
  });writes.set(path,pending);
  // Telemetry loss cannot change an acknowledged program operation into a failed write.
  try{await pending;}catch{}finally{if(writes.get(path)===pending)writes.delete(path);}
 }
}
