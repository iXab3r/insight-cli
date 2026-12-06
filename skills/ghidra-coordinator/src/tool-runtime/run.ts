import {type ChildProcess} from 'node:child_process';
import {writeFile} from 'node:fs/promises';
import {join,isAbsolute} from 'node:path';
import {randomUUID} from 'node:crypto';
import {performance} from 'node:perf_hooks';
import {CliError,type CommandContext} from '@eyeauras/cli-factory';
import {atomicWrite,holdToolUse,toolRoot,readJson,prepareRunRoot} from './store.js';
import {launchProcess,type TrackedChild,type ProcessRecord} from './supervisor.js';
import type {ToolProcess} from './definition.js';
import {deadlineLaunch} from './deadline.js';
import {windowsJobLaunch,windowsJobResult} from './windows-job.js';
export interface RunSpec {
 tool:string;role:string;installation?:string;executable:string;arguments?:string[];
 environment?:Record<string,string|undefined>;cwd?:string;input?:string|Uint8Array;
 /** The run time the caller requested (e.g. how long a subject program runs); absent: the tool runs until it exits. */
 timeoutMs?:number;outputFile?:string;acceptedCodes?:number[];session?:string;target?:string;
 /** Adapter opt-in only after verifying its native signal/child cleanup contract; the wrapper enforces a requested timeoutMs. */
 nativeDeadline?:boolean;
 /** Adapter opt-in for exact stdout/stderr bytes, including failure prefixes. */
 retainRawOutput?:boolean;
 /** Adapter's native helper constructor persists per-exec deadline receipts in the run root. */
 nativeChildDeadlines?:boolean;
 /** Ask the tool to finish (SIGTERM) after this window; its own exit then completes the run. A requested timeoutMs still applies. */
 stopAfterMs?:number;
 /** Hold an authenticated borrowed Windows subject handle; never assign it to the owned job. */
 observedSubject?:{pid:number;birth:string};
 /** Serialize the native singleton without introducing another service. */
 nativeMutex?:'procmon';
 /** Private process-local HKCU for the admitted ProcMon child. */
 nativeRegistry?:'procmon';
 metadata?:Record<string,unknown>;
}
export interface RunResult {process:string;stdout:string;stderr:string;exitCode:number|null;signal:string|null;elapsedMs:number;diagnostics:string;rawStdout?:string;rawStderr?:string}
export interface RunContext {appArguments:Pick<CommandContext['appArguments'],'AppDataDirectory'>;signal:AbortSignal;environment:CommandContext['environment']}
export async function runTool(c:RunContext,spec:RunSpec):Promise<RunResult>{
 c.signal.throwIfAborted();const directory=c.appArguments.AppDataDirectory;toolRoot(directory,spec.tool);
 if(!isAbsolute(spec.executable))throw new CliError('Tool executable must be an absolute path.',{code:'tool.configuration'});
 if((spec.observedSubject||spec.nativeMutex||spec.nativeRegistry)&&(!spec.nativeDeadline||process.platform!=='win32'))throw new CliError('Native subject/mutex/registry binding requires an owned Windows job.',{code:'tool.configuration'});
 if(spec.nativeChildDeadlines&&!spec.nativeDeadline)throw new CliError('Native child deadlines require the native collector deadline.',{code:'tool.configuration'});
 let launch={executable:spec.executable,arguments:spec.arguments??[]};
 const id=randomUUID(),root=join(directory,'runtime/runs',id),path=join(directory,'runtime/processes',id+'.json');
 const started=performance.now();let child:ChildProcess|undefined,outcome:string|undefined;
 const stdout:Buffer[]=[],stderr:Buffer[]=[],record:ProcessRecord&{terminationError?:string}={schema:1,id,tool:spec.tool,role:spec.role,installation:spec.installation??'probe',state:'starting',executable:spec.executable,createdAt:new Date().toISOString(),root,ownerPid:process.pid,gated:process.platform!=='win32'&&typeof process.execve==='function',phase:'reserved',...(spec.session?{session:spec.session}:{}),...(spec.target?{target:spec.target}:{})};
 const release=holdToolUse(directory,spec.tool);try{await prepareRunRoot(directory,id);}catch(error){release();throw error;}
 const environment={PATH:c.environment.PATH??process.env.PATH,HOME:root,TMPDIR:root,...(process.platform==='win32'?{SystemRoot:process.env.SystemRoot,WINDIR:process.env.WINDIR,ComSpec:process.env.ComSpec,TEMP:root,TMP:root,USERPROFILE:root,LOCALAPPDATA:root,APPDATA:root}:{}),...spec.environment};
 const secrets=Object.entries(environment).filter(([key,value])=>/TOKEN|PASSWORD|SECRET|KEY/i.test(key)&&value&&value.length>=4).map(([,v])=>v!);
 const redact=(value:string)=>secrets.reduce((text,secret)=>text.split(secret).join('[redacted]'),value);
 let retained:RunResult|undefined;
 const retainOutput=async(exitCode=child?.exitCode??null)=>{
  if(retained)return retained;
  const result:RunResult={process:id,stdout:redact(Buffer.concat(stdout).toString('utf8')),stderr:redact(Buffer.concat(stderr).toString('utf8')),exitCode,signal:child?.signalCode??null,elapsedMs:Math.round(performance.now()-started),diagnostics:root};
  if(spec.retainRawOutput){result.rawStdout=join(root,'stdout.bin');result.rawStderr=join(root,'stderr.bin');await writeFile(result.rawStdout,Buffer.concat(stdout),{mode:0o600});await writeFile(result.rawStderr,Buffer.concat(stderr),{mode:0o600});}
  await writeFile(join(root,'stdout.log'),result.stdout,{mode:0o600});await writeFile(join(root,'stderr.log'),result.stderr,{mode:0o600});retained=result;return result;
 };
 let timer:NodeJS.Timeout|undefined,finish:NodeJS.Timeout|undefined,force:NodeJS.Timeout|undefined,drain:NodeJS.Timeout|undefined,hard:NodeJS.Timeout|undefined,settled=false,abandon:((error:Error)=>void)|undefined;
 const signal=(name:NodeJS.Signals)=>{
  if(!child?.pid||settled)return;
  try{if(process.platform!=='win32')process.kill(-child.pid,name);else if(child.exitCode===null&&child.signalCode===null)child.kill(name);}catch(e){if((e as NodeJS.ErrnoException).code==='ESRCH')return;record.terminationError=(e as NodeJS.ErrnoException).code??'signal_failed';if(child.exitCode===null&&child.signalCode===null)try{child.kill(name);}catch{}}
 };
 const stop=(reason:string)=>{if(settled)return;outcome??=reason;signal('SIGTERM');force??=setTimeout(()=>{signal('SIGKILL');hard=setTimeout(()=>{if(settled)return;outcome='termination_unverified';record.state='unverified';child?.stdin?.destroy();child?.stdout?.destroy();child?.stderr?.destroy();child?.unref();abandon?.(new Error('termination_unverified'));},1000);hard.unref();},1000);force.unref();};
 const aborted=()=>stop('cancelled');
 try{
  c.signal.throwIfAborted();
  // The packaged native wrappers enforce a requested run time of up to 600 s even if this process is lost; a longer one is
  // enforced by the timer below. On Windows the owned job also carries the subject/mutex/registry bindings.
  const wrapped=spec.nativeDeadline&&spec.timeoutMs!==undefined&&(spec.timeoutMs<=600000||Boolean(spec.observedSubject||spec.nativeMutex||spec.nativeRegistry));
  if(wrapped)launch=process.platform==='win32'?await windowsJobLaunch(root,id,spec.executable,spec.arguments??[],spec.cwd??root,spec.timeoutMs!,{observedSubject:spec.observedSubject,nativeMutex:spec.nativeMutex,nativeRegistry:spec.nativeRegistry}):await deadlineLaunch(spec.executable,spec.arguments??[],spec.timeoutMs!);
  child=await launchProcess(directory,{tool:spec.tool,role:spec.role,installation:spec.installation??'probe',session:spec.session,target:spec.target,...(spec.metadata||wrapped?{metadata:{...spec.metadata,...(spec.observedSubject?{observedSubject:spec.observedSubject}:{}),...(spec.nativeMutex?{nativeMutex:spec.nativeMutex}:{}),...(spec.nativeRegistry?{nativeRegistry:spec.nativeRegistry}:{}),...(wrapped?{...(spec.timeoutMs===undefined?{}:{nativeDeadlineSeconds:Math.ceil(spec.timeoutMs/1000)}),nativeExecutable:spec.executable,...(spec.nativeChildDeadlines?{nativeChildDeadlines:true}:{})}:{})}}:{})},launch.executable,launch.arguments,
   {cwd:spec.cwd??root,env:environment,windowsHide:true,detached:process.platform!=='win32',stdio:['pipe','pipe','pipe']},
   {id,finalize:false,signal:c.signal,onSpawn:launched=>{
    child=launched;child.once('close',()=>{settled=true;});
    child.on('error',()=>stop('launch_failed'));
    child.once('exit',()=>{drain=setTimeout(()=>stop('background_output'),300);drain.unref();});
    child.stdout!.on('error',()=>stop('launch_failed'));child.stderr!.on('error',()=>stop('launch_failed'));
    child.stdout!.on('data',(b:Buffer)=>stdout.push(b));child.stderr!.on('data',(b:Buffer)=>stderr.push(b));child.stdin!.end(spec.input);
    c.signal.addEventListener('abort',aborted,{once:true});if(c.signal.aborted)aborted();
    if(spec.timeoutMs!==undefined){timer=setTimeout(()=>stop('timeout'),spec.timeoutMs);timer.unref();}if(spec.stopAfterMs){finish=setTimeout(()=>signal('SIGTERM'),spec.stopAfterMs);finish.unref();}
   }});
  await Promise.race([(child as TrackedChild).toolClosed,new Promise<never>((_ok,bad)=>{abandon=bad;})]);settled=true;Object.assign(record,await readJson(path));
  if((record as ToolProcess&{launchError?:string}).launchError)outcome='launch_failed';
  let exitCode=child.exitCode;
  if(wrapped&&process.platform==='win32'&&!outcome){
   try{const job=await windowsJobResult(root);exitCode=job.childExitCode;Object.assign(record,{windowsJob:job});if(job.phase!=='completed')outcome=job.phase;}catch{outcome='job_result_unverified';}
  }
  if(!outcome&&wrapped&&child.signalCode==='SIGALRM')outcome='timeout';
  if(!outcome&&(exitCode===null||!(spec.acceptedCodes??[0]).includes(exitCode)))outcome='exit_code';
  const result=await retainOutput(exitCode);
  Object.assign(record,{state:outcome?'failed':'exited',outcome:outcome??'completed',exitCode:result.exitCode,signal:result.signal,elapsedMs:result.elapsedMs,endedAt:new Date().toISOString()});await atomicWrite(path,record);
  if(outcome)throw new CliError('Tool execution did not complete successfully: '+outcome+'.',{code:'tool.'+outcome.replaceAll('_','.'),result});
  if(spec.outputFile)try{await writeFile(spec.outputFile,Buffer.concat(stdout),{flag:'wx',mode:0o600});}
  catch(error){throw new CliError('Tool completed, but its binary output could not be written to a new file.',{code:'tool.output',cause:error,result:{process:id,diagnostics:root}});}
  return result;
 }catch(error){
  const failure=error as Error&{code?:string;cause?:Error};
  if(child&&!settled&&record.state!=='unverified'){stop('failed');await new Promise<void>(ok=>{if(settled){ok();return;}child!.once('close',()=>ok());setTimeout(()=>{signal('SIGKILL');ok();},1500).unref();});}
  Object.assign(record,await readJson(path));if(c.signal.aborted&&!outcome)outcome='cancelled';
  if(child?.pid&&!settled&&child.exitCode===null&&child.signalCode===null)record.state='unverified';
  if(record.state==='starting'||record.state==='running'||record.state==='failed'){Object.assign(record,{state:'failed',outcome:outcome??'launch_failed',endedAt:new Date().toISOString(),elapsedMs:Math.round(performance.now()-started)});await atomicWrite(path,record);}
  if(record.state==='unverified')await atomicWrite(path,record);
  await atomicWrite(join(root,'error.json'),{name:failure.name,code:failure.code,message:redact(failure.message??String(error)),...(failure.cause?{cause:{name:failure.cause.name,message:redact(failure.cause.message)}}:{})});await retainOutput();
  if(error instanceof CliError)throw error;
  if(record.state==='unverified')throw new CliError('Tool termination could not be verified; its process record blocks removal.',{code:'tool.termination.unverified',result:{process:id,diagnostics:root}});
  throw new CliError('Tool execution failed; inspect its retained process record.',{code:outcome?'tool.'+outcome.replaceAll('_','.'): 'tool.launch',cause:error,result:{process:id,diagnostics:root}});
 }finally{if(timer)clearTimeout(timer);if(finish)clearTimeout(finish);if(force)clearTimeout(force);if(drain)clearTimeout(drain);if(hard)clearTimeout(hard);c.signal.removeEventListener('abort',aborted);release();}
}
