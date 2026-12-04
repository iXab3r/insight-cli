// Ghidra JVMs of the native layer (#161): argument building, reply parsing and one-shot helper runs.
import {spawn} from 'node:child_process';
import {mkdir,mkdtemp,rm,writeFile} from 'node:fs/promises';
import {join} from 'node:path';
import {nativeJvmDirectories} from '../native-inputs.js';
import {javaClasspathArguments} from '../tool-runtime/java-arguments.js';
import type {NativeConflict,RepositoryRef} from './contract.js';

/** A resolved Ghidra runtime. `classpath` already starts with the compiled helper classes. */
export interface NativeRuntime {
  java:string;ghidraHome:string;classpath:string;
  /** Extra JVM arguments of managed extensions. */
  jvm:string[];
  /** Client user name; every JVM runs as this Ghidra user. */
  user:string;
  /** Parent of per-call private JVM directories (user.home, tmpdir, Ghidra settings). */
  temp:string;
  heap?:string;
  /** Managed extension module roots (script inventory). */
  extensionRoots?:string[];
  /** Pure Python wheels of Ghidra's trace RMI agents, extracted for GUI workers (debugger). */
  debuggerWheels?:string[];
}

export type NativeCode='busy'|'not_found'|'modified'|'invalid'|'unavailable'|'failed'|'remote'|'timeout';
/** Errors carry code: 'native.<code>', as the offline fakes do (CliError codes cannot contain '_'). */
export const nativeError=(code:NativeCode,message:string)=>Object.assign(new Error(message),{code:'native.'+code});

export function jvmArguments(r:NativeRuntime,temp:string,main:string,options:{gui?:boolean;args?:string[]}={}):string[]{
  return ['-Xmx'+(r.heap??'2g'),'-Djava.awt.headless='+String(!options.gui),'-Dghidra.home='+r.ghidraHome,'-Duser.name='+r.user,
    ...nativeJvmDirectories(temp),...r.jvm,'-cp',r.classpath,main,...options.args??[]];
}
/** Only what a JVM needs: private home/temp directories and the platform essentials, never caller secrets. */
export function jvmEnvironment(temp:string,extra:Record<string,string>={},base:NodeJS.ProcessEnv=process.env):Record<string,string>{
  const keep=['PATH','SystemRoot','WINDIR','ComSpec','LANG','LC_ALL','DISPLAY','WAYLAND_DISPLAY','XAUTHORITY'];
  const env:Record<string,string>={};for(const key of keep)if(base[key]!==undefined)env[key]=base[key]!;
  return {...env,HOME:temp,TMPDIR:temp,TEMP:temp,TMP:temp,USERPROFILE:temp,LOCALAPPDATA:temp,APPDATA:temp,XDG_RUNTIME_DIR:temp,...extra};
}
export const repositoryRequest=(r:RepositoryRef)=>({host:r.host,port:r.port,repository:r.repository});

/** The last `<prefix> <json>` line; a helper's `{error,message}` becomes a native error. */
export function parseReply(stdout:string,stderr='',prefix='INSIGHT_WC'):Record<string,unknown>{
  const line=stdout.split(/\r?\n/).filter(l=>l.startsWith(prefix+' ')).at(-1);
  if(line===undefined){
    const tail=stderr.split(/\r?\n/).map(l=>l.trim()).filter(Boolean).slice(-6).join(' | ');
    throw nativeError('failed','The Ghidra helper ended without an answer'+(tail?': '+tail.slice(-1500):'.'));
  }
  const value=JSON.parse(line.slice(prefix.length+1)) as Record<string,unknown>;
  if(typeof value.error==='string'){
    const code=(['busy','not_found','modified','invalid','unavailable'] as const).find(c=>c===value.error)??'failed';
    throw nativeError(code,String(value.message??value.error));
  }
  return value;
}

export function versionResult<S extends string>(value:Record<string,unknown>,states:readonly S[]):{state:S;version:number}|NativeConflict{
  if(value.state==='conflict')return {state:'conflict',conflicts:Number(value.conflicts)||1,summary:String(value.summary??'Ghidra needs a decision')};
  if(!states.includes(value.state as S)||typeof value.version!=='number')throw nativeError('failed','Malformed native result.');
  return {state:value.state as S,version:value.version};
}

/** Keeps the last `limit` characters of a stream. */
export class Tail {
  text='';
  constructor(private readonly limit=65536){}
  push(chunk:Buffer|string){this.text=(this.text+chunk.toString()).slice(-this.limit);}
}

/** Runs a JVM to completion; returns its output tails. */
export async function runJvm(r:NativeRuntime,temp:string,main:string,args:string[],stdin:string|undefined,timeoutMs:number,signal?:AbortSignal){
  const child=spawn(r.java,await javaClasspathArguments(temp,'ghidra',r.java,jvmArguments(r,temp,main,{args})),{cwd:temp,windowsHide:true,stdio:['pipe','pipe','pipe'],env:jvmEnvironment(temp)});
  // A helper's single answer line can be large (exporter options, inventories).
  const stdout=new Tail(16*1024*1024),stderr=new Tail();child.stdout.on('data',c=>stdout.push(c));child.stderr.on('data',c=>stderr.push(c));
  child.stdin.on('error',()=>{});child.stdin.end(stdin??'');
  let timedOut=false;
  const kill=()=>{if(child.exitCode===null&&child.signalCode===null)child.kill('SIGKILL');};
  const timer=setTimeout(()=>{timedOut=true;kill();},timeoutMs);signal?.addEventListener('abort',kill,{once:true});
  try{await new Promise<void>((resolve,reject)=>{child.once('error',reject);child.once('close',()=>resolve());});}
  finally{clearTimeout(timer);signal?.removeEventListener('abort',kill);}
  if(timedOut)throw nativeError('timeout',`The Ghidra helper exceeded ${Math.round(timeoutMs/1000)} seconds and was stopped.`);
  if(signal?.aborted)throw nativeError('failed','The Ghidra helper was cancelled.');
  return {stdout:stdout.text,stderr:stderr.text};
}
/** The `{"value":...}` line of a file-level helper; `{"error":...}` becomes a native failure naming the helper's last diagnostics. */
export function parseHelperReply(main:string,stdout:string,stderr:string):unknown{
  const lines=(text:string)=>text.split(/\r?\n/).map(l=>l.trim()).filter(Boolean);
  const line=lines(stdout).filter(l=>l.startsWith('{')).at(-1);
  let value:Record<string,unknown>|undefined;try{value=line?JSON.parse(line) as Record<string,unknown>:undefined;}catch{value=undefined;}
  if(value&&Object.hasOwn(value,'value'))return value.value;
  // The thrown exception (`pkg.SomeException: message`), not log lines around it.
  const cause=lines(stderr).find(l=>/^(Caused by: )?[\w.$]+(Exception|Error)(: |$)/.test(l))??lines(stderr).at(-1)??'';
  throw nativeError(/IllegalArgument/.test(cause)?'invalid':'failed',main+' failed'+(cause?': '+cause.slice(0,1000):'.'));
}
/** Runs one file-level helper (`main <request.json>`, one `{"value":...}` line) in a fresh JVM. */
export async function runHelper(r:NativeRuntime,main:string,request:Record<string,unknown>,timeoutMs=1_800_000,signal?:AbortSignal):Promise<unknown>{
  if(!/^Insight[A-Za-z]+$/.test(main))throw nativeError('invalid','Unsupported native helper.');
  await mkdir(r.temp,{recursive:true});const temp=await mkdtemp(join(r.temp,'helper-'));
  try{
    const file=join(temp,'request.json');await writeFile(file,JSON.stringify(request));
    const {stdout,stderr}=await runJvm(r,temp,main,[file],undefined,timeoutMs,signal);
    try{return parseHelperReply(main,stdout,stderr);}
    catch(error){if(process.env.INSIGHT_NATIVE_DEBUG)(error as Error).message+='\n'+stderr.slice(-4000);throw error;}
  }finally{await rm(temp,{recursive:true,force:true}).catch(()=>{});}
}

/** Runs one InsightWcOps request in a fresh JVM. */
export async function runOperation(r:NativeRuntime,request:Record<string,unknown>,timeoutMs=1_800_000,signal?:AbortSignal):Promise<Record<string,unknown>>{
  await mkdir(r.temp,{recursive:true});const temp=await mkdtemp(join(r.temp,'op-'));
  try{
    const {stdout,stderr}=await runJvm(r,temp,'InsightWcOps',[],JSON.stringify({...request,temp}),timeoutMs,signal);
    try{return parseReply(stdout,stderr);}
    catch(error){
      // An unexpected failure names where it happened; refusals speak for themselves.
      if((error as {code?:string}).code==='native.failed'&&process.env.INSIGHT_NATIVE_DEBUG)(error as Error).message+='\n'+stderr.slice(-4000);
      throw error;
    }
  }finally{await rm(temp,{recursive:true,force:true}).catch(()=>{});}
}
