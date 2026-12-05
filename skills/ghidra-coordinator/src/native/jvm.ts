// Ghidra JVMs of the native layer (#161): argument building and reply parsing.
import {nativeJvmDirectories} from '../native-inputs.js';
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
  /** Maximum heap of a worker JVM (`-Xmx`, default 2g) and of a native host (default 4g). */
  heap?:string;hostHeap?:string;
  /** Native hosts of the layer (default NATIVE_HOSTS) and the time limit of one operation (default OPERATION_MINUTES). */
  hosts?:number;operationMinutes?:number;
  /** Managed extension module roots (script inventory). */
  extensionRoots?:string[];
  /** Pure Python wheels of Ghidra's trace RMI agents, extracted for GUI workers (debugger). */
  debuggerWheels?:string[];
}

export type NativeCode='busy'|'not_found'|'modified'|'invalid'|'unavailable'|'failed'|'remote'|'timeout';
/** Errors carry code: 'native.<code>', as the offline fakes do (CliError codes cannot contain '_'). */
export const nativeError=(code:NativeCode,message:string)=>Object.assign(new Error(message),{code:'native.'+code});

export function jvmArguments(r:NativeRuntime,temp:string,main:string,options:{gui?:boolean;args?:string[];heap?:string}={}):string[]{
  return ['-Xmx'+(options.heap??r.heap??'2g'),'-Djava.awt.headless='+String(!options.gui),'-Dghidra.home='+r.ghidraHome,'-Duser.name='+r.user,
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
