import {spawn,type ChildProcessWithoutNullStreams} from 'node:child_process';
import {StringDecoder} from 'node:string_decoder';

export class InsightCommandError extends Error {
  constructor(readonly rpc:{code:number;message:string;data?:unknown}){super(rpc.message);this.name='InsightCommandError';}
}
export interface InsightTransportTermination {
  readonly exitCode:number|null;
  readonly signal:NodeJS.Signals|null;
  readonly reason?:'host_incompatible'|'host_closing'|'host_startup_timeout'|'invalid_rpc_launch'|'host_build_invalid'|'ipc_disconnected';
}
export class InsightTransportError extends Error {
  constructor(message:string,readonly dispatched:boolean,readonly termination?:InsightTransportTermination){super(message);this.name='InsightTransportError';}
}
const transportDiagnostics=[
  ['host_incompatible','Host build/protocol mismatch or closing.','Factory rejected the host build/protocol or it is closing.'],
  ['host_incompatible','Host build mismatch.','Factory rejected the host build.'],
  ['host_incompatible','Existing host build mismatch or closing.','Factory rejected the host build or it is closing.'],
  ['host_closing','Host is closing; no command was sent.','Factory reports that the host is closing.'],
  ['host_startup_timeout','CLI host startup timed out; no command was sent.','Factory host startup timed out.'],
  ['invalid_rpc_launch','The --json-rpc transport must be started without a CLI command.','Start the JSON-RPC transport without CLI command or profile flags.'],
  ['host_build_invalid','CLI host could not validate its build.','Factory could not validate the installed build.'],
  ['ipc_disconnected','IPC invocation failed; command outcome may be unknown. No replay was attempted.','Factory lost the IPC invocation; the command outcome may be unknown.']
] as const;
export interface InsightConnectionOptions {
  executable:string;
  /** For example [installedBin] after selecting the shared Node runtime. No shell is used. */
  arguments?:readonly string[];
  cwd?:string;
  env?:NodeJS.ProcessEnv;
}
export interface InsightConnection {
  execute<T=unknown>(argv:readonly string[]):Promise<T>;
  /** Drain admitted requests, then end this transport. Does not stop the owner or Ghidra. */
  close():Promise<void>;
}
/** A thin client of Factory's existing stream, with no reconnect or command replay. */
export async function connectInsight(options:InsightConnectionOptions):Promise<InsightConnection> {
  const child:ChildProcessWithoutNullStreams=spawn(options.executable,[...(options.arguments??[]),'--json-rpc'],{cwd:options.cwd,env:options.env,stdio:['pipe','pipe','pipe'],shell:false});
  const maximum=4*1024**2,decoder=new StringDecoder('utf8');let buffer='',bytes=0,sequence=0,accepting=true,failed=false,ended=false,discarding=false;
  let closePromise:Promise<void>|undefined;
  const pending=new Map<number,{resolve:(v:unknown)=>void;reject:(e:unknown)=>void}>(),inflight=new Set<Promise<void>>();
  // Classify fixed transport diagnostics through a bounded window; never expose raw stderr.
  const diagnosticDecoder=new StringDecoder('utf8');let diagnosticWindow='',recognizedDiagnostic:typeof transportDiagnostics[number]|undefined;
  let termination:InsightTransportTermination|undefined;
  child.stderr.on('data',(chunk:Buffer)=>{
    const text=diagnosticWindow+diagnosticDecoder.write(chunk);
    recognizedDiagnostic??=transportDiagnostics.find(([,message])=>text.includes(message));
    diagnosticWindow=text.slice(-512);
  });
  const transportError=(message:string,dispatched:boolean)=>new InsightTransportError(
    message+(recognizedDiagnostic?' '+recognizedDiagnostic[2]:'')+(termination?' ('+(termination.signal?'signal '+termination.signal:'exit '+termination.exitCode)+').':''),
    dispatched,termination
  );
  const fail=(message:string)=>{
    if(failed)return;failed=true;accepting=false;
    for(const p of pending.values())p.reject(transportError(message,true));pending.clear();
    child.stdin.destroy();child.stdout.destroy();
  };
  child.on('error',()=>fail('Persistent CLI process failed.'));
  child.stdout.on('error',()=>fail('Persistent CLI output was lost.'));
  child.stderr.on('error',()=>fail('Persistent CLI diagnostic stream was lost.'));
  child.stdin.on('error',()=>fail('Persistent CLI input was lost; inspect request/status before retrying a changing command.'));
  const exited=new Promise<void>((resolve,reject)=>{
    child.once('close',(code,signal)=>{
      ended=true;diagnosticWindow='';
      termination=Object.freeze({exitCode:code,signal,...(recognizedDiagnostic?{reason:recognizedDiagnostic[0]}:{})});
      if(code!==0||signal||pending.size||buffer.trim()){fail('Persistent CLI closed without a complete acknowledged response.');reject(transportError('Persistent CLI transport ended unexpectedly.',false));}
      else if(failed)reject(transportError('Persistent CLI transport failed.',false));else resolve();
    });
  });void exited.catch(()=>{});
  // Factory writes the id first, so a reply over the cap fails only its own request.
  const oversized=(line:string)=>{
    const id=Number(/^\{"jsonrpc":"2\.0","id":(\d+),/.exec(line)?.[1]),p=pending.get(id);
    if(!p){fail('Persistent CLI response exceeded the bounded transport limit.');return;}
    pending.delete(id);p.reject(transportError('Persistent CLI response exceeded the bounded reply limit.',true));
  };
  child.stdout.on('data',(chunk:Buffer)=>{
    if(failed)return;let text=decoder.write(chunk);
    if(discarding){const newline=text.indexOf('\n');if(newline<0)return;discarding=false;text=text.slice(newline+1);}
    buffer+=text;let framed=false;
    for(;;){const newline=buffer.indexOf('\n');if(newline<0)break;framed=true;const line=buffer.slice(0,newline);buffer=buffer.slice(newline+1);
      if(!line.trim())continue;
      if(line.length>maximum/4&&Buffer.byteLength(line)>maximum){oversized(line);if(failed)return;continue;}
      try{
        const r=JSON.parse(line) as {jsonrpc?:unknown;id?:unknown;result?:unknown;error?:{code:number;message:string;data?:unknown}};
        if(!r||r.jsonrpc!=='2.0'||typeof r.id!=='number'||!pending.has(r.id)||Object.hasOwn(r,'result')===Object.hasOwn(r,'error'))throw Error();
        const p=pending.get(r.id)!;
        if(Object.hasOwn(r,'error')&&(!r.error||typeof r.error!=='object'||typeof r.error.code!=='number'||!Number.isInteger(r.error.code)||typeof r.error.message!=='string'))throw Error();
        pending.delete(r.id);
        if(r.error)p.reject(new InsightCommandError(r.error));else p.resolve(r.result);
      }catch{fail('Persistent CLI returned a malformed or uncorrelated response.');return;}
    }
    bytes=framed?Buffer.byteLength(buffer):bytes+chunk.length;
    // An unfinished reply over the cap is settled now and the rest of its line is skipped.
    if(bytes>maximum){oversized(buffer);if(failed)return;buffer='';bytes=0;discarding=true;}
  });
  await new Promise<void>((resolve,reject)=>{child.once('spawn',resolve);child.once('error',()=>reject(new InsightTransportError('Could not start persistent CLI.',false)));});
  return {
    execute<T=unknown>(argv:readonly string[]):Promise<T>{
      if(!Array.isArray(argv)||argv.length>512||argv.some(x=>typeof x!=='string'||x.includes('\0'))||Buffer.byteLength(JSON.stringify(argv))>1024**2)return Promise.reject(new TypeError('argv must be a bounded array of strings without NUL.'));
      if(!accepting||failed||ended)return Promise.reject(transportError('Persistent CLI connection is closed.',false));
      const id=++sequence;
      // Requests are pipelined: each is written at once and its reply settles it by id.
      const request=new Promise<unknown>((resolve,reject)=>{
        pending.set(id,{resolve,reject});
        try{child.stdin.write(JSON.stringify({jsonrpc:'2.0',id,method:'cli.execute',params:{argv:[...argv]}})+'\n');}
        catch{fail('Persistent CLI input was lost; inspect request/status before retrying a changing command.');}
      });
      const settled=request.then(()=>{},()=>{});inflight.add(settled);void settled.then(()=>inflight.delete(settled));
      return request as Promise<T>;
    },
    close(){
      accepting=false;
      return closePromise??=Promise.all(inflight).then(async()=>{if(!failed&&!ended)child.stdin.end();await exited;});
    }
  };
}
