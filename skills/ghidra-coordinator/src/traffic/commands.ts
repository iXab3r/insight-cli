import {spawn} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {randomUUID} from 'node:crypto';
import {readdir} from 'node:fs/promises';
import {createConnection} from 'node:net';
import {join,resolve} from 'node:path';
import {command,Permission,type CommandContext} from '@eyeauras/cli-factory';
import {fail,text} from '../model.js';
import {number} from '../research.js';
import {readJson} from '../tool-runtime/store.js';
import {catalog,collect,endpoint,type Job,type Report} from './capture.js';
import {portOption,selection} from './pcapng.js';
import {doctor,install,interfaces,location,root} from './runtime.js';
import {analysisCommands} from './inspect.js';

const active=(r:Report)=>r.state==='waiting'||r.state==='recording';
const captureID=/^cap_[a-f0-9]{16}$/;
const update={permission:Permission.Update};
const read={permission:Permission.ReadOnly};
const selector=[{flags:'--capture <id>',description:'Capture ID (default: sole active recording)'}];
const filters=[
  {flags:'--process <name>',description:'Exact executable name, including future instances and restarts'},
  {flags:'--pid <pid>',description:'Select one process ID instead of a name'},
  portOption,
  {flags:'--transport <protocol>',description:'tcp, udp or both (default: both)'},
  {flags:'--protocol <protocol>',description:'Alias for --transport'},
  {flags:'--interface <name>',description:'Adapter name or ID from doctor (default: active addresses and loopback)'},
  {flags:'--duration <seconds>',description:'Stop after this many seconds, including waiting time'},
  {flags:'--output <file>',description:'New PCAPNG file (default: profile traffic directory)'}
];

function background(job:Job,signal:AbortSignal) {
  return new Promise<Report>((ok,bad)=>{
    const child=spawn(process.execPath,[fileURLToPath(new URL('./worker.js',import.meta.url))],{
      windowsHide:true,detached:true,stdio:['ignore','ignore','ignore','ipc']
    });
    const abort=()=>{if(child.connected) child.disconnect();bad(signal.reason);};
    signal.addEventListener('abort',abort,{once:true});
    child.once('error',bad);
    child.once('exit',()=>{signal.removeEventListener('abort',abort);bad(Error('Traffic worker exited before capture was ready.'));});
    child.once('message',({report,error}:{report:Report;error?:string})=>{
      signal.removeEventListener('abort',abort);
      if (child.connected) child.disconnect();
      child.unref();
      if (error) bad(Error(error)); else ok(report);
    });
    child.send(job);
  });
}

async function start(o:Record<string,unknown>,c:CommandContext,sync:boolean) {
  const target=selection(o);
  if (sync&&o.duration===undefined) fail('invalid','record requires --duration <seconds>.');
  const duration=o.duration===undefined?undefined:number(o.duration,2147483647,1);
  const capture='cap_'+randomUUID().replaceAll('-','').slice(0,16);
  const output=o.output===undefined?join(root(c),capture+'.pcapng'):resolve(c.cwd,text(o.output,4096));
  const directory=await location(c);
  const adapters=await interfaces(directory,c.signal);
  const selected=adapters.filter(a=>o.interface===undefined?a.automatic:(a.name===o.interface||a.id===o.interface));
  if (!selected.length) fail('invalid','Choose an available --interface from traffic doctor.');
  const spec={...target,capture,output,duration,interfaces:selected.map(a=>a.id)};
  const job={root:root(c),directory,spec};
  try {
    c.signal.throwIfAborted();
    return sync?await collect(job,()=>c.progress('Recording '+capture),c.signal):await background(job,c.signal);
  } catch (e) {
    fail('capture',(e as Error).message);
  }
}

async function entries(c:CommandContext) {
  const names=await readdir(join(root(c),'captures')).catch(e=>{
    if (e.code==='ENOENT') return [] as string[];
    throw e;
  });
  const result=await Promise.all(names.filter(name=>name.endsWith('.json'))
    .map(name=>readJson<Report>(join(root(c),'captures',name))));
  return result.filter(r=>r!==undefined).sort((a,b)=>b.startedAt.localeCompare(a.startedAt));
}

async function lookup(c:CommandContext,id:string) {
  if (!captureID.test(id)) fail('invalid','Use a capture ID from traffic list.');
  return await readJson<Report>(catalog(root(c),id))??fail('notFound','Unknown capture '+id);
}

async function contact(c:CommandContext,entry:Report,stop=false):Promise<Report> {
  if (!active(entry)) return entry;
  const socket=createConnection(endpoint(entry.capture));
  try {
    socket.write(Buffer.of(stop?1:0));
    let response='';
    for await (const chunk of socket) response+=chunk;
    return JSON.parse(response);
  } catch (e) {
    if (!['ENOENT','ECONNRESET','EPIPE','ECONNREFUSED'].includes((e as NodeJS.ErrnoException).code??'')) throw e;
    const latest=await lookup(c,entry.capture);
    return active(latest)?{...latest,ready:false,state:'partial',error:'Recording worker is unavailable. Counts are from startup.'}:latest;
  } finally {socket.destroy();}
}

async function selected(c:CommandContext,id:unknown,stop=false) {
  if (id!==undefined) return contact(c,await lookup(c,text(id)),stop);
  const candidates=(await entries(c)).filter(active);
  if (candidates.length===1) return contact(c,candidates[0]!,stop);
  const running=(await Promise.all(candidates.map(entry=>contact(c,entry)))).filter(active);
  if (running.length!==1) fail('invalid','Select --capture from traffic list. Found '+running.length+' active recordings.');
  return stop?contact(c,running[0]!,true):running[0]!;
}

async function input(c:CommandContext,value:unknown) {
  const name=text(value,4096);
  if (!captureID.test(name)) return resolve(c.cwd,name);
  const entry=await lookup(c,name);
  if (active(entry)&&active(await contact(c,entry))) fail('busy','Stop the capture before inspecting it by ID.');
  return entry.output;
}

export function trafficCommands() {
  return [command('traffic','Record application traffic and inspect binary protocols without Ghidra',[
    command('install','Prepare profile-local Wireshark 5 or select an existing installation',({options:o},c)=>install(c,o.path),
      {...update,options:[{flags:'--path <directory>',description:'Existing Wireshark directory with tshark and dumpcap'}]}),
    command('doctor','Report Wireshark and available capture interfaces',(_,c)=>doctor(c),update),
    command('start','Arm a background capture before or after application launch',({options:o},c)=>start(o,c,false),{...update,options:filters}),
    command('record','Capture synchronously for --duration seconds',({options:o},c)=>start(o,c,true),
      {...update,options:filters.map(f=>f.flags.startsWith('--duration')?{...f,required:true}:f)}),
    command('status','Show live counters or the final summary',({options:o},c)=>selected(c,o.capture),{...read,options:selector}),
    command('stop','Finish a recording and close its PCAPNG file',({options:o},c)=>selected(c,o.capture,true),{...update,options:selector}),
    command('list','List profile recordings, newest first',async(_,c)=>({items:await Promise.all((await entries(c)).map(r=>contact(c,r)))}),read),
    ...analysisCommands(input)
  ])];
}
