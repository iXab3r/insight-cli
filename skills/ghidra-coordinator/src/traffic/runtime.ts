import {execFile} from 'node:child_process';
import {promisify} from 'node:util';
import {createWriteStream} from 'node:fs';
import {mkdir,mkdtemp,rm} from 'node:fs/promises';
import {join,resolve} from 'node:path';
import {pipeline} from 'node:stream/promises';
import type {CommandContext} from '@eyeauras/cli-factory';
import {atomicWrite,readJson,withToolLock} from '../tool-runtime/store.js';
import {fail,text} from '../model.js';

const execute=promisify(execFile);
const version='5.0.1';
const msi='Wireshark-'+version+'-x64.msi';
const download='https://www.wireshark.org/download/win64/'+msi;
export const root=(c:CommandContext)=>join(c.appArguments.AppDataDirectory,'traffic');
const config=(c:CommandContext)=>join(root(c),'wireshark.json');
export const tool=(dir:string,name:string)=>join(dir,name+(process.platform==='win32'?'.exe':''));

export async function location(c:CommandContext) {
  const installation=await readJson<{directory:string}>(config(c));
  return installation?.directory??(process.platform==='win32'
    ?join(process.env.ProgramFiles!,'Wireshark'):'/usr/bin');
}

function windows() {
  if (process.platform!=='win32') fail('unsupported','Live traffic capture currently requires Windows with Wireshark 5 and Npcap.');
}

interface Adapter {friendly_name:string|null;addrs:string[];loopback:boolean;extcap:string}
export function adapters(raw:string) {
  return (JSON.parse(raw) as Record<string,Adapter>[]).flatMap(entry=>Object.entries(entry))
    .filter(([,a])=>!a.extcap)
    .map(([id,a])=>({id,name:a.friendly_name??id,loopback:a.loopback,
      automatic:a.loopback||a.addrs.some(ip=>!/^169\.254\.|^fe[89ab][0-9a-f]:/i.test(ip))}));
}

export async function interfaces(directory:string,signal:AbortSignal) {
  windows();
  try {
    const {stdout}=await execute(tool(directory,'dumpcap'),['-D','-M'],{windowsHide:true,signal});
    const result=adapters(stdout);
    if (result.length) return result;
  } catch (e) {
    signal.throwIfAborted();
    if ((e as NodeJS.ErrnoException).code==='ENOENT') fail('configuration','Run traffic install to prepare Wireshark 5.');
  }
  fail('configuration','No capture adapters available. Install Npcap and check your capture permissions.');
}

async function probe(directory:string,signal:AbortSignal) {
  let tshark:string;
  try {
    const result=await execute(tool(directory,'tshark'),['-v'],{windowsHide:true,signal});
    tshark=result.stdout.split(/\r?\n/)[0]!;
  } catch {
    signal.throwIfAborted();
    fail('configuration','Cannot run TShark. Use traffic install or traffic install --path <Wireshark directory>.');
  }
  const offline={directory,tshark,offline:true};
  if (process.platform!=='win32') return {...offline,live:false,reason:'Live capture requires Windows.'};
  if (!/^TShark .* 5\./.test(tshark)) return {...offline,live:false,reason:'Run traffic install for Wireshark 5.'};
  try {
    return {...offline,live:true,interfaces:await interfaces(directory,signal)};
  } catch (e) {
    signal.throwIfAborted();
    return {...offline,live:false,reason:(e as Error).message};
  }
}

export async function doctor(c:CommandContext) {return probe(await location(c),c.signal);}

export async function install(c:CommandContext,path:unknown) {
  return withToolLock(c.appArguments.AppDataDirectory,'traffic',async()=>{
    let directory:string;
    if (path!==undefined) directory=resolve(c.cwd,text(path,4096));
    else {
      windows();
      if (process.arch!=='x64') fail('unsupported','Use --path to select an existing Wireshark 5 directory on this architecture.');
      const base=join(root(c),'wireshark-'+version);
      directory=join(base,'PFiles64','Wireshark');
      if ((await location(c))!==directory) {
        await mkdir(root(c),{recursive:true,mode:0o700});
        const tmp=await mkdtemp(join(root(c),'download-'));
        try {
          c.progress('Downloading Wireshark '+version+' for this profile');
          const response=await c.fetch(download,{signal:c.signal});
          if (!response.ok||!response.body) fail('download','Wireshark download failed (HTTP '+response.status+').');
          const file=join(tmp,msi);
          await pipeline(response.body,createWriteStream(file,{flags:'wx'}),{signal:c.signal});
          // Administrative extraction only. The driver and the system installation stay untouched.
          await execute(join(process.env.SystemRoot!,'System32','msiexec.exe'),
            ['/a',file,'/qn','/norestart','TARGETDIR='+base],{windowsHide:true,signal:c.signal});
        } finally {await rm(tmp,{recursive:true,force:true});}
      }
    }
    const result=await probe(directory,c.signal);
    await atomicWrite(config(c),{directory});
    return result;
  },c.signal);
}
