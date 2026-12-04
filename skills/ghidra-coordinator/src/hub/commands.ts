// `insight-cli hub ...` commands (docs/HUB.md, Lifecycle, Autostart, Configuration).
import {AppArguments,Permission,command,localCommand,type CommandContext,type CommandDefinition} from '@eyeauras/cli-factory';
import {existsSync} from 'node:fs';
import {isAbsolute,resolve} from 'node:path';
import {hubPaths,hubSettingsPath,type HubSettings} from '../core/layout.js';
import {packageVersion} from '../package-version.js';
import {autostartName,platformAutostart,type AutostartAt} from './autostart.js';
import {HttpHubClient,hubDataRoot} from './client.js';
import type {HubRuntime} from './ghidra.js';
import {acquireHubLock,lockPid} from './lock.js';
import {Hub} from './server.js';
import {hubUrl,invalid,localHubUrl,port,readHubSettings,remoteAddress,restartFields,writeHubSettings} from './settings.js';

const delay=(ms:number)=>new Promise(r=>setTimeout(r,ms));
const roaming=(c:Pick<CommandContext,'appArguments'>)=>c.appArguments.RoamingAppDataDirectory;
const probeStatus=(url:string)=>new HttpHubClient(url).status().catch(()=>undefined);

/** Runs the hub in this process until it is stopped or idles out. */
export async function runHubProcess(o:Record<string,unknown>,signal?:AbortSignal){
  const appArguments=new AppArguments({AppName:'insight-cli'}),settings=await readHubSettings(appArguments.RoamingAppDataDirectory);
  const runtimeValues=[o.java,o.ghidraHome,o.fingerprint];
  if(runtimeValues.some(v=>v!==undefined)&&!runtimeValues.every(v=>typeof v==='string'&&v))invalid('--java, --ghidra-home and --fingerprint go together.');
  const runtime:HubRuntime|undefined=o.java?{java:String(o.java),ghidraHome:String(o.ghidraHome),fingerprint:String(o.fingerprint)}:undefined;
  const dataRoot=o.dataRoot?resolve(String(o.dataRoot)):hubDataRoot({appArguments},settings);
  const autostart=platformAutostart(autostartName(appArguments.AppName));
  const hub=await Hub.start({dataRoot,listen:o.listen?String(o.listen):settings.listen,port:o.port?port(o.port):settings.port,runtime,
    autostartRegistered:async()=>(await autostart.probe()).installed});
  const stop=()=>void hub.shutdown();
  signal?.addEventListener('abort',stop);process.once('SIGINT',stop);process.once('SIGTERM',stop);
  await hub.done;
  process.off('SIGINT',stop);process.off('SIGTERM',stop);
  return {stopped:true,hubId:hub.store.hubId,dataRoot};
}

async function status(c:CommandContext){
  const settings=await readHubSettings(roaming(c)),url=hubUrl(settings),current=await probeStatus(url);
  const autostart=settings.hub==='local'?await platformAutostart(autostartName(c.appArguments.AppName)).probe().catch(e=>({error:(e as Error).message})):undefined;
  const dataRoot=settings.hub==='local'?hubDataRoot(c,settings):undefined;
  const pendingRestart=!!current&&settings.hub==='local'&&(current.version!==packageVersion||current.port!==settings.port||current.listen!==settings.listen||current.dataRoot!==dataRoot);
  return {mode:settings.hub,url,running:!!current,...(current?{status:current}:{}),...(dataRoot?{dataRoot}:{}),...(autostart?{autostart}:{}),pendingRestart};
}

async function stop(c:CommandContext,force:boolean){
  const settings=await readHubSettings(roaming(c));
  if(settings.hub==='remote')invalid('Clients do not stop a remote hub.');
  const url=localHubUrl(settings),client=new HttpHubClient(url),dataRoot=hubDataRoot(c,settings),lock=hubPaths(dataRoot).lock;
  const current=await probeStatus(url);
  if(current){
    await client.shutdown().catch(()=>{});
    for(let i=0;i<240&&await probeStatus(url);i++)await delay(250);
    if(!await probeStatus(url))return {stopped:true,pid:current.pid};
    if(!force)invalid('The hub did not stop; retry with --force.');
  }
  if(!force||!existsSync(lock))return {stopped:false,running:!!current};
  // Only a live holder of hub.lock is killed; a free lock means no hub runs on this data root.
  const probe=await acquireHubLock(lock,0);
  if(probe){probe.release();return {stopped:false,running:false};}
  const pid=await lockPid(lock);
  if(!pid)invalid('hub.lock is held but records no PID.');
  process.kill(pid);
  for(let i=0;i<120;i++){const free=await acquireHubLock(lock,0);if(free){free.release();return {stopped:true,pid,forced:true};}await delay(250);}
  return invalid(`Hub process ${pid} did not exit after it was killed.`);
}

async function configSet(c:CommandContext,o:Record<string,unknown>){
  const before=await readHubSettings(roaming(c)),next:HubSettings={...before};
  if(o.hub!==undefined){if(o.hub!=='local'&&o.hub!=='remote')invalid("--hub must be 'local' or 'remote'.");next.hub=o.hub;}
  if(o.remote!==undefined)next.remote=remoteAddress(o.remote);
  if(o.listen!==undefined)next.listen=String(o.listen);
  if(o.port!==undefined)next.port=port(o.port);
  if(o.dataRoot!==undefined){const v=String(o.dataRoot);if(v==='default')delete next.dataRoot;else next.dataRoot=isAbsolute(v)?resolve(v):resolve(c.cwd,v);}
  if(next.hub==='remote'&&!next.remote)invalid('--hub remote needs --remote <host:port>.');
  const saved=await writeHubSettings(roaming(c),next);
  const changed=restartFields.filter(f=>before[f]!==saved[f]);
  const running=before.hub==='local'&&!!await probeStatus(localHubUrl(before));
  return {settings:saved,path:hubSettingsPath(roaming(c)),changed,restartRequired:running&&changed.length>0,
    ...(running&&changed.length?{message:'A local hub is running with the previous settings; run `insight-cli hub stop` to apply them.'}:{})};
}

async function service(c:CommandContext,action:'install'|'uninstall'|'status',at?:unknown){
  const autostart=platformAutostart(autostartName(c.appArguments.AppName));
  if(action==='status')return autostart.probe();
  if(action==='uninstall')return autostart.uninstall();
  const when=(at??'logon') as AutostartAt;
  if(when!=='logon'&&when!=='boot')invalid("--at must be 'logon' or 'boot'.");
  return autostart.install(when);
}

export function hubCommands():CommandDefinition{
  return command('hub','Shared hub of projects, targets, binaries and Ghidra Server',[
    localCommand('run','Run the hub in this process (started on demand or by the OS registration)',({options})=>runHubProcess(options),{options:[
      {flags:'--data-root <dir>',description:'Hub data root (default: configured)'},
      {flags:'--listen <address>',description:'Listen address (default: configured)'},
      {flags:'--port <port>',description:'HTTP port; Ghidra Server uses the next three'},
      {flags:'--java <path>',description:'Java of the Ghidra runtime'},
      {flags:'--ghidra-home <dir>',description:'Ghidra home of the runtime'},
      {flags:'--fingerprint <sha256>',description:'Fingerprint of the runtime'}]}),
    command('status','Show the configured hub, whether it runs, and its autostart registration',(_i,c)=>status(c),{permission:Permission.ReadOnly}),
    command('stop','Stop the local hub and its Ghidra Server',({options},c)=>stop(c,Boolean(options.force)),{permission:Permission.Update,options:[
      {flags:'--force',description:'Kill the hub process from hub.lock when it does not answer'}]}),
    command('config','Show or change installation hub settings',[
      command('show','Show hub settings',async(_i,c)=>{const settings=await readHubSettings(roaming(c));
        return {settings,path:hubSettingsPath(roaming(c)),...(settings.hub==='local'?{dataRoot:hubDataRoot(c,settings)}:{})};},{permission:Permission.ReadOnly}),
      command('set','Change hub settings; a running hub keeps the old ones until restarted',({options},c)=>configSet(c,options),{permission:Permission.Update,options:[
        {flags:'--hub <mode>',description:"'local' (own hub) or 'remote'"},
        {flags:'--remote <host:port>',description:'Hub address for remote mode'},
        {flags:'--listen <address>',description:"Own hub listen address: 127.0.0.1 (local only) or a shared address"},
        {flags:'--port <port>',description:'Own hub HTTP port'},
        {flags:'--data-root <dir>',description:"Own hub data root, or 'default'"}]})]),
    command('service','OS autostart registration of the hub',[
      command('install','Register `hub run` with the OS',({options},c)=>service(c,'install',options.at),{permission:Permission.Update,options:[
        {flags:'--at <when>',description:"'logon' (default, no admin) or 'boot' (Windows: admin once; Linux: enables linger)"}]}),
      command('uninstall','Remove the OS registration',(_i,c)=>service(c,'uninstall'),{permission:Permission.Update}),
      command('status','Read the registration from the OS',(_i,c)=>service(c,'status'),{permission:Permission.ReadOnly})])]);
}
