// `insight-cli hub ...` commands (docs/HUB.md, Lifecycle, Autostart, Configuration).
import {AppArguments,Permission,command,localCommand,type CommandContext,type CommandDefinition} from '@eyeauras/cli-factory';
import {appendFileSync,existsSync,renameSync,statSync} from 'node:fs';
import {readdir,rm,stat} from 'node:fs/promises';
import {basename,isAbsolute,join,relative,resolve,sep} from 'node:path';
import {hubPaths,hubSettingsPath,type HubSettings} from '../core/layout.js';
import {analysisDirectory} from '../analysis-storage.js';
import {importLegacyProfile} from '../core/legacy-import.js';
import type {HubProject} from './contract.js';
import {copyDataRoot,removeDataRoot} from './storage.js';
import {packageVersion} from '../package-version.js';
import {autostartName,platformAutostart,type AutostartAt} from './autostart.js';
import {HttpHubClient,compareVersions,connect,hubDataRoot,hubLogPath,profileRuntime,runtimeArguments} from './client.js';
import type {HubRuntime} from './ghidra.js';
import {acquireHubLock,lockPid} from './lock.js';
import {Hub} from './server.js';
import {fileSha256,hubProjectName} from '../work/client.js';
import {hubUrl,invalid,listenAddress,localHubUrl,minutes,port,readHubSettings,remoteAddress,restartFields,writeHubSettings} from './settings.js';

const delay=(ms:number)=>new Promise(r=>setTimeout(r,ms));
const roaming=(c:Pick<CommandContext,'appArguments'>)=>c.appArguments.RoamingAppDataDirectory;
const probeStatus=(url:string)=>new HttpHubClient(url).status().catch(()=>undefined);

/**
 * Appends hub log lines to `path`, keeping one previous file (`.1`) once it exceeds `limit` bytes. Echoes to stderr
 * when that is a terminal (an interactive `hub run`); a detached hub's stderr already goes to the same file.
 */
export function hubLogger(path:string,limit=4*1024*1024,echo=Boolean(process.stderr.isTTY)):(message:string)=>void{
  let size=0;try{size=statSync(path).size;}catch{}
  return message=>{
    const line=new Date().toISOString()+' '+message+'\n';
    if(echo)process.stderr.write(line);
    try{
      if(size+Buffer.byteLength(line)>limit){try{renameSync(path,path+'.1');}catch{}size=0;}
      appendFileSync(path,line);size+=Buffer.byteLength(line);
    }catch{}
  };
}

/** Runs the hub in this process until it is stopped or idles out. */
export async function runHubProcess(o:Record<string,unknown>,signal?:AbortSignal){
  const appArguments=new AppArguments({AppName:'insight-cli'}),settings=await readHubSettings(appArguments.RoamingAppDataDirectory);
  const runtimeValues=[o.java,o.ghidraHome,o.fingerprint];
  if(runtimeValues.some(v=>v!==undefined)&&!runtimeValues.every(v=>typeof v==='string'&&v))invalid('--java, --ghidra-home and --fingerprint go together.');
  const runtime:HubRuntime|undefined=o.java?{java:String(o.java),ghidraHome:String(o.ghidraHome),fingerprint:String(o.fingerprint)}:undefined;
  const dataRoot=o.dataRoot?resolve(String(o.dataRoot)):hubDataRoot({appArguments},settings);
  const autostart=platformAutostart(autostartName(appArguments.AppName));
  const hub=await Hub.start({dataRoot,listen:o.listen?listenAddress(o.listen):settings.listen,port:o.port?port(o.port):settings.port,runtime,
    requireExistingDatabase:settings.requireExistingDatabase&&dataRoot===settings.dataRoot,
    ...(settings.ghidraIdleMinutes?{ghidraIdleStopMs:settings.ghidraIdleMinutes*60_000}:{}),
    log:hubLogger(hubLogPath(dataRoot)),autostartRegistered:async()=>(await autostart.probe()).installed});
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
  // A version restart happens only for a newer CLI (client.ts restartForUpgrade); an older CLI keeps using the newer hub.
  const pendingRestart=!!current&&settings.hub==='local'&&(compareVersions(packageVersion,current.version)===1||current.port!==settings.port||current.listen!==settings.listen||current.dataRoot!==dataRoot);
  return {mode:settings.hub,url,running:!!current,...(current?{status:current}:{}),...(dataRoot?{dataRoot,log:hubLogPath(dataRoot)}:{}),...(autostart?{autostart}:{}),pendingRestart};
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
  if(o.listen!==undefined)next.listen=listenAddress(o.listen);
  if(o.runtime!==undefined&&o.runtime!=='profile')invalid("--runtime takes 'profile' (the Ghidra runtime of the selected profile).");
  if(o.port!==undefined)next.port=port(o.port);
  if(o.dataRoot!==undefined){const v=String(o.dataRoot);if(v==='default')delete next.dataRoot;else next.dataRoot=isAbsolute(v)?resolve(v):resolve(c.cwd,v);}
  if(next.dataRoot!==before.dataRoot)delete next.requireExistingDatabase;
  if(o.ghidraIdleMinutes!==undefined)next.ghidraIdleMinutes=minutes(o.ghidraIdleMinutes);
  if(next.hub==='remote'&&!next.remote)invalid('--hub remote needs --remote <host:port>.');
  // The hub keeps its Ghidra runtime; `--runtime profile` is the explicit switch (needs no connected Ghidra clients).
  const selected=o.runtime===undefined?undefined:profileRuntime(c);
  if(o.runtime!==undefined){
    if(next.hub==='remote')invalid('This installation uses a remote hub; switch the runtime on the hub machine.');
    if(!selected)invalid('The selected profile has no installed Ghidra runtime.');
  }
  const saved=await writeHubSettings(roaming(c),next);
  const changed=(['hub','remote','listen','port','dataRoot','ghidraIdleMinutes'] as const).filter(f=>before[f]!==saved[f]);
  // This installation's running hub keeps its settings until it restarts: stop it now, and the next command starts it
  // with the new ones. A hub of another installation answering on the same address is left alone.
  const beforeUrl=localHubUrl(before),current=before.hub==='local'?await probeStatus(beforeUrl):undefined;
  let stopped=false;
  if(current&&current.dataRoot===hubDataRoot(c,before)&&restartFields.some(f=>before[f]!==saved[f])){
    await new HttpHubClient(beforeUrl).shutdown().catch(()=>{});
    for(let i=0;i<240&&await probeStatus(beforeUrl);i++)await delay(250);
    stopped=true;
  }
  let runtime:Record<string,unknown>|undefined;
  if(selected){
    const client=await connect({settings:saved,dataRoot:hubDataRoot(c,saved),runtime:selected,autostart:platformAutostart(autostartName(c.appArguments.AppName))});
    runtime=await client.admin('runtime',{...selected});
  }
  return {settings:saved,path:hubSettingsPath(roaming(c)),changed,...(stopped?{stopped:true}:{}),...(runtime?{runtime}:{})};
}

async function service(c:CommandContext,action:'install'|'uninstall'|'status',at?:unknown){
  const autostart=platformAutostart(autostartName(c.appArguments.AppName));
  if(action==='status')return autostart.probe();
  if(action==='uninstall')return autostart.uninstall();
  const when=(at??'logon') as AutostartAt;
  if(when!=='logon'&&when!=='boot')invalid("--at must be 'logon' or 'boot'.");
  // The registered hub gets this profile's runtime as its initial one, so remote clients need no local command first.
  return autostart.install(when,runtimeArguments(profileRuntime(c)));
}

/**
 * A client of the configured hub for administration. `local`: the operation reads or writes paths on the hub machine,
 * so it needs this installation's own hub.
 */
async function adminHub(c:CommandContext,o:{local?:boolean}={}){
  const settings=await readHubSettings(roaming(c));
  if(o.local&&settings.hub==='remote')invalid('This command works on the hub of this machine; this installation uses the remote hub '+settings.remote+'.');
  return connect({settings,dataRoot:()=>hubDataRoot(c,settings),runtime:profileRuntime(c),autostart:platformAutostart(autostartName(c.appArguments.AppName))});
}
const required=(o:Record<string,unknown>,name:string,flag:string)=>{const v=o[name];if(typeof v!=='string'||!v)invalid(flag+' is required.');return v as string;};

/** Marks a frozen project as moved; the hub itself checks that the destination lists the project. */
async function tombstone(c:CommandContext,o:Record<string,unknown>){
  const project=required(o,'project','--project'),to=remoteAddress(required(o,'movedTo','--moved-to'));
  return (await adminHub(c)).admin('state',{project,action:'tombstone',movedTo:to});
}

async function storageMove(c:CommandContext,o:Record<string,unknown>){
  const settings=await readHubSettings(roaming(c));
  if(settings.hub==='remote')invalid('This installation uses a remote hub; it has no hub data root.');
  const from=hubDataRoot(c,settings),to=resolve(c.cwd,required(o,'to','--to'));
  if(from===to)return {moved:false,dataRoot:to};
  const wasRunning=!!await probeStatus(localHubUrl(settings));
  if(wasRunning&&!(await stop(c,false)).stopped)invalid('The hub did not stop; nothing was moved.');
  // The setting switches while the source lock is held, so no hub starts on the source in between.
  let saved=settings;
  const copied=await copyDataRoot(from,to,async()=>{saved=await writeHubSettings(roaming(c),{...settings,dataRoot:to});});
  let restarted=false;
  if(wasRunning){
    await connect({settings:saved,dataRoot:to,runtime:()=>profileRuntime(c),autostart:platformAutostart(autostartName(c.appArguments.AppName))});
    restarted=true;
  }
  // Deleted only while nothing runs on it (a hub started there meanwhile keeps it).
  const removed=o.keepSource?{deleted:false}:await removeDataRoot(from);
  return {moved:true,from,to,...copied,restarted,sourceDeleted:removed.deleted,...(removed.reason?{sourceKept:removed.reason}:{})};
}

const tagList=(value:unknown)=>value===undefined?[]:String(value).split(',').map(t=>t.trim()).filter(Boolean);
interface ProjectRow {project:string;id:string;tags:string[]}
/** Hub projects (#186): what is researched, one Ghidra repository each. --project defaults to the profile hub project. */
function projectCommands():CommandDefinition{
  const project={flags:'--project <name>',description:'Hub project name or id (default: the profile hub project)'};
  const named=(c:CommandContext,o:Record<string,unknown>)=>typeof o.project==='string'&&o.project?o.project:hubProjectName(c);
  return command('projects','Hub projects: what is researched; each is one Ghidra repository with its targets and plans',[
    command('list','List projects with state, description, tags and their numbers of targets and plans; --tags selects',async({options},c)=>{
      const tags=tagList(options.tags).map(t=>t.toLowerCase()),{items}=await (await adminHub(c)).admin<{items:ProjectRow[]}>('projects',{});
      return {items:items.filter(p=>tags.every(t=>p.tags.includes(t)))};
    },{permission:Permission.ReadOnly,options:[{flags:'--tags <tags>',description:'Only projects with all these tags, comma separated'}]}),
    command('show','One project: state, description, tags, repository and its numbers of targets and plans',
      async({options},c)=>(await (await adminHub(c)).admin<{items:ProjectRow[]}>('projects',{project:named(c,options)})).items[0],
      {permission:Permission.ReadOnly,options:[project]}),
    command('set','Set or clear a project description and add or remove its tags (shared on the hub)',async({options},c)=>{
      if(options.description!==undefined&&options.clearDescription)invalid('Use --description or --clear-description, not both.');
      const hub=await adminHub(c),name=named(c,options),found=(await hub.projects()).find(p=>p.name===name||p.id===name);
      if(!found)invalid('Project '+name+' does not exist on this hub.');
      return hub.updateProject(found!.id,{...(options.clearDescription?{description:null}:options.description!==undefined?{description:String(options.description)}:{}),
        ...(options.addTags!==undefined?{addTags:tagList(options.addTags)}:{}),...(options.removeTags!==undefined?{removeTags:tagList(options.removeTags)}:{})});
    },{permission:Permission.Update,options:[project,{flags:'--description <text>',description:'What the project researches (1-1000 characters)'},
      {flags:'--clear-description',description:'Remove the description'},
      {flags:'--add-tags <tags>',description:'Tags to add, comma separated (lower-cased; a-z 0-9 . _ - + :)'},
      {flags:'--remove-tags <tags>',description:'Tags to remove, comma separated'}]}),
    command('remove','Delete a project: its Ghidra repository, targets, files and Work plans (refused while plans or checkouts remain, unless --force)',
      async({options},c)=>(await adminHub(c)).admin('remove-project',{project:required(options,'project','--project'),force:options.force===true}),
      {permission:Permission.Update,options:[{...project,description:'Hub project name or id'},{flags:'--force',description:'Also delete its Work plans and drop its Ghidra checkouts'}]})]);
}

/** Files of a folder, depth first, with their `/`-separated paths relative to it; links are not followed. */
async function folderFiles(root:string):Promise<{file:string;path:string}[]>{
  const found:{file:string;path:string}[]=[];
  for(const entry of await readdir(root,{recursive:true,withFileTypes:true}))
    if(entry.isFile()){const file=join(entry.parentPath,entry.name);found.push({file,path:relative(root,file).split(sep).join('/')});}
  return found.sort((a,b)=>a.path<b.path?-1:a.path>b.path?1:0);
}
/**
 * Files of a hub project (#189) over the hub's S3 subset: bucket = hub project, key = a `/`-separated path. Objects live
 * as long as their project; hub gc removes content only when nothing references it.
 */
function s3Commands():CommandDefinition{
  const project={flags:'--project <name>',description:'Hub project name or id (default: the profile hub project)'};
  const bucket=async(c:CommandContext,o:Record<string,unknown>)=>{
    const hub=await adminHub(c),name=typeof o.project==='string'&&o.project?o.project:hubProjectName(c),found=(await hub.projects()).find(p=>p.name===name||p.id===name);
    if(!found)invalid('Project '+name+' does not exist on this hub.');
    return {hub,id:found!.id,project:found!.name};
  };
  const oneOf=(o:Record<string,unknown>)=>{if((o.key===undefined)===(o.prefix===undefined))invalid('Pass exactly one of --key and --prefix.');};
  return command('s3','Files of a hub project, S3-style: bucket = project, key = path; kept as long as the project',[
    command('put <path>','Upload a file, or a folder with everything in it (key = prefix + relative path); unchanged files are not sent again',async({args,options},c)=>{
      const {hub,id,project}=await bucket(c,options),source=resolve(c.cwd,String(args.path)),info=await stat(source);
      const key=options.key===undefined?undefined:String(options.key);
      const files=info.isDirectory()
        ?(await folderFiles(source)).map(f=>({file:f.file,key:(key===undefined?basename(source)+'/':key.endsWith('/')?key:key+'/')+f.path}))
        :[{file:source,key:key===undefined?basename(source):key.endsWith('/')?key+basename(source):key}];
      const items=[];
      for(const f of files){const o=await hub.putObject(id,f.key,f.file,await fileSha256(f.file));items.push({key:o.key,size:o.size,sha256:o.sha256,state:o.state});}
      return {project,items,uploaded:items.filter(i=>i.state==='uploaded').length,unchanged:items.filter(i=>i.state==='unchanged').length};
    },{permission:Permission.Update,options:[project,{flags:'--key <key>',description:'Key of a file, or a prefix ending with / (default: the file or folder name)'}]}),
    command('list','List objects, all or under a prefix',async({options},c)=>{
      const {hub,id,project}=await bucket(c,options);
      return {project,items:await hub.allObjects(id,options.prefix===undefined?'':String(options.prefix))};
    },{permission:Permission.ReadOnly,options:[project,{flags:'--prefix <prefix>',description:'Only keys starting with this, e.g. dumps/'}]}),
    command('get','Download one object, or every object under a prefix into a folder (paths after the prefix)',async({options},c)=>{
      oneOf(options);const {hub,id,project}=await bucket(c,options),output=options.output===undefined?undefined:resolve(c.cwd,String(options.output));
      if(options.key!==undefined){
        const key=String(options.key),target=output??resolve(c.cwd,key.split('/').at(-1)!);
        const into=await stat(target).then(st=>st.isDirectory(),()=>false)?join(target,key.split('/').at(-1)!):target;
        await hub.getObject(id,key,into);return {project,items:[{key,path:into}]};
      }
      const prefix=String(options.prefix),folder=output??c.cwd,items=[];
      for(const o of await hub.allObjects(id,prefix)){
        const path=join(folder,...(o.key.slice(prefix.length).replace(/^\/+/,'')||o.key.split('/').at(-1)!).split('/'));
        await hub.getObject(id,o.key,path);items.push({key:o.key,path});
      }
      return {project,items};
    },{permission:Permission.Update,options:[project,{flags:'--key <key>',description:'One object'},{flags:'--prefix <prefix>',description:'Every object under this prefix'},
      {flags:'--output <path>',description:'File or folder for one object; folder for a prefix (default: the current folder)'}]}),
    command('remove','Delete one object, or every object under a prefix',async({options},c)=>{
      oneOf(options);const {hub,id,project}=await bucket(c,options);
      const keys=options.key!==undefined?[String(options.key)]:(await hub.allObjects(id,String(options.prefix))).map(o=>o.key);
      for(const key of keys)await hub.deleteObject(id,key);
      return {project,removed:keys};
    },{permission:Permission.Update,options:[project,{flags:'--key <key>',description:'One object'},{flags:'--prefix <prefix>',description:'Every object under this prefix'}]})]);
}

/** Commands of moving projects, legacy import, storage, GC and checkouts. */
function transferCommands(targetCommands:CommandDefinition[]):CommandDefinition[]{
  const project={flags:'--project <name>',description:'Project name (or id) on the hub'};
  return [
    command('export','Freeze a project and write it with its targets, binaries and extension data to a bundle directory',
      async({options},c)=>(await adminHub(c,{local:true})).admin('export',{project:required(options,'project','--project'),output:resolve(c.cwd,required(options,'output','--output'))}),
      {permission:Permission.Update,options:[project,{flags:'--output <dir>',description:'Bundle directory to create'}]}),
    command('import','Verify a bundle and activate its project on this hub (ids are preserved)',
      async({options},c)=>(await adminHub(c,{local:true})).admin('import',{input:resolve(c.cwd,required(options,'input','--input'))}),
      {permission:Permission.Update,options:[{flags:'--input <dir>',description:'Bundle directory written by hub export'}]}),
    command('tombstone','After a verified import elsewhere, mark the frozen project as moved to that hub',({options},c)=>tombstone(c,options),
      {permission:Permission.Update,options:[project,{flags:'--moved-to <host:port>',description:'Address of the hub that imported the project'}]}),
    command('thaw','Make a frozen project writable again (cancel a move)',
      async({options},c)=>(await adminHub(c)).admin('state',{project:required(options,'project','--project'),action:'thaw'}),
      {permission:Permission.Update,options:[project]}),
    command('purge','Delete the repository and target registrations of a moved project (its tombstone stays)',
      async({options},c)=>(await adminHub(c)).admin('purge',{project:required(options,'project','--project')}),
      {permission:Permission.Update,options:[project]}),
    command('import-legacy','Import the per-profile Ghidra Server of the previous model (the selected profile) as hub project <profile>',
      async({options},c)=>importLegacyProfile({profile:c.profile.name,analysis:analysisDirectory(c),roaming:roaming(c),dryRun:Boolean(options.dryRun),runtimeFingerprint:profileRuntime(c)?.fingerprint,
        hub:()=>adminHub(c,{local:true})}),
      {permission:Permission.Update,options:[{flags:'--dry-run',description:'Report what would be imported; change nothing'}]}),
    command('storage','Hub data root',[
      command('move','Stop the hub, copy its data root, switch the setting, restart, then delete the source',({options},c)=>storageMove(c,options),
        {permission:Permission.Update,options:[{flags:'--to <dir>',description:'New hub data root (absent or empty)'},{flags:'--keep-source',description:'Keep the old data root'}]})]),
    command('gc','Delete Ghidra programs of removed targets and unreferenced binaries; old versions only with --versions',
      async({options},c)=>(await adminHub(c)).admin('gc',{dryRun:Boolean(options.dryRun),...(options.versions===undefined?{}:{versions:Number(options.versions)})}),
      {permission:Permission.Update,options:[{flags:'--dry-run',description:'Report what would be deleted'},{flags:'--versions <keep>',description:'Keep only the newest <keep> versions of each program'}]}),
    command('targets','Targets (binary builds) of hub projects: list, version labels and tags, files, removal',[
      ...targetCommands,
      command('remove','Remove a target registration; hub gc then deletes its program and binary',
        async({options},c)=>(await adminHub(c)).admin('remove-target',{project:required(options,'project','--project'),target:required(options,'target','--target')}),
        {permission:Permission.Update,options:[project,{flags:'--target <id>',description:'Target id'}]})]),
    command('checkouts','Ghidra checkouts held on the hub',[
      command('list','List checkouts with user and host',
        async({options},c)=>(await adminHub(c)).admin('checkouts',options.project?{project:String(options.project)}:{}),
        {permission:Permission.ReadOnly,options:[{flags:'--project <name>',description:'Only this project'}]}),
      command('release','End a stale checkout (unpublished work in that working copy can no longer be checked in)',
        async({options},c)=>(await adminHub(c)).admin('release',{project:required(options,'project','--project'),target:required(options,'target','--target'),checkout:required(options,'checkout','--checkout')}),
        {permission:Permission.Update,options:[project,{flags:'--target <id>',description:'Target id'},{flags:'--checkout <id>',description:'Checkout id from hub checkouts list'}]})])];
}

/** `targetCommands`: list, set and file of the targets, served by the profile coordinator. */
export function hubCommands(targetCommands:CommandDefinition[]=[]):CommandDefinition{
  return command('hub','Shared hub of projects, targets, binaries and Ghidra Server',[
    localCommand('run','Run the hub in this process (started on demand or by the OS registration)',({options})=>runHubProcess(options),{options:[
      {flags:'--data-root <dir>',description:'Hub data root (default: configured)'},
      {flags:'--listen <address>',description:'Listen address (default: configured)'},
      {flags:'--port <port>',description:'HTTP port; Ghidra Server uses the next three'},
      {flags:'--java <path>',description:'Java of the initial Ghidra runtime (used when the hub has none recorded)'},
      {flags:'--ghidra-home <dir>',description:'Ghidra home of the initial runtime'},
      {flags:'--fingerprint <sha256>',description:'Fingerprint of the initial runtime'}]}),
    command('status','Show the configured hub, whether it runs, and its autostart registration',(_i,c)=>status(c),{permission:Permission.ReadOnly}),
    command('stop','Stop the local hub and its Ghidra Server',({options},c)=>stop(c,Boolean(options.force)),{permission:Permission.Update,options:[
      {flags:'--force',description:'Kill the hub process from hub.lock when it does not answer'}]}),
    command('config','Show or change installation hub settings',[
      command('show','Show hub settings',async(_i,c)=>{const settings=await readHubSettings(roaming(c));
        return {settings,path:hubSettingsPath(roaming(c)),...(settings.hub==='local'?{dataRoot:hubDataRoot(c,settings)}:{})};},{permission:Permission.ReadOnly}),
      command('set','Change hub settings; a running local hub is stopped and the next command starts it with them',({options},c)=>configSet(c,options),{permission:Permission.Update,options:[
        {flags:'--hub <mode>',description:"'local' (own hub) or 'remote'"},
        {flags:'--remote <host:port>',description:'Hub address for remote mode'},
        {flags:'--listen <address>',description:"Own hub listen address: 127.0.0.1 (local only) or a shared address"},
        {flags:'--port <port>',description:'Own hub HTTP port'},
        {flags:'--data-root <dir>',description:"Own hub data root, or 'default'"},
        {flags:'--ghidra-idle-minutes <minutes>',description:'Minutes without clients before the own hub stops its Ghidra Server (default 60)'},
        {flags:'--runtime <source>',description:"'profile': run the own hub's Ghidra Server with the selected profile's Ghidra runtime"}]})]),
    command('service','OS autostart registration of the hub',[
      command('install','Register `hub run` with the OS',({options},c)=>service(c,'install',options.at),{permission:Permission.Update,options:[
        {flags:'--at <when>',description:"'logon' (default, no admin) or 'boot' (Windows: admin once; Linux: enables linger)"}]}),
      command('uninstall','Remove the OS registration',(_i,c)=>service(c,'uninstall'),{permission:Permission.Update}),
      command('status','Read the registration from the OS',(_i,c)=>service(c,'status'),{permission:Permission.ReadOnly})]),
    projectCommands(),
    s3Commands(),
    ...transferCommands(targetCommands)]);
}
