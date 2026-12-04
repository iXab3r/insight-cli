// `hub import-legacy` (#161, docs/HUB.md Moving between hubs): one per-profile owned server of the previous model
// becomes hub project <profile>. The old repository is copied (never moved) into a bundle and imported through the
// same verified path as `hub import`; target ids, the repository name (so the project id) and session ids are kept.
// Old native working copies are copied into localPaths(...).context(session,target). In the copies only, the project
// OWNER and the server checkout owner become clientUserName(); the first NativeGhidra.checkout re-binds the address.
// The source profile data is only read.
import {randomUUID} from 'node:crypto';
import {copyFile,mkdir,readFile,readdir,rename,rm,writeFile} from 'node:fs/promises';
import {connect as tcp} from 'node:net';
import {userInfo} from 'node:os';
import {join,resolve} from 'node:path';
import {DatabaseSync} from 'node:sqlite';
import type {HubProject,HubTarget} from '../hub/contract.js';
import {BUNDLE_FILE,comparePrograms,programOf,type Bundle} from '../hub/bundle.js';
import {copyTree,exists,fileHash,hashTree,listFiles,mangle,properties,rewriteCheckouts,scanRepository,setProperty,verifyTree} from '../hub/repository.js';
import {hubError,invalid} from '../hub/settings.js';
import {clientUserName,localPaths,programPath} from './layout.js';

export interface LegacyHub {
  projects():Promise<HubProject[]>;
  admin<T=Record<string,unknown>>(operation:string,body:Record<string,unknown>):Promise<T>;
}
export interface LegacyImportOptions {
  /** Profile name; becomes the hub project name. */
  profile:string;
  /** The profile's analysis directory (old workspace below it; new working copies too). */
  analysis:string;
  roaming:string;
  dryRun:boolean;
  /** This installation's hub; called only for a real import. */
  hub:()=>Promise<LegacyHub>;
  user?:string;
  osUser?:string;
  /** Fingerprint of the Ghidra runtime the old server ran (the profile's), so the hub's runtime check applies to the bundle. */
  runtimeFingerprint?:string;
}
interface LegacyCopy {session:string;target:string;source:string;project:string;destination:string;checkout:string;openedAt:string}

const answers=(port:number)=>new Promise<boolean>(done=>{
  const socket=tcp({host:'127.0.0.1',port});socket.setTimeout(1000);
  const end=(value:boolean)=>{socket.destroy();done(value);};
  socket.once('connect',()=>end(true));socket.once('error',()=>end(false));socket.once('timeout',()=>end(false));
});
const alive=(pid:unknown)=>{if(typeof pid!=='number'||!Number.isSafeInteger(pid)||pid<1)return false;try{process.kill(pid,0);return true;}catch(e){return (e as NodeJS.ErrnoException).code==='EPERM';}};
const lockFile=(path:string)=>/(^|\/)[^/]*\.lock~?$/.test(path);

/** Checkout id held by a local Ghidra project for one program, from the item's property file. */
async function localCheckout(rep:string,path:string):Promise<string|undefined>{
  const data=join(rep,'idata');
  for(const file of await listFiles(data))if(file.endsWith('.prp')){
    const p=properties(await readFile(join(data,file),'utf8'));
    if(p.NAME&&(p.PARENT&&p.PARENT!=='/'?p.PARENT:'')+'/'+p.NAME===path)return p.CHECKOUT_ID||undefined;
  }
}
async function projectName(root:string){
  const names=(await readdir(root).catch(()=>[] as string[])).filter(n=>n.endsWith('.gpr')).map(n=>n.slice(0,-4));
  return names.length===1&&await exists(join(root,names[0]+'.rep'))?names[0]:undefined;
}

/** Reads the old profile; changes nothing. */
async function plan(o:LegacyImportOptions,temp:string){
  const workspace=join(o.analysis,'workspace'),server=join(workspace,'server');
  let local:Record<string,unknown>;
  try{local=JSON.parse(await readFile(join(server,'local.json'),'utf8')) as Record<string,unknown>;}
  catch{return invalid(`Profile ${o.profile} has no owned local Ghidra Server (${join(server,'local.json')}); there is nothing to import.`);}
  const repository=String(local.repository??''),port=Number(local.port);
  if(!/^insight_[a-f0-9]{32}$/.test(repository))invalid(`The old server of ${o.profile} names repository ${repository}, not insight_<32 hex>.`);
  if(Number.isSafeInteger(port)&&port>0&&await answers(port))throw hubError('hub.unavailable',`The old Ghidra Server of profile ${o.profile} still answers on port ${port}; stop it before the import.`);
  if(local.phase==='running'&&alive(local.pid))throw hubError('hub.unavailable',`The old Ghidra Server of profile ${o.profile} still runs as process ${String(local.pid)}; stop it before the import.`);
  const source=join(server,'data',mangle(repository));
  if(!await exists(source))invalid(`Repository directory ${source} does not exist.`);

  // The workspace database is read from a copy, so the source stays byte-identical.
  await mkdir(temp,{recursive:true});
  for(const suffix of ['','-wal','-shm'])if(await exists(join(workspace,'workspace.sqlite'+suffix)))await copyFile(join(workspace,'workspace.sqlite'+suffix),join(temp,'workspace.sqlite'+suffix));
  const db=new DatabaseSync(join(temp,'workspace.sqlite'));
  let targetRows:Record<string,unknown>[],contextRows:Record<string,unknown>[];
  try{
    targetRows=db.prepare('SELECT data FROM targets ORDER BY rowid').all().map(r=>JSON.parse(String(r.data)) as Record<string,unknown>);
    contextRows=db.prepare('SELECT data FROM contexts ORDER BY rowid').all().map(r=>JSON.parse(String(r.data)) as Record<string,unknown>);
  }finally{db.close();}

  const user=o.user??clientUserName(),id=repository.slice('insight_'.length);
  const targets:HubTarget[]=[],inputs=new Map<string,string>();
  for(const t of targetRows){
    const sha256=String(t.binarySha256??''),file=join(workspace,'artifacts',sha256+'.bin');
    if(!/^t_[a-f0-9]{32}$/.test(String(t.id))||!/^[a-f0-9]{64}$/.test(sha256))invalid(`Old target ${String(t.id)} is malformed.`);
    if(!await exists(file))invalid(`Input of target ${String(t.id)} is missing: ${file}.`);
    const hash=await fileHash(file);
    if(hash.sha256!==sha256)invalid(`Input of target ${String(t.id)} hashes to ${hash.sha256}, not ${sha256}.`);
    targets.push({id:String(t.id),projectId:id,sha256,name:String(t.name),size:hash.size,createdAt:String(t.createdAt??new Date().toISOString()),createdBy:user});
    inputs.set(sha256,file);
  }
  const items=await scanRepository(source),copies:LegacyCopy[]=[],skipped:{session:string;target:string;reason:string}[]=[];
  const paths=localPaths(o.analysis,o.roaming);
  for(const c of contextRows){
    const checkout=c.nativeCheckout as Record<string,unknown>|undefined,session=String(c.session),target=String(c.target);
    if(!checkout)continue;
    const skip=(reason:string)=>skipped.push({session,target,reason});
    if(checkout.state!=='active'){skip(`checkout state ${String(checkout.state)}`);continue;}
    const root=String(checkout.root??''),project=await projectName(root);
    if(!project){skip(`no Ghidra project in ${root}`);continue;}
    const held=await localCheckout(join(root,project+'.rep'),programPath(target));
    const item=items.find(i=>i.path===programPath(target));
    if(!held||!item?.checkouts.some(x=>x.id===held)){skip(`checkout ${held??'(none)'} is not held on the old server`);continue;}
    copies.push({session,target,source:root,project,destination:paths.context(session,target),checkout:held,openedAt:new Date().toISOString()});
  }
  const from=new Set(['publisher',o.osUser??userInfo().username]);
  return {repository,id,source,targets,inputs,items,copies,skipped,user,from};
}

export async function importLegacyProfile(o:LegacyImportOptions){
  const temp=join(o.analysis,'temp','hub-legacy-import');
  await rm(temp,{recursive:true,force:true});
  try{
    const p=await plan(o,temp);
    const summary={profile:o.profile,project:{id:p.id,name:o.profile,repository:p.repository},user:p.user,
      targets:p.targets.map(t=>({id:t.id,name:t.name,sha256:t.sha256,size:t.size})),programs:p.items.map(programOf),
      checkoutOwners:p.items.flatMap(i=>i.checkouts.filter(c=>p.from.has(c.user)).map(c=>({path:i.path,checkout:c.id,from:c.user,to:p.user}))),
      workingCopies:p.copies.map(c=>({session:c.session,target:c.target,from:c.source,to:c.destination,checkout:c.checkout})),skipped:p.skipped};
    if(o.dryRun)return {dryRun:true,hub:'not contacted',...summary};

    const hub=await o.hub(),present=(await hub.projects()).find(x=>x.id===p.id||x.name===o.profile);
    if(present&&(present.id!==p.id||present.name!==o.profile))
      invalid(`The hub already has project ${present.name} (${present.id}); the legacy profile ${o.profile} is project ${p.id}. Rename or remove the existing project first.`);
    if(!present){
      // Bundle: the repository copy with rewritten checkouts, the target inputs, the targets with their old ids.
      const bundleDir=join(temp,'bundle'),repo=join(bundleDir,'repository');
      await copyTree(p.source,repo);
      const copied=await scanRepository(repo),expected:{path:string;id:string;user:string;project:string}[]=[];
      for(const item of copied)await rewriteCheckouts(repo,item,c=>{
        const copy=p.copies.find(x=>programPath(x.target)===item.path&&x.checkout===c.id);
        const update=!copy&&!p.from.has(c.user)?undefined:{user:p.from.has(c.user)||copy?p.user:c.user,...(copy?{project:c.host+'::'+resolve(copy.destination).replace(/\\/g,'/')+'/wc'}:{})};
        expected.push({path:item.path,id:c.id,user:update?.user??c.user,project:update?.project??c.project});
        return update;
      });
      // Ghidra's checkout files are read again: every owner and working-copy path is what was written.
      const rewritten=await scanRepository(repo);
      for(const e of expected){
        const c=rewritten.find(i=>i.path===e.path)?.checkouts.find(x=>x.id===e.id);
        if(!c||c.user!==e.user||c.project!==e.project)invalid(`Checkout ${e.id} of ${e.path} reads back as ${c?c.user+' '+c.project:'missing'}, not ${e.user} ${e.project}.`);
      }
      const programs=(await scanRepository(repo)).map(programOf),problems=comparePrograms(p.items.map(programOf),programs);
      if(problems.length)invalid('The copied legacy repository differs from its source: '+problems.join('; '));
      for(const [sha256,file] of p.inputs){await mkdir(join(bundleDir,'blobs'),{recursive:true});await copyFile(file,join(bundleDir,'blobs',sha256));}
      const bundle:Bundle={schema:1,format:'insight-hub-project',createdAt:new Date().toISOString(),source:{legacyProfile:o.profile},runtimeFingerprint:o.runtimeFingerprint??null,
        project:{id:p.id,name:o.profile,repository:p.repository,createdAt:new Date().toISOString()},targets:p.targets,programs,
        blobs:[...p.inputs.keys()].map(sha256=>({sha256,size:p.targets.find(t=>t.sha256===sha256)!.size})),extensions:[],files:await hashTree(bundleDir)};
      await writeFile(join(bundleDir,BUNDLE_FILE),JSON.stringify(bundle,null,1));
      await hub.admin('import',{input:bundleDir});
    }
    const copies=[];
    for(const c of p.copies)copies.push(await importCopy(c,p.user,p.targets.find(t=>t.id===c.target),o));
    return {dryRun:false,...summary,hub:present?'present':'imported',workingCopies:copies};
  }finally{await rm(temp,{recursive:true,force:true});}
}

/** Copies one old working copy as project `wc` and makes this client its owner; an existing copy is kept. */
async function importCopy(c:LegacyCopy,user:string,target:HubTarget|undefined,o:LegacyImportOptions){
  const result={session:c.session,target:c.target,from:c.source,to:c.destination,checkout:c.checkout};
  if(await exists(join(c.destination,'wc.gpr'))){
    const owner=properties(await readFile(join(c.destination,'wc.rep','project.prp'),'utf8')).OWNER;
    if(owner!==user)invalid(`${c.destination} already holds a working copy owned by ${owner}.`);
    return {...result,state:'present'};
  }
  if(await exists(c.destination)&&(await listFiles(c.destination)).length)invalid(`${c.destination} exists and is not a working copy.`);
  const stage=c.destination+'.partial-'+randomUUID().slice(0,8);
  try{
    const skip=lockFile,rep=await copyTree(join(c.source,c.project+'.rep'),join(stage,'wc.rep'),skip);
    await copyFile(join(c.source,c.project+'.gpr'),join(stage,'wc.gpr'));
    const problems=await verifyTree(join(c.source,c.project+'.rep'),rep,skip);
    if(problems.length)invalid(`Working copy ${c.source} changed while it was copied: ${problems.join('; ')}.`);
    await setProperty(join(stage,'wc.rep','project.prp'),'OWNER',user);
    const owner=properties(await readFile(join(stage,'wc.rep','project.prp'),'utf8')).OWNER;
    if(owner!==user)invalid(`The copy of ${c.source} reads back owner ${owner}, not ${user}.`);
    const held=await localCheckout(join(stage,'wc.rep'),programPath(c.target));
    if(held!==c.checkout)invalid(`The copy of ${c.source} holds checkout ${held}, expected ${c.checkout}.`);
    await rm(c.destination,{recursive:true,force:true});await rename(stage,c.destination);
  }finally{await rm(stage,{recursive:true,force:true});}
  // The address the copy is bound to (the old server until the first checkout re-binds it): a worker can start from it offline.
  const bound=properties(await readFile(join(c.destination,'wc.rep','project.prp'),'utf8')),port=Number(bound.PORT_NUMBER);
  const repository=bound.SERVER&&bound.REPOSITORY_NAME&&Number.isSafeInteger(port)&&port>0?{host:bound.SERVER,port,repository:bound.REPOSITORY_NAME,runtimeFingerprint:o.runtimeFingerprint??''}:undefined;
  // The coordinator's context record: what was opened (core/coordinator.ts ContextRecord).
  const record=join(localPaths(o.analysis,o.roaming).contexts,c.session,c.target+'.json');
  if(!await exists(record)){await mkdir(join(localPaths(o.analysis,o.roaming).contexts,c.session),{recursive:true});
    await writeFile(record,JSON.stringify({session:c.session,target:c.target,name:target?.name??c.target,sha256:target?.sha256??'',mode:'headless',openedAt:c.openedAt,...(repository?{repository}:{})},null,1));}
  return {...result,state:'copied'};
}
