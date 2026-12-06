// Hub-side administration (#161, docs/HUB.md Moving between hubs, Storage and garbage collection): project export,
// import, freeze and tombstone, checkouts, target removal and GC. Ghidra Server state is read from Ghidra itself.
import {CliError} from '@eyeauras/cli-factory';
import {createReadStream} from 'node:fs';
import {copyFile,mkdir,rename,rm,writeFile} from 'node:fs/promises';
import {dirname,join,resolve} from 'node:path';
import {hubPaths,programPath} from '../core/layout.js';
import type {HubProject} from './contract.js';
import {BUNDLE_FILE,programOf,readBundle,type Bundle} from './bundle.js';
import {copyTree,exists,listFiles,repositoryDirectory,scanRepository} from './repository.js';
import {installationHash} from '../runtime-identity.js';
import type {Hub} from './server.js';
import {hubError,invalid,remoteAddress} from './settings.js';
import {send} from '../http.js';
import type {ProjectState} from './store.js';

/** A blob younger than this may belong to an upload whose target is not registered yet. */
const BLOB_GRACE_MS=3_600_000;
const targetPattern=/^\/(t_[a-f0-9]{32})\.bin$/;

export const frozenError=(p:HubProject)=>new CliError(`Project ${p.name} is frozen for a move to another hub; it is read-only until the move completes (or \`insight-cli hub thaw --project ${p.name}\`).`,{code:'hub.frozen'});
export const movedError=(p:HubProject,to:string)=>new CliError(`Project ${p.name} moved to the hub at ${to}; point this machine there with \`insight-cli hub config set --hub remote --remote ${to}\`.`,{code:'hub.moved'});

/** Refuses requests for a moved project, and changes of a frozen one. `known`: the state the caller already read. */
export function gate(hub:Hub,projectId:string,write:boolean,known?:ProjectState){
  const state=known??hub.store.projectState(projectId);
  if(state.state==='moved')throw movedError(hub.store.project(projectId),state.movedTo!);
  if(write&&state.state==='frozen')throw frozenError(hub.store.project(projectId));
  return state;
}
const text=(v:unknown,name:string)=>{if(typeof v!=='string'||!v)invalid(name+' is required.');return v as string;};
function projectRef(hub:Hub,ref:unknown):HubProject&ProjectState{
  const value=text(ref,'project'),p=hub.store.projectByName(value)??(/^[a-f0-9]{32}$/.test(value)?hub.store.project(value):undefined);
  if(!p)throw hubError('hub.not_found','Project '+value+' does not exist on this hub.');
  return {...p,...hub.store.projectState(p.id)};
}
const repositoryOf=(hub:Hub,p:HubProject)=>repositoryDirectory(hub.o.dataRoot,p.repository);
/** Blobs the extensions' data refers to (e.g. Work ledger attachments), of one project or of all. */
async function extensionBlobs(hub:Hub,projectId?:string){
  const found=new Set<string>();
  for(const e of hub.extensions)if(e.referencedBlobs)for(const sha256 of await e.referencedBlobs(projectId))found.add(sha256);
  return found;
}
/** Every blob something references: targets and extension data. */
async function referencedBlobs(hub:Hub){const found=hub.store.referencedBlobs();for(const sha256 of await extensionBlobs(hub))found.add(sha256);return found;}

export async function exportProject(hub:Hub,body:Record<string,unknown>){
  const p=projectRef(hub,body.project),output=resolve(text(body.output,'output'));
  if(p.state==='moved')throw movedError(p,p.movedTo!);
  if(await exists(join(output,BUNDLE_FILE))){
    const bundle=await readBundle(output);
    if(bundle.project.id!==p.id)invalid(`${output} holds a bundle of another project (${bundle.project.name}).`);
    return {state:'present',output,project:p.name,projectId:p.id,targets:bundle.targets.length,programs:bundle.programs};
  }
  if(await exists(output)&&(await listFiles(output)).length)invalid(`Output ${output} exists and is not empty.`);
  // Frozen first: the hub refuses target and extension writes, Ghidra makes every user read-only (no checkouts, no check-ins).
  await hub.ghidra.ensure();
  hub.store.setProjectState(p.id,'frozen');
  await hub.ghidra.call('freeze',{repository:p.repository,frozen:true});
  const items=await hub.ghidra.inspect(p.repository);
  if(items.some(i=>i.checkinActive))throw hubError('hub.unavailable','A check-in into '+p.name+' is in progress; repeat the export after it ends.');
  const stage=output+'.partial';await rm(stage,{recursive:true,force:true});await mkdir(stage,{recursive:true});
  await copyTree(repositoryOf(hub,p),join(stage,'repository'));
  const programs=items.map(programOf),targets=hub.store.targets(p.id),blobs=new Set<string>();
  /** Copies one blob into the bundle; false when the hub has no such blob. */
  const copyBlob=async(sha256:string)=>{
    const copy=join(stage,'blobs',sha256);await mkdir(dirname(copy),{recursive:true});
    try{await copyFile(hub.blobs.path(sha256),copy);}catch(error){if((error as NodeJS.ErrnoException).code==='ENOENT')return false;throw error;}
    blobs.add(sha256);return true;
  };
  for(const t of targets)if(!blobs.has(t.sha256)&&!await copyBlob(t.sha256))invalid(`Binary ${t.sha256} of target ${t.id} is missing from the hub.`);
  const objects=hub.store.objects(p.id);
  for(const o of objects)if(!blobs.has(o.sha256)&&!await copyBlob(o.sha256))invalid(`Content ${o.sha256} of object ${o.key} is missing from the hub.`);
  // Blobs of the project's extension data (Work ledger attachments). A referenced value that is no blob here was never
  // uploaded (or is another kind of hash) and is not part of the project's data.
  for(const sha256 of [...await extensionBlobs(hub,p.id)].sort())if(!blobs.has(sha256))await copyBlob(sha256);
  const extensions:string[]=[];
  for(const e of hub.extensions)if(e.exportProject){const directory=join(stage,'extensions',e.prefix);await mkdir(directory,{recursive:true});await e.exportProject(p.id,directory);extensions.push(e.prefix);}
  const bundle:Bundle={schema:1,format:'insight-hub-project',createdAt:new Date().toISOString(),source:{hubId:hub.store.hubId,address:`${hub.o.listen}:${hub.o.port}`},
    runtimeFingerprint:hub.ghidra.runtime?.fingerprint??null,project:{id:p.id,name:p.name,repository:p.repository,createdAt:p.createdAt,description:p.description,tags:p.tags},targets,programs,objects,
    blobs:[...blobs].map(sha256=>({sha256})),extensions};
  await writeFile(join(stage,BUNDLE_FILE),JSON.stringify(bundle,null,1));
  await rm(output,{recursive:true,force:true});await rename(stage,output);
  return {state:'exported',output,project:p.name,projectId:p.id,targets:targets.length,programs,
    message:`Project ${p.name} is frozen here. Import it on the destination with \`insight-cli hub import --input <dir>\`, then run \`insight-cli hub tombstone --project ${p.name} --moved-to <host:port>\` here.`};
}

export async function importProject(hub:Hub,body:Record<string,unknown>){
  const input=resolve(text(body.input,'input')),bundle=await readBundle(input),p=bundle.project;
  const present=hub.store.projects().find(x=>x.id===p.id);
  if(present){
    const ids=hub.store.targets(p.id).map(t=>t.id).sort().join(','),state=hub.store.projectState(p.id).state;
    if(present.name===p.name&&state==='active'&&ids===bundle.targets.map(t=>t.id).sort().join(','))return {state:'present',project:p.name,projectId:p.id,targets:bundle.targets.length};
    invalid(`Project id ${p.id} already exists on this hub (${present.name}, ${state}); it is not replaced.`);
  }
  if(hub.store.projectByName(p.name))invalid(`A different project named ${p.name} already exists on this hub.`);
  const missing=bundle.extensions.filter(prefix=>!hub.extensions.some(e=>e.prefix===prefix&&e.importProject));
  if(missing.length)invalid(`This hub cannot import extension data of ${missing.join(', ')}.`);
  await hub.ghidra.ensure();
  const runtime=hub.ghidra.runtime?.fingerprint;
  // A bundle of an older version names its runtime by an installation hash, which compares with nothing.
  if(bundle.runtimeFingerprint&&!installationHash(bundle.runtimeFingerprint)&&runtime!==bundle.runtimeFingerprint)
    throw hubError('hub.runtime_mismatch',`The bundle comes from Ghidra runtime ${bundle.runtimeFingerprint}; this hub runs ${runtime}. Both hubs must run the same runtime.`);
  const directory=repositoryDirectory(hub.o.dataRoot,p.repository);
  // A directory without a project row is a previous interrupted import of this bundle.
  if(await exists(directory)){await hub.ghidra.call('drop',{repository:p.repository,delete:false});await rm(directory,{recursive:true,force:true});}
  const stage=join(hub.o.dataRoot,'incoming',p.id);await rm(stage,{recursive:true,force:true});
  await copyTree(join(input,'repository'),stage);
  await mkdir(hubPaths(hub.o.dataRoot).ghidra,{recursive:true});await rename(stage,directory);
  for(const b of bundle.blobs)await hub.blobs.put(b.sha256,createReadStream(join(input,'blobs',b.sha256)));
  try{
    await hub.ghidra.call('adopt',{repository:p.repository});
    for(const prefix of bundle.extensions)await hub.extensions.find(e=>e.prefix===prefix)!.importProject!(p.id,join(input,'extensions',prefix));
    hub.store.importProject(p,bundle.targets,bundle.objects??[]);
  }catch(error){
    await hub.ghidra.call('drop',{repository:p.repository,delete:false}).catch(()=>{});await rm(directory,{recursive:true,force:true});throw error;
  }
  return {state:'imported',project:p.name,projectId:p.id,targets:bundle.targets.length,programs:bundle.programs};
}

export async function setState(hub:Hub,body:Record<string,unknown>){
  const p=projectRef(hub,body.project),action=text(body.action,'action');
  if(action==='tombstone'){
    const to=remoteAddress(text(body.movedTo,'movedTo'));
    if(p.state==='active')invalid(`Project ${p.name} is not frozen; export it before marking it moved.`);
    if(p.state!=='moved'||p.movedTo!==to)await verifyDestination(p,to);
    hub.store.setProjectState(p.id,'moved',to);
  }else if(action==='thaw'){
    if(p.state==='moved')throw movedError(p,p.movedTo!);
    await hub.ghidra.call('freeze',{repository:p.repository,frozen:false});hub.store.setProjectState(p.id,'active');
  }else invalid('Unknown project action '+action+'.');
  return {project:p.name,projectId:p.id,...hub.store.projectState(p.id)};
}

/** The hub at `to` must list the project id before the source names it as the new home. */
async function verifyDestination(p:HubProject,to:string){
  let projects:unknown;
  try{const response=await send('http://'+to+'/projects',{method:'GET'});if(!response.ok)throw new Error('HTTP '+response.status);projects=await response.json();}
  catch(error){invalid(`The destination hub ${to} cannot be reached: ${(error as Error).message}`);}
  if(!Array.isArray(projects)||!projects.some(x=>(x as {id?:unknown})?.id===p.id))invalid(`The hub at ${to} has no project ${p.id}; import the bundle there first.`);
}

/** Deletes the repository, target registrations and extension data of a moved project; its tombstone stays. */
export async function purgeProject(hub:Hub,body:Record<string,unknown>){
  const p=projectRef(hub,body.project);
  if(p.state!=='moved')invalid(`Project ${p.name} has not moved; only the source data of a moved project is deleted.`);
  const directory=repositoryOf(hub,p),present=await exists(directory);
  if(present){await hub.ghidra.call('drop',{repository:p.repository,delete:true});await rm(directory,{recursive:true,force:true});}
  const targets=hub.store.targets(p.id).length;hub.store.removeTargets(p.id);hub.store.removeObjects(p.id);
  // Extension data (ledger rows) goes too, so hub gc can remove the blobs only it referenced.
  for(const e of hub.extensions)if(e.purgeProject)await e.purgeProject(p.id);
  return {project:p.name,projectId:p.id,repositoryDeleted:present,targetsRemoved:targets,movedTo:p.movedTo};
}

/**
 * Deletes a project from this hub (#191): its Ghidra repository, targets, S3 objects, extension data (Work plans) and
 * the project itself; hub gc then removes the binaries nothing else refers to. Without force it refuses while the
 * project has Work plans or Ghidra checkouts, and names them: their owners may still need them.
 */
export async function removeProject(hub:Hub,body:Record<string,unknown>){
  const p=projectRef(hub,body.project),force=body.force===true,directory=repositoryOf(hub,p),present=await exists(directory);
  const plans=hub.store.db.prepare('SELECT id FROM ledger_projects WHERE scope=? ORDER BY id').all(p.id).map(r=>String(r.id));
  const checkouts=present?(await scanRepository(directory)).flatMap(item=>item.checkouts.map(c=>({path:item.path,checkout:c.id,user:c.user,host:c.host}))):[];
  if(!force&&(plans.length||checkouts.length))
    invalid(`Project ${p.name} still has ${plans.length} Work plan(s)${plans.length?' ('+plans.join(', ')+')':''} and ${checkouts.length} Ghidra checkout(s)`+
      `${checkouts.length?' ('+checkouts.slice(0,20).map(c=>c.user+'@'+c.host+' '+c.path).join(', ')+(checkouts.length>20?', …':'')+')':''}; remove them first, or pass --force to delete everything.`);
  if(present){await hub.ghidra.call('drop',{repository:p.repository,delete:true});await rm(directory,{recursive:true,force:true});}
  for(const e of hub.extensions)if(e.purgeProject)await e.purgeProject(p.id);
  const targets=hub.store.targets(p.id).length;hub.store.removeProject(p.id);
  return {project:p.name,projectId:p.id,removed:true,repositoryDeleted:present,targetsRemoved:targets,plansRemoved:plans,checkoutsDropped:checkouts.length};
}

export async function removeTarget(hub:Hub,body:Record<string,unknown>){
  const p=projectRef(hub,body.project);gate(hub,p.id,true);
  const target=text(body.target,'target');
  return {project:p.name,target,removed:hub.store.removeTarget(p.id,target)};
}

export async function listCheckouts(hub:Hub,body:Record<string,unknown>){
  const projects=body.project?[projectRef(hub,body.project)]:hub.store.projects().map(p=>({...p,...hub.store.projectState(p.id)}));
  const checkouts=[];
  for(const p of projects){
    if(p.state==='moved')continue;
    for(const item of await scanRepository(repositoryOf(hub,p)))for(const c of item.checkouts)
      checkouts.push({project:p.name,projectId:p.id,target:targetPattern.exec(item.path)?.[1]??null,path:item.path,checkout:c.id,user:c.user,host:c.host,
        version:c.version,latestVersion:item.versions.at(-1)??0,checkedOutAt:new Date(c.time).toISOString(),workingCopy:c.project.slice(c.host.length+2)});
  }
  return {checkouts};
}

export async function releaseCheckout(hub:Hub,body:Record<string,unknown>){
  const p=projectRef(hub,body.project);gate(hub,p.id,true);
  const target=text(body.target,'target'),checkout=text(body.checkout,'checkout'),path=programPath(target);
  if(!/^\d+$/.test(checkout))invalid('checkout must be a checkout id.');
  const released=await hub.ghidra.call('release',{repository:p.repository,path,checkout:Number(checkout)});
  return {project:p.name,target,checkout,...released};
}

/** Removes only what nothing references: programs of removed targets, unreferenced binaries, and (explicitly) old versions. */
export async function collectGarbage(hub:Hub,body:Record<string,unknown>,now=Date.now()){
  const dryRun=body.dryRun===true,keep=body.versions===undefined?undefined:Number(body.versions);
  if(keep!==undefined&&(!Number.isSafeInteger(keep)||keep<1))invalid('--versions must be a positive integer.');
  const items:{project:string;path:string}[]=[],versions:{project:string;path:string;versions:number[]}[]=[],skipped:{project:string;path:string;reason:string}[]=[];
  const calls:{repository:string;op:string;path:string;version?:number}[]=[];
  for(const p of hub.store.projects()){
    const state=hub.store.projectState(p.id).state;if(state==='moved')continue;
    const known=new Set(hub.store.targets(p.id).map(t=>t.id));
    for(const item of await scanRepository(repositoryOf(hub,p))){
      const target=targetPattern.exec(item.path)?.[1],removed=!!target&&!known.has(target);
      if(!removed&&(keep===undefined||item.versions.length<=keep))continue;
      if(state==='frozen'){skipped.push({project:p.name,path:item.path,reason:'project is frozen for a move'});continue;}
      if(removed){
        if(item.checkouts.length){skipped.push({project:p.name,path:item.path,reason:`target removed but checked out by ${item.checkouts.map(c=>c.user+'@'+c.host).join(', ')}; release the checkouts first`});continue;}
        items.push({project:p.name,path:item.path});calls.push({repository:p.repository,op:'deleteItem',path:item.path});continue;
      }
      // A checkout needs its base version for merging; only versions older than every checkout base go.
      const base=Math.min(...item.checkouts.map(c=>c.version),Infinity),drop=item.versions.slice(0,item.versions.length-keep!).filter(v=>v<base);
      if(drop.length<item.versions.length-keep!)skipped.push({project:p.name,path:item.path,reason:`versions from ${base} are kept for open checkouts`});
      if(drop.length){versions.push({project:p.name,path:item.path,versions:drop});for(const version of drop)calls.push({repository:p.repository,op:'deleteVersion',path:item.path,version});}
    }
  }
  // Targets and extension data (e.g. Work ledger attachments) reference blobs.
  // The directory is listed before the lock: a blob added later is newer than the grace period anyway.
  const listed=await hub.blobs.list(),unreferenced=async()=>{const referenced=await referencedBlobs(hub);return listed.filter(b=>!referenced.has(b.sha256)&&now-b.modified>=BLOB_GRACE_MS);};
  let blobs;
  if(dryRun)blobs=await unreferenced();
  else{
    for(const c of calls)await hub.ghidra.call(c.op,{repository:c.repository,path:c.path,...(c.version===undefined?{}:{version:c.version})});
    // References are read right before the removal, exclusive of target registrations and extension writes.
    blobs=await hub.blobRemoval(async()=>{const gone=await unreferenced();for(const b of gone)await hub.blobs.remove(b.sha256);return gone;});
  }
  return {dryRun,items,versions,blobs:blobs.map(b=>({sha256:b.sha256,size:b.size})),skipped};
}

/** Projects with their state, metadata and how many targets and plans they hold (#186); `project` selects one. */
export function listProjects(hub:Hub,body:Record<string,unknown>){
  const projects=body.project?[projectRef(hub,body.project)]:hub.store.projects().map(p=>({...p,...hub.store.projectState(p.id)}));
  const count=(sql:string)=>new Map(hub.store.db.prepare(sql).all().map(r=>[String(r.id),Number(r.n)]));
  const targets=count('SELECT project_id AS id,count(*) AS n FROM targets GROUP BY project_id'),plans=count('SELECT scope AS id,count(*) AS n FROM ledger_projects GROUP BY scope');
  return {items:projects.map(p=>({project:p.name,id:p.id,state:p.state,movedTo:p.movedTo,description:p.description,tags:p.tags,
    targets:targets.get(p.id)??0,plans:plans.get(p.id)??0,repository:p.repository,createdAt:p.createdAt}))};
}

/** Admin routes: POST /admin/<operation>. Paths in a body are paths on the hub machine, so those need a local caller. */
export async function adminRoute(hub:Hub,operation:string,body:Record<string,unknown>,local:boolean):Promise<unknown>{
  const needsLocal=(o:string)=>{if(!local)invalid(`hub ${o} reads and writes paths on the hub machine; run it there.`);};
  switch(operation){
    case 'export':needsLocal('export');return exportProject(hub,body);
    case 'import':needsLocal('import');return importProject(hub,body);
    case 'state':return setState(hub,body);
    case 'purge':return purgeProject(hub,body);
    case 'remove-target':return removeTarget(hub,body);
    case 'remove-project':return removeProject(hub,body);
    case 'checkouts':return listCheckouts(hub,body);
    case 'projects':return listProjects(hub,body);
    case 'release':return releaseCheckout(hub,body);
    case 'gc':return collectGarbage(hub,body);
    case 'runtime':needsLocal('config set --runtime');return hub.replaceRuntime(body);
  }
  throw hubError('hub.not_found','No admin operation '+operation+'.');
}
