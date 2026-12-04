// `hub storage move` (docs/HUB.md, Storage and garbage collection): copy a stopped hub's data root, verify every
// file hash, and only then let the caller switch the setting. The source lock is held for the whole copy.
import {readdir,rename,rm} from 'node:fs/promises';
import {join} from 'node:path';
import {isAbsolute,relative,resolve} from 'node:path';
import {hubPaths} from '../core/layout.js';
import {acquireHubLock} from './lock.js';
import {copyTree,exists,listFiles,verifyTree} from './repository.js';
import {hubError,invalid} from './settings.js';

/** Derived state that a hub rebuilds (compiled wrapper, JVM home), the lock, and interrupted imports are not moved. */
const derived=(path:string)=>/^(hub\.lock(-.*)?|runtime|incoming)(\/|$)/.test(path);
const inside=(parent:string,child:string)=>{const r=relative(parent,child);return r===''||!!r&&!r.startsWith('..')&&!isAbsolute(r);};

/**
 * Copies and verifies the data root. `whileLocked` (e.g. switching the setting to the destination) runs while the
 * source hub.lock is still held, so no hub can start on the source between the copy and the switch.
 */
export async function copyDataRoot(source:string,destination:string,whileLocked?:()=>Promise<void>):Promise<{files:number;bytes:number}>{
  source=resolve(source);destination=resolve(destination);
  if(inside(source,destination)||inside(destination,source))invalid('The new hub data root must not contain or lie inside the current one.');
  if(!await exists(source))invalid(`Hub data root ${source} does not exist.`);
  if(await exists(destination)&&(await listFiles(destination)).length)invalid(`${destination} exists and is not empty.`);
  const lock=await acquireHubLock(hubPaths(source).lock,0);
  if(!lock)throw hubError('hub.unavailable','The hub still runs on '+source+'; it must be stopped for the move.');
  try{
    const stage=destination+'.partial';await rm(stage,{recursive:true,force:true});
    const copied=await copyTree(source,stage,derived);
    const problems=await verifyTree(stage,copied);
    const changed=await verifyTree(source,copied,derived);
    if(problems.length||changed.length)invalid('The copied hub data differs from its source: '+[...problems,...changed].slice(0,10).join('; '));
    await rm(destination,{recursive:true,force:true});await rename(stage,destination);
    await whileLocked?.();
    return {files:copied.length,bytes:copied.reduce((n,f)=>n+f.size,0)};
  }finally{lock.release();}
}

/**
 * Deletes a moved-away data root, holding its hub.lock: when a hub runs there (it started after the move), nothing is
 * deleted and the result says so. The lock file itself goes last, after the lock is released.
 */
export async function removeDataRoot(root:string):Promise<{deleted:boolean;reason?:string}>{
  root=resolve(root);
  if(!await exists(root))return {deleted:true};
  const lock=await acquireHubLock(hubPaths(root).lock,0);
  if(!lock)return {deleted:false,reason:`A hub runs on ${root}; it was not deleted.`};
  try{for(const name of await readdir(root))if(!/^hub\.lock(-.*)?$/.test(name))await rm(join(root,name),{recursive:true,force:true});}
  finally{lock.release();}
  await rm(root,{recursive:true,force:true});
  return {deleted:true};
}
