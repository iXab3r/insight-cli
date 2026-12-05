// Project bundle of `hub export` / `hub import` (docs/HUB.md, Moving between hubs). A bundle is a directory:
//   bundle.json            manifest (written last; its presence marks a complete bundle)
//   repository/**          the Ghidra Server repository directory
//   blobs/<sha256>         binaries of the project's targets
//   extensions/<prefix>/** data of each hub extension
// Every file is listed with its size; programs list version numbers and checkout ids as Ghidra holds them.
import {readFile} from 'node:fs/promises';
import {join} from 'node:path';
import type {HubProject,HubTarget} from './contract.js';
import type {GhidraItem} from './ghidra.js';
import type {DiskItem} from './repository.js';
import {invalid} from './settings.js';
import {isSha256} from './store.js';

export const BUNDLE_FILE='bundle.json';
export interface BundleProgram {path:string;fileId:string;versions:number[];checkouts:string[]}
export interface Bundle {
  schema:1;format:'insight-hub-project';createdAt:string;
  /** Where the project came from: a hub (id, address) or a legacy profile. */
  source:{hubId?:string;address?:string;legacyProfile?:string};
  /** Ghidra runtime of the source hub; import requires the same one. Null for a legacy profile. */
  runtimeFingerprint:string|null;
  project:HubProject;targets:HubTarget[];programs:BundleProgram[];
  blobs:{sha256:string;size:number}[];extensions:string[];files:{path:string;size:number}[];
}

export const programOf=(item:GhidraItem|DiskItem):BundleProgram=>({path:item.path,fileId:item.fileId,
  versions:item.versions.map(v=>typeof v==='number'?v:v.version).sort((a,b)=>a-b),checkouts:item.checkouts.map(c=>c.id).sort()});

/** Differences between expected and actual programs: missing or extra items, other file ids, versions or checkouts. */
export function comparePrograms(expected:BundleProgram[],actual:BundleProgram[]):string[]{
  const problems:string[]=[],rest=new Map(actual.map(p=>[p.path,p]));
  for(const e of expected){
    const a=rest.get(e.path);rest.delete(e.path);
    if(!a){problems.push(`${e.path}: missing`);continue;}
    if(a.fileId!==e.fileId)problems.push(`${e.path}: file id ${a.fileId}, expected ${e.fileId}`);
    if(a.versions.join(',')!==e.versions.join(','))problems.push(`${e.path}: versions ${a.versions.join(',')||'none'}, expected ${e.versions.join(',')||'none'}`);
    if(a.checkouts.join(',')!==e.checkouts.join(','))problems.push(`${e.path}: checkouts ${a.checkouts.join(',')||'none'}, expected ${e.checkouts.join(',')||'none'}`);
  }
  for(const path of rest.keys())problems.push(`${path}: unexpected item`);
  return problems;
}

const string=(v:unknown)=>typeof v==='string';
/** Reads and validates bundle.json. */
export async function readBundle(directory:string):Promise<Bundle>{
  let value:Bundle;
  try{value=JSON.parse(await readFile(join(directory,BUNDLE_FILE),'utf8')) as Bundle;}
  catch(error){return invalid(`${directory} is not a complete project bundle (${BUNDLE_FILE}: ${(error as Error).message}).`);}
  const p=value?.project;
  if(value?.schema!==1||value.format!=='insight-hub-project'||!p||!/^[a-f0-9]{32}$/.test(p.id)||!string(p.name)||p.repository!=='insight_'+p.id||!string(p.createdAt)||
    !Array.isArray(value.targets)||!Array.isArray(value.programs)||!Array.isArray(value.blobs)||!Array.isArray(value.extensions)||!Array.isArray(value.files)||
    !(value.runtimeFingerprint===null||string(value.runtimeFingerprint)))invalid(`${join(directory,BUNDLE_FILE)} is malformed.`);
  for(const t of value.targets)if(!/^t_[a-f0-9]{32}$/.test(t?.id)||t.projectId!==p.id||!isSha256(t.sha256)||!string(t.name)||!Number.isSafeInteger(t.size)||!string(t.createdAt)||!string(t.createdBy))
    invalid(`Bundle target ${JSON.stringify(t?.id)} is malformed.`);
  for(const b of value.blobs)if(!isSha256(b?.sha256)||!Number.isSafeInteger(b.size))invalid('Bundle blob entry is malformed.');
  for(const t of value.targets)if(!value.blobs.some(b=>b.sha256===t.sha256))invalid(`Bundle has no binary for target ${t.id}.`);
  for(const f of value.files)if(!string(f?.path)||f.path.split('/').some(s=>s===''||s==='.'||s==='..')||!Number.isSafeInteger(f.size))
    invalid('Bundle file entry is malformed.');
  for(const e of value.extensions)if(!string(e)||!/^[a-z][a-z0-9-]*$/.test(e))invalid('Bundle extension entry is malformed.');
  for(const g of value.programs)if(!string(g?.path)||!string(g.fileId)||!Array.isArray(g.versions)||!Array.isArray(g.checkouts))invalid('Bundle program entry is malformed.');
  return value;
}
