// Project bundle of `hub export` / `hub import` (docs/HUB.md, Moving between hubs). A bundle is a directory:
//   bundle.json            manifest (written last; its presence marks a complete bundle)
//   repository/**          the Ghidra Server repository directory
//   blobs/<sha256>         binaries of the project's targets
//   extensions/<prefix>/** data of each hub extension
// Programs list version numbers and checkout ids as Ghidra holds them.
import {readFile} from 'node:fs/promises';
import {join} from 'node:path';
import type {HubObject,HubProject,HubTarget} from './contract.js';
import type {GhidraItem} from './ghidra.js';
import type {DiskItem} from './repository.js';
import {invalid} from './settings.js';

export const BUNDLE_FILE='bundle.json';
export interface BundleProgram {path:string;fileId:string;versions:number[];checkouts:string[]}
export interface Bundle {
  schema:1;format:'insight-hub-project';createdAt:string;
  /** Where the project came from: a hub (id, address) or a legacy profile. */
  source:{hubId?:string;address?:string;legacyProfile?:string};
  /** Ghidra runtime of the source hub; import requires the same one. Null for a legacy profile. */
  runtimeFingerprint:string|null;
  project:HubProject;targets:HubTarget[];programs:BundleProgram[];
  /** S3 objects of the project (#189); absent in bundles of older hubs. */
  objects?:HubObject[];
  blobs:{sha256:string}[];extensions:string[];
}

export const programOf=(item:GhidraItem|DiskItem):BundleProgram=>({path:item.path,fileId:item.fileId,
  versions:item.versions.map(v=>typeof v==='number'?v:v.version).sort((a,b)=>a-b),checkouts:item.checkouts.map(c=>c.id).sort()});

/** Reads bundle.json; a bundle is written by hub export (or a legacy import), so only its kind is checked. */
export async function readBundle(directory:string):Promise<Bundle>{
  let value:Bundle;
  try{value=JSON.parse(await readFile(join(directory,BUNDLE_FILE),'utf8')) as Bundle;}
  catch(error){return invalid(`${directory} is not a complete project bundle (${BUNDLE_FILE}: ${(error as Error).message}).`);}
  if(value?.schema!==1||value.format!=='insight-hub-project')invalid(`${join(directory,BUNDLE_FILE)} is not an insight hub project bundle.`);
  return value;
}
