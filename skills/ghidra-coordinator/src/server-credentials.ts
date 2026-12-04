import {readFile} from 'node:fs/promises';
import {join} from 'node:path';

/** Secret references recorded by an owned local server receipt (`server/local.json`). */
export const ownedServerSecretFields=['readerSecret','publisherSecret','keySecret','tokenSecret'] as const;
export type OwnedServerSecretField=typeof ownedServerSecretFields[number];
export interface SecretReader {get(name:string):Promise<string|undefined>}
export interface OwnedServerCredentials {
  state:'not_started'|'external'|'seeded'|'resolved'|'missing'|'unreadable'|'unavailable';
  instance?:string;phase?:string;
  /** Receipt fields whose secret is referenced and stored. */
  resolved?:OwnedServerSecretField[];
  /** Receipt fields whose secret is referenced but not stored: the server cannot be started or verified. */
  missing?:OwnedServerSecretField[];
  /** Secret names (instance-qualified, never values) that resolved; used to prove a later move kept them. */
  resolvedNames?:string[];
  next?:string[];
}

/**
 * Read-only check that every secret an owned local server receipt references can be read from the profile store.
 * Names and values are never printed; the result lists receipt field names only. It never creates or rewrites a secret.
 */
export async function ownedServerCredentials(workspaceDirectory:string,secrets:SecretReader,external=false):Promise<OwnedServerCredentials>{
  if(external)return {state:'external'};
  let raw:string;
  try{raw=await readFile(join(workspaceDirectory,'server','local.json'),'utf8');}
  catch(error){return (error as NodeJS.ErrnoException).code==='ENOENT'?{state:'not_started'}:{state:'unreadable'};}
  let local:Record<string,unknown>;
  try{local=JSON.parse(raw) as Record<string,unknown>;}catch{return {state:'unreadable'};}
  const instance=typeof local.instance==='string'&&/^server_[a-f0-9-]{36}$/.test(local.instance)?local.instance:undefined;
  if(local.mode!=='local'||!instance)return {state:'unreadable'};
  const phase=typeof local.phase==='string'?local.phase:undefined;
  const resolved:OwnedServerSecretField[]=[],missing:OwnedServerSecretField[]=[],resolvedNames:string[]=[];
  for(const field of ownedServerSecretFields){
    const name=local[field];
    if(typeof name!=='string'||!name.startsWith(instance+'-'))return {state:'unreadable',instance};
    let value:string|undefined;
    try{value=await secrets.get(name);}catch{return {state:'unavailable',instance,...(phase?{phase}:{})};}
    if(value){resolved.push(field);resolvedNames.push(name);}else missing.push(field);
  }
  // A seeded receipt has not initialized its server yet: the next start creates the missing secrets.
  if(phase==='seeded')return {state:'seeded',instance,phase,resolved,missing,resolvedNames};
  return missing.length
    ?{state:'missing',instance,...(phase?{phase}:{}),resolved,missing,resolvedNames,next:['ghidra','server','recover-credentials','--dry-run']}
    :{state:'resolved',instance,...(phase?{phase}:{}),resolved,missing,resolvedNames};
}

/** Public view: secret names stay internal even though they are not secret values. */
export function credentialSummary(value:OwnedServerCredentials){
  const {resolvedNames:_names,...summary}=value;return summary;
}
