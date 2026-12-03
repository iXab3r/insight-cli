import {CliError} from '@eyeauras/cli-factory';
import {digest, stable} from '../model.js';

export {digest, stable};
export function fail(code:string,message:string,result?:unknown):never {
  throw new CliError(message,{code:'work.'+code,...(result===undefined?{}:{result})});
}
export function string(value:unknown,max=512):string {
  if(typeof value!=='string'||!value.trim()||value.length>max||/[\u0000-\u001f]/.test(value))
    fail('invalid','Expected a bounded non-empty single-line string.');
  return value;
}
export function identifier(value:unknown):string {
  const result=string(value,128);
  if(!/^[a-zA-Z0-9][a-zA-Z0-9_.-]*$/.test(result))fail('invalid','Malformed work/project/worker ID.');
  return result;
}
export function integer(value:unknown,min:number,max:number):number {
  if(typeof value!=='number'&&(typeof value!=='string'||!value.trim()))fail('invalid','Expected a number.');
  const n=Number(value);
  if(!Number.isSafeInteger(n)||n<min||n>max)fail('invalid',`Expected integer ${min}..${max}.`);
  return n;
}
export function object(value:unknown):Record<string,unknown> {
  if(!value||typeof value!=='object'||Array.isArray(value))fail('invalid','Expected a JSON object.');
  return value as Record<string,unknown>;
}
export function array(value:unknown,max:number):unknown[] {
  if(!Array.isArray(value)||value.length>max)fail('invalid',`Expected an array of at most ${max} entries.`);
  return value;
}
/** A caller label may have outcomes from several restored incarnations. Never choose one silently. */
export function archivedOutcomes(value:unknown):Record<string,unknown>[] {
  const record=object(value);
  if(record.kind!=='request-history-set')return [record];
  const records=array(record.histories,100_000_000).map(object);
  if(!records.length||records.some(row=>row.kind==='request-history-set'))fail('backup','Malformed historical request set.');
  return records;
}
export function sha(value:unknown):string {
  const result=string(value,64).toLowerCase();
  if(!/^[a-f0-9]{64}$/.test(result))fail('invalid','Expected a full SHA-256.');return result;
}
export function rva(value:unknown):number {
  if(typeof value==='string'&&!/^0x[0-9a-f]+$/i.test(value))fail('invalid','String RVAs require 0x-prefixed hexadecimal.');
  return integer(value,0,0xffffffff);
}
export type Stage='discovered'|'partial'|'reconstructed'|'corpus_match'|'reviewed'|'mismatch';
export interface WorkFunction {
  id:string; rva:number; name:string; risk:'normal'|'high'|'unknown'; resources:string[];
  stage:Stage; version:number; definition:Record<string,unknown>;
  definitionRevision?:number;definitionSha256?:string;packageDefinitionRevision?:number;
  invalidated?:{reason:string;at:number;request?:string};
  author?:string; source?:Attachment; contract?:Attachment; passport?:Record<string,unknown>;
  comparison?:Record<string,unknown>; review?:Record<string,unknown>;
  reviewRequired?:{reason:string;at:number;sourceSha256:string;contractSha256:string;request?:string};
  accepted1to1:false;
}
export interface Attachment {id:string;sha256:string;size:number;name:string}
export interface Project {
  id:string;target:string;binarySha256:string;name:string;revision:number;phase:'reverse-engineering';
  planningRevision?:number;epoch?:string;epochRequired?:boolean;
  inventory:{complete:false;reportedTotal:number|null;sources:Attachment[]};createdAt:number;
}
export interface Task {
  id:string;project:string;kind:'reconstruct'|'review';status:'queued'|'leased'|'submitted'|'cancelled';
  functions:string[];versions:Record<string,number>;resources:string[];
  worker?:string;fence:number;leaseUntil:number;createdAt:number;result?:unknown;
  epoch?:string;
}
export interface Snapshot {
  project:Project;counts:Record<Stage,number>;trackedFunctions:number;accepted1to1:0;
  functions:WorkFunction[];tasks:Task[];events:unknown[];generatedAt:number;
  functionLimit:number;limits:string[];
  graph:{nodes:Record<string,unknown>[];edges:Record<string,unknown>[];nodeCount:number;edgeCount:number;complete:false};
}
export function functionIdentity(binarySha:string,at:number):string {
  return `fn:${binarySha}:${at.toString(16).padStart(8,'0')}`;
}
export function definition(value:unknown,binarySha:string):WorkFunction {
  const entry=object(value),at=rva(entry.rva),risk=entry.risk??'unknown';
  if(!['normal','high','unknown'].includes(String(risk)))fail('invalid','Unknown risk classification.');
  const resources=array(entry.resources??[],64).map(x=>string(x,256));
  if(resources.some(x=>!/^[-a-zA-Z0-9_:.\/]+$/.test(x)))fail('invalid','Malformed ownership resource key.');
  return {id:functionIdentity(binarySha,at),rva:at,name:string(entry.name),risk:risk as WorkFunction['risk'],
    resources:[...new Set(resources)].sort(),stage:'discovered',version:1,
    definition:{...entry,rva:at},accepted1to1:false};
}
export const passportTextFields=['signature','abi','inputs','outputs','memoryEffects','errors','threading','nondeterminism','recheck'];
export const passportListFields=['unknowns','dependencies','observations','inferences','rejectedIdeas'];
/** Validates a passport and names the failing field path, e.g. functions[2].contract.inputs. */
export function passport(value:unknown,at='contract'):Record<string,unknown> {
  const result=object(value);
  const check=(field:string,expected:string,action:()=>unknown)=>{
    try{action();}catch{fail('invalid',`Passport field ${field} must be ${expected}.`,{field,expected,textFields:passportTextFields,listFields:passportListFields});}
  };
  for(const key of passportTextFields)check(`${at}.${key}`,'a non-empty single-line string of at most 8000 characters (not an array)',()=>string(result[key],8000));
  for(const key of passportListFields){
    check(`${at}.${key}`,'an array of at most 200 strings',()=>array(result[key],200));
    (result[key] as unknown[]).forEach((x,i)=>check(`${at}.${key}[${i}]`,'a non-empty single-line string of at most 4000 characters',()=>string(x,4000)));
  }
  return result;
}
/** Derived review status of the current package: none, approved, rejected or stale (review of an older
 * source, or a package retained under an older definition revision after `revise-definition`). */
export function reviewState(fn:{source?:{sha256:string};contract?:{sha256:string};review?:Record<string,unknown>;invalidated?:unknown;reviewRequired?:unknown;definitionRevision?:number;packageDefinitionRevision?:number}):'none'|'approved'|'rejected'|'stale' {
  if(!fn.review)return 'none';
  if(fn.reviewRequired||fn.invalidated)return 'stale';
  if(!fn.source||fn.review.sourceSha256!==fn.source.sha256)return 'stale';
  if(fn.review.contractSha256!==undefined&&fn.review.contractSha256!==fn.contract?.sha256)return 'stale';
  if(typeof fn.definitionRevision==='number'&&typeof fn.packageDefinitionRevision==='number'&&fn.packageDefinitionRevision<fn.definitionRevision)return 'stale';
  return fn.review.approved===true?'approved':'rejected';
}
/** Opaque convenience handle for one lease: task, worker, fence and epoch. Not a secret or authentication. */
export function leaseToken(task:Task):string {
  return 'wl1.'+Buffer.from(stable({t:task.id,w:task.worker,f:task.fence,e:task.epoch})).toString('base64url');
}
export function parseLease(value:unknown):{task:string;worker:string;fence:number;epoch?:string} {
  const text=string(value,1024);
  if(!text.startsWith('wl1.'))fail('invalid','Lease token must come from work claim or work next.');
  let raw:unknown;try{raw=JSON.parse(Buffer.from(text.slice(4),'base64url').toString('utf8'));}catch{fail('invalid','Malformed lease token.');}
  const r=object(raw);
  return {task:identifier(r.t),worker:identifier(r.w),fence:integer(r.f,1,Number.MAX_SAFE_INTEGER),...(r.e===undefined?{}:{epoch:identifier(r.e)})};
}
