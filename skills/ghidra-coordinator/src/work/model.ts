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
  id:string;project:string;kind:TaskKind;status:'queued'|'leased'|'submitted'|'cancelled';
  functions:string[];versions:Record<string,number>;resources:string[];
  worker?:string;fence:number;leaseUntil:number;createdAt:number;result?:unknown;
  epoch?:string;
  /** Traversal parameters of a discover task; its functions are the roots. */
  discover?:DiscoverScope;
}
export type TaskKind='reconstruct'|'review'|'discover';
export const taskKinds:readonly TaskKind[]=['reconstruct','review','discover'];
export interface DiscoverScope {strategy:'breadth'|'depth';direction:'callees'|'callers'|'both';maxDepth:number;maxFunctions:number}
export const discoverLimits={maxDepth:16,maxFunctions:500,edges:10000,frontier:5000,recommended:50,reportBytes:2*1024*1024};
/** Traversal parameters; defaults are breadth-first callees, depth 2, at most 50 functions. Roots are at depth 0. */
export function discoverScope(value:Record<string,unknown>):DiscoverScope {
  const strategy=value.strategy??'breadth',direction=value.direction??'callees';
  if(strategy!=='breadth'&&strategy!=='depth')fail('invalid','Discovery strategy is breadth or depth.');
  if(direction!=='callees'&&direction!=='callers'&&direction!=='both')fail('invalid','Discovery direction is callees, callers or both.');
  return {strategy,direction,maxDepth:integer(value.maxDepth??2,0,discoverLimits.maxDepth),maxFunctions:integer(value.maxFunctions??50,1,discoverLimits.maxFunctions)};
}
const functionPattern=/^fn:([a-f0-9]{64}):([0-9a-f]{8})$/;
/** A full module hash plus RVA, in the form work import gives it; the module must be the project's. */
function discoveredFunction(value:unknown,binarySha:string,field:string):string {
  const id=string(value,256),match=functionPattern.exec(id);
  if(!match)fail('invalid',`${field} must be fn:<full module sha256>:<8-digit rva>.`,{field});
  if(match[1]!==binarySha)fail('binding',`${field} names another module; record calls into other modules as external frontier.`,{field});
  return id;
}
/**
 * Validates a discovery report against its task. The traversal itself happened outside Work (Ghidra xrefs or a
 * pinned graph inventory): this checks shape, identity and bounds, not that the graph is complete. Every visited
 * function appears once, roots and only roots sit at depth 0, and each function states where its xrefs came from
 * and whether that observation was complete, so an empty xref list is never read as proof of no calls.
 */
export function discoveryReport(value:unknown,expected:{task:string;binarySha256:string;roots:string[];scope:DiscoverScope}) {
  const report=object(value);
  if(report.schema!==1||report.kind!=='discovery-report')fail('invalid','Discovery report needs schema 1 and kind discovery-report.');
  if(report.task!==expected.task)fail('binding','Discovery report names another task.');
  if(sha(report.binarySha256)!==expected.binarySha256)fail('binding','Discovery report names another module.');
  const model=object(report.model);string(model.source,128);string(model.revision,128);
  const visited=array(report.visited,expected.scope.maxFunctions).map((row,i)=>{
    const entry=object(row),field=`visited[${i}]`,id=discoveredFunction(entry.function,expected.binarySha256,field+'.function');
    const depth=integer(entry.depth,0,expected.scope.maxDepth),xrefs=object(entry.xrefs);string(xrefs.source,256);
    if(typeof xrefs.complete!=='boolean')fail('invalid',`${field}.xrefs.complete must be a JSON boolean.`,{field:field+'.xrefs.complete'});
    if(entry.name!==undefined)string(entry.name,512);
    return {id,depth};
  });
  const seen=new Set(visited.map(v=>v.id));
  if(seen.size!==visited.length)fail('invalid','Each function is visited once; deduplicate by module hash and RVA.');
  for(const root of expected.roots)if(visited.find(v=>v.id===root)?.depth!==0)fail('scope','Every root is visited at depth 0.',{root});
  if(visited.some(v=>v.depth===0&&!expected.roots.includes(v.id)))fail('scope','Only the assigned roots sit at depth 0.');
  const edgeKeys=new Set<string>();
  const edges=array(report.edges,discoverLimits.edges).map((row,i)=>{
    const edge=object(row),field=`edges[${i}]`,source=discoveredFunction(edge.source,expected.binarySha256,field+'.source');
    const target=discoveredFunction(edge.target,expected.binarySha256,field+'.target');
    if(edge.kind!=='direct'&&edge.kind!=='indirect')fail('invalid',`${field}.kind is direct or indirect.`);
    string(edge.evidence,4000);
    if(!seen.has(source)&&!seen.has(target))fail('scope',`${field} touches no visited function.`);
    const key=source+'>'+target+'>'+edge.kind;if(edgeKeys.has(key))fail('invalid',`${field} repeats an edge.`);edgeKeys.add(key);
    return edge;
  });
  const reasons=['depth-limit','function-limit','unresolved-indirect','external'];
  const frontier=array(report.frontier,discoverLimits.frontier).map((row,i)=>{
    const entry=object(row),field=`frontier[${i}]`;
    if(typeof entry.reason!=='string'||!reasons.includes(entry.reason))fail('invalid',`${field}.reason is one of ${reasons.join(', ')}.`);
    const from=discoveredFunction(entry.from,expected.binarySha256,field+'.from');
    if(!seen.has(from))fail('scope',`${field}.from must be a visited function.`);
    if(entry.reason==='depth-limit'||entry.reason==='function-limit')discoveredFunction(entry.function,expected.binarySha256,field+'.function');
    else if(entry.reason==='external')string(entry.function,512);
    else if(entry.function!==undefined)string(entry.function,512);
    string(entry.evidence,4000);return entry;
  });
  // Every non-root visit is reached by a reported edge from the level above, in the assigned direction. Breadth-first
  // depths are also the shortest such distance from the roots; a depth-first walk may reach a function by a longer path.
  const depth=new Map(visited.map(v=>[v.id,v.depth])),next=new Map<string,string[]>();
  const step=(from:string,to:string)=>{if(!next.has(from))next.set(from,[]);next.get(from)!.push(to);};
  for(const edge of edges){const source=String(edge.source),target=String(edge.target);
    if(expected.scope.direction!=='callers')step(source,target);if(expected.scope.direction!=='callees')step(target,source);}
  for(const v of visited)if(v.depth>0&&!visited.some(u=>u.depth===v.depth-1&&next.get(u.id)?.includes(v.id)))
    fail('scope',`Visited ${v.id} at depth ${v.depth} is not reached by an edge from depth ${v.depth-1} in direction ${expected.scope.direction}.`,{function:v.id});
  if(expected.scope.strategy==='breadth'){
    const distance=new Map(expected.roots.map(root=>[root,0])),queue=[...expected.roots];
    // Over every reported edge, also through functions the report did not visit: their edges still shorten the path.
    for(let i=0;i<queue.length;i++)for(const to of next.get(queue[i]!)??[])if(!distance.has(to)){distance.set(to,distance.get(queue[i]!)!+1);queue.push(to);}
    for(const v of visited)if(distance.get(v.id)!==v.depth)
      fail('scope',`Breadth-first depth of ${v.id} is ${distance.get(v.id)} by the reported edges, not ${v.depth}.`,{function:v.id});
  }
  for(const [i,entry] of frontier.entries()){
    const field=`frontier[${i}]`;
    if(entry.reason==='depth-limit'&&depth.get(String(entry.from))!==expected.scope.maxDepth)fail('scope',`${field}: a depth limit is reached only from depth ${expected.scope.maxDepth}.`);
    if(entry.reason==='function-limit'&&visited.length!==expected.scope.maxFunctions)fail('scope',`${field}: a function limit is reached only with ${expected.scope.maxFunctions} visited functions.`);
  }
  string(report.summary,8000);
  const recommended=array(report.recommended??[],discoverLimits.recommended).map((x,i)=>discoveredFunction(x,expected.binarySha256,`recommended[${i}]`));
  return {model:{source:String(model.source),revision:String(model.revision)},visited:visited.length,edges:edges.length,frontier:frontier.length,
    maxDepthReached:Math.max(...visited.map(v=>v.depth)),recommended};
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
