import {command,Permission,type CommandContext} from '@eyeauras/cli-factory';
import {scope,number,address,type Research,type ResearchBackend} from './research.js';
import type {Scope} from './core/coordinator.js';
import {fail,object,stable} from './model.js';
import {parseDomainJson} from './json.js';
import {selectedOptions} from './arguments.js';

export const referenceAlgorithm='x86-64-code-reference-candidates-v1';
export const referenceForms=['call-rel32','lea-rip','mov-rip','call-rip-slot'] as const;
type Form=typeof referenceForms[number];
export interface ReferenceQuery {targets:string[];forms:Form[];start:string;end:string}
export interface ReferenceBudgets {max_bytes:number;max_candidates:number;timeout_seconds:number;limit:number}
export interface ReferenceRequest {query:ReferenceQuery;from:string;budgets:ReferenceBudgets;expectedView?:string}
const defaults:ReferenceBudgets={max_bytes:4194304,max_candidates:200000,timeout_seconds:5,limit:100};
const hex=(v:unknown)=>{const s=address(v);if(!/^[a-f0-9]{1,16}$/.test(s))fail('invalid','Code-reference V1 requires default-space unsigned 64-bit addresses.');return s;};
const big=(s:string)=>BigInt('0x'+s);
function query(v:unknown):ReferenceQuery {
 const q=object(v);
 if(!Array.isArray(q.targets)||q.targets.length<1||q.targets.length>64||!Array.isArray(q.forms)||!q.forms.length||q.forms.length>4)fail('invalid','Select 1–64 targets and 1–4 reference forms.');
 const targets=q.targets.map(hex).sort((a,b)=>big(a)<big(b)?-1:big(a)>big(b)?1:0),forms=referenceForms.filter(f=>(q.forms as unknown[]).includes(f));
 if(new Set(targets).size!==targets.length||forms.length!==q.forms.length)fail('invalid','Targets/forms must be distinct supported values.');
 const start=hex(q.start),end=hex(q.end);if(big(start)>big(end))fail('invalid','scan-through must not precede scan-from.');
 return {targets,forms,start,end};
}
function budgets(v:Record<string,unknown>,base=defaults):ReferenceBudgets{return {max_bytes:number(v.maxBytes??base.max_bytes,16777216,15),max_candidates:number(v.maxCandidates??base.max_candidates,1000000,1),timeout_seconds:number(v.timeoutSeconds??base.timeout_seconds,30,1),limit:number(v.limit??base.limit,1000,1)};}
export function referenceRequest(o:Record<string,unknown>,who:Scope):ReferenceRequest {
 if(o.cursor!==undefined){
  if(['to','forms','scanFrom','scanThrough'].some(k=>o[k]!==undefined))fail('invalid','Cursor continuation cannot change targets, forms or scan bounds.');
  if(typeof o.cursor!=='string'||o.cursor.length>16384||!/^cr1\.[A-Za-z0-9_-]+$/.test(o.cursor))fail('invalid','Malformed code-reference cursor.');
  let c:Record<string,unknown>;try{const encoded=o.cursor.slice(4),bytes=Buffer.from(encoded,'base64url');if(bytes.toString('base64url')!==encoded)throw Error();c=object(parseDomainJson(bytes.toString('utf8')));}catch{fail('invalid','Malformed code-reference cursor.');}
  if(c.version!==1||c.algorithm!==referenceAlgorithm||stable(c.scope)!==stable(who)||typeof c.view!=='string'||!/^[a-f0-9]{64}$/.test(c.view))fail('invalid','Cursor version, scope or view is incompatible.');
  const q=query(c.query),from=hex(c.next),b=object(c.budgets);
  if(big(from)<big(q.start)||big(from)>big(q.end))fail('invalid','Cursor frontier is outside its range.');
  if(['max_bytes','max_candidates','timeout_seconds','limit'].some(k=>!Number.isSafeInteger(b[k])))fail('invalid','Malformed cursor budgets.');
  const inherited=budgets({maxBytes:b.max_bytes,maxCandidates:b.max_candidates,timeoutSeconds:b.timeout_seconds,limit:b.limit});
  return {query:q,from,budgets:budgets(o,inherited),expectedView:c.view};
 }
 if(typeof o.to!=='string'||typeof o.scanFrom!=='string'||typeof o.scanThrough!=='string')fail('invalid','Supply --to, --scan-from and --scan-through, or --cursor.');
 const q=query({targets:o.to.split(',').map(x=>x.trim()),forms:o.forms===undefined?[...referenceForms]:String(o.forms).split(',').map(x=>x.trim()),start:o.scanFrom,end:o.scanThrough});
 return {query:q,from:q.start,budgets:budgets(o)};
}

/** Ghidra's code-reference scan result: shape and the response bound only. */
export function referenceResult(raw:unknown){
 const v=object(raw),s=object(v.scan);
 if(!Array.isArray(v.matches)||typeof s.complete!=='boolean')fail('partial','Malformed code-reference result.');
 if(Buffer.byteLength(JSON.stringify(v))>1048576)fail('limit','Code-reference response exceeds one MiB.');return v;
}
export async function inspectCodeReferences(backend:ResearchBackend,who:Scope,r:ReferenceRequest,view:string){
 if(r.expectedView!==undefined&&r.expectedView!==view)fail('binding','Code-reference continuation view changed.',{reason:'changed_view'});
 const q=r.query,result=await backend.call(who,'/code_references',{targets:q.targets,forms:q.forms,scan_from:r.from,scan_through:q.end,...r.budgets});
 const value=referenceResult(result),s=object(value.scan);
 const cursor=s.complete?null:'cr1.'+Buffer.from(stable({version:1,algorithm:referenceAlgorithm,scope:who,query:q,next:hex(s.next_start),view,budgets:r.budgets})).toString('base64url');
 return {...who,value:{...value,view:{identity:view},cursor}};
}
export function codeReferenceCommands(research:(c:CommandContext)=>Research){return [command('analysis','Static analysis',[command('code-references','Find bounded x86-64 byte reference candidates without changing Listing or xrefs',({options:o},c)=>{const who=scope(o);return research(c).codeReferences(who,referenceRequest(o,who));},{permission:Permission.ReadOnly,options:[...selectedOptions,
 {flags:'--to <addresses>',description:'1–64 distinct exact default-space targets, comma separated'},
 {flags:'--forms <forms>',description:'call-rel32,lea-rip,mov-rip,call-rip-slot; defaults to all four'},
 {flags:'--scan-from <address>',description:'First candidate start (initial request)'},{flags:'--scan-through <address>',description:'Inclusive final byte; matches must fit completely'},
 {flags:'--cursor <token>',description:'Stateless continuation; excludes targets/forms/range selectors'},
 {flags:'--max-bytes <count>',description:'15–16777216 bytes read including lookahead; default 4194304'},
 {flags:'--max-candidates <count>',description:'1–1000000 prefiltered starts including rejected candidates; default 200000'},
 {flags:'--timeout-seconds <count>',description:'1–30 second cooperative native scan deadline; default 5'},
 {flags:'--limit <count>',description:'1–1000 matches per call; default 100'}]})])];}
