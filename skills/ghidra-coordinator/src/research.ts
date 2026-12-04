// Research calls on a context's worker (#161). Argument validation and result shaping stay here; the working
// copy and Ghidra hold the state, so there are no request ids, journals or saved-state receipts.
import {textWindow} from './text-window.js';
import {functionResult,functionFailure} from './function-results.js';
import {inspectFunctions,type FunctionInspectionOptions} from './function-inspection.js';
import {inspectAnchors,type AnchorRequest} from './string-anchors.js';
import {inspectCodeReferences,type ReferenceRequest} from './code-references.js';
import {navigationResult} from './context-diagnostics.js';
import {fail,id,object,text,digest} from './model.js';
import type {Coordinator,Scope} from './core/coordinator.js';
import type {NativeWorker} from './native/contract.js';

/** What the inspection helpers need from a running worker. */
export interface ResearchBackend {
  call(scope:Scope,operation:string,parameters?:Record<string,unknown>):Promise<unknown>;
  observation?(scope:Scope):Promise<unknown>;
  inspectObservation?(scope:Scope):Promise<unknown>;
}
export function address(value: unknown): string {
  const input=text(value,128);
  const match=/^(?:([A-Za-z0-9_]+):)?(?:0x)?([a-fA-F0-9]+)$/.exec(input);
  if(!match)fail('invalid','Address must be hexadecimal with an optional address-space prefix.');
  return (match[1]?match[1]+':':'')+match[2]!.toLowerCase().replace(/^0+(?=.)/,'');
}
export const publicAddress=(value: unknown)=>{const normalized=address(value);return normalized.includes(':')?normalized:'0x'+normalized;};
export function scalarText(value: unknown): string|null {
  if(value===null||value==='')return null;
  if(typeof value!=='string'||value.length>16000||value.includes('\0'))fail('invalid','Comment must be a string of at most 16000 characters, or null.');
  return value;
}
export function commentKind(value: unknown) {
  const kind=text(value);
  if(!['eol','pre','post','plate','repeatable'].includes(kind))fail('invalid','Comment kind must be eol, pre, post, plate or repeatable.');
  return kind as 'eol'|'pre'|'post'|'plate'|'repeatable';
}
export function number(value: unknown, maximum: number, minimum=0): number {
  if(typeof value!=='number'&&(typeof value!=='string'||!/^\d+$/.test(value)))fail('invalid','Numeric argument must be an integer.');
  const result=typeof value==='number'?value:Number(value);
  if(!Number.isSafeInteger(result)||result<minimum||result>maximum)fail('invalid','Numeric argument is outside its declared range.');
  return result;
}
export function scope(options: Record<string,unknown>): Scope {return {session:id(options.session,'--session'),target:id(options.target,'--target')};}
function comments(value: unknown) {
  const result=object(value),observed: Record<string,string|null>={};
  for(const kind of ['eol','pre','post','plate','repeatable']) {
    if(!Object.hasOwn(result,kind))fail('partial','Comment result omitted a requested field.');
    observed[kind]=scalarText(result[kind]);
  }
  return observed;
}
function pageResult(value: unknown, key: string, limit: number, offset: number) {
  const result=object(value);
  if(!Array.isArray(result[key])||result[key].length>limit||!Number.isSafeInteger(result.total)||Number(result.total)<0||
    result.offset!==offset||result.limit!==limit||result.count!==undefined&&result.count!==result[key].length)
    fail('partial','Paged result has inconsistent items, counts or selectors.');
  return {result,items:result[key] as unknown[],total:Number(result.total)};
}
/** Bridge parameters that GhidraMCP expects as JSON text. */
function wire(operation:string,parameters:Record<string,unknown>) {
  if(Object.hasOwn(parameters,'program'))fail('invalid','Program routing is owned by the session and target selectors.');
  if(operation==='/set_variables'&&typeof parameters.variables!=='string')return {...parameters,variables:JSON.stringify(parameters.variables)};
  if(operation==='/create_function_signature'&&typeof parameters.parameters!=='string')return {...parameters,parameters:JSON.stringify(parameters.parameters)};
  return parameters;
}
const notAvailable=(what:string):never=>fail('notAvailable',what+' is not available in this build; returns in wave 2.');

/** Research surface of one profile: every call goes to the selected context's worker. */
export class Research {
  constructor(readonly core:Coordinator) {}
  private backend(worker:NativeWorker):Required<ResearchBackend> {
    return {call:(_s,operation,parameters={})=>worker.request('GET',operation,wire(operation,parameters)),
      observation:()=>worker.request('GET','/research_view',{}),inspectObservation:()=>worker.request('GET','/insight/research-view/v1',{})};
  }
  private using<T>(selected:Scope,action:(backend:Required<ResearchBackend>,worker:NativeWorker)=>Promise<T>):Promise<T> {
    return this.core.withWorker(selected,worker=>action(this.backend(worker),worker));
  }
  async read(selected:Scope,operation:string,parameters:Record<string,unknown>) {
    return this.using(selected,backend=>backend.call(selected,operation,parameters));
  }
  async scripts(selected:Scope,filter:string,limit:number,offset:number) {
    return this.read(selected,'/list_scripts',{filter,limit,offset});
  }
  async crossRead(_selected:Scope,_other:Scope,_operation:string,_parameters:Record<string,unknown>):Promise<unknown> {return notAvailable('Cross-target comparison');}
  async transfer(_selected:Scope,_source:Scope,_dryRun:boolean):Promise<unknown> {return notAvailable('Documentation transfer');}
  async strings(selected: Scope, contains: string, limit: number, offset: number) {
    const pattern=text(contains,4096).replace(/[.*+?^${}()|[\]\\]/g,'\\$&');
    const value=await this.read(selected,'/search_strings',{search_term:pattern,min_length:0,offset,limit});
    const page=pageResult(value,'matches',limit,offset);
    const items=page.items.map(item=>{const row=object(item);if(typeof row.value!=='string')fail('malformed','String result lacks decoded text.');
      return {address:publicAddress(row.address),text:row.value};});
    return {...selected,items,offset,limit,total:page.total,truncated:object(value).truncated===true||offset+items.length<page.total,
      ...(object(value).scan?{scan:object(value).scan,totalKnown:object(value).total_known!==false}:{})};
  }
  async function(selected: Scope, at: string, decompile=false,page?:{limit:number;offset:number}) {
    return this.using(selected,async backend=>{
      const value=await backend.call(selected,'/get_functions',{functions:at,fields:decompile?'entry_point,signature,decompiled_code':'entry_point,signature',include_call_context:false});
      const result=functionResult(value,at);
      if(typeof result.signature!=='string')functionFailure(at,'missing_signature');
      if(decompile&&typeof result.decompiled_code!=='string')functionFailure(at,'missing_decompiler_text');
      const listing=object(await backend.call(selected,'/get_comment',{address:result.entry_point}));
      const window=decompile?textWindow(String(result.decompiled_code),page?.limit??16000,page?.offset??0,Boolean(object(result.truncation??{}).decompiled_code)):undefined;
      const {content,...paging}=window??{content:undefined};
      return {...selected,address:publicAddress(result.entry_point),name:result.name,signature:result.signature,comments:comments(listing),...(window?{code:content,...paging}:{})};
    });
  }
  private view(selected:Scope,observation:unknown){return digest({...selected,observation});}
  async inspectFunctions(selected:Scope,parameters:Record<string,unknown>,options:FunctionInspectionOptions){
    return this.using(selected,async backend=>{
      const observation=await backend.inspectObservation(selected);
      return inspectFunctions(backend,selected,parameters,options,{identity:this.view(selected,observation)},observation,()=>backend.inspectObservation(selected));
    });
  }
  async stringAnchors(selected:Scope,request:AnchorRequest){
    return this.using(selected,async backend=>{
      const observation=await backend.inspectObservation(selected);
      return inspectAnchors(backend,selected,request,this.view(selected,observation),observation,()=>backend.inspectObservation(selected));
    });
  }
  async codeReferences(selected:Scope,request:ReferenceRequest){
    return this.using(selected,async backend=>{
      const observation=await backend.observation(selected);
      return inspectCodeReferences(backend,selected,request,this.view(selected,observation),observation);
    });
  }
  async navigation(selected:Scope,maximum:number){
    const value=navigationResult(await this.read(selected,'/navigation_diagnostic',{max_scan:maximum}),maximum);
    return {...selected,value};
  }
  async xrefs(selected: Scope, at: string, limit: number, offset: number) {
    return this.using(selected,async backend=>{
      const page=pageResult(await backend.call(selected,'/get_xrefs_to',{address:at,limit,offset}),'references',limit,offset);
      const items=[];
      for(const item of page.items) {
        const row=object(item);
        if(typeof row.type!=='string'||!row.type)fail('partial','Reference result lacks its kind.');
        // Ghidra's external-entry reference is metadata, not a navigable address.
        if(row.from_address==='Entry Point'&&row.type==='EXTERNAL') {
          items.push({from:null,to:publicAddress(at),kind:row.type,source:'entry-point'});continue;
        }
        const from=address(row.from_address);
        let containing;
        if(row.from_function!==undefined) {
          const found=functionResult(await backend.call(selected,'/get_functions',{functions:from,fields:'entry_point',include_call_context:false}),from);
          if(found.name!==row.from_function)fail('binding','Reference function changed during ordered inspection.');
          containing={address:publicAddress(found.entry_point),name:found.name};
        }
        items.push({from:publicAddress(from),to:publicAddress(at),kind:row.type,...(containing?{function:containing}:{})});
      }
      return {...selected,items,offset,limit,total:page.total,truncated:offset+items.length<page.total};
    });
  }
  async comment(selected: Scope, at: string, kind?: ReturnType<typeof commentKind>) {
    const result=object(await this.read(selected,'/get_comment',{address:at}));
    if(address(result.address)!==address(at))fail('partial','Comment response changed its address selector.');
    const values=comments(result);
    return {...selected,address:publicAddress(at),...(kind?{kind,text:values[kind]}:{comments:values})};
  }
  /** Renames a function or sets a comment, reads it back and saves the working copy. */
  async edit(selected: Scope, at: string, field: 'function.name'|`comment.${ReturnType<typeof commentKind>}`, value: string|null) {
    at=address(at);
    return this.using(selected,async(backend,worker)=>{
      const read=async()=>field==='function.name'?
        String(functionResult(await backend.call(selected,'/get_functions',{functions:at,fields:'entry_point',include_call_context:false}),at).name):
        comments(await backend.call(selected,'/get_comment',{address:at}))[field.slice(8)]!;
      const changed=object(await worker.request('POST',field==='function.name'?'/rename_function':'/set_comment',
        field==='function.name'?{old_name:at,new_name:value,strict_mode:'off'}:{address:at,type:field.slice(8),comment:value??''}));
      if(changed.status!=='success'&&changed.success!==true)fail('partial','Editing operation was not acknowledged.');
      if(await read()!==value)fail('partial','Editing readback does not match the requested value.');
      await worker.save();
      return {...selected,address:publicAddress(at),field,value,state:'applied',sharedState:'pending'};
    });
  }
  /** Runs one program change on the worker, checks its acknowledgement and saves the working copy. */
  async mutate(selected:Scope,operation:string,parameters:Record<string,unknown>,verify:(backend:ResearchBackend,result:Record<string,unknown>)=>Promise<unknown>=async(_b,r)=>r) {
    return this.using(selected,async(backend,worker)=>{
      const raw=await worker.request('POST',operation,wire(operation,parameters));
      const response=raw&&typeof raw==='object'&&!Array.isArray(raw)?object(raw):{output:raw};
      if(['rejected','partial','failed','error'].includes(String(response.status))||response.success===false)
        fail(operation.startsWith('/sdk/')?'rejected':'partial','Program operation reported a rejected or incomplete effect.',{...selected,response});
      const value=await verify(backend,response);
      await worker.save();
      return {...selected,state:'applied',sharedState:'pending',value};
    });
  }
}
