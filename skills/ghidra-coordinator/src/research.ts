// Research calls on a context's worker (#161). Argument validation and result shaping stay here; the working
// copy and Ghidra hold the state, so there are no request ids, journals or saved-state receipts.
import {textWindow} from './text-window.js';
import {functionResult,functionFailure} from './function-results.js';
import {inspectFunctions,type FunctionInspectionOptions} from './function-inspection.js';
import {inspectAnchors,type AnchorRequest} from './string-anchors.js';
import {inspectCodeReferences,type ReferenceRequest} from './code-references.js';
import {fail,id,object,text,digest} from './model.js';
import {nativeQueries} from './query-policy.js';
import {sdkWrites} from './sdk-contracts.js';
import {scriptInventory,scriptPath} from './scripts.js';
import {logicalPrograms,transferResult} from './cross-results.js';
import type {Coordinator,Scope} from './core/coordinator.js';
import type {AnalyzeRequest,NativeGhidra,NativeWorker} from './native/contract.js';
import {sparseListing} from './listing-coverage.js';
import {randomUUID} from 'node:crypto';
import {rm} from 'node:fs/promises';
import {helperEntry} from './native/worker.js';
import {join} from 'node:path';

/** What the inspection helpers need from a running worker. */
export interface ResearchBackend {
  call(scope:Scope,operation:string,parameters?:Record<string,unknown>):Promise<unknown>;
  /** Modification/language/compiler of the open program (precompiled bridge read): the view a cursor or --expect-view names. */
  observation?(scope:Scope):Promise<unknown>;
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
export function scope(options: Record<string,unknown>): Scope {
  return {session:id(options.session,'--session'),target:id(options.target,'--target'),...(typeof options.project==='string'&&options.project?{project:options.project}:{})};
}
function comments(value: unknown) {
  const result=object(value),observed: Record<string,string|null>={};
  for(const kind of ['eol','pre','post','plate','repeatable'])observed[kind]=typeof result[kind]==='string'&&result[kind]?result[kind] as string:null;
  return observed;
}
function pageResult(value: unknown, key: string) {
  const result=object(value);
  return {result,items:result[key] as unknown[],total:Number(result.total)};
}
/** Bridge parameters that GhidraMCP expects as JSON text. */
function wire(operation:string,parameters:Record<string,unknown>) {
  if(operation==='/set_variables'&&typeof parameters.variables!=='string')return {...parameters,variables:JSON.stringify(parameters.variables)};
  if(operation==='/create_function_signature'&&typeof parameters.parameters!=='string')return {...parameters,parameters:JSON.stringify(parameters.parameters)};
  return parameters;
}
/**
 * Runs a helper of this package (references/native/<base>.java, compiled once per runtime and on the worker classpath)
 * through the worker's fixed entry script, so no source is compiled per call.
 */
export async function helperScript(worker:NativeWorker,base:string,args?:string):Promise<Record<string,unknown>> {
  const raw=await worker.request('POST','/run_ghidra_script',{...(worker.program?{program:worker.program}:{}),script_name:helperEntry,args:args===undefined?base:base+' '+args});
  return raw&&typeof raw==='object'&&!Array.isArray(raw)?raw as Record<string,unknown>:{console_output:String(raw)};
}
/** One facade-owned native query (`INSIGHT_QUERY:<json>`) run by its helper inside the worker. */
export async function nativeQuery(worker:NativeWorker,operation:string,parameters:Record<string,unknown>,write=false) {
  const base=operation==='/code_references'?'InsightCodeReferences':operation.startsWith('/sdk/')?'InsightSdkScript':operation.startsWith('/emulate_')?'InsightEmulation':'InsightResearchQueries';
  const response=await helperScript(worker,base,Buffer.from(JSON.stringify({operation,parameters,...(write?{write:true}:{})}),'utf8').toString('base64'));
  if(response.success!==true||typeof response.console_output!=='string')fail('partial','Native research helper did not complete'+(typeof response.error==='string'?': '+response.error:'.'));
  const result=markedLine(response,'INSIGHT_QUERY:');
  if(result.error){const error=object(result.error),code=String(error.code);fail(['invalid','unsupported','limit',...(operation.startsWith('/sdk/')?['rejected']:[])].includes(code)?code:'partial',
    typeof error.message==='string'?error.message:'Native research failed.');}
  return result.value;
}
/** The `<marker><json>` line a helper script prints. */
export function markedLine(response:Record<string,unknown>,marker:string):Record<string,unknown> {
  const output=typeof response.console_output==='string'?response.console_output:'',at=output.indexOf(marker);
  if(response.success!==true||at<0)fail('partial','Native helper '+marker.replace(/[: ]+$/,'')+' did not complete'+(typeof response.error==='string'?': '+response.error:'.'));
  const end=output.indexOf('\n',at);
  return object(JSON.parse(output.slice(at+marker.length,end<0?undefined:end)));
}
/** Workers whose managed analyzer options are registered, with the `reopened` of then: the options belong to the open program. */
const analyzerOptionsRegistered=new WeakMap<NativeWorker,number>();
/** Imports a GZF as a temporary program next to the worker's own, runs `action` with its project path and removes it. */
export async function withPeer<T>(worker:NativeWorker,gzf:string,action:(peer:string)=>Promise<T>):Promise<T> {
  const name='__insight_peer_'+randomUUID().replaceAll('-',''),path='/'+name;
  const imported=object(await worker.request('POST','/import_program',{gzf_path:gzf,target_folder:'/',target_name:name,overwrite:false}));
  if(imported.success!==true&&imported.status!=='success')fail('partial','Ghidra did not import the comparison program'+(typeof imported.error==='string'?': '+imported.error:'.'));
  try{await worker.request('POST','/open_program',{path});return await action(path);}
  finally{
    await worker.request('POST','/close_program',{name:path,save:false}).catch(()=>{});
    await worker.request('POST','/delete_file',{filePath:path}).catch(()=>{});
  }
}

/** Research surface of one profile: every call goes to the selected context's worker. */
export class Research {
  constructor(readonly core:Coordinator) {}
  private backend(selected:Scope,worker:NativeWorker):Required<ResearchBackend> {
    return {call:(_s,operation,parameters={})=>this.route(selected,worker,'GET',operation,parameters),
      // A program opened again counts its modifications anew.
      observation:async()=>({...object(await this.route(selected,worker,'GET','/insight/research-view/v1',{})),...(worker.reopened?{reopened:worker.reopened}:{})})};
  }
  /** Sends one operation to the worker; facade-owned operations run their fixed helpers there. */
  private async route(selected:Scope,worker:NativeWorker,method:'GET'|'POST',operation:string,parameters:Record<string,unknown>):Promise<unknown> {
    parameters=wire(operation,parameters);
    // The precompiled /insight/ bridge reads serve an explicitly named open program.
    if(operation.startsWith('/insight/'))return worker.request(method,operation,{...parameters,program:worker.program??'/'+selected.target+'.bin'});
    if(operation.startsWith('/sdk/'))return nativeQuery(worker,operation,parameters,sdkWrites.has(operation));
    if(nativeQueries.has(operation))return nativeQuery(worker,operation,parameters);
    if(operation==='/set_function_prototype'&&parameters.calling_convention==='default'){
      // The bridge accepts only the compiler spec's convention names; Ghidra resolves 'default' to one.
      const validation=object(await nativeQuery(worker,'/validate_function_prototype',{function:parameters.function_address,prototype:parameters.prototype,calling_convention:'default'}));
      if(validation.valid!==true)fail('invalid','Prototype or default convention could not be resolved by Ghidra.');
      parameters={...parameters,calling_convention:object(validation.signature).calling_convention};
    }
    if(operation==='/apply_function_documentation')
      return helperScript(worker,'InsightApplyDocumentation',Buffer.from(JSON.stringify(parameters.json_body),'utf8').toString('base64'));
    if(operation==='/configure_analyzer'&&analyzerOptionsRegistered.get(worker)!==(worker.reopened??0)&&((await this.native()).extensionRoots?.length??0)>0){
      // A packed program need not persist analyzer option registrations of managed extensions; register them once per opened program.
      const initialized=await helperScript(worker,'InsightAnalyzerOptions');
      if(initialized.success!==true||!String(initialized.console_output??'').includes('INSIGHT_ANALYZER_OPTIONS_READY'))fail('partial','Installed analyzer option registration could not be established.');
      analyzerOptionsRegistered.set(worker,worker.reopened??0);
    }
    // An agent's scripts run in the worker (#213): the bridge stops them after at most 30 minutes, the worker after
    // --timeout-minutes (60 by default). This package's own helpers keep the bridge (helperScript).
    if(operation==='/run_ghidra_script'||operation==='/run_script_inline'){
      if(!worker.script)fail('unsupported','This native layer cannot run scripts in the worker.');
      const args=typeof parameters.args==='string'?parameters.args:'',timeoutMinutes=number(parameters.timeout_minutes??60,10080,1);
      if(operation==='/run_script_inline')return worker.script({code:text(parameters.code,1048576),args,timeoutMinutes});
      const native=await this.native(),script=String(parameters.script_name);
      if(!native.ghidraHome)fail('configuration','The native layer does not expose its installation.');
      const path=await scriptPath(native.ghidraHome,await this.core.copyRoot(selected),script,[...native.extensionRoots??[]]);
      return {...await worker.script({path,args,timeoutMinutes}),script_name:script};
    }
    if(operation==='/clone_data_type')
      return helperScript(worker,'InsightCopyType',[parameters.source_type,parameters.new_name].map(value=>Buffer.from(text(value,512),'utf8').toString('base64')).join(' '));
    return worker.request(method,operation,parameters);
  }
  private using<T>(selected:Scope,action:(backend:Required<ResearchBackend>,worker:NativeWorker)=>Promise<T>):Promise<T> {
    return this.core.withWorker(selected,worker=>action(this.backend(selected,worker),worker));
  }
  private async native():Promise<NativeGhidra>{return this.core.nativeLayer();}
  async read(selected:Scope,operation:string,parameters:Record<string,unknown>) {
    return this.using(selected,backend=>backend.call(selected,operation,parameters));
  }
  /** The EXTERNAL address of an imported function, by its exact name (#203): `xrefs to --import`. */
  async importAddress(selected:Scope,name:string) {
    for(let offset=0;;offset+=1000){
      const page=object(await this.read(selected,'/list_program_items',{kind:'imports',offset,limit:1000})),items=Array.isArray(page.items)?page.items.map(object):[];
      const found=items.find(item=>item.name===name);
      if(found)return String(found.address);
      if(items.length<1000)fail('notFound',`No import named ${name}; listing list-program-items --kind imports lists them.`);
    }
  }
  /** Installation, managed extension and context scripts (`ghidra_scripts` in the working copy). */
  async scripts(selected:Scope,filter:string,limit:number,offset:number) {
    await this.core.use(selected);
    const native=await this.native();if(!native.ghidraHome)fail('configuration','The native layer does not expose its installation.');
    return scriptInventory(native.ghidraHome,await this.core.copyRoot(selected),filter,limit,offset,[...native.extensionRoots??[]]);
  }
  /** A GZF of another context imported next to the selected program for one comparison. */
  private async peer<T>(selected:Scope,other:Scope,action:(worker:NativeWorker,peer:string)=>Promise<T>):Promise<T> {
    if(other.session===selected.session&&other.target===selected.target)fail('invalid','Select two different contexts, or omit --other-target to compare with the base version.');
    await this.core.use(selected);
    const directory=await this.core.copyScratch(selected),gzf=join(directory,'peer.gzf');
    try{
      await this.core.exportProgram(other,gzf);
      return await this.core.withWorker(selected,worker=>withPeer(worker,gzf,peer=>action(worker,peer)));
    }finally{await rm(directory,{recursive:true,force:true}).catch(()=>{});}
  }
  /** Only categories that changed (or could not be compared in full); agents read the empty ones as noise. */
  private changes(value:unknown){
    const changes=object(value),empty=(v:unknown)=>!Array.isArray(v)||v.length===0;
    return {...changes,categories:Array.isArray(changes.categories)?changes.categories.filter(c=>{const v=object(c);return v.complete!==true||!empty(v.ranges)||!empty(v.changes);}):changes.categories};
  }
  /** Read-only comparison of two contexts, or of a context with its base version (`/sdk/changes` only). */
  async crossRead(selected:Scope,other:Scope|'base',operation:string,parameters:Record<string,unknown>):Promise<unknown> {
    if(other==='base'){
      if(operation!=='/sdk/changes')fail('invalid','Only changes compare can use the base version.');
      // An unchanged copy equals its base version. Otherwise the worker opens the base version from the repository and
      // diffs only what Ghidra's change set of this checkout names; `before` values are placed in history by base_version.
      const checkout=await this.core.compareCheckout(selected,(worker,version)=>nativeQuery(worker,operation,{...parameters,base_version:version}));
      return {base_version:checkout.version,modified:checkout.modified,
        scope:{addresses:'Ghidra checkout change set',categories:parameters.categories??['bytes','code_units','comments','symbols','functions','references','context','properties']},
        ...(checkout.modified?this.changes(checkout.value):{categories:[],complete:true,read_only:true})};
    }
    return this.peer(selected,other,async(worker,peer)=>{
      if(operation==='/sdk/changes')return this.changes(await nativeQuery(worker,operation,{...parameters,peer_program:peer}));
      const program=worker.program??'/'+selected.target+'.bin';
      let routing:Record<string,string>;
      if(operation==='/diff_functions')routing={program_a:program,program_b:peer};
      else if(operation==='/compare_programs_documentation')routing={program};
      else if(['/bulk_fuzzy_match','/find_similar_functions_fuzzy'].includes(operation))routing={source_program:program,target_program:peer};
      else fail('invalid','Unsupported cross-target comparison.');
      const value=object(await worker.request('GET',operation,{...parameters,...routing}));
      if(operation==='/compare_programs_documentation'&&Array.isArray(value.programs)){
        value.programs=value.programs.map(raw=>{const row=object(raw),who=row.path===program?selected:other;
          const {name:_n,path:_p,is_current:_c,...counts}=row;return {...who,...counts};});
      }
      return logicalPrograms(value,new Map([[program,selected],['program',selected],[peer,other],[peer.slice(1),other]]));
    });
  }
  /** Copies documentation from another context into this working copy (Ghidra's merge_program_documentation). */
  async transfer(selected:Scope,source:Scope,dryRun:boolean):Promise<unknown> {
    const value=await this.peer(selected,source,async(worker,peer)=>{
      const result=transferResult(await worker.request('POST','/merge_program_documentation',{source:peer,target:worker.program??'/'+selected.target+'.bin',dry_run:dryRun}),dryRun);
      return result;
    });
    return {...selected,source,state:dryRun?'preview':'applied',value};
  }
  async strings(selected: Scope, contains: string, limit: number, offset: number) {
    const pattern=text(contains,4096).replace(/[.*+?^${}()|[\]\\]/g,'\\$&');
    const value=await this.read(selected,'/search_strings',{search_term:pattern,min_length:0,offset,limit});
    const page=pageResult(value,'matches');
    const items=page.items.map(item=>{const row=object(item);return {address:publicAddress(row.address),text:row.value};});
    return {...selected,items,offset,limit,total:page.total,truncated:object(value).truncated===true||offset+items.length<page.total,
      ...(object(value).scan?{scan:object(value).scan,totalKnown:object(value).total_known!==false}:{}),
      // Without analysis few strings are defined (#213): the scan says listing-sparse and names the next step.
      ...(typeof object(value).next==='string'?{next:object(value).next}:{})};
  }
  async function(selected: Scope, at: string) {
    return this.using(selected,async backend=>{
      const result=functionResult(await backend.call(selected,'/get_functions',{functions:at,fields:'entry_point,signature',include_call_context:false}),at);
      if(typeof result.signature!=='string')functionFailure(at,'missing_signature');
      const listing=object(await backend.call(selected,'/get_comment',{address:result.entry_point}));
      return {...selected,address:publicAddress(result.entry_point),name:result.name,signature:result.signature,comments:comments(listing)};
    });
  }
  /** The view identity reported with a result: what --expect-view or a continuation cursor names. Observed once, before the read. */
  private async view(selected:Scope,backend:Required<ResearchBackend>){return digest({...selected,observation:await backend.observation(selected)});}
  async inspectFunctions(selected:Scope,parameters:Record<string,unknown>,options:FunctionInspectionOptions){
    return this.using(selected,async backend=>inspectFunctions(backend,selected,parameters,options,{identity:await this.view(selected,backend)}));
  }
  async stringAnchors(selected:Scope,request:AnchorRequest){
    return this.using(selected,async backend=>inspectAnchors(backend,selected,request,await this.view(selected,backend)));
  }
  async codeReferences(selected:Scope,request:ReferenceRequest){
    return this.using(selected,async backend=>inspectCodeReferences(backend,selected,request,await this.view(selected,backend)));
  }
  async navigation(selected:Scope,maximum?:number){
    return {...selected,value:await this.read(selected,'/navigation_diagnostic',maximum===undefined?{}:{max_scan:maximum})};
  }
  async xrefs(selected: Scope, at: string, limit: number, offset: number) {
    return this.using(selected,async backend=>{
      const page=pageResult(await backend.call(selected,'/get_xrefs_to',{address:at,limit,offset}),'references');
      const rows=page.items.map(object);
      // Entry points of the containing functions: one get_functions call per 20 distinct reference sources.
      const sources=[...new Set(rows.filter(row=>row.from_function!==undefined&&row.from_address!=='Entry Point').map(row=>address(row.from_address)))];
      const entries=new Map<string,unknown>();
      for(let i=0;i<sources.length;i+=20){
        const functions=object(object(await backend.call(selected,'/get_functions',{functions:sources.slice(i,i+20).join(','),fields:'entry_point',include_call_context:false})).functions);
        for(const [selector,found] of Object.entries(functions))entries.set(selector,object(found).entry_point);
      }
      const items=rows.map(row=>{
        // Ghidra's external-entry reference is metadata, not a navigable address.
        if(row.from_address==='Entry Point'&&row.type==='EXTERNAL')return {from:null,to:publicAddress(at),kind:row.type,source:'entry-point'};
        const from=address(row.from_address),entry=entries.get(from);
        const containing=row.from_function===undefined?undefined:{...(typeof entry==='string'?{address:publicAddress(entry)}:{}),name:row.from_function};
        return {from:publicAddress(from),to:publicAddress(at),kind:row.type,...(containing?{function:containing}:{})};
      });
      // Stored references exist only where Ghidra analyzed (#213): an empty answer on an unanalyzed program is not
      // evidence of absence, so it carries the Listing state.
      const listing=page.total===0?sparseListing(await backend.call(selected,'/listing_coverage',{}),selected):undefined;
      return {...selected,items,offset,limit,total:page.total,truncated:offset+items.length<page.total,...(listing?{complete:false,listing}:{})};
    });
  }
  /** The Listing state of a context; open reports it when Ghidra has not analyzed the program. */
  async listing(selected:Scope){return sparseListing(await this.read(selected,'/listing_coverage',{}),selected);}
  /**
   * Ghidra's auto-analysis of the program or of selected ranges in the working copy (#213). It runs inside the worker
   * without a time limit: a large code section takes minutes to hours; the audit records its stages while it runs.
   */
  async analyze(selected:Scope,request:AnalyzeRequest){
    const value=await this.core.withWorker(selected,worker=>{
      if(!worker.analyze)fail('unsupported','This native layer cannot run analysis in the worker.');
      return worker.analyze(request);
    });
    return {...selected,state:'analyzed',sharedState:'unpublished',value,
      next:`insight-cli ghidra merge --session ${selected.session} --target ${selected.target} publishes it`};
  }
  async comment(selected: Scope, at: string, kind?: ReturnType<typeof commentKind>) {
    const values=comments(await this.read(selected,'/get_comment',{address:at}));
    return {...selected,address:publicAddress(at),...(kind?{kind,text:values[kind]}:{comments:values})};
  }
  /** Renames a function or sets a comment; stop, merge, close and export save the working copy. */
  async edit(selected: Scope, at: string, field: 'function.name'|`comment.${ReturnType<typeof commentKind>}`, value: string|null) {
    at=address(at);
    return this.using(selected,async(_backend,worker)=>{
      const changed=object(await worker.request('POST',field==='function.name'?'/rename_function':'/set_comment',
        field==='function.name'?{old_name:at,new_name:value,strict_mode:'off'}:{address:at,type:field.slice(8),comment:value??''}));
      if(changed.status!=='success'&&changed.success!==true)fail('partial','Editing operation was not acknowledged'+(typeof changed.error==='string'?': '+changed.error:'.'));
      return {...selected,address:publicAddress(at),field,value,state:'applied',sharedState:'unpublished'};
    });
  }
  /** Runs one program change on the worker and checks its acknowledgement. */
  async mutate(selected:Scope,operation:string,parameters:Record<string,unknown>) {
    return this.using(selected,async(_backend,worker)=>{
      const script=operation==='/run_ghidra_script'||operation==='/run_script_inline';
      const raw=await this.route(selected,worker,'POST',operation,parameters).catch(error=>{
        if(script&&error instanceof Error)error.message+=' Script edits may remain in the working copy. Inspect ghidra status and changes compare.';
        throw error;
      });
      const response=raw&&typeof raw==='object'&&!Array.isArray(raw)?object(raw):{output:raw};
      if(['rejected','partial','failed','error'].includes(String(response.status))||response.success===false)
        fail(operation.startsWith('/sdk/')?'rejected':'partial',script?'Script reported a rejected or incomplete effect. Edits may remain in the working copy.':'Program operation reported a rejected or incomplete effect.',{...selected,response});
      if(script)return {...selected,state:'completed',value:response};
      return {...selected,state:'applied',sharedState:'unpublished',value:response};
    });
  }
}
