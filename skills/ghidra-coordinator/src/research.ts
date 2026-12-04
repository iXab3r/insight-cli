// Research calls on a context's worker (#161). Argument validation and result shaping stay here; the working
// copy and Ghidra hold the state, so there are no request ids, journals or saved-state receipts.
import {textWindow} from './text-window.js';
import {functionResult,functionFailure} from './function-results.js';
import {inspectFunctions,type FunctionInspectionOptions} from './function-inspection.js';
import {inspectAnchors,type AnchorRequest} from './string-anchors.js';
import {inspectCodeReferences,type ReferenceRequest} from './code-references.js';
import {navigationResult} from './context-diagnostics.js';
import {fail,id,object,text,digest} from './model.js';
import {nativeQueries} from './query-policy.js';
import {sdkWrites} from './sdk-contracts.js';
import {scriptInventory,scriptPath} from './scripts.js';
import {logicalPrograms,transferResult} from './cross-results.js';
import type {Coordinator,Scope} from './core/coordinator.js';
import type {NativeGhidra,NativeWorker} from './native/contract.js';
import {randomUUID} from 'node:crypto';
import {readFile,rm} from 'node:fs/promises';
import {join} from 'node:path';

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
/** Runs a fixed helper of this package (references/native/<base>.java) as an inline script in the worker. */
export async function helperScript(worker:NativeWorker,base:string,args?:string,code?:string):Promise<Record<string,unknown>> {
  if(!/^Insight[A-Za-z]+$/.test(base))fail('invalid','Unsupported helper script.');
  let source=code;
  if(source===undefined){
    const declaration='class '+base+' ';source=await readFile(new URL('../../references/native/'+base+'.java',import.meta.url),'utf8');
    if(!source.includes(declaration))fail('configuration','Installed package omitted a native helper source.');
    source=source.replace(declaration,'class '+base+'_'+randomUUID().replaceAll('-','')+' ');
  }
  const raw=await worker.request('POST','/run_script_inline',{...(worker.program?{program:worker.program}:{}),code:source,...(args===undefined?{}:{args})});
  return raw&&typeof raw==='object'&&!Array.isArray(raw)?raw as Record<string,unknown>:{console_output:String(raw)};
}
/** One facade-owned native query (`INSIGHT_QUERY:<json>`) run by its helper inside the worker. */
export async function nativeQuery(worker:NativeWorker,operation:string,parameters:Record<string,unknown>,write=false) {
  const base=operation==='/code_references'?'InsightCodeReferences':operation.startsWith('/sdk/')?'InsightSdkScript':operation.startsWith('/emulate_')?'InsightEmulation':'InsightResearchQueries';
  const response=await helperScript(worker,base,Buffer.from(JSON.stringify({operation,parameters,...(write?{write:true}:{})}),'utf8').toString('base64'));
  if(response.success!==true||typeof response.console_output!=='string')fail('partial','Native research helper did not complete'+(typeof response.error==='string'?': '+response.error.slice(0,500):'.'));
  const matches=[...response.console_output.matchAll(/^INSIGHT_QUERY:(.+)$/gm)];
  if(matches.length!==1)fail('partial','Native research helper omitted its unique result.');
  let result;try{result=object(JSON.parse(matches[0]![1]!));}catch{fail('partial','Native research helper returned malformed JSON.');}
  if(result.error){const error=object(result.error),code=String(error.code);fail(['invalid','unsupported','limit',...(operation.startsWith('/sdk/')?['rejected']:[])].includes(code)?code:'partial',
    typeof error.message==='string'?error.message.slice(0,500):'Native research failed.');}
  if(!Object.hasOwn(result,'value'))fail('partial','Native research helper omitted its value.');
  return result.value;
}
/** The single `<marker><json>` line a helper script prints. */
export function markedLine(response:Record<string,unknown>,marker:string):Record<string,unknown> {
  const lines=typeof response.console_output==='string'?response.console_output.split(/\r?\n/).filter(line=>line.includes(marker)):[];
  if(response.success!==true||lines.length!==1)fail('partial','Native helper '+marker.replace(/[: ]+$/,'')+' did not complete'+(typeof response.error==='string'?': '+response.error.slice(0,500):'.'));
  return object(JSON.parse(lines[0]!.slice(lines[0]!.indexOf(marker)+marker.length)));
}
const analyzerOptions=(name:string)=>`import ghidra.app.script.GhidraScript;
public class ${name} extends GhidraScript {public void run(){ghidra.app.plugin.core.analysis.AutoAnalysisManager.getAnalysisManager(currentProgram).initializeOptions();println("INSIGHT_ANALYZER_OPTIONS_READY");}}`;
// The pinned handler calls clone(manager), which can return the source itself; copy(manager) creates an independent type.
const copyType=(name:string)=>`import ghidra.app.script.GhidraScript;
import ghidra.program.model.data.*;
public class ${name} extends GhidraScript {
 public void run() throws Exception {
  String[] args=getScriptArgs();
  String original=new String(java.util.Base64.getDecoder().decode(args[0]),java.nio.charset.StandardCharsets.UTF_8);
  String desired=new String(java.util.Base64.getDecoder().decode(args[1]),java.nio.charset.StandardCharsets.UTF_8);
  DataTypeManager manager=currentProgram.getDataTypeManager();DataType source=null;
  var types=manager.getAllDataTypes();while(types.hasNext()){DataType value=types.next();if(value.getName().equals(original)||value.getPathName().equals(original)){if(source!=null)throw new IllegalArgumentException("Ambiguous source type");source=value;}}
  if(source==null)throw new IllegalArgumentException("Source type not found");
  int transaction=currentProgram.startTransaction("Copy data type");boolean committed=false;
  try {DataType copied=source.copy(manager);if(copied==source)throw new IllegalStateException("Copy reused its source");copied.setName(desired);
    manager.addDataType(copied,DataTypeConflictHandler.REPLACE_HANDLER);committed=true;}
  finally {currentProgram.endTransaction(transaction,committed);}
  println("insight-copy-type:completed");
 }
}`;
const unique=(base:string)=>base+'_'+randomUUID().replaceAll('-','');
/** Imports a GZF as a temporary program next to the worker's own, runs `action` with its project path and removes it. */
export async function withPeer<T>(worker:NativeWorker,gzf:string,action:(peer:string)=>Promise<T>):Promise<T> {
  const name=unique('__insight_peer'),path='/'+name;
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
      observation:()=>nativeQuery(worker,'/research_view',{}),inspectObservation:()=>worker.request('GET','/insight/research-view/v1',{})};
  }
  /** Sends one operation to the worker; facade-owned operations run their fixed helpers there. */
  private async route(selected:Scope,worker:NativeWorker,method:'GET'|'POST',operation:string,parameters:Record<string,unknown>):Promise<unknown> {
    parameters=wire(operation,parameters);
    if(operation.startsWith('/sdk/'))return nativeQuery(worker,operation,parameters,sdkWrites.has(operation));
    if(nativeQueries.has(operation))return nativeQuery(worker,operation,parameters);
    if(operation==='/set_function_prototype'&&parameters.calling_convention==='default'){
      const validation=object(await nativeQuery(worker,'/validate_function_prototype',{function:parameters.function_address,prototype:parameters.prototype,calling_convention:'default'}));
      if(validation.valid!==true)fail('invalid','Prototype or default convention could not be resolved by Ghidra.');
      parameters={...parameters,calling_convention:object(validation.signature).calling_convention};
    }
    if(operation==='/apply_function_documentation')
      return helperScript(worker,'InsightApplyDocumentation',Buffer.from(JSON.stringify(parameters.json_body),'utf8').toString('base64'));
    if(operation==='/configure_analyzer'&&((await this.native()).extensionRoots?.length??0)>0){
      // A packed program need not persist analyzer option registrations of managed extensions; register them first.
      const name=unique('InsightAnalyzerOptions'),initialized=await helperScript(worker,'InsightAnalyzerOptions',undefined,analyzerOptions(name));
      if(initialized.success!==true||!String(initialized.console_output??'').includes('INSIGHT_ANALYZER_OPTIONS_READY'))fail('partial','Installed analyzer option registration could not be established.');
    }
    if(operation==='/run_ghidra_script'){
      const native=await this.native(),script=String(parameters.script_name);
      if(!native.ghidraHome)fail('configuration','The native layer does not expose its installation.');
      const path=await scriptPath(native.ghidraHome,this.core.copyRoot(selected),script,[...native.extensionRoots??[]]);
      const value=object(await worker.request(method,operation,{...parameters,script_name:path,...(worker.program?{program:worker.program}:{})}));
      delete value.script_path;value.script_name=script;return value;
    }
    if(operation==='/clone_data_type')
      return helperScript(worker,'InsightCopyType',[parameters.source_type,parameters.new_name].map(value=>Buffer.from(text(value,512),'utf8').toString('base64')).join(' '),copyType(unique('InsightCopyType')));
    return worker.request(method,operation,parameters);
  }
  private using<T>(selected:Scope,action:(backend:Required<ResearchBackend>,worker:NativeWorker)=>Promise<T>):Promise<T> {
    return this.core.withWorker(selected,worker=>action(this.backend(selected,worker),worker));
  }
  private async native():Promise<NativeGhidra>{return this.core.nativeLayer();}
  async read(selected:Scope,operation:string,parameters:Record<string,unknown>) {
    return this.using(selected,backend=>backend.call(selected,operation,parameters));
  }
  /** Installation, managed extension and context scripts (`ghidra_scripts` in the working copy). */
  async scripts(selected:Scope,filter:string,limit:number,offset:number) {
    const native=await this.native();if(!native.ghidraHome)fail('configuration','The native layer does not expose its installation.');
    await this.core.mode(selected);
    return scriptInventory(native.ghidraHome,this.core.copyRoot(selected),filter,limit,offset,[...native.extensionRoots??[]]);
  }
  /** A GZF of `other` (another context, or this copy's base version) imported next to the selected program for one comparison. */
  private async peer<T>(selected:Scope,other:Scope|'base',action:(worker:NativeWorker,peer:string)=>Promise<T>):Promise<T> {
    if(other!=='base'&&other.session===selected.session&&other.target===selected.target)fail('invalid','Select two different contexts, or omit --other-target to compare with the base version.');
    const directory=await this.core.copyScratch(selected),gzf=join(directory,'peer.gzf');
    try{
      if(other==='base')await this.core.exportBase(selected,gzf);else await this.core.exportProgram(other,gzf);
      return await this.core.withWorker(selected,worker=>withPeer(worker,gzf,peer=>action(worker,peer)));
    }finally{await rm(directory,{recursive:true,force:true}).catch(()=>{});}
  }
  /** Read-only comparison of two contexts, or of a context with its base version (`/sdk/changes` only). */
  async crossRead(selected:Scope,other:Scope|'base',operation:string,parameters:Record<string,unknown>):Promise<unknown> {
    if(other==='base'&&operation!=='/sdk/changes')fail('invalid','Only changes compare can use the base version.');
    return this.peer(selected,other,async(worker,peer)=>{
      const program=worker.program??'/'+selected.target+'.bin',otherScope=other==='base'?selected:other;
      if(operation==='/sdk/changes')return nativeQuery(worker,operation,{...parameters,peer_program:peer});
      let routing:Record<string,string>;
      if(operation==='/diff_functions')routing={program_a:program,program_b:peer};
      else if(operation==='/compare_programs_documentation')routing={program};
      else if(['/bulk_fuzzy_match','/find_similar_functions_fuzzy'].includes(operation))routing={source_program:program,target_program:peer};
      else fail('invalid','Unsupported cross-target comparison.');
      const value=object(await worker.request('GET',operation,{...parameters,...routing}));
      if(operation==='/compare_programs_documentation'){
        if(!Array.isArray(value.programs))fail('partial','Comparison omitted its programs.');
        value.programs=value.programs.map(raw=>{const row=object(raw),who=row.path===program?selected:row.path===peer?otherScope:undefined;
          if(!who)fail('binding','Comparison included an undeclared program.');const {name:_n,path:_p,is_current:_c,...counts}=row;return {...who,...counts};});
      }
      return logicalPrograms(value,new Map([[program,selected],['program',selected],[peer,otherScope],[peer.slice(1),otherScope]]));
    });
  }
  /** Copies documentation from another context into this working copy (Ghidra's merge_program_documentation) and saves it. */
  async transfer(selected:Scope,source:Scope,dryRun:boolean):Promise<unknown> {
    const value=await this.peer(selected,source,async(worker,peer)=>{
      const result=transferResult(await worker.request('POST','/merge_program_documentation',{source:peer,target:worker.program??'/'+selected.target+'.bin',dry_run:dryRun}),dryRun);
      if(!dryRun)await worker.save();return result;
    });
    return {...selected,source,state:dryRun?'preview':'applied',value};
  }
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
      const raw=await this.route(selected,worker,'POST',operation,parameters);
      const response=raw&&typeof raw==='object'&&!Array.isArray(raw)?object(raw):{output:raw};
      if(['rejected','partial','failed','error'].includes(String(response.status))||response.success===false)
        fail(operation.startsWith('/sdk/')?'rejected':'partial','Program operation reported a rejected or incomplete effect.',{...selected,response});
      const value=await verify(backend,response);
      await worker.save();
      return {...selected,state:'applied',sharedState:'pending',value};
    });
  }
}
