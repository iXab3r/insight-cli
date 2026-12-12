// Version Tracking between two working copies (#161 wave 2). `create` correlates GZFs of both copies in a native
// VT project kept on this machine under the destination context; later commands read or decide in that project.
// owner.json only names the two contexts; Ghidra's VT session holds every decision.
// A thin layer over Ghidra (#220): correlators and options go to Ghidra by Ghidra's names, and Ghidra's defaults apply
// to whatever the caller leaves out. `version-tracking options` lists both.
import {command,Permission,type CommandContext,type CommandDefinition} from '@eyeauras/cli-factory';
import {randomBytes} from 'node:crypto';
import {mkdir,readdir,readFile,rm,writeFile} from 'node:fs/promises';
import {join} from 'node:path';
import type {Coordinator,Scope} from './core/coordinator.js';
import type {NativeCall} from './native/contract.js';
import {selectedOptions} from './arguments.js';
import {address,number,scope} from './research.js';
import {fail,id,object,text} from './model.js';

interface Owner {tracking:string;source:Scope;destination:Scope;createdAt:string}
const trackingId=(value:unknown)=>{const v=text(value,64);if(!/^vt_[a-f0-9]{16}$/.test(v))fail('invalid','Invalid Version Tracking id.');return v;};

/** A JSON object option (`--options`). */
function options(value:unknown):Record<string,unknown>|undefined{
  if(value===undefined)return undefined;
  let parsed:unknown;try{parsed=JSON.parse(text(value,65536));}catch{fail('invalid','--options must be a JSON object.');}
  if(!parsed||typeof parsed!=='object'||Array.isArray(parsed))fail('invalid','--options must be a JSON object.');
  return parsed as Record<string,unknown>;
}

/** One stderr line per native stage for a human caller. */
function describe(phase:string,data:Record<string,unknown>){
  const step=`${String(data.index)}/${String(data.count)} ${String(data.correlator)}`;
  switch(phase){
    case 'correlating':return `Correlator ${step}...`;
    case 'correlated':return `Correlator ${step}: ${String(data.matches)} matches in ${Math.round(Number(data.durationMs)/1000)} s.`;
    case 'progress':return `  ${String(data.message)}${Number(data.total)>0?` (${String(data.done)}/${String(data.total)})`:''}`;
  }
}
/** The calling command: its cancellation and its progress line for a human. */
type Caller={signal?:AbortSignal;progress?:(message:string)=>void};
/** A long native call: the caller's cancellation, and Ghidra's progress shown to a human caller. */
function nativeCall(c:Caller):NativeCall{
  return {signal:c.signal,progress:(phase,data={})=>{const line=describe(phase,data);if(line)c.progress?.(line);}};
}

export class VersionTracking {
  constructor(private readonly core:Coordinator){}
  private parent(s:Scope){return this.core.localDirectory('version-tracking',s.session,s.target);}
  private async helper(operation:string,root:string,p:Record<string,unknown>={},call?:NativeCall){
    return this.core.helper('InsightVersionTracking',{...p,operation,root:join(root,'vt')},call);
  }
  private async owner(s:Scope,tracking:string):Promise<{root:string;owner:Owner}>{
    const root=join(this.parent(s),trackingId(tracking));
    try{return {root,owner:JSON.parse(await readFile(join(root,'owner.json'),'utf8')) as Owner};}
    catch(error){if((error as NodeJS.ErrnoException).code==='ENOENT')fail('notFound','No Version Tracking '+tracking+' for this destination context.',{...s,tracking});throw error;}
  }
  /** Ghidra's correlators with their options and defaults, and Auto Version Tracking's option names. */
  async options(){return {value:await this.core.helper('InsightVersionTracking',{operation:'options'})};}
  async list(s:Scope){
    const names=await readdir(this.parent(s)).catch(error=>{if(error.code==='ENOENT')return [] as string[];throw error;});
    const items=[];
    for(const name of names.filter(n=>/^vt_[a-f0-9]{16}$/.test(n)).sort()){
      try{const {owner}=await this.owner(s,name);items.push({tracking:owner.tracking,source:owner.source,destination:owner.destination,createdAt:owner.createdAt});}catch{/* an interrupted create left no owner; create again */}
    }
    return {...s,items};
  }
  /** Correlates GZFs of the source and destination working copies (both saved first) with the named Ghidra correlators. */
  async create(s:Scope,source:Scope,request:{correlators:string[];options?:Record<string,unknown>},c:Caller={}){
    const tracking='vt_'+randomBytes(8).toString('hex'),root=join(this.parent(s),tracking),scratch=await this.core.scratch('version-tracking');
    try{
      const from=join(scratch,'source.gzf'),to=join(scratch,'destination.gzf');
      await this.core.exportProgram(source,from);await this.core.exportProgram(s,to);
      await mkdir(join(root,'vt'),{recursive:true});
      const value=await this.helper('create',root,{...request,source_snapshot:from,destination_snapshot:to},nativeCall(c));
      const owner:Owner={tracking,source,destination:s,createdAt:new Date().toISOString()};
      await writeFile(join(root,'owner.json'),JSON.stringify(owner,null,1));
      return {...s,tracking,source,value};
    }catch(error){await rm(root,{recursive:true,force:true}).catch(()=>{});throw error;}
    finally{await rm(scratch,{recursive:true,force:true}).catch(()=>{});}
  }
  /**
   * Ghidra's Auto Version Tracking from the source context into this working copy (#195): its correlators accept matches
   * and apply markup (names, signatures, comments, data). The working copy is saved; `ghidra merge` publishes it.
   */
  async apply(s:Scope,source:Scope,given?:Record<string,unknown>,c:Caller={}){
    const scratch=await this.core.scratch('version-tracking');
    try{
      const from=join(scratch,'source.gzf');await this.core.exportProgram(source,from);
      const value=await this.core.withWorker(s,worker=>worker.track!(from,scratch,given?{options:given}:{},nativeCall(c)));
      return {...s,source,state:'applied',value,next:'Review the result, then publish it with ghidra merge.'};
    }finally{await rm(scratch,{recursive:true,force:true}).catch(()=>{});}
  }
  async read(s:Scope,tracking:string,operation:'matches'|'markup',p:Record<string,unknown>){
    const {root,owner}=await this.owner(s,tracking);return {...s,tracking,source:owner.source,value:await this.helper(operation,root,p)};
  }
  async decide(s:Scope,tracking:string,p:Record<string,unknown>){
    const {root,owner}=await this.owner(s,tracking),value=object(await this.helper('decide',root,p));
    if(value.state==='rejected')fail('rejected','Ghidra rejected this association decision; nothing was changed.',{...s,tracking,value});
    return {...s,tracking,source:owner.source,state:'applied',value};
  }
}

const sourceOptions=[{flags:'--source-target <id>',description:'Source context target (open it with ghidra open first)',required:true},{flags:'--source-session <id>',description:'Source session (default: the destination session)'}];
const sourceScope=(s:Scope,o:Record<string,unknown>):Scope=>{
  const source={session:o.sourceSession===undefined?s.session:id(o.sourceSession,'--source-session'),target:id(o.sourceTarget,'--source-target')};
  if(source.session===s.session&&source.target===s.target)fail('invalid','Source and destination contexts must differ.');
  return source;
};
const page=[{flags:'--limit <count>',description:'Page size of the matches and of each unmatched list',defaultValue:100},{flags:'--offset <count>',description:'Page offset',defaultValue:0}];
const paging=(o:Record<string,unknown>)=>({limit:number(o.limit,Number.MAX_SAFE_INTEGER,1),offset:number(o.offset,Number.MAX_SAFE_INTEGER)});

export function trackingCommands(service:(c:CommandContext)=>VersionTracking):CommandDefinition[]{
  const tracking={flags:'--tracking <id>',description:'Version Tracking id returned by create',required:true},
    association=[{flags:'--source-address <address>',description:'Source address',required:true},{flags:'--destination-address <address>',description:'Destination address',required:true}];
  return [command('version-tracking','Native Version Tracking between two working copies',[
    command('options','List Ghidra\'s correlators (names, options, defaults) for create and Auto Version Tracking\'s options for apply',(_i,c)=>service(c).options(),
      {permission:Permission.ReadOnly}),
    command('list','List Version Tracking sessions of this destination context',({options:o},c)=>service(c).list(scope(o)),{permission:Permission.ReadOnly,options:selectedOptions}),
    command('create','Correlate the source and destination working copies with the named Ghidra correlators',({options:o},c)=>{
      const s=scope(o),correlators=text(o.correlators,4096).split(',').map(n=>n.trim()).filter(Boolean);
      if(!correlators.length)fail('invalid','--correlators names no correlator.');
      const given=options(o.options);
      return service(c).create(s,sourceScope(s,o),{correlators,...(given?{options:given}:{}),...paging(o)},c);
    },{permission:Permission.Update,options:[...selectedOptions,...sourceOptions,
      {flags:'--correlators <names>',description:'Comma-separated Ghidra correlator names, run in this order (version-tracking options lists them)',required:true},
      {flags:'--options <json>',description:'Correlator options by Ghidra\'s names: {"<correlator>":{"<option>":value}}; absent ones keep Ghidra\'s defaults'},...page],
      examples:['ghidra version-tracking create --session S --target T --source-target T0 --correlators "Exact Function Bytes Match,Exact Function Mnemonics Match" --options \'{"Exact Function Bytes Match":{"Function Minimum Size":4}}\'']}),
    command('apply','Carry analysis from another build: Ghidra\'s Auto Version Tracking accepts matches and applies names, signatures, comments and data into this working copy; publish with ghidra merge',
      ({options:o},c)=>{const s=scope(o);return service(c).apply(s,sourceScope(s,o),options(o.options),c);},
      {permission:Permission.Update,options:[...selectedOptions,...sourceOptions,
        {flags:'--options <json>',description:'Auto Version Tracking, accept-match and apply-markup options by Ghidra\'s names (version-tracking options lists them); absent ones keep Ghidra\'s defaults, and the result lists every value used'}],
        examples:['ghidra version-tracking apply --session S --target T --source-target T0 --options \'{"Auto Version Tracking Options.Run Duplicate Function Correlator":false}\'']}),
    command('matches','Read match sets, correlator scores and unmatched functions, one page at a time',({options:o},c)=>service(c).read(scope(o),trackingId(o.tracking),'matches',paging(o)),
      {permission:Permission.ReadOnly,options:[...selectedOptions,tracking,...page]}),
    command('markup','Read markup items of one association',({options:o},c)=>service(c).read(scope(o),trackingId(o.tracking),'markup',{source_address:address(o.sourceAddress),destination_address:address(o.destinationAddress)}),
      {permission:Permission.ReadOnly,options:[...selectedOptions,tracking,...association]}),
    command('decide','Accept, reject or reset one association',({options:o},c)=>{
      const decision=text(o.decision);if(!['accepted','rejected','available'].includes(decision))fail('invalid','Decision must be accepted, rejected or available.');
      return service(c).decide(scope(o),trackingId(o.tracking),{source_address:address(o.sourceAddress),destination_address:address(o.destinationAddress),decision});
    },{permission:Permission.Update,options:[...selectedOptions,tracking,...association,{flags:'--decision <state>',description:'accepted, rejected or available',required:true}]}),
  ])];
}
