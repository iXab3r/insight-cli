// Version Tracking between two working copies (#161 wave 2). `create` correlates GZFs of both copies in a native
// VT project kept on this machine under the destination context; later commands read or decide in that project.
// owner.json only names the two contexts; Ghidra's VT session holds every decision.
// A thin layer over Ghidra (#220): correlators and options go to Ghidra by Ghidra's names, and Ghidra's defaults apply
// to whatever the caller leaves out. `version-tracking options` lists both.
import {command,Permission,type CommandContext,type CommandDefinition} from '@eyeauras/cli-factory';
import {randomBytes} from 'node:crypto';
import {withToolLock} from './tool-runtime/store.js';
import {stat,mkdir,readdir,readFile,rm,writeFile} from 'node:fs/promises';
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

async function size(root:string):Promise<number>{
  let bytes=0;
  for(const entry of await readdir(root,{withFileTypes:true})){
    const path=join(root,entry.name);
    if(entry.isDirectory())bytes+=await size(path);
    else if(entry.isFile())bytes+=(await stat(path)).size;
  }
  return bytes;
}
async function side<T>(role:string,s:Scope,action:()=>Promise<T>){
  try{return await action();}
  catch(error){
    if(error instanceof Error&&error.name!=='AbortError')error.message=`Version Tracking ${role} (session ${s.session}, target ${s.target}): ${error.message}`;
    throw error;
  }
}
export class VersionTracking {
  constructor(private readonly core:Coordinator){}
  private parent(s:Scope){return this.core.localDirectory('version-tracking',s.session,s.target);}
  private async helper(operation:string,root:string,p:Record<string,unknown>={},call?:NativeCall){
    return this.core.helper('InsightVersionTracking',{...p,operation,root:join(root,'vt')},call);
  }
  // Saved sessions outlive their working copies. Only an explicit --project needs a context record.
  private async savedParent(s:Scope){
    if(s.project!==undefined)await this.core.contextProject(s);
    return this.parent(s);
  }
  private async owner(s:Scope,tracking:string):Promise<{root:string;owner:Owner}>{
    const root=join(this.parent(s),trackingId(tracking));
    try{return {root,owner:JSON.parse(await readFile(join(root,'owner.json'),'utf8')) as Owner};}
    catch(error){if((error as NodeJS.ErrnoException).code==='ENOENT')fail('notFound','No Version Tracking '+tracking+' for this destination context.',{...s,tracking});throw error;}
  }
  /** Ghidra's correlators, typed Auto VT options and known defaults. */
  async options(){return {value:await this.core.helper('InsightVersionTracking',{operation:'options'})};}
  async list(s:Scope,usage=false){
    const parent=await this.savedParent(s);
    const names=await readdir(parent).catch(error=>{if(error.code==='ENOENT')return [] as string[];throw error;});
    const items=[];
    for(const name of names.filter(n=>/^vt_[a-f0-9]{16}$/.test(n)).sort()){
      try{
        if(usage)items.push(await withToolLock(parent,name,async()=>{
          const {owner,root}=await this.owner(s,name);
          return {...owner,bytes:await size(root)};
        }));
        else items.push((await this.owner(s,name)).owner);
      }catch(error){if((error as {code?:string}).code!=='coordinator.notFound')throw error;}
    }
    return {...s,items};
  }
  /** Serialize deletion with operations on the same saved Ghidra session, across command instances. */
  private async saved<T>(s:Scope,tracking:string,action:(session:{root:string;owner:Owner})=>Promise<T>){
    return withToolLock(await this.savedParent(s),trackingId(tracking),async()=>action(await this.owner(s,tracking)));
  }
  async remove(s:Scope,tracking:string){
    return this.saved(s,tracking,async({root})=>{
      await rm(root,{recursive:true});
      return {...s,tracking,state:'deleted'};
    });
  }
  private export(s:Scope,path:string,role:string,c:Caller){
    c.signal?.throwIfAborted();
    return side(role+' export',s,()=>this.core.exportProgram(s,path));
  }
  /** Correlates GZFs of the source and destination working copies (both saved first) with the named Ghidra correlators. */
  async create(s:Scope,source:Scope,request:{correlators:string[];summary?:boolean;options?:Record<string,unknown>},c:Caller={}){
    const tracking='vt_'+randomBytes(8).toString('hex'),root=join(this.parent(s),tracking),scratch=await this.core.scratch('version-tracking');
    try{
      const from=join(scratch,'source.gzf'),to=join(scratch,'destination.gzf');
      await this.export(source,from,'source',c);await this.export(s,to,'destination',c);
      c.signal?.throwIfAborted();
      await mkdir(join(root,'vt'),{recursive:true});
      const value=await this.helper('create',root,{...request,source_snapshot:from,destination_snapshot:to},nativeCall(c));
      c.signal?.throwIfAborted();
      const owner:Owner={tracking,source,destination:s,createdAt:new Date().toISOString()};
      await writeFile(join(root,'owner.json'),JSON.stringify(owner,null,1));
      return {...s,tracking,source,workflow:'saved-snapshots',value};
    }catch(error){await rm(root,{recursive:true,force:true}).catch(()=>{});throw error;}
    finally{await rm(scratch,{recursive:true,force:true}).catch(()=>{});}
  }
  /**
   * Ghidra's Auto Version Tracking from the source context into this working copy (#195): its correlators accept matches
   * and apply markup (names, signatures, comments, data). The working copy is saved; `ghidra merge` publishes it.
   */
  async apply(s:Scope,source:Scope,given?:Record<string,unknown>,c:Caller={},summary=false){
    const scratch=await this.core.scratch('version-tracking');
    try{
      const from=join(scratch,'source.gzf');
      await this.export(source,from,'source',c);
      c.signal?.throwIfAborted();
      const value=await side('destination apply',s,()=>this.core.withWorker(s,worker=>
        worker.track!(from,scratch,{...(given?{options:given}:{}),...(summary?{summary}:{})},nativeCall(c))));
      const result={...s,source,workflow:'fresh-auto-vt',value};
      if(value.cancelled)return {...result,state:'cancelled',note:'Ghidra may have saved partial changes. Inspect the working copy.'};
      // AutoVersionTrackingTask exposes markup failures only through getStatusMsg().
      if(String(value.status).includes('some apply markup errors')||Array.isArray(value.markupErrors)&&value.markupErrors.length)
        return {...result,state:'partial',note:'Ghidra reported markup errors. Inspect the working copy and native log.'};
      if(!String(value.status).endsWith('with no apply markup errors.'))return {...result,state:'completed'};
      return {...result,state:'applied',next:'Review the result, then publish it with ghidra merge.'};
    }catch(error){
      if(c.signal?.aborted&&error===c.signal.reason)return {...s,source,workflow:'fresh-auto-vt',state:'cancelled',value:{} as Record<string,unknown>};
      throw error;
    }finally{await rm(scratch,{recursive:true,force:true}).catch(()=>{});}
  }
  async read(s:Scope,tracking:string,operation:'matches'|'markup',p:Record<string,unknown>,c:Caller={}){
    return this.saved(s,tracking,async({root,owner})=>({...s,tracking,source:owner.source,workflow:'saved-snapshots',
      value:await this.helper(operation,root,p,nativeCall(c))}));
  }
  async decide(s:Scope,tracking:string,p:Record<string,unknown>){
    return this.saved(s,tracking,async({root,owner})=>{
      const value=object(await this.helper('decide',root,p));
      if(value.state==='rejected')fail('rejected','Ghidra rejected this association decision; nothing was changed.',{...s,tracking,value});
      return {...s,tracking,source:owner.source,workflow:'saved-snapshots',state:'applied',value};
    });
  }
}

export const sourceOptions=[{flags:'--source-target <id>',description:'Source context target (open it with ghidra open first)',required:true},{flags:'--source-session <id>',description:'Source session (default: the destination session)'}];
export const sourceScope=(s:Scope,o:Record<string,unknown>):Scope=>{
  const source={session:o.sourceSession===undefined?s.session:id(o.sourceSession,'--source-session'),target:id(o.sourceTarget,'--source-target')};
  if(source.session===s.session&&source.target===s.target)fail('invalid','Source and destination contexts must differ.');
  return source;
};
const summary={flags:'--summary',description:'Only match set counts. Skip match rows and unmatched functions, or association details for apply.'};
const page=[summary,{flags:'--limit <count>',description:'Page size of the matches and of each unmatched list',defaultValue:100},{flags:'--offset <count>',description:'Page offset',defaultValue:0}];
const paging=(o:Record<string,unknown>)=>({...(o.summary?{summary:true}:{}),limit:number(o.limit,Number.MAX_SAFE_INTEGER,1),offset:number(o.offset,Number.MAX_SAFE_INTEGER)});

export function trackingCommands(service:(c:CommandContext)=>VersionTracking):CommandDefinition[]{
  const tracking={flags:'--tracking <id>',description:'Version Tracking id returned by create',required:true},
    association=[{flags:'--source-address <address>',description:'Source address',required:true},{flags:'--destination-address <address>',description:'Destination address',required:true}];
  return [command('version-tracking','Review saved snapshots with create and decide. Apply runs fresh Auto VT and ignores saved decisions.',[
    command('options','List Ghidra\'s correlators (names, options, defaults) for create and Auto Version Tracking\'s options for apply',(_i,c)=>service(c).options(),
      {permission:Permission.ReadOnly}),
    command('list','List Version Tracking sessions of this destination context',({options:o},c)=>service(c).list(scope(o),Boolean(o.usage)),{permission:Permission.ReadOnly,options:[...selectedOptions,{flags:'--usage',description:'Include bytes on disk for each saved session'}]}),
    command('delete','Delete one saved VT project including snapshots and decisions',({options:o},c)=>service(c).remove(scope(o),trackingId(o.tracking)),
      {permission:'Destructive',options:[...selectedOptions,tracking]}),
    command('create','Correlate snapshots for review. Decisions stay in this saved session.',({options:o},c)=>{
      const s=scope(o),correlators=text(o.correlators,4096).split(',').map(n=>n.trim()).filter(Boolean);
      if(!correlators.length)fail('invalid','--correlators names no correlator.');
      const given=options(o.options);
      return service(c).create(s,sourceScope(s,o),{correlators,...(given?{options:given}:{}),...paging(o)},c);
    },{permission:Permission.Update,options:[...selectedOptions,...sourceOptions,
      {flags:'--correlators <names>',description:'Comma-separated Ghidra correlator names, run in this order (version-tracking options lists them)',required:true},
      {flags:'--options <json>',description:'Correlator options by Ghidra\'s names: {"<correlator>":{"<option>":value}}; absent ones keep Ghidra\'s defaults'},...page],
      examples:['ghidra version-tracking create --session S --target T --source-target T0 --correlators "Exact Function Bytes Match,Exact Function Mnemonics Match" --options \'{"Exact Function Bytes Match":{"Function Minimum Size":4}}\'']}),
    command('apply','Run fresh Ghidra Auto VT into the working copy. Saved sessions and decisions are ignored. Duplicate matching is on by default in 12.1.4.',
      ({options:o},c)=>{const s=scope(o);return service(c).apply(s,sourceScope(s,o),options(o.options),c,Boolean(o.summary));},
      {permission:Permission.Update,options:[...selectedOptions,...sourceOptions,summary,
        {flags:'--options <json>',description:'Auto Version Tracking, accept-match and apply-markup options by Ghidra\'s names (version-tracking options lists them); absent ones keep Ghidra\'s defaults, and the result lists every value used'}],
        examples:['ghidra version-tracking apply --session S --target T --source-target T0 --options \'{"Auto Version Tracking Options.Run Duplicate Function Correlator":false}\'']}),
    command('matches','Read match sets and unmatched functions. Detailed pages scan all matches even with --limit.',({options:o},c)=>service(c).read(scope(o),trackingId(o.tracking),'matches',paging(o),c),
      {permission:Permission.ReadOnly,options:[...selectedOptions,tracking,...page]}),
    command('markup','Read markup items of one association',({options:o},c)=>service(c).read(scope(o),trackingId(o.tracking),'markup',{source_address:address(o.sourceAddress),destination_address:address(o.destinationAddress)},c),
      {permission:Permission.ReadOnly,options:[...selectedOptions,tracking,...association]}),
    command('decide','Accept, reject or reset one association',({options:o},c)=>{
      const decision=text(o.decision);if(!['accepted','rejected','available'].includes(decision))fail('invalid','Decision must be accepted, rejected or available.');
      return service(c).decide(scope(o),trackingId(o.tracking),{source_address:address(o.sourceAddress),destination_address:address(o.destinationAddress),decision});
    },{permission:Permission.Update,options:[...selectedOptions,tracking,...association,{flags:'--decision <state>',description:'accepted, rejected or available',required:true}]}),
  ])];
}
