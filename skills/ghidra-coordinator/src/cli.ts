import {supportedGhidraVersion} from './runtime-identity.js';
import {selectedOptions} from './arguments.js';
import {workCommands} from './work/commands.js';
import {captureCommands} from './capture.js';
import {binaryCommands} from './binary.js';
import {skillCommand,toolboxCommands} from './toolbox.js';
import {listProcesses} from './tool-runtime/supervisor.js';
import {diagnosticsCommands} from './dotnet-diagnostics.js';
import {fridaCommands} from './frida.js';
import {mitmproxyCommands} from './mitmproxy.js';
import {tsharkCommands} from './tshark.js';
import {trafficCommands} from './traffic/commands.js';
import {dnspyCommands} from './dnspy.js';
import {procmonCommands} from './procmon.js';
import {straceCommands} from './strace.js';
import {windbgCommands} from './windbg.js';
import {lldbCommands} from './lldb.js';
import {dieCommands} from './die.js';
import {llvmCommands} from './llvm.js';
import {sevenzipCommands} from './sevenzip.js';
import {ilspyCommands} from './ilspy.js';
import {toolProcessCommands} from './tool-runtime/commands.js';
import {withToolLock,toolProfileBusy} from './tool-runtime/store.js';
import { command, createCli, tableView, Permission, CliError, ProfileStore, type CommandDefinition, type CliDefinition, type CliRuntime, type CommandContext, type IAppArguments } from '@eyeauras/cli-factory';
import { join, resolve } from 'node:path';
import { Workspace } from './workspace.js';
import { Research, scope, address, commentKind, scalarText, number } from './research.js';
import { fail, id, text, object } from './model.js';
import {queryCommands,extendQueries} from './queries.js';
import {decodedInstructions} from './decode-results.js';
import {mutationCommands} from './mutations.js';
import {crossCommands} from './cross.js';
import {utilityCommands} from './utility.js';
import {blockContent} from './memory-inputs.js';
import {sdkCommands} from './sdk.js';
import {Extensions,extensionCommands} from './extensions.js';
import {artifactsCommands} from './saved-materials.js';
import {RuntimeManager,runtimeCommands} from './runtime-manager.js';
import {packageVersion} from './package-version.js';
import {AnalysisStorage,analysisDirectory} from './analysis-storage.js';
import {cacheBase} from './analysis-default.js';
import {codeReferenceCommands} from './code-references.js';
import {stringAnchorCommands} from './string-anchors.js';
import {contextDiagnosticCommands} from './context-diagnostics.js';
import {coverageCommands} from './listing-coverage.js';
import {ActivityAudit} from './audit-commands.js';
import {Coordinator,pooled,type ToolMode} from './core/coordinator.js';
import {connectHub,hubCommands} from './hub/index.js';
import {createNativeGhidra} from './native/index.js';
import type {HubClient} from './hub/contract.js';
import type {NativeGhidra} from './native/contract.js';
import {Debugger,debuggerCommands} from './debugger.js';
import {ProgramFiles,programFileCommands} from './program-files.js';
import {UserInterface,uiCommands} from './ui.js';
import {VersionTracking,trackingCommands} from './version-tracking.js';
import {Derive,deriveCommands} from './derive.js';
import {parseDomainJson} from './json.js';
import type {LoaderInputs} from './native/contract.js';

export interface Options {
  runtime?: CliRuntime;
  /** Offline seams for the hub client and the native Ghidra layer; production uses connectHub/createNativeGhidra. */
  hub?: (c:CommandContext)=>Promise<HubClient>;
  native?: (c:CommandContext)=>Promise<{native:NativeGhidra;runtimeFingerprint:string}>;
}
interface Profile {workspace?:Workspace;core:Coordinator;research:Research;context:CommandContext;native?:Promise<{native:NativeGhidra;runtimeFingerprint:string}>}
class Owner {
  storage?:AnalysisStorage;
  private readonly profiles=new Map<string,Profile>();
  constructor(private readonly options: Options) {}
  /** One coordinator per profile; it keeps the profile's context workers for the life of the IPC owner. */
  profile(c:CommandContext):Profile {
    const directory=c.appArguments.AppDataDirectory;let profile=this.profiles.get(directory);
    if(!profile){
      const holder={} as Profile;
      const native=()=>holder.native??=(this.options.native??createNativeGhidra)(holder.context).catch(error=>{holder.native=undefined;throw error;});
      const core=new Coordinator({hub:()=>(this.options.hub??connectHub)(holder.context),native,analysis:analysisDirectory(c),cacheBase:cacheBase(c),
        project:typeof c.profile.values.project==='string'&&c.profile.values.project?c.profile.values.project:c.profile.name,
        idleMinutes:c.profile.values.contextIdleMinutes===undefined?15:number(c.profile.values.contextIdleMinutes,1440,1)});
      profile=Object.assign(holder,{core,research:new Research(core),context:c});this.profiles.set(directory,profile);
    }
    profile.context=c;return profile;
  }
  core(c:CommandContext){return this.profile(c).core;}
  research(c:CommandContext){return this.profile(c).research;}
  files(c:CommandContext){return new ProgramFiles(this.core(c));}
  ui(c:CommandContext){return new UserInterface(this.core(c));}
  tracking(c:CommandContext){return new VersionTracking(this.core(c));}
  derive(c:CommandContext){return new Derive(this.core(c));}
  debugger(c:CommandContext){return new Debugger(this.core(c),c.profile.values);}
  /** Local target and artifact store of the non-Ghidra tools and the Work ledger. */
  workspace(c:CommandContext){const profile=this.profile(c);return profile.workspace??=new Workspace(join(analysisDirectory(c),'workspace'),c.profile.name);}
  async runtime<T>(c:CommandContext,action:()=>Promise<T>,quiescent=true):Promise<T>{
    if(quiescent){const open=(await this.core(c).contexts()).filter(r=>r.worker==='running');
      if(open.length)fail('busy','Close running Ghidra contexts before changing the runtime.',{contexts:open.map(r=>({session:r.session,target:r.target}))});}
    const profile=this.profiles.get(c.appArguments.AppDataDirectory);if(profile)await this.closeNative(profile);
    return withToolLock(c.appArguments.AppDataDirectory,'ghidra',action,c.signal);
  }
  async invalidateProfile(app: IAppArguments) {
    const directory=app.AppDataDirectory,profile=this.profiles.get(directory);
    if(this.storage?.busy(directory))fail('busy','Storage migration is in progress.');
    if(toolProfileBusy(directory))fail('busy','A tool operation is active.');
    if((await listProcesses(directory,{active:true})).length)fail('busy','The profile has active or unverified tool processes.');
    if(profile){await profile.core.dispose();await this.closeNative(profile);profile.workspace?.close();this.profiles.delete(directory);}
  }
  async releaseStorage(c:CommandContext){
    const profile=this.profiles.get(c.appArguments.AppDataDirectory);if(!profile)return;
    await profile.core.dispose();await this.closeNative(profile);profile.workspace?.close();this.profiles.delete(c.appArguments.AppDataDirectory);
  }
  /** Ends the profile's native host (its running operations finish first); the next native call starts a new one. */
  private async closeNative(profile:Profile){
    const pending=profile.native;profile.native=undefined;
    if(pending)await pending.then(n=>n.native.close?.(),()=>{});
  }
  /** Called with a profile whose workers could not be saved when the owner exits; their sessions and targets are in the error. */
  shutdownFailed?:(c:CommandContext,error:unknown)=>void;
  /**
   * The owner exits: every profile's workers and native host stop, also after another profile failed. Nobody waits for
   * the exit, so a save that failed on the way is reported to the profile's audit only.
   */
  async dispose() {
    for(const profile of this.profiles.values()){
      try{await profile.core.dispose(true);}
      catch(error){try{this.shutdownFailed?.(profile.context,error);}catch{/* the shutdown goes on */}}
      finally{await this.closeNative(profile);profile.workspace?.close();}
    }
    this.profiles.clear();
  }
}
const scoped=selectedOptions;
const at={flags:'--address <address>',description:'Explicit hexadecimal address or space:address',required:true};
function structureFields(value:unknown) {
  const source=text(value,65536);let parsed;
  try{parsed=JSON.parse(source);}catch{fail('invalid','Fields must be a JSON array of name/type objects.');}
  if(!Array.isArray(parsed)||!parsed.length||parsed.length>256)fail('invalid','Structure requires 1–256 field objects.');
  return parsed.map(value=>{const field=object(value);if(Object.keys(field).some(key=>!['name','type','offset'].includes(key)))fail('invalid','Unknown structure field property.');
    return {name:text(field.name,512),type:text(field.type,512),...(field.offset===undefined?{}:{offset:number(field.offset,2147483647)})};});
}
const paged=[
  {flags:'--limit <count>',description:'Maximum items in this page (1–100)',defaultValue:50,parse:(value:string)=>number(value,100,1)},
  {flags:'--offset <count>',description:'Skip items before this page',defaultValue:0,parse:(value:string)=>number(value,2147483647)},
];
const fields=[
  ['project','--project <name>','Project on the hub (default: the profile name)'],
  ['java','--java <path>','Java 21 JDK executable'],
  ['ghidraHome','--ghidra-home <path>',`Ghidra ${supportedGhidraVersion} installation`],
  ['mcpJar','--mcp-jar <path>','Optional override of the packaged verified GhidraMCP runtime'],
  ['nativeHosts','--native-hosts <count>','Native Ghidra host JVMs per profile; requests go to the least busy (default 2, range 1–64)'],
  ['workerHeap','--worker-heap <size>','Maximum heap of a context worker JVM (default 2g; e.g. 3072m or 8g)'],
  ['hostHeap','--host-heap <size>','Maximum heap of a native host JVM (default 4g)'],
  ['contextIdleMinutes','--context-idle-minutes <minutes>','Idle minutes after the last command before a context worker stops (default 15, range 1–1440)'],
  ['debuggerPython','--debugger-python <path>','Optional Python executable for a configured debugger offer'],
  ['windbgDir','--windbg-dir <path>','Optional Windows debugger runtime directory'],
];
/** Maximum of each numeric profile setting (minimum 1). */
const numericFields:Record<string,number>={nativeHosts:64,contextIdleMinutes:1440};
/** A JVM heap size as `-Xmx` takes it. */
const heapSize=(value:unknown)=>{const size=text(value,16).toLowerCase();if(!/^\d+[mg]$/.test(size))fail('invalid','A heap size is a number with m or g, e.g. 4g.');return size;};
const mode=(value:unknown):ToolMode|undefined=>{
  if(value===undefined)return;
  if(value!=='headless'&&value!=='gui')fail('invalid','Mode must be headless or gui.');return value;
};
/** Explicit loader choices for the first import (`formats loaders` lists what a file supports). */
function loaderInputs(o:Record<string,unknown>):LoaderInputs|undefined {
  const l:LoaderInputs={};
  if(o.language!==undefined)l.language=text(o.language,256);
  if(o.compilerSpec!==undefined){if(o.language===undefined)fail('invalid','--compiler-spec needs --language.');l.compilerSpec=text(o.compilerSpec,256);}
  if(o.imageBase!==undefined){const base=text(o.imageBase,32).replace(/^0x/i,'');if(!/^[a-f0-9]{1,16}$/i.test(base))fail('invalid','--image-base must be a hexadecimal address.');l.imageBase=base.toLowerCase();}
  if(o.loader!==undefined)l.loader=text(o.loader,512);
  if(o.loaderOptions!==undefined){
    if(o.loader===undefined)fail('invalid','--loader-options needs --loader.');
    let value:unknown;try{value=parseDomainJson(text(o.loaderOptions,16000));}catch{fail('invalid','--loader-options must be a JSON object.');}
    const options=object(value);
    for(const [name,item] of Object.entries(options))if(!['string','number','boolean'].includes(typeof item))fail('invalid','Loader option '+name+' must be a string, number or boolean.');
    l.loaderOptions=options as Record<string,string|number|boolean>;
  }
  return Object.keys(l).length?l:undefined;
}
const targetView=(target:ReturnType<Workspace['target']>)=>({target:target.id,name:target.name,binarySha256:target.binarySha256,size:target.size,createdAt:target.createdAt});

/** A comma-separated option as its non-empty trimmed items. */
const commaList=(value:unknown)=>value===undefined?[]:String(value).split(',').map(s=>s.trim()).filter(Boolean);
/** `hub targets list|set|file` (#186): targets of this profile's hub project, or of --project. */
function targetCommands(owner:Owner):CommandDefinition[] {
  const core=(c:CommandContext)=>owner.core(c),hubProject={flags:'--project <name>',description:'Hub project name or id (default: the profile hub project)'};
  return [
    command('add <file>','Upload a binary and register it as a target without importing it into Ghidra (ghidra open --target imports it when needed)',async({args,options:o},c)=>{
      const r=await core(c).addTarget(resolve(c.cwd,text(args.file,4096)),{...(o.project===undefined?{}:{project:String(o.project)}),
        change:{...(o.versionLabel!==undefined?{versionLabel:String(o.versionLabel)}:{}),...(o.tags!==undefined?{addTags:commaList(o.tags)}:{})}});
      return {project:r.project,target:r.target.id,name:r.target.name,sha256:r.target.sha256,size:r.target.size,versionLabel:r.target.versionLabel,tags:r.target.tags,
        uploaded:r.uploaded,registered:r.registered,...(r.alsoIn.length?{alsoIn:r.alsoIn,note:'This binary is also registered in '+r.alsoIn.join(', ')+'; Ghidra analysis is kept per project.'}:{})};
    },{permission:Permission.Update,options:[hubProject,{flags:'--version-label <label>',description:'Version label of the binary\'s build'},
      {flags:'--tags <tags>',description:'Comma-separated tags. Quote the list in PowerShell, e.g. --tags "a,b,c".'}]}),
    command('list','List the project\'s targets with their version label and tags; --tags and --version-label select builds',async({options:o},c)=>{
      // A target matches when it has every listed tag and, with --version, exactly that label (tags compare lower-case, labels as written).
      const tags=commaList(o.tags).map(t=>t.toLowerCase()),label=o.versionLabel===undefined?undefined:String(o.versionLabel).trim();
      return {items:(await core(c).targets(o.project===undefined?undefined:String(o.project))).filter(t=>tags.every(g=>t.tags.includes(g))&&(label===undefined||t.versionLabel===label))
        .map(t=>({target:t.id,name:t.name,versionLabel:t.versionLabel,tags:t.tags,sha256:t.sha256,size:t.size,createdAt:t.createdAt,createdBy:t.createdBy}))};
    },{permission:Permission.ReadOnly,options:[hubProject,{flags:'--tags <tags>',description:'Only targets with all these tags, comma separated'},{flags:'--version-label <label>',description:'Only targets with exactly this version label'}]}),
    command('set','Set or clear a target\'s version label and add or remove tags (shared on the hub; the binary and its history are unchanged)',async({options:o},c)=>{
      if(o.versionLabel!==undefined&&o.clearVersionLabel)fail('invalid','Use --version-label or --clear-version-label, not both.');
      const change={...(o.clearVersionLabel?{versionLabel:null}:o.versionLabel!==undefined?{versionLabel:String(o.versionLabel)}:{}),
        ...(o.addTags!==undefined?{addTags:commaList(o.addTags)}:{}),...(o.removeTags!==undefined?{removeTags:commaList(o.removeTags)}:{})};
      const t=await core(c).updateTarget(id(o.target,'--target'),change,o.project===undefined?undefined:String(o.project));
      return {target:t.id,name:t.name,versionLabel:t.versionLabel,tags:t.tags};
    },{permission:Permission.Update,options:[{flags:'--target <id>',description:'Hub target',required:true},hubProject,
      {flags:'--version-label <label>',description:'Version label of the binary\'s build (1-128 printable characters; case kept)'},
      {flags:'--clear-version-label',description:'Remove the version label'},
      {flags:'--add-tags <tags>',description:'Tags to add, comma separated (lower-cased; a-z 0-9 . _ - + :)'},
      {flags:'--remove-tags <tags>',description:'Tags to remove, comma separated'}]}),
    command('file','Download the original input of a target into the local cache (hash verified)',async({options:o},c)=>({target:id(o.target,'--target'),path:await core(c).targetFile(id(o.target,'--target'))}),
      {permission:Permission.Update,options:[{flags:'--target <id>',description:'Hub target',required:true}]}),
  ];
}
/** Core context commands: open, publish, refresh, discard, close and collection on the hub. */
function coreCommands(owner:Owner,options:Options):CommandDefinition[] {
  const core=(c:CommandContext)=>owner.core(c);
  return [
    command('open [input]','Open a file or a hub target in a session; the first machine imports and publishes version 1',async({args,options:o},c)=>{
      if(Boolean(args.input)===Boolean(o.target))fail('invalid','Supply exactly one input path or --target.');
      const session=text(o.session),loader=loaderInputs(o);
      const opened=await core(c).open({...(args.input?{file:resolve(c.cwd,text(args.input,4096))}:{target:id(o.target,'--target')}),session:session==='new'?session:id(session,'--session'),
        analysis:o.analysis===true,...(mode(o.mode)?{mode:mode(o.mode)!}:{}),...(loader?{loader}:{}),
        ...(typeof o.project==='string'&&o.project?{project:o.project}:{})});
      // Before research starts: a program Ghidra has not analyzed answers Listing reads with almost nothing (#213).
      // The context is open already; a failed read only leaves the state out, so the caller still gets its session.
      const listing=await owner.research(c).listing({session:opened.session,target:opened.target}).catch(()=>undefined);
      return listing?{...opened,listing}:opened;
    },{permission:Permission.Update,options:[{flags:'--session <id>',description:'Use new for independent work, or an existing session',required:true},
      {flags:'--project <name>',description:'Hub project (default: the profile hub project); later commands on this session and target use it'},
      {flags:'--target <id>',description:'Open a registered target instead of supplying a file'},
      {flags:'--mode <mode>',description:'headless (default) or gui'},
      {flags:'--analysis',description:'First import only. Publish the raw version, analyze the copy and merge. Existing programs report skipped. Use ghidra analysis run to analyze explicitly.'},
      {flags:'--no-analysis',description:'Skip initial automatic analysis (the default); later: ghidra analysis run, for the whole program or selected blocks'},
      {flags:'--language <id>',description:'Loader language when this machine imports the target first (e.g. x86:LE:32:default)'},
      {flags:'--compiler-spec <id>',description:'Compiler spec for --language'},
      {flags:'--image-base <address>',description:'Image base applied at the first import'},
      {flags:'--loader <name>',description:'Installed loader name or class from formats loaders'},
      {flags:'--loader-options <json>',description:'Named primitive loader options; requires --loader'}]}),
    command('status','Without selectors: Ghidra runtime readiness. With --session/--target: checkout version, latest version, modified flag and worker',({options:o},c)=>{
      if(o.session===undefined&&o.target===undefined)return new RuntimeManager(c).status();
      if(o.session===undefined||o.target===undefined)fail('invalid','Supply both --session and --target, or neither for runtime status.');
      return core(c).status(scope(o));
    },{permission:Permission.ReadOnly,options:scoped.map(({required:_,...option})=>option)}),
    command('save','Save the worker\'s program into the working copy',({options:o},c)=>core(c).saveWorkingCopy(scope(o)),{permission:Permission.Update,options:scoped}),
    command('save-all','Save every running context of a session into its working copy',({options:o},c)=>core(c).saveAll(id(o.session,'--session')),
      {permission:Permission.Update,options:[{flags:'--session <id>',description:'Session whose contexts are saved',required:true}]}),
    command('diagnostics','Hub, native runtime and worker state',[
      command('lifecycle','Hub availability, native runtime and the contexts and workers of this machine',({options:o},c)=>{
        if((o.session===undefined)!==(o.target===undefined)&&o.target!==undefined)fail('invalid','--target needs --session.');
        return core(c).diagnostics(o.session===undefined?undefined:{session:id(o.session,'--session'),target:o.target===undefined?'':id(o.target,'--target')});
      },{permission:Permission.ReadOnly,options:scoped.map(({required:_,...option})=>option)}),
    ]),
    command('merge','Publish the working copy with Ghidra\'s merge; an unmodified copy returns unchanged',async({options:o},c)=>{
      const s=scope(o),r=await core(c).merge(s,{...(o.comment===undefined?{}:{comment:text(o.comment,4096)}),close:Boolean(o.close)});
      // Agents stop after publishing; an open session keeps its copy leased for hours instead of returning it to the pool (#201).
      return o.close?r:{...r,next:`When this task is done: insight-cli ghidra close --session ${s.session} --target ${s.target} (not --release: the copy is reused)`};
    },
      {permission:Permission.Update,options:[...scoped,{flags:'--comment <text>',description:'Check-in comment'},{flags:'--close',description:'Close after publishing; the copy stays for the next --session new'}]}),
    command('refresh','Merge newer published versions into the working copy',({options:o},c)=>core(c).refresh(scope(o)),{permission:Permission.Update,options:scoped}),
    command('changes','Unpublished changes of a working copy: compare shows them, discard drops them',[
      command('discard','Drop local changes and check out the latest version again',({options:o},c)=>core(c).discard(scope(o)),{permission:'Destructive',options:scoped}),
    ]),
    command('close','Stop the context worker; the copy stays for the next --session new. --release ends the checkout and deletes the copy',({options:o},c)=>core(c).close(scope(o),{release:Boolean(o.release),force:Boolean(o.force),kill:Boolean(o.kill)}),
      {permission:Permission.Update,options:[...scoped,{flags:'--release',description:'End the checkout and delete the working copy'},{flags:'--force',description:'With --release, discard unpublished changes'},
        {flags:'--kill',description:'End a worker that does not answer (e.g. a script that does not stop) at once; edits since its last save are lost'}]}),
    command('gc','Release unmodified copies, closed or open, unused for a day, and cached binaries no open context uses (open runs it hourly)',({options:o},c)=>core(c).gc({dryRun:Boolean(o.dryRun)}),
      {permission:Permission.Update,options:[{flags:'--dry-run',description:'Report what would be removed'}]}),
  ];
}
/** Hand-written research leaves; the pinned query/mutation catalogs add the rest. */
function researchCommands(owner:Owner):CommandDefinition[] {
  const research=(c:CommandContext)=>owner.research(c);
  return [
    command('strings','Read defined strings',[
      command('search','Find literal text in defined string data; undefined literals: analysis search-byte-patterns',({options:o},c)=>{
        const needle=o.contains??o.query??o.text;if(needle===undefined)fail('invalid','Pass the text to find with --contains <text>.');
        return research(c).strings(scope(o),text(needle,4096),number(o.limit,100,1),number(o.offset,2147483647));
      },{permission:Permission.ReadOnly,options:[...scoped,{flags:'--contains <text>',description:'Literal case-insensitive substring'},{flags:'--query <text>',description:'Same as --contains'},{flags:'--text <text>',description:'Same as --contains'},...paged]}),
    ]),
    command('xrefs','Follow cross references',[
      command('to','Find incoming references and their functions; --import CreateFileA finds the callers of an API',async({options:o},c)=>{
        if((o.address===undefined)===(o.import===undefined))fail('invalid','Supply exactly one --address or --import.');
        const who=scope(o),r=research(c),to=o.import===undefined?address(o.address):await r.importAddress(who,text(o.import,512));
        const result=await r.xrefs(who,to,number(o.limit,100,1),number(o.offset,2147483647));
        return o.import===undefined?result:{...result,import:{name:o.import,address:to}};
      },{permission:Permission.ReadOnly,options:[...scoped,{...at,required:false},{flags:'--import <name>',description:'Exact name of an imported function (e.g. CreateFileA) instead of --address'},...paged],
        examples:['ghidra xrefs to --session S --target T --import CreateFileA','ghidra xrefs to --session S --target T --address 0x140002444']}),
    ]),
    command('types','Read and edit data types',[
      command('struct-layout','Read a structure layout',({options:o},c)=>research(c).read(scope(o),'/get_struct_layout',{struct_name:text(o.name,512)})
        .then(value=>({...scope(o),value})),{permission:Permission.ReadOnly,options:[...scoped,{flags:'--name <name>',description:'Structure name',required:true}]}),
      command('create-struct','Create a structure in the working copy',({options:o},c)=>{
        const who=scope(o),name=text(o.name,512),fields=structureFields(o.fields);
        if(o.replacePlaceholder)return research(c).mutate(who,'/sdk/type-structure',{path:name.startsWith('/')?name:'/'+name,fields,packing:-1,alignment:0,replace_placeholder:true});
        return research(c).mutate(who,'/create_struct',{name,fields});
      },{permission:Permission.Update,options:[...scoped,{flags:'--name <name>',description:'New structure name',required:true},
        {flags:'--fields <json>',description:'Array of {name,type,offset?}',required:true},{flags:'--replace-placeholder',description:'Replace only an existing empty structure'}]}),
    ]),
    command('memory','Read or edit memory blocks',[
      command('list','Read bounded memory blocks',({options:o},c)=>research(c).read(scope(o),'/list_program_items',{kind:'segments',limit:number(o.limit,100,1),offset:number(o.offset,2147483647)})
        .then(value=>({...scope(o),value})),{permission:Permission.ReadOnly,options:[...scoped,...paged]}),
      command('create-block','Create an initialized/uninitialized or overlay block',({options:o},c)=>{
        const parameters:Record<string,unknown>={name:text(o.name,512),address:address(o.address),
          ...(o.size===undefined?{}:{size:number(o.size,16777216,1)}),read:o.read!==false,write:o.write!==false,execute:Boolean(o.execute),
          initialized:o.initialized!==false,overlay:Boolean(o.overlay),volatile:Boolean(o.volatile),comment:o.comment===undefined?'':text(o.comment,16000),
          fill_byte:o.fillByte===undefined?0:number(o.fillByte,255),...(o.bytesHex===undefined?{}:{bytes_hex:o.bytesHex}),...(o.bytesBase64===undefined?{}:{bytes_base64:o.bytesBase64})};
        parameters.size=blockContent(parameters).size;
        return research(c).mutate(scope(o),'/create_memory_block',parameters);
      },{permission:Permission.Update,options:[...scoped,at,{flags:'--name <name>',description:'Memory block name',required:true},
        {flags:'--size <bytes>',description:'Positive size up to 16 MiB; defaults to content length'},
        {flags:'--bytes-hex <hex>',description:'Initial bytes in hexadecimal; remainder uses fill-byte'},
        {flags:'--bytes-base64 <base64>',description:'Initial bytes as canonical padded base64'},
        {flags:'--fill-byte <byte>',description:'Fill byte from 0 to 255',defaultValue:0},
        {flags:'--initialized <boolean>',description:'false creates uninitialized memory',defaultValue:true,parse:(v:string)=>{if(v!=='true'&&v!=='false')fail('invalid','initialized must be true or false.');return v==='true';}},
        {flags:'--overlay',description:'Create a distinct overlay address space'},
        {flags:'--volatile',description:'Mark memory volatile'},{flags:'--comment <text>',description:'Block comment'},
        {flags:'--no-read',description:'Disable read permission'},{flags:'--no-write',description:'Disable write permission'},
        {flags:'--execute',description:'Enable execution permission'}]}),
    ]),
    command('functions','Read or name functions',[
      command('decode','Decode executable bytes without defining instructions or functions',async({options:o},c)=>{
        const who=scope(o),at=address(o.address),maxBytes=number(o.maxBytes??64,4096,1),maxInstructions=number(o.maxInstructions??16,256,1);
        return {...who,value:decodedInstructions(await research(c).read(who,'/decode_instructions',{address:at,max_bytes:maxBytes,max_instructions:maxInstructions}),at,maxBytes,maxInstructions)};
      },{permission:Permission.ReadOnly,options:[...scoped,at,{flags:'--max-bytes <count>',description:'Read 1–4096 executable bytes',defaultValue:64},{flags:'--max-instructions <count>',description:'Decode at most 1–256 instructions',defaultValue:16}]}),
      command('set-function-prototype','Set a C prototype and optional explicit compiler-supported calling convention',({options:o},c)=>research(c).mutate(scope(o),'/set_function_prototype',{function_address:address(o.address),prototype:text(o.prototype,16000),
          ...(o.callingConvention===undefined?{}:{calling_convention:text(o.callingConvention,512)})}),
        {permission:Permission.Update,options:[...scoped,at,{flags:'--prototype <signature>',description:'Complete C prototype',required:true},
          {flags:'--calling-convention <name>',description:'Explicit convention supported by the selected compiler specification'}]}),
      command('get','Read a function and entry comments',({options:o},c)=>research(c).function(scope(o),address(o.address)),{permission:Permission.ReadOnly,options:[...scoped,at]}),
      command('decompile','Read one decompiled function; the same result as functions inspect --function <address> --fields entry_point,signature,decompiled_code',({options:o},c)=>{
        const limit=number(o.limitChars??16000,Number.MAX_SAFE_INTEGER,1),who=scope(o);
        const result=research(c).inspectFunctions(who,{function:address(o.address),fields:'entry_point,signature,decompiled_code'},{limit,offset:number(o.offsetChars??0,Number.MAX_SAFE_INTEGER),total:limit});
        if(!o.brief)return result;
        // Only what an agent reads: the name, the signature and the code; nextOffset when the code continues.
        return result.then(r=>{const v=object((r as {value?:unknown}).value),text=v.text===undefined?{}:object(v.text);
          // `truncated` also stays set when Ghidra cut the text itself; past its end there is nothing more to read.
          const more=Number(text.nextOffset)<Number(text.totalCharacters);
          return {...who,name:v.name,address:v.address,signature:v.signature,code:v.decompiled_code,...(more?{nextOffset:text.nextOffset,
            next:`insight-cli ghidra functions decompile --session ${o.session} --target ${o.target} --address ${o.address} --brief --offset-chars ${text.nextOffset}${limit===16000?'':` --limit-chars ${limit}`}`}:{}),
            ...(text.sourceTruncated?{decompilerTruncated:true}:{})};});
      },{permission:Permission.ReadOnly,options:[...scoped,at,{flags:'--brief',description:'Only the name, signature and code (next: the command for the rest when the code is cut)'},{flags:'--limit-chars <count>',description:'Unicode characters to return; text.nextOffset continues',defaultValue:16000},{flags:'--offset-chars <count>',description:'Skip Unicode characters in the returned native text',defaultValue:0}],
        examples:['ghidra functions decompile --session S --target T --address 0x140002444 --brief']}),
      command('rename','Rename a function in the working copy',({options:o},c)=>{
        const name=text(o.name,512);if(name!==name.trim())fail('invalid','Function name may not have leading or trailing whitespace.');
        return research(c).edit(scope(o),address(o.address),'function.name',name);
      },{permission:Permission.Update,options:[...scoped,at,{flags:'--name <name>',description:'Desired function name',required:true}]}),
    ]),
    command('comments','Read or edit listing comments',[
      command('get','Read one kind or all five fields',({options:o},c)=>research(c).comment(scope(o),address(o.address),o.kind===undefined?undefined:commentKind(o.kind)),
        {permission:Permission.ReadOnly,options:[...scoped,at,{flags:'--kind <kind>',description:'eol, pre, post, plate or repeatable'}]}),
      command('set','Set a comment in the working copy or clear it',({options:o},c)=>{
        if(Boolean(o.clear)===(o.text!==undefined))fail('invalid','Supply exactly one --text or --clear.');
        return research(c).edit(scope(o),address(o.address),`comment.${commentKind(o.kind)}`,o.clear?null:scalarText(o.text));
      },{permission:Permission.Update,options:[...scoped,at,{flags:'--kind <kind>',description:'eol, pre, post, plate or repeatable',required:true},
        {flags:'--text <text>',description:'The whole new comment of this kind (it replaces the old one; to add, start from comments get); empty clears it'},{flags:'--clear',description:'Clear this comment to null'}]}),
    ]),
  ];
}

type SessionRow={session:string;target:string;name?:string;project?:string;state:string;worker:string;lastUse:string;lease?:string;keptAsideReason?:string};
/** The few lines an agent needs before anything else, shown after the root and `ghidra` help. */
const ghidraRecipe=[
  'skill insight-ghidra                                 # read first: sessions, publishing, the copy pool',
  'ghidra open --target <id> --session new             # one session per task; keep the session id it returns',
  'ghidra functions search --session <s> --target <id> --name-pattern main',
  'ghidra comments set --session <s> --target <id> --address 0x401000 --kind plate --text "..."   # edits stay local',
  'ghidra merge --session <s> --target <id> --comment "what changed"   # publish edits to other agents',
  'ghidra close --session <s> --target <id>            # when done; not --release, the next --session new reuses the copy',
];
/** The hub command tree. Until the hub module lands its stub throws; the rest of the CLI stays usable. */


export function createDefinition(options: Options = {}): CliDefinition {
  const owner=new Owner(options),audit=new ActivityAudit();
  owner.shutdownFailed=(c,error)=>audit.shutdownFailed(c,error);
  const storage=new AnalysisStorage(options.runtime?.profileStore,c=>owner.releaseStorage(c));owner.storage=storage;
  const research=(c:CommandContext)=>owner.research(c),workspace=(c:CommandContext)=>owner.workspace(c);
  const ghidra=extendQueries(extendQueries(extendQueries([...coreCommands(owner,options),...researchCommands(owner)],queryCommands(research)),mutationCommands(research)),
    [...codeReferenceCommands(research),...coverageCommands(research),...stringAnchorCommands(research),...contextDiagnosticCommands(research),...sdkCommands(research),...crossCommands(research),
      ...extensionCommands(c=>new Extensions(join(analysisDirectory(c),'workspace'))),...programFileCommands(c=>owner.files(c)),...uiCommands(c=>owner.ui(c)),...trackingCommands(c=>owner.tracking(c)),...deriveCommands(c=>owner.derive(c)),...debuggerCommands(c=>owner.debugger(c)),...utilityCommands(),...runtimeCommands((c,action,quiescent)=>owner.runtime(c,action,quiescent))]);
  const definition:CliDefinition={
    name:'insight-cli',applicationId:'insight-cli',version:packageVersion,
    description:'Reverse-engineering toolbox with shared Ghidra analysis through a hub.\nAgents: read `insight-cli skill insight-ghidra` before using Ghidra, `insight-cli skill insight-re` for research in general.',
    examples:ghidraRecipe,
    // Disposed in reverse: the owner stops its workers while the audit can still record a failed save.
    resources:[audit,owner],permissions:{categories:[{name:'Destructive',description:'Explicit deletion or replacement of retained research data',enabledByDefault:false}]},...(options.runtime?{runtime:options.runtime}:{}),
    profile:{fields:fields.map(([name,flags,description])=>({name:name!,flags:flags!,description:description!,
      ...(name! in numericFields?{normalize:(value:unknown)=>number(value,numericFields[name!]!,1)}:{}),
      ...(name==='workerHeap'||name==='hostHeap'?{normalize:heapSize}:{})}))},
    builtins:[skillCommand()],
    commands:[
      ...workCommands((c,action)=>action(workspace(c)),c=>(options.hub??connectHub)(c)),
      ...artifactsCommands(),
      ...diagnosticsCommands(workspace),
      ...llvmCommands(workspace),
      ...dieCommands(workspace),
      ...lldbCommands(workspace),
      ...windbgCommands(workspace),
      ...procmonCommands(),
      ...dnspyCommands(workspace),
      ...tsharkCommands(workspace),
      ...trafficCommands(),
      ...mitmproxyCommands(workspace),
      ...straceCommands(workspace),
      ...fridaCommands(workspace),
      ...sevenzipCommands(workspace),
      ...ilspyCommands(workspace),
      ...binaryCommands(workspace),
      ...captureCommands(workspace),
      ...toolProcessCommands({},toolboxCommands()),
      command('targets','Inspect local tool inputs',[
        command('add <input>','Consume input without starting a tool',async({args},c)=>targetView(await workspace(c).importTarget(resolve(c.cwd,text(args.input,4096)))),{permission:Permission.Update}),
        command('list','List known inputs',({options:o},c)=>{
          const items=workspace(c).targets(number(o.limit,100,1),number(o.offset,2147483647));
          return {items:items.map(targetView),offset:o.offset,limit:o.limit,truncated:items.length===o.limit};
        },{permission:Permission.ReadOnly,options:paged}),
        command('show <target>','Show an input identity',({args},c)=>targetView(workspace(c).target(id(args.target,'target'))),{permission:Permission.ReadOnly}),
      ]),
      command('sessions','Ghidra sessions on this machine',[
        command('list','List sessions and their contexts; --target or --session narrow it',async({options:o},c)=>{
          // Each context's state and, for a pooled copy, its lease (#201): who works where, and what the next open can take.
          const sessions=new Map<string,Awaited<ReturnType<Coordinator['contexts']>>>();
          for(const r of await owner.core(c).contexts(o.session===undefined?undefined:id(o.session,'--session')))
            if(o.target===undefined||r.target===o.target)sessions.set(r.session,[...sessions.get(r.session)??[],r]);
          return {items:[...sessions].map(([session,contexts])=>({session,targets:contexts.map(r=>r.target),
            contexts:contexts.map(r=>({target:r.target,name:r.name,project:r.project,state:r.closedAt?'closed':'open',worker:r.worker,lastUse:r.lastUse,...pooled(r)}))}))};
        },{permission:Permission.ReadOnly,options:[{flags:'--session <id>',description:'Only this session'},{flags:'--target <id>',description:'Only contexts of this target'}],
          // One line per context, newest first; JSON keeps the per-session shape.
          view:tableView<SessionRow,{items:{session:string;contexts:Omit<SessionRow,'session'>[]}[]}>({
            rows:x=>x.items.flatMap(s=>s.contexts.map(r=>({session:s.session,...r}))).sort((a,b)=>b.lastUse.localeCompare(a.lastUse)),
            columns:[{header:'Session',value:r=>r.session},{header:'Program',value:r=>r.name??r.target},{header:'Project',value:r=>r.project??''},
              {header:'State',value:r=>r.state},{header:'Worker',value:r=>r.worker},{header:'Lease',value:r=>r.lease?r.lease+(r.keptAsideReason?' ('+r.keptAsideReason+')':''):''},
              {header:'Last use',value:r=>r.lastUse}],empty:'No sessions on this machine.'})}),
        command('status <session>','List the contexts of one session',async({args},c)=>{
          const session=id(args.session,'session'),contexts=await owner.core(c).contexts(session);
          return {session,contexts:contexts.map(r=>({target:r.target,name:r.name,project:r.project,sha256:r.sha256,mode:r.mode,state:r.closedAt?'closed':'open',worker:r.worker,lastUse:r.lastUse,...pooled(r)}))};
        },{permission:Permission.ReadOnly}),
      ]),
      hubCommands(targetCommands(owner)),
      command('ghidra','Shared Ghidra analysis: one working copy per session and target (agents: insight-cli skill insight-ghidra)',ghidra,{examples:ghidraRecipe}),
    ],
  };
  return {...definition,commands:[...[...(definition.commands??[]).map(e=>storage.wrap(e)),storage.commands()].map(e=>audit.wrap(e)),audit.commands()]};
}
export const createInsightCli=(options:Options={})=>createCli(createDefinition(options));
