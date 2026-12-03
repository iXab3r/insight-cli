import {workCommands} from './work/commands.js';
import {ghidraBudget} from './budgets.js';
import {captureCommands} from './capture.js';
import {binaryCommands} from './binary.js';
import {skillCommand,toolboxCommands} from './toolbox.js';
import {listProcesses} from './tool-runtime/supervisor.js';
import {migrationProcessBlockers} from './legacy-migration.js';
import {diagnosticsCommands} from './dotnet-diagnostics.js';
import {fridaCommands} from './frida.js';
import {mitmproxyCommands} from './mitmproxy.js';
import {tsharkCommands} from './tshark.js';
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
import {ghidraProcessHooks} from './ghidra-processes.js';
import {withToolLock,toolProfileBusy} from './tool-runtime/store.js';
import { command, createCli, Permission, CliError, ProfileStore, type CommandDefinition, type CliDefinition, type CliRuntime, type CommandContext, type IAppArguments } from '@eyeauras/cli-factory';
import { join, resolve } from 'node:path';
import { readFile, readdir } from 'node:fs/promises';
import { existsSync } from 'node:fs';
import { Workspace } from './workspace.js';
import { GhidraContexts, type ToolMode } from './contexts.js';
import { nativeInputs } from './native-inputs.js';
import { Research, type ResearchBackend, scope, address, commentKind, scalarText, number } from './research.js';
import { fail, id, text, digest, object } from './model.js';
import {queryCommands,extendQueries} from './queries.js';
import {decodedInstructions} from './decode-results.js';
import {mutationCommands} from './mutations.js';
import {crossCommands} from './cross.js';
import {Administration,administrationCommands} from './administration.js';
import {Lifecycle,lifecycleCommands} from './lifecycle.js';
import {utilityCommands} from './utility.js';
import {Projects,projectCommands} from './projects.js';
import {UserInterface,uiCommands,pluginCommands} from './ui.js';
import {Debugger,debuggerCommands} from './debugger.js';
import {Archive,archiveCommands} from './archive.js';
import {blockContent} from './memory-inputs.js';
import {verifyMutation} from './mutation-effects.js';
import {sdkCommands} from './sdk.js';
import {SdkFiles,sdkFileCommands} from './sdk-files.js';
import {parseDomainJson} from './json.js';
import {VersionTracking,trackingCommands} from './version-tracking.js';
import {Extensions,extensionCommands,extensionState,extensionInventoryCommands,managedExtensions} from './extensions.js';
import {Synchronization,synchronizationCommands} from './sync-policy.js';
import {artifactsCommands} from './saved-materials.js';
import {RuntimeManager,runtimeCommands,runtimeProcesses} from './runtime-manager.js';
import {packageVersion} from './package-version.js';
import {runtimeSelection} from './runtime-selection.js';
import {AnalysisStorage,analysisDirectory} from './analysis-storage.js';
import {codeReferenceCommands} from './code-references.js';
import {stringAnchorCommands} from './string-anchors.js';
import {contextDiagnosticCommands} from './context-diagnostics.js';
import {traceCommand} from './internal-timing.js';
import {withWorkerLeases} from './worker-lease.js';
import {ActivityAudit} from './audit-commands.js';
import {timedBackend} from './timed-backend.js';
import {readInitialProgress} from './initial-progress.js';

export interface Options {
  runtime?: CliRuntime;
  /** Offline fixture seam; production uses owned native Ghidra contexts. */
  backend?: (workspace: Workspace, context: CommandContext)=>ResearchBackend|Promise<ResearchBackend>;
}
interface ProfileOwner {
  workspace: Workspace; tasks: Map<string,Promise<unknown>>; backend?: Promise<ResearchBackend>; configuration: string;
}
const bindingFields=['java','ghidraHome','mcpJar','mcpJarSha256','server','repository','readerUser','publisherUser','maxContexts','debuggerPython','windbgDir','archiveUrl'];
class Owner {
  storage?:AnalysisStorage;
  private readonly profiles=new Map<string,ProfileOwner>();
  private readonly runtimeChanging=new Set<string>();
  private openSequence=0;
  async runtime<T>(c:CommandContext,action:()=>Promise<T>,quiescent=true):Promise<T>{
    const directory=c.appArguments.AppDataDirectory;
    if(this.runtimeChanging.has(directory))fail('busy','Another runtime operation is in progress.');
    const current=this.profiles.get(directory);
    if(quiescent&&current?.tasks.size)fail('busy','Research operations are in progress; finish them before managing the runtime.');
    this.runtimeChanging.add(directory);
    try{
      if(!quiescent)return await action();
      if(current)await (await current.backend)?.quiesce?.();
      const processes=await runtimeProcesses(directory);if(processes.length)fail('busy','Close Ghidra contexts and stop the owned server before changing or checking the runtime.',{processes});
      if(current){await (await current.backend)?.dispose();current.workspace.close();this.profiles.delete(directory);}
      return await withToolLock(directory,'ghidra',action,c.signal);
    }finally{this.runtimeChanging.delete(directory);}
  }
  constructor(private readonly options: Options) {}
  selected(c: CommandContext) {
    const directory=c.appArguments.AppDataDirectory;
    if(this.runtimeChanging.has(directory))fail('busy','Runtime preparation is in progress.');
    const root=analysisDirectory(c);
    const configuration=digest({analysisDirectory:root,runtime:runtimeSelection(directory,root),profile:Object.fromEntries(bindingFields.map(key=>[key,c.profile.values[key]])),extensions:extensionState(join(root,'workspace')).modules.filter(m=>m.enabled).map(m=>[m.name,m.sha256])});
    let profile=this.profiles.get(directory);
    if(!profile) {
      profile={workspace:new Workspace(join(root,'workspace'),c.profile.name),tasks:new Map(),configuration};
      this.profiles.set(directory,profile);
    }
    if(profile.configuration!==configuration)fail('binding','Runtime profile changed; stop the IPC owner before reopening its saved workspace.');
    const selected=profile;
    const backend=async()=>{
      if(!selected.backend)selected.backend=Promise.resolve(this.options.backend?
        this.options.backend(selected.workspace,c):nativeInputs(c.profile.values,selected.workspace.directory,c).then(inputs=>new GhidraContexts(selected.workspace,inputs,c)))
        .catch(error=>{selected.backend=undefined;throw error;});
      const result=await selected.backend;
      if(result instanceof GhidraContexts)await managedExtensions(selected.workspace.directory);
      return timedBackend(result instanceof GhidraContexts?result.fork(c):result);
    };
    const research=new Research(profile.workspace,backend,profile.tasks);
    return {workspace:profile.workspace,research,synchronization:new Synchronization(profile.workspace,research,async()=>{
      const store=this.options.runtime?.profileStore??new ProfileStore({applicationId:c.appArguments.AppName,appArguments:c.appArguments});
      if(!(await store.getPermissions(c.profile.name))?.includes(Permission.Update))throw new CliError('Automatic synchronization requires the current Factory Update permission.',{code:'permission.denied',next:[['permissions','grant','Update']]});
    }),administration:new Administration(profile.workspace,backend,profile.tasks),lifecycle:new Lifecycle(profile.workspace,research,backend),projects:new Projects(profile.workspace,backend,research,profile.tasks),sdkFiles:new SdkFiles(profile.workspace,research,backend),tracking:new VersionTracking(profile.workspace,research,backend,profile.tasks),ui:new UserInterface(profile.workspace,research,backend),debugger:new Debugger(profile.workspace,research,backend),archive:new Archive(profile.workspace,research,backend,c),backend};
  }
  async openCommand<T>(c:CommandContext,action:(selected:ReturnType<Owner['selected']>)=>Promise<T>):Promise<T>{
    const selected=this.selected(c),tasks=this.profiles.get(c.appArguments.AppDataDirectory)!.tasks;
    // Register before the first await, including import before a context/task exists.
    const key='open-command:'+ ++this.openSequence,task=Promise.resolve().then(()=>action(selected));
    tasks.set(key,task);
    try{return await task;}finally{tasks.delete(key);}
  }
  migrate(c:CommandContext,target:string|undefined,dryRun:boolean){
    return this.maintain(c,'migration',dryRun,async backend=>{
      if(!backend.migrate)fail('unsupported','The selected backend cannot migrate native Ghidra models.');return backend.migrate(target,dryRun);
    });
  }
  collect(c:CommandContext,dryRun:boolean){
    return this.maintain(c,'garbage collection',dryRun,async backend=>{
      if(!backend.collect)fail('unsupported','The selected backend cannot collect retained storage.');return backend.collect(dryRun);
    });
  }
  /** Exclusive maintenance: no research task, native worker or uncertain helper may overlap it. */
  private async maintain<T>(c:CommandContext,name:string,dryRun:boolean,action:(backend:ResearchBackend)=>Promise<T>):Promise<T>{
    if(!dryRun){const store=this.options.runtime?.profileStore??new ProfileStore({applicationId:c.appArguments.AppName,appArguments:c.appArguments});
      if(!(await store.getPermissions(c.profile.name))?.includes('Destructive'))throw new CliError('Explicit Ghidra '+name+' requires Destructive permission.',{code:'permission.denied',next:[['permissions','grant','Destructive']]});}
    const selected=this.selected(c),profile=this.profiles.get(c.appArguments.AppDataDirectory)!;
    if(profile.tasks.size)fail('busy','Finish research operations before '+name+'.');
    this.runtimeChanging.add(c.appArguments.AppDataDirectory);
    try{
      // Idle services and idle warm workers hold saved work only; held ones keep the refusal below.
      await (await selected.backend()).quiesce?.();
      // A missing private-worker receipt does not prove an interrupted native helper stopped.
      const helpers=await migrationProcessBlockers(c.appArguments.AppDataDirectory);
      const workers=(await runtimeProcesses(analysisDirectory(c),c.appArguments.AppDataDirectory)).filter(p=>p.kind!=='server');
      if(helpers.length||workers.length)fail('busy','Stop or reconcile retained Ghidra workers and native helpers before '+name+'; no takeover is performed.',{helpers,workers});
      return await action(await selected.backend());
    }
    finally{this.runtimeChanging.delete(c.appArguments.AppDataDirectory);}
  }
  async invalidateProfile(app: IAppArguments) {
    const directory=app.AppDataDirectory,profile=this.profiles.get(directory);
    if(this.storage?.busy(directory))fail('busy','Storage migration is in progress.');
    if(this.runtimeChanging.has(directory))fail('busy','Runtime preparation is in progress; finish it before changing or deleting the profile.');
    // Idle services and idle warm workers of this owner hold no work; held ones keep the refusals below.
    if(profile&&!profile.tasks.size)await (await profile.backend)?.quiesce?.();
    if(toolProfileBusy(directory))fail('busy','A tool operation is active.');
    if((await listProcesses(directory)).some(r=>!['exited','failed'].includes(r.state)))fail('busy','The profile has active or unverified tool processes.');
    const materials=await readdir(join(directory,'materials')).catch(error=>{if(error.code==='ENOENT')return [];throw error;});
    if(existsSync(join(directory,'storage','migration.json'))||existsSync(join(directory,'workspace','workspace.sqlite'))||materials.length)
      fail('blocked','Profile has retained research data; preserve its workspace and materials before deleting or reconfiguring it.');
    if(profile) {await (await profile.backend)?.dispose();profile.workspace.close();this.profiles.delete(directory);}
  }
  /** Idle services and idle warm workers of an otherwise idle profile owner hold no work and may stop. */
  async quiesceProfile(c:CommandContext){const profile=this.profiles.get(c.appArguments.AppDataDirectory);if(profile&&!profile.tasks.size)await (await profile.backend)?.quiesce?.();}
  async releaseStorage(c:CommandContext){
    const directory=c.appArguments.AppDataDirectory,profile=this.profiles.get(directory);
    if(!profile)return;
    if(profile.tasks.size)fail('busy','Research commands are active.');
    await (await profile.backend)?.dispose();profile.workspace.close();this.profiles.delete(directory);
  }
  async dispose() {
    for(const profile of this.profiles.values()) {
      await Promise.allSettled([...profile.tasks.values()]);
      try {await (await profile.backend)?.dispose();}finally{profile.workspace.close();}
    }
    this.profiles.clear();
  }
}
const scoped=[
  {flags:'--session <id>',description:'Select the durable research session',required:true},
  {flags:'--target <id>',description:'Select the immutable input target',required:true},
];
const at={flags:'--address <address>',description:'Explicit hexadecimal address or space:address',required:true};
const request={flags:'--request-id <id>',description:'Retrieve the same changing intent after a lost response'};
const resolveOptions=[{flags:'--resolve-conflict',description:'Legacy scalar resolution only; native conflicts require Ghidra decisions'},
  {flags:'--expect-shared <value>',description:'Shared value used for this resolution'},
  {flags:'--expect-shared-null',description:'Expect the shared comment to be absent'}];
function resolution(options:Record<string,unknown>) {
  const expected=options.expectShared!==undefined,absent=Boolean(options.expectSharedNull);
  if(!options.resolveConflict) {
    if(expected||absent)fail('invalid','Shared expectation requires --resolve-conflict.');return;
  }
  if(expected===absent)fail('invalid','Resolution needs exactly one --expect-shared or --expect-shared-null.');
  return {expectedShared:absent?null:scalarText(options.expectShared)};
}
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
  ['java','--java <path>','Java 21 JDK executable'],
  ['ghidraHome','--ghidra-home <path>','Ghidra 12.1.2 installation'],
  ['mcpJar','--mcp-jar <path>','Optional override of the packaged verified GhidraMCP runtime'],
  ['mcpJarSha256','--mcp-jar-sha256 <sha>','Expected runtime artifact digest'],
  ['server','--server <origin>','External Ghidra Server origin (omit for local startup)'],
  ['repository','--repository <name>','Repository on the external server'],
  ['readerUser','--reader-user <name>','Read-only external account'],
  ['publisherUser','--publisher-user <name>','External publication account'],
  ['initialImportSeconds','--initial-import-seconds <seconds>','Initial import/analysis budget (default 3600, range 1–86400 seconds)'],
  ['saveSeconds','--save-seconds <seconds>','Native save/export budget (default 120, range 1–3600 seconds)'],
  ['maxContexts','--max-contexts <count>','Concurrent contexts (default 4, maximum 16)'],
  ['contextIdleMinutes','--context-idle-minutes <minutes>','Idle minutes after the last command before a context worker stops itself (default 15, range 1–1440)'],
  ['debuggerPython','--debugger-python <path>','Optional Python executable for a configured debugger offer'],
  ['windbgDir','--windbg-dir <path>','Optional Windows debugger runtime directory'],
  ['archiveUrl','--archive-url <url>','Explicit archive service base URL (disabled by default)'],
];
const mode=(value:unknown):ToolMode|undefined=>{
  if(value===undefined)return;
  if(value!=='headless'&&value!=='gui')fail('invalid','Mode must be headless or gui.');return value;
};
const targetView=(target:ReturnType<Workspace['target']>)=>({target:target.id,name:target.name,binarySha256:target.binarySha256,size:target.size,createdAt:target.createdAt});
function scopedFailures(entry:CommandDefinition,owner:Owner,parents:string[]=[]):CommandDefinition {
  const path=[...parents,entry.name.split(' ')[0]!],name=path.join(' ');
  const run=entry.run;
  return {...entry,...(entry.children?{children:entry.children.map(child=>scopedFailures(child,owner,path))}:{}),...(run?{run:async(input,c)=>{
    const execute=async()=>{
    try{
      let selected;try{selected=scope(input.options);if(selected.session==='new')selected=undefined;}catch{}
      if(!selected)return await run(input,c);
      // Progress reads an atomic observation; it must remain available while open
      // holds this context's research boundary for a long native import.
      if(path[1]==='progress')return await run(input,c);
      const services=owner.selected(c);
      // First open of an already known target reserves its context inside Research.open.
      // Existing contexts still use the command boundary to order automatic sync phases.
      if(path[1]==='open')try{services.workspace.context(selected);}catch(error){
        if(error instanceof CliError&&error.code==='coordinator.notFound')return await run(input,c);throw error;
      }
      return await services.research.boundary(selected,async()=>{
        const excluded=['open','merge','refresh','sync-policy','close','changes','debugger','ui','version-tracking','archive','projects','repository','server','formats','libraries','plugins'];
        const eligible=entry.permission!==Permission.ReadOnly&&entry.permission!==undefined&&!excluded.includes(path[1]!)&&!['ghidra types archive-export','ghidra documentation transfer'].includes(name);
        return eligible?services.synchronization.execute(selected,name,{...input.options,commandArguments:input.args},async requestId=>run({...input,options:{...input.options,...(requestId?{requestId}:{})}},c)):run(input,c);
      });
    }catch(error){
      let selected;try{selected=scope(input.options);}catch{throw error;}
      if(selected.session==='new')throw error;
      if(!(error instanceof CliError))throw error;
      const result=error.result&&typeof error.result==='object'&&!Array.isArray(error.result)?error.result:{};
      throw new CliError(error.message,{code:error.code,exitCode:error.exitCode,next:error.next,result:{...result,...selected}});
    }
    };
    // Context workers used by this command keep their idle lease until it ends.
    const leased=()=>withWorkerLeases(execute);
    return path[1]==='open'||input.options.session&&input.options.target?traceCommand(join(analysisDirectory(c),'workspace'),name,leased,{session:input.options.session,target:input.options.target}):leased();
  }}:{})};
}

export function createDefinition(options: Options = {}): CliDefinition {
  const owner=new Owner(options);
  const storage=new AnalysisStorage(options.runtime?.profileStore,c=>owner.releaseStorage(c),undefined,c=>owner.quiesceProfile(c));owner.storage=storage;
  const definition:CliDefinition={
    name:'insight-cli',applicationId:'insight-cli',version:packageVersion,description:'Isolated research contexts and coordinated Ghidra analysis',
    resources:[owner],permissions:{categories:[{name:'Destructive',description:'Explicit deletion or replacement of retained research data',enabledByDefault:false}]},...(options.runtime?{runtime:options.runtime}:{}),
    profile:{fields:fields.map(([name,flags,description])=>({name:name!,flags:flags!,description:description!,
      ...(['maxContexts','initialImportSeconds','saveSeconds','contextIdleMinutes'].includes(name!)?{normalize:(value:unknown)=>number(value,name==='maxContexts'?16:name==='saveSeconds'?3600:name==='contextIdleMinutes'?1440:86400,1)}:{})}))},
    auth:{
      loginOptions:[{flags:'--role <role>',description:'External reader, publisher or archive role',defaultValue:'reader'},
        {flags:'--password-stdin',description:'Read the password from stdin'}],
      async login(c,o) {
        const role=text(o.role);if(!['reader','publisher','archive'].includes(role))fail('invalid','Role must be reader, publisher or archive.');
        if(role!=='archive'&&!c.profile.values.server)fail('configuration','Local server credentials are managed automatically.');
        if(role==='archive'&&!c.profile.values.archiveUrl)fail('configuration','Configure an archive URL before storing its token.');
        if(!o.passwordStdin||!c.stdinAvailable)fail('credentials','Supply --password-stdin for this role.');
        let candidate='';for await(const chunk of c.io.input){candidate+=chunk.toString();if(candidate.length>4096)fail('limit','Password input exceeds 4096 characters.');}
        candidate=candidate.replace(/\r?\n$/,'');if(!candidate||/[\r\n\0]/.test(candidate))fail('credentials','Password must be one nonempty line.');
        await c.secrets.set(role==='archive'?'archiveToken':role+'Password',candidate);
        return {authenticated:true,identity:{role,...(role==='archive'?{}:{user:c.profile.values[role+'User']}),validation:'stored; authority verified at connection'}};
      },
      async status(c) {
        let reader='readerPassword',publisher='publisherPassword';const external=Boolean(c.profile.values.server);
        if(!external) {
          try {const local=JSON.parse(await readFile(join(c.appArguments.AppDataDirectory,'workspace/server/local.json'),'utf8'));reader=local.readerSecret;publisher=local.publisherSecret;}
          catch(error){if((error as NodeJS.ErrnoException).code!=='ENOENT')throw error;return {authenticated:false,identity:{mode:'local',validation:'managed on first open'}};}
        }
        const readerStored=Boolean(await c.secrets.get(reader)),publisherStored=Boolean(await c.secrets.get(publisher));
        return {authenticated:readerStored&&publisherStored,identity:{mode:external?'external':'local',readerStored,publisherStored}};
      },
      async logout(c) {
        await c.secrets.delete('archiveToken');
        if(!c.profile.values.server)return;
        await c.secrets.delete('readerPassword');await c.secrets.delete('publisherPassword');
      },
    },
    builtins:[skillCommand()],
    commands:[
      ...workCommands((c,action)=>owner.openCommand(c,({workspace})=>action(workspace))),
      ...artifactsCommands(),
      ...diagnosticsCommands(c=>owner.selected(c).workspace),
      ...llvmCommands(c=>owner.selected(c).workspace),
      ...dieCommands(c=>owner.selected(c).workspace),
      ...lldbCommands(c=>owner.selected(c).workspace),
      ...windbgCommands(c=>owner.selected(c).workspace),
      ...procmonCommands(),
      ...dnspyCommands(c=>owner.selected(c).workspace),
      ...tsharkCommands(c=>owner.selected(c).workspace),
      ...mitmproxyCommands(c=>owner.selected(c).workspace),
      ...straceCommands(c=>owner.selected(c).workspace),
      ...fridaCommands(c=>owner.selected(c).workspace),
      ...sevenzipCommands(c=>owner.selected(c).workspace),
      ...ilspyCommands(c=>owner.selected(c).workspace),
      ...binaryCommands(c=>owner.selected(c).workspace),
      ...captureCommands(c=>owner.selected(c).workspace),
      ...toolProcessCommands({ghidra:ghidraProcessHooks(c=>owner.selected(c).workspace,(scope,c)=>owner.selected(c).lifecycle.change(scope,'close'))},toolboxCommands()),
      command('targets','Inspect immutable inputs',[
        command('add <input>','Consume input without starting a tool',async({args},c)=>targetView(await owner.selected(c).workspace.importTarget(resolve(c.cwd,text(args.input,4096)))),{permission:Permission.Update}),
        command('list','List known inputs',({options:o},c)=>{
          const items=owner.selected(c).workspace.targets(number(o.limit,100,1),number(o.offset,2147483647));
          return {items:items.map(targetView),offset:o.offset,limit:o.limit,truncated:items.length===o.limit};
        },{permission:Permission.ReadOnly,options:paged}),
        command('show <target>','Show an input identity',({args},c)=>targetView(owner.selected(c).workspace.target(id(args.target,'target'))),{permission:Permission.ReadOnly}),
      ]),
      command('sessions','Inspect durable sessions',[
        command('list','List independent sessions',({options:o},c)=>{const items=owner.selected(c).workspace.sessions(number(o.limit,100,1),number(o.offset,2147483647));return {items,offset:o.offset,limit:o.limit,truncated:items.length===Number(o.limit)};},{permission:Permission.ReadOnly,options:paged}),
        command('status <session>','Inspect saved work and unresolved outcomes',({args,options:o},c)=>{
          const selected=owner.selected(c),session=id(args.session,'session');selected.workspace.session(session);
          if(o.target)return selected.research.status({session,target:id(o.target,'--target')});
          const limit=number(o.limit,100,1),offset=number(o.offset,2147483647),contexts=selected.workspace.contexts(session,limit,offset);
          return {session,contexts:contexts.map(context=>selected.research.status(context)),limit,offset,truncated:contexts.length===limit};
        },{permission:Permission.ReadOnly,options:[{flags:'--target <id>',description:'Inspect one target context'},...paged]}),
      ]),
      command('ghidra','Research through an isolated saved context',[
        command('migrate','Explicitly migrate retained legacy models; repeat to resume',({options:o},c)=>{
          if(Boolean(o.target)===Boolean(o.all))fail('invalid','Select exactly one --target or --all.');
          return owner.migrate(c,o.target===undefined?undefined:id(o.target,'--target'),Boolean(o.dryRun));
        },{permission:Permission.ReadOnly,options:[{flags:'--target <id>',description:'Migrate one immutable target'},{flags:'--all',description:'Inspect or migrate every Ghidra target in this profile'},{flags:'--dry-run',description:'Inspect without checkout, check-in or context changes'}]}),
        command('gc','Reclaim redundant copies: unreferenced snapshots, duplicate exports, stopped detached projects and unchanged checkouts',({options:o},c)=>owner.collect(c,Boolean(o.dryRun)),
          {permission:Permission.ReadOnly,options:[{flags:'--dry-run',description:'Report reclaimable and retained storage without changing it'}]}),
        command('progress','Read initial-model import/publication progress without starting Ghidra',async({options:o},c)=>{
          const selected=owner.selected(c),who=scope(o);selected.workspace.context(who);
          return {...who,progress:await readInitialProgress(selected.workspace.directory,who.target)};
        },{permission:Permission.ReadOnly,options:scoped}),
        command('budgets','Inspect or configure native execution budgets',[
          command('show','Read effective per-request native budgets',(_invocation,c)=>({profile:c.profile.name,initialImportSeconds:ghidraBudget(c.profile.values,'import')/1000,saveSeconds:ghidraBudget(c.profile.values,'save')/1000}),{permission:Permission.ReadOnly}),
          command('set','Configure subsequent native requests without invalidating retained research',async({options:o},c)=>{
            if(o.initialImportSeconds===undefined&&o.saveSeconds===undefined)fail('invalid','Supply at least one native budget.');
            const store=options.runtime?.profileStore??new ProfileStore({applicationId:c.appArguments.AppName,appArguments:c.appArguments});
            const patch={
              ...(o.initialImportSeconds===undefined?{}:{initialImportSeconds:number(o.initialImportSeconds,86400,1)}),
              ...(o.saveSeconds===undefined?{}:{saveSeconds:number(o.saveSeconds,3600,1)})};
            const {values}=await store.set(c.profile.name,patch);
            return {profile:c.profile.name,state:'configured',initialImportSeconds:ghidraBudget(values,'import')/1000,saveSeconds:ghidraBudget(values,'save')/1000,appliesTo:'subsequent-requests'};
          },{permission:Permission.Update,options:[{flags:'--initial-import-seconds <seconds>',description:'Initial import/analysis: 1–86400 seconds'},
            {flags:'--save-seconds <seconds>',description:'Native save/export: 1–3600 seconds'}]})
        ]),
        command('abandon','Retain an uncertain legacy detached program attempt and resume its previous saved view',({options:o},c)=>owner.selected(c).research.abandon(scope(o),id(o.requestId,'--request-id'),Boolean(o.acknowledgeUnknownEffects)),
          {permission:'Destructive',options:[...scoped,{flags:'--request-id <id>',description:'Original unresolved request ID from `insight-cli sessions status <session> --target <target>`',required:true},{flags:'--acknowledge-unknown-effects',description:'Acknowledge that the abandoned effect remains unknown; no script is replayed'}]}),
        command('refresh','Receive safe shared changes while retaining local conflicts',({options:o},c)=>owner.selected(c).research.refresh(scope(o),o.requestId===undefined?undefined:id(o.requestId,'--request-id')),
          {permission:Permission.Update,options:[...scoped,request]}),
        command('merge','Publish the complete selected context or retain every conflict; the context stays open at the published version',({options:o},c)=>owner.selected(c).research.merge(scope(o),o.requestId===undefined?undefined:id(o.requestId,'--request-id'),Boolean(o.close)),
          {permission:Permission.Update,options:[...scoped,request,{flags:'--close',description:'Release the working copy after publishing instead of continuing in it'}]}),
        command('open [input]','Start independent work or continue a context',async({args,options:o},c)=>{
          if(Boolean(args.input)===Boolean(o.target))fail('invalid','Supply exactly one input path or --target.');
          return owner.openCommand(c,async selected=>{
          const target=args.input?(await selected.workspace.importTarget(resolve(c.cwd,text(args.input,4096)))).id:id(o.target,'--target');
          let previous;
          try{previous=selected.workspace.model(target).settings;}catch(error){if(!String((error as {code?:string}).code).endsWith('.notFound'))throw error;}
          const settings={...previous,autoAnalyze:typeof o.analysis==='boolean'?o.analysis:previous?.autoAnalyze??false,
            ...(o.language?{language:text(o.language)}:{}),...(o.compilerSpec?{compilerSpec:text(o.compilerSpec)}:{}),
            ...(o.imageBase?{imageBase:text(o.imageBase)}:{}),...(o.loader?{loader:text(o.loader,512)}:{}),
            ...(o.loaderOptions!==undefined?{loaderOptions:object(parseDomainJson(text(o.loaderOptions,16000))) as Record<string,string|number|boolean>}:{})};
          const session=text(o.session);
          return selected.research.open(target,session==='new'?session:id(session,'--session'),settings,o.requestId===undefined?undefined:id(o.requestId,'--request-id'),mode(o.mode));
          });
        },{permission:Permission.Update,options:[{flags:'--session <id>',description:'Use new for independent work, or an existing session',required:true},
          {flags:'--target <id>',description:'Continue existing input instead of supplying a file'},request,
          {flags:'--mode <mode>',description:'Request headless or gui; continuation preserves current mode'},
          {flags:'--analysis',description:'Opt in to full initial automatic analysis (new targets only)'},
          {flags:'--no-analysis',description:'Skip initial automatic analysis (the default for new targets)'},
          {flags:'--language <id>',description:'Explicit initial loader language'},
          {flags:'--compiler-spec <id>',description:'Explicit initial compiler specification'},
          {flags:'--image-base <address>',description:'Initial image base'},
          {flags:'--loader <name>',description:'Explicit installed loader name/ID from formats loaders'},
          {flags:'--loader-options <json>',description:'Named primitive SDK loader options, requiring --loader'}]}),
        command('strings','Read defined strings',[
          command('search','Find literal text in defined string data; undefined literals: analysis search-byte-patterns',({options:o},c)=>owner.selected(c).research.strings(scope(o),text(o.contains,4096),number(o.limit,100,1),number(o.offset,2147483647)),
            {permission:Permission.ReadOnly,options:[...scoped,{flags:'--contains <text>',description:'Literal case-insensitive substring',required:true},...paged]}),
        ]),
        command('xrefs','Follow cross references',[
          command('to','Find incoming references and their functions',({options:o},c)=>owner.selected(c).research.xrefs(scope(o),address(o.address),number(o.limit,100,1),number(o.offset,2147483647)),
            {permission:Permission.ReadOnly,options:[...scoped,at,...paged]}),
        ]),
        command('types','Read and edit data types',[
          command('struct-layout','Read a structure layout',({options:o},c)=>owner.selected(c).research.read(scope(o),'/get_struct_layout',{struct_name:text(o.name,512)})
            .then(value=>({...scope(o),value})),{permission:Permission.ReadOnly,options:[...scoped,{flags:'--name <name>',description:'Structure name',required:true}]}),
          command('create-struct','Create and save a private structure',({options:o},c)=>{
            const selected=owner.selected(c),who=scope(o),name=text(o.name,512),fields=structureFields(o.fields);
            if(o.replacePlaceholder){
              const parameters={path:name.startsWith('/')?name:'/'+name,fields,packing:-1,alignment:0,replace_placeholder:true};
              return selected.research.mutate(who,'/sdk/type-structure',parameters,async()=>({}),o.requestId===undefined?undefined:id(o.requestId,'--request-id'),
                (backend,snapshot,response)=>verifyMutation(backend,snapshot,'/sdk/type-structure',parameters,response));
            }
            return selected.research.mutate(who,'/create_struct',{name,fields},async(backend)=>{
              const result=object(await backend.call(who,'/get_struct_layout',{struct_name:name}));
              if(result.name!==name||!Array.isArray(result.fields)||result.fields.length!==fields.length)fail('partial','Structure readback omitted fields or changed its name.');
              for(let i=0;i<fields.length;i++)if(object(result.fields[i]).name!==fields[i]!.name)fail('partial','Structure readback changed a field name.');
              return result;
            },o.requestId===undefined?undefined:id(o.requestId,'--request-id'));
          },{permission:Permission.Update,options:[...scoped,{flags:'--name <name>',description:'New structure name',required:true},
            {flags:'--fields <json>',description:'Array of {name,type,offset?}',required:true},{flags:'--replace-placeholder',description:'Replace only an existing empty structure, with independently verified saved layout'},request]}),
        ]),
        command('memory','Read or edit memory blocks',[
          command('list','Read bounded memory blocks',({options:o},c)=>owner.selected(c).research.read(scope(o),'/list_program_items',{kind:'segments',limit:number(o.limit,100,1),offset:number(o.offset,2147483647)})
            .then(value=>({...scope(o),value})),{permission:Permission.ReadOnly,options:[...scoped,...paged]}),
          command('create-block','Create a saved initialized/uninitialized or overlay block with verified content',({options:o},c)=>{
            const selected=owner.selected(c),who=scope(o),parameters:Record<string,unknown>={name:text(o.name,512),address:address(o.address),
              ...(o.size===undefined?{}:{size:number(o.size,16777216,1)}),read:o.read!==false,write:o.write!==false,execute:Boolean(o.execute),
              initialized:o.initialized!==false,overlay:Boolean(o.overlay),volatile:Boolean(o.volatile),comment:o.comment===undefined?'':text(o.comment,16000),
              fill_byte:o.fillByte===undefined?0:number(o.fillByte,255),...(o.bytesHex===undefined?{}:{bytes_hex:o.bytesHex}),...(o.bytesBase64===undefined?{}:{bytes_base64:o.bytesBase64})};
            const expected=blockContent(parameters);parameters.size=expected.size;
            return selected.research.mutate(who,'/create_memory_block',parameters,async()=>({}),o.requestId===undefined?undefined:id(o.requestId,'--request-id'),
              (backend,snapshot,response)=>verifyMutation(backend,snapshot,'/create_memory_block',parameters,response));
          },{permission:Permission.Update,options:[...scoped,at,{flags:'--name <name>',description:'Memory block name',required:true},
            {flags:'--size <bytes>',description:'Positive size up to 16 MiB; defaults to content length'},
            {flags:'--bytes-hex <hex>',description:'Initial bytes in hexadecimal; remainder uses fill-byte'},
            {flags:'--bytes-base64 <base64>',description:'Initial bytes as canonical padded base64'},
            {flags:'--fill-byte <byte>',description:'Fill byte from 0 to 255',defaultValue:0},
            {flags:'--initialized <boolean>',description:'false creates uninitialized memory',defaultValue:true,parse:(v:string)=>{if(v!=='true'&&v!=='false')fail('invalid','initialized must be true or false.');return v==='true';}},
            {flags:'--overlay',description:'Create a distinct overlay address space'},
            {flags:'--volatile',description:'Mark memory volatile'},{flags:'--comment <text>',description:'Block comment'},
            {flags:'--no-read',description:'Disable read permission'},{flags:'--no-write',description:'Disable write permission'},
            {flags:'--execute',description:'Enable execution permission'},request]}),
        ]),
        command('functions','Read or name functions',[
          command('decode','Decode executable bytes without defining instructions or functions',async({options:o},c)=>{
            const selected=owner.selected(c),who=scope(o),at=address(o.address),maxBytes=number(o.maxBytes??64,4096,1),maxInstructions=number(o.maxInstructions??16,256,1);
            const value=decodedInstructions(await selected.research.read(who,'/decode_instructions',{address:at,max_bytes:maxBytes,max_instructions:maxInstructions}),at,maxBytes,maxInstructions);
            const context=selected.workspace.context(who);
            return {...who,value:{...value,view:{revision:context.baseRevision,identity:digest({context:context.id,generation:context.generation,snapshot:context.workingSnapshot,nativeModification:object(value.read_only).modification})}}};
          },{permission:Permission.ReadOnly,options:[...scoped,at,{flags:'--max-bytes <count>',description:'Read 1–4096 executable bytes',defaultValue:64},{flags:'--max-instructions <count>',description:'Decode at most 1–256 instructions',defaultValue:16}]}),
          command('set-function-prototype','Set a C prototype and optional explicit compiler-supported calling convention',({options:o},c)=>{
            const selected=owner.selected(c),who=scope(o),parameters={function_address:address(o.address),prototype:text(o.prototype,16000),
              ...(o.callingConvention===undefined?{}:{calling_convention:text(o.callingConvention,512)})};
            return selected.research.mutate(who,'/set_function_prototype',parameters,async()=>({}),o.requestId===undefined?undefined:id(o.requestId,'--request-id'),
              (backend,snapshot,response)=>verifyMutation(backend,snapshot,'/set_function_prototype',parameters,response));
          },{permission:Permission.Update,options:[...scoped,at,{flags:'--prototype <signature>',description:'Complete C prototype',required:true},
            {flags:'--calling-convention <name>',description:'Explicit convention supported by the selected compiler specification'},request]}),
          command('get','Read a function and entry comments',({options:o},c)=>owner.selected(c).research.function(scope(o),address(o.address)),{permission:Permission.ReadOnly,options:[...scoped,at]}),
          command('decompile','Read a bounded Unicode window of one decompiled function',({options:o},c)=>owner.selected(c).research.function(scope(o),address(o.address),true,{limit:number(o.limitChars??16000,32768,1),offset:number(o.offsetChars??0,4*1024**2)}),{permission:Permission.ReadOnly,options:[...scoped,at,{flags:'--limit-chars <count>',description:'Return 1–32768 Unicode characters',defaultValue:16000},{flags:'--offset-chars <count>',description:'Skip Unicode characters in the returned native text',defaultValue:0}]}),
          command('rename','Record a saved private name',({options:o},c)=>{
            const name=text(o.name,512);if(name!==name.trim())fail('invalid','Function name may not have leading or trailing whitespace.');
            return owner.selected(c).research.edit(scope(o),address(o.address),'function.name',name,o.requestId===undefined?undefined:id(o.requestId,'--request-id'),resolution(o));
          },{permission:Permission.Update,options:[...scoped,at,{flags:'--name <name>',description:'Desired function name',required:true},request,...resolveOptions]}),
        ]),
        command('comments','Read or edit listing comments',[
          command('get','Read one kind or all five fields',({options:o},c)=>owner.selected(c).research.comment(scope(o),address(o.address),o.kind===undefined?undefined:commentKind(o.kind)),
            {permission:Permission.ReadOnly,options:[...scoped,at,{flags:'--kind <kind>',description:'eol, pre, post, plate or repeatable'}]}),
          command('set','Record a saved private comment or clear it',({options:o},c)=>{
            if(Boolean(o.clear)===(o.text!==undefined))fail('invalid','Supply exactly one --text or --clear.');
            return owner.selected(c).research.edit(scope(o),address(o.address),'comment.'+commentKind(o.kind) as 'comment.eol',
              o.clear?null:scalarText(o.text),o.requestId===undefined?undefined:id(o.requestId,'--request-id'),resolution(o));
          },{permission:Permission.Update,options:[...scoped,at,{flags:'--kind <kind>',description:'eol, pre, post, plate or repeatable',required:true},
            {flags:'--text <text>',description:'Desired text; empty text clears to null'},{flags:'--clear',description:'Clear this comment to null'},request,...resolveOptions]}),
        ]),
      ]),
    ],
  };
  const commands=definition.commands?.map(entry=>entry.name==='ghidra'?
    scopedFailures({...entry,children:extendQueries(extendQueries(extendQueries(entry.children??[],queryCommands(c=>owner.selected(c).research)),
      mutationCommands(c=>owner.selected(c).research)),[...codeReferenceCommands(c=>owner.selected(c).research),...stringAnchorCommands(c=>owner.selected(c).research),...contextDiagnosticCommands(c=>owner.selected(c).research,c=>owner.selected(c).workspace),...sdkCommands(c=>owner.selected(c).research),...sdkFileCommands(c=>owner.selected(c).sdkFiles),...trackingCommands(c=>owner.selected(c).tracking),...crossCommands(c=>owner.selected(c).research),...administrationCommands(c=>owner.selected(c).administration,options.backend?undefined:async c=>{const status=await new RuntimeManager(c).status();return status.state==='not_ready'?{...status.server,connected:false,state:'runtime_not_ready',missing:status.missing}:undefined;}),
        ...extensionCommands(c=>new Extensions(join(analysisDirectory(c),'workspace'))),...extensionInventoryCommands(c=>owner.selected(c).backend),...pluginCommands(c=>owner.selected(c).ui),...synchronizationCommands(c=>owner.selected(c).synchronization),...utilityCommands(),...runtimeCommands((c,action,quiescent)=>owner.runtime(c,action,quiescent)),...lifecycleCommands(c=>owner.selected(c).lifecycle,c=>new RuntimeManager(c).status()),...projectCommands(c=>owner.selected(c).projects),...uiCommands(c=>owner.selected(c).ui),...debuggerCommands(c=>owner.selected(c).debugger),...archiveCommands(c=>owner.selected(c).archive)])},owner):entry);
  const audit=new ActivityAudit(),auth=definition.auth!;
  return {...definition,auth:{...auth,
    login:(c,o)=>audit.run(c,'auth login',{args:{},options:{}},()=>auth.login(c,o)),
    status:c=>audit.run(c,'auth status',{args:{},options:{}},()=>auth.status(c)),
    logout:c=>audit.run(c,'auth logout',{args:{},options:{}},()=>auth.logout(c)),
  },commands:[...[...(commands??[]).map(e=>storage.wrap(e)),storage.commands()].map(e=>audit.wrap(e)),audit.commands()]};
}
export const createInsightCli=(options:Options={})=>createCli(createDefinition(options));
