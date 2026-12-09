import {command,Permission,CliError,type CommandContext,type CommandDefinition,type CommandInput,type IAppArguments} from '@eyeauras/cli-factory';
import {join,resolve} from 'node:path';
import {open} from 'node:fs/promises';
import {randomUUID} from 'node:crypto';
import {AuditStore,auditCommand,type AuditFilter} from './activity-audit.js';
function invalid(message:string):never{throw new CliError(message,{code:'audit.invalid'});}
function integer(value:unknown,max:number){const n=Number(value);if(!Number.isSafeInteger(n)||n<1||n>max)invalid('Audit cursor/limit is outside its supported bound.');return n;}
function date(value:unknown){if(value===undefined)return;const text=String(value);if(!/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,3})?(?:Z|[+-]\d\d:\d\d)$/.test(text))invalid('Use an ISO timestamp with a timezone.');const n=Date.parse(text);if(!Number.isFinite(n))invalid('Invalid audit timestamp.');return n;}
const queryOptions=[{flags:'--limit <count>',description:'Newest matching events (1–200)',defaultValue:50},{flags:'--before <sequence>',description:'Exclusive sequence cursor from the previous page'},
 {flags:'--since <time>',description:'Inclusive ISO timestamp with timezone'},{flags:'--until <time>',description:'Inclusive ISO timestamp with timezone'},
 {flags:'--command <name>',description:'Exact command, such as ghidra gc'},{flags:'--session <id>',description:'Include attempts linked to this session'},
 {flags:'--target <id>',description:'Include attempts linked to this target'},{flags:'--request <id>',description:'Internal request ID or original caller request ID'},
 {flags:'--trace <id>',description:'Include attempts linked to a transport traceId'},
 {flags:'--event <kind>',description:'Exact event kind, such as audit.gc'},
 {flags:'--failures',description:'Only failure events'}];
function filter(o:Record<string,unknown>,max=200):AuditFilter{
 const result:AuditFilter={limit:integer(o.limit??50,max),since:date(o.since),until:date(o.until),failures:Boolean(o.failures)};
 if(result.since!==undefined&&result.until!==undefined&&result.since>result.until)invalid('--since must not be later than --until.');
 if(o.before!==undefined)result.before=integer(o.before,Number.MAX_SAFE_INTEGER);
 if(o.trace!==undefined){const value=String(o.trace);if(!/^[a-f0-9-]{36}$/i.test(value))invalid('Use a traceId from the command error.');result.traceId=value;}
 for(const key of ['command','session','target','request','event'] as const)if(o[key]!==undefined){const value=String(o[key]);if(!value||value.length>256)invalid('Audit filter exceeds its bound.');result[key]=value;}
 return result;
}
/** Factory still owns admission, parsing, permissions, I/O and IPC. Only admitted handlers are wrapped. */
export class ActivityAudit {
 private readonly failures=new Map<string,{at:string;code:string}>();
 /** One store, and so one SQLite connection, per profile for the owner's lifetime. */
 private readonly stores=new Map<string,AuditStore>();
 store(c:CommandContext){const directory=join(c.appArguments.AppDataDirectory,'audit');let store=this.stores.get(directory);if(!store)this.stores.set(directory,store=new AuditStore(directory));return store;}
 /** Factory deletes a profile's AppData after invalidation; the history connection must not hold it open. */
 invalidateProfile(app:IAppArguments){const directory=join(app.AppDataDirectory,'audit');this.stores.get(directory)?.close();this.stores.delete(directory);}
 dispose(){for(const store of this.stores.values())store.close();this.stores.clear();}
 /**
  * The owner exits and could not save these contexts' workers (#216): one event per context, with the Java exception
  * class that Ghidra's save raised (never its message).
  */
 shutdownFailed(c:CommandContext,error:unknown){
  const result=(error as {result?:{contexts?:unknown}}|null)?.result,contexts=Array.isArray(result?.contexts)?result.contexts as string[]:[];
  const exception=/\b((?:ghidra|java|javax|db)\.[\w.$]+)/.exec(error instanceof Error?error.message:'')?.[1],operationId=randomUUID();
  for(const key of contexts.length?contexts:['']){const [session,target]=String(key).split('/');
   this.store(c).append(operationId,'ipc-server shutdown','worker.save-failed',{error,exception},{session,target});}
 }
 run<T>(c:CommandContext,name:string,input:CommandInput,action:()=>Promise<T>){
  let warned=false;const store=this.store(c);
  return auditCommand(store,name,{session:input.options.session??input.args.session,target:input.options.target??input.args.target,requestId:input.options.requestId},action,code=>{
   this.failures.set(store.directory,{at:new Date().toISOString(),code});if(warned)return;warned=true;
   // stderr is available in human/JSON/RPC modes; never write diagnostics into protocol stdout.
   try{c.io.error.write('Insight audit unavailable ('+code+'); command outcome is unchanged. Inspect audit status.\n');}catch{}
  });
 }
 wrap(entry:CommandDefinition,parents:string[]=[]):CommandDefinition{
  const path=[...parents,entry.name.split(' ')[0]!],run=entry.run;
  return {...entry,...(entry.children?{children:entry.children.map(child=>this.wrap(child,path))}:{}),...(run?{run:(input,c)=>this.run(c,path.join(' '),input,async()=>run(input,c))}:{})};
 }
 commands(){return command('audit','Inspect the local activity audit without starting tools',[
  command('status','Read audit health, retention and attempts lacking a recorded outcome',(_i,c)=>({schema:1,path:this.store(c).path,...this.store(c).status(),lastWriteFailure:this.failures.get(this.store(c).directory)??null,
   coverage:{admittedServiceHandlers:true,requestStateTransitions:false,gcActions:false,transportFailures:false,authCallbacks:true,factoryParsingAndPermissionRefusals:false,factoryProfileCommands:false,packageMetadata:false},authority:'diagnostic history only; never authorizes replay or cleanup'}),{permission:Permission.ReadOnly}),
  command('list','Read recent activity with stable sequence pagination',({options:o},c)=>this.store(c).list(filter(o)),{permission:Permission.ReadOnly,options:queryOptions}),
  command('show <operation>','Read events for one command attempt',({args,options:o},c)=>{const operation=String(args.operation);if(!/^[a-f0-9-]{36}$/i.test(operation))invalid('Use an operationId from audit list.');return this.store(c).list({...filter(o),operationId:operation});},{permission:Permission.ReadOnly,options:queryOptions}),
  command('export','Write one bounded sanitized page to a new private JSON file',async({options:o},c)=>{
   const page=this.store(c).list(filter(o,10000)),path=resolve(c.cwd,String(o.output)),document=JSON.stringify({exportSchema:1,...page},null,2)+'\n';
   // wx refuses both existing files and symlinks. An incomplete export is preserved for diagnosis.
   const file=await open(path,'wx',0o600);try{await file.writeFile(document);await file.sync();}finally{await file.close();}
   return {path,events:page.items.length,hasMore:page.hasMore,nextBefore:page.nextBefore,storeId:page.storeId};
  },{permission:Permission.Update,options:[...queryOptions.filter(o=>!o.flags.startsWith('--limit')),{flags:'--limit <count>',description:'Export at most 10000 events',defaultValue:1000},{flags:'--output <path>',description:'New JSON file; never overwrite existing data',required:true}]}),
 ]);}
}
