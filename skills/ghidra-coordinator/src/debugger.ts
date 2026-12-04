// Debugger of a working copy (#161 wave 2): Ghidra's Debugger tool in the context's GUI worker. The target binary
// comes from the hub blob cache (hash verified) and is staged inside the working copy for each launch. Live state
// is Ghidra's; nothing about a launch or trace is stored by insight-cli.
import {command,Permission,type CommandContext,type CommandDefinition} from '@eyeauras/cli-factory';
import {randomBytes} from 'node:crypto';
import {copyFile,mkdir,readdir,rm} from 'node:fs/promises';
import {join,resolve} from 'node:path';
import {setTimeout as delay} from 'node:timers/promises';
import type {Coordinator,Scope} from './core/coordinator.js';
import type {NativeWorker} from './native/contract.js';
import {selectedOptions} from './arguments.js';
import {address,helperScript,markedLine,number,scope} from './research.js';
import {fail,object,text} from './model.js';
import {debuggerExecutionSettled,debuggerResult} from './debugger-results.js';

const lists=['launch_offers','modules','list_breakpoints','stack_trace','traces'];
const liveWrites=new Set(['write_memory','write_register']);
const traceOperations=new Set(['write_memory','write_register','timeline','objects','object_values','schedule']);
const changing=new Set(['launch','resume','interrupt','step','set_breakpoint','remove_breakpoint',...liveWrites]);
function traceInteger(value:unknown){const encoded=text(String(value),32);if(!/^-?\d+$/.test(encoded))fail('invalid','Trace positions require exact signed decimal integers.');const n=BigInt(encoded);
  if(n<-(1n<<63n)||n>=(1n<<63n))fail('invalid','Trace position exceeds signed 64-bit range.');return n.toString();}
export function debuggerWriteInputs(operation:string,p:Record<string,unknown>){
  if(operation==='write_memory'){
    for(const key of ['expect_hex','bytes_hex'])if(typeof p[key]!=='string'||! /^(?:[a-f0-9]{2}){1,4096}$/i.test(p[key] as string))fail('invalid','Live memory requires 1–4096 complete hex bytes.');
    if(String(p.expect_hex).length!==String(p.bytes_hex).length)fail('invalid','Live memory expected/replacement lengths must match.');
  }
  if(operation==='write_register')for(const key of ['expect_value','value'])if(! /^(?:0x)?[a-f0-9]{1,128}$/i.test(String(p[key])))fail('invalid','Register values must be exact unsigned hex integers.');
}

export class Debugger {
  constructor(private readonly core:Coordinator,private readonly profile:Record<string,unknown>={}){}
  /** Switches the context to GUI and makes sure Ghidra's Debugger tool runs with the program open. */
  private async prepared<T>(s:Scope,action:(worker:NativeWorker)=>Promise<T>):Promise<T>{
    await this.core.setMode(s,'gui');
    return this.core.withWorker(s,async worker=>{
      const ready=await helperScript(worker,'InsightStartDebugger');
      if(ready.success!==true||!String(ready.console_output??'').includes('INSIGHT_DEBUGGER_READY'))fail('partial','Ghidra\'s Debugger tool did not start'+(typeof ready.error==='string'?': '+ready.error.slice(0,500):'.'),{...s});
      return action(worker);
    });
  }
  private trace(s:Scope,worker:NativeWorker,p:Record<string,unknown>){
    return helperScript(worker,'InsightTraceState',Buffer.from(JSON.stringify({...p,target:s.target,context:s.session+'/'+s.target,owned_root:this.core.copyRoot(s)})).toString('base64'))
      .then(result=>markedLine(result,'INSIGHT_TRACE_STATE '));
  }
  private async bridge(s:Scope,worker:NativeWorker,operation:string,p:Record<string,unknown>={}):Promise<unknown>{
    if(traceOperations.has(operation))return this.trace(s,worker,{...p,operation});
    if(operation==='list_breakpoints')return (await this.trace(s,worker,{operation:'breakpoints'})).items;
    if(['resume','interrupt','step','set_breakpoint','remove_breakpoint'].includes(operation))await this.trace(s,worker,{operation:'focus'});
    if(operation==='read_memory')await this.trace(s,worker,{operation:'read_memory',address:p.address,size:p.size});
    const raw=await worker.request(['launch','resume','interrupt','step','set_breakpoint','remove_breakpoint'].includes(operation)?'POST':'GET','/debugger/'+operation,
      {...p,...(['launch','launch_offers','static_to_dynamic'].includes(operation)&&worker.program?{program:worker.program}:{})});
    if(raw&&typeof raw==='object'&&!Array.isArray(raw)){const {program:_p,executable_path:_e,target_description:_d,...rest}=object(raw);return rest;}
    return raw;
  }
  /**
   * Removes staged launch directories. Called only when no target is connected (a new launch, or a status showing the
   * debugger stopped), so no live process runs from them; a file still in use is left for the next call.
   */
  private async clearRuns(s:Scope){
    const runs=join(this.core.copyRoot(s),'debugger-run');
    for(const name of (await readdir(runs).catch(()=>[] as string[])).filter(n=>/^r_[a-f0-9]{12}$/.test(n)))
      await rm(join(runs,name),{recursive:true,force:true}).catch(()=>{});
  }
  /** Copies the target's original binary (hub blob cache, hash verified) into the working copy for one launch; earlier launches' copies are removed. */
  private async stage(s:Scope){
    await this.clearRuns(s);
    const source=await this.core.targetFile(s.target),root=join(this.core.copyRoot(s),'debugger-run','r_'+randomBytes(6).toString('hex'));
    await mkdir(root,{recursive:true});const executable=join(root,process.platform==='win32'?'image.exe':'image');
    await copyFile(source,executable);return {root,executable};
  }
  async read(s:Scope,operation:string,p:Record<string,unknown>){
    return this.prepared(s,async worker=>{
      const {limit,offset,...rest}=p;let value:unknown=await this.bridge(s,worker,operation,rest);
      if(operation!=='traces')value=debuggerResult(operation,p,value);
      if(operation==='status'&&object(value).target_connected!==true)await this.clearRuns(s);
      if(lists.includes(operation)){
        if(!Array.isArray(value))fail('partial','Debugger inventory is absent.');
        const rows=value as unknown[],from=Number(offset??0),size=Number(limit??50);
        value={items:rows.slice(from,from+size),total:rows.length,offset:from,limit:size,truncated:from+size<rows.length};
      }
      return {...s,value};
    });
  }
  async change(s:Scope,operation:string,p:Record<string,unknown>){
    return this.prepared(s,async worker=>{
      const before=object(debuggerResult('status',{},await this.bridge(s,worker,'status')));
      if(operation!=='launch'&&before.target_connected!==true)fail('disconnected','The selected trace has no live target; launch one first.',{...s});
      let raw:unknown;
      if(operation==='launch'){
        if(before.target_connected===true)fail('busy','This context already has a connected debugger target; stop it in Ghidra or use another session.',{...s});
        const {root,executable}=await this.stage(s),{stop_at_entry:_,...parameters}=p;
        raw=await this.bridge(s,worker,'launch',{...parameters,executable_path:executable,cwd:p.cwd??root,
          ...(typeof this.profile.debuggerPython==='string'?{python_executable:this.profile.debuggerPython}:{}),
          ...(typeof this.profile.windbgDir==='string'?{windbg_dir:this.profile.windbgDir}:{})});
        const launched=object(raw);
        if(launched.status==='launched'&&typeof launched.trace_name==='string')await this.trace(s,worker,{operation:'bind_new',name:launched.trace_name});
      }else raw=await this.bridge(s,worker,operation,p);
      if(liveWrites.has(operation)&&object(raw).status==='rejected'&&object(raw).target_effect_started===false)
        fail('rejected','The live precondition did not hold; nothing was written to the target.',{...s,value:raw});
      const value=debuggerResult(operation,p,raw);
      if(['resume','interrupt','step'].includes(operation)){
        let settled=false;
        for(let attempt=0;attempt<40&&!settled;attempt++){settled=debuggerExecutionSettled(operation,before,object(debuggerResult('status',{},await this.bridge(s,worker,'status'))));if(!settled)await delay(100);}
        if(!settled)fail('partial','The debugger execution state did not settle after '+operation+'.',{...s});
      }
      if(operation==='set_breakpoint'||operation==='remove_breakpoint'){
        let observed=false;
        for(let attempt=0;attempt<50&&!observed;attempt++){
          const rows=debuggerResult('list_breakpoints',{},await this.bridge(s,worker,'list_breakpoints')) as Record<string,unknown>[];
          observed=rows.some(row=>address(row.address)===address(p.address)&&Number(row.trace_location_count)>0)===(operation==='set_breakpoint');if(!observed)await delay(100);
        }
        if(!observed)fail('partial','The breakpoint inventory does not show the '+(operation==='set_breakpoint'?'new':'removed')+' breakpoint.',{...s});
      }
      return {...s,state:'applied',value};
    });
  }
}

export function debuggerCommands(service:(c:CommandContext)=>Debugger):CommandDefinition[]{
  const leaves:CommandDefinition[]=[];
  const operations=['launch','launch_offers','status','traces','resume','interrupt','step','set_breakpoint','remove_breakpoint','list_breakpoints','registers','read_memory','stack_trace','modules','static_to_dynamic','dynamic_to_static','write_memory','write_register','timeline','objects','object_values','schedule'];
  for(const operation of operations){
    const at=['set_breakpoint','remove_breakpoint','read_memory','static_to_dynamic','dynamic_to_static','write_memory'].includes(operation),paged=lists.includes(operation);
    const options=[...selectedOptions,...(at?[{flags:'--address <address>',description:'Explicit static or trace address',required:true}]:[]),
      ...(operation==='read_memory'?[{flags:'--size <bytes>',description:'Read 1–4096 bytes',defaultValue:64}]:[]),...(operation==='stack_trace'?[{flags:'--depth <count>',description:'Maximum frames 1–1000',defaultValue:20}]:[]),
      ...(operation==='write_memory'?[{flags:'--expect-hex <hex>',description:'Exact current bytes before the write',required:true},{flags:'--bytes-hex <hex>',description:'Equal-length replacement bytes, at most 4096',required:true}]:[]),
      ...(operation==='write_register'?[{flags:'--register <name>',description:'Exact target register',required:true},{flags:'--expect-value <hex>',description:'Exact current unsigned hex value',required:true},{flags:'--value <hex>',description:'Replacement unsigned hex value',required:true}]:[]),
      ...(['timeline','objects'].includes(operation)?[{flags:'--limit <count>',description:'Maximum returned rows 1–1000',defaultValue:100}]:[]),
      ...(operation==='timeline'?[{flags:'--before-snap <integer>',description:'Latest included snapshot key; the result gives next-before-snap'}]:[]),
      ...(operation==='objects'?[{flags:'--path-prefix <text>',description:'Literal canonical path prefix',defaultValue:''},{flags:'--max-scan <count>',description:'Maximum visited objects 1–200000',defaultValue:10000}]:[]),
      ...(['objects','object_values'].includes(operation)?[{flags:'--snap <integer>',description:'Snapshot key (default selected time)'}]:[]),
      ...(operation==='object_values'?[{flags:'--object-id <integer>',description:'Object ID returned by objects',required:true},{flags:'--key <name>',description:'Exact native attribute/element key',required:true},
        {flags:'--from-snap <integer>',description:'Start of a bounded history range'},{flags:'--to-snap <integer>',description:'End of a range of at most 1000 snaps'}]:[]),
      ...(operation==='schedule'?[{flags:'--schedule <time>',description:'Parse and validate a native time schedule without executing it',required:true}]:[]),
      ...(paged?[{flags:'--limit <count>',description:'Page size 1–100',defaultValue:50},{flags:'--offset <count>',description:'Page offset',defaultValue:0}]:[]),
      ...(operation==='step'?[{flags:'--kind <kind>',description:'into, over or out',defaultValue:'into'}]:[]),
      ...(operation==='launch'?[{flags:'--args <text>',description:'Target command-line arguments',defaultValue:''},{flags:'--cwd <directory>',description:'Target working directory (default: the staging folder in the working copy)'},
        {flags:'--offer <name>',description:'Launch offer title or configuration name',defaultValue:process.platform==='win32'?'dbgeng':process.platform==='darwin'?'lldb':'gdb'},{flags:'--timeout-seconds <count>',description:'Launch wait 1–300 seconds',defaultValue:60}]:[])];
    leaves.push(command(operation.replaceAll('_','-'),'Use the context debugger (switches the context to GUI mode)',({options:o},c)=>{
      const p:Record<string,unknown>={};if(at)p.address=address(o.address);if(paged){p.limit=number(o.limit,100,1);p.offset=number(o.offset,2147483647);}
      if(operation==='read_memory')p.size=number(o.size,4096,1);if(operation==='stack_trace')p.depth=number(o.depth,1000,1);
      if(operation==='write_memory'){p.expect_hex=text(o.expectHex,8192);p.bytes_hex=text(o.bytesHex,8192);}
      if(operation==='write_register'){p.register=text(o.register,128);p.expect_value=text(o.expectValue,130);p.value=text(o.value,130);}
      if(liveWrites.has(operation))debuggerWriteInputs(operation,p);
      for(const [key,publicKey] of [['snap','snap'],['before_snap','beforeSnap'],['from_snap','fromSnap'],['to_snap','toSnap']] as const)if(o[publicKey]!==undefined)p[key]=traceInteger(o[publicKey]);
      if(['timeline','objects'].includes(operation))p.limit=number(o.limit,1000,1);
      if(operation==='objects'){const prefix=typeof o.pathPrefix==='string'?o.pathPrefix:'';if(prefix.length>4096||prefix.includes('\0'))fail('invalid','Trace path prefix exceeds its text bound.');p.path_prefix=prefix;p.max_scan=number(o.maxScan,200000,1);}
      if(operation==='object_values'){p.object_id=traceInteger(o.objectId);if(BigInt(String(p.object_id))<0n)fail('invalid','Object ID must be nonnegative.');p.key=text(o.key,1024);
        if(p.from_snap!==undefined&&p.to_snap!==undefined&&(BigInt(String(p.to_snap))<BigInt(String(p.from_snap))||BigInt(String(p.to_snap))-BigInt(String(p.from_snap))>999n))fail('invalid','Trace value history is bounded to 1000 snaps.');}
      if(operation==='schedule')p.schedule=text(o.schedule,4096);
      if(operation==='step'){p.kind=text(o.kind);if(!['into','over','out'].includes(String(p.kind)))fail('invalid','Step kind must be into, over or out.');}
      if(operation==='launch'){if(typeof o.args!=='string'||o.args.length>8192||o.args.includes('\0'))fail('invalid','Arguments must be bounded text.');p.args=o.args;p.offer=text(o.offer,512);p.timeout_seconds=number(o.timeoutSeconds,300,1);
        if(o.cwd){p.cwd=resolve(c.cwd,text(o.cwd,4096));if(/[\r\n\0]/.test(String(p.cwd)))fail('invalid','Debugger working directory must be a single filesystem path.');}}
      return changing.has(operation)?service(c).change(scope(o),operation,p):service(c).read(scope(o),operation,p);
    },{permission:operation==='remove_breakpoint'||liveWrites.has(operation)?'Destructive':changing.has(operation)?Permission.Update:Permission.ReadOnly,options}));
  }
  return [command('debugger','Debug the target in the context\'s GUI worker',leaves)];
}
