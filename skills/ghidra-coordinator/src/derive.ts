// The findings of an analyzed program for its next build (#224): InsightDerive in the worker of the new build maps the
// addresses, copies what is the same, analyzes the rest and saves. `ghidra merge` publishes the result.
import {command,Permission,type CommandContext,type CommandDefinition} from '@eyeauras/cli-factory';
import {join,resolve} from 'node:path';
import type {Coordinator,Scope} from './core/coordinator.js';
import type {NativeCall} from './native/contract.js';
import {selectedOptions} from './arguments.js';
import {scope} from './research.js';
import {sourceOptions,sourceScope} from './version-tracking.js';
import {text} from './model.js';

type Caller={signal?:AbortSignal;progress?:(message:string)=>void};
function describe(phase:string,data:Record<string,unknown>){
  switch(phase){
    case 'deriving':return `Derive: ${String(data.step)}...`;
    case 'derived':return `Derive: ${String(data.step)} done in ${String(data.seconds)} s.`;
    case 'progress':return `  ${String(data.message)}${Number(data.total)>0?` (${String(data.done)}/${String(data.total)})`:''}`;
  }
}
export class Derive {
  constructor(private readonly core:Coordinator){}
  async run(s:Scope,source:Scope,options:{mapOut?:string;mapOnly:boolean},c:Caller={}){
    const call:NativeCall={signal:c.signal,progress:(phase,data={})=>{const line=describe(phase,data);if(line)c.progress?.(line);}};
    const report=join(await this.core.copyRoot(s),'derive-report.tsv');
    const value=await this.core.withSource(s,source,(worker,from)=>
      worker.derive!({sourceRoot:from.root,sourceProgram:from.programPath,report,...options},call));
    return {...s,source,state:options.mapOnly?'mapped':'derived',...value,report,...(options.mapOut?{map:options.mapOut}:{}),
      ...(options.mapOnly?{}:{next:'Read the report (what was not carried over, and named functions whose code changed), then publish with ghidra merge.'})};
  }
}
export function deriveCommands(service:(c:CommandContext)=>Derive):CommandDefinition[]{
  return [command('derive','Carry the findings of an analyzed build over to the next build, imported without analysis (x64 PE). Minutes for a large program; publish with ghidra merge.',
    ({options:o},c)=>{
      const s=scope(o);
      return service(c).run(s,sourceScope(s,o),{mapOnly:Boolean(o.mapOnly),...(o.mapOut===undefined?{}:{mapOut:resolve(c.cwd,text(o.mapOut,4096))})},c);
    },{permission:Permission.Update,options:[...selectedOptions,...sourceOptions,
      {flags:'--map-out <file>',description:'Also write the address map (tab-separated: old and new addresses, certain or tentative, same or changed code)'},
      {flags:'--map-only',description:'Only compare the two builds and report; the working copy stays as it is'}],
      examples:['ghidra derive --session S --target NEW --source-target OLD','ghidra derive --session S --target NEW --source-target OLD --map-only --map-out map.tsv']})];
}
