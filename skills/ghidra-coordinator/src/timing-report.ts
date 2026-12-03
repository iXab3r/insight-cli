import {open} from 'node:fs/promises';
import {join} from 'node:path';
import type {Scope} from './workspace.js';

interface Row {at:string;trace:string;span:string;parent:string|null;command:string;phase:string;operation:string;startedMs:number;durationMs:number;outcome:string;session?:string;target?:string;droppedSpans?:number}
const maximumBytes=16*1024**2;
async function rows(path:string):Promise<Row[]>{
 let text:string;
 try{
  const handle=await open(path,'r');
  try{const size=(await handle.stat()).size,length=Math.min(size,maximumBytes),buffer=Buffer.alloc(length);await handle.read(buffer,0,length,size-length);text=buffer.toString('utf8');}
  finally{await handle.close();}
 }catch(error){if((error as NodeJS.ErrnoException).code==='ENOENT')return [];throw error;}
 const out:Row[]=[];
 for(const line of text.split('\n')){
  if(!line.startsWith('{'))continue;
  try{const row=JSON.parse(line) as Row;if(typeof row.trace==='string'&&typeof row.span==='string'&&typeof row.phase==='string'&&Number.isFinite(row.durationMs))out.push(row);}
  catch{/* A partially written or rotated line is not evidence. */}
 }
 return out;
}
const ms=(value:number)=>Math.round(value);
/**
 * Summarizes retained timing spans per command attempt. Phases are aggregated by phase/operation; nested
 * spans are reported separately and must not be added to their parents. `unattributedMs` is the root time
 * not covered by any direct child span (sequential children assumed).
 */
export async function timingDiagnostic(workspaceDirectory:string,selected:Scope,options:{command?:string;limit:number}){
 const directory=join(workspaceDirectory,'diagnostics');
 const all=[...await rows(join(directory,'timings.jsonl.previous')),...await rows(join(directory,'timings.jsonl'))];
 const traces=new Map<string,Row[]>();
 for(const row of all){
  if(row.session!==selected.session||row.target!==selected.target)continue;
  if(options.command&&row.command!==options.command)continue;
  const list=traces.get(row.trace);if(list)list.push(row);else traces.set(row.trace,[row]);
 }
 const items=[...traces.values()].filter(list=>list.some(row=>row.parent===null)).sort((a,b)=>String(a[0]!.at).localeCompare(String(b[0]!.at))).slice(-options.limit).reverse().map(list=>{
  const root=list.find(row=>row.parent===null)!,phases=new Map<string,{phase:string;operation:string;count:number;totalMs:number;maximumMs:number;failures:number}>();
  for(const row of list){
   if(row===root)continue;
   const key=row.phase+'\0'+row.operation,entry=phases.get(key)??{phase:row.phase,operation:row.operation,count:0,totalMs:0,maximumMs:0,failures:0};
   entry.count++;entry.totalMs+=row.durationMs;entry.maximumMs=Math.max(entry.maximumMs,row.durationMs);if(row.outcome!=='success')entry.failures++;phases.set(key,entry);
  }
  const direct=list.filter(row=>row.parent===root.span).reduce((n,row)=>n+row.durationMs,0);
  return {traceId:root.trace,command:root.command,startedAt:root.at,outcome:root.outcome,totalMs:ms(root.durationMs),unattributedMs:ms(Math.max(0,root.durationMs-direct)),
   droppedSpans:root.droppedSpans??0,phases:[...phases.values()].sort((a,b)=>b.totalMs-a.totalMs).map(p=>({...p,totalMs:ms(p.totalMs),maximumMs:ms(p.maximumMs)}))};
 });
 return {...selected,traces:items,limit:options.limit,coverage:'Retained internal timing spans of the current and previous segment; nested phases overlap their parents. Reading does not start or probe Ghidra.'};
}
