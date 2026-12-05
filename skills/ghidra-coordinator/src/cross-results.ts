import {object,fail} from './model.js';
import type {Scope} from './core/coordinator.js';
/** A comparison result within the one MiB output bound. */
export function crossResult(_path:string,_parameters:Record<string,unknown>,input:unknown) {
  const value=object(input);if(JSON.stringify(value).length>1048576)fail('limit','Cross-target result exceeds one MiB; narrow its scope.');
  return value;
}
export const transferCategories=['function_names','function_signatures','function_plate_comments','function_calling_conventions','function_no_return_flags',
  'function_tags','function_locals','data_types','data_definitions','data_plate_comments','instruction_comments','data_item_comments','labels','globals','external_locations','bookmarks','equates'] as const;
export function transferResult(input:unknown,dryRun:boolean) {
  const value=object(input);if(Number(value.errors)!==0)fail('partial','Documentation transfer reported an incomplete outcome.');
  const categories:Record<string,{planned:number;applied:number}>={};let total=0;
  for(const key of transferCategories){const item=object(value[key]),planned=Number(item.planned),applied=Number(item.applied);
    if(applied!==planned)fail('partial','Documentation transfer skipped part of '+key);categories[key]={planned,applied};total+=applied;}
  return {dryRun,categories,total};
}
/** Routing identities become logical scopes; arbitrary function/symbol names remain untouched. */
export function logicalPrograms(value:unknown,names:Map<string,Scope>):unknown {
  if(Array.isArray(value))return value.map(item=>logicalPrograms(item,names));
  if(!value||typeof value!=='object')return value;
  return Object.fromEntries(Object.entries(value).filter(([key])=>!['source_path','target_path'].includes(key)).map(([key,item])=>
    [key,['program','source_program','target_program'].includes(key)&&typeof item==='string'&&names.has(item)?names.get(item):logicalPrograms(item,names)]));
}
