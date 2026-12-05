import {fail,object} from './model.js';
import type {LocatedEntry,EntryResolution} from './function-entries.js';

/** Ghidra's runtime-boundary lookup (recorded function and PE runtime-range facts) by requested address. */
export function locatedBoundaries(raw:unknown,request:{addresses:string[];unwindMaximum:number}){
 const v=object(raw),boundaryLookup=object(v.boundaryLookup),items=object(v.items);
 const entries=new Map<string,LocatedEntry>();
 for(const at of request.addresses){
   const row=object(items[at]),database=row.database===null||row.database===undefined?null:object(row.database),boundary=row.boundary===null||row.boundary===undefined?null:object(row.boundary);
   const resolution:EntryResolution={requestedAddress:at,kind:'unresolved',recordedBodyContainsAddress:database!==null,database,boundary};
   if(row.status==='resolved'){
     if(typeof row.entryPoint!=='string'||typeof row.kind!=='string')fail('partial','Function-boundary lookup omitted its entry facts.');
     entries.set(at,{entry:row.entryPoint,resolution:{...resolution,kind:row.kind}});
   }else entries.set(at,{status:'partial',reason:String(row.reason),resolution});
 }
 return {entries,boundaryLookup};
}
