import {fail,object} from './model.js';

export interface EntryOptions {resolveAddress?:string;maxEntryDistance?:number;maxUnwindBytes?:number}
export interface LegacyEntryRequest {addresses:string[];maximum:number}
export type EntryRequest=LegacyEntryRequest|{addresses:string[];unwindMaximum:number};
export interface EntryResolution {requestedAddress:string;kind:string;recordedBodyContainsAddress:boolean;distanceBytes?:number;database?:unknown;boundary?:unknown}
export interface LocatedEntry {entry?:string;resolution?:EntryResolution;reason?:string;status?:'partial'}
export function functionSelectors(parameters:Record<string,unknown>):string[]{
  const selectors=String(parameters.functions||parameters.function||'').split(',').map(s=>s.trim());
  if(!selectors.length||selectors.length>20||selectors.some(s=>!s||s.length>128)||new Set(selectors).size!==selectors.length)
    fail('invalid','Select 1–20 distinct function names or addresses.');
  return selectors;
}
export function entryAddress(value:unknown):string {
  if(typeof value!=='string'||! /^(?:0x)?[a-f0-9]{1,16}$/i.test(value))fail('invalid','Address resolution requires 1–20 default-space hexadecimal addresses, not names.');
  return BigInt('0x'+value.replace(/^0x/i,'')).toString(16);
}
/** Validate before opening/probing native state; ordinary inspection keeps its original contract. */
export function entryRequest(parameters:Record<string,unknown>,options:EntryOptions):EntryRequest|undefined{
  if(options.resolveAddress===undefined){if(options.maxEntryDistance!==undefined||options.maxUnwindBytes!==undefined)fail('invalid','Resolution budgets require --resolve-address.');return;}
  if(options.resolveAddress==='containing-or-pe-runtime'){
    if(options.maxEntryDistance!==undefined)fail('invalid','PE runtime resolution excludes --max-entry-distance.');
    const unwindMaximum=options.maxUnwindBytes??4194304;
    if(!Number.isSafeInteger(unwindMaximum)||unwindMaximum<1||unwindMaximum>16777216)fail('invalid','--max-unwind-bytes must be between 1 and 16777216.');
    if(parameters.function&&parameters.functions)fail('invalid','Supply --function or --functions, not both, for address resolution.');
    return {addresses:[...new Set(functionSelectors(parameters).map(entryAddress))],unwindMaximum};
  }
  if(options.maxUnwindBytes!==undefined)fail('invalid','--max-unwind-bytes requires containing-or-pe-runtime.');
  if(options.resolveAddress!=='containing-or-preceding')fail('invalid','--resolve-address must be containing-or-preceding.');
  const maximum=options.maxEntryDistance;
  if(typeof maximum!=='number'||!Number.isSafeInteger(maximum)||maximum<1||maximum>65536)
    fail('invalid','Address resolution requires --max-entry-distance between 1 and 65536 bytes.');
  if(parameters.function&&parameters.functions)fail('invalid','Supply --function or --functions, not both, for address resolution.');
  return {addresses:[...new Set(functionSelectors(parameters).map(entryAddress))],maximum};
}
/** Ghidra's function-entry lookup (DB facts, never inferred semantic membership) by requested address. */
export function locatedEntries(raw:unknown,request:LegacyEntryRequest):Map<string,LocatedEntry>{
  const items=object(object(raw).items),out=new Map<string,LocatedEntry>();
  for(const at of request.addresses){
    const row=object(items[at]);
    if(row.status==='not_found'){out.set(at,{reason:String(row.reason)});continue;}
    if(typeof row.entryPoint!=='string'||typeof row.kind!=='string')fail('partial','Function-entry lookup omitted its entry facts.');
    const kind=row.kind;
    out.set(at,{entry:row.entryPoint,resolution:{requestedAddress:at,kind,recordedBodyContainsAddress:row.recordedBodyContainsAddress===true,...(kind==='recorded-containing'?{}:{distanceBytes:row.distanceBytes as number})}});
  }
  return out;
}
