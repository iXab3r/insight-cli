// Maps GhidraMCP debugger answers to public addresses (#161 wave 2).
import {object,fail} from './model.js';
import {publicAddress} from './research.js';
const failure=(raw:unknown)=>{const value=raw&&typeof raw==='object'?raw as Record<string,unknown>:{};
  return 'Debugger operation failed'+(typeof value.error==='string'?': '+value.error.slice(0,500):'.');};
export function debuggerResult(operation:string,_p:Record<string,unknown>,raw:unknown){
  if(['launch_offers','traces','modules','list_breakpoints','stack_trace'].includes(operation)){
    if(!Array.isArray(raw))fail('partial',failure(raw));
    const rows=raw.map(object);
    for(const row of rows)if(row.address!==undefined)row.address=publicAddress(row.address);
    if(operation==='modules')for(const row of rows)if(row.base!==undefined)row.base=publicAddress(row.base);
    return rows;
  }
  const value=object(raw);
  if(value.error!==undefined||value.success===false)fail('partial',failure(value));
  if(value.address!==undefined&&operation!=='registers')value.address=publicAddress(value.address);
  if(operation==='static_to_dynamic')value.static_address=publicAddress(value.static_address);
  if(value.dynamic_address!==undefined)value.dynamic_address=publicAddress(value.dynamic_address);
  return value;
}
