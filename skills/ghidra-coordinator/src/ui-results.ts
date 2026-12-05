import {object,fail} from './model.js';
import {publicAddress} from './research.js';
import type {Scope} from './core/coordinator.js';
/** Shapes a GUI bridge answer; the worker serves one program, so program routing names map to the selected context. */
export function uiResult(operation:string,raw:unknown,selected:Scope,label:string){
  const value=object(raw);
  if(value.error!==undefined||value.success===false)fail('partial','GUI operation failed'+(typeof value.error==='string'?': '+value.error.slice(0,500):'.'));
  if(operation==='tools'){
    const tools=(value.tools as unknown[]).map(raw=>{const row=object(raw);
      const open=Array.isArray(row.open_programs)?row.open_programs.map(()=>selected):[];
      return {name:row.name,hasProgramManager:row.has_program_manager,current:row.current_program===undefined?null:selected,open};});
    return {tools,count:tools.length};
  }
  if(operation==='goto')return {address:publicAddress(value.address),...(typeof value.function==='string'?{function:value.function}:{})};
  if(operation==='cursor'){
    const result:Record<string,unknown>={};
    for(const facet of ['address','function','selection','program']){
      if(value[facet]===null||value[facet]===undefined){result[facet]=null;result[facet+'_unavailable']=value[facet+'_unavailable'];continue;}
      const row=object(value[facet]);
      if(facet==='program'){
        const {path:_path,executable_path:_executable,name:_name,...metadata}=row;
        result.program={...metadata,...selected,name:label};
      }else{
        const {program:_route,...data}=row;
        if(facet==='address'||facet==='function')data.address=publicAddress(row.address);
        if(facet==='selection')data.ranges=(row.ranges as unknown[]).map(raw=>{const range=object(raw);return {...range,start:publicAddress(range.start),end:publicAddress(range.end)};});
        result[facet]={...data,...selected};
      }
    }
    return result;
  }
  return value;
}
