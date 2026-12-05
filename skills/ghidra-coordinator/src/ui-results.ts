import {object,fail,text} from './model.js';
import {publicAddress} from './research.js';
import type {Scope} from './core/coordinator.js';
/** Shapes a GUI bridge answer; the worker serves one program, so program routing names map to the selected context. */
export function uiResult(operation:string,raw:unknown,selected:Scope,label:string){
  const value=object(raw);
  if(operation==='tools'){
    if(!Array.isArray(value.tools)||value.tools.length>100)fail('partial','UI tool inventory is absent or unbounded.');
    const tools=value.tools.map(raw=>{const row=object(raw);text(row.name);if(typeof row.has_program_manager!=='boolean')fail('partial','UI tool omitted its program-manager capability.');
      const open=Array.isArray(row.open_programs)?row.open_programs.slice(0,100).map(()=>selected):[];
      return {name:row.name,hasProgramManager:row.has_program_manager,current:row.current_program===undefined?null:selected,open};});
    return {tools,count:tools.length};
  }
  if(operation==='goto'){
    if(value.success!==true)fail('partial','Navigation did not acknowledge the requested address.');
    return {address:publicAddress(value.address),...(typeof value.function==='string'?{function:value.function}:{})};
  }
  if(operation==='prompt_policy'){
    if(typeof value.enabled!=='boolean'||!Array.isArray(value.actions)||value.actions.length>1000)fail('partial','Prompt policy status is incomplete.');
    return value;
  }
  if(operation==='cursor'){
    const result:Record<string,unknown>={};
    for(const facet of ['address','function','selection','program']){
      if(!Object.hasOwn(value,facet)&&typeof value[facet+'_unavailable']!=='string')fail('partial','Cursor omitted a requested facet.');
      if(value[facet]===null||!Object.hasOwn(value,facet)){if(typeof value[facet+'_unavailable']!=='string')fail('partial','Unavailable cursor facet omitted its reason.');result[facet]=null;result[facet+'_unavailable']=value[facet+'_unavailable'];continue;}
      const row=object(value[facet]);
      if(facet==='program'){
        const {path:_path,executable_path:_executable,name:_name,...metadata}=row;
        result.program={...metadata,...selected,name:label};
      }else{
        const {program:_route,...data}=row;
        if(facet==='address')data.address=publicAddress(row.address);
        if(facet==='function'){text(row.function_name);text(row.signature);data.address=publicAddress(row.address);}
        if(facet==='selection'){
          if(typeof row.is_empty!=='boolean'||!Array.isArray(row.ranges)||row.ranges.length>10000)fail('partial','Cursor selection is incomplete.');
          data.ranges=row.ranges.map(raw=>{const range=object(raw);if(!Number.isSafeInteger(range.length)||Number(range.length)<1)fail('partial','Cursor selection range is invalid.');return {...range,start:publicAddress(range.start),end:publicAddress(range.end)};});
        }
        result[facet]={...data,...selected};
      }
    }
    return result;
  }
  fail('schema','UI operation lacks a result contract.');
}
