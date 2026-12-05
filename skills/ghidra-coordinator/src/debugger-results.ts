// Shapes and checks GhidraMCP debugger answers (#161 wave 2).
import {object,fail,text} from './model.js';
import {publicAddress} from './research.js';
const array=(raw:unknown)=>{if(!Array.isArray(raw))fail('partial','Debugger inventory is absent.');return raw.map(object);};
const count=(value:unknown)=>{if(!Number.isSafeInteger(value)||Number(value)<0)fail('partial','Debugger count is invalid.');};
export function debuggerExecutionSettled(operation:string,before:Record<string,unknown>,after:Record<string,unknown>){
  if(after.target_connected!==true)return false;
  const advanced=/^\d+$/.test(String(after.snap))&&/^\d+$/.test(String(before.snap))&&BigInt(String(after.snap))>BigInt(String(before.snap));
  if(operation==='resume')return after.execution_state==='RUNNING'||after.execution_state==='STOPPED'&&advanced;
  return after.execution_state==='STOPPED'&&(operation!=='step'||advanced);
}
export function debuggerResult(operation:string,p:Record<string,unknown>,raw:unknown){
  if(['launch_offers','traces','modules','list_breakpoints','stack_trace'].includes(operation)){
    const rows=array(raw);for(const row of rows){
      if(operation==='launch_offers'){text(row.title);text(row.config_name);if(typeof row.supports_image!=='boolean'||typeof row.requires_image!=='boolean'||!Array.isArray(row.parameters))fail('partial','Debugger launch offer is incomplete.');}
      if(operation==='traces'){text(row.name);if(typeof row.current!=='boolean')fail('partial','Trace selection is absent.');count(row.module_count);count(row.thread_count);}
      if(operation==='modules'){text(row.name);if(row.base!==undefined)row.base=publicAddress(row.base);if(row.size!==undefined&&!/^0x[0-9a-f]+$/i.test(String(row.size)))fail('partial','Module size is invalid.');}
      if(operation==='list_breakpoints'){row.address=publicAddress(row.address);count(row.trace_location_count);if(typeof row.name!=='string'||row.name.length>4096||row.name.includes('\0'))fail('partial','Breakpoint name is invalid.');text(row.state);if(!Array.isArray(row.kinds)||row.kinds.some(kind=>typeof kind!=='string'))fail('partial','Breakpoint kinds are absent.');}
      if(operation==='stack_trace'){count(row.level);if(row.address!==undefined)row.address=publicAddress(row.address);}
    }
    return rows;
  }
  const value=object(raw);
  if(['write_memory','write_register'].includes(operation)){
    if(value.status!=='written')fail('partial','Live write was not acknowledged.');
    if(operation==='write_memory')value.address=publicAddress(value.address);
  }else if(['timeline','objects','object_values'].includes(operation)){
    if(!Array.isArray(value.items)||typeof value.complete!=='boolean'||value.items.length>Number(p.limit??1000))fail('partial','Trace inventory omitted its bounded completion contract.');
    for(const rawRow of value.items){const row=object(rawRow);
      if(operation==='timeline'){if(! /^-?\d+$/.test(String(row.snap))||typeof row.description!=='string')fail('partial','Trace timeline row is incomplete.');}
      if(operation==='objects'){if(! /^\d+$/.test(String(row.object_id))||typeof row.path!=='string'||typeof row.schema!=='string'||typeof row.life!=='string')fail('partial','Trace object row is incomplete.');}
      if(operation==='object_values'){if(typeof row.lifespan!=='string'||typeof object(row.value).kind!=='string')fail('partial','Trace value row is incomplete.');}}
  }else if(operation==='schedule'){
    if(value.validated!==true||value.executed!==false||typeof value.schedule!=='string'||! /^-?\d+$/.test(String(value.base_snap))||! /^\d+$/.test(String(value.ticks))||! /^\d+$/.test(String(value.patches))||typeof value.snap_only!=='boolean')fail('partial','Trace schedule validation is incomplete.');
  }else if(operation==='status'){
    if(value.debugger_active!==true||typeof value.trace_active!=='boolean')fail('partial','Debugger status is incomplete.');count(value.open_traces);
    if(value.trace_active){if(typeof value.target_connected!=='boolean')fail('partial','Trace connection state is absent.');count(value.module_count);if(value.execution_state!==undefined&&!['RUNNING','STOPPED','ALIVE','TERMINATED','UNKNOWN','INACTIVE'].includes(String(value.execution_state)))fail('partial','Debugger execution state is invalid.');}
  }else if(operation==='registers'){
    for(const [name,register]of Object.entries(value)){text(name,128);if(typeof register!=='string'||!/^0x[a-f0-9]{1,16}$/i.test(register))fail('partial','Register result is not an exact hexadecimal value.');}
  }else if(operation==='read_memory'){
    if(typeof value.hex!=='string')fail('partial','Debugger memory read omitted its bytes.');
    value.address=publicAddress(value.address);
  }else if(operation==='static_to_dynamic'){
    value.static_address=publicAddress(value.static_address);value.dynamic_address=publicAddress(value.dynamic_address);
  }else if(operation==='dynamic_to_static'){
    if(typeof value.module!=='string')fail('partial','Dynamic mapping result is incomplete.');value.dynamic_address=publicAddress(value.dynamic_address);
  }else{
    const expected:Record<string,string>={launch:'launched',resume:'resumed',interrupt:'interrupted',step:p.kind==='out'?'stepped_out':'stepped',set_breakpoint:'set',remove_breakpoint:'removed'};
    if(value.status!==expected[operation]||!expected[operation])fail('partial','Debugger action did not establish its expected result.');
    if(operation==='launch'){text(value.offer_title);text(value.trace_name);}
    if(operation==='set_breakpoint'||operation==='remove_breakpoint')value.address=publicAddress(value.address);
  }
  return value;
}
