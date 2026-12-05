import {object,fail} from './model.js';
/** Ghidra's bounded linear decode: shape only. */
export function decodedInstructions(raw:unknown,_at:string,_maxBytes:number,_maxInstructions:number){
 const value=object(raw);
 if(typeof value.input_bytes!=='string'||!Array.isArray(value.instructions)||typeof value.stop_reason!=='string')fail('partial','Malformed bounded instruction result.');
 return value;
}
