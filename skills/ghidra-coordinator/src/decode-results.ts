import {object} from './model.js';
/** Ghidra's bounded linear decode, as returned. */
export function decodedInstructions(raw:unknown,_at:string,_maxBytes:number,_maxInstructions:number){
 return object(raw);
}
