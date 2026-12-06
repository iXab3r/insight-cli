import {fail} from './model.js';

const record=(v:unknown):v is Record<string,unknown>=>!!v&&typeof v==='object'&&!Array.isArray(v);
export function functionFailure(selector:string,reason:string,diagnostic?:unknown):never {
  const nativeDiagnostic=typeof diagnostic==='string'?diagnostic.replace(/[\u0000-\u001f\u007f-\u009f]/g,' '):undefined;
  const recovery=reason==='function_not_found'?` No function is defined at ${selector}. ghidra functions inspect --function ${selector} --resolve-address containing-or-preceding (same --session/--target) reads the function that contains it or the preceding entry, a candidate (see resolution.distanceBytes). For executable bytes without a function, ghidra functions decode --address ${selector} reads the instructions without changing the program, and ghidra functions create --address <entry> defines the function so it can be decompiled.`:
    reason==='native_function_failure'||reason==='missing_decompiler_text'?' For an existing function entry, try ghidra functions force-decompile --function <entry> with the same session/target. This refreshes decompiler output, not Listing instructions or stored xrefs; use functions decode for bounded local bytes.':'';
  fail('partial','Function inspection failed: '+reason+'.'+recovery,{selector,reason,...(nativeDiagnostic?{nativeDiagnostic}:{})});
}
export function functionResult(value:unknown,selector:string){
  const found=record(value)&&record(value.functions)?value.functions[selector]:undefined;
  if(!record(found))functionFailure(selector,'invalid_native_shape');
  if(found.error!==undefined)functionFailure(selector,typeof found.error==='string'&&/^Function not found\b/i.test(found.error)?'function_not_found':'native_function_failure',found.error);
  return found;
}
