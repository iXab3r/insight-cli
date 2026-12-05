import {fileURLToPath} from 'node:url';
import {execFile} from 'node:child_process';
/** The packaged first-party Windows helper (Native AOT, win-x64); no script host or runtime compiler. */
export const windowsHelper=fileURLToPath(new URL('../../../runtime/native/windows/insight-windows-x64.exe',import.meta.url));
/** Runs one helper subcommand and returns its stdout; a non-zero exit rejects with the helper's exit code. */
export function windowsHelperRun(args:string[],input?:string|Buffer,maxBuffer=65536):Promise<Buffer>{
 return new Promise((resolve,reject)=>{
  const child=execFile(windowsHelper,args,{windowsHide:true,timeout:15000,maxBuffer,encoding:'buffer'},(error,stdout)=>error?reject(error):resolve(stdout));
  child.stdin?.on('error',()=>{});child.stdin?.end(input);
 });
}
export async function windowsHelperText(args:string[]){return (await windowsHelperRun(args)).toString('utf8').trim();}
