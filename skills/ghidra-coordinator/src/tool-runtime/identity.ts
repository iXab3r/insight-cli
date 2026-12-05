import {readFile} from 'node:fs/promises';
import {execFile} from 'node:child_process';
import {promisify} from 'node:util';
import {windowsHelperText} from './windows-helper.js';
const exec=promisify(execFile);
function unavailable(pid:number):ProcessIdentity|undefined {try{process.kill(pid,0);}catch(e){if((e as NodeJS.ErrnoException).code==='ESRCH')return;}return {birth:'unavailable',strong:false};}
export interface ProcessIdentity {birth:string;strong:boolean;group?:number}
const weekdays=['Sun','Mon','Tue','Wed','Thu','Fri','Sat'],months=['Jan','Feb','Mar','Apr','May','Jun','Jul','Aug','Sep','Oct','Nov','Dec'];
/** macOS `ps -o lstart` in the C locale and UTC, e.g. `Thu Dec  3 21:56:45 2026`, naming a real instant. */
function canonicalDarwinBirth(birth:string){
 const m=/^([A-Z][a-z]{2}) ([A-Z][a-z]{2}) ([ 1-3]\d) (\d{2}):(\d{2}):(\d{2}) (\d{4})$/.exec(birth);if(!m)return false;
 const [,weekday,monthName,day,hours,minutes,seconds,year]=m as unknown as string[],month=months.indexOf(monthName!);if(month<0)return false;
 const at=new Date(Date.UTC(Number(year),month,Number(day),Number(hours),Number(minutes),Number(seconds)));
 return at.getUTCFullYear()===Number(year)&&at.getUTCMonth()===month&&at.getUTCDate()===Number(day)&&at.getUTCHours()===Number(hours)&&
  at.getUTCMinutes()===Number(minutes)&&at.getUTCSeconds()===Number(seconds)&&weekdays[at.getUTCDay()]===weekday&&String(Number(day)).padStart(2,' ')===day;
}
/** Exactly what this platform's probe emits; placeholders and foreign, malformed or non-canonical values never compare. */
export function comparableBirth(birth:unknown):birth is string{
 if(typeof birth!=='string')return false;
 const counter=(value:string,max:bigint)=>/^(0|[1-9]\d{0,19})$/.test(value)&&BigInt(value)<=max;
 if(process.platform==='linux'){ // boot ID : start ticks (unsigned 64-bit)
  const m=/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}:(\d+)$/.exec(birth);return Boolean(m&&counter(m[1]!,18446744073709551615n));
 }
 if(process.platform==='win32')return counter(birth,3155378975999999999n); // UTC creation ticks up to DateTime.MaxValue
 if(process.platform==='darwin')return canonicalDarwinBirth(birth);
 return false;
}
/**
 * The process now at a recorded PID has a different start identity of the same comparable shape: the recorded
 * process ended and the PID was reused. This proves absence only; it never grants authority over the new holder.
 */
export function birthChanged(recorded:unknown,current:ProcessIdentity|undefined):boolean{
 return comparableBirth(recorded)&&current!==undefined&&comparableBirth(current.birth)&&current.birth!==recorded;
}
export async function processIdentity(pid:number):Promise<ProcessIdentity|undefined>{
 return probeIdentity(pid);
}
async function probeIdentity(pid:number):Promise<ProcessIdentity|undefined>{
 if(!Number.isSafeInteger(pid)||pid<1)return;
 try{
  if(process.platform==='linux'){
   const raw=await readFile('/proc/'+pid+'/stat','utf8'),parts=raw.slice(raw.lastIndexOf(')')+2).split(' ');
   if(parts[0]==='Z')return;
   return {birth:(await readFile('/proc/sys/kernel/random/boot_id','utf8')).trim()+':'+parts[19],strong:true,group:Number(parts[2])};
  }
  if(process.platform==='darwin'){
   const r=await exec('/bin/ps',['-p',String(pid),'-o','stat=','-o','pgid=','-o','lstart='],{env:{PATH:'/usr/bin:/bin',LC_ALL:'C',TZ:'UTC'},timeout:3000,maxBuffer:4096});
   const match=r.stdout.trim().match(/^(\S+)\s+(\d+)\s+(.+)$/);if(!match)return unavailable(pid);if(match[1]!.startsWith('Z'))return;
   // ps birth time is second-resolution; recovered macOS processes additionally need a tool identity hook.
   return {birth:match[3]!,strong:false,group:Number(match[2])};
  }
  if(process.platform==='win32'){
   // The packaged helper answers `<pid> <UTC creation ticks>`, `<pid> absent` or `<pid> error`.
   const answer=(await windowsHelperText(['birth',String(pid)])).split(' ')[1];
   return answer==='absent'?undefined:answer&&/^\d+$/.test(answer)?{birth:answer,strong:true}:unavailable(pid);
  }
  try{process.kill(pid,0);return {birth:'unverified',strong:false};}catch{return;}
 }catch(error){
  if(['ENOENT','ESRCH','EACCES','EPERM'].includes((error as NodeJS.ErrnoException).code??'')||(error as {code?:number}).code===1)return unavailable(pid);
  throw error;
 }
}
