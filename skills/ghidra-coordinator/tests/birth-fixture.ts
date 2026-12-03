import {spawn} from 'node:child_process';
import {once} from 'node:events';
import {setTimeout as delay} from 'node:timers/promises';
import {processIdentity} from '../src/tool-runtime/identity.js';

/**
 * A real start identity of another process, in this platform's exact probe format, that differs from this test
 * process's own and from `avoid`. Some probes resolve birth to a second, so a colliding helper is retried a second later.
 */
export async function otherBirth(...avoid:string[]):Promise<string>{
 const excluded=new Set([(await processIdentity(process.pid))!.birth,...avoid]);
 for(let attempt=0;attempt<5;attempt++){
  const child=spawn(process.execPath,['-e','setInterval(()=>{},1000)'],{stdio:'ignore'});
  try{const birth=(await processIdentity(child.pid!))!.birth;if(!excluded.has(birth))return birth;}
  finally{child.kill('SIGKILL');await once(child,'close');}
  await delay(1100);
 }
 throw Error('No helper process with a distinct birth');
}
