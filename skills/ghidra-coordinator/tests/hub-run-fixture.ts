// Runs a hub in a child process for hub-native.test.ts. argv[2] is the JSON of HubOptions without callbacks.
import {Hub} from '../src/hub/server.js';

const options=JSON.parse(process.argv[2]!);
const hub=await Hub.start({...options,autostartRegistered:async()=>false,log:(m:string)=>process.stderr.write(m+'\n')});
process.stdout.write('READY\n');
let last:number|undefined;
const timer=setInterval(()=>{const pid=hub.ghidra.pid;if(pid!==last){last=pid;process.stdout.write('GHIDRA '+(pid??'none')+'\n');}},200);
await hub.done;
clearInterval(timer);
