import {collect,type Job} from './capture.js';

// The Factory owner can shut down after 60 idle seconds. Only background
// recordings need an independent process to own the live stream.
const controller=new AbortController();
const cancel=()=>controller.abort();
process.once('disconnect',cancel);
process.once('message',async(job:Job)=>{
  try {
    await collect(job,report=>{
      process.off('disconnect',cancel);
      process.send!({report});
    },controller.signal);
  } catch (e) {
    if (process.connected) process.send!({error:(e as Error).message});
  }
});
