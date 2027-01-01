import {spawn} from 'node:child_process';
import {open,mkdir,rm} from 'node:fs/promises';
import {dirname,join} from 'node:path';
import {createServer,type Socket} from 'node:net';
import {once} from 'node:events';
import {Transform} from 'node:stream';
import {pipeline} from 'node:stream/promises';
import {atomicWrite} from '../tool-runtime/store.js';
import {captureFilter,ProcessFilter,type RecordBlock,type Selection} from './pcapng.js';
import {tool} from './runtime.js';
import type {udpEvents} from './udp-events.js';

export interface Capture extends Selection {
  capture:string;
  output:string;
  interfaces:string[];
  duration?:number;
}
export interface Job {spec:Capture;root:string;directory:string}
export const catalog=(root:string,id:string)=>join(root,'captures',id+'.json');
export const endpoint=(id:string)=>'\\\\.\\pipe\\insight.traffic.'+id;
export type Report=Capture & {
  state:'waiting'|'recording'|'completed'|'partial';
  ready:boolean;startedAt:string;durationSeconds:number;pids:number[];
  packets:number;bytes:number;unattributedPackets:number;droppedPackets:number|null;
  error?:string;
};
const alive=(pid:number)=>{try {process.kill(pid,0);return true;} catch {return false;}};

// Use Dumpcap's Windows child protocol (capture/sync_pipe.h). Closing the signal
// pipe also stops the collector if its parent disappears. D reports interface drops.
class Notifications {
  private rest=Buffer.alloc(0);
  dropped:number|null=null;
  error?:string;
  push(chunk:Buffer) {
    const data=Buffer.concat([this.rest,chunk]);
    let at=0;
    while (at+4<=data.length) {
      const size=data.readUIntBE(at+1,3);
      if (at+4+size>data.length) break;
      const type=data.toString('ascii',at,at+1);
      const message=data.toString('utf8',at+4,at+4+size);
      if (type==='D') this.dropped=(this.dropped??0)+parseInt(message,10);
      if (type==='E'||type==='B') this.error=message.replace(/[\x00-\x1f]+/g,' ').trim();
      at+=4+size;
    }
    this.rest=data.subarray(at);
  }
  diagnostic() {
    const message=this.error??this.rest.toString('utf8').trim();
    return message.split(/\r?\n/,1)[0]?.slice(0,1000);
  }
}

// ETW delivers events in batches. Hold the corresponding pipe bytes in memory
// until delivery, with backpressure, then drain the last batch on graceful stop.
function waitForEvents(trace:ReturnType<typeof udpEvents>|undefined,filter:ProcessFilter) {
  const pending:{due:number;records:RecordBlock[];size:number}[]=[];
  let bytes=0,resume:(()=>void)|undefined;
  const delay=new Transform({
    readableObjectMode:true,
    transform(chunk:Buffer,_,done) {
      try {
        const records=[...filter.push(chunk)];
        if (!records.length) return done();
        if (!trace||(!pending.length&&records.every(r=>!r.flow))) return done(null,records);
        for (const {flow,at} of records) if (flow&&!flow.tcp) trace.events.packet(flow,at!);
        pending.push({due:Date.now()+700,records,size:chunk.length});bytes+=chunk.length;
      } catch (e) {return done(e as Error);}
      if (bytes>=32*1024*1024) resume=done;else done();
    },
    flush(done) {
      if (!trace) return done();
      clearInterval(timer);
      void trace.close().then(()=>{for (const item of pending) this.push(item.records);done();},done);
    }
  });
  const timer=setInterval(()=>{
    const now=Date.now();
    while (pending.length&&pending[0]!.due<=now) {
      const {records,size}=pending.shift()!;
      bytes-=size;
      if (!delay.push(records)) break;
    }
    if (resume&&bytes<32*1024*1024) {const done=resume;resume=undefined;done();}
  },50);
  delay.once('close',()=>clearInterval(timer));
  return delay;
}

export async function collect(job:Job,ready:(report:Report)=>void,signal:AbortSignal):Promise<Report> {
  const {spec,root,directory}=job;
  const {windowsSockets}=await import('./windows.js');
  const sockets=windowsSockets(spec);
  let trace:ReturnType<typeof udpEvents>|undefined;
  const filter=new ProcessFilter((flow,at)=>{
    const owner=sockets.resolve(flow,at);
    return flow.tcp?owner:trace!.events.attribute(flow,at,owner);
  }),events=new Notifications();
  const path=catalog(root,spec.capture);
  let start=0,stopping=false,control:Socket|undefined;
  let finish!:(r:Report)=>void;
  const stopped=new Promise<Report>(resolve=>{finish=resolve;});
  const stop=()=>{if (!stopping) {stopping=true;control?.end('q');}};
  const snapshot=(end=false,error?:string):Report=>{
    const pids=filter.pids;
    const partial=error||events.dropped||filter.incomplete||filter.unattributed;
    return {...spec,pids,ready:!end,startedAt:new Date(start).toISOString(),
      durationSeconds:(Date.now()-start)/1000,packets:filter.packets,bytes:filter.bytes,
      unattributedPackets:filter.unattributed,droppedPackets:events.dropped,
      state:end?(partial?'partial':'completed'):pids.some(alive)?'recording':'waiting',error};
  };
  const signalServer=createServer(socket=>{
    control=socket;
    socket.on('error',()=>{});
    if (stopping) socket.end('q');
  });
  const commands=createServer(socket=>{
    socket.on('error',()=>{});
    socket.once('data',data=>{
      if (data[0]===1) {
        stop();
        void stopped.then(result=>socket.end(JSON.stringify(result)));
      } else socket.end(JSON.stringify(snapshot()));
    });
  });
  await mkdir(dirname(spec.output),{recursive:true,mode:0o700});
  const file=await open(spec.output,'wx',0o600);
  let armed=false;
  let failure:string|undefined;
  try {
    await once(signalServer.listen('\\\\.\\pipe\\wireshark.'+spec.capture+'.signal'),'listening');
    await once(commands.listen(endpoint(spec.capture)),'listening');
    signal.throwIfAborted();
    if (spec.protocol!=='tcp') trace=(await import('./udp-events.js')).udpEvents(spec.capture,spec.ports);
    sockets.sample();
    const args=['-Z','none','--signal-pipe',spec.capture,'-p','-f',captureFilter(spec),
      ...spec.interfaces.flatMap(i=>['-i',i]),...(spec.duration?['-a','duration:'+spec.duration]:[]),'-w','-'];
    const deadline=spec.duration?Date.now()+spec.duration*1000:Infinity;
    const child=spawn(tool(directory,'dumpcap'),args,{windowsHide:true,stdio:['ignore','pipe','pipe']});
    const exit=once(child,'close');
    // ETW runs on both sides of Dumpcap's lifetime. Only advance the
    // burst matching window during known live capture, never while draining.
    const capturing=()=>{
      const now=Date.now();
      if (trace&&!stopping&&child.exitCode===null&&now<deadline) trace.events.capturing(BigInt(now)*1000000n);
    };
    // Sample while Npcap buffers packets so a closing socket still has a
    // known interval. Snapshot errors must end the capture as partial.
    const timer=setInterval(()=>{
      try {sockets.sample();if (armed) capturing();} catch (e) {failure=(e as Error).message;stop();}
    },40);
    signal.addEventListener('abort',stop,{once:true});
    child.stderr.on('data',(b:Buffer)=>events.push(b));
    const stream=pipeline(child.stdout,waitForEvents(trace,filter),async function*(source) {
      for await (const records of source) {
        for (const record of records) yield* filter.select(record);
        if (!start && filter.interfaces===spec.interfaces.length) {
          start=Date.now();
          capturing();
          const state=snapshot();
          await atomicWrite(path,state);
          armed=true;
          ready(state);
        }
      }
    },file.createWriteStream());
    try {
      const [[code]]=await Promise.all([exit,stream]);
      if (code!==0||!armed||events.error) throw Error(events.diagnostic()||'Dumpcap stopped before completing capture. Run traffic doctor and check Npcap permissions.');
    } finally {
      clearInterval(timer);
      signal.removeEventListener('abort',stop);
      if (child.exitCode===null) child.kill();
    }
  } catch (e) {
    if (!armed) throw e;
    failure=(e as Error).message;
  } finally {
    signalServer.close();
    commands.close();
    control?.destroy();
    await trace?.close().catch(e=>{failure=e.message;});
    await file.close();
    if (!armed) await rm(spec.output,{force:true});
  }
  const result=snapshot(true,failure);
  try {await atomicWrite(path,result);} finally {finish(result);}
  return result;
}
