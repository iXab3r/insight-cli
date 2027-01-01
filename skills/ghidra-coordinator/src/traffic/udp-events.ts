import koffi from 'koffi';
import type {Flow} from './ownership.js';
import {Datagrams} from './ownership.js';

// A dedicated, memory-only Microsoft-Windows-Kernel-Network session. The
// provider's UDP event payload identifies the process that sent or received
// a datagram even when two sockets share a port. Never use the header PID.
const advapi=koffi.load('advapi32.dll');
const start=advapi.func('uint32 StartTraceW(void *id, str16 name, void *config)');
const control=advapi.func('uint32 ControlTraceW(uint64 id, str16 name, void *config, uint32 code)');
const enable=advapi.func('uint32 EnableTraceEx2(uint64 id, void *provider, uint32 ctrl, uint8 lvl, uint64 any, uint64 all, uint32 timeout, void *params)');
const open=advapi.func('uint64 OpenTraceW(void *cfg)');
const run=advapi.func('uint32 ProcessTrace(void *handles, uint32 count, void *start, void *end)');
const close=advapi.func('uint32 CloseTrace(uint64 handle)');
const callback=koffi.pointer(koffi.proto('void InsightEventRecord(void *record)'));
const provider=Buffer.from('492ad47d295332488dfd43d979153a88','hex');

export function udpEvents(capture:string,ports:number[]) {
  // Offsets from the Windows SDK's 64-bit EVENT_TRACE_PROPERTIES,
  // EVENT_TRACE_LOGFILEW and EVENT_RECORD structures.
  if (process.arch==='ia32') throw Error('UDP attribution requires 64-bit Windows.');
  const name='Insight-Traffic-'+capture,label=Buffer.from(name+'\0','utf16le');
  const config=Buffer.alloc(4096),id=Buffer.alloc(8),reader=Buffer.alloc(448);
  config.writeUInt32LE(config.length);
  config.writeUInt32LE(1,40); // performance counter
  config.writeUInt32LE(0x20000,44); // WNODE_FLAG_TRACED_GUID
  config.writeUInt32LE(256,64); // EVENT_TRACE_REAL_TIME_MODE
  config.writeUInt32LE(1,68);
  config.writeUInt32LE(120,116);
  const events=new Datagrams();
  const receive=(ptr:bigint)=>{
    const header=Buffer.from(koffi.view(ptr,104));
    const event=header.readUInt16LE(40);
    if (![42,43,58,59].includes(event)||!header.subarray(24,40).equals(provider)) return;
    const width=event>=58?16:4;
    const end=8+2*width;
    if (header.readUInt16LE(86)<end+4) return;
    const data=Buffer.from(koffi.view(header.readBigUInt64LE(96),end+4));
    const src=data.readUInt16BE(end+2),dst=data.readUInt16BE(end);
    if (ports.length&&!ports.includes(src)&&!ports.includes(dst)) return;
    const flow:Flow={tcp:false,source:{address:data.toString('hex',8+width,end),port:src},
      destination:{address:data.toString('hex',8,8+width),port:dst},size:data.readUInt32LE(4)};
    events.add(flow,(header.readBigUInt64LE(16)-116444736000000000n)*100n,
      event===42||event===58?'send':'receive',data.readUInt32LE());
  };
  const handler=koffi.register(receive,callback);
  reader.writeBigUInt64LE(koffi.address(label),8);
  reader.writeUInt32LE(0x10000100,28); // PROCESS_TRACE_MODE_EVENT_RECORD | REAL_TIME
  reader.writeBigUInt64LE(handler,424);
  const status=start(id,name,config);
  if (status) {
    koffi.unregister(handler);
    throw Error('Windows UDP event tracing failed ('+status+'). Check ETW permissions or choose --transport tcp.');
  }
  const session=id.readBigUInt64LE();
  const terminate=()=>control(session,null,config,1);
  process.once('exit',terminate);
  const trace=open(reader);
  const error=enable(session,provider,1,5,48,0,0,null);
  if (error||trace===0xffffffffffffffffn) {
    terminate();process.off('exit',terminate);close(trace);koffi.unregister(handler);
    throw Error('Cannot enable Windows UDP attribution ('+error+'). Check ETW permissions or choose --transport tcp.');
  }
  const handles=Buffer.alloc(8);
  handles.writeBigUInt64LE(BigInt(trace));
  const finished=new Promise<number>(resolve=>{
    run.async(handles,1,null,null,(err:Error|null,result:number)=>resolve(err?-1:result));
  });
  const flush=setInterval(()=>{
    control(session,null,config,3);
    events.expire(BigInt(Date.now()-4000)*1000000n);
  },200);
  let closing:Promise<void>|undefined;
  async function stop() {
    clearInterval(flush);
    const status=terminate();
    process.off('exit',terminate);
    if (status) close(trace);
    const code=await finished;
    if (!status) close(trace);
    koffi.unregister(handler);
    // Keep both input buffers alive through ProcessTrace.
    void reader;void label;
    if (status||code||config.readUInt32LE(88)||config.readUInt32LE(100))
      throw Error('Windows UDP event session lost data or stopped unexpectedly.');
  }
  return {events,close:()=>closing??=stop()};
}
