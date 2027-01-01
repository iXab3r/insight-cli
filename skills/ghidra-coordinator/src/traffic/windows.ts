import koffi from 'koffi';
import {networkInterfaces} from 'node:os';
import {basename} from 'node:path';
import type {Selection} from './pcapng.js';
import {SocketHistory,type Binding,type Owner} from './ownership.js';

const ip=koffi.load('iphlpapi.dll'),kernel=koffi.load('kernel32.dll');
const openProcess=kernel.func('void *OpenProcess(uint32 access, int inherit, uint32 pid)');
const imageName=kernel.func('int QueryFullProcessImageNameW(void *handle, uint32 flags, void *name, void *size)');
const times=kernel.func('int GetProcessTimes(void *handle, void *start, void *end, void *kernel, void *user)');
const close=kernel.func('int CloseHandle(void *handle)');
const clock=kernel.func('void GetSystemTimePreciseAsFileTime(void *time)');
const inet=koffi.load('ws2_32.dll').func('int inet_pton(int family, const char *address, void *result)');
const table=(name:string)=>ip.func('uint32 '+name+'(void *rows, void *size, int sort, uint32 family, uint32 kind, uint32 reserved)');
const udp=table('GetExtendedUdpTable'),tcp=table('GetExtendedTcpTable');
const unixNs=(buffer:Buffer,at=0)=>(buffer.readBigUInt64LE(at)-116444736000000000n)*100n;

function identity(pid:number):Owner|undefined {
  const handle=openProcess(0x1000,0,pid); // PROCESS_QUERY_LIMITED_INFORMATION
  if (!handle) return;
  try {
    const name=Buffer.alloc(65536),size=Buffer.alloc(4),start=Buffer.alloc(8),unused=Buffer.alloc(24);
    size.writeUInt32LE(name.length/2);
    if (!imageName(handle,0,name,size)||!times(handle,start,unused,unused.subarray(8),unused.subarray(16))) return;
    return {pid,name:basename(name.toString('utf16le',0,size.readUInt32LE()*2)),start:unixNs(start)};
  } finally {close(handle);}
}

function addresses() {
  const result=new Set<string>();
  for (const entries of Object.values(networkInterfaces())) for (const item of entries??[]) {
    const v6=item.family==='IPv6',b=Buffer.alloc(v6?16:4);
    if (inet(v6?23:2,item.address.split('%')[0],b)) result.add(b.toString('hex'));
  }
  return result;
}

// Windows SDK MIB_{TCP,UDP}{,6}ROW_OWNER_MODULE. LARGE_INTEGER gives
// these rows (and the first row after the count) 8-byte alignment.
function reader(isTCP:boolean,v6:boolean) {
  const query=isTCP?tcp:udp;
  const stride=isTCP?(v6?192:160):(v6?176:160);
  const local=isTCP&&!v6?4:0,port=v6?20:local+4;
  const pid=isTCP?(v6?52:20):(v6?24:8);
  const created=isTCP?(v6?56:24):(v6?32:16);
  const size=Buffer.alloc(4);
  let rows=Buffer.alloc(65536);
  return function*():Generator<Binding> {
    for (;;) {
      size.writeUInt32LE(rows.length);
      const code=query(rows,size,0,v6?23:2,isTCP?8:2,0);
      if (!code) break;
      if (code!==122) throw Error('Cannot read Windows socket owners (error '+code+').');
      rows=Buffer.alloc(size.readUInt32LE()+4096);
    }
    const count=rows.readUInt32LE();
    for (let i=0,base=8;i<count;i++,base+=stride) {
      if (isTCP && !rows.readUInt16BE(base+(v6?44:16))) continue;
      function endpoint(address:number,port:number) {
        const hex=rows.toString('hex',base+address,base+address+(v6?16:4));
        return {address:v6&&hex.startsWith('00000000000000000000ffff')?hex.slice(24):hex,port:rows.readUInt16BE(base+port)};
      }
      yield {local:endpoint(local,port),remote:isTCP?endpoint(v6?24:12,v6?44:16):undefined,
        pid:rows.readUInt32LE(base+pid),created:unixNs(rows,base+created)};
    }
  };
}

export function windowsSockets(target:Selection) {
  const history=new SocketHistory(target,addresses());
  const readers=[true,false].filter(t=>target.protocol!==(t?'udp':'tcp')).flatMap(t=>[reader(t,false),reader(t,true)]);
  const time=Buffer.alloc(8);
  function* bindings() {for (const read of readers) yield* read();}
  let sampled=0n;
  const sample=()=>{
    clock(time);
    sampled=unixNs(time);
    history.sample(bindings(),sampled,identity);
  };
  return {sample,resolve:(flow:Parameters<typeof history.resolve>[0],at:bigint)=>{
    if (at>sampled) sample();
    return history.resolve(flow,at);
  }};
}
