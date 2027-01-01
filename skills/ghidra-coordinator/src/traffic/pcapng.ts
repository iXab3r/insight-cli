import {fail,text} from '../model.js';
import {number} from '../research.js';
import {decodeFlow,type Flow,type Owner,type ResolvePacket} from './ownership.js';

export interface Selection {
  process?:string;
  pid?:number;
  ports:number[];
  protocol:'tcp'|'udp'|'both';
}

export const portOption={flags:'--port <ports>',description:'Either endpoint, repeatable or comma-separated (default: all ports)',
  parse:(value:string,previous:unknown)=>previous===undefined?value:previous+','+value};

export function ports(value:unknown) {
  if (value===undefined) return [];
  return [...new Set(text(value,1024).split(',').map(p=>{
    if (!/^\d+$/.test(p.trim())||+p<1||+p>65535) fail('invalid','--port expects port numbers from 1 to 65535.');
    return +p;
  }))];
}

export function selection(o:Record<string,unknown>):Selection {
  if ((o.process===undefined)===(o.pid===undefined)) fail('invalid','Select either --process <name.exe> or --pid <number>.');
  const name=o.process===undefined?undefined:text(o.process,260);
  if (name && /[\\/:*?"<>|\r\n]/.test(name)) fail('invalid','Specify an executable name without a path or wildcard.');
  const pid=o.pid===undefined?undefined:number(o.pid,0xffffffff,1);
  if (o.protocol!==undefined && o.transport!==undefined && o.protocol!==o.transport) fail('invalid','Choose one transport.');
  const protocol=o.transport??o.protocol??'both';
  if (protocol!=='tcp'&&protocol!=='udp'&&protocol!=='both') fail('invalid','Use --transport tcp, udp or both.');
  return {process:name,pid,ports:ports(o.port),protocol};
}

export function captureFilter(s:Selection) {
  const protocol=s.protocol==='both'?'(tcp or udp)':s.protocol;
  return protocol+(s.ports.length?' and ('+s.ports.map(p=>'port '+p).join(' or ')+')':'');
}

const padded=(n:number)=>Math.ceil(n/4)*4;
function option(code:number,value:Buffer) {
  const out=Buffer.alloc(4+padded(value.length));
  out.writeUInt16LE(code);out.writeUInt16LE(value.length,2);value.copy(out,4);
  return out;
}

// Wireshark process information custom block, PEN 32622, subtype 3.
function information(owner:Owner) {
  const ns=Buffer.alloc(8);ns.writeBigUInt64LE(owner.start);
  const fields=[option(2,Buffer.from(owner.name)),option(9,ns)];
  const b=Buffer.concat([Buffer.alloc(24),...fields,Buffer.alloc(8)]);
  b.writeUInt32LE(0x0bad);b.writeUInt32LE(b.length,4);b.writeUInt32LE(32622,8);
  b.writeUInt32LE(3,12);b.writeUInt32LE(b.length-24,16);b.writeUInt32LE(owner.pid,20);
  b.writeUInt32LE(b.length,b.length-4);
  return b;
}

interface Adapter {link:number;resolution:bigint}
function adapter(block:Buffer):Adapter {
  let resolution=1000000n;
  for (let at=16;at+4<=block.length-4;) {
    const code=block.readUInt16LE(at),size=block.readUInt16LE(at+2);
    if (!code) break;
    if (code===9) {
      const n=block[at+4]!;
      resolution=(n&128?2n:10n)**BigInt(n&127);
    }
    at+=4+padded(size);
  }
  return {link:block.readUInt16LE(8),resolution};
}

export interface RecordBlock {block:Buffer;flow?:Flow;at?:bigint}

// Only local little-endian Dumpcap output reaches this reader. Decode
// before the ETW delay so adjacent datagrams can compete for the same event.
export class ProcessFilter {
  private readonly seen=new Map<number,bigint>();
  private readonly adapters:Adapter[]=[];
  private pending=Buffer.alloc(0);
  packets=0;
  bytes=0;
  unattributed=0;
  constructor(private readonly resolve:ResolvePacket) {}
  get pids(){return [...this.seen.keys()];}
  get interfaces(){return this.adapters.length;}
  get incomplete(){return this.pending.length!==0;}

  private decode(block:Buffer):RecordBlock|undefined {
    switch (block.readUInt32LE(0)) {
      case 0x0a0d0d0a: return {block};
      case 1: this.adapters.push(adapter(block));return {block};
      case 6: break;
      default: return;
    }
    const {link,resolution}=this.adapters[block.readUInt32LE(8)]!;
    const stamp=(BigInt(block.readUInt32LE(12))<<32n)+BigInt(block.readUInt32LE(16));
    const size=block.readUInt32LE(20);
    const flow=decodeFlow(block.subarray(28,28+size),link);
    if (!flow) {this.unattributed++;return;}
    return {block,flow,at:stamp*1000000000n/resolution};
  }

  *select({block,flow,at}:RecordBlock):Generator<Buffer> {
    if (!flow) {yield block;return;}
    const size=block.readUInt32LE(20);
    const {owners,direction,uncertain}=this.resolve(flow,at!);
    if (!owners.length) {if (uncertain) this.unattributed++;return;}
    const ids=[...new Set(owners.map(o=>o.pid))];
    const fields=[option(1,Buffer.from('Insight '+(direction??'both')+' '+ids.join(',')))];
    for (const owner of owners) {
      if (this.seen.get(owner.pid)!==owner.start) {
        yield information(owner);
        this.seen.set(owner.pid,owner.start);
      }
    }
    for (const pid of ids) {
      const pair=Buffer.alloc(8);pair.writeUInt32LE(pid);fields.push(option(8,pair));
    }
    const packet=Buffer.concat([block.subarray(0,28+padded(size)),...fields,Buffer.alloc(8)]);
    packet.writeUInt32LE(packet.length,4);packet.writeUInt32LE(packet.length,packet.length-4);
    this.packets++;this.bytes+=size;
    yield packet;
  }

  *push(chunk:Buffer):Generator<RecordBlock> {
    const data=this.pending.length?Buffer.concat([this.pending,chunk]):chunk;
    let at=0;
    while (at+8<=data.length) {
      const size=data.readUInt32LE(at+4);
      if (size<12 || size>16*1024*1024) throw Error('Unsupported Dumpcap block size.');
      if (at+size>data.length) break;
      const record=this.decode(data.subarray(at,at+size));
      if (record) yield record;
      at+=size;
    }
    this.pending=Buffer.from(data.subarray(at));
  }
}
