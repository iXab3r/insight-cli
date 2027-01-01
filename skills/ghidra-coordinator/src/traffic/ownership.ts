import type {Selection} from './pcapng.js';

export interface Endpoint {address:string;port:number}
export interface Flow {tcp:boolean;size?:number;source:Endpoint;destination:Endpoint}
export interface Owner {pid:number;name:string;start:bigint}
export interface Attribution {owners:Owner[];direction?:'send'|'receive';uncertain?:boolean}
export type ResolvePacket=(flow:Flow,at:bigint)=>Attribution;

export function decodeFlow(packet:Buffer,link:number):Flow|undefined {
  let offset=0;
  if (link===1) {
    if (packet.length<14) return;
    offset=14;
    while (packet.length>=offset+4 && [0x8100,0x88a8].includes(packet.readUInt16BE(offset-2))) offset+=4;
    if (![0x0800,0x86dd].includes(packet.readUInt16BE(offset-2))) return;
  } else if (link===0||link===108) offset=4;
  else if (link!==101&&link!==228&&link!==229) return;
  const ip=packet.subarray(offset);
  let src:string,dst:string,transport:number,at:number;
  if (ip.length>=20&&ip[0]!>>4===4) {
    if (ip.readUInt16BE(6)&0x1fff) return;
    src=ip.toString('hex',12,16);dst=ip.toString('hex',16,20);
    at=(ip[0]!&15)*4;transport=ip[9]!;
    if (at<20) return;
  } else if (ip.length>=40&&ip[0]!>>4===6) {
    src=ip.toString('hex',8,24);dst=ip.toString('hex',24,40);
    at=40;transport=ip[6]!;
    while ([0,43,44,60].includes(transport)) {
      if (at+8>ip.length || (transport===44 && (ip.readUInt16BE(at+2)&0xfff8))) return;
      const length=transport===44?8:8*(ip[at+1]!+1);
      transport=ip[at]!;at+=length;
    }
  } else return;
  if ((transport!==6&&transport!==17)||at+4>ip.length) return;
  if (transport===17&&at+8>ip.length) return;
  return {tcp:transport===6,size:transport===17?ip.readUInt16BE(at+4)-8:undefined,source:{address:src,port:ip.readUInt16BE(at)},destination:{address:dst,port:ip.readUInt16BE(at+2)}};
}

export interface Binding {
  local:Endpoint;remote?:Endpoint;pid:number;created:bigint;
}
interface Observation extends Binding {until:bigint;owner?:Owner}
function key(local:Endpoint,remote?:Endpoint) {
  return local.address+':'+local.port+(remote?'/'+remote.address+':'+remote.port:'');
}

// Windows supplies the creation time of a socket, but no close time. A sample
// proves ownership only from creation through that sample, never beyond it.
// Keep recent samples for packets still buffered in Npcap or Dumpcap.
export class SocketHistory {
  private readonly rows=new Map<string,Observation[]>();
  private pinnedStart?:bigint;
  constructor(private readonly target:Selection,private readonly addresses:Set<string>) {}

  sample(bindings:Iterable<Binding>,at:bigint,identity:(pid:number)=>Owner|undefined) {
    const cutoff=at-3000000000n;
    for (const [k,rows] of this.rows) {
      for (let i=rows.length-1;i>=0;i--) if (rows[i]!.until<cutoff) rows.splice(i,1);
      if (!rows.length) this.rows.delete(k);
    }
    const names=new Map<number,Owner|undefined>();
    for (const row of bindings) {
      const k=key(row.local,row.remote);
      let rows=this.rows.get(k);
      if (!rows) this.rows.set(k,rows=[]);
      const old=rows.find(r=>r.created===row.created&&r.pid===row.pid);
      if (old) {old.until=at;continue;}
      let owner:Owner|undefined;
      if (row.pid && (this.target.pid===undefined||row.pid===this.target.pid)) {
        if (!names.has(row.pid)) names.set(row.pid,identity(row.pid));
        const candidate=names.get(row.pid);
        if (candidate && candidate.start<=row.created) {
          if (this.target.pid!==undefined) {
            this.pinnedStart??=candidate.start;
            if (candidate.start===this.pinnedStart) owner=candidate;
          } else if (candidate.name.toLowerCase()===this.target.process!.toLowerCase()) owner=candidate;
        }
      }
      rows.push({...row,until:at,owner});
    }
  }

  resolve:ResolvePacket=(flow,at)=>{
    const owners:Owner[]=[];
    let uncertain=false,direction:Attribution['direction'];
    const lookup=(local:Endpoint,other:Endpoint,side:'send'|'receive')=>{
      const addr=local.address;
      if (!this.addresses.has(addr)&&!(addr.length===8&&addr.startsWith('7f'))&&addr!=='00000000000000000000000000000001') return;
      const candidates=this.rows.get(key(local,flow.tcp?other:undefined))??[];
      const rows=flow.tcp?candidates:[...candidates,...(this.rows.get(key({address:'0'.repeat(addr.length),port:local.port}))??[])];
      const current=rows.filter(r=>r.created<=at&&at<=r.until);
      if (current.length!==1) {uncertain=true;return;}
      const row=current[0]!;
      if (!row.pid) uncertain=true;
      if (row.owner) {owners.push(row.owner);direction=side;}
    };
    lookup(flow.source,flow.destination,'send');
    lookup(flow.destination,flow.source,'receive');
    return {owners,direction:owners.length===1?direction:undefined,uncertain};
  };
}

type Side='send'|'receive';
interface Stamp {at:bigint}
interface Event extends Stamp {pid:number}
interface Timeline {packets:Stamp[];send:Event[];receive:Event[]}
const tolerance=10000000n;
function lowerBound(rows:Stamp[],at:bigint) {
  let lo=0,hi=rows.length;
  while (lo<hi) {
    const mid=(lo+hi)>>>1;
    if (rows[mid]!.at<at) lo=mid+1;else hi=mid;
  }
  return lo;
}
function insert<T extends Stamp>(rows:T[],row:T) {
  if (!rows.length||rows[rows.length-1]!.at<=row.at) rows.push(row);
  else rows.splice(lowerBound(rows,row.at),0,row);
}
function nearest<T extends Stamp>(rows:T[],at:bigint) {
  const i=lowerBound(rows,at),left=rows[i-1],right=rows[i];
  if (left&&right&&at-left.at===right.at-at) return;
  const j=left&&(!right||at-left.at<right.at-at)?i-1:i;
  const row=rows[j];
  if (!row||row.at===rows[j-1]?.at||row.at===rows[j+1]?.at) return;
  return row;
}

// In a short burst the two clocks can be farther apart than successive
// packets. Count matching is only usable when Dumpcap was active for
// the whole interval in which competing ETW events could have occurred.
interface Coverage {from:bigint;through:bigint}
function burstOwner(packets:Stamp[],events:Event[],at:bigint,coverage?:Coverage) {
  if (!coverage) return;
  const first=lowerBound(packets,at-tolerance),end=lowerBound(packets,at+tolerance+1n);
  if (end-first<2) return;
  const start=packets[first]!.at,finish=packets[end-1]!.at;
  if (start-tolerance<coverage.from||finish+tolerance>coverage.through) return;
  if (first&&start-packets[first-1]!.at<=2n*tolerance) return;
  if (end<packets.length&&packets[end]!.at-finish<=2n*tolerance) return;
  const begin=lowerBound(events,start-tolerance);
  if (lowerBound(events,finish+tolerance+1n)-begin!==end-first) return;
  const pid=events[begin]!.pid;
  for (let i=0;i<end-first;i++) {
    const event=events[begin+i]!,stamp=packets[first+i]!.at;
    if (event.pid!==pid||event.at<stamp-tolerance||event.at>stamp+tolerance) return;
  }
  return pid;
}

// A rejected UDP packet can share both the tuple and length of a later
// accepted packet. Keep competing timestamps even after a packet has
// been written or skipped, and require a mutual match for individual events.
export class Datagrams {
  private readonly timelines=new Map<string,Timeline>();
  private coverage?:Coverage;
  capturing(at:bigint) {
    if (!this.coverage) this.coverage={from:at,through:at};
    else this.coverage.through=at;
  }
  private timeline(f:Flow) {
    const k=key(f.source,f.destination)+'/'+f.size;
    let rows=this.timelines.get(k);
    if (!rows) this.timelines.set(k,rows={packets:[],send:[],receive:[]});
    return rows;
  }
  packet(f:Flow,at:bigint) {insert(this.timeline(f).packets,{at});}
  add(f:Flow,at:bigint,side:Side,pid:number) {insert(this.timeline(f)[side],{at,pid});}
  expire(before:bigint) {
    for (const [k,t] of this.timelines) {
      for (const list of [t.packets,t.send,t.receive]) list.splice(0,lowerBound(list,before));
      if (!t.packets.length&&!t.send.length&&!t.receive.length) this.timelines.delete(k);
    }
  }
  attribute(f:Flow,at:bigint,observed:Attribution):Attribution {
    if (!observed.owners.length) return observed;
    const t=this.timeline(f),owners:Owner[]=[];
    let direction:Attribution['direction'];
    for (const side of ['send','receive'] as const) {
      if (observed.direction&&observed.direction!==side) continue;
      const list=t[side],event=nearest(list,at);
      const pid=event&&event.at>=at-tolerance&&event.at<=at+tolerance&&nearest(t.packets,event.at)?.at===at
        ?event.pid:burstOwner(t.packets,list,at,this.coverage);
      const owner=observed.owners.find(o=>o.pid===pid);
      if (!owner) continue;
      let conflict=false;
      for (let i=lowerBound(list,at-tolerance);i<list.length&&list[i]!.at<=at+tolerance;i++) {
        if (list[i]!.pid!==pid) {conflict=true;break;}
      }
      if (!conflict) {owners.push(owner);direction=side;}
    }
    return {owners,direction:owners.length===1?direction:undefined,uncertain:!owners.length};
  }
}
