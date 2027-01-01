import {open,rm} from 'node:fs/promises';
import {resolve} from 'node:path';
import {fail,text} from '../model.js';
import {number} from '../research.js';

interface Peer {host?:string;port?:number;direction?:string}
interface Chunk {frame:number;peer:number;time:string;data:Buffer;missing?:number;datagramBytes?:number}
type Reader=(args:string[])=>AsyncIterable<string>;

const endpointFields=['frame.number','frame.time_epoch','ip.src','ipv6.src','ip.dst','ipv6.dst','frame.comment'];
const fields=(list:string[])=>['-T','fields','-E','occurrence=f',...list.flatMap(f=>['-e',f])];
function direction(comment:string|undefined) {return /^Insight (send|receive|both) [\d,]+$/.exec(comment??'')?.[1];}
function endpoint(host:string|undefined,port:number) {return host+'/'+port;}

async function* datagrams(source:AsyncIterable<string>,peers:Peer[]):AsyncGenerator<Chunk> {
  for await (const line of source) {
    const [frame,time,s4,s6,d4,d6,comment,src,dst,length,hex]=line.split('\t');
    const from={host:s4||s6,port:Number(src)},to={host:d4||d6,port:Number(dst)};
    if (!peers.length) peers.push(from,to);
    const peer=peers[0]!.host===from.host&&peers[0]!.port===from.port?0:1;
    peers[peer]!.direction=direction(comment);
    const data=Buffer.from(hex??'','hex'),datagramBytes=Number(length)-8;
    yield {frame:Number(frame),time:time!,peer,data,datagramBytes,missing:Math.max(0,datagramBytes-data.length)};
  }
}

interface Segment {frame:number;time:string;seq:number;data:Buffer}
const empty=Buffer.alloc(0);

// Place bytes by sequence number, not by capture order. The first observed
// packet need not contain the first bytes. Signed differences unwrap rollover.
class TcpDirection {
  private anchor?:number;
  private first=Infinity;
  private last=-Infinity;
  private fin?:number;
  private segments:Segment[]=[];

  // Both the sender's next sequence and the receiver's cumulative ACK
  // bound missing data, including at the edges of a midstream capture.
  observe(seq:number,size=0) {
    this.anchor??=seq;
    const start=this.anchor+((seq-this.anchor)|0);
    this.first=Math.min(this.first,start);
    this.last=Math.max(this.last,start+size);
    this.anchor=this.last;
    return start;
  }

  add(frame:number,time:string,seq:number,size:number,data:Buffer,syn:boolean,fin:boolean) {
    const start=this.observe(seq+Number(syn),size);
    if (fin) this.fin=start+size;
    if (data.length) this.segments.push({frame,time,seq:start,data});
  }

  *ordered(peer:number):Generator<Chunk> {
    if (this.anchor===undefined) return;
    let offset=this.first;
    const gap=(length:number)=>({frame:0,time:'',peer,data:empty,missing:length});
    this.segments.sort((a,b)=>a.seq-b.seq||a.frame-b.frame);
    for (const {frame,time,seq,data} of this.segments) {
      if (seq>offset) {yield gap(seq-offset);offset=seq;}
      if (seq+data.length<=offset) continue;
      yield {peer,frame,time,data:data.subarray(offset-seq)};
      offset=seq+data.length;
    }
    // A FIN takes one sequence number but contributes no payload.
    const end=this.fin!==undefined&&this.last===this.fin+1?this.fin:this.last;
    if (end>offset) yield gap(end-offset);
  }
}

// TShark provides the stream identity, decoded packet headers and raw payload.
// Only the requested TCP stream is held for ordering and retransmission removal.
export async function* follow(source:AsyncIterable<string>,peers:Peer[]):AsyncGenerator<Chunk> {
  const directions=[new TcpDirection(),new TcpDirection()] as const;
  for await (const line of source) {
    const [frame,time,s4,s6,d4,d6,comment,src,dst,seq,len,syn,fin,ack,ackFlag,hex,rst]=line.split('\t');
    const from={host:s4||s6,port:Number(src)},to={host:d4||d6,port:Number(dst)};
    if (!peers.length) peers.push(from,to);
    const peer=endpoint(peers[0]!.host,peers[0]!.port!)===endpoint(from.host,from.port)?0:1;
    peers[peer]!.direction??=direction(comment);
    if (rst==='True'&&!Number(len)) continue;
    const data=Buffer.from(hex??'','hex');
    directions[peer].add(Number(frame),time!,Number(seq),Number(len),data,syn==='True',fin==='True');
    if (ackFlag==='True') directions[peer===0?1:0].observe(Number(ack));
  }
  const left=directions[0].ordered(0),right=directions[1].ordered(1);
  let a=left.next(),b=right.next();
  while (!a.done||!b.done) {
    if (!a.done&&(b.done||a.value.frame<=b.value.frame)) {yield a.value;a=left.next();}
    else if (!b.done) {yield b.value;b=right.next();}
  }
}

export async function stream(o:Record<string,unknown>,save:boolean,kind:string,cwd:string,read:Reader) {
  if (o.id===undefined&&o.stream===undefined) fail('invalid','Select --stream <number> from traffic connections.');
  if (o.id!==undefined&&o.stream!==undefined&&o.id!==o.stream) fail('invalid','Specify one stream number.');
  const tcp=kind==='tcp',id=number(o.stream??o.id,0xffffffff);
  const peer=o.peer===undefined?undefined:number(o.peer,1);
  const frame=o.frame===undefined?undefined:number(o.frame,0xffffffff,1);
  const side=o.direction;
  if (side!==undefined&&(peer!==undefined||(side!=='send'&&side!=='receive'))) fail('invalid','Use --direction send or receive, or select --peer 0 or 1.');
  if (tcp&&frame!==undefined) fail('invalid','--frame selects an individual UDP datagram.');
  if (save && (tcp?peer===undefined&&side===undefined:frame===undefined)) fail('invalid','Export one TCP --peer or --direction, or one UDP --frame.');
  const offset=number(o.offset??0,Number.MAX_SAFE_INTEGER);
  const length=number(o.length??65536,1048576,1);
  const output=save?resolve(cwd,text(o.output,4096)):undefined;
  const peers:Peer[]=[],offsets=[0,0],chunks:unknown[]=[];
  let bytes=0,matched=false,truncated=false,missingBytes=0,position=0;
  const filter=['-Y',kind+'.stream == '+id];
  const rows=tcp?follow(read([...filter,...fields([...endpointFields,'tcp.srcport','tcp.dstport','tcp.seq_raw',
      'tcp.len','tcp.flags.syn','tcp.flags.fin','tcp.ack_raw','tcp.flags.ack','tcp.payload','tcp.flags.reset'])]),peers)
    :datagrams(read([...filter,...fields([...endpointFields,'udp.srcport','udp.dstport','udp.length','udp.payload'])]),peers);
  const out=output?await open(output,'wx',0o600):undefined;
  try {
    for await (const row of rows) {
      const start=offsets[row.peer]!,size=row.data.length;
      const d=peers[row.peer]?.direction;
      const missing=row.missing??0;
      const available=size;
      offsets[row.peer]=start+available+missing;
      if ((peer!==undefined&&peer!==row.peer)||(frame!==undefined&&frame!==row.frame)||(side!==undefined&&side!==d&&d!=='both')) continue;
      matched=true;
      missingBytes+=missing;
      if (out) {
        if (tcp&&side!==undefined&&d==='both') fail('invalid','Both peers belong to the application. Export one --peer.');
        if (missing) fail('partial','Selected payload is incomplete. Inspect traffic stream for missing bytes.');
        await out.writeFile(row.data);bytes+=size;
      } else {
        const skip=Math.max(0,offset-position);
        const before=position;
        position+=available;
        if (skip>available||(skip===available&&available>0)) continue;
        const count=Math.min(available-skip,length-bytes);
        if (count<available-skip) truncated=true;
        if (bytes===length) {truncated=true;continue;}
        bytes+=count;
        chunks.push({frame:row.frame||undefined,peer:row.peer,direction:d,time:row.time||undefined,offset:start+skip,
          position:before+skip,length:count,...(tcp?{}:{datagramBytes:row.datagramBytes,datagramOffset:skip}),
          ...(missing?{missing}:{}),...(tcp&&missing?{}:{hex:row.data.subarray(skip,skip+count).toString('hex')})});
      }
    }
    if (!matched) fail('notFound','No matching data. Check --transport, --stream and the selected peer or frame. For external captures use --peer instead of --direction.');
    await out?.close();
  } catch (e) {
    if (out) {await out.close();await rm(output!,{force:true});}
    throw e;
  }
  const base={transport:kind,id,peers,bytes};
  return output?{...base,output}:{...base,chunks,offset,truncated,nextOffset:truncated?offset+bytes:undefined,
    complete:missingBytes===0,missingBytes};
}
