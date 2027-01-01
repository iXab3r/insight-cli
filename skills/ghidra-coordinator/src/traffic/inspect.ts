import {spawn} from 'node:child_process';
import {once} from 'node:events';
import {stream} from './streams.js';
import {createInterface} from 'node:readline';
import {command,Permission,type CommandContext} from '@eyeauras/cli-factory';
import {fail,text} from '../model.js';
import {number} from '../research.js';
import {portOption,ports} from './pcapng.js';
import {location,tool} from './runtime.js';

type Options=Record<string,unknown>;
type Input=(c:CommandContext,value:unknown)=>Promise<string>;

// Read only the requested fields. Neither whole captures nor payload logs belong
// in the IPC owner or its process diagnostics.
async function* lines(c:CommandContext,file:string,args:string[]) {
  const directory=await location(c);
  const child=spawn(tool(directory,'tshark'),['-n','-o','capture.no_extcap:TRUE','-o','nameres.maxmind_geoip:FALSE',
    '-r',file,...args],{windowsHide:true,stdio:['ignore','pipe','pipe'],signal:c.signal});
  let error='';
  child.stderr.setEncoding('utf8').on('data',s=>{error=(error+s).slice(-2000);});
  const exit=once(child,'close').catch((e:Error)=>[null,e.message]);
  try {
    for await (const line of createInterface({input:child.stdout,crlfDelay:Infinity})) yield line;
    const [code,message]=await exit;
    if (code!==0) fail('tshark',error||message||'Cannot read capture. Run traffic doctor.');
  } finally {if (child.exitCode===null) child.kill();}
}

const fields=['frame.number','frame.time_epoch','frame.len','ip.src','ipv6.src','ip.dst','ipv6.dst',
  'tcp.srcport','udp.srcport','tcp.dstport','udp.dstport','tcp.stream','udp.stream','_ws.col.protocol','frame.comment','frame.cap_len'];
function attribution(comment='') {
  const match=/^Insight (send|receive|both) ([0-9,]+)$/.exec(comment);
  return match?{direction:match[1],pids:match[2]!.split(',').map(Number)}:{};
}

export function packetRow(line:string) {
  const [frame,time,bytes,src4,src6,dst4,dst6,tsp,usp,tdp,udp,tcpID,udpID,protocol,comment,captured]=line.split('\t');
  const transport=tcpID?'tcp':udpID?'udp':undefined;
  return {frame:Number(frame),time,bytes:Number(bytes),capturedBytes:Number(captured??bytes),...attribution(comment),protocol,transport,stream:transport?Number(tcpID||udpID):undefined,
    source:{address:src4||src6,port:transport?Number(tsp||usp):undefined},
    destination:{address:dst4||dst6,port:transport?Number(tdp||udp):undefined}};
}

type Packet=ReturnType<typeof packetRow>;
interface Connection {
  transport:string;stream:number;peers:Packet['source'][];packets:number;bytes:number;firstFrame:number;lastFrame:number;pids:number[];sentBytes:number|null;receivedBytes:number|null;
}
function transport(o:Options) {
  if (o.transport!==undefined && o.protocol!==undefined && o.transport!==o.protocol) fail('invalid','Choose one transport.');
  const t=o.transport??o.protocol??'tcp';
  if (t!=='tcp'&&t!=='udp') fail('invalid','Select tcp or udp.');
  return t;
}

async function inventory(c:CommandContext,file:string,mode:string,o:Options) {
  const offset=number(o.offset??0,Number.MAX_SAFE_INTEGER),limit=number(o.limit??50,1000,1);
  const connections=new Map<string,Connection>(),items:Packet[]=[];
  const protocols:Record<string,number>=Object.create(null);
  const expr=[];
  if (o.stream!==undefined) expr.push(transport(o)+'.stream == '+number(o.stream,0xffffffff));
  else if (o.transport!==undefined||o.protocol!==undefined) expr.push(transport(o));
  const selected=ports(o.port);
  if (selected.length) {
    const set='{'+selected.join(',')+'}';
    expr.push('(tcp.port in '+set+' || udp.port in '+set+')');
  }
  const filter=expr.length?['-Y',expr.join(' && ')]:[];
  let packets=0,bytes=0,start:string|undefined,end:string|undefined;
  for await (const line of lines(c,file,[...filter,'-T','fields','-E','occurrence=f',...fields.flatMap(f=>['-e',f])])) {
    const row=packetRow(line);
    if (mode==='packets') {
      if (packets++>=offset&&items.length<limit) items.push(row);
      continue;
    }
    packets++;bytes+=row.bytes;
    start??=row.time;end=row.time;
    const protocol=row.protocol||'unknown';
    protocols[protocol]=(protocols[protocol]??0)+1;
    if (!row.transport) continue;
    const key=row.transport+':'+row.stream;
    let connection=connections.get(key);
    if (!connection) {
      connection={transport:row.transport,stream:row.stream!,peers:[row.source,row.destination],packets:0,bytes:0,
        firstFrame:row.frame,lastFrame:row.frame,pids:[],sentBytes:null,receivedBytes:null};
      connections.set(key,connection);
    }
    for (const pid of row.pids??[]) if (!connection.pids.includes(pid)) connection.pids.push(pid);
    if (row.direction) {
      connection.sentBytes=(connection.sentBytes??0)+(row.direction==='receive'?0:row.bytes);
      connection.receivedBytes=(connection.receivedBytes??0)+(row.direction==='send'?0:row.bytes);
    }
    connection.packets++;connection.bytes+=row.bytes;connection.lastFrame=row.frame;
  }
  if (mode==='summary') return {packets,bytes,connections:connections.size,protocols,start,end};
  const total=mode==='connections'?connections.size:packets;
  return {items:mode==='connections'?[...connections.values()].slice(offset,offset+limit):items,total,offset,limit,truncated:offset+limit<total};
}

function reader(c:CommandContext,file:string) {return (args:string[])=>lines(c,file,args);}

export function analysisCommands(input:Input) {
  const settings={permission:Permission.Update};
  const page=[{flags:'--offset <number>',description:'Skip rows (default 0)'},{flags:'--limit <number>',description:'Return 1–1000 rows (default 50)'}];
  const protocols=[{flags:'--transport <protocol>',description:'tcp or udp (default: all, tcp for a numbered stream)'},
    {flags:'--protocol <protocol>',description:'Alias for --transport'}];
  const common=[{flags:'--stream <number>',description:'Native stream number from connections (required)'},
    {flags:'--id <number>',description:'Alias for --stream'},...protocols,
    {flags:'--direction <direction>',description:'send or receive relative to the application in an Insight recording'},
    {flags:'--peer <number>',description:'Sender 0 or 1 from connections (0 is the first source)'},
    {flags:'--frame <number>',description:'Select one UDP datagram by frame number'}];
  return [
    ...(['summary','connections','packets'] as const).map(mode=>command(mode+' <input>',
      {summary:'Summarize a PCAPNG, PCAP or capture ID',connections:'List TCP and UDP conversations',packets:'List packet headers'}[mode],
      async({args,options:o},c)=>inventory(c,await input(c,args.input),mode,o),
      {...settings,options:[...mode==='summary'?[]:page,portOption,...protocols,{flags:'--stream <number>',description:'Limit to one native stream'}]})),
    command('packet <input>','Decode a single frame with its raw bytes',async({args,options:o},c)=>{
      const frame=String(number(o.frame,0xffffffff,1));
      let result='';
      for await (const line of lines(c,await input(c,args.input),['-c',frame,'-Y','frame.number == '+frame,'-T','json','-x','--no-duplicate-keys'])) result+=line+'\n';
      return JSON.parse(result)[0]??fail('notFound','Frame not found.');
    },{...settings,options:[{flags:'--frame <number>',description:'One-based frame number',required:true}]}),
    command('stream <input>','Read reassembled TCP bytes or UDP datagrams as hex',async({args,options:o},c)=>stream(o,false,transport(o),c.cwd,reader(c,await input(c,args.input))),
      {...settings,options:[...common,{flags:'--offset <number>',description:'Byte offset in the selected data (use nextOffset)'},{flags:'--length <bytes>',description:'Payload bytes per page (default 65536, max 1048576)'}]}),
    command('export <input>','Save one TCP direction or UDP datagram as binary',async({args,options:o},c)=>stream(o,true,transport(o),c.cwd,reader(c,await input(c,args.input))),
      {...settings,options:[...common,{flags:'--output <file>',description:'New binary file',required:true}]})
  ];
}
