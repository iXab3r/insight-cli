import test from 'node:test';
import assert from 'node:assert/strict';
import {createCliFixture} from '@eyeauras/cli-factory/testing';
import {createInsightCli} from '../src/cli.js';
import {ProcessFilter,selection,captureFilter,portOption,ports} from '../src/traffic/pcapng.js';
import {SocketHistory,Datagrams} from '../src/traffic/ownership.js';
import {adapters} from '../src/traffic/runtime.js';
import {follow,stream} from '../src/traffic/streams.js';
import {packetRow} from '../src/traffic/inspect.js';

const u32=(n:number)=>{const b=Buffer.alloc(4);b.writeUInt32LE(n);return b;};
function block(type:number,...values:Buffer[]) {
  const size=u32(12+values.reduce((sum,b)=>sum+b.length,0));
  return Buffer.concat([u32(type),size,...values,size]);
}
test('selection requires one application and emits a bidirectional capture filter',()=>{
  assert.deepEqual(ports(portOption.parse('80,53',portOption.parse('7',undefined))),[7,80,53]);
  const s=selection({process:'Game.exe',port:'7777,53,7777'});
  assert.equal(captureFilter(s),'(tcp or udp) and (port 7777 or port 53)');
  assert.equal(captureFilter(selection({pid:'42',protocol:'udp'})),'udp');
  for (const invalid of [{},{pid:0},{process:'a',pid:42},{process:'a/b'},{pid:42,port:'80 or tcp'},
    {pid:42,port:'0'},{pid:42,port:'65536'},{pid:42,protocol:'icmp'}]) assert.throws(()=>selection(invalid));
});

test('UDP endpoint reuse follows socket lifetimes in both directions and rejects ambiguous bindings',()=>{
  const local={address:'7f000001',port:55300},other={address:'7f000001',port:7777};
  const source={tcp:false,source:local,destination:other},reply={tcp:false,source:other,destination:local};
  const history=new SocketHistory(selection({process:'Demo.exe'}),new Set());
  const identity=(pid:number)=>({pid,name:pid%2?'demo.exe':'other.exe',start:1n});
  history.sample([{local,pid:11,created:10n}],20n,identity);
  history.sample([{local,pid:22,created:30n}],40n,identity);
  history.sample([{local,pid:33,created:50n}],60n,identity);
  assert.deepEqual(history.resolve(source,11n).owners,[identity(11)]);
  assert.equal(history.resolve(reply,11n).direction,'receive');
  assert.equal(history.resolve(source,21n).owners.length,0);
  assert.equal(history.resolve(source,31n).owners.length,0);
  assert.deepEqual(history.resolve(source,51n).owners,[identity(33)]);
  history.sample([{local,pid:33,created:50n},{local,pid:44,created:55n}],70n,identity);
  assert.equal(history.resolve(source,57n).owners.length,0);
});

test('PID capture excludes a recycled PID and preserves matching TCP endpoints only',()=>{
  const local={address:'7f000001',port:55300},remote={address:'7f000001',port:7777};
  const history=new SocketHistory(selection({pid:77}),new Set());
  const flow={tcp:true,source:local,destination:remote};
  for (const start of [10n,30n]) history.sample([{local,remote,pid:77,created:start+1n}],start+5n,()=>({pid:77,name:'demo.exe',start}));
  assert.equal(history.resolve(flow,12n).owners.length,1);
  assert.equal(history.resolve(flow,32n).owners.length,0);
  assert.equal(history.resolve({...flow,destination:{...remote,port:7778}},12n).owners.length,0);
});

test('PCAPNG retains only attributed packets across arbitrary pipe boundaries',()=>{
  const header=block(0x0a0d0d0a,Buffer.alloc(16)),iface=block(1,Buffer.alloc(8));
  const packet=(time:number)=>block(6,u32(0),u32(0),u32(time),u32(32),u32(32),
    Buffer.from('020000004500001c00000000401100007f0000017f000001b0b0c0c000080000','hex'));
  const input=Buffer.concat([header,iface,packet(1),packet(2),packet(3)]);
  for (const n of [1,3,7,32,input.length]) {
    const filter=new ProcessFilter((flow,at)=>{
      assert.equal(flow.source.port,0xb0b0);
      return at===2000n?{owners:[{pid:77,name:'demo.exe',start:1n}],direction:'send'}:{owners:[],uncertain:true};
    });
    const blocks:Buffer[]=[];
    for (let i=0;i<input.length;i+=n) for (const record of filter.push(input.subarray(i,i+n))) blocks.push(...filter.select(record));
    assert.deepEqual(blocks.map(b=>b.readUInt32LE()),[0x0a0d0d0a,1,0x0bad,6]);
    assert.ok(blocks[3]!.includes('Insight send 77'));
    assert.equal(filter.packets,1);assert.equal(filter.bytes,32);assert.equal(filter.unattributed,2);
    assert.deepEqual(filter.pids,[77]);assert.equal(filter.incomplete,false);
  }
});

test('adapter selection includes loopback and routed interfaces, and exposes link-local overrides',()=>{
  const list=adapters(JSON.stringify([{a:{addrs:[],loopback:true}},{b:{addrs:['fe80::2','169.254.1.1'],loopback:false}},
    {c:{addrs:['2001:db8::1'],loopback:false}},{d:{extcap:'external'}}]));
  assert.deepEqual(list.map(i=>[i.id,i.automatic]),[['a',true],['b',false],['c',true]]);
});

function tcpLine(seq:number,data:string,o:{frame?:number;reverse?:boolean;len?:number;syn?:boolean;fin?:boolean;ack?:number}={}) {
  const size=Buffer.byteLength(data);
  return [o.frame??1,'123.000000001','','::1','','::1',o.reverse?'Insight receive 41':'Insight send 41',
    o.reverse?22:11,o.reverse?11:22,seq,o.len??size,o.syn?'True':'False',o.fin?'True':'False',o.ack??0,
    o.ack===undefined?'False':'True',Buffer.from(data).toString('hex')].join('\t');
}

test('reassembly orders TCP segments, handles rollover, gaps, FIN, ACK and retransmission',async()=>{
  for (const [rows,expected] of [
    [[tcpLine(7,'ghi'),tcpLine(1,'abcdef')],['abcdef','ghi']],
    [[tcpLine(0xfffffffe,'abc'),tcpLine(1,'def')],['abc','def']],
    [[tcpLine(1,'ab',{len:6}),tcpLine(7,'ghi')],['ab',4,'ghi']],
    [[tcpLine(1,'ab',{len:6}),tcpLine(1,'abcdef'),tcpLine(7,'ghi')],['ab','cdef','ghi']],
    [[tcpLine(1,'',{ack:100}),tcpLine(1,'',{ack:103}),tcpLine(103,'abc',{reverse:true})],[3,'abc']],
    [[tcpLine(1,'abc'),tcpLine(4,'',{fin:true}),tcpLine(5,'',{ack:100})],['abc']],
    [[tcpLine(0,'',{syn:true}),tcpLine(1,'abc'),tcpLine(10,'',{fin:true})],['abc',6]],
    [[tcpLine(1,'abc'),tcpLine(1,'hi',{frame:2,reverse:true,ack:10})],['abc',6,'hi']],
    [[tcpLine(1,'abc',{fin:true}),tcpLine(1,'hi',{frame:2,reverse:true,ack:5})],['abc','hi']]
  ] as const) {
    const result=[];
    for await (const row of follow(synthetic([...rows])(),[])) result.push(row.missing??row.data.toString());
    assert.deepEqual(result,expected);
  }
});

test('shared UDP ports require a matching per-datagram process event',()=>{
  const flow={tcp:false,source:{address:'7f000001',port:55300},destination:{address:'7f000001',port:7777},size:4};
  const known={owners:[{pid:42,name:'selected.exe',start:1n}],direction:'send' as const};
  const events=new Datagrams();
  for (const at of [102n,202n,204n,303n]) events.packet(flow,at);
  events.add(flow,100n,'send',77);
  assert.equal(events.attribute(flow,102n,known).owners.length,0);
  events.expire(150n);
  events.add(flow,200n,'send',42);
  assert.deepEqual(events.attribute(flow,202n,known).owners,known.owners);
  assert.equal(events.attribute(flow,204n,known).owners.length,0);
  events.add(flow,300n,'send',42);events.add(flow,305n,'send',77);
  assert.equal(events.attribute(flow,303n,known).owners.length,0);
});

test('a rejected UDP datagram cannot consume a later receive event of the same size',()=>{
  const flow={tcp:false,source:{address:'7f000001',port:55300},destination:{address:'7f000001',port:7777},size:9};
  const known={owners:[{pid:42,name:'selected.exe',start:1n}],direction:'receive' as const};
  const events=new Datagrams();
  events.packet(flow,1000000n);
  events.packet(flow,2000000n);
  events.add(flow,2001000n,'receive',42);
  assert.equal(events.attribute(flow,1000000n,known).owners.length,0);
  assert.deepEqual(events.attribute(flow,2000000n,known).owners,known.owners);
  events.packet(flow,2000000n);
  assert.equal(events.attribute(flow,2000000n,known).owners.length,0);
});

test('ETW receives outside Dumpcap lifetime cannot stand in for rejected UDP packets',()=>{
  const flow={tcp:false,source:{address:'7f000001',port:55300},destination:{address:'7f000001',port:7777},size:9};
  const known={owners:[{pid:42,name:'selected.exe',start:1n}],direction:'receive' as const};
  const ms=1000000n;
  for (const [from,through,extra,accepted,rejected] of [[0n,22n,23n,21n,20n],[19n,50n,18n,20n,21n]] as const) {
    const events=new Datagrams();
    events.capturing(from*ms);
    events.packet(flow,20n*ms);
    events.packet(flow,21n*ms);
    events.capturing(through*ms);
    for (const t of [accepted,extra]) events.add(flow,t*ms+1000n,'receive',42);
    assert.deepEqual(events.attribute(flow,accepted*ms,known).owners,known.owners);
    assert.equal(events.attribute(flow,rejected*ms,known).owners.length,0);
  }
});

test('a tightly spaced UDP burst is retained only with enough matching events from one owner',()=>{
  const flow={tcp:false,source:{address:'7f000001',port:55300},destination:{address:'7f000001',port:7777},size:4};
  const known={owners:[{pid:42,name:'selected.exe',start:1n}],direction:'send' as const};
  const events=new Datagrams();
  const base=20000000n;
  events.capturing(0n);
  for (const t of [100n,101n,102n]) events.packet(flow,base+t);
  events.capturing(40000000n);
  events.add(flow,base+110n,'send',42);
  events.add(flow,base+111n,'send',42);
  assert.equal(events.attribute(flow,base+100n,known).owners.length,0);
  events.add(flow,base+112n,'send',42);
  for (const t of [100n,101n,102n]) assert.deepEqual(events.attribute(flow,base+t,known).owners,known.owners);
  events.add(flow,base+113n,'send',77);
  assert.equal(events.attribute(flow,base+100n,known).owners.length,0);
});

test('UDP stream zero is distinct from TCP stream zero, with IPv6 endpoints',()=>{
  const p=packetRow(['12','1.2','60','','::1','','::2','','5522','','123','','0','UDP'].join('\t'));
  assert.equal(p.stream,0);assert.equal(p.transport,'udp');assert.deepEqual(p.source,{address:'::1',port:5522});
});

test('public traffic commands work without Ghidra and reject invalid captures before using native tools',async t=>{
  const f=await createCliFixture(t,{applicationId:'insight-cli',profiles:[{name:'default',permissions:['ReadOnly','Update']}]});
  const app=f.createApplication(runtime=>createInsightCli({runtime,native:()=>{throw Error('No Ghidra');}}));
  assert.deepEqual(await f.json(app,['traffic','list']),{items:[]});
  for (const args of [['start','--process','Test.exe','--pid','4'],['record','--pid','4'],['stop'],['status','--capture','../test']]) {
    assert.notEqual((await f.run(app,['traffic',...args,'--json'])).exitCode,0);
  }
  const tool=await f.json(app,['tools','show','traffic']) as {runtime:{statusCommand:string[]}};
  assert.deepEqual(tool.runtime.statusCommand,['insight-cli','traffic','doctor','--json']);
});

function synthetic(rows:string[]) {
  return async function*(){yield* rows;};
}

test('stream pages advance across both peers without skipping bytes and keep literal loss messages',async()=>{
  const text='[32 bytes missing in capture file]';
  const lines=[tcpLine(1,'abc'),tcpLine(1,text,{reverse:true,frame:2})];
  let offset=0,result='';
  for (;;) {
    const page=await stream({stream:0,length:5,offset},false,'tcp','.',synthetic(lines));
    assert.ok('chunks' in page && page.chunks && page.complete);
    for (const row of page.chunks as {hex:string}[]) result+=Buffer.from(row.hex,'hex').toString();
    if (!page.truncated) break;
    assert.ok(page.nextOffset!>offset);offset=page.nextOffset!;
  }
  assert.equal(result,'abc'+text);
});

test('missing TCP tail is reported for a snaplen cut or unacknowledged gap and cannot be exported',async t=>{
  const f=await createCliFixture(t,{applicationId:'insight-cli'});
  const dir=f.appArguments.AppDataDirectory;
  const {mkdir,readdir}=await import('node:fs/promises');
  await mkdir(dir,{recursive:true});
  for (const headers of [[tcpLine(1,'abc',{len:6})],[tcpLine(1,'abc'),tcpLine(7,'def')],
    [tcpLine(1,'',{ack:50}),tcpLine(4,'def',{ack:50}),tcpLine(50,'',{reverse:true,ack:7})],
    [tcpLine(1,'abc'),tcpLine(7,'',{ack:50})]]) {
    const read=synthetic(headers);
    const page=await stream({stream:0,direction:'send'},false,'tcp',dir,read);
    assert.ok('chunks' in page);assert.equal(page.complete,false);assert.equal(page.missingBytes,3);
    await assert.rejects(stream({stream:0,direction:'send',output:'test.bin'},true,'tcp',dir,read),/incomplete/);
    assert.ok(!(await readdir(dir)).includes('test.bin'));
  }
});

test('UDP can select an empty datagram, page within a frame, or report a short payload',async()=>{
  const read=synthetic(['1\t1\t127.0.0.1\t\t127.0.0.1\t\tInsight send 77\t11\t22\t10\t6162',
    '2\t2\t127.0.0.1\t\t127.0.0.1\t\tInsight send 77\t11\t22\t8\t',
    '3\t3\t127.0.0.1\t\t127.0.0.1\t\tInsight send 77\t11\t22\t12\t636465']);
  const empty=await stream({id:0,frame:2},false,'udp','.',read);
  assert.ok('chunks' in empty);assert.equal(empty.bytes,0);assert.equal(empty.chunks!.length,1);assert.equal(empty.complete,true);
  const partial=await stream({id:0,frame:3,offset:1},false,'udp','.',read);
  assert.ok('chunks' in partial);assert.equal(partial.bytes,2);assert.equal(partial.complete,false);assert.equal(partial.missingBytes,1);
  assert.equal((partial.chunks![0] as {hex:string}).hex,'6465');
  const next=await stream({id:0,offset:5},false,'udp','.',read);
  assert.ok('chunks' in next);assert.deepEqual(next.chunks,[]);
});
