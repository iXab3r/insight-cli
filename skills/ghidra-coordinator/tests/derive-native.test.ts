import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp,readFile,rm,writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {nativeInputs} from '../src/native-inputs.js';
import {JvmNativeGhidra,nativeRuntime} from '../src/native/index.js';
import {Coordinator} from '../src/core/coordinator.js';
import {Research} from '../src/research.js';
import {Derive} from '../src/derive.js';
import {FakeHub} from './hub-fakes.js';
import {compileTestServer,startTestServer,type TestServer} from './native-wc-fixture.js';

// Real Ghidra on two synthetic builds of one program (#224): every function of the old build is named, the new build is
// imported raw, and after `derive` each name stands on its own function or nowhere.
const home=process.env.INSIGHT_TEST_GHIDRA_HOME,java=process.env.INSIGHT_TEST_JAVA;
const skip=!home||!java?'Native derive test: set INSIGHT_TEST_GHIDRA_HOME and INSIGHT_TEST_JAVA':false;
const PORT=34210;

type Part=number[]|{call:string}|{load:string};
interface Source {functions:[string,Part[]][];texts:Record<string,string>;globals:string[]}
const mov=(register:number,value:number)=>[0xb8+register,value&255,value>>8&255,value>>16&255,value>>>24];
/** Arithmetic on eax, different for every seed: code that exists once. */
const work=(seed:number,count:number)=>Array.from({length:count},(_,i)=>[[0x31,0xc8],[0x01,0xd0],[0x29,0xc8],[0xf7,0xd0],[0xd1,0xe0],[0x21,0xd0]][(seed*(i+3)+i*i)%6]!).flat();
const enter=[0x48,0x83,0xec,0x28],leave=[0x48,0x83,0xc4,0x28,0xc3];
/** A small x64 PE: functions with unwind entries, texts in .rdata, globals in .data. Answers the file and where things are. */
function build(source:Source):{file:Buffer;at:Record<string,number>} {
  const at:Record<string,number>={},code:number[]=[],fix:[number,string][]=[],ranges:[number,number][]=[];
  for(const [name,parts] of source.functions){
    while(code.length%16)code.push(0xcc);
    const begin=code.length;at[name]=0x1000+begin;
    for(const part of parts){
      if(Array.isArray(part)){code.push(...part);continue;}
      if('call' in part)code.push(0xe8);else code.push(0x48,0x8d,0x0d);
      fix.push([code.length,'call' in part?part.call:part.load]);code.push(0,0,0,0);
    }
    ranges.push([begin,code.length]);
  }
  const text=Buffer.alloc(0x1000,0xcc),rdata=Buffer.alloc(0x1000),data=Buffer.alloc(0x200),pdata=Buffer.alloc(0x400);Buffer.from(code).copy(text);
  // One unwind description: version 1, a prologue of four bytes that takes 0x28 bytes of stack.
  Buffer.from([1,4,1,0,4,0x42,0,0]).copy(rdata);let free=16;
  for(const [name,value] of Object.entries(source.texts)){at[name]=0x2000+free;rdata.write(value+'\0',free,'latin1');free+=(value.length+8)&~7;}
  source.globals.forEach((name,i)=>{at[name]=0x3000+i*16;});
  for(const [place,name] of fix)text.writeInt32LE(at[name]!-(0x1000+place+4),place);
  ranges.forEach(([begin,end],i)=>{pdata.writeUInt32LE(0x1000+begin,i*12);pdata.writeUInt32LE(0x1000+end,i*12+4);pdata.writeUInt32LE(0x2000,i*12+8);});
  const head=Buffer.alloc(0x400);head.write('MZ',0,'latin1');head.writeUInt32LE(0x40,0x3c);head.write('PE\0\0',0x40,'latin1');
  const coff=0x44,o=coff+20;head.writeUInt16LE(0x8664,coff);head.writeUInt16LE(4,coff+2);head.writeUInt16LE(0xf0,coff+16);head.writeUInt16LE(0x22,coff+18);
  head.writeUInt16LE(0x20b,o);head.writeUInt32LE(0x1000,o+4);head.writeUInt32LE(at.main!,o+16);head.writeUInt32LE(0x1000,o+20);head.writeBigUInt64LE(0x140000000n,o+24);
  head.writeUInt32LE(0x1000,o+32);head.writeUInt32LE(0x200,o+36);head.writeUInt16LE(6,o+40);head.writeUInt16LE(6,o+48);head.writeUInt32LE(0x5000,o+56);head.writeUInt32LE(0x400,o+60);head.writeUInt16LE(3,o+68);
  head.writeBigUInt64LE(0x100000n,o+72);head.writeBigUInt64LE(0x1000n,o+80);head.writeBigUInt64LE(0x100000n,o+88);head.writeBigUInt64LE(0x1000n,o+96);head.writeUInt32LE(16,o+108);
  head.writeUInt32LE(0x4000,o+112+24);head.writeUInt32LE(ranges.length*12,o+112+28);
  const sections:[string,Buffer,number,number][]=[['.text',text,0x1000,0x60000020],['.rdata',rdata,0x2000,0x40000040],['.data',data,0x3000,0xc0000040],['.pdata',pdata,0x4000,0x40000040]];
  let raw=0x400;sections.forEach(([name,content,rva,flags],i)=>{const s=o+0xf0+i*40;head.write(name,s,'latin1');head.writeUInt32LE(content.length,s+8);head.writeUInt32LE(rva,s+12);head.writeUInt32LE(content.length,s+16);head.writeUInt32LE(raw,s+20);head.writeUInt32LE(flags,s+36);raw+=content.length;});
  return {file:Buffer.concat([head,...sections.map(s=>s[1])]),at};
}
/** Handlers that differ in their number only, registered under a text each. */
const handler=(name:string,id:number):[string,Part[]]=>[name,[enter,mov(0,id),[0x83,0xc0,0x07],leave]];
const register=(names:string[]):[string,Part[]]=>['registerAll',[enter,...names.flatMap(n=>[{load:'text_'+n},{call:'add'},{load:n},{call:'add'}] as Part[]),leave]];
/** One form of command with other registers: the factor 4 is also the second byte of the first, and not of the second. */
const toEax=[0x8b,0x04,0x91],toEcx=[0x8b,0x0c,0x91];
function program(names:string[],first:number,changed:boolean,extra:[string,Part[]][]):Source {
  return {
    functions:[
      ['main',[enter,{call:'registerAll'},{load:'hello'},{call:'print'},{call:'changes'},{load:'counter'},{call:'add'},leave]],
      ['add',[enter,work(1,30),leave]],...extra,
      ...names.map((name,i)=>handler(name,first+i)),register(names),
      ['print',[enter,work(2,40),{call:'add'},leave]],
      ['changes',[enter,work(4,30),...(changed?[work(3,4)]:[]),{load:'bye'},{call:'print'},work(5,30),leave]],
      // Nothing tells these from each other, and the new build has one more.
      ['lonelyA',[enter,mov(0,100),leave]],['lonelyB',[enter,mov(0,101),leave]],...(changed?[['lonelyC',[enter,mov(0,102),leave]] as [string,Part[]]]:[]),
      // Nothing calls it, and the new build has another command of its form before it: only its own code can tell.
      ...(changed?[['newcomer',[enter,work(8,40),toEax,leave]] as [string,Part[]]]:[]),['indexed',[enter,work(9,24),toEcx,leave]],
    ],
    texts:{hello:'Hello from the program',bye:'Goodbye',...Object.fromEntries(names.map(n=>['text_'+n,'handler of '+n]))},
    globals:changed?['added','counter']:['counter'],
  };
}

test('derive carries names to the same functions of the next build and never to others',{skip,timeout:900_000},async t=>{
  const directory=await mkdtemp(join(tmpdir(),'insight-derive-'));
  let server:TestServer|undefined,core:Coordinator|undefined,native:JvmNativeGhidra|undefined;
  t.after(async()=>{await core?.dispose();await native?.close();await server?.stop();await rm(directory,{recursive:true,force:true,maxRetries:5,retryDelay:500});});
  const inputs=await nativeInputs({java,ghidraHome:home});
  const hub=new FakeHub('tester.HOST',inputs.fingerprint),project=await hub.project('demo');
  hub.ensureGhidra=async fingerprint=>({host:'127.0.0.1',port:PORT,runtimeFingerprint:fingerprint});
  const hubStatus=hub.status.bind(hub);hub.status=async()=>{const value=await hubStatus();value.ghidra.port=PORT;return value;};
  server=await startTestServer(inputs,await compileTestServer(inputs,join(directory,'server')),join(directory,'data'),PORT,project.repository,join(directory,'server-home'));
  native=new JvmNativeGhidra(await nativeRuntime(inputs,join(directory,'helpers'),join(directory,'temp'),undefined,'alice.HOSTA'));const layer=native;
  core=new Coordinator({hub:async()=>hub,native:async()=>({native:layer,runtimeFingerprint:inputs.fingerprint}),analysis:join(directory,'analysis'),cacheBase:join(directory,'roaming'),project:'demo'});
  const research=new Research(core),derive=new Derive(core);

  // A new handler comes first and takes the number of the next one: every number moves on by one. One function is gone.
  const old=build(program(['onLogin','onMove','onChat'],10,false,[['gone',[enter,work(7,50),{call:'add'},leave]]]));
  const now=build(program(['onAura','onLogin','onMove','onChat'],10,true,[]));
  const open=async(name:string,file:Buffer,analysis:boolean)=>{const path=join(directory,name);await writeFile(path,file);const r=await core!.open({file:path,session:'s_derive',analysis});return {session:r.session,target:r.target};};
  const from=await open('old.exe',old.file,true),to=await open('new.exe',now.file,false);
  const functions=Object.entries(old.at).filter(([,v])=>v<0x2000);
  const script=(body:string)=>({code:`import ghidra.app.script.GhidraScript;import ghidra.program.model.listing.*;import ghidra.program.model.symbol.*;public class DeriveFixture extends GhidraScript{public void run()throws Exception{${body}}}`});
  await research.mutate(from,'/run_script_inline',script(functions.map(([name,v])=>`{Function f=getFunctionAt(toAddr(${0x140000000+v}L));if(f==null)f=createFunction(toAddr(${0x140000000+v}L),null);f.setName("${name}",SourceType.USER_DEFINED);setPlateComment(f.getEntryPoint(),"about ${name}");}`).join('')+
    `createLabel(toAddr(${0x140000000+old.at.counter!}L),"counter",true,SourceType.USER_DEFINED);`+
    // A function can stand in the data too, where the map has no piece of code (#235).
    `{var x=toAddr(${0x140000000+old.at.hello!}L);clearListing(x);currentProgram.getFunctionManager().createFunction("hello",x,new ghidra.program.model.address.AddressSet(x),SourceType.USER_DEFINED);setPlateComment(x,"about hello");}`));

  // The map alone changes nothing.
  const mapOut=join(directory,'map.tsv'),mapped=await derive.run(to,from,{mapOnly:true,mapOut});
  assert.equal(mapped.state,'mapped');const map=await readFile(mapOut,'utf8');
  assert.match(map,/^code\t.*\tcertain\tsame\t1\.00\t.*\tprint$/m);
  // The same code is the same whatever command of its form comes first in each build (#235).
  assert.match(map,/^code\t.*\tcertain\tsame\t1\.00\tunique\tindexed$/m);
  for(let again=0;again<3;again++){await derive.run(to,from,{mapOnly:true,mapOut});assert.equal(await readFile(mapOut,'utf8'),map);}
  const before=await core.status(to);assert.ok('modified' in before&&!before.modified);

  const derived=await derive.run(to,from,{mapOnly:false}) as unknown as {state:string;report:string;functions:{named:Record<string,number>}};
  assert.equal(derived.state,'derived');
  const listing=await research.mutate(to,'/run_script_inline',script('for(Function f:currentProgram.getFunctionManager().getFunctions(true))println("FOUND "+f.getEntryPoint().getOffset()+" "+f.getName()+" "+f.getSymbol().getSource()+" | "+getPlateComment(f.getEntryPoint())+" | "+f.getBody().getNumAddresses());'+
    'for(Symbol s:currentProgram.getSymbolTable().getSymbols("counter"))println("LABEL "+s.getAddress().getOffset());'));
  const output=String((listing.value as {console_output?:unknown}).console_output),found=new Map<number,{name:string;comment:string;body:number}>();
  for(const m of output.matchAll(/FOUND (\d+) (\S+) (\S+) \| (.*) \| (\d+)/g))if(m[3]==='USER_DEFINED')found.set(Number(m[1])-0x140000000,{name:m[2]!,comment:m[4]!,body:Number(m[5])});
  // No name and no comment stands on another function.
  const truth=new Map(Object.entries(now.at).map(([name,v])=>[v,name]));
  for(const [v,f] of found){assert.equal(f.name,truth.get(v),output);assert.equal(f.comment,'about '+f.name);assert.ok(f.name==='hello'||f.body>8,output);}
  // What can be told apart has arrived: also handlers whose number belongs to another one now, and changed code.
  const names=[...found.values()].map(f=>f.name);
  for(const name of ['main','add','print','registerAll','changes','onLogin','onMove','onChat'])assert.ok(names.includes(name),name+' is missing: '+output);
  assert.match(output,new RegExp('LABEL '+(0x140000000+now.at.counter!)));
  // The rest is in the report.
  const report=await readFile(derived.report,'utf8');
  assert.match(report,/^function \(missing\)\t.*\tgone$/m);assert.match(report,/^function carried, code changed\t.*\tchanges$/m);
  for(const name of ['lonelyA','lonelyB'])if(!names.includes(name))assert.match(report,new RegExp(`^function \\((tentative|missing)\\)\\t.*\\t${name}$`,'m'));

  // An ordinary unpublished working copy: merge publishes it, and a second derive is refused.
  await assert.rejects(derive.run(to,from,{mapOnly:false}),/has code already/);
  assert.deepEqual([(await core.merge(to)).state],['published']);
});
