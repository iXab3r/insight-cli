// Run on a prepared disposable checkout with at least twelve matching functions.
import assert from 'node:assert/strict';
import {execFile} from 'node:child_process';
import {createRequire} from 'node:module';
import {promisify} from 'node:util';
import {pathToFileURL} from 'node:url';

const [modules,session,target,pattern]=process.argv.slice(2);
if(!pattern)throw new Error('Usage: node scripts/benchmark-short-reads.mjs GLOBAL_NODE_MODULES SESSION TARGET NAME_PATTERN');
const resolve=name=>createRequire(import.meta.url).resolve(name,{paths:[modules]});
const bin=resolve('@eyeauras/insight-cli/dist/src/bin.js');
const {connectInsight}=await import(pathToFileURL(resolve('@eyeauras/insight-cli/persistent')));
const exec=promisify(execFile);
const scope=['--session',session,'--target',target];
const oneShot=async argv=>JSON.parse((await exec(process.execPath,[bin,...argv],{maxBuffer:Infinity})).stdout);

async function series(route){
  const started=performance.now(),calls=[];
  const client=route==='one-shot'?undefined:await connectInsight();
  const execute=async argv=>{
    const before=calls.length?performance.now():started;
    const args=['ghidra','functions',...argv,...scope,'--json'];
    const reply=client?await client.execute(args):await oneShot(args);
    calls.push(performance.now()-before);
    return reply.value;
  };
  const rows=[];
  try{
    const found=await execute(['search','--name-pattern',pattern,'--limit','12']);
    const addresses=found.functions.map(f=>f.address);
    assert.equal(addresses.length,12,'fixture must have twelve matching functions');
    const fields=['--fields','entry_point,signature'];
    if(route==='bulk'){
      const {functions}=await execute(['inspect','--functions',addresses.join(','),...fields]);
      for(const address of addresses)rows.push(functions[address]);
    }else{
      for(const address of addresses)rows.push(await execute(['inspect','--function',address,...fields]));
    }
  }finally{await client?.close();}
  const total=performance.now()-started;
  return {route,total,calls,results:rows.map(r=>{
    assert.equal(r.status,'success');
    assert.ok(r.entry_point && r.signature);
    return [r.entry_point,r.signature];
  })};
}

const warm=await series('persistent');
for(const order of [
  ['one-shot','persistent','bulk'],['bulk','persistent','one-shot'],
  ['persistent','bulk','one-shot'],['one-shot','bulk','persistent'],
  ['bulk','one-shot','persistent'],['persistent','one-shot','bulk'],
]){
  for(const route of order){
    try{
      const {results,...timing}=await series(route);
      assert.deepEqual(results,warm.results);
      console.log(JSON.stringify(timing));
    }catch(cause){
      throw new Error(`Failed benchmark trial: ${route}`,{cause});
    }
  }
}
