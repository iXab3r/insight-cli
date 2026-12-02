import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp,mkdir,writeFile,rm,readFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {randomUUID} from 'node:crypto';
import {Workspace} from '../src/workspace.js';
import {Research} from '../src/research.js';
import {GhidraServer} from '../src/server.js';
import {SessionBackend} from './fixtures/session-backend.js';

test('owned local server roles are verified once per authenticated server process',async t=>{
  const root=await mkdtemp(join(tmpdir(),'insight-authority-'));t.after(()=>rm(root,{recursive:true,force:true}));
  await mkdir(join(root,'server'),{recursive:true});
  const c={secrets:{require:async()=>'synthetic-password'},profile:{name:'default',values:{}}};
  const server=new GhidraServer(root,{} as never,c as never) as unknown as {run:(...args:unknown[])=>Promise<unknown>;authority:(binding:unknown)=>Promise<void>};
  const runs:string[]=[];let permission:(role:string)=>number=role=>role==='reader'?0:1;
  server.run=async(label,_main,args)=>{runs.push(String(label));const role=String((args as string[])[1]);return {repository:'insight_owned',role,permission:permission(role)};};
  const local={mode:'local',instance:'server_'+randomUUID(),pid:101,port:1,identityPort:4,origin:'ghidra://127.0.0.1:1',repository:'insight_owned',
    readerUser:'reader',publisherUser:'publisher',readerSecret:'r',publisherSecret:'p'};
  await server.authority(local);await server.authority(local);
  assert.deepEqual(runs,['verify-reader','verify-publisher']);
  // Another server process (restart or reused profile) is verified again.
  await server.authority({...local,pid:102});assert.equal(runs.length,4);
  // External servers keep per-owner verification only.
  await server.authority({...local,mode:'external',pid:undefined});await server.authority({...local,mode:'external',pid:undefined});assert.equal(runs.length,8);
  // A refused verification records nothing; the next call verifies again.
  permission=()=>2;await assert.rejects(server.authority({...local,pid:103}),/permissions/);
  assert.doesNotMatch(await readFile(join(root,'server','authority.json'),'utf8'),/"pid":103/);
  permission=(role:string)=>role==='reader'?0:1;await server.authority({...local,pid:103});assert.equal(runs.length,11);
});

test('open of a quiet context does not wait behind another context holding the target lane',async t=>{
  const root=await mkdtemp(join(tmpdir(),'insight-open-lane-'));const workspace=new Workspace(join(root,'workspace'),'default');
  t.after(async()=>{workspace.close();await rm(root,{recursive:true,force:true});});
  const input=join(root,'input.bin');await writeFile(input,'offline lane fixture');const target=await workspace.importTarget(input);
  const backend=new SessionBackend(workspace),research=new Research(workspace,async()=>backend);
  const first=await research.open(target.id,'new',{autoAnalyze:false}) as {session:string};
  let release!:()=>void;const held=new Promise<void>(resolve=>{release=resolve;});
  // Simulate a long merge of another context holding the per-target lane.
  const lane=(research as unknown as {sharedOrder:(target:string,action:()=>Promise<void>)=>Promise<void>}).sharedOrder(target.id,()=>held);
  try{
    const opened=await Promise.race([research.open(target.id,'new',{autoAnalyze:false}),new Promise((_,reject)=>setTimeout(()=>reject(Error('open waited for the target lane')),5000))]) as {session:string;state:string};
    assert.equal(opened.state,'ready');assert.notEqual(opened.session,first.session);
  }finally{release();await lane;}
});
