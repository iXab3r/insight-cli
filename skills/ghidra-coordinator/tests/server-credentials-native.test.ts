import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp,readFile,rm,readdir} from 'node:fs/promises';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {createHash} from 'node:crypto';
import type {CommandContext} from '@eyeauras/cli-factory';
import {nativeInputs} from '../src/native-inputs.js';
import {GhidraServer} from '../src/server.js';
const home=process.env.INSIGHT_TEST_GHIDRA_HOME,java=process.env.INSIGHT_TEST_JAVA;

async function tree(root:string):Promise<Record<string,string>>{
  const result:Record<string,string>={};
  async function walk(path:string,prefix:string){for(const entry of await readdir(path,{withFileTypes:true})){
    const at=join(path,entry.name),name=prefix+entry.name;
    if(entry.isDirectory())await walk(at,name+'/');else result[name]=createHash('sha256').update(await readFile(at)).digest('hex');
  }}
  await walk(root,'');return result;
}

test('disposable owned server: lost credentials are recovered and the same repository starts with verified roles',{skip:!home||!java,timeout:300000},async t=>{
  const root=await mkdtemp(join(tmpdir(),'insight-recover-native-')),secrets=new Map<string,string>();
  const c={appArguments:{AppDataDirectory:root},profile:{name:'fixture',values:{}},environment:process.env,signal:new AbortController().signal,fetch:globalThis.fetch,progress:()=>{},
    secrets:{get:async(k:string)=>secrets.get(k),set:async(k:string,v:string)=>{secrets.set(k,v);},delete:async(k:string)=>{secrets.delete(k);},
      require:async(k:string)=>{const v=secrets.get(k);if(!v)throw new Error('missing '+k);return v;}}} as unknown as CommandContext;
  const inputs=await nativeInputs({java,ghidraHome:home},undefined,c);
  const directory=join(root,'owned-server');let server=new GhidraServer(directory,inputs,c);
  let passed=false;t.after(async()=>{await server.stop().catch(()=>{});if(passed)await rm(root,{recursive:true,force:true});else console.error('Retained disposable fixture diagnostics:',root);});
  const binding=await server.ensure();
  assert.equal((await server.administration('status',{})).connected,true);
  await server.stop();
  const local=JSON.parse(await readFile(join(directory,'server','local.json'),'utf8'));
  // Ghidra stores the repository under its own escaped directory name; it is the only repository of this server.
  const repositories=(await readdir(join(directory,'server','data'),{withFileTypes:true})).filter(e=>e.isDirectory()&&!e.name.startsWith('~')).map(e=>join(directory,'server','data',e.name));
  assert.equal(repositories.length,1);const repositoryBefore=await tree(repositories[0]!);
  // The incident: every referenced secret is gone while the server data survives.
  for(const field of ['readerSecret','publisherSecret','keySecret','tokenSecret'])secrets.delete(local[field]);
  server=new GhidraServer(directory,inputs,c);
  await assert.rejects(server.ensure(),/credentials are missing/);
  const plan=await server.recoverCredentials({dry_run:true});
  assert.deepEqual(plan.missing,['readerSecret','publisherSecret','keySecret','tokenSecret']);
  const recovered=await server.recoverCredentials({dry_run:false,instance:local.instance});
  assert.equal(recovered.state,'recovered');
  assert.deepEqual(await tree(repositories[0]!),repositoryBefore,'repository data is untouched');
  server=new GhidraServer(directory,inputs,c);
  const again=await server.ensure();
  assert.equal(again.repository,binding.repository);
  // ensure() verified the identity token, certificate and both role permissions against the same repository.
  assert.equal((await server.administration('status',{})).connected,true);
  passed=true;
});
