import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp,mkdir,writeFile,cp,rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {installationHash,runtimeIdentity} from '../src/native-inputs.js';

async function installation(root:string,version='12.1.2'){
  await mkdir(join(root,'Ghidra/Processors/Fixture/data/languages'),{recursive:true});
  await writeFile(join(root,'Ghidra/application.properties'),'application.name=Ghidra\napplication.version='+version+'\n');
  await writeFile(join(root,'Ghidra/Processors/Fixture/data/languages/fixture.sla'),'sleigh-v1');
  return root;
}

test('the runtime identity is the Ghidra version: the same on every machine, wherever installed and whatever its files hold',async t=>{
  const root=await mkdtemp(join(tmpdir(),'insight-native-inputs-'));t.after(()=>rm(root,{recursive:true,force:true}));
  const home=await installation(join(root,'one'));
  assert.equal(runtimeIdentity(home),'ghidra-12.1.2');
  await cp(home,join(root,'relocated'),{recursive:true});
  await writeFile(join(root,'relocated/Ghidra/Processors/Fixture/data/languages/fixture.sla'),'sleigh-v2');
  assert.equal(runtimeIdentity(join(root,'relocated')),runtimeIdentity(home));
  assert.equal(runtimeIdentity(await installation(join(root,'next'),'12.2')),'ghidra-12.2');
  assert.equal(installationHash('a'.repeat(64)),true,'an installation hash recorded by an older version is recognized');
  assert.equal(installationHash('ghidra-12.1.2'),false);
});
