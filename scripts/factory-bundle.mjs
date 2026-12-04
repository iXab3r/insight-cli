import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {cp, mkdir, mkdtemp, readFile, rm, writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join, resolve} from 'node:path';
import {fileURLToPath} from 'node:url';
import {x as extractTar} from 'tar';
import {writePackageBuildManifest} from '@eyeauras/cli-factory-ipc/build';
import {runNpm} from './npm-command.mjs';

const root=fileURLToPath(new URL('../',import.meta.url));
const json=async path=>JSON.parse(await readFile(path,'utf8'));
const factoryNames=['@eyeauras/cli-factory','@eyeauras/cli-factory-ipc'];

// npm ci installs only the current platform. A published bundle must also contain
// keyring's optional binaries for the other platforms supported by Factory.
async function platformPackages(lock){
 const keyring=await json(join(root,'node_modules/@napi-rs/keyring/package.json'));
 return Object.entries(keyring.optionalDependencies).map(([name,version])=>{
  const path='node_modules/'+name,entry=lock.packages[path];
  assert.ok(entry?.optional&&entry.os&&entry.cpu,'Missing locked platform package: '+name);
  assert.equal(entry.version,version);
  assert.ok(entry.resolved.startsWith('https://registry.npmjs.org/'));
  return {path,...entry};
 });
}

async function lockedArchives(records,directory,offline){
 const archives=[];
 for(const record of records){
  const result=await runNpm(['pack',record.resolved,'--ignore-scripts','--json','--pack-destination',directory,...(offline?['--offline']:[])],{cwd:directory,maxBuffer:1024*1024});
  const packed=JSON.parse(result.stdout)[0],archive=join(directory,packed.filename);
  assert.equal('sha512-'+createHash('sha512').update(await readFile(archive)).digest('base64'),record.integrity,'Locked archive integrity: '+record.path);
  archives.push({path:record.path,archive});
 }
 return archives;
}

const platformArchives=async(lock,directory,offline)=>lockedArchives(await platformPackages(lock),directory,offline);

/** Factory Core and IPC come from npm at exact versions; IPC pins exactly the same Core. */
export function factoryPackages(lock,manifest){
 const records=factoryNames.map(name=>{
  const path='node_modules/'+name,entry=lock.packages[path];
  assert.ok(entry,'Missing locked Factory package: '+name);
  assert.match(manifest.dependencies[name],/^\d+\.\d+\.\d+$/,'Factory dependency must be an exact registry version: '+name);
  assert.equal(entry.version,manifest.dependencies[name],'Locked Factory version: '+name);
  assert.equal(entry.resolved,`https://registry.npmjs.org/${name}/-/${name.split('/')[1]}-${entry.version}.tgz`,'Factory must resolve from the public npm registry: '+name);
  assert.match(entry.integrity,/^sha512-/,'Locked Factory integrity: '+name);
  return {path,name,...entry};
 });
 assert.equal(records[1].dependencies['@eyeauras/cli-factory'],records[0].version,'IPC must pin the locked Core version');
 return records;
}

/** Fetch (or, offline, reuse from the npm cache) the locked Factory archives and verify their npm integrity. */
export const factoryArchives=async(lock,manifest,directory,offline)=>lockedArchives(factoryPackages(lock,manifest),directory,offline);

/** Explicit acquisition step; subsequent packaging uses only the npm cache. */
export async function cacheFactoryPlatforms(){
 const work=await mkdtemp(join(tmpdir(),'insight-factory-cache-'));
 try{
  const lock=await json(join(root,'package-lock.json'));
  await factoryArchives(lock,await json(join(root,'skills/ghidra-coordinator/package.json')),work,false);
  await platformArchives(lock,work,false);
 }
 finally{await rm(work,{recursive:true,force:true});}
}

/** Pack a standalone staging tree: npm omits hoisted bundles when packing a workspace. */
export async function packCli(destination){
 destination=resolve(destination);await mkdir(destination,{recursive:true});
 const work=await mkdtemp(join(tmpdir(),'insight-pack-'));
 try{
  const source=join(root,'skills/ghidra-coordinator'),stage=join(work,'package'),downloads=join(work,'downloads');
  await mkdir(stage);await mkdir(downloads);
  const pkg=await json(join(source,'package.json')),lock=await json(join(root,'package-lock.json'));
  for(const file of ['package.json',...pkg.files])await cp(join(source,file),join(stage,file),{recursive:true});
  // Bundle the whole locked runtime graph. Otherwise a fresh global install still
  // needs registry metadata for unbundled ranges, which npm ci does not cache.
  pkg.bundleDependencies=Object.keys(pkg.dependencies);
  // npm ci verifies the installed Factory bytes against these locked registry integrities.
  await factoryArchives(lock,pkg,downloads,true);
  await writeFile(join(stage,'package.json'),JSON.stringify(pkg,null,2)+'\n');
  lock.name=pkg.name;lock.version=pkg.version;lock.packages['']=pkg;
  for(const [name,item] of Object.entries(lock.packages))if(item.link||name.startsWith('skills/'))delete lock.packages[name];
  await writeFile(join(stage,'package-lock.json'),JSON.stringify(lock,null,2)+'\n');
  await runNpm(['ci','--offline','--ignore-scripts','--omit=dev','--no-audit','--no-fund'],{cwd:stage,timeout:300000,maxBuffer:1024*1024});
  for(const {path,archive} of await platformArchives(lock,downloads,true)){
   await mkdir(join(stage,path),{recursive:true});
   await extractTar({file:archive,cwd:join(stage,path),strip:1});
  }
  // Invalidate npm's install-tree cache after adding the other platform payloads.
  await rm(join(stage,'node_modules/.package-lock.json'),{force:true});
  await writePackageBuildManifest(stage);
  const result=await runNpm(['pack','--ignore-scripts','--json','--pack-destination',destination],{cwd:stage,timeout:300000,maxBuffer:8*1024*1024});
  const packed=JSON.parse(result.stdout)[0];
  for(const name of pkg.bundleDependencies)assert.ok(packed.bundled.includes(name),'Missing runtime bundle: '+name);
  for(const {path} of await platformPackages(lock))assert.ok(packed.bundled.includes(path.slice('node_modules/'.length)),'Missing portable native bundle: '+path);
  return {packed,manifest:pkg};
 }finally{await rm(work,{recursive:true,force:true});}
}

if(process.argv[1]&&resolve(process.argv[1])===fileURLToPath(import.meta.url)){
 assert.equal(process.argv[2],'--cache');
 await cacheFactoryPlatforms();
 console.log('Factory platform archives verified and cached.');
}
