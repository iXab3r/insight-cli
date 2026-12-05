// Copied into the isolated install by the PackageTest task; INSIGHT_PROOF_VERSION is the packed version.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createCliFixture} from './node_modules/@eyeauras/insight-cli/node_modules/@eyeauras/cli-factory/dist/src/testing.js';
import {createInsightCli} from '@eyeauras/insight-cli';
import {mkdir,writeFile,readFile,stat} from 'node:fs/promises';
import {join} from 'node:path';
import {createServer} from 'node:net';
import {Hub} from './node_modules/@eyeauras/insight-cli/dist/src/hub/server.js';
import {GhidraChild} from './node_modules/@eyeauras/insight-cli/dist/src/hub/ghidra.js';
import {HttpHubClient} from './node_modules/@eyeauras/insight-cli/dist/src/hub/client.js';

const version=process.env.INSIGHT_PROOF_VERSION;
/** Ghidra Server stand-in: the proof has no native runtime. */
class OfflineGhidra extends GhidraChild{up=false;get running(){return this.up;}get pid(){return undefined;}async ensure(){this.touch();this.up=true;}async createRepository(){await this.ensure();}async stop(){this.up=false;}}
const freePort=()=>new Promise((ok,bad)=>{const s=createServer();s.once('error',bad);s.listen(0,'127.0.0.1',()=>{const p=s.address().port;s.close(()=>ok(p));});});
test('relocated RE skill and ordinary materials without native runtime',async t=>{
 const f=await createCliFixture(t,{applicationId:'insight-cli',profiles:[{name:'default',permissions:['ReadOnly','Update']}]});
 const app=f.createApplication(runtime=>createInsightCli({runtime,backend:()=>{throw Error('Native runtime must not start');}}));
 const skill=await f.json(app,['skill','insight-re']);assert.equal(skill.name,'insight-re');assert.ok(skill.path.includes('node_modules'));
 const body=await readFile(skill.path,'utf8');assert.ok(body.includes('Insight RE '+version));
 for(const link of body.matchAll(/\]\(([^)]+)\)/g))await stat(join(skill.path,'..',link[1]));
 const source=join(f.root,'research spaces-Ω');await mkdir(source);await writeFile(join(source,'notes.md'),'Evidence retained');await writeFile(join(source,'empty.txt'),'');
 const receipt=await f.json(app,['artifacts','save',source]);assert.equal(receipt.state,'saved');assert.equal(receipt.files,2);
 await writeFile(join(source,'notes.md'),'Later edits');assert.equal(await readFile(join(receipt.path,'notes.md'),'utf8'),'Evidence retained');
 const base=join(f.root,'storage spaces-Ω');await mkdir(base);
 await f.json(app,['storage','default','--directory',base]);
 await f.json(app,['profile','create','fresh']);await f.json(app,['--profile','fresh','permissions','grant','Update']);
 const runWork=args=>f.json(app,['--profile','fresh','work',...args]);
 // In-process hubs of the installed package on free ports, never the default hub port or a detached hub process.
 const hubs=[];t.after(async()=>{for(const h of hubs)await h.shutdown().catch(()=>{});});
 async function startHub(runtime){
  const port=await freePort(),dataRoot=join(f.root,'hub spaces-Ω '+port);
  const hub=await Hub.start({dataRoot,listen:'127.0.0.1',port,log:()=>{},autostartRegistered:async()=>false,...(runtime?{runtime,ghidraChild:o=>new OfflineGhidra(o)}:{})});hubs.push(hub);
  const roaming=f.appArguments.RoamingAppDataDirectory;await mkdir(roaming,{recursive:true});
  await writeFile(join(roaming,'hub.json'),JSON.stringify({schema:1,hub:'remote',remote:'127.0.0.1:'+port,listen:'127.0.0.1',port:13100}));
  return {hub,url:'http://127.0.0.1:'+port};
 }
 // A fresh hub without a Ghidra runtime: work reads need no hub project; creating one says to install the runtime.
 const bare=await startHub();
 const firstRun=await runWork(['context']);assert.equal(firstRun.profile,'fresh');assert.equal(firstRun.project,null);assert.equal(firstRun.hubProject.id,null);
 assert.deepEqual((await runWork(['projects'])).projects,[]);
 const target=await f.json(app,['--profile','fresh','targets','add',join(source,'notes.md')]);
 const refused=await f.run(app,['--profile','fresh','work','create','--project','pack','--target','t_'+'0'.repeat(32),'--name','Pack','--json']);
 assert.notEqual(refused.exitCode,0);assert.match(refused.stderr,/insight-cli ghidra install/);assert.deepEqual(bare.hub.store.projects(),[]);
 await bare.hub.shutdown();
 // The ledger on a hub with Ghidra Server: a work project binds a hub target (registered by ghidra open; here directly).
 const served=await startHub({java:'/offline/java',ghidraHome:'/offline/ghidra',fingerprint:'offline-proof'});
 const hubClient=new HttpHubClient(served.url,undefined,'proof.HOST'),hubProject=await hubClient.project('fresh');
 await hubClient.putBlob(target.binarySha256,join(source,'notes.md'));
 const hubTarget=(await hubClient.registerTarget(hubProject.id,{sha256:target.binarySha256,name:'notes.md',size:(await stat(join(source,'notes.md'))).size})).target;
 await runWork(['create','--project','pack','--target',hubTarget.id,'--name','Pack']);
 const bound=await runWork(['context','--project','pack']);assert.equal(bound.project.binarySha256,target.binarySha256);assert.equal(bound.hubProject.id,hubProject.id);
 const inventory=join(f.root,'inventory.json');
 await writeFile(inventory,JSON.stringify({schema:1,kind:'function-definitions',binarySha256:target.binarySha256,functions:[{rva:4096,name:'fixture'}]}));
 await runWork(['import','--project','pack','--file',inventory]);
 const assigned=await runWork(['next','--project','pack','--worker','author','--count','1']);
 const timing=await runWork(['timing','--project','pack','--tasks',assigned.result.task.id]);assert.equal(timing.rows.length,1);assert.equal(timing.batchToDecisionMs,null);
 const fresh=await f.json(app,['--profile','fresh','artifacts','save',join(source,'empty.txt')]);
 assert.ok(fresh.path.startsWith(join(base,'insight-cli','fresh','materials')));assert.equal(await readFile(fresh.path,'utf8'),'');
 assert.equal((await f.profileStore.get('fresh')).values.analysisDirectory,join(base,'insight-cli','fresh'));
 const replies=await f.rpc(app,[['artifacts','save',join(source,'empty.txt')]]);assert.equal(replies[0].result.bytes,0);
 assert.equal(await readFile(replies[0].result.path,'utf8'),'');
 // Release hub.db before the fixture removes its root.
 for(const h of hubs)await h.shutdown();
});
