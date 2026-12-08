// Offline fixtures of the hub work ledger (#163): a LedgerStore over a temporary hub.db, and a real in-process hub.
import type {TestContext} from 'node:test';
import {createHash} from 'node:crypto';
import {mkdir,mkdtemp,rm,writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {HubStore} from '../src/hub/store.js';
import {Hub} from '../src/hub/server.js';
import {GhidraChild,type GhidraChildOptions} from '../src/hub/ghidra.js';
import {HttpHubClient} from '../src/hub/client.js';
import {hubExtensionFactories} from '../src/hub/extensions.js';
import {createLedgerExtension,ledgerExtension} from '../src/hub/ledger.js';
import {LedgerStore,ledgerSchema} from '../src/hub/ledger-store.js';
import {LedgerClient} from '../src/work/client.js';
import {functionIdentity,type Attachment} from '../src/work/model.js';
import {createCliFixture} from '@eyeauras/cli-factory/testing';
import {createInsightCli,type Options} from '../src/cli.js';

export const sha=(value:string|Buffer)=>createHash('sha256').update(value).digest('hex');
export const attachmentOf=(content:string,name:string):Attachment=>({id:'input:'+sha(content),sha256:sha(content),size:Buffer.byteLength(content),name});
export const passport=(unknowns:string[]=[])=>({signature:'fixture(u64) -> u64',abi:'Synthetic ABI',inputs:'64-bit bytes',outputs:'64-bit bytes',
  memoryEffects:'None in fixture',errors:'None in fixture',threading:'Single fixture thread',nondeterminism:'None in fixture',
  recheck:'Rerun this offline test; it is not native evidence',unknowns,dependencies:[],observations:['Synthetic fixture'],inferences:[],rejectedIdeas:[]});

/** A ledger project `demo` with `count` imported functions in a temporary hub.db; `mutate` is one write transaction. */
export async function storeFixture(t:Pick<TestContext,'after'>,o:{count?:number;shared?:boolean;name?:string;functions?:(binarySha256:string)=>unknown[]}={}) {
  const root=await mkdtemp(join(tmpdir(),'insight-ledger-'));
  const hub=new HubStore(root);ledgerSchema(hub.db);
  const project=hub.insertProject(HubStore.newProject('fixture'));
  const content='Synthetic offline fixture, not a native reconstruction.',binarySha256=sha(content);
  const target={id:hub.registerTarget(project.id,{sha256:binarySha256,name:'fixture.bin',size:content.length,createdBy:'tester.HOST'}).target.id,binarySha256};
  let now=1_700_000_000_000;
  const store=new LedgerStore(hub.db,project.id,()=>now,'tester.HOST');
  const mutate=<T>(action:()=>T)=>store.tx(action,true);
  const attachment=attachmentOf(content,'fixture.bin');
  const layout=attachmentOf(JSON.stringify({schema:1,kind:'observation-layout',description:'Synthetic fixture outcome bytes'}),'layout.json');
  const count=o.count??20;
  mutate(()=>store.create('demo',target.id,o.name??'Synthetic </script><img src=x onerror=alert(1)>'));
  const manifest={schema:1,kind:'function-definitions',binarySha256,reportedTotal:count,
    functions:o.functions?.(binarySha256)??Array.from({length:count},(_,i)=>({rva:0x1000+i*16,name:'fixture_'+i,resources:o.shared?['global:'+binarySha256+':2000']:[]}))};
  mutate(()=>store.importInventory('demo',manifest,attachment));
  let closed=false;const close=()=>{if(!closed){closed=true;hub.close();}};
  t.after(async()=>{close();await rm(root,{recursive:true,force:true});});
  let serial=0;
  return {root,hub,db:hub.db,scope:project.id,store,target,attachment,layout,close,mutate,manifest,tick:(ms:number)=>now+=ms,
    id:(i:number)=>functionIdentity(binarySha256,0x1000+i*16),attach:(value:unknown,name='input.json')=>attachmentOf(JSON.stringify(value)+' '.repeat(++serial),name)};
}

export class FakeGhidra extends GhidraChild {
  up=false;
  constructor(o:GhidraChildOptions){super(o);}
  override get running(){return this.up;}
  override get pid(){return this.up?1234:undefined;}
  override async ensure(){this.touch();this.up=true;}
  override async createRepository(){await this.ensure();}
  override async stop(){this.up=false;}
}

/**
 * A real hub on 127.0.0.1:`port` (24400-24599) over a temporary data root, with Ghidra Server faked. The ledger
 * extension uses `clock`, so tests move lease time without waiting.
 */
export async function hubFixture(t:Pick<TestContext,'after'>,port:number,project='demo-hub') {
  const dataRoot=await mkdtemp(join(tmpdir(),'insight-ledger-hub-'));
  let now=1_700_000_000_000;
  const index=hubExtensionFactories.indexOf(ledgerExtension);
  hubExtensionFactories[index]=c=>createLedgerExtension(c,()=>now);
  let hub:Hub;
  try{hub=await Hub.start({dataRoot,listen:'127.0.0.1',port,version:'1.0.0-test',log:()=>{},autostartRegistered:async()=>false,
    runtime:{java:'/jdk/bin/java',ghidraHome:'/ghidra',fingerprint:'fp-1'},ghidraChild:o=>new FakeGhidra(o)});}
  finally{hubExtensionFactories[index]=ledgerExtension;}
  const url=`http://127.0.0.1:${port}`,client=(name:string)=>new HttpHubClient(url,undefined,name);
  const hubProject=await client('tester.HOST').project(project);
  t.after(async()=>{await hub.shutdown();await rm(dataRoot,{recursive:true,force:true});});
  const files=await mkdtemp(join(tmpdir(),'insight-ledger-files-'));t.after(()=>rm(files,{recursive:true,force:true}));
  let serial=0;
  /** Writes `content` to a new temporary file. */
  const file=async(content:string,name='input.json')=>{const directory=join(files,String(++serial));await mkdir(directory);
    const path=join(directory,name);await writeFile(path,content);return path;};
  return {hub,dataRoot,url,project:hubProject,client,file,tick:(ms:number)=>now+=ms,
    ledger:(name:string)=>new LedgerClient(client(name),url,name,hubProject),
    /** Uploads a binary and registers it as a target of the hub project. */
    async target(content='Synthetic hub ledger target.'){const path=await file(content,'target.bin'),digest=sha(content),c=client('tester.HOST');
      await c.putBlob(digest,path);return (await c.registerTarget(hubProject.id,{sha256:digest,name:'target.bin',size:content.length})).target;}};
}

/**
 * The real insight-cli in remote hub mode against a hubFixture on `port`; the profile hub project is the first profile's name.
 * Commands run in-process, so `user` sets INSIGHT_CLIENT_USER for the calls that follow.
 */
export async function cliFixture(t:Pick<TestContext,'after'>,port:number,profiles:{name:string;permissions?:string[]}[]=[{name:'default',permissions:['ReadOnly','Update']}],
  native:Options['native']=()=>{throw Error('No native tools');}) {
  const previous=process.env.INSIGHT_CLIENT_USER;process.env.INSIGHT_CLIENT_USER='tester.HOST';
  t.after(()=>{if(previous===undefined)delete process.env.INSIGHT_CLIENT_USER;else process.env.INSIGHT_CLIENT_USER=previous;});
  const h=await hubFixture(t,port,profiles[0]!.name);
  const f=await createCliFixture(t,{applicationId:'insight-cli',profiles});
  const roaming=f.appArguments.RoamingAppDataDirectory;await mkdir(roaming,{recursive:true});
  await writeFile(join(roaming,'hub.json'),JSON.stringify({schema:1,hub:'remote',remote:'127.0.0.1:'+port,listen:'127.0.0.1',port:13100}));
  const app=f.createApplication(runtime=>createInsightCli({runtime,native}));
  const target=await h.target();
  return {f,app,h,target:{target:target.id,binarySha256:target.sha256},user:(name:string)=>{process.env.INSIGHT_CLIENT_USER=name;}};
}
