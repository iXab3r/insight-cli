// Work ledger hub extension (#163): `POST /ledger/<hub project id>/<operation>` with a JSON body.
// Replies {value} or, for a refused ledger operation, {failure:{code,message,result}} so the client keeps the `work.*` code.
// Hub-level failures (unknown project or route, bad body) are ordinary hub errors.
import {CliError} from '@eyeauras/cli-factory';
import {readFile,stat,writeFile} from 'node:fs/promises';
import {join} from 'node:path';
import {hubPaths} from '../core/layout.js';
import type {HubExtension,HubExtensionContext} from './extensions.js';
import {hubError} from './settings.js';
import {targetTag} from './store.js';
import {LedgerStore,ledgerDigest,ledgerSchema,ledgerTables,readRows,rowCounts,transaction,writeRows,type LedgerRows} from './ledger-store.js';
import {type Attachment,type TaskKind,array,discoverScope,fail,identifier,integer,object,passport,rva,sha,string} from '../work/model.js';

type Body=Record<string,unknown>;
interface Call {s:LedgerStore;b:Body;dataRoot:string}

/** A hub blob named by the client; it must already be uploaded. Its size is the stored one (a client `size` is not compared). */
async function present(dataRoot:string,value:unknown):Promise<Attachment>{
  const r=object(value),digest=sha(r.sha256),name=string(r.name,260);
  const size=await stat(hubPaths(dataRoot).blob(digest)).then(s=>s.isFile()?s.size:undefined,()=>undefined);
  if(size===undefined)fail('notFound',`Attachment ${name} (${digest}) is not on the hub; upload it first.`);
  if(size<1)fail('invalid',`Attachment ${name} is empty; a nonempty file is required.`);
  return {id:'input:'+digest,sha256:digest,size,name};
}
async function json(dataRoot:string,value:unknown){
  const artifact=await present(dataRoot,value);
  let parsed:unknown;try{parsed=JSON.parse(await readFile(hubPaths(dataRoot).blob(artifact.sha256),'utf8'));}catch{fail('invalid','Input must be valid UTF-8 JSON.');}
  return {value:parsed,artifact};
}
const epoch=(b:Body)=>b.epoch===undefined||b.epoch===null?undefined:identifier(b.epoch);
const functions=(b:Body)=>b.functions===undefined||b.functions===null?undefined:array(b.functions).map(x=>string(x,256));
const scope=(b:Body)=>b.discover===undefined||b.discover===null?undefined:discoverScope(object(b.discover));
const lease=(b:Body)=>({task:identifier(b.task),worker:identifier(b.worker),fence:integer(b.fence,1,Number.MAX_SAFE_INTEGER),epoch:epoch(b)});
const ttl=(b:Body)=>integer(b.ttl??600,30,3600);
/** Tags of a plan, by the target tag rules (#182): trimmed, lower-cased, de-duplicated. */
function tags(value:unknown,field:string):string[]|undefined{
  if(value===undefined||value===null)return undefined;if(!Array.isArray(value))fail('invalid',field+' must be an array of tags.');
  try{return [...new Set((value as unknown[]).map(targetTag))];}catch(error){return fail('invalid',(error as Error).message);}
}

/** Every operation reads its blob inputs first, then changes the ledger in one transaction. */
const operations:Record<string,(c:Call)=>Promise<unknown>>={
  context:async({s,b})=>b.project===undefined||b.project===null?null:s.tx(()=>s.context(identifier(b.project))),
  list:async({s})=>s.list(),
  show:async({s,b})=>s.show(identifier(b.project)),
  copy:async({s,b})=>s.tx(()=>s.copyPlan(identifier(b.source),identifier(b.project),b.as===undefined||b.as===null?undefined:identifier(b.as)),true),
  set:async({s,b})=>{
    const name=b.name===undefined||b.name===null?undefined:string(b.name),addTags=tags(b.addTags,'addTags'),removeTags=tags(b.removeTags,'removeTags');
    if(addTags?.some(t=>removeTags?.includes(t)))fail('invalid','A tag cannot be added and removed in one change.');
    const target=b.target===undefined||b.target===null?undefined:string(b.target,128);
    if(name===undefined&&target===undefined&&!addTags?.length&&!removeTags?.length)fail('invalid','Supply name, target, addTags or removeTags.');
    return s.tx(()=>s.setPlan(identifier(b.project),{...(name===undefined?{}:{name}),...(target===undefined?{}:{target}),...(addTags?{addTags}:{}),...(removeTags?{removeTags}:{})}),true);
  },
  brief:async({s,b})=>s.snapshot(identifier(b.project),integer(b.limit??200,1,1000)),
  functions:async({s,b})=>s.functions(identifier(b.project),b.afterRva===undefined||b.afterRva===null?-1:rva(b.afterRva),integer(b.limit??100,1,1000)),
  graph:async({s,b})=>{if(b.kind!=='nodes'&&b.kind!=='edges')fail('invalid','Graph kind is nodes or edges.');
    return s.graph(identifier(b.project),b.after===undefined||b.after===null?'':string(b.after,256),integer(b.limit??100,1,1000),b.kind);},
  events:async({s,b})=>s.events(identifier(b.project),integer(b.after??0,0,Number.MAX_SAFE_INTEGER),integer(b.limit??100,1,1000)),
  history:async({s,b})=>s.history(identifier(b.project),string(b.function,256),integer(b.afterVersion??0,0,Number.MAX_SAFE_INTEGER),integer(b.limit??100,1,1000)),
  timing:async({s,b})=>s.timing(identifier(b.project),b.tasks===undefined||b.tasks===null?undefined:array(b.tasks).map(x=>string(x,128))),
  handoff:async({s,b})=>s.handoff(identifier(b.task)),
  export:async({s,b})=>s.export(identifier(b.project)),
  certify:async({s})=>s.certify(),
  create:async({s,b})=>s.tx(()=>s.create(identifier(b.project),string(b.target,128),string(b.name),tags(b.tags,'tags')),true),
  import:async({s,b,dataRoot})=>{const input=await json(dataRoot,b.artifact);
    return s.tx(()=>s.importInventory(identifier(b.project),input.value,input.artifact,epoch(b)),true);},
  'import-graph':async({s,b,dataRoot})=>{const input=await json(dataRoot,b.artifact);
    return s.tx(()=>s.importGraph(identifier(b.project),input.value,input.artifact,epoch(b)),true);},
  'revise-definition':async({s,b,dataRoot})=>{const input=await json(dataRoot,b.artifact);
    return s.tx(()=>s.reviseDefinition(identifier(b.project),string(b.function,256),integer(b.expectVersion,1,Number.MAX_SAFE_INTEGER),input.value,input.artifact,epoch(b)),true);},
  'reopen-review':async({s,b})=>s.tx(()=>s.reopenReview(identifier(b.project),string(b.function,256),sha(b.sourceSha256),
    integer(b.expectVersion,1,Number.MAX_SAFE_INTEGER),string(b.reason,Infinity),epoch(b)),true),
  plan:async({s,b})=>s.tx(()=>s.plan(identifier(b.project),integer(b.expectRevision,1,Number.MAX_SAFE_INTEGER),integer(b.count??10,1,Number.MAX_SAFE_INTEGER),string(b.kind??'reconstruct') as TaskKind,
    functions(b),b.afterRva===undefined||b.afterRva===null?-1:rva(b.afterRva),epoch(b),undefined,scope(b)),true),
  claim:async({s,b})=>s.tx(()=>s.claim(identifier(b.task),identifier(b.worker),ttl(b)),true),
  next:async({s,b})=>s.tx(()=>s.next(identifier(b.project),identifier(b.worker),integer(b.count??10,1,Number.MAX_SAFE_INTEGER),string(b.kind??'reconstruct') as TaskKind,ttl(b),epoch(b),functions(b),scope(b)),true),
  heartbeat:async({s,b})=>{const l=lease(b);return s.tx(()=>s.heartbeat(l.task,l.worker,l.fence,ttl(b),l.epoch),true);},
  release:async({s,b})=>{const l=lease(b);return s.tx(()=>s.release(l.task,l.worker,l.fence,l.epoch),true);},
  cancel:async({s,b})=>s.tx(()=>s.cancel(identifier(b.task),integer(b.expectRevision,1,Number.MAX_SAFE_INTEGER),string(b.reason,Infinity),epoch(b)),true),
  submit:async({s,b,dataRoot})=>{
    const l=lease(b);
    if(b.report!==undefined){
      const report=await json(dataRoot,b.report);
      return s.tx(()=>s.submitDiscovery(l.task,l.worker,l.fence,report.value,report.artifact,l.epoch),true);
    }
    const entries:Parameters<LedgerStore['submit']>[3]=[];
    for(const [index,value] of array(b.entries).entries()){
      const row=object(value),source=await present(dataRoot,row.source),contract=await json(dataRoot,row.contract);
      entries.push({id:string(row.id,256),source,contract:contract.artifact,passport:passport(contract.value,`functions[${index}].contract`)});
    }
    return s.tx(()=>s.submit(l.task,l.worker,l.fence,entries,l.epoch),true);
  },
  review:async({s,b,dataRoot})=>{
    const l=lease(b),entries:Parameters<LedgerStore['review']>[3]=[];
    for(const value of array(b.entries)){
      const row=object(value);
      if(typeof row.approved!=='boolean')fail('invalid','approved must be a JSON boolean (replace the null left by handoff --materialize).',{field:'functions[].approved',id:row.id});
      entries.push({id:string(row.id,256),sourceSha256:sha(row.sourceSha256),approved:row.approved,note:await present(dataRoot,row.note)});
    }
    return s.tx(()=>s.review(l.task,l.worker,l.fence,entries,l.epoch),true);
  },
  compare:async({s,b,dataRoot})=>{
    const original=await json(dataRoot,b.original),reconstruction=await json(dataRoot,b.reconstruction),layout=await json(dataRoot,b.layout),schema=object(layout.value);
    if(schema.schema!==1||schema.kind!=='observation-layout')fail('invalid','Layout needs schema 1 and kind observation-layout.');
    string(schema.description,Infinity);
    return s.tx(()=>s.compare(identifier(b.project),string(b.function,256),sha(b.sourceSha256),original.value,reconstruction.value,
      [original.artifact,reconstruction.artifact],layout.artifact,epoch(b)),true);
  },
  /** Ledger rows of a whole hub project (legacy migration): imported into an empty project, or converging with identical data. */
  'import-ledger':async({s,b,dataRoot})=>{
    const input=await json(dataRoot,b.artifact),bundle=object(input.value);
    if(bundle.kind!=='insight-ledger'||bundle.schema!==1)fail('invalid','Ledger bundle needs schema 1 and kind insight-ledger.');
    return writeRows(s.db,s.scope,object(bundle.tables) as LedgerRows);
  },
  /** Content identity of this project's ledger, so a dry run can tell an import from a repeat or a conflict without writing. */
  'ledger-digest':async({s})=>{const rows=readRows(s.db,s.scope);return {empty:!Object.values(rows).some(r=>r.length),sha256:ledgerDigest(rows),counts:rowCounts(rows)};},
};

const bundleFile=(directory:string)=>join(directory,'ledger.json');
/** Operations that only read the ledger; they stay available while a project is frozen for a move. */
const readOperations=new Set(['context','list','show','brief','functions','graph','events','history','timing','handoff','export','certify','ledger-digest']);

/** The ledger extension with an injectable clock; the hub measures every lease with it. */
export function createLedgerExtension({db,dataRoot}:HubExtensionContext,clock:()=>number=Date.now):HubExtension {
  ledgerSchema(db);
  return {
    prefix:'ledger',
    async handle({method,parts,body,client,exists}){
      const [project,operation,...rest]=parts,run=operation?operations[operation]:undefined;
      if(method!=='POST'||!project||!run||rest.length)throw hubError('hub.not_found',`No ledger route ${method} /ledger/${parts.join('/')}.`);
      if(!exists(project))throw hubError('hub.not_found','Project '+project+' does not exist on this hub.');
      try{
        const s=new LedgerStore(db,project,clock,client),b=await body();
        if(b.plan!==undefined&&b.plan!==null&&typeof b.task==='string')s.taskInPlan(identifier(b.task),identifier(b.plan));
        return {value:await run({s,b,dataRoot})};
      }
      catch(error){
        if(error instanceof CliError&&error.code.startsWith('work.'))return {failure:{code:error.code,message:error.message,...(error.result===undefined?{}:{result:error.result})}};
        throw error;
      }
    },
    async exportProject(projectId,directory){
      await writeFile(bundleFile(directory),JSON.stringify({schema:1,kind:'insight-ledger',tables:readRows(db,projectId)}),{flag:'wx'});
    },
    /** Attachments are hub blobs named by sha256 inside ledger rows; every 64-hex value in row data counts (over-keeping is safe). */
    referencedBlobs(projectId?:string){
      const found=new Set<string>();
      for(const [table,columns] of Object.entries(ledgerTables))if((columns as readonly string[]).includes('data'))
        for(const row of (projectId===undefined?db.prepare(`SELECT data FROM ledger_${table}`).all():db.prepare(`SELECT data FROM ledger_${table} WHERE scope=?`).all(projectId)))
          for(const m of String(row.data).matchAll(/(?<![a-f0-9])[a-f0-9]{64}(?![a-f0-9])/g))found.add(m[0]);
      return found;
    },
    isWrite({method,parts}){return method!=='GET'&&method!=='HEAD'&&!readOperations.has(parts[1]??'');},
    purgeProject(projectId){
      transaction(db,()=>{for(const table of Object.keys(ledgerTables))db.prepare(`DELETE FROM ledger_${table} WHERE scope=?`).run(projectId);});
    },
    async importProject(projectId,directory){
      let text:string;
      try{text=await readFile(bundleFile(directory),'utf8');}catch(error){if((error as NodeJS.ErrnoException).code==='ENOENT')return;throw error;}
      const bundle=object(JSON.parse(text));
      if(bundle.kind!=='insight-ledger'||bundle.schema!==1)fail('invalid','Ledger bundle needs schema 1 and kind insight-ledger.');
      writeRows(db,projectId,object(bundle.tables) as LedgerRows);
    },
  };
}
export function ledgerExtension(context:HubExtensionContext):HubExtension|undefined{return createLedgerExtension(context);}
