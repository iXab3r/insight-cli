// Reads a profile-owned ledger (`workspace/work.sqlite`, schema 2, insight-cli <= 0.8.4) as hub ledger rows.
// The source is opened read-only and never changed. Ids, fences, revisions, epochs and event sequence are kept;
// request ids are dropped, and a retained version names the task whose submission produced it.
import {existsSync} from 'node:fs';
import {DatabaseSync} from 'node:sqlite';
import {ledgerTables,type LedgerRows} from '../hub/ledger-store.js';
import {targetId} from '../hub/store.js';
import {type Attachment,type Project,fail,stable} from './model.js';

const strip=(data:unknown)=>{
  const value=JSON.parse(String(data)) as Record<string,any>;
  delete value.request;
  for(const key of ['invalidated','reviewRequired'])if(value[key]&&typeof value[key]==='object')delete value[key].request;
  return value;
};
function attachments(value:unknown,found:Map<string,Attachment>){
  if(!value||typeof value!=='object')return;
  if(Array.isArray(value)){for(const item of value)attachments(item,found);return;}
  const r=value as Record<string,unknown>;
  if(typeof r.id==='string'&&/^input:[0-9a-f]{64}$/.test(r.id)&&r.sha256===r.id.slice(6)&&typeof r.size==='number')
    found.set(r.sha256 as string,{id:r.id,sha256:r.sha256 as string,size:r.size,name:String(r.name??r.sha256)});
  for(const item of Object.values(r))attachments(item,found);
}

/** Ledger rows for hub project `scope`, plus every input attachment the ledger references. */
export function legacyRows(path:string,scope:string):{rows:LedgerRows;attachments:Attachment[];userVersion:number} {
  if(!existsSync(path))fail('notFound','No profile ledger exists at '+path+'.');
  const db=new DatabaseSync(path,{readOnly:true});
  try{
    const userVersion=Number(db.prepare('PRAGMA user_version').get()!.user_version);
    // Schema 2 builds reconciled writer reservations once on a writable open and left this marker.
    if(userVersion!==2||!db.prepare("SELECT 1 FROM work_metadata WHERE key='writer_scope_check'").get())
      fail('storage',`Profile ledger schema ${userVersion} is not importable as is; run work migrate with insight-cli 0.8.4 first.`);
    const all=(table:string)=>db.prepare(`SELECT * FROM ${table} ORDER BY rowid`).all().map(row=>({...row}));
    const events=all('events'),taskOf=new Map<string,string>();
    // Versions were tied to submissions by request id; the submission event of that request names the task.
    for(const e of events){const data=JSON.parse(String(e.data));
      if(['reconstruction.submitted','review.submitted'].includes(String(e.kind))&&typeof data.request==='string'&&typeof data.task==='string')taskOf.set(data.request,data.task);}
    const rows={
      projects:all('projects').map(r=>{const p=JSON.parse(String(r.data)) as Project;p.target=targetId(scope,p.binarySha256);return {id:r.id,data:stable(p)};}),
      functions:all('functions').map(r=>({...r,data:stable(strip(r.data))})),
      tasks:all('tasks'),locks:all('locks'),
      events:events.map(r=>({...r,data:stable(strip(r.data))})),
      graph_nodes:all('graph_nodes'),graph_edges:all('graph_edges'),
      function_versions:all('function_versions').map(r=>({project:r.project,id:r.id,version:r.version,data:stable(strip(r.data)),reason:r.reason,at:r.at,
        task:typeof r.request==='string'?taskOf.get(r.request)??null:null})),
      function_resources:all('function_resources'),
    } as LedgerRows;
    for(const [table,columns] of Object.entries(ledgerTables))
      rows[table as keyof LedgerRows]=rows[table as keyof LedgerRows].map(row=>Object.fromEntries(columns.map(c=>[c,row[c]??null])));
    const found=new Map<string,Attachment>();
    for(const table of ['projects','functions','tasks','events','function_versions'] as const)for(const row of rows[table])attachments(JSON.parse(String(row.data)),found);
    return {rows,attachments:[...found.values()],userVersion};
  }finally{db.close();}
}
