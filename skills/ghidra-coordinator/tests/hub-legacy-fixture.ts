// Synthetic profile of the previous per-profile server model (#161 legacy import). Built in temp only; the layout
// follows the removed sources at 1025629 (workspace.ts, server.ts, contexts.ts): <analysis>/workspace/{workspace.sqlite,
// artifacts/<sha>.bin, server/local.json, server/data/<mangled repository>} and native checkouts in project `view`.
import {mkdir,writeFile} from 'node:fs/promises';
import {join} from 'node:path';
import {DatabaseSync} from 'node:sqlite';
import {mangle} from '../src/hub/repository.js';

export interface LegacyTarget {id:string;name:string;sha256:string;size:number;content:Buffer|string}
export interface LegacyContext {id:string;session:string;target:string;root:string;checkoutId:number;state:'active'|'verified'|'dropped'}
export const legacyPaths=(analysis:string,repository:string)=>{
  const workspace=join(analysis,'workspace');
  return {workspace,server:join(workspace,'server'),repository:join(workspace,'server','data',mangle(repository)),checkouts:join(workspace,'ghidra-native','context')};
};

export async function writeLegacyProfile(analysis:string,o:{profile:string;repository:string;port:number;targets:LegacyTarget[];contexts:LegacyContext[]}){
  const p=legacyPaths(analysis,o.repository);
  await mkdir(join(p.workspace,'artifacts'),{recursive:true});await mkdir(join(p.server,'data'),{recursive:true});
  await writeFile(join(p.server,'local.json'),JSON.stringify({mode:'local',instance:'server_00000000-0000-0000-0000-000000000000',port:o.port,identityPort:o.port+3,
    origin:`ghidra://127.0.0.1:${o.port}`,repository:o.repository,readerUser:'reader',publisherUser:'publisher',phase:'stopped'}));
  const db=new DatabaseSync(join(p.workspace,'workspace.sqlite'));
  try{
    db.exec(`PRAGMA journal_mode=WAL;CREATE TABLE metadata(key TEXT PRIMARY KEY,value TEXT NOT NULL);CREATE TABLE targets(id TEXT PRIMARY KEY,sha TEXT NOT NULL UNIQUE,data TEXT NOT NULL);
      CREATE TABLE sessions(id TEXT PRIMARY KEY,data TEXT NOT NULL);CREATE TABLE contexts(id TEXT PRIMARY KEY,session TEXT NOT NULL,target TEXT NOT NULL,generation INTEGER NOT NULL,data TEXT NOT NULL);
      PRAGMA user_version=5;`);
    db.prepare('INSERT INTO metadata VALUES(?,?)').run('profile',o.profile);
    for(const t of o.targets){
      await writeFile(join(p.workspace,'artifacts',t.sha256+'.bin'),t.content);
      db.prepare('INSERT INTO targets VALUES(?,?,?)').run(t.id,t.sha256,JSON.stringify({id:t.id,name:t.name,binarySha256:t.sha256,size:t.size,
        input:{id:'input:'+t.sha256,kind:'input',sha256:t.sha256,size:t.size},createdAt:'2026-11-01T00:00:00.000Z'}));
    }
    for(const c of o.contexts){
      db.prepare('INSERT OR IGNORE INTO sessions VALUES(?,?)').run(c.session,JSON.stringify({id:c.session,createdAt:'2026-11-01T00:00:00.000Z'}));
      db.prepare('INSERT INTO contexts VALUES(?,?,?,?,?)').run(c.id,c.session,c.target,1,JSON.stringify({id:c.id,session:c.session,target:c.target,tool:'ghidra',state:'ready',generation:1,
        scalars:[],complexChanges:[],nativeCheckout:{schema:1,context:c.id,root:c.root,fileId:'f',checkoutId:c.checkoutId,baseVersion:1,origin:`ghidra://127.0.0.1:${o.port}`,
          repository:o.repository,path:'/'+c.target+'.bin',runtimeFingerprint:'fp',state:c.state}}));
    }
  }finally{db.close();}
  return p;
}

/** A local Ghidra project `view` in Ghidra's on-disk format holding a checkout of /<target>.bin. */
export async function writeLegacyProject(root:string,target:string,checkoutId:number,owner:string,port:number,repository:string){
  const rep=join(root,'view.rep');await mkdir(join(rep,'idata','00','~00000000.db'),{recursive:true});await mkdir(join(rep,'user'),{recursive:true});
  await writeFile(join(root,'view.gpr'),'');
  await writeFile(join(rep,'project.prp'),`<?xml version="1.0" encoding="UTF-8"?>\n<FILE_INFO>\n    <BASIC_INFO>\n        <STATE NAME="OWNER" TYPE="string" VALUE="${owner}" />\n`+
    `        <STATE NAME="SERVER" TYPE="string" VALUE="127.0.0.1" />\n        <STATE NAME="REPOSITORY_NAME" TYPE="string" VALUE="${repository}" />\n`+
    `        <STATE NAME="PORT_NUMBER" TYPE="int" VALUE="${port}" />\n    </BASIC_INFO>\n</FILE_INFO>\n`);
  await writeFile(join(rep,'idata','00','00000000.prp'),`<?xml version="1.0" encoding="UTF-8"?>\n<FILE_INFO>\n    <BASIC_INFO>\n`+
    `        <STATE NAME="PARENT" TYPE="string" VALUE="/" />\n        <STATE NAME="FILE_ID" TYPE="string" VALUE="fid-1" />\n`+
    `        <STATE NAME="CHECKOUT_ID" TYPE="long" VALUE="${checkoutId}" />\n        <STATE NAME="NAME" TYPE="string" VALUE="${target}.bin" />\n    </BASIC_INFO>\n</FILE_INFO>\n`);
  await writeFile(join(rep,'idata','00','~00000000.db','db.2.gbf'),'local database');
  await writeFile(join(rep,'idata','~index.dat'),`VERSION=1\n/\n  00000000:${target}.bin:fid-1\nNEXT-ID:1\n`);
}
