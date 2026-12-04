// hub.db (projects, targets) and the content-addressed blob store. Every write is one SQLite transaction.
import {DatabaseSync} from 'node:sqlite';
import {createHash,randomBytes,randomUUID} from 'node:crypto';
import {createReadStream,createWriteStream} from 'node:fs';
import {mkdir,rename,rm,stat} from 'node:fs/promises';
import {dirname,join} from 'node:path';
import type {Readable} from 'node:stream';
import {pipeline} from 'node:stream/promises';
import {hubPaths} from '../core/layout.js';
import type {HubProject,HubTarget} from './contract.js';
import {hubError,invalid} from './settings.js';

export const isSha256=(value:unknown):value is string=>typeof value==='string'&&/^[a-f0-9]{64}$/.test(value);
export const targetId=(projectId:string,sha256:string)=>'t_'+createHash('sha256').update(projectId+':'+sha256).digest('hex').slice(0,32);
export const projectName=(value:unknown)=>{
  if(typeof value!=='string'||!/^[A-Za-z0-9][A-Za-z0-9 ._-]{0,127}$/.test(value))invalid('Project name must be 1-128 letters, digits, spaces, dots, dashes or underscores.');
  return value as string;
};
const project=(r:Record<string,unknown>):HubProject=>({id:String(r.id),name:String(r.name),repository:String(r.repository),createdAt:String(r.created_at)});
const target=(r:Record<string,unknown>):HubTarget=>({id:String(r.id),projectId:String(r.project_id),sha256:String(r.sha256),name:String(r.name),size:Number(r.size),createdAt:String(r.created_at),createdBy:String(r.created_by)});

export class HubStore {
  readonly db:DatabaseSync;
  readonly hubId:string;
  constructor(readonly dataRoot:string){
    this.db=new DatabaseSync(hubPaths(dataRoot).db,{timeout:5000});
    this.db.exec(`PRAGMA journal_mode=WAL;PRAGMA foreign_keys=ON;
      CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY,value TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS projects(id TEXT PRIMARY KEY,name TEXT NOT NULL UNIQUE,repository TEXT NOT NULL UNIQUE,created_at TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS targets(id TEXT PRIMARY KEY,project_id TEXT NOT NULL REFERENCES projects(id),sha256 TEXT NOT NULL,name TEXT NOT NULL,
        size INTEGER NOT NULL,created_at TEXT NOT NULL,created_by TEXT NOT NULL,UNIQUE(project_id,sha256));
      PRAGMA user_version=1;`);
    this.db.prepare('INSERT OR IGNORE INTO meta(key,value) VALUES(?,?)').run('hubId',randomUUID());
    this.hubId=String(this.db.prepare('SELECT value FROM meta WHERE key=?').get('hubId')!.value);
  }
  close(){this.db.close();}
  projects(){return this.db.prepare('SELECT * FROM projects ORDER BY created_at,name').all().map(project);}
  projectByName(name:string){const r=this.db.prepare('SELECT * FROM projects WHERE name=?').get(name);return r?project(r):undefined;}
  project(id:string){const r=this.db.prepare('SELECT * FROM projects WHERE id=?').get(id);if(!r)throw hubError('hub.not_found','Project '+id+' does not exist on this hub.');return project(r);}
  /** A fresh project identity; its repository must exist before insertProject records it. */
  static newProject(name:string):HubProject{const id=randomBytes(16).toString('hex');return {id,name,repository:'insight_'+id,createdAt:new Date().toISOString()};}
  insertProject(p:HubProject){
    this.db.prepare('INSERT INTO projects(id,name,repository,created_at) VALUES(?,?,?,?) ON CONFLICT(name) DO NOTHING').run(p.id,p.name,p.repository,p.createdAt);
    return this.projectByName(p.name)!;
  }
  targets(projectId:string){this.project(projectId);return this.db.prepare('SELECT * FROM targets WHERE project_id=? ORDER BY created_at,id').all(projectId).map(target);}
  target(projectId:string,id:string){this.project(projectId);const r=this.db.prepare('SELECT * FROM targets WHERE project_id=? AND id=?').get(projectId,id);
    if(!r)throw hubError('hub.not_found','Target '+id+' does not exist in project '+projectId+'.');return target(r);}
  /** Idempotent by sha256 within the project; the id is derived from both, so it is stable across hubs. */
  registerTarget(projectId:string,input:{sha256:string;name:string;size:number;createdBy:string}):{target:HubTarget;created:boolean}{
    this.project(projectId);
    const id=targetId(projectId,input.sha256);
    const changes=this.db.prepare('INSERT INTO targets(id,project_id,sha256,name,size,created_at,created_by) VALUES(?,?,?,?,?,?,?) ON CONFLICT DO NOTHING')
      .run(id,projectId,input.sha256,input.name,input.size,new Date().toISOString(),input.createdBy).changes;
    return {target:this.target(projectId,id),created:Number(changes)===1};
  }
}

export class BlobStore {
  constructor(readonly dataRoot:string){}
  path(sha256:string){return hubPaths(this.dataRoot).blob(sha256);}
  async size(sha256:string):Promise<number|undefined>{
    try{const s=await stat(this.path(sha256));return s.isFile()?s.size:undefined;}
    catch(error){if((error as NodeJS.ErrnoException).code==='ENOENT')return;throw error;}
  }
  /** Streams into a temporary file, verifies the hash, then renames into place. A present blob stays untouched. */
  async put(sha256:string,body:Readable):Promise<{sha256:string;size:number}>{
    const existing=await this.size(sha256);
    if(existing!==undefined){body.resume();await new Promise(r=>{body.once('end',r);body.once('error',r);body.once('close',r);});return {sha256,size:existing};}
    const temporary=join(hubPaths(this.dataRoot).blobs,'.incoming',randomUUID());
    await mkdir(dirname(temporary),{recursive:true});
    const hash=createHash('sha256');let size=0;
    try{
      body.on('data',(chunk:Buffer)=>{hash.update(chunk);size+=chunk.length;});
      await pipeline(body,createWriteStream(temporary,{flags:'wx'}));
      const actual=hash.digest('hex');
      if(actual!==sha256)invalid(`Uploaded content hashes to ${actual}, not ${sha256}.`);
      await mkdir(dirname(this.path(sha256)),{recursive:true});
      try{await rename(temporary,this.path(sha256));}catch(error){if(await this.size(sha256)===undefined)throw error;}
      return {sha256,size};
    }finally{await rm(temporary,{force:true});}
  }
  read(sha256:string){return createReadStream(this.path(sha256));}
}
