// hub.db (projects, targets) and the content-addressed blob store. Every write is one SQLite transaction.
import {DatabaseSync} from 'node:sqlite';
import {createHash,randomBytes,randomUUID} from 'node:crypto';
import {createReadStream,createWriteStream} from 'node:fs';
import {mkdir,readdir,rename,rm,stat} from 'node:fs/promises';
import {dirname,join} from 'node:path';
import type {Readable} from 'node:stream';
import {pipeline} from 'node:stream/promises';
import {hubPaths} from '../core/layout.js';
import type {HubObject,HubProject,HubTarget} from './contract.js';
import {hubError,invalid,objectKey} from './settings.js';
export {objectKey};

export const isSha256=(value:unknown):value is string=>typeof value==='string'&&/^[a-f0-9]{64}$/.test(value);
export const targetId=(projectId:string,sha256:string)=>'t_'+createHash('sha256').update(projectId+':'+sha256).digest('hex').slice(0,32);
export const projectName=(value:unknown)=>{
  if(typeof value!=='string'||!/^[A-Za-z0-9][A-Za-z0-9 ._-]{0,127}$/.test(value))invalid('Project name must be 1-128 letters, digits, spaces, dots, dashes or underscores.');
  return value as string;
};
const project=(r:Record<string,unknown>,tags:string[]):HubProject=>({id:String(r.id),name:String(r.name),repository:String(r.repository),createdAt:String(r.created_at),
  description:r.description===null||r.description===undefined?null:String(r.description),tags});
/** A project description: trimmed, 1-1000 characters without control characters other than newlines; empty clears it (null). */
export function projectDescription(value:unknown):string|null{
  if(value===null)return null;
  if(typeof value!=='string')invalid('description must be a string or null.');
  const text=(value as string).trim();if(!text)return null;
  if(text.length>1000||/[\0-\x09\x0b-\x1f\x7f]/.test(text))invalid('description must be at most 1000 characters without control characters.');
  return text;
}
/** Metadata edits of one project, with the tag rules of targets. */
export interface ProjectChange {description?:string|null;addTags?:string[];removeTags?:string[]}
const target=(r:Record<string,unknown>,tags:string[]):HubTarget=>({id:String(r.id),projectId:String(r.project_id),sha256:String(r.sha256),name:String(r.name),size:Number(r.size),
  createdAt:String(r.created_at),createdBy:String(r.created_by),versionLabel:r.version_label===null||r.version_label===undefined?null:String(r.version_label),tags});
/**
 * A target's human-readable build version: trimmed, case kept, 1-128 printable characters; empty clears it (null).
 * It names the binary's product build, not a Ghidra version.
 */
export function versionLabel(value:unknown):string|null{
  if(value===null)return null;
  if(typeof value!=='string')invalid('versionLabel must be a string or null.');
  const label=(value as string).trim();if(!label)return null;
  if(label.length>128||/[\0-\x1f\x7f]/.test(label))invalid('versionLabel must be at most 128 printable characters.');
  return label;
}
/** A target tag: trimmed and lower-cased, 1-64 of a-z 0-9 . _ - + : starting with a letter or digit. */
export function targetTag(value:unknown):string{
  const tag=typeof value==='string'?value.trim().toLowerCase():'';
  if(!/^[a-z0-9][a-z0-9._+:-]{0,63}$/.test(tag))invalid(`Tag ${JSON.stringify(value)} must be 1-64 of a-z 0-9 . _ - + : starting with a letter or digit.`);
  return tag;
}
/** Metadata edits of one target; tag edits add or remove single tags, so concurrent edits of different tags all apply. */
export interface TargetChange {versionLabel?:string|null;addTags?:string[];removeTags?:string[]}

export interface ProjectState {state:'active'|'frozen'|'moved';movedTo:string|null}
const hubObject=(r:Record<string,unknown>):HubObject=>({key:String(r.key),sha256:String(r.sha256),size:Number(r.size),lastModified:String(r.modified_at),modifiedBy:String(r.modified_by)});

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
      CREATE TABLE IF NOT EXISTS target_tags(target_id TEXT NOT NULL REFERENCES targets(id) ON DELETE CASCADE,tag TEXT NOT NULL,PRIMARY KEY(target_id,tag));
      CREATE TABLE IF NOT EXISTS project_tags(project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,tag TEXT NOT NULL,PRIMARY KEY(project_id,tag));
      CREATE TABLE IF NOT EXISTS s3_objects(project_id TEXT NOT NULL REFERENCES projects(id),key TEXT NOT NULL,sha256 TEXT NOT NULL,size INTEGER NOT NULL,
        modified_at TEXT NOT NULL,modified_by TEXT NOT NULL,PRIMARY KEY(project_id,key));
      PRAGMA user_version=5;`);
    // Version 2: a project is active, frozen by an export, or moved to another hub (tombstone).
    if(!this.db.prepare('SELECT name FROM pragma_table_info(?) WHERE name=?').get('projects','state'))
      this.db.exec("ALTER TABLE projects ADD COLUMN state TEXT NOT NULL DEFAULT 'active';ALTER TABLE projects ADD COLUMN moved_to TEXT;");
    // Version 3 (#182): a target's optional version label; its tags are rows of target_tags. Existing targets have neither.
    if(!this.db.prepare('SELECT name FROM pragma_table_info(?) WHERE name=?').get('targets','version_label'))
      this.db.exec('ALTER TABLE targets ADD COLUMN version_label TEXT;');
    // Version 4 (#186): a project's optional description; its tags are rows of project_tags.
    if(!this.db.prepare('SELECT name FROM pragma_table_info(?) WHERE name=?').get('projects','description'))
      this.db.exec('ALTER TABLE projects ADD COLUMN description TEXT;');
    this.db.prepare('INSERT OR IGNORE INTO meta(key,value) VALUES(?,?)').run('hubId',randomUUID());
    this.hubId=String(this.db.prepare('SELECT value FROM meta WHERE key=?').get('hubId')!.value);
  }
  close(){this.db.close();}
  /** The Ghidra runtime this hub runs Ghidra Server with, kept across restarts (`meta.runtime`). */
  runtime():{java:string;ghidraHome:string;fingerprint:string}|undefined{
    const row=this.db.prepare('SELECT value FROM meta WHERE key=?').get('runtime');if(!row)return;
    try{const v=JSON.parse(String(row.value)) as Record<string,unknown>;
      if(typeof v.java==='string'&&typeof v.ghidraHome==='string'&&typeof v.fingerprint==='string')return {java:v.java,ghidraHome:v.ghidraHome,fingerprint:v.fingerprint};}catch{}
    return;
  }
  setRuntime(runtime:{java:string;ghidraHome:string;fingerprint:string}){
    this.db.prepare('INSERT INTO meta(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value')
      .run('runtime',JSON.stringify({java:runtime.java,ghidraHome:runtime.ghidraHome,fingerprint:runtime.fingerprint}));
  }
  projects(){
    const tags=new Map<string,string[]>();
    for(const r of this.db.prepare('SELECT project_id,tag FROM project_tags ORDER BY tag').all())tags.set(String(r.project_id),[...tags.get(String(r.project_id))??[],String(r.tag)]);
    return this.db.prepare('SELECT * FROM projects ORDER BY created_at,name').all().map(r=>project(r,tags.get(String(r.id))??[]));
  }
  private projectTags(id:string){return this.db.prepare('SELECT tag FROM project_tags WHERE project_id=? ORDER BY tag').all(id).map(t=>String(t.tag));}
  projectByName(name:string){const r=this.db.prepare('SELECT * FROM projects WHERE name=?').get(name);return r?project(r,this.projectTags(String(r.id))):undefined;}
  project(id:string){const r=this.db.prepare('SELECT * FROM projects WHERE id=?').get(id);if(!r)throw hubError('hub.not_found','Project '+id+' does not exist on this hub.');return project(r,this.projectTags(id));}
  /** Sets or clears the description and adds or removes tags of a project in one transaction. */
  updateProject(id:string,change:ProjectChange):HubProject{
    return this.transaction(()=>{
      this.project(id);
      if('description' in change)this.db.prepare('UPDATE projects SET description=? WHERE id=?').run(change.description??null,id);
      const add=this.db.prepare('INSERT OR IGNORE INTO project_tags(project_id,tag) VALUES(?,?)'),remove=this.db.prepare('DELETE FROM project_tags WHERE project_id=? AND tag=?');
      for(const tag of change.addTags??[])add.run(id,tag);
      for(const tag of change.removeTags??[])remove.run(id,tag);
      return this.project(id);
    });
  }
  /** A fresh project identity; its repository must exist before insertProject records it. */
  static newProject(name:string):HubProject{const id=randomBytes(16).toString('hex');return {id,name,repository:'insight_'+id,createdAt:new Date().toISOString(),description:null,tags:[]};}
  insertProject(p:HubProject){
    const {changes}=this.db.prepare('INSERT INTO projects(id,name,repository,created_at) VALUES(?,?,?,?) ON CONFLICT(name) DO NOTHING').run(p.id,p.name,p.repository,p.createdAt);
    // Nothing inserted: another request created the name first.
    return Number(changes)===1?p:this.projectByName(p.name)!;
  }
  // Targets of a project: callers look the project up once (the routes through gate, admin through projectRef).
  targets(projectId:string){
    const tags=new Map<string,string[]>();
    for(const r of this.db.prepare('SELECT g.target_id,g.tag FROM target_tags g JOIN targets t ON t.id=g.target_id WHERE t.project_id=? ORDER BY g.tag').all(projectId))
      tags.set(String(r.target_id),[...tags.get(String(r.target_id))??[],String(r.tag)]);
    return this.db.prepare('SELECT * FROM targets WHERE project_id=? ORDER BY created_at,id').all(projectId).map(r=>target(r,tags.get(String(r.id))??[]));
  }
  target(projectId:string,id:string){const r=this.db.prepare('SELECT * FROM targets WHERE project_id=? AND id=?').get(projectId,id);
    if(!r)throw hubError('hub.not_found','Target '+id+' does not exist in project '+projectId+'.');
    return target(r,this.db.prepare('SELECT tag FROM target_tags WHERE target_id=? ORDER BY tag').all(id).map(t=>String(t.tag)));}
  /**
   * Sets or clears the version label and adds or removes tags in one transaction; identity, binary, Ghidra history and
   * Work references are untouched. A tag added or removed by another client stays as that client left it.
   */
  updateTarget(projectId:string,id:string,change:TargetChange):HubTarget{
    return this.transaction(()=>{
      this.target(projectId,id);
      if('versionLabel' in change)this.db.prepare('UPDATE targets SET version_label=? WHERE id=?').run(change.versionLabel??null,id);
      const add=this.db.prepare('INSERT OR IGNORE INTO target_tags(target_id,tag) VALUES(?,?)'),remove=this.db.prepare('DELETE FROM target_tags WHERE target_id=? AND tag=?');
      for(const tag of change.addTags??[])add.run(id,tag);
      for(const tag of change.removeTags??[])remove.run(id,tag);
      return this.target(projectId,id);
    });
  }
  /** State of a project, or undefined when no project has this id. */
  findProjectState(id:string):ProjectState|undefined{const r=this.db.prepare('SELECT state,moved_to FROM projects WHERE id=?').get(id);
    return r?{state:String(r.state) as ProjectState['state'],movedTo:r.moved_to===null?null:String(r.moved_to)}:undefined;}
  projectState(id:string):ProjectState{const state=this.findProjectState(id);
    if(!state)throw hubError('hub.not_found','Project '+id+' does not exist on this hub.');return state;}
  setProjectState(id:string,state:ProjectState['state'],movedTo:string|null=null){this.db.prepare('UPDATE projects SET state=?,moved_to=? WHERE id=?').run(state,movedTo,id);}
  /** Activates an imported project with its target ids in one transaction. */
  importProject(p:HubProject,targets:HubTarget[],objects:HubObject[]=[]){
    this.transaction(()=>{
      this.db.prepare('INSERT INTO projects(id,name,repository,created_at,description) VALUES(?,?,?,?,?)').run(p.id,p.name,p.repository,p.createdAt,p.description??null);
      for(const g of p.tags??[])this.db.prepare('INSERT INTO project_tags(project_id,tag) VALUES(?,?)').run(p.id,g);
      const insert=this.db.prepare('INSERT INTO targets(id,project_id,sha256,name,size,created_at,created_by,version_label) VALUES(?,?,?,?,?,?,?,?)');
      const tag=this.db.prepare('INSERT INTO target_tags(target_id,tag) VALUES(?,?)');
      // A bundle of an older hub has neither field.
      for(const t of targets){insert.run(t.id,p.id,t.sha256,t.name,t.size,t.createdAt,t.createdBy,t.versionLabel??null);for(const g of t.tags??[])tag.run(t.id,g);}
      this.importObjects(p.id,objects);
    });
  }
  removeTarget(projectId:string,id:string){return Number(this.db.prepare('DELETE FROM targets WHERE project_id=? AND id=?').run(projectId,id).changes)===1;}
  removeTargets(projectId:string){this.db.prepare('DELETE FROM targets WHERE project_id=?').run(projectId);}
  /** Content referenced by targets and by S3 objects; hub gc keeps it. */
  referencedBlobs(){return new Set(this.db.prepare('SELECT sha256 FROM targets UNION SELECT sha256 FROM s3_objects').all().map(r=>String(r.sha256)));}
  /** Puts an S3 object (#189): the key names content already in the blob store; a put replaces the key. */
  putObject(projectId:string,o:{key:string;sha256:string;size:number;modifiedBy:string}):HubObject{
    const modifiedAt=new Date().toISOString();
    this.db.prepare('INSERT INTO s3_objects(project_id,key,sha256,size,modified_at,modified_by) VALUES(?,?,?,?,?,?) ON CONFLICT(project_id,key) DO UPDATE SET sha256=excluded.sha256,size=excluded.size,modified_at=excluded.modified_at,modified_by=excluded.modified_by')
      .run(projectId,o.key,o.sha256,o.size,modifiedAt,o.modifiedBy);
    return {key:o.key,sha256:o.sha256,size:o.size,lastModified:modifiedAt,modifiedBy:o.modifiedBy};
  }
  object(projectId:string,key:string):HubObject|undefined{
    const r=this.db.prepare('SELECT * FROM s3_objects WHERE project_id=? AND key=?').get(projectId,key);return r?hubObject(r):undefined;
  }
  deleteObject(projectId:string,key:string){return Number(this.db.prepare('DELETE FROM s3_objects WHERE project_id=? AND key=?').run(projectId,key).changes)===1;}
  /** Keys after `after` that start with `prefix`, in key order; one more than `limit` tells there are more. */
  listObjects(projectId:string,prefix:string,after:string,limit:number):HubObject[]{
    return this.db.prepare('SELECT * FROM s3_objects WHERE project_id=? AND key>? AND substr(key,1,?)=? ORDER BY key LIMIT ?')
      .all(projectId,after,prefix.length,prefix,limit+1).map(hubObject);
  }
  objects(projectId:string){return this.db.prepare('SELECT * FROM s3_objects WHERE project_id=? ORDER BY key').all(projectId).map(hubObject);}
  removeObjects(projectId:string){this.db.prepare('DELETE FROM s3_objects WHERE project_id=?').run(projectId);}
  /** Deletes a project row with its S3 objects and targets; tags go with them (foreign keys). */
  removeProject(projectId:string){
    this.transaction(()=>{this.removeObjects(projectId);this.removeTargets(projectId);this.db.prepare('DELETE FROM projects WHERE id=?').run(projectId);});
  }
  importObjects(projectId:string,objects:HubObject[]){
    const insert=this.db.prepare('INSERT INTO s3_objects(project_id,key,sha256,size,modified_at,modified_by) VALUES(?,?,?,?,?,?)');
    for(const o of objects)insert.run(projectId,o.key,o.sha256,o.size,o.lastModified,o.modifiedBy);
  }
  transaction<T>(action:()=>T):T{
    this.db.exec('BEGIN IMMEDIATE');
    try{const result=action();this.db.exec('COMMIT');return result;}catch(error){this.db.exec('ROLLBACK');throw error;}
  }
  /** Idempotent by sha256 within the project; the id is derived from both, so it is stable across hubs. The project must exist (foreign key). */
  registerTarget(projectId:string,input:{sha256:string;name:string;size:number;createdBy:string}):{target:HubTarget;created:boolean;alsoIn:string[]}{
    const t:HubTarget={id:targetId(projectId,input.sha256),projectId,sha256:input.sha256,name:input.name,size:input.size,createdAt:new Date().toISOString(),createdBy:input.createdBy,versionLabel:null,tags:[]};
    const {changes}=this.db.prepare('INSERT INTO targets(id,project_id,sha256,name,size,created_at,created_by) VALUES(?,?,?,?,?,?,?) ON CONFLICT DO NOTHING')
      .run(t.id,projectId,t.sha256,t.name,t.size,t.createdAt,t.createdBy);
    // Nothing inserted: the target exists (a repeat, or a concurrent registration). Other projects holding the same
    // binary are named (#191): its Ghidra analysis there is separate.
    const alsoIn=this.db.prepare('SELECT p.name FROM targets t JOIN projects p ON p.id=t.project_id WHERE t.sha256=? AND t.project_id<>? ORDER BY p.name').all(t.sha256,projectId).map(r=>String(r.name));
    return Number(changes)===1?{target:t,created:true,alsoIn}:{target:this.target(projectId,t.id),created:false,alsoIn};
  }
}

export class BlobStore {
  constructor(readonly dataRoot:string){}
  path(sha256:string){return hubPaths(this.dataRoot).blob(sha256);}
  async size(sha256:string):Promise<number|undefined>{
    try{const s=await stat(this.path(sha256));return s.isFile()?s.size:undefined;}
    catch(error){if((error as NodeJS.ErrnoException).code==='ENOENT')return;throw error;}
  }
  /** Streams into a temporary file, then renames it into place. A present blob stays untouched. */
  async put(sha256:string,body:Readable):Promise<{sha256:string;size:number}>{
    const existing=await this.size(sha256);
    if(existing!==undefined){body.resume();await new Promise(r=>{body.once('end',r);body.once('error',r);body.once('close',r);});return {sha256,size:existing};}
    const temporary=join(hubPaths(this.dataRoot).blobs,'.incoming',randomUUID());
    await mkdir(dirname(temporary),{recursive:true});
    let size=0;
    try{
      body.on('data',(chunk:Buffer)=>{size+=chunk.length;});
      await pipeline(body,createWriteStream(temporary,{flags:'wx'}));
      await mkdir(dirname(this.path(sha256)),{recursive:true});
      try{await rename(temporary,this.path(sha256));}catch(error){if(await this.size(sha256)===undefined)throw error;}
      return {sha256,size};
    }finally{await rm(temporary,{force:true});}
  }
  /** Streams a body of unknown content into the store, naming it by the sha256 of what arrived. */
  async putStream(body:Readable):Promise<{sha256:string;size:number}>{
    const temporary=join(hubPaths(this.dataRoot).blobs,'.incoming',randomUUID());
    await mkdir(dirname(temporary),{recursive:true});
    const hash=createHash('sha256');let size=0;
    try{
      body.on('data',(chunk:Buffer)=>{size+=chunk.length;hash.update(chunk);});
      await pipeline(body,createWriteStream(temporary,{flags:'wx'}));
      const sha256=hash.digest('hex');
      if(await this.size(sha256)===undefined){
        await mkdir(dirname(this.path(sha256)),{recursive:true});
        try{await rename(temporary,this.path(sha256));}catch(error){if(await this.size(sha256)===undefined)throw error;}
      }
      return {sha256,size};
    }finally{await rm(temporary,{force:true});}
  }
  read(sha256:string){return createReadStream(this.path(sha256));}
  /** Stored binaries (not uploads in progress). */
  async list():Promise<{sha256:string;size:number;modified:number}[]>{
    const root=hubPaths(this.dataRoot).blobs,blobs=[];
    let prefixes:string[];try{prefixes=await readdir(root);}catch(error){if((error as NodeJS.ErrnoException).code==='ENOENT')return [];throw error;}
    for(const prefix of prefixes.filter(p=>/^[a-f0-9]{2}$/.test(p)))
      for(const name of await readdir(join(root,prefix)))if(isSha256(name)&&name.startsWith(prefix)){
        const s=await stat(join(root,prefix,name));if(s.isFile())blobs.push({sha256:name,size:s.size,modified:s.mtimeMs});
      }
    return blobs;
  }
  async remove(sha256:string){await rm(this.path(sha256),{force:true});}
}
