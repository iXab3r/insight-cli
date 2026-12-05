import { DatabaseSync } from 'node:sqlite';
import { chmodSync, mkdirSync, realpathSync } from 'node:fs';
import { basename, join } from 'node:path';
import { randomUUID } from 'node:crypto';
import { Artifacts, type Artifact } from './artifacts.js';
import { digest, fail, id, stable, text } from './model.js';

export interface ResearchTarget {
  id: string; name: string; binarySha256: string; size: number; input: Artifact; createdAt: string;
}
export interface ResearchSession { id: string; createdAt: string }
export interface Scope { session: string; target: string }
export type RequestState = 'accepted' | 'running' | 'applied' | 'failed' | 'unknown';
export interface AdministrationRequest {id:string;operation:string;intent:unknown;state:RequestState;callerId?:string;result?:unknown;createdAt:string;updatedAt:string}
const now = () => new Date().toISOString();
function bounded(value: unknown): string {
  const result = stable(value);
  if (typeof result !== 'string' || Buffer.byteLength(result) > 1024 * 1024)
    fail('limit', 'Durable request exceeds 1 MiB.');
  return result;
}
function page(limit: number, offset: number) {
  if (!Number.isSafeInteger(limit) || limit < 1 || limit > 100 || !Number.isSafeInteger(offset) || offset < 0)
    fail('invalid', 'Pagination requires a limit of 1–100 and a nonnegative offset.');
}

/**
 * The local tool workspace: immutable inputs (targets) and idempotent administration requests of the non-Ghidra
 * tools. Tables of the earlier journal-era Ghidra facade may remain in older files; they are no longer read.
 */
export class Workspace {
  readonly directory: string;
  readonly artifacts: Artifacts;
  private readonly db: DatabaseSync;
  private namespace!: string;
  constructor(directory: string, readonly profile: string) {
    text(profile);
    mkdirSync(directory, {recursive: true, mode: 0o700});
    this.directory = realpathSync.native(directory);
    this.artifacts = new Artifacts(this.directory);
    const path = join(this.directory, 'workspace.sqlite');
    this.db = new DatabaseSync(path);
    chmodSync(path, 0o600);
    try {
      if (Number(this.db.prepare('PRAGMA user_version').get()?.user_version) > 5)
        fail('binding', 'Workspace schema is newer than this build; preserve it and use the matching build.');
      this.db.exec(`PRAGMA busy_timeout=5000; PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA foreign_keys=ON;
        CREATE TABLE IF NOT EXISTS metadata(key TEXT PRIMARY KEY, value TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS artifacts(id TEXT PRIMARY KEY, data TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS targets(id TEXT PRIMARY KEY, sha TEXT NOT NULL UNIQUE, data TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS sessions(id TEXT PRIMARY KEY, data TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS administration_requests(id TEXT PRIMARY KEY,caller_id TEXT UNIQUE,hash TEXT NOT NULL,state TEXT NOT NULL,data TEXT NOT NULL);
        PRAGMA user_version=5;`);
      this.transaction(() => {
        const binding = this.db.prepare('SELECT value FROM metadata WHERE key=?').get('profile');
        if (binding && binding.value !== profile) fail('binding', 'Workspace belongs to a different profile; restore its original profile.');
        if (!binding) {
          this.db.prepare('INSERT INTO metadata VALUES(?,?)').run('profile', profile);
          this.db.prepare('INSERT INTO metadata VALUES(?,?)').run('namespace', randomUUID());
        }
        this.namespace = String(this.db.prepare('SELECT value FROM metadata WHERE key=?').get('namespace')!.value);
      });
    } catch (error) { this.db.close(); throw error; }
  }
  close() { this.db.close(); }
  private transaction<T>(action: () => T): T {
    this.db.exec('BEGIN IMMEDIATE');
    try { const result = action(); this.db.exec('COMMIT'); return result; }
    catch (error) { this.db.exec('ROLLBACK'); throw error; }
  }
  async importTarget(path: string): Promise<ResearchTarget> {
    const name = text(basename(path), 512);
    const input = await this.artifacts.capture(path, 'input');
    return this.transaction(() => {
      this.db.prepare('INSERT OR IGNORE INTO artifacts VALUES(?,?)').run(input.id, stable(input));
      const row = this.db.prepare('SELECT id FROM targets WHERE sha=?').get(input.sha256);
      if (row) return this.target(String(row.id));
      const target: ResearchTarget = {
        id: 't_' + digest([this.namespace, input.sha256]).slice(0, 32), name,
        binarySha256: input.sha256, size: input.size, input, createdAt: now(),
      };
      this.db.prepare('INSERT INTO targets VALUES(?,?,?)').run(target.id, input.sha256, stable(target));
      return target;
    });
  }
  target(target: string): ResearchTarget {
    const row = this.db.prepare('SELECT data FROM targets WHERE id=?').get(id(target));
    if (!row) fail('notFound', 'Target was not found in the selected profile.');
    return JSON.parse(String(row.data));
  }
  targets(limit = 100, offset = 0): ResearchTarget[] {
    page(limit, offset);
    return this.db.prepare('SELECT data FROM targets ORDER BY rowid LIMIT ? OFFSET ?').all(limit, offset).map(row => JSON.parse(String(row.data)));
  }
  session(session: string): ResearchSession {
    const row = this.db.prepare('SELECT data FROM sessions WHERE id=?').get(id(session));
    if (!row) fail('notFound', 'Session was not found in the selected profile.');
    return JSON.parse(String(row.data));
  }
  reserveAdministration(operation:string,parameters:unknown,callerId?:string):{request:AdministrationRequest;replay:boolean} {
    const intent={operation:text(operation,128),parameters},hash=digest(intent);bounded(intent);
    return this.transaction(()=>{
      if(callerId!==undefined) {
        id(callerId);
        const row=this.db.prepare('SELECT id,hash FROM administration_requests WHERE caller_id=?').get(callerId);
        if(row){if(row.hash!==hash)fail('idempotency','Request ID was already used with different effective input.');return {request:this.administration(String(row.id)),replay:true};}
      }
      const request:AdministrationRequest={id:'a_'+randomUUID(),operation,intent,state:'accepted',...(callerId?{callerId}:{}),createdAt:now(),updatedAt:now()};
      this.db.prepare('INSERT INTO administration_requests VALUES(?,?,?,?,?)').run(request.id,callerId??null,hash,request.state,bounded(request));
      return {request,replay:false};
    });
  }
  administrationByCaller(callerId:string):AdministrationRequest|undefined {const row=this.db.prepare('SELECT id FROM administration_requests WHERE caller_id=?').get(id(callerId));return row?this.administration(String(row.id)):undefined;}
  administration(request:string):AdministrationRequest {
    const row=this.db.prepare('SELECT data FROM administration_requests WHERE id=?').get(id(request));
    if(!row)fail('notFound','Administration request was not found in this profile.');return JSON.parse(String(row.data));
  }
  administrationState(request:string,state:Exclude<RequestState,'accepted'>,result?:unknown) {
    return this.transaction(()=>{
      const previous=this.administration(request);
      if(previous.state==='applied'||previous.state==='failed'){
        if(previous.state!==state||stable(previous.result)!==stable(result))fail('idempotency','A completed administration outcome is immutable.');return previous;}
      if(state==='running'&&previous.state!=='accepted')fail('blocked','Administration operation already started; do not replay it.');
      const next={...previous,state,...(result===undefined?{}:{result}),updatedAt:now()};
      this.db.prepare('UPDATE administration_requests SET state=?,data=? WHERE id=?').run(state,bounded(next),request);return next;
    });
  }
}
