import { DatabaseSync } from 'node:sqlite';
import {auditEvent,bindAudit,auditHash} from './activity-audit.js';
import { chmodSync, mkdirSync, readFileSync, readdirSync, realpathSync } from 'node:fs';
import { basename, join } from 'node:path';
import { randomUUID } from 'node:crypto';
import { Artifacts, type Artifact } from './artifacts.js';
import { digest, fail, id, stable, text, version, object } from './model.js';

export interface ResearchTarget {
  id: string; name: string; binarySha256: string; size: number; input: Artifact; createdAt: string;
}
export interface ResearchSession { id: string; createdAt: string }
export interface GhidraLoadSettings {
  autoAnalyze: boolean; language?: string; compilerSpec?: string; imageBase?: string;loader?:string;loaderOptions?:Record<string,string|number|boolean>;
}
export interface GhidraModel {
  target: string; settings: GhidraLoadSettings; state: 'opening' | 'ready' | 'unknown';
  sharedRevision?: number; sharedSnapshot?: Artifact;
}
export interface Scope { session: string; target: string }
export interface ScalarChange {
  address: string; field: 'function.name' | 'comment.eol' | 'comment.pre' | 'comment.post' | 'comment.plate' | 'comment.repeatable';
  original: string | null; local: string | null;
  /** The field ceased to exist in a retained complex program result. Never a scalar setter. */
  removed?:true;
  dependency?:string;
  conflict?: {shared: string | null};
}
export interface SyncPolicy {publish:'manual'|'after-edit'|'after-save';refresh:'manual'|'before-edit'}
export interface NativeCheckout {
  schema:1;context:string;root:string;fileId:string;checkoutId:number;baseVersion:number;
  origin:string;repository:string;path:string;runtimeFingerprint:string;
  state:'active'|'verified'|'dropped';
  conflict?:{request:string;message:string};
  /** Saved buffers proved to hold no private work although Ghidra rewrote them on open; the release accepts only these. */
  opened?:string;
}
export interface GhidraContext extends Scope {
  /** Internal storage key, never a caller's backend selector. */
  id: string; tool: 'ghidra'; state: 'opening' | 'ready' | 'stopped' | 'needs_recovery'; generation: number;
  baseRevision?: number; baseSnapshot?: Artifact; workingSnapshot?: Artifact;
  viewEpoch?:number;
  scalars: ScalarChange[]; complexChanges: string[];
  debugger?:DebuggerState;
  syncPolicy?:SyncPolicy;
  nativeCheckout?:NativeCheckout;
}
export interface SavedTrace {id:string;name:string;snapshot:Artifact;snap:string;modules:number;threads:number;connected:boolean;thread?:string}
export interface DebuggerState {traces:SavedTrace[];active?:string;connected:boolean}
export type RequestState = 'accepted' | 'running' | 'applied' | 'failed' | 'unknown';
export interface AdministrationRequest {id:string;operation:string;intent:unknown;state:RequestState;callerId?:string;result?:unknown;createdAt:string;updatedAt:string}
export interface ResearchRequest {
  id: string; callerId?: string; operation: string; intent: unknown; context: string;
  state: RequestState; result?: unknown; execution?:unknown; createdAt: string; updatedAt: string;
  /** Its owner explicitly gave up this detached intent; it no longer owns evidence. */
  dropped?: true;
}
export interface Publication extends Scope {
  id:string;request:string;state:'preparing'|'commit_intent'|'unknown'|'verified'|'conflict';
  expectedRevision:number;snapshot:Artifact;generation:number;scalars:ScalarChange[];complex:boolean;
  complexChanges?:string[];
  publishedRevision?:number;detail?:unknown;
}
export interface OpenReservation {
  context: GhidraContext; request: ResearchRequest; replay: boolean;
}
type ContextPatch = Partial<Pick<GhidraContext,
  'state' | 'baseRevision' | 'baseSnapshot' | 'workingSnapshot' | 'viewEpoch' | 'scalars' | 'complexChanges' | 'debugger' | 'syncPolicy' | 'nativeCheckout'>>;
const now = () => new Date().toISOString();
function loadSettings(value: GhidraLoadSettings): GhidraLoadSettings {
  if (typeof value.autoAnalyze !== 'boolean' || Object.keys(value).some(key =>
      !['autoAnalyze', 'language', 'compilerSpec', 'imageBase','loader','loaderOptions'].includes(key)))
    fail('invalid', 'Ghidra load settings are malformed.');
  const result: GhidraLoadSettings = {autoAnalyze: value.autoAnalyze};
  if (value.language !== undefined) result.language = text(value.language, 128);
  if (value.compilerSpec !== undefined) result.compilerSpec = text(value.compilerSpec, 128);
  if(value.loader!==undefined)result.loader=text(value.loader,512);
  if(value.loaderOptions!==undefined){
    if(!value.loader||!value.loaderOptions||Array.isArray(value.loaderOptions)||typeof value.loaderOptions!=='object'||Object.keys(value.loaderOptions).length>64)fail('invalid','Loader options require an explicit loader and at most 64 named primitive values.');
    const options:Record<string,string|number|boolean>={};for(const [key,item]of Object.entries(value.loaderOptions)){
      text(key,512);if(!['string','number','boolean'].includes(typeof item)||typeof item==='number'&&!Number.isSafeInteger(item))fail('invalid','Loader options require exact primitive values.');
      if(typeof item==='string'&&(item.length>4096||/[\u0000-\u0008\u000b\u000c\u000e-\u001f]/.test(item)))fail('invalid','Loader option text exceeds its bound.');options[key]=item;
    }result.loaderOptions=options;
  }
  if (value.imageBase !== undefined) {
    const address = text(value.imageBase, 128).toLowerCase().replace(/^0x/, '');
    if (!/^[a-f0-9]+$/.test(address)) fail('invalid', 'Image base must be hexadecimal.');
    result.imageBase = address.replace(/^0+(?=.)/, '');
  }
  return result;
}
function bounded(value: unknown): string {
  const result = stable(value);
  if (typeof result !== 'string' || Buffer.byteLength(result) > 1024 * 1024)
    fail('limit', 'Durable request or context exceeds 1 MiB.');
  return result;
}
function page(limit: number, offset: number) {
  if (!Number.isSafeInteger(limit) || limit < 1 || limit > 100 || !Number.isSafeInteger(offset) || offset < 0)
    fail('invalid', 'Pagination requires a limit of 1–100 and a nonnegative offset.');
}

/** Profile root state, deliberately separate from the earlier coordinator.sqlite journals. */
export const missingDiscardOperation='ghidra.changes.discard-missing';
export const legacyDiscardOperation='ghidra.changes.discard-legacy';
export class Workspace {
  readonly directory: string;
  readonly artifacts: Artifacts;
  private readonly db: DatabaseSync;
  private namespace!: string;
  private auditPending:(()=>void)[]|undefined;
  private auditRequest(request:{id:string;state:RequestState;context?:string;callerId?:string}){
    const data={request:request.id,state:request.state,...(request.callerId?{callerHash:auditHash(request.callerId)}:{}),...(request.context?{context:request.context}:{}),...(['unknown','failed'].includes(request.state)?{outcome:'failure'}:request.state==='applied'?{outcome:'success'}:{})};
    const emit=()=>{bindAudit(data);if(request.context)try{bindAudit(this.contextById(request.context));}catch{}auditEvent('request.state',data);};
    if(this.auditPending)this.auditPending.push(emit);else emit();
  }
  constructor(directory: string, readonly profile: string) {
    text(profile);
    mkdirSync(directory, {recursive: true, mode: 0o700});
    this.directory = realpathSync.native(directory);
    this.artifacts = new Artifacts(this.directory);
    const path = join(this.directory, 'workspace.sqlite');
    this.db = new DatabaseSync(path);
    chmodSync(path, 0o600);
    try {
      if(this.db.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name='metadata'").get()){
        const binding=this.db.prepare('SELECT value FROM metadata WHERE key=?').get('profile');
        if(binding&&binding.value!==profile)fail('binding','Workspace belongs to a different profile; restore its original profile.');
      }
      if (Number(this.db.prepare('PRAGMA user_version').get()?.user_version) > 5)
        fail('binding', 'Workspace schema is newer than this build; preserve it and use the matching build.');
      this.db.exec(`PRAGMA busy_timeout=5000; PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA foreign_keys=ON;
        CREATE TABLE IF NOT EXISTS metadata(key TEXT PRIMARY KEY, value TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS artifacts(id TEXT PRIMARY KEY, data TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS targets(id TEXT PRIMARY KEY, sha TEXT NOT NULL UNIQUE, data TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS sessions(id TEXT PRIMARY KEY, data TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS ghidra_models(target TEXT PRIMARY KEY REFERENCES targets(id), data TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS contexts(id TEXT PRIMARY KEY, session TEXT NOT NULL REFERENCES sessions(id),
          target TEXT NOT NULL REFERENCES ghidra_models(target), generation INTEGER NOT NULL, data TEXT NOT NULL,
          UNIQUE(session,target));
        CREATE TABLE IF NOT EXISTS requests(id TEXT PRIMARY KEY, caller_id TEXT UNIQUE, hash TEXT NOT NULL,
          context TEXT NOT NULL REFERENCES contexts(id), state TEXT NOT NULL, data TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS publications(id TEXT PRIMARY KEY, target TEXT NOT NULL REFERENCES ghidra_models(target), state TEXT NOT NULL, data TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS administration_requests(id TEXT PRIMARY KEY,caller_id TEXT UNIQUE,hash TEXT NOT NULL,state TEXT NOT NULL,data TEXT NOT NULL);
        CREATE UNIQUE INDEX IF NOT EXISTS active_publication ON publications(target) WHERE state IN ('preparing','commit_intent','unknown');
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
    const previous=this.auditPending,events:(()=>void)[]=[];this.auditPending=events;
    try {const result=action();this.db.exec('COMMIT');this.auditPending=previous;for(const emit of events)emit();return result;}
    catch(error){this.auditPending=previous;this.db.exec('ROLLBACK');throw error;}
  }
  private rememberArtifact(artifact: Artifact) {
    this.artifacts.path(artifact);
    const row = this.db.prepare('SELECT data FROM artifacts WHERE id=?').get(artifact.id);
    if (row && row.data !== stable(artifact)) fail('artifact', 'Artifact identity has inconsistent metadata.');
    this.db.prepare('INSERT OR IGNORE INTO artifacts VALUES(?,?)').run(artifact.id, stable(artifact));
  }
  private knownSnapshot(artifact: Artifact) {
    this.artifacts.path(artifact);
    if (!['snapshot','native'].includes(artifact.kind) || this.db.prepare('SELECT data FROM artifacts WHERE id=?').get(artifact.id)?.data !== stable(artifact))
      fail('artifact', 'Context requires a captured immutable snapshot.');
  }
  async captureSnapshot(path: string): Promise<Artifact> {
    const artifact = await this.artifacts.capture(path, 'snapshot');
    this.rememberArtifact(artifact); return artifact;
  }
  async captureNative(path:string):Promise<Artifact>{const artifact=await this.artifacts.capture(path,'native');this.rememberArtifact(artifact);return artifact;}
  async importTarget(path: string): Promise<ResearchTarget> {
    const name = text(basename(path), 512);
    const input = await this.artifacts.capture(path, 'input');
    return this.transaction(() => {
      this.rememberArtifact(input);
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
  sessions(limit = 100, offset = 0): ResearchSession[] {
    page(limit, offset);
    return this.db.prepare('SELECT data FROM sessions ORDER BY rowid LIMIT ? OFFSET ?').all(limit, offset).map(row => JSON.parse(String(row.data)));
  }
  model(target: string): GhidraModel {
    this.target(target);
    const row = this.db.prepare('SELECT data FROM ghidra_models WHERE target=?').get(target);
    if (!row) fail('notFound', 'Target has no Ghidra model.');
    return JSON.parse(String(row.data));
  }
  context(scope: Scope): GhidraContext {
    this.session(scope.session); this.target(scope.target);
    const row = this.db.prepare('SELECT data FROM contexts WHERE session=? AND target=?').get(scope.session, scope.target);
    if (!row) fail('notFound', 'No Ghidra context exists for this session and target; open it first.');
    return JSON.parse(String(row.data));
  }
  contextById(context:string):GhidraContext {
    const row=this.db.prepare('SELECT data FROM contexts WHERE id=?').get(id(context));
    if(!row)fail('notFound','Tool context was not found.');return JSON.parse(String(row.data));
  }
  contexts(session: string, limit = 100, offset = 0): GhidraContext[] {
    this.session(session); page(limit, offset);
    return this.db.prepare('SELECT data FROM contexts WHERE session=? ORDER BY rowid LIMIT ? OFFSET ?').all(session, limit, offset).map(row => JSON.parse(String(row.data)));
  }
  private existingRequest(callerId: string | undefined, intentHash: string): ResearchRequest | undefined {
    if (callerId === undefined) return;
    // A previous build may have reserved a blocked retry under this generated ID.
    // The recorded identity still selects its original intent, not that newer caller ID.
    const recorded = this.db.prepare('SELECT id,hash FROM requests WHERE id=?').get(id(callerId));
    if(!recorded&&this.db.prepare('SELECT id FROM administration_requests WHERE caller_id=?').get(id(callerId)))
      fail('idempotency','Request ID already identifies a profile administration operation.');
    const row = recorded??this.db.prepare('SELECT id,hash FROM requests WHERE caller_id=?').get(id(callerId));
    if (!row) return;
    if (row.hash !== intentHash) fail('idempotency', 'Request ID was already used with different effective input.');
    return this.request(String(row.id));
  }
  private insertRequest(context: string, operation: string, intent: unknown, callerId: string | undefined, hash: string): ResearchRequest {
    const request: ResearchRequest = {id: 'q_' + randomUUID(), operation: text(operation, 128), intent,
      context, state: 'accepted', ...(callerId === undefined ? {} : {callerId: id(callerId)}), createdAt: now(), updatedAt: now()};
    this.db.prepare('INSERT INTO requests VALUES(?,?,?,?,?,?)').run(request.id, callerId ?? null, hash, context, request.state, bounded(request));
    this.auditRequest(request);
    return request;
  }
  reserveOpen(target: string, session: string | 'new', settings: GhidraLoadSettings, callerId?: string, mode?: 'headless'|'gui'): OpenReservation {
    this.target(target); const normalized = loadSettings(settings);
    if (session !== 'new') this.session(session);
    if(mode!==undefined&&!['headless','gui'].includes(mode))fail('invalid','Requested tool mode is invalid.');
    const intent = {operation: 'ghidra.open', target, session, settings: normalized, ...(mode?{mode}:{})};
    const hash = digest(intent);
    return this.transaction(() => {
      const previous = this.existingRequest(callerId, hash);
      if (previous) {
        const row = this.db.prepare('SELECT data FROM contexts WHERE id=?').get(previous.context)!;
        return {context: JSON.parse(String(row.data)), request: previous, replay: true};
      }
      const row = this.db.prepare('SELECT data FROM ghidra_models WHERE target=?').get(target);
      if (row) {
        if (stable((JSON.parse(String(row.data)) as GhidraModel).settings) !== stable(normalized))
          fail('binding', 'Target already uses different Ghidra load settings.');
      } else {
        const model: GhidraModel = {target, settings: normalized, state: 'opening'};
        this.db.prepare('INSERT INTO ghidra_models VALUES(?,?)').run(target, stable(model));
      }
      if (session === 'new') {
        const selected: ResearchSession = {id: 's_' + randomUUID(), createdAt: now()};
        this.db.prepare('INSERT INTO sessions VALUES(?,?)').run(selected.id, stable(selected));
        session = selected.id;
      }
      const existing = this.db.prepare('SELECT data FROM contexts WHERE session=? AND target=?').get(session, target);
      const context: GhidraContext = existing ? JSON.parse(String(existing.data)) : {
        id: 'c_' + randomUUID(), session, target, tool: 'ghidra', state: 'opening', generation: 0, scalars: [], complexChanges: [],
      };
      if (!existing) this.db.prepare('INSERT INTO contexts VALUES(?,?,?,?,?)').run(context.id, session, target, 0, stable(context));
      return {context, request: this.insertRequest(context.id, 'ghidra.open', intent, callerId, hash), replay: false};
    });
  }
  reserveRequest(scope: Scope, operation: string, parameters: unknown, callerId?: string): {request: ResearchRequest; replay: boolean} {
    const context = this.context(scope);
    const intent = {operation: text(operation, 128), session: scope.session, target: scope.target, parameters};
    bounded(intent); const hash = digest(intent);
    return this.transaction(() => {
      const previous = this.existingRequest(callerId, hash);
      return previous ? {request: previous, replay: true} : {request: this.insertRequest(context.id, operation, intent, callerId, hash), replay: false};
    });
  }
  scopedRequest(scope:Scope,identity:string):ResearchRequest|undefined {
    const row=this.db.prepare('SELECT data FROM requests WHERE context=? AND (id=? OR caller_id=?)').get(this.context(scope).id,id(identity),id(identity));
    return row?JSON.parse(String(row.data)):undefined;
  }
  allContexts():GhidraContext[] {return this.db.prepare('SELECT data FROM contexts ORDER BY rowid').all().map(row=>JSON.parse(String(row.data)));}
  allArtifacts():Artifact[] {return this.db.prepare('SELECT data FROM artifacts ORDER BY rowid').all().map(row=>JSON.parse(String(row.data)));}
  legacyDiscarded(context:GhidraContext):boolean {
    return this.db.prepare("SELECT data FROM requests WHERE context=? AND state='applied'").all(context.id).some(row=>JSON.parse(String(row.data)).operation===legacyDiscardOperation);
  }
  /** Every started or reserved intent of a context, without the display bound of unresolved(). */
  unfinished(scope:Scope):ResearchRequest[] {
    return this.db.prepare("SELECT data FROM requests WHERE context=? AND state IN ('accepted','running','unknown') ORDER BY rowid").all(this.context(scope).id).map(row=>JSON.parse(String(row.data)));
  }
  /**
   * Explicitly gives up one detached context. Every intent it had so far becomes terminal, so none can run later on
   * a native checkout, and exactly those non-applied rows stop owning evidence. Their own outcomes stay readable.
   */
  discardLegacy(scope:Scope,request:string,generation:number,result:Record<string,unknown>) {
    return this.giveUp(scope,request,generation,result,legacyDiscardOperation);
  }
  /** The same for a native checkout whose project is gone and whose server checkout was ended. */
  discardMissing(scope:Scope,request:string,generation:number,result:Record<string,unknown>) {
    return this.giveUp(scope,request,generation,result,missingDiscardOperation);
  }
  private giveUp(scope:Scope,request:string,generation:number,result:Record<string,unknown>,operation:string) {
    return this.transaction(()=>{
      const context=this.context(scope),intent=this.request(request),model=this.model(scope.target);
      const checkout=context.nativeCheckout,missing=operation===missingDiscardOperation;
      if(context.generation!==generation||missing!==Boolean(checkout)||checkout?.state==='dropped'||this.activePublication(scope.target)||context.debugger?.connected||model.state!=='ready'||
        intent.context!==context.id||intent.operation!==operation||intent.state!=='running')fail('blocked','Only an unchanged, stopped context can be discarded.');
      for(const pending of this.unfinished(scope))if(pending.id!==request)this.writeRequest(pending.id,'failed',{...scope,state:'discarded',reason:missing?'explicit_missing_discard':'explicit_legacy_discard'});
      for(const row of this.db.prepare("SELECT id,data FROM requests WHERE context=? AND state='failed'").all(context.id))
        this.db.prepare('UPDATE requests SET data=? WHERE id=?').run(bounded({...JSON.parse(String(row.data)),dropped:true}),String(row.id));
      this.writeContext(scope,generation,{state:'stopped',workingSnapshot:undefined,baseSnapshot:undefined,baseRevision:undefined,
        // Saved traces of a native context live outside its project.
        ...(missing?{}:{debugger:undefined}),
        scalars:[],complexChanges:[],viewEpoch:(context.viewEpoch??0)+1,
        ...(checkout?{nativeCheckout:(({conflict,...rest})=>({...rest,state:'dropped' as const}))(checkout)}:{})});
      return this.writeRequest(request,'applied',result).result;
    });
  }
  /** An abandoned or otherwise unknown terminal effect keeps all of its native evidence. */
  uncertainOutcome(scope:Scope):boolean {
    return this.db.prepare("SELECT data FROM requests WHERE context=? AND state='failed'").all(this.context(scope).id).map(row=>JSON.parse(String(row.data)) as ResearchRequest)
      .some(row=>!row.dropped&&(row.result as {outcome?:unknown}|undefined)?.outcome==='unknown');
  }
  /** Receipt-only comparison; native state is verified separately before any release. */
  unchangedNative(context:GhidraContext):boolean {
    if(context.nativeCheckout?.state==='verified')return true;
    if(context.workingSnapshot?.kind!=='native'||context.baseSnapshot?.kind!=='native')return false;
    try{
      const [local,base]=[context.workingSnapshot,context.baseSnapshot].map(value=>JSON.parse(readFileSync(this.artifacts.path(value),'utf8')));
      return this.unchangedBuffers(context.target,base,local.fingerprint);
    }catch{return false;}
  }
  /**
   * Saved buffers hold no private work when they equal the shared base, or equal what Ghidra itself wrote when a
   * worker opened a pristine checkout of that base. Equal bytes are the proof; what Ghidra rewrote is irrelevant.
   */
  unchangedBuffers(target:string,base:Record<string,unknown>,fingerprint:unknown):boolean {
    if(typeof fingerprint!=='string'||!/^[a-f0-9]{64}$/.test(fingerprint)||base.source!=='server'||typeof base.fingerprint!=='string')return false;
    return fingerprint===base.fingerprint||this.openedReferences(target,base).has(fingerprint);
  }
  /** Saved buffers of pristine checkouts of one shared version, as each was left by its worker's own open. */
  openedReferences(target:string,base:Record<string,unknown>):Set<string> {
    const revision=Number(base.version);
    const found=new Set<string>(),root=join(this.directory,'ghidra-native','shared-views',id(target),'opened');let names:string[];
    try{names=readdirSync(root);}catch{return found;}
    for(const name of names){
      const match=/^v(\d+)-([a-f0-9]{64})\.json$/.exec(name);if(!match||Number(match[1])!==revision)continue;
      try{
        const row=JSON.parse(readFileSync(join(root,name),'utf8'));
        // Earlier receipts inferred pristine state from control metadata alone; they cannot authorize deletion.
        if(row.schema===2&&row.preOpen?.fingerprint===base.fingerprint&&row.preOpen.fileId===base.fileId&&row.preOpen.baseVersion===revision&&
          Number.isSafeInteger(row.preOpen.checkoutId)&&row.preOpen.checkoutId>=0&&row.target===target&&row.version===revision&&row.fileId===base.fileId&&row.base===base.fingerprint&&row.origin===base.origin&&row.repository===base.repository&&row.opened===match[2])found.add(match[2]!);
      }catch{}
    }
    return found;
  }
  /** Another context's unresolved operation may still need this checkout's private view. */
  checkoutReferenced(context:GhidraContext,root=context.nativeCheckout?.root):boolean {
    const seen=new Set<string>();if(!root)return false;
    for(const row of this.db.prepare("SELECT data FROM requests WHERE context<>? AND state IN ('running','unknown','failed')").all(context.id)){
      const request=JSON.parse(String(row.data)) as ResearchRequest;
      if(request.dropped||request.state==='failed'&&(request.result as {outcome?:unknown}|undefined)?.outcome!=='unknown')continue;
      for(const match of String(row.data).matchAll(/native:([a-f0-9]{64})/g))seen.add(match[1]!);
    }
    for(const sha of seen)try{
      const value=JSON.parse(readFileSync(join(this.directory,'artifacts',sha+'.json'),'utf8'));
      if(value.source==='checkout'){
        const referenced=value.checkout?.root;
        if(typeof referenced!=='string'||referenced===root||realpathSync(referenced)===realpathSync(root))return true;
      }
    }catch{return true;}
    return false;
  }
  /** Applied requests keep their results; their superseded before-images are not recovery inputs. */
  artifactRoots():Set<string> {
    const roots=new Set<string>(),scan=(value:string)=>{for(const match of value.matchAll(/(?:input|snapshot|native):[a-f0-9]{64}/g))roots.add(match[0]);};
    for(const table of ['targets','sessions','ghidra_models','contexts','administration_requests'])
      for(const row of this.db.prepare('SELECT data FROM '+table).all())scan(String(row.data));
    for(const row of this.db.prepare("SELECT data FROM publications WHERE state<>'verified'").all())scan(String(row.data));
    for(const row of this.db.prepare('SELECT state,data FROM requests').all()) {
      const request=JSON.parse(String(row.data)) as ResearchRequest;
      if(!request.dropped)scan(row.state==='applied'?stable(request.result??null):String(row.data));
    }
    return roots;
  }
  forgetArtifact(artifact:string) {this.db.prepare('DELETE FROM artifacts WHERE id=?').run(artifact);}
  /** A detached context proved equal to a server version continues from a lazy native checkout. */
  resetMigratedContext(scope:Scope) {
    const context=this.context(scope);
    if(context.nativeCheckout||context.scalars.length||context.complexChanges.length||context.debugger?.traces.length||context.debugger?.connected||this.unresolved(scope).length||this.uncertainOutcome(scope))
      fail('blocked','Only an unchanged detached context can be reset by migration.');
    this.writeContext(scope,context.generation,{state:'stopped',workingSnapshot:undefined,baseSnapshot:undefined,baseRevision:undefined,viewEpoch:(context.viewEpoch??0)+1});
  }
  recoverMigrationOpen(scope:Scope):number {
    return this.transaction(()=>{
      const context=this.context(scope),unresolved=this.unresolved(scope);
      if(context.nativeCheckout||context.workingSnapshot||context.scalars.length||context.complexChanges.length||context.debugger?.traces.length||unresolved.some(q=>q.operation!=='ghidra.open'))fail('blocked','Only a proven no-work open can be recovered by migration.');
      for(const request of unresolved)this.writeRequest(request.id,'failed',{...scope,state:'not_opened',reason:'explicit_native_migration_completed',previousResult:request.result??null});
      if(unresolved.length)this.writeContext(scope,context.generation,{state:'stopped'});
      return unresolved.length;
    });
  }
  request(request: string): ResearchRequest {
    const row = this.db.prepare('SELECT data FROM requests WHERE id=?').get(id(request));
    if (!row) fail('notFound', 'Request was not found in the selected profile.');
    return JSON.parse(String(row.data));
  }
  reserveAdministration(operation:string,parameters:unknown,callerId?:string):{request:AdministrationRequest;replay:boolean} {
    const intent={operation:text(operation,128),parameters},hash=digest(intent);bounded(intent);
    return this.transaction(()=>{
      if(callerId!==undefined) {
        id(callerId);if(this.db.prepare('SELECT id FROM requests WHERE caller_id=?').get(callerId))fail('idempotency','Request ID already identifies scoped research.');
        const row=this.db.prepare('SELECT id,hash FROM administration_requests WHERE caller_id=?').get(callerId);
        if(row){if(row.hash!==hash)fail('idempotency','Request ID was already used with different effective input.');return {request:this.administration(String(row.id)),replay:true};}
      }
      const request:AdministrationRequest={id:'a_'+randomUUID(),operation,intent,state:'accepted',...(callerId?{callerId}:{}),createdAt:now(),updatedAt:now()};
      this.db.prepare('INSERT INTO administration_requests VALUES(?,?,?,?,?)').run(request.id,callerId??null,hash,request.state,bounded(request));
      this.auditRequest(request);
      return {request,replay:false};
    });
  }
  administrationByCaller(callerId:string):AdministrationRequest|undefined {const row=this.db.prepare('SELECT id FROM administration_requests WHERE caller_id=?').get(id(callerId));return row?this.administration(String(row.id)):undefined;}
  requestByCaller(callerId:string):ResearchRequest|undefined {const row=this.db.prepare('SELECT id FROM requests WHERE caller_id=?').get(id(callerId));return row?this.request(String(row.id)):undefined;}
  administration(request:string):AdministrationRequest {
    const row=this.db.prepare('SELECT data FROM administration_requests WHERE id=?').get(id(request));
    if(!row)fail('notFound','Administration request was not found in this profile.');return JSON.parse(String(row.data));
  }
  unresolvedAdministration():AdministrationRequest[]{
    return this.db.prepare("SELECT data FROM administration_requests WHERE state IN ('running','unknown') ORDER BY rowid LIMIT 100")
      .all().map(row=>JSON.parse(String(row.data)));
  }
  unresolvedSessionAdministration(session:string,target?:string):AdministrationRequest[]{
    this.session(session);if(target)this.target(target);
    return this.db.prepare("SELECT data FROM administration_requests WHERE state IN ('running','unknown') AND json_extract(data,'$.intent.parameters.session')=? AND (? IS NULL OR json_extract(data,'$.intent.parameters.target') IS NULL OR json_extract(data,'$.intent.parameters.target')=?) ORDER BY rowid LIMIT 100")
      .all(session,target??null,target??null).map(row=>JSON.parse(String(row.data)));
  }
  unresolvedServer():AdministrationRequest[]{
    return this.db.prepare("SELECT data FROM administration_requests WHERE state IN ('running','unknown') AND json_extract(data,'$.operation') LIKE 'server.%' ORDER BY rowid LIMIT 100")
      .all().map(row=>JSON.parse(String(row.data)));
  }
  unresolvedProject(project:string):AdministrationRequest[]{
    return this.db.prepare("SELECT data FROM administration_requests WHERE state IN ('running','unknown') AND json_extract(data,'$.intent.parameters.project')=? ORDER BY rowid LIMIT 100")
      .all(project).map(row=>JSON.parse(String(row.data)));
  }
  administrationState(request:string,state:Exclude<RequestState,'accepted'>,result?:unknown) {
    return this.transaction(()=>{
      const previous=this.administration(request);
      if(previous.state==='applied'||previous.state==='failed'){
        if(previous.state!==state||stable(previous.result)!==stable(result))fail('idempotency','A completed administration outcome is immutable.');return previous;}
      if(state==='running'&&previous.state!=='accepted')fail('blocked','Administration operation already started; do not replay it.');
      const next={...previous,state,...(result===undefined?{}:{result}),updatedAt:now()};
      this.db.prepare('UPDATE administration_requests SET state=?,data=? WHERE id=?').run(state,bounded(next),request);this.auditRequest(next);return next;
    });
  }
  unresolved(scope: Scope): ResearchRequest[] {
    const context = this.context(scope);
    return this.db.prepare("SELECT data FROM requests WHERE context=? AND state IN ('running','unknown') ORDER BY rowid LIMIT 100")
      .all(context.id).map(row => JSON.parse(String(row.data)));
  }
  startRequest(request: string, execution?:unknown): ResearchRequest {
    return this.transaction(() => {
      const previous = this.request(request);
      if (previous.state !== 'accepted') fail('blocked', 'Request already started; reconcile its recorded outcome before continuing.');
      const next = {...previous, state: 'running' as const, ...(execution===undefined?{}:{execution}), updatedAt: now()};
      this.db.prepare('UPDATE requests SET state=?,data=? WHERE id=?').run(next.state, bounded(next), next.id);
      this.auditRequest(next);
      return next;
    });
  }
  recordRequest(request: string, state: 'applied' | 'failed' | 'unknown', result: unknown): ResearchRequest {
    return this.transaction(() => this.writeRequest(request, state, result));
  }
  private writeRequest(request: string, state: 'applied' | 'failed' | 'unknown', result: unknown): ResearchRequest {
    const previous = this.request(request);
    if (previous.state === 'applied' || previous.state === 'failed') {
      if (state !== previous.state || stable(result) !== stable(previous.result)) fail('idempotency', 'A completed request outcome is immutable.');
      return previous;
    }
    if (state === 'applied' && previous.state === 'accepted') fail('binding', 'Request must start before an effect can be acknowledged.');
    const next = {...previous, state, result, updatedAt: now()};
    this.db.prepare('UPDATE requests SET state=?,data=? WHERE id=?').run(next.state, bounded(next), next.id);
      this.auditRequest(next);
    return next;
  }
  establishModel(target: string, revision: number, snapshot: Artifact) {
    version(revision); this.knownSnapshot(snapshot);
    return this.transaction(() => {
      const model = this.model(target);
      if (model.state === 'ready') fail('binding', 'Ghidra model was already initialized; publication must verify its shared base.');
      const next: GhidraModel = {...model, state: 'ready', sharedRevision: revision, sharedSnapshot: snapshot};
      this.db.prepare('UPDATE ghidra_models SET data=? WHERE target=?').run(stable(next), target);
      return next;
    });
  }
  beginModelInitialization(target: string) {
    return this.transaction(() => {
      const model = this.model(target);
      if (model.state !== 'opening') fail('blocked', 'Shared model setup already started; reconcile its persisted outcome.');
      const next: GhidraModel = {...model, state: 'unknown'};
      this.db.prepare('UPDATE ghidra_models SET data=? WHERE target=?').run(stable(next), target);
      return next;
    });
  }
  observeShared(target:string,revision:number,snapshot:Artifact):GhidraModel {
    version(revision);this.knownSnapshot(snapshot);
    return this.transaction(()=>{
      const model=this.model(target);
      if(model.state!=='ready')fail('blocked','Shared model outcome requires reconciliation before accepting another baseline.');
      if(revision<(model.sharedRevision??1))fail('binding','Shared version history regressed.');
      const next={...model,sharedRevision:revision,sharedSnapshot:snapshot};
      this.db.prepare('UPDATE ghidra_models SET data=? WHERE target=?').run(stable(next),target);return next;
    });
  }
  publication(publication:string):Publication {
    const row=this.db.prepare('SELECT data FROM publications WHERE id=?').get(id(publication));
    if(!row)fail('notFound','Publication was not found in this profile.');return JSON.parse(String(row.data));
  }
  activePublication(target:string):Publication|undefined {
    this.target(target);
    const row=this.db.prepare("SELECT data FROM publications WHERE target=? AND state IN ('preparing','commit_intent','unknown')").get(target);
    return row?JSON.parse(String(row.data)):undefined;
  }
  beginPublication(scope:Scope,request:string,expectedRevision:number,snapshot:Artifact):Publication {
    version(expectedRevision);this.knownSnapshot(snapshot);
    return this.transaction(()=>{
      const context=this.context(scope),intent=this.request(request),model=this.model(scope.target);
      if(intent.context!==context.id||intent.state!=='running')fail('binding','Publication does not match its running context request.');
      const active=this.activePublication(scope.target);
      if(active||model.state!=='ready')fail('blocked','Shared model has an unresolved publication; reconcile it before another merge.');
      const publication:Publication={...scope,id:request,request,state:'preparing',expectedRevision,snapshot,
        generation:context.generation,scalars:context.scalars,complex:context.complexChanges.length>0,complexChanges:context.complexChanges};
      this.db.prepare('INSERT INTO publications VALUES(?,?,?,?)').run(publication.id,scope.target,publication.state,bounded(publication));
      return publication;
    });
  }
  publicationIntent(publication:string):Publication {
    return this.transaction(()=>{
      const previous=this.publication(publication);
      if(previous.state!=='preparing')fail('blocked','Publication intent was already issued; verify its history instead of retrying.');
      const next={...previous,state:'commit_intent' as const};
      const model=this.model(previous.target);
      this.db.prepare('UPDATE ghidra_models SET data=? WHERE target=?').run(stable({...model,state:'unknown'}),previous.target);
      this.db.prepare('UPDATE publications SET state=?,data=? WHERE id=?').run(next.state,bounded(next),next.id);return next;
    });
  }
  unknownPublication(publication:string,detail:unknown) {
    return this.transaction(()=>{
      const previous=this.publication(publication);
      if(!['commit_intent','unknown'].includes(previous.state))fail('binding','Uncertainty must retain an actual publication intent.');
      const next={...previous,state:'unknown' as const,detail};
      this.db.prepare('UPDATE publications SET state=?,data=? WHERE id=?').run(next.state,bounded(next),next.id);
      return next;
    });
  }
  finishPublication(publication:string,publishedRevision:number,result:unknown,sharedSnapshot?:Artifact):Publication {
    version(publishedRevision);
    return this.transaction(()=>{
      const previous=this.publication(publication);
      if(!['commit_intent','unknown'].includes(previous.state)||publishedRevision!==previous.expectedRevision+1)
        fail('binding','Verified publication has an unexpected state or version.');
      const context=this.context(previous),model=this.model(previous.target);
      if(context.generation!==previous.generation)fail('binding','Private context changed during publication; preserve both saved versions.');
      if(sharedSnapshot)this.knownSnapshot(sharedSnapshot);
      const saved=sharedSnapshot??previous.snapshot;
      this.writeContext(previous,previous.generation,{state:context.nativeCheckout?'stopped':'ready',baseRevision:publishedRevision,baseSnapshot:saved,
        workingSnapshot:saved,viewEpoch:(context.viewEpoch??0)+1,scalars:[],complexChanges:[],
        ...(context.nativeCheckout?{nativeCheckout:{...context.nativeCheckout,state:'verified',baseVersion:publishedRevision}}:{})});
      this.db.prepare('UPDATE ghidra_models SET data=? WHERE target=?').run(stable({...model,state:'ready',sharedRevision:publishedRevision,sharedSnapshot:saved}),previous.target);
      this.writeRequest(previous.request,'applied',result);
      const next={...previous,state:'verified' as const,publishedRevision};
      this.db.prepare('UPDATE publications SET state=?,data=? WHERE id=?').run(next.state,bounded(next),next.id);return next;
    });
  }
  rejectPublication(publication:string,result:unknown):Publication {
    return this.transaction(()=>{
      const previous=this.publication(publication);
      if(!['preparing','commit_intent'].includes(previous.state))fail('blocked','An uncertain publication cannot be abandoned without proof.');
      const model=this.model(previous.target),next={...previous,state:'conflict' as const,detail:result};
      this.db.prepare('UPDATE ghidra_models SET data=? WHERE target=?').run(stable({...model,state:'ready'}),previous.target);
      this.db.prepare('UPDATE publications SET state=?,data=? WHERE id=?').run(next.state,bounded(next),next.id);
      this.writeRequest(previous.request,'failed',result);return next;
    });
  }
  /** A native check-in proved never sent: nothing was published; the private checkout keeps its work and the lane reopens. */
  abandonUnsentPublication(publication:string,result:unknown):Publication {
    return this.transaction(()=>{
      const previous=this.publication(publication),context=this.context(previous),request=this.request(previous.request),model=this.model(previous.target);
      if(!['commit_intent','unknown'].includes(previous.state)||context.generation!==previous.generation||context.workingSnapshot?.id!==previous.snapshot.id||
        context.nativeCheckout?.state!=='active'||request.context!==context.id||request.operation!=='ghidra.merge'||!['running','unknown'].includes(request.state))
        fail('binding','Unsent native publication no longer matches its retained intent.');
      const next={...previous,state:'conflict' as const,detail:result};
      this.db.prepare('UPDATE ghidra_models SET data=? WHERE target=?').run(stable({...model,state:'ready'}),previous.target);
      this.db.prepare('UPDATE publications SET state=?,data=? WHERE id=?').run(next.state,bounded(next),next.id);
      this.writeRequest(previous.request,'failed',result);return next;
    });
  }
  /** Exactly proved native pre-call refusal: settle all journals together, retaining the private view. */
  finishRefusedPublication(publication:string,observedRevision:number,sharedSnapshot:Artifact,result:unknown):Publication {
    version(observedRevision);this.knownSnapshot(sharedSnapshot);
    return this.transaction(()=>{
      const previous=this.publication(publication),context=this.context(previous),request=this.request(previous.request),model=this.model(previous.target);
      if(!['commit_intent','unknown'].includes(previous.state)||observedRevision<=previous.expectedRevision||
        observedRevision<(model.sharedRevision??1)||context.generation!==previous.generation||context.workingSnapshot?.id!==previous.snapshot.id||
        context.nativeCheckout?.state!=='active'||request.context!==context.id||request.operation!=='ghidra.merge'||
        !['running','unknown'].includes(request.state))fail('binding','Refused native publication no longer matches its retained intent.');
      const next={...previous,state:'conflict' as const,detail:result};
      this.db.prepare('UPDATE ghidra_models SET data=? WHERE target=?').run(stable({...model,state:'ready',sharedRevision:observedRevision,sharedSnapshot}),previous.target);
      this.db.prepare('UPDATE publications SET state=?,data=? WHERE id=?').run(next.state,bounded(next),next.id);
      this.writeRequest(previous.request,'failed',result);return next;
    });
  }
  publishedSince(target:string,revision:number):Publication[] {
    this.target(target);version(revision);
    return this.db.prepare("SELECT data FROM publications WHERE target=? AND state='verified' ORDER BY rowid").all(target)
      .map(row=>JSON.parse(String(row.data)) as Publication).filter(item=>item.publishedRevision!>revision);
  }
  saveContext(scope: Scope, expectedGeneration: number, patch: ContextPatch): GhidraContext {
    return this.transaction(() => this.writeContext(scope, expectedGeneration, patch));
  }
  /** Independent release readback and its no-publication request outcome become visible together. */
  retainNativeDisposal(scope:Scope,generation:number,checkout:NativeCheckout,snapshot:Artifact,request?:string){
    return this.transaction(()=>{
      const context=this.context(scope);
      if(checkout.state!=='verified'||stable(context.nativeCheckout)!==stable(checkout))fail('binding','Native disposal ownership changed before retention.');
      const {opened,...binding}=checkout,active={...binding,state:'active' as const};
      this.knownSnapshot(snapshot);
      const saved=object(JSON.parse(readFileSync(this.artifacts.path(snapshot),'utf8')));
      if(snapshot.kind!=='native'||saved.engine!=='native-checkout-v1'||saved.source!=='checkout'||stable(saved.checkout)!==stable(active)||
        saved.fileId!==active.fileId||saved.version!==active.baseVersion||typeof saved.fingerprint!=='string'||!/^[a-f0-9]{64}$/.test(saved.fingerprint))
        fail('binding','Retained native receipt differs from independently observed checkout ownership.');
      if(request){
        const pending=this.request(request);
        if(pending.context!==context.id||pending.operation!=='ghidra.merge'||!['running','unknown'].includes(pending.state)||object(pending.execution??{}).kind!=='native-merge')
          fail('binding','Retained disposal does not match an unfinished native merge request.');
        if(this.db.prepare('SELECT id FROM publications WHERE id=? OR json_extract(data,\'$.request\')=?').get(request,request)||this.activePublication(scope.target)||this.model(scope.target).state!=='ready')
          fail('blocked','A publication outcome cannot be replaced by retained empty disposal.');
        const journal=object(JSON.parse(readFileSync(join(checkout.root,'operations',request+'-update.json'),'utf8'))),q=object(journal.request),updated=object(journal.result),view=object(updated.saved);
        const owner=JSON.parse(readFileSync(join(checkout.root,'native-owner.json'),'utf8'));
        if(q.operation!=='update'||q.request!==request||q.root!==checkout.root||q.fileId!==checkout.fileId||q.checkoutId!==checkout.checkoutId||stable(q.owner)!==stable(owner)||
          updated.state!=='updated'||updated.checkoutId!==checkout.checkoutId||updated.baseVersion!==checkout.baseVersion||view.fileId!==checkout.fileId||view.version!==checkout.baseVersion||
          typeof view.fingerprint!=='string'||!/^[a-f0-9]{64}$/.test(view.fingerprint))fail('binding','Retained disposal lacks its completed owned native Update.');
        try{readFileSync(join(checkout.root,'operations',request+'-checkin.json'));fail('blocked','A native check-in intent cannot become retained empty disposal.');}
        catch(error){if((error as NodeJS.ErrnoException).code!=='ENOENT')throw error;}
      }else if(this.unresolved(scope).some(pending=>pending.operation==='ghidra.merge'))
        fail('blocked','Retained native disposal requires its unfinished merge request identity.');
      const result={session:scope.session,target:scope.target,state:'retained' as const,engine:'ghidra-native' as const,checkout:'retained' as const,
        retention:{schema:1 as const,source:'native-release-status' as const,checkout:active,snapshot,...(request?{request}:{})}};
      this.writeContext(scope,generation,{nativeCheckout:active,workingSnapshot:snapshot,state:'stopped'});
      if(request)this.writeRequest(request,'failed',result);
      return result;
    });
  }
  /** Terminal abandonment retains the previous outcome and saved view atomically. */
  abandonProgramRequest(scope:Scope,request:string,generation:number) {
    return this.transaction(()=>{
      const previous=this.request(request),context=this.context(scope),execution=object(previous.execution??{});
      if(previous.context!==context.id||!['running','unknown'].includes(previous.state)||execution.kind!=='program'||execution.generation!==generation||
        this.unresolved(scope).length!==1||this.activePublication(scope.target)||!context.workingSnapshot||object(execution.workingSnapshot).id!==context.workingSnapshot.id)
        fail('binding','Uncertain attempt changed before abandonment.');
      const result={...scope,state:'abandoned',outcome:'unknown',requestId:previous.callerId??previous.id,previousResult:previous.result??null,retainedSnapshot:context.workingSnapshot};
      this.writeContext(scope,generation,{state:'stopped',viewEpoch:(context.viewEpoch??0)+1});
      this.writeRequest(request,'failed',result);return result;
    });
  }
  /** Snapshot and successful request acknowledgment enter the same durable transaction. */
  completeSavedRequest(scope: Scope, request: string, expectedGeneration: number, patch: ContextPatch, result: unknown) {
    return this.transaction(() => {
      const previous = this.context(scope), intent = this.request(request);
      if (intent.context !== previous.id) fail('binding', 'Saved operation belongs to a different working context.');
      if (intent.state === 'applied' || intent.state === 'failed') fail('idempotency', 'Completed request cannot change its working context.');
      const context = this.writeContext(scope, expectedGeneration, patch);
      const outcome = this.writeRequest(request, 'applied', result);
      return {context, request: outcome};
    });
  }
  private writeContext(scope: Scope, expectedGeneration: number, patch: ContextPatch): GhidraContext {
    if (!Number.isSafeInteger(expectedGeneration) || expectedGeneration < 0) fail('invalid', 'Invalid context generation.');
    if (Object.keys(patch).some(key => !['state', 'baseRevision', 'baseSnapshot', 'workingSnapshot', 'viewEpoch', 'scalars', 'complexChanges','debugger','syncPolicy','nativeCheckout'].includes(key)) ||
        patch.state !== undefined && !['opening', 'ready', 'stopped', 'needs_recovery'].includes(patch.state))
      fail('invalid', 'Invalid context state update.');
    if (patch.baseRevision !== undefined) version(patch.baseRevision);
    if(patch.viewEpoch!==undefined&&(!Number.isSafeInteger(patch.viewEpoch)||patch.viewEpoch<0))fail('invalid','View epoch must be a nonnegative integer.');
    if (patch.baseSnapshot) this.knownSnapshot(patch.baseSnapshot);
    if (patch.workingSnapshot) this.knownSnapshot(patch.workingSnapshot);
    if(patch.nativeCheckout){const n=patch.nativeCheckout;if(n.schema!==1||!['active','verified','dropped'].includes(n.state)||!Number.isSafeInteger(n.checkoutId)||n.checkoutId<0||!Number.isSafeInteger(n.baseVersion)||n.baseVersion<1||
      !/^[a-f0-9]{64}$/.test(n.runtimeFingerprint)||n.context!==this.context(scope).id||!n.root||!n.fileId||!n.origin||!n.repository||n.path!=='/'+scope.target+'.bin')fail('binding','Native checkout receipt is malformed.');}
    if(patch.syncPolicy){const p=patch.syncPolicy;if(Object.keys(p).some(k=>!['publish','refresh'].includes(k))||!['manual','after-edit','after-save'].includes(p.publish)||!['manual','before-edit'].includes(p.refresh))fail('invalid','Invalid synchronization policy.');}
    if(patch.debugger){const state=patch.debugger;if(typeof state.connected!=='boolean'||!Array.isArray(state.traces)||state.traces.length>64)fail('invalid','Debugger trace state is malformed.');
      const ids=new Set<string>();for(const trace of state.traces){
        if(!/^trace_[a-f0-9-]{36}$/.test(trace.id)||ids.has(trace.id)||!/^\d+$/.test(trace.snap)||!Number.isSafeInteger(trace.modules)||trace.modules<0||!Number.isSafeInteger(trace.threads)||trace.threads<0||typeof trace.connected!=='boolean')fail('invalid','Saved trace identity or counts are malformed.');
        text(trace.name,512);this.knownSnapshot(trace.snapshot);ids.add(trace.id);
        if(trace.thread!==undefined&&!/^\d+$/.test(trace.thread))fail('invalid','Saved debugger thread is malformed.');
      }
      if(state.active!==undefined&&!ids.has(state.active))fail('invalid','Active trace must belong to the selected context.');
    }
    const previous = this.context(scope);
    if (previous.generation !== expectedGeneration) fail('binding', 'Context changed before its saved result could be recorded.');
    const next = {...previous, ...patch, generation: expectedGeneration + 1};
    if (next.state === 'ready' && (!next.baseRevision || !next.baseSnapshot || !next.workingSnapshot))
      fail('binding', 'A ready context requires durable private and base snapshots.');
    if (!Array.isArray(next.scalars) || !Array.isArray(next.complexChanges)) fail('invalid', 'Pending changes must be arrays.');
    for (const request of next.complexChanges) id(request);
    if (new Set(next.complexChanges).size !== next.complexChanges.length) fail('invalid', 'Complex change identities must be distinct.');
    const fields = new Set<string>();
    for (const change of next.scalars) {
      if (!/^(?:[A-Za-z0-9_]+:)?[a-f0-9]+$/.test(text(change.address, 128)) ||
          !['function.name', 'comment.eol', 'comment.pre', 'comment.post', 'comment.plate', 'comment.repeatable'].includes(change.field))
        fail('invalid', 'Scalar changes require a canonical address and a supported field.');
      for (const value of [change.original, change.local, ...(change.conflict ? [change.conflict.shared] : [])]) {
        if (value !== null && (typeof value !== 'string' || value.length > 16000 || value.includes('\0')))
          fail('invalid', 'Scalar values must be bounded strings or null.');
      }
      if(change.removed!==undefined&&(change.removed!==true||change.local!==null||!next.complexChanges.length))fail('invalid','Removed scalar fields require retained complex program state.');
      if (change.field === 'function.name' && !change.removed && (change.local === null || !change.local.length || change.local.length > 512))
        fail('invalid', 'Function name must be a nonempty bounded string.');
      const field = change.address + ':' + change.field;
      if(change.dependency!==undefined&&!/^[a-f0-9]{64}$/.test(change.dependency))fail('invalid','Scalar dependency fingerprint is malformed.');
      if (fields.has(field)) fail('invalid', 'Scalar field must have one original/local comparison.');
      fields.add(field);
    }
    this.db.prepare('UPDATE contexts SET generation=?,data=? WHERE id=?').run(next.generation, bounded(next), next.id);
    return next;
  }
}
