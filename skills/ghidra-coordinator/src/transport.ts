import { fail, object } from './model.js';
import {parseDomainJson} from './json.js';
import {timed,currentTraceId} from './internal-timing.js';
import {auditEvent} from './activity-audit.js';
import {CliError} from '@eyeauras/cli-factory';
import {transportDiagnostic,type TransportPhase} from './diagnostic-error.js';
import {readFile} from 'node:fs/promises';
import {randomUUID} from 'node:crypto';

/** Replies that were too large to read: the request ran, unlike a capacity refusal with the same code. */
export const oversizedReplies=new WeakSet<object>();
/** The worker refused an owned helper script before running anything. */
const notExecuted=Symbol('not executed');

export interface Descriptor { path: string; method: string; params: { name: string; source: string }[] }
/** The pinned GhidraMCP HTTP side of a dedicated bridge. No discovery by project name. */
export class HttpBridge {
  private schema?: Map<string, Descriptor>;
  /**
   * In-process helper listener of a leased headless worker: its loopback port and the compiled helper sources
   * the worker must have been started with. Absent for GUI and unleased workers.
   */
  owned?:{port:number;helpers:string};
  constructor(readonly endpoint: string, private fetch: typeof globalThis.fetch = globalThis.fetch, private signal?: AbortSignal, private token?: string,private timeoutMilliseconds?:number,private saveTimeoutMilliseconds=120000) {
    const url = new URL(endpoint);
    if (url.protocol !== 'http:' || url.hostname !== '127.0.0.1' || !url.port || url.username || url.password || url.pathname !== '/')
      fail('binding', 'Worker bridge must use an explicit loopback HTTP port.');
    if(!Number.isSafeInteger(saveTimeoutMilliseconds)||saveTimeoutMilliseconds<1000||saveTimeoutMilliseconds>3600000)fail('invalid','Save timeout is outside the supported bound.');
    if(timeoutMilliseconds!==undefined&&(!Number.isSafeInteger(timeoutMilliseconds)||timeoutMilliseconds<1||timeoutMilliseconds>1800000))fail('invalid','Bridge timeout is outside the supported bound.');
  }
  private async request(path: string, method: string, query: Record<string, unknown>, body: Record<string, unknown>,ownedPort?:number): Promise<unknown> {
    return timed('native.http',path,async()=>{try{return await this.requestBody(path,method,query,body,ownedPort);}catch(error){auditEvent('transport.failed',{error,outcome:'failure',traceId:currentTraceId()});throw error;}});
  }
  private async requestBody(path:string,method:string,query:Record<string,unknown>,body:Record<string,unknown>,ownedPort?:number):Promise<unknown>{
    const url = new URL(path, ownedPort===undefined?this.endpoint:'http://127.0.0.1:'+ownedPort);
    // Import includes synchronous auto-analysis. Keep discovery/ordinary requests short,
    // while allowing a real executable to finish its first analysis without losing the reply.
    // The headless bridge saves inside open_program (Ghidra's open-time rewrite), so it shares the save budget.
    const saving=path==='/save_program'||path==='/export_program'||path==='/open_program'||path==='/insight/open';
    const timeoutMilliseconds=this.timeoutMilliseconds??(saving?this.saveTimeoutMilliseconds:path==='/import_file'?600000:30000);
    const signal=this.signal?AbortSignal.any([this.signal,AbortSignal.timeout(timeoutMilliseconds)]):AbortSignal.timeout(timeoutMilliseconds);
    const transportFailure=(error:unknown,phase:TransportPhase)=>{
      const detail={operation:path,transport:transportDiagnostic(error,phase,method,Number(url.port))};
      if(this.signal?.aborted)fail('cancelled',`Ghidra request ${path} was cancelled; its outcome may require reconciliation.`,detail);
      if(signal.aborted)fail('timeout',`Ghidra request ${path} exceeded ${timeoutMilliseconds/1000} seconds; its outcome may require reconciliation.${saving?' Configure profile saveSeconds before future work; inspect sessions status and never replay an uncertain script.':''}`,{...detail,timeoutMilliseconds,...(saving?{phase:'save',budgetSetting:'saveSeconds',outcome:'unknown'}:{})});
      fail('transport',`Ghidra request ${path} did not complete; its outcome may require reconciliation.`,detail);
    };
    for (const [name, value] of Object.entries(query)) url.searchParams.set(name, String(value));
    let response: Response;
    try {
      response = await this.fetch(url, { method, redirect: 'error', signal, headers: { ...(this.token ? { Authorization: 'Bearer ' + this.token } : {}), ...(method === 'POST' ? { 'Content-Type': 'application/json' } : {}) }, ...(method === 'POST' ? { body: JSON.stringify(body) } : {}) });
    } catch(error) { return transportFailure(error,'fetch'); }
    // The owned listener answers 409 (or, in an older worker, 404) only before it runs anything. The inline provider
    // serves a request this listener cannot; a retiring or saturated worker must not receive it by another door.
    if(ownedPort!==undefined&&(response.status===404||response.status===409)){
      const reason=response.status===404?'absent':await response.json().then(value=>String(object(value).reason),()=>'');
      if(['absent','helpers','script','provider','program','unavailable'].includes(reason))return notExecuted;
      fail('busy',reason==='retiring'?'The context worker is retiring and accepted nothing; run the command again.':'The context worker refused the helper script before running it; run the command again.',{operation:path});
    }
    if (!response.ok) fail('remote', 'Ghidra bridge rejected the operation.',{operation:path,transport:transportDiagnostic(undefined,'status',method,Number(url.port),response.status)});
    // Bound even a chunked/malformed service response; never persist raw payloads as logs.
    const reader = response.body?.getReader();
    if (!reader) fail('malformed', 'Ghidra bridge returned an empty body.');
    const chunks: Uint8Array[] = []; let length = 0;
    try { for (;;) { const next = await reader.read(); if (next.done) break; length += next.value.byteLength; if (length > 1024 * 1024) { try { fail('limit', 'Ghidra response exceeded one MiB.'); } catch (error) { oversizedReplies.add(error as object); throw error; } } chunks.push(next.value); } }
    catch(error){if(error instanceof CliError)throw error;return transportFailure(error,'body');}
    finally { await reader.cancel().catch(() => {}); }
    const text = Buffer.concat(chunks).toString('utf8');
    let result: unknown;
    try { result = parseDomainJson(text); } catch { result = text; }
    if (result && typeof result === 'object' && !Array.isArray(result)) {
      const o = object(result);
      if (o.error || o.success === false || o.status === 'error') {
        const reason=typeof o.error==='string'&&o.error.length<=1024&&!o.error.includes('\0')?o.error:undefined;
        fail('remote',reason?'Ghidra: '+reason:'Ghidra operation failed.');
      }
    }
    return result;
  }
  async instance() { return object(await this.request('/mcp/instance_info', 'GET', {}, {})); }
  async descriptor(path:string):Promise<Descriptor> {
    if (!this.schema) {
      const schema = object(await this.request('/mcp/schema', 'GET', {}, {}));
      if (!Array.isArray(schema.tools)) fail('malformed', 'Ghidra schema omitted its tool descriptors.');
      this.schema = new Map(schema.tools.map(value => { const d = object(value) as unknown as Descriptor; return [d.path, d]; }));
    }
    const tool = this.schema.get(path);
    if (!tool || !['GET', 'POST'].includes(tool.method) || !Array.isArray(tool.params)) fail('schema', 'Required Ghidra operation is missing from the observed schema.');
    return tool;
  }
  /**
   * Run a fixed helper script of this package for an open program. A leased worker runs its precompiled class
   * in-process. When it cannot serve the script and says so before running anything (an older worker, other
   * helper sources), and for GUI or unleased workers, the pinned inline provider compiles the same source as
   * before. A retiring or saturated worker gets nothing more: the command fails as busy with nothing run.
   * A lost reply is never retried: the script may have run.
   */
  async script(program:string,base:string,args?:string):Promise<unknown>{
    if(!/^Insight[A-Za-z]+$/.test(base))fail('invalid','Unsupported helper script.');
    if(this.owned){
      const result=await this.request('/insight/script','POST',{},{helpers:this.owned.helpers,script:base,program,...(args===undefined?{}:{args})},this.owned.port);
      if(result!==notExecuted)return result;
    }
    const source=await readFile(new URL('../../references/native/'+base+'.java',import.meta.url),'utf8'),declaration='class '+base+' ';
    if(!source.includes(declaration))fail('configuration','Installed package omitted a native helper source.');
    return this.call('/run_script_inline',{program,code:source.replace(declaration,'class '+base+'_'+randomUUID().replaceAll('-','')+' '),...(args===undefined?{}:{args})});
  }
  /** One request to the worker's own listener; undefined when it said, before doing anything, that it cannot serve it. */
  async ownedRequest(path:string,body:Record<string,unknown>):Promise<unknown>{
    if(!this.owned)return undefined;
    const result=await this.request(path,'POST',{},body,this.owned.port);
    return result===notExecuted?undefined:result;
  }
  async call(path: string, params: Record<string, unknown> = {}): Promise<unknown> {
    const tool=await this.descriptor(path);
    const query: Record<string, unknown> = {}, body: Record<string, unknown> = {};
    for (const [name, value] of Object.entries(params)) {
      const param = tool.params.find(p => p.name === name);
      if (!param) fail('schema', 'Required Ghidra operation parameter is missing from the observed schema.');
      (param.source === 'body' ? body : query)[name] = value;
    }
    return this.request(path, tool.method, query, body);
  }
}

/** The refusal of every command that would open a checkout holding Ghidra recovery data; `scope` adds the two ways out. */
export function unsavedChanges(scope?:{session:string;target:string}):CliError{
  return new CliError('This checkout holds unsaved changes of an interrupted Ghidra session; they are kept and the program is not opened. Keep them with `ghidra changes recover-unsaved` or drop them with `ghidra changes discard-unsaved`, then run the command again.',{code:'coordinator.blocked',
    ...(scope?{next:['recover-unsaved','discard-unsaved'].map(name=>['ghidra','changes',name,'--session',scope.session,'--target',scope.target])}:{})});
}
/**
 * Open the working program of a worker's project. A leased worker opens it and writes nothing; the bridge's own open
 * also clears the analysis prompt and saves, so that Ghidra would report an untouched checkout as modified. A worker
 * without that listener (GUI, unleased or of an earlier build) uses the bridge's open as before.
 */
export async function openWorkerProgram(http:Pick<HttpBridge,'call'>&Partial<Pick<HttpBridge,'owned'|'ownedRequest'>>,path:string,scope?:{session:string;target:string}):Promise<unknown>{
  const opened=http.owned&&http.ownedRequest?await http.ownedRequest('/insight/open',{path}):undefined;
  if(opened&&typeof opened==='object'&&(opened as Record<string,unknown>).recoverable===true)
    throw unsavedChanges(scope);
  return opened===undefined?http.call('/open_program',{path}):opened;
}

export function decodeMcp(result: unknown): unknown {
  const r = object(result);
  if (r.isError === true || !Array.isArray(r.content)) fail('remote', 'MCP bridge reported failure or malformed content.');
  const content = r.content.filter(x => x && typeof x === 'object' && x.type === 'text');
  if (content.length !== 1 || typeof content[0]?.text !== 'string' || content[0].text.length > 1024 * 1024)
    fail('malformed', 'Expected one bounded MCP text result.');
  let value: unknown;
  try { value = parseDomainJson(content[0].text); } catch { value = content[0].text; }
  if (value && typeof value === 'object' && !Array.isArray(value)) {
    const o = object(value);
    if (o.error || o.success === false) fail('remote', 'MCP result content reports failure.');
  }
  return value;
}
