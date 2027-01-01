// Offline fakes for the wave 2 features (#161): a native layer with file-level helpers and repository export, and
// workers that record their requests and answer the bridge paths these features use.
import {writeFile} from 'node:fs/promises';
import {join} from 'node:path';
import type {LoaderInputs,NativeCall,NativeGhidra,NativeWorker,AnalyzeRequest,DeriveRequest,RepositoryRef,WorkingCopy} from '../src/native/contract.js';
import {FakeNative} from './hub-fakes.js';

export interface Recorded {method:string;path:string;parameters:Record<string,unknown>;mode:string;program:string}
type Reply=(p:Record<string,unknown>)=>unknown;

/** A helper call through the worker's fixed entry script: `<helper class> [base64 args...]`. */
export const isHelperCall=(path:string,p:Record<string,unknown>)=>path==='/run_ghidra_script'&&p.script_name==='InsightHelperCall.java';
export const helperArgs=(p:Record<string,unknown>)=>String(p.args).split(' ').slice(1);
/** Decodes the JSON argument of a helper (`INSIGHT_QUERY` helpers and InsightPlugins). */
export const scriptArgs=(p:Record<string,unknown>)=>JSON.parse(Buffer.from(helperArgs(p)[0]!,'base64').toString('utf8')) as Record<string,unknown>;
export const scriptClass=(p:Record<string,unknown>)=>String(p.args).split(' ')[0];

/** FakeNative's repository and checkouts, plus the members the wave 2 features use. */
export class FeatureNative implements NativeGhidra {
  readonly base=new FakeNative();
  readonly requests:Recorded[]=[];
  readonly helpers:{main:string;request:Record<string,unknown>}[]=[];
  readonly loaders:unknown[]=[];
  readonly traces:Record<string,unknown>[]=[];
  readonly replies=new Map<string,Reply>();
  extensionRoots:string[]=[];
  /** The /listing_coverage answer: an analyzed program unless a test says otherwise (#213). */
  listing:Record<string,unknown>={state:'analyzed',analyzed:true,instructions:3,executable_bytes:4096};
  /** Analyses asked of workers, and the value they answer. */
  readonly analyses:AnalyzeRequest[]=[];
  analyzeReply:Record<string,unknown>|Error={instructions:{before:0,after:10}};
  /** Scripts run in workers (#213), and the value they answer. */
  readonly scripts:Record<string,unknown>[]=[];
  /** Builds derived in workers (#224), and the value or failure they answer. */
  readonly derived:(DeriveRequest&{program:string})[]=[];
  deriveReply:Record<string,unknown>|Error={functions:{all:{certain:3}},carried:{functions:3}};
  trackReply:Record<string,unknown>|Error={};
  scriptReply:Record<string,unknown>={success:true,console_output:'ran'};
  helperReply:(main:string,request:Record<string,unknown>,call?:NativeCall)=>unknown=(_main,request)=>request.output?{state:'exported'}:{items:[]};
  constructor(readonly ghidraHome:string){}
  exists(r:RepositoryRef,path:string){return this.base.exists(r,path);}
  async importPublish(input:Parameters<FakeNative['importPublish']>[0]&{loader?:LoaderInputs}){this.loaders.push(input.loader);return this.base.importPublish(input);}
  checkout(r:RepositoryRef,copy:WorkingCopy){return this.base.checkout(r,copy);}
  status(r:RepositoryRef,copy:WorkingCopy){return this.base.status(r,copy);}
  checkin(r:RepositoryRef,copy:WorkingCopy,comment:string){return this.base.checkin(r,copy,comment);}
  update(r:RepositoryRef,copy:WorkingCopy){return this.base.update(r,copy);}
  discard(r:RepositoryRef,copy:WorkingCopy){return this.base.discard(r,copy);}
  release(r:RepositoryRef,copy:WorkingCopy,force:boolean){return this.base.release(r,copy,force);}
  async helper(main:string,request:Record<string,unknown>,call?:NativeCall){
    this.helpers.push({main,request});
    const value=await this.helperReply(main,request,call);
    if(request.output)await writeFile(String(request.output),'native output');
    return value;
  }
  /** Script calls answered by default: INSIGHT_QUERY helpers echo their operation, InsightPlugins lists nothing. */
  private script(p:Record<string,unknown>){
    const name=scriptClass(p);
    if(name==='InsightPlugins')return {success:true,console_output:'INSIGHT_PLUGINS:'+JSON.stringify({items:[],request:scriptArgs(p)})};
    if(name==='InsightAnalyzerOptions')return {success:true,console_output:'INSIGHT_ANALYZER_OPTIONS_READY'};
    if(name==='InsightCopyType'||name==='InsightApplyDocumentation')return {success:true,console_output:name};
    if(name==='InsightStartDebugger')return {success:true,console_output:'INSIGHT_DEBUGGER_READY'};
    if(name==='InsightResearchQueries'&&scriptArgs(p).operation==='/listing_coverage')
      return {success:true,console_output:'INSIGHT_QUERY:'+JSON.stringify({value:{...this.listing,request:scriptArgs(p).parameters}})};
    if(name==='InsightTraceState'){const request=scriptArgs(p);this.traces.push(request);return {success:true,console_output:'INSIGHT_TRACE_STATE '+JSON.stringify({items:[],...request})};}
    const args=scriptArgs(p);
    return {success:true,console_output:'INSIGHT_QUERY:'+JSON.stringify({value:{helper:name,...args,...(args.operation==='/sdk/changes'?{categories:[]}:{})}})};
  }
  async startWorker(copy:WorkingCopy,mode:'headless'|'gui'):Promise<NativeWorker>{
    const inner=await this.base.startWorker(copy);
    return {pid:inner.pid,program:copy.programPath,save:()=>inner.save(),stop:()=>inner.stop(),
      analyze:async request=>{this.analyses.push(request);if(this.analyzeReply instanceof Error)throw this.analyzeReply;return this.analyzeReply;},
      derive:async(request,call)=>{
        this.derived.push({...request,program:copy.programPath});call?.progress?.('deriving',{step:'map'});
        if(this.deriveReply instanceof Error)throw this.deriveReply;return this.deriveReply;
      },
      track:async()=>{if(this.trackReply instanceof Error)throw this.trackReply;return this.trackReply;},
      script:async request=>{this.scripts.push(request);return this.scriptReply;},
      request:async(method,path,parameters)=>{
        this.requests.push({method,path,parameters,mode,program:copy.programPath});
        const reply=isHelperCall(path,parameters)?undefined:this.replies.get(path);if(reply)return reply(parameters);
        if(path==='/export_program'){await writeFile(join(String(parameters.output_dir),String(parameters.output_name)),'gzf of '+copy.programPath);return {success:true};}
        if(['/import_program','/open_program','/close_program','/delete_file'].includes(path))return {success:true};
        if(isHelperCall(path,parameters))return this.script(parameters);
        return inner.request(method,path,parameters);
      }};
  }
}
