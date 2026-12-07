import {readFileSync} from 'node:fs';
import {command,Permission,type CommandContext,type CommandDefinition} from '@eyeauras/cli-factory';
import {Research,scope,number} from './research.js';
import {fail} from './model.js';
import {type Parameter,key,flag,parsed,option,selectedOptions} from './arguments.js';
import {nativeQueries,qualifyQuery,queryDescription} from './query-policy.js';


interface Query {path:string;command:string;params:Parameter[]}
/** What GhidraMCP does with a parameter, where its name alone does not say (agents guessed wrong values). */
const parameterHelp:Record<string,Record<string,string>>={
  '/find_functions':{name_pattern:'Case-sensitive substring of the function name (FUN_1400 matches default names); --regex true for a regular expression',
    regex:'true: --name-pattern is a regular expression',sort_by:'address, name or xref_count',min_xrefs:'Only functions with at least this many references',
    max_xrefs:'Only functions with at most this many references',has_custom_name:'true: only renamed functions; false: only default FUN_ names',
    is_thunk:'true: only thunks; false: no thunks',is_external:'true: only external (imported) functions',calling_convention:'Only this calling convention',tag:'Only functions with this tag'},
  '/list_program_items':{kind:'imports, exports, segments, namespaces, classes, methods, external_locations or data_items'},
  '/get_full_call_graph':{format:'edges (caller -> callee pairs as name@address; imports as DLL::name@EXTERNAL:n)',limit:'Maximum edges (default 1000); a full graph may be larger'},
  '/list_strings':{filter:'Case-sensitive substring of the string value'},
  '/get_comment':{address:'One address',addresses:'Comma-separated addresses; --address or --addresses is required',
    only_with_comments:'true: leave out the given addresses that have no comment'},
  '/list_globals':{name_substring:'Substring of a global name; auto-named DAT_ globals are not listed (rename one by address: symbols rename-symbol --symbol 0xADDR)',
    min_xrefs:'Only globals with at least this many references (default 1)'},
};
const catalog=JSON.parse(readFileSync(new URL('../../references/queries.json',import.meta.url),'utf8')) as {source:string;tools:Query[]};
function value(result:unknown) {
  if(result===undefined||result===null)fail('partial','Query did not return its result.');
  if(typeof result==='object'&&!Array.isArray(result)) {
    const o=result as Record<string,unknown>;
    // GhidraMCP's own words (an unknown kind, a missing function) are what the caller needs to correct the call.
    if(o.error||o.success===false||o.status==='error'){const why=o.error??o.message;fail('remote','Query reported a failure'+(why===undefined||why===true?'.':': '+(typeof why==='string'?why:JSON.stringify(why))));}
  }
  return result;
}

/** Static pinned domain leaves. Callers choose typed flags, never endpoint/payload routing. */
export function queryCommands(research:(context:CommandContext)=>Research):CommandDefinition[] {
  const groups=new Map<string,CommandDefinition[]>();
  for(const q of catalog.tools) {
    const [group,leaf,...rest]=q.command.split(' ');
    if(!group||!leaf||rest.length||q.params.some(p=>['session','target','program'].includes(p.name)))throw Error('Invalid installed query contract.');
    const children=groups.get(group)??[];groups.set(group,children);
    children.push(command(leaf,queryDescription(q.path,leaf.replaceAll('-',' ')),async({options:o},c)=>{
      const parameters:Record<string,unknown>={};
      for(const p of q.params){const input=o[key(p.name)];if(input===undefined){if(p.required)fail('invalid',`Missing --${flag(p.name)}.`);continue;}parameters[p.name]=parsed(p,input);}
      if(q.path==='/get_functions')return research(c).inspectFunctions(scope(o),parameters,{limit:number(o.limitChars??16000,Number.MAX_SAFE_INTEGER,1),offset:number(o.offsetChars??0,Number.MAX_SAFE_INTEGER),total:number(o.totalChars??64000,Number.MAX_SAFE_INTEGER,1),...(o.expectView===undefined?{}:{expectView:String(o.expectView)}),...(o.saveOwnerDirectory===undefined?{}:{saveDirectory:String(o.saveOwnerDirectory)}),...(o.resolveAddress===undefined?{}:{resolveAddress:String(o.resolveAddress)}),...(o.maxEntryDistance===undefined?{}:{maxEntryDistance:number(o.maxEntryDistance,2147483647,1)}),...(o.maxUnwindBytes===undefined?{}:{maxUnwindBytes:number(o.maxUnwindBytes,16777216,1)})});
      if(nativeQueries.has(q.path)) {
        if(parameters.abi!==undefined&&!['auto','x86-cdecl','windows-x64','sysv-x64'].includes(String(parameters.abi)))
          fail('invalid','ABI must be auto, x86-cdecl, windows-x64 or sysv-x64.');
      }
      const who=scope(o),result=q.path==='/list_scripts'?
        await research(c).scripts(who,String(parameters.filter??''),Number(o.limit),Number(o.offset)):
        await research(c).read(who,q.path,parameters);
      return {...who,value:qualifyQuery(q.path,value(result))};
    },{permission:Permission.ReadOnly,options:[...selectedOptions,...q.params.map(p=>{const o=option(p),help=parameterHelp[q.path]?.[p.name];return help?{...o,description:help}:o;}),...(q.path==='/get_functions'?[
      {flags:'--resolve-address <mode>',description:'containing-or-preceding or containing-or-pe-runtime; address selectors only'},
      {flags:'--max-entry-distance <bytes>',description:'With containing-or-preceding: how far back the preceding entry may be (default: anywhere in the same initialized executable block)'},
      {flags:'--max-unwind-bytes <bytes>',description:'PE runtime mode: actual header/table bytes read, default 4194304'},
      {flags:'--limit-chars <count>',description:'Per-function Unicode window; text.nextOffset continues',defaultValue:16000},
      {flags:'--offset-chars <count>',description:'Per-function Unicode offset',defaultValue:0},
      {flags:'--total-chars <count>',description:'Total returned decompiler characters across functions',defaultValue:64000},
      {flags:'--expect-view <identity>',description:'Reject continuation from another observed view'},
      {flags:'--save-owner-directory <path>',description:'Save full returned native text and manifest in a NEW directory on the owner host'}]:[]),...(q.path==='/list_scripts'?
      [option({name:'limit',type:'integer',required:false,default:'50'}),option({name:'offset',type:'integer',required:false,default:'0'})]:[])]}));
  }
  return [...groups].map(([group,children])=>command(group,`${group} research`,children));
}
export function extendQueries(existing:readonly CommandDefinition[],queries:readonly CommandDefinition[]):CommandDefinition[] {
  const result=[...existing];
  for(const group of queries) {
    const index=result.findIndex(entry=>entry.name===group.name);
    if(index<0)result.push(group);
    else {
      const before=result[index]!;
      if(!before.children||group.children?.some(leaf=>before.children!.some(entry=>entry.name===leaf.name)))throw Error('Duplicate query command.');
      result[index]={...before,children:[...before.children,...group.children!]};
    }
  }
  return result;
}
