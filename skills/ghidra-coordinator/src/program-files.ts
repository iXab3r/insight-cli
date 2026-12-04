// File-level Ghidra work on a working copy (#161 wave 2): program export, native exporters and loaders, type
// archives, FID/BSim databases and extension inventory. The worker writes a GZF of the working copy; a one-shot
// helper JVM reads it. Outputs go to new caller directories; nothing about the call is kept.
import {command,Permission,type CommandContext,type CommandDefinition} from '@eyeauras/cli-factory';
import {createHash} from 'node:crypto';
import {createReadStream} from 'node:fs';
import {copyFile,lstat,mkdir,readdir,rm,stat} from 'node:fs/promises';
import {dirname,join,resolve} from 'node:path';
import type {Coordinator,Scope} from './core/coordinator.js';
import {selectedOptions} from './arguments.js';
import {parseDomainJson} from './json.js';
import {address,number,scope} from './research.js';
import {fail,object,text} from './model.js';

const sha256=async(path:string)=>{const hash=createHash('sha256');for await(const chunk of createReadStream(path))hash.update(chunk as Buffer);return hash.digest('hex');};
async function absent(path:string,what:string){
  try{await lstat(path);}catch(error){if((error as NodeJS.ErrnoException).code==='ENOENT')return;throw error;}
  fail('exists',what+' '+path+' already exists; choose a new path.');
}
async function files(directory:string){
  const items=[];for(const name of (await readdir(directory)).sort()){const path=join(directory,name);items.push({name,size:(await stat(path)).size,sha256:await sha256(path)});}
  return items;
}

export class ProgramFiles {
  constructor(private readonly core:Coordinator){}
  private async helper(main:string,request:Record<string,unknown>):Promise<Record<string,unknown>>{return object(await this.core.helper(main,request));}
  /** A GZF of the working copy (saved first) for one helper call. */
  private async snapshot<T>(s:Scope,action:(gzf:string)=>Promise<T>):Promise<T>{
    const directory=await this.core.scratch('snapshots');
    try{const gzf=join(directory,'program.gzf');await this.core.exportProgram(s,gzf);return await action(gzf);}
    finally{await rm(directory,{recursive:true,force:true}).catch(()=>{});}
  }
  /** New output directory; removed again when the helper fails so a repeat starts clean. */
  private async output<T>(directory:string,action:()=>Promise<T>):Promise<T>{
    await absent(directory,'Output directory');await mkdir(directory,{recursive:true});
    try{return await action();}catch(error){await rm(directory,{recursive:true,force:true}).catch(()=>{});throw error;}
  }
  async exportProgram(s:Scope,output:string){
    await absent(output,'Output file');
    const directory=await this.core.scratch('snapshots');
    try{
      const gzf=join(directory,'program.gzf');await this.core.exportProgram(s,gzf);
      await mkdir(dirname(output),{recursive:true});await copyFile(gzf,output);
      return {...s,state:'exported',format:'GZF',output,size:(await stat(output)).size,sha256:await sha256(output)};
    }finally{await rm(directory,{recursive:true,force:true}).catch(()=>{});}
  }
  async loaders(input:string){
    if(!(await stat(input)).isFile())fail('invalid','Loader inspection needs a regular file.');
    return {input,sha256:await sha256(input),...await this.helper('InsightSdkFiles',{operation:'loaders',input})};
  }
  async exporters(s:Scope){return {...s,value:await this.snapshot(s,gzf=>this.helper('InsightSdkFiles',{operation:'exporters',snapshot:gzf}))};}
  /** Native exporter, type archive or function database written into a new directory. */
  async write(s:Scope,operation:'export'|'archive-export'|'fid-build'|'bsim-build',parameters:Record<string,unknown>,directory:string){
    return this.output(directory,()=>this.snapshot(s,async gzf=>{
      const main=operation.endsWith('-build')?'InsightFunctionDatabases':'InsightSdkFiles';
      const name=operation==='archive-export'?'types.gdt':operation==='fid-build'?'database.fidb':operation==='bsim-build'?'database.mv.db':'program.out';
      const value=await this.helper(main,{...parameters,operation,snapshot:gzf,output:join(directory,name)});
      if(value.state!=='exported')fail('partial','The native helper did not report a completed export.');
      return {...s,state:'exported',outputDirectory:directory,files:await files(directory),value};
    }));
  }
  async databaseQuery(s:Scope,operation:'fid-query'|'bsim-query',database:string,parameters:Record<string,unknown>){
    const size=(await stat(database)).size;if(size>268435456)fail('limit','Function database exceeds 256 MiB.');
    return {...s,databaseSha256:await sha256(database),value:await this.snapshot(s,gzf=>this.helper('InsightFunctionDatabases',{...parameters,operation,database,snapshot:gzf}))};
  }
  capabilities(kind:string,filter:string,limit:number,offset:number){return this.helper('InsightSdkFiles',{operation:'extension-inventory',kind,filter,limit,offset});}
}

const json=(value:unknown)=>{try{return parseDomainJson(text(value,16000));}catch{return fail('invalid','Expected valid JSON.');}};
export function programFileCommands(service:(c:CommandContext)=>ProgramFiles):CommandDefinition[]{
  const outputs=[...selectedOptions,{flags:'--output-directory <directory>',description:'New output directory (must not exist)',required:true}];
  const directory=(c:CommandContext,o:Record<string,unknown>)=>resolve(c.cwd,text(o.outputDirectory,4096));
  const databases:CommandDefinition[]=[];
  for(const kind of ['fid','bsim'] as const){
    databases.push(command('build-'+kind,'Build a native '+kind.toUpperCase()+' database from the working copy',({options:o},c)=>service(c).write(scope(o),kind+'-build' as 'fid-build'|'bsim-build',
      {library:text(o.library,512),...(kind==='fid'?{version:text(o.libraryVersion,128)}:{})},directory(c,o)),
      {permission:Permission.Update,options:[...outputs,{flags:'--library <name>',description:'Native library/database name',required:true},...(kind==='fid'?[{flags:'--library-version <version>',description:'Native library version',required:true}]:[])]}));
    databases.push(command(kind+'-query','Query a native '+kind.toUpperCase()+' database with the working copy',({options:o},c)=>{
      const p:Record<string,unknown>={limit:number(o.limit,1000,1)};if(o.function!==undefined)p.function=address(o.function);
      if(kind==='fid'){const threshold=Number(o.threshold);if(!Number.isFinite(threshold)||threshold<0||threshold>100000)fail('invalid','FID threshold must be 0–100000 native code units.');p.threshold=threshold;}
      else{const similarity=Number(o.similarity),significance=Number(o.significance);if(!Number.isFinite(similarity)||similarity<0||similarity>1||!Number.isFinite(significance)||significance<0||significance>1000000)fail('invalid','Invalid native BSim similarity/significance threshold.');p.similarity=similarity;p.significance=significance;}
      return service(c).databaseQuery(scope(o),kind+'-query' as 'fid-query'|'bsim-query',resolve(c.cwd,text(o.database,4096)),p);
    },{permission:Permission.ReadOnly,options:[...selectedOptions,{flags:'--database <file>',description:'Native FID or BSim/H2 database file',required:true},
      {flags:'--function <address>',description:'Exact function entry',...(kind==='bsim'?{required:true}:{})},{flags:'--limit <count>',description:'Maximum returned matches',defaultValue:20},
      ...(kind==='fid'?[{flags:'--threshold <score>',description:'Native matching code-unit threshold',defaultValue:14.6}]:[{flags:'--similarity <number>',description:'Native feature similarity 0–1',defaultValue:0.7},{flags:'--significance <number>',description:'Native feature significance',defaultValue:0}])]}));
  }
  return [
    command('program','Program files of a working copy',[
      command('export','Write the working copy as a new GZF file',({options:o},c)=>service(c).exportProgram(scope(o),resolve(c.cwd,text(o.output,4096))),
        {permission:Permission.Update,options:[...selectedOptions,{flags:'--output <file>',description:'New GZF file (must not exist)',required:true}]}),
    ]),
    command('libraries','Native FID and BSim/H2 function databases',databases),
    command('formats','Native loaders and exporters',[
      command('loaders','Installed loaders, load specs and options for a file',({options:o},c)=>service(c).loaders(resolve(c.cwd,text(o.input,4096))),
        {permission:Permission.ReadOnly,options:[{flags:'--input <file>',description:'Input file to inspect',required:true}]}),
      command('exporters','Installed exporters and their options for this program',({options:o},c)=>service(c).exporters(scope(o)),{permission:Permission.ReadOnly,options:selectedOptions}),
      command('export','Export the working copy with an explicit native exporter',({options:o},c)=>{
        const p:Record<string,unknown>={exporter:text(o.exporter,512),options:object(json(o.options))};
        if(o.ranges!==undefined){const ranges=json(o.ranges);if(!Array.isArray(ranges)||!ranges.length||ranges.length>64)fail('invalid','Export ranges require 1–64 start/end objects.');p.ranges=ranges;}
        return service(c).write(scope(o),'export',p,directory(c,o));
      },{permission:Permission.Update,options:[...outputs,{flags:'--exporter <id>',description:'Native exporter name or class',required:true},{flags:'--options <json>',description:'Named primitive exporter options',defaultValue:'{}'},
        {flags:'--ranges <json>',description:'Address ranges with start/end; the exporter must support restricted output'}]}),
    ]),
    command('types','Native type archives',[
      command('archive-export','Export 1–256 type paths to a new GDT archive',({options:o},c)=>{
        const types=json(o.types);if(!Array.isArray(types)||!types.length||types.length>256||types.some(v=>typeof v!=='string'||!v.startsWith('/')))fail('invalid','Types must be 1–256 absolute type paths.');
        return service(c).write(scope(o),'archive-export',{types},directory(c,o));
      },{permission:Permission.Update,options:[...outputs,{flags:'--types <json>',description:'JSON array of type paths',required:true}]}),
    ]),
    command('extensions','Installed native capabilities',[
      command('capabilities','Languages with compiler specs, analyzers or plugins of this runtime',({options:o},c)=>{
        const kind=text(o.kind);if(!['languages','analyzers','plugins'].includes(kind))fail('invalid','kind must be languages, analyzers or plugins.');
        return service(c).capabilities(kind,o.filter===undefined?'':text(o.filter,512),number(o.limit,100,1),number(o.offset,2147483647));
      },{permission:Permission.ReadOnly,options:[{flags:'--kind <kind>',description:'languages, analyzers or plugins',required:true},{flags:'--filter <text>',description:'Literal identity or description filter'},
        {flags:'--limit <count>',description:'Page size 1–100',defaultValue:50},{flags:'--offset <count>',description:'Page offset',defaultValue:0}]}),
    ]),
  ];
}
