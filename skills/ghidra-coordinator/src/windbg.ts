import {command,Permission,type CommandContext,type CommandDefinition} from '@eyeauras/cli-factory';
import {basename,dirname,join,resolve} from 'node:path';import {mkdir,writeFile,open,copyFile,readdir,rm} from 'node:fs/promises';import {constants} from 'node:fs';import {randomUUID} from 'node:crypto';
import {ToolInstaller} from './tool-runtime/installer.js';import {defineTool,lifecycleCommands} from './tool-runtime/definition.js';import {catalogArtifact} from './tool-runtime/catalog.js';import {runTool} from './tool-runtime/run.js';import {extractArchive} from './tool-runtime/archives.js';
import {fail,text,id} from './model.js';import {number} from './research.js';import type {Workspace} from './workspace.js';
const bundleSha='4662ae17bc0dc77db987b89cccea32c30058baa06268f861d09e0ab4e4f45c20';
function supported(){if(process.platform!=='win32'||process.arch!=='x64')fail('unsupported','This WinDbg facade requires Windows x64. It inspects Windows user-mode minidumps without launching or attaching their original process.');}
export function windbgInstaller(c:CommandContext){return new ToolInstaller(c,{id:'windbg',primary:'windbg',components:()=>{supported();return {windbg:catalogArtifact(bundleSha)};},prepare:async(roots,context)=>{
 const root=roots.windbg!,inner=join(root,'windbg_win-x64.msix');await extractArchive(inner,join(root,'payload'),'zip',context.signal);
 for(const name of await readdir(root))if(name.endsWith('.msix'))await rm(join(root,name));
 },launch:roots=>({executable:join(roots.windbg!,'payload/amd64/cdb.exe'),arguments:[],environment:{}}),externalInputs:async executable=>{
 supported();if(basename(executable).toLowerCase()!=='cdb.exe')fail('configuration','Select the WinDbg bundle amd64/cdb.exe console executable.');return {};
 },probe:async(launch,context)=>{supported();const r=await runTool(context,{tool:'windbg',role:'version',executable:launch.executable,arguments:['-version'],nativeDeadline:true});if(!/\b(?:cdb(?:\.exe)?|debugger)\s+(?:version\s+)?10\.[0-9.]+/i.test(r.stdout+'\n'+r.stderr))fail('configuration','Select a compatible Microsoft CDB 10.x console debugger with its adjacent runtime.',{nativeVersion:(r.stdout+'\n'+r.stderr).trim(),diagnostics:r.diagnostics});return {packageVersion:'1.2610.1001.0',consoleVersion:(r.stdout+'\n'+r.stderr).trim(),ownedJob:true,mode:'read-only-user-minidump'};}});}
export function windbgPlan(o:Record<string,unknown>,nonce:string){
 const view=text(o.view??'overview',32),commands:string[]=[];
 if(o.thread!==undefined)commands.push('~'+number(o.thread,65535)+'s');
 switch(view){case 'overview':commands.push('vertarget','~','kp 0n'+number(o.frames??32,128,1),'r','lm');break;case 'stack':commands.push('kp 0n'+number(o.frames??32,128,1));break;case 'threads':commands.push('~');break;case 'registers':commands.push('r');break;case 'modules':commands.push('lm');break;
 case 'memory':case 'disassembly':{const address=text(o.address,32);if(!/^0x[0-9a-fA-F]{1,16}$/.test(address))fail('invalid','A hexadecimal runtime --address is required.');const count=number(o.count??(view==='memory'?64:16),view==='memory'?4096:256,1);commands.push((view==='memory'?'db ':'u ')+address+' L0x'+count.toString(16));break;}
 default:fail('invalid','Choose overview, stack, threads, registers, modules, memory or disassembly.');}
 if(!['memory','disassembly'].includes(view)&&(o.address!==undefined||o.count!==undefined))fail('invalid','--address and --count require memory or disassembly.');
 if(!['stack','overview'].includes(view)&&o.frames!==undefined)fail('invalid','--frames requires stack or overview.');
 return {view,commands:['.echo INSIGHT_BEGIN_'+nonce,...commands,'.echo INSIGHT_END_'+nonce,'q'].join('; ')};
}
export function windbgSnapshot(stdout:string,nonce:string){
 const output=stdout.split(/\r?\n/),start=output.findIndex(line=>line.trim()==='INSIGHT_BEGIN_'+nonce),end=output.findIndex((line,index)=>index>start&&line.trim()==='INSIGHT_END_'+nonce);
 if(start<0||end<0)fail('partial','CDB did not complete the selected dump query; inspect retained diagnostics.');
 const lines=output.slice(start+1,end);
 const diagnostics=stdout.split(/\r?\n/).filter(line=>/error|warning|unable to|could not|not found|couldn't|memory access|\?{4,}|syntax error|invalid thread/i.test(line));
 return {lines,complete:diagnostics.length===0,warnings:diagnostics};
}
export function windbgCommands(workspace:(c:CommandContext)=>Workspace):CommandDefinition[]{
 const definition=defineTool({id:'windbg',description:'Inspect Windows native user-mode dump stacks, registers, modules and memory',vendorDirect:true,components:[{id:'windbg',version:'1.2610.1001.0',artifacts:[]}],lifecycle:{download:(o,c)=>windbgInstaller(c).download(Boolean(o.offline),Boolean(o.vendorDirect)),install:(o,c)=>windbgInstaller(c).install(o),uninstall:(o,c)=>windbgInstaller(c).uninstall(Boolean(o.purgeCache)),doctor:(_o,c)=>windbgInstaller(c).doctor(),status:(_o,c)=>windbgInstaller(c).status()}});
 return [command('windbg',definition.description,[...lifecycleCommands(definition),command('inspect [input]','Read a captured Windows minidump with bounded typed debugger queries',async({args,options:o},c)=>{
  supported();if(Boolean(args.input)===Boolean(o.target))fail('invalid','Supply exactly one dump path or --target.');const nonce=randomUUID().replaceAll('-',''),plan=windbgPlan(o,nonce),limit=number(o.limit??200,1000,1),offset=number(o.offset??0,Number.MAX_SAFE_INTEGER);
  const w=workspace(c),target=args.input?await w.importTarget(resolve(c.cwd,text(args.input,4096))):w.target(id(o.target,'--target')),input=await w.artifacts.verify(target.input),header=Buffer.alloc(32),handle=await open(input,'r');try{const {bytesRead}=await handle.read(header,0,32,0);if(bytesRead<32||header.subarray(0,4).toString('ascii')!=='MDMP')fail('unsupported','WinDbg inspect requires a Windows user-mode minidump (MDMP).');}finally{await handle.close();}
  const directory=join(c.appArguments.AppDataDirectory,'runtime/windbg/queries',randomUUID()),symbolDirectory=join(directory,'symbols');await mkdir(symbolDirectory,{recursive:true,mode:0o700});
  const symbols=o.symbols?await w.artifacts.capture(resolve(c.cwd,text(o.symbols,4096)),'input'):undefined;
  if(symbols){const name=basename(text(o.symbols,4096));if(!/^[a-zA-Z0-9_. -]+\.pdb$/i.test(name))fail('invalid','Symbol companion must have an ordinary .pdb filename.');await copyFile(await w.artifacts.verify(symbols),join(symbolDirectory,name),constants.COPYFILE_EXCL);}
  return windbgInstaller(c).use(async selected=>{
   const result=await runTool(c,{tool:'windbg',role:'inspect',installation:selected.id,executable:selected.executable,arguments:['-sins','-noshell','-nosqm','-netsyms:no','-failinc','-y',symbolDirectory,'-z',input,'-c',plan.commands],cwd:directory,target:target.id,nativeDeadline:true,metadata:{dumpSha256:target.binarySha256,view:plan.view,...(symbols?{symbolsSha256:symbols.sha256}:{})}}),snapshot=windbgSnapshot(result.stdout,nonce);
   const base={state:snapshot.complete?'completed':'partial',complete:snapshot.complete,target:target.id,inputSha256:target.binarySha256,...(symbols?{symbolsSha256:symbols.sha256}:{}),view:plan.view,process:result.process,elapsedMs:result.elapsedMs,diagnostics:result.diagnostics,stderr:result.stderr,warnings:snapshot.warnings,coverage:'Read-only dump observation. Runtime addresses and thread indices belong to this dump; missing memory or symbols are unknown. Local matching PDB only; no symbol server. No original process is launched or attached.'};
   if(o.output){const output=resolve(c.cwd,text(o.output,4096)),content=JSON.stringify({...base,lines:snapshot.lines},null,2)+'\n';await mkdir(dirname(output),{recursive:true,mode:0o700});await writeFile(output,content,{flag:'wx',mode:0o600});return {...base,output,bytes:Buffer.byteLength(content),totalLines:snapshot.lines.length};}
   return {...base,lines:snapshot.lines.slice(offset,offset+limit),offset,limit,totalLines:snapshot.lines.length,truncated:offset+limit<snapshot.lines.length};
  });
 },{permission:Permission.Update,options:[{flags:'--target <id>',description:'Reuse a captured minidump target'},{flags:'--view <kind>',description:'overview, stack, threads, registers, modules, memory or disassembly',defaultValue:'overview'},{flags:'--thread <index>',description:'Dump thread index (decimal)'},{flags:'--frames <count>',description:'Stack frames (1–128)'},{flags:'--address <hex>',description:'Required runtime 0x address for memory/disassembly'},{flags:'--count <count>',description:'Memory bytes (1–4096) or instructions (1–256)'},{flags:'--symbols <file>',description:'Capture a matching local PDB companion; network symbols are disabled'},{flags:'--output <file>',description:'Save the full result to a new ordinary JSON file'},{flags:'--limit <count>',description:'Maximum native lines (1–1000)',defaultValue:200},{flags:'--offset <count>',description:'Skip native output lines',defaultValue:0}]})])];
}
