// What the stored Listing covers, and its preparation for imports without analysis and memory dumps (#213).
import {command,Permission,type CommandContext,type CommandDefinition} from '@eyeauras/cli-factory';
import {selectedOptions} from './arguments.js';
import {fail,object,text} from './model.js';
import {scope,type Research} from './research.js';
import type {Scope} from './core/coordinator.js';
import type {PrepareRequest} from './native/contract.js';

const range=/^(?:0x)?[0-9a-f]+-(?:0x)?[0-9a-f]+$/i;
/** Comma-separated memory block names or inclusive START-END ranges. */
export function regions(value:unknown,flag:string):string[] {
  if(value===undefined)return [];
  const items=text(value,16384).split(',').map(item=>item.trim()).filter(Boolean);
  if(!items.length)fail('invalid',`${flag} names memory blocks or START-END ranges, separated by commas.`);
  for(const item of items)if(item.length>256||!range.test(item)&&/[\s\0]/.test(item))
    fail('invalid',`${flag}: ${item.slice(0,64)} is neither a memory block name nor a START-END range.`);
  return items;
}

/** The command that prepares the Listing of this context, as open and searches name it. */
export const prepareCommand=(s:Scope)=>`insight-cli ghidra analysis coverage --session ${s.session} --target ${s.target}, then ghidra analysis prepare --session ${s.session} --target ${s.target} [--exclude <packer sections>] and ghidra merge`;

/**
 * The Listing state an agent must see before it trusts an empty answer: only a program that is neither analyzed nor
 * prepared reports one (open, status, an empty xrefs page). Undefined otherwise.
 */
export function sparseListing(coverage:unknown,s:Scope){
  const c=object(coverage);
  if(c.state!=='sparse')return;
  return {state:'sparse',analyzed:false,instructions:c.instructions,executableBytes:c.executable_bytes,
    warning:'Ghidra has not analyzed this program: instruction search, xrefs, defined strings and function bodies see almost nothing, so an empty result is not evidence of absence.',
    next:prepareCommand(s)};
}

export function preparationCommands(research:(c:CommandContext)=>Research):CommandDefinition[]{return [
  command('analysis','Analysis observations',[
    command('coverage','What the stored Listing covers: analyzed or prepared state, instructions vs executable bytes, degenerate function bodies and, with --blocks, per memory block with its x64 exception-directory (.pdata) entries',
      async({options:o},c)=>{const s=scope(o);return {...s,...object(await research(c).read(s,'/listing_coverage',{blocks:o.blocks===true}))};},
      {permission:Permission.ReadOnly,options:[...selectedOptions,{flags:'--blocks',description:'Also report every memory block: permissions, instructions, functions, degenerate bodies and .pdata entries (packer/loader sections usually have none)'}],
        examples:['ghidra analysis coverage --session S --target T --blocks']}),
    command('prepare','Define the Listing of selected executable ranges in the working copy: disassemble from .pdata entries, function entries and exports, fix one-byte function bodies, then auto-analyze those ranges only. Publish with ghidra merge',
      async({options:o},c)=>{
        const s=scope(o),analysis=o.analysis===undefined?'default':text(o.analysis);
        if(analysis!=='default'&&analysis!=='none')fail('invalid','--analysis is default or none.');
        const request:PrepareRequest={include:regions(o.include,'--include'),exclude:regions(o.exclude,'--exclude'),analysis};
        return research(c).prepare(s,request);
      },{permission:Permission.Update,options:[...selectedOptions,
        {flags:'--include <regions>',description:'Memory blocks or inclusive START-END ranges, comma-separated (default: every initialized executable block)'},
        {flags:'--exclude <regions>',description:'Packer/loader blocks or ranges to leave out, comma-separated (e.g. .vmp0,.vmp1)'},
        {flags:'--analysis <mode>',description:'default: Ghidra auto-analysis of the selection after disassembly; none: disassembly and function bodies only (fast)'}],
        examples:['ghidra analysis prepare --session S --target T --exclude .vmp0,.vmp1','ghidra analysis prepare --session S --target T --include .text --analysis none']}),
  ]),
];}
