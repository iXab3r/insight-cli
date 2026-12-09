// What the stored Listing covers, and Ghidra's auto-analysis of the program or of selected ranges (#213).
import {command,Permission,type CommandContext,type CommandDefinition} from '@eyeauras/cli-factory';
import {selectedOptions} from './arguments.js';
import {fail,object,text} from './model.js';
import {scope,type Research} from './research.js';
import type {Scope} from './core/coordinator.js';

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

/**
 * The Listing state an agent must see before it trusts an empty answer: only a program Ghidra has not analyzed reports
 * one (open, status, an empty xrefs page). Undefined otherwise.
 */
export function sparseListing(coverage:unknown,s:Scope){
  const c=object(coverage);
  if(c.state!=='sparse')return;
  return {state:'sparse',analyzed:false,instructions:c.instructions,executableBytes:c.executable_bytes,
    warning:'Ghidra has not analyzed this program: instruction search, xrefs, defined strings and function bodies see almost nothing, so an empty result is not evidence of absence.',
    next:`insight-cli ghidra analysis coverage --session ${s.session} --target ${s.target} --blocks shows what each memory block holds; ghidra analysis run (whole program, or --include/--exclude blocks) then ghidra merge defines it for everyone`};
}

export function coverageCommands(research:(c:CommandContext)=>Research):CommandDefinition[]{return [
  command('analysis','Analysis observations',[
    command('coverage','What the stored Listing covers: Ghidra\'s Analyzed flag, instructions vs executable bytes, functions with one-byte or undefined bodies and, with --blocks, the same per memory block',
      async({options:o},c)=>{const s=scope(o);return {...s,...object(await research(c).read(s,'/listing_coverage',{blocks:o.blocks===true}))};},
      {permission:Permission.ReadOnly,options:[...selectedOptions,{flags:'--blocks',description:'Also report every memory block: permissions, instructions, functions and degenerate bodies'}],
        examples:['ghidra analysis coverage --session S --target T --blocks']}),
    command('run','Run Ghidra auto-analysis on the whole program or only on selected blocks/ranges, in the working copy without a time limit; publish with ghidra merge',
      async({options:o},c)=>research(c).analyze(scope(o),{include:regions(o.include,'--include'),exclude:regions(o.exclude,'--exclude')}),
      {permission:Permission.Update,options:[...selectedOptions,
        {flags:'--include <regions>',description:'Memory blocks or inclusive START-END ranges, comma-separated (default: the whole program)'},
        {flags:'--exclude <regions>',description:'Memory blocks or ranges left out, comma-separated'}],
        examples:['ghidra analysis run --session S --target T','ghidra analysis run --session S --target T --include .text','ghidra analysis run --session S --target T --exclude .vmp0,.vmp1']}),
  ]),
];}
