import {command,Permission,type CommandContext,type CommandDefinition} from '@eyeauras/cli-factory';
import {scope,number,type Research} from './research.js';
import {object,fail} from './model.js';
import {selectedOptions} from './arguments.js';

/** Ghidra's navigation diagnostic: shape only. */
export function navigationResult(raw:unknown){
 const value=object(raw);
 for(const key of ['scan','functions','instructions','references','definedData'])object(value[key]);
 if(typeof value.assessment!=='string'||!Array.isArray(value.recommendations))fail('partial','Malformed navigation diagnostic.');
 return value;
}
export function contextDiagnosticCommands(research:(c:CommandContext)=>Research):CommandDefinition[]{return [
 command('analysis','Analysis observations',[command('navigation','Inspect bounded navigation metadata; ready is not analysis completeness',({options:o},c)=>research(c).navigation(scope(o),number(o.maxScan??10000,200000,1)),{permission:Permission.ReadOnly,options:[...selectedOptions,{flags:'--max-scan <count>',description:'Maximum visited metadata inputs across all samples, 1–200000',defaultValue:10000}]})]),
 ];}
