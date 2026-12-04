import {command,Permission,type CommandContext,type CommandDefinition} from '@eyeauras/cli-factory';
import {scope,number,type Research} from './research.js';
import {object,fail} from './model.js';
import {selectedOptions} from './arguments.js';

export function navigationResult(raw:unknown,maximum:number){
 const value=object(raw),scan=object(value.scan),functions=object(value.functions);
 const samples=['functions','instructions','references','definedData'].map(key=>object(value[key]));
 if(samples.some(row=>!Number.isSafeInteger(row.sampled)||Number(row.sampled)<0||Number(row.sampled)>128||typeof row.complete!=='boolean')||
  !Number.isSafeInteger(scan.visited)||Number(scan.visited)!==samples.reduce((n,row)=>n+Number(row.sampled),0)||Number(scan.visited)>maximum||scan.maximum!==maximum||scan.sampleLimitPerCategory!==128||typeof scan.complete!=='boolean'||scan.complete!==samples.every(row=>row.complete)||!['budget','sample_limit','exhausted'].includes(String(scan.reason))||
  !Number.isSafeInteger(functions.oneByteBodies)||Number(functions.oneByteBodies)<0||Number(functions.oneByteBodies)>Number(functions.sampled)||!Number.isSafeInteger(functions.entriesWithInstructions)||Number(functions.entriesWithInstructions)<0||Number(functions.entriesWithInstructions)>Number(functions.sampled)||!Number.isSafeInteger(functions.bodyBytes)||Number(functions.bodyBytes)<0||
  !Number.isSafeInteger(samples[3]!.strings)||Number(samples[3]!.strings)<0||Number(samples[3]!.strings)>Number(samples[3]!.sampled)||!['sparse-metadata','no-code-observed','observed-metadata'].includes(String(value.assessment))||!Array.isArray(value.recommendations)||value.recommendations.some(v=>typeof v!=='string')||object(value.read_only??{}).modification_unchanged!==true)fail('partial','Malformed navigation diagnostic.');
 return value;
}
export function contextDiagnosticCommands(research:(c:CommandContext)=>Research):CommandDefinition[]{return [
 command('analysis','Analysis observations',[command('navigation','Inspect bounded navigation metadata; ready is not analysis completeness',({options:o},c)=>research(c).navigation(scope(o),number(o.maxScan??10000,200000,1)),{permission:Permission.ReadOnly,options:[...selectedOptions,{flags:'--max-scan <count>',description:'Maximum visited metadata inputs across all samples, 1–200000',defaultValue:10000}]})]),
 ];}
