import {command,Permission,type CommandContext,type CommandDefinition} from '@eyeauras/cli-factory';
import {scope,number,type Research} from './research.js';
import {selectedOptions} from './arguments.js';

export function contextDiagnosticCommands(research:(c:CommandContext)=>Research):CommandDefinition[]{return [
 command('analysis','Analysis observations',[command('navigation','Inspect navigation metadata; ready is not analysis completeness',({options:o},c)=>research(c).navigation(scope(o),o.maxScan===undefined?undefined:number(o.maxScan,2147483647,1)),{permission:Permission.ReadOnly,options:[...selectedOptions,{flags:'--max-scan <count>',description:'Maximum visited metadata inputs (default: all)'}]})]),
 ];}
