import {readFileSync,existsSync} from 'node:fs';
import {join,isAbsolute} from 'node:path';
import {fail,object} from './model.js';
export interface RuntimeSelection {schema:1;mode:'managed'|'external';id?:string;ghidraHome:string;java:string;fingerprint:string;selectedAt:string;uninstalledAt?:string}
export const runtimeRoot=(directory:string)=>join(directory,'runtime');
export function runtimeSelection(directory:string,_analysis=directory):RuntimeSelection|undefined {
  const path=join(runtimeRoot(directory),'selection.json');if(!existsSync(path))return;
  const value=object(JSON.parse(readFileSync(path,'utf8')));
  if(!['managed','external'].includes(String(value.mode))||typeof value.java!=='string'||!isAbsolute(value.java)||typeof value.ghidraHome!=='string'||!isAbsolute(value.ghidraHome))
    fail('configuration','Runtime selection '+path+' is malformed; run insight-cli ghidra install.');
  return value as unknown as RuntimeSelection;
}
export function runtimeValues(directory:string,values:Record<string,unknown>,analysis?:string):Record<string,unknown> {
  const selected=runtimeSelection(directory,analysis);
  if(!selected)return values;
  if(selected.uninstalledAt)fail('configuration','Selected Ghidra runtime was uninstalled. Run insight-cli ghidra install.');
  if(selected.mode==='managed'&&!existsSync(join(runtimeRoot(directory),'installations',selected.id!,'ready.json')))fail('configuration','Selected managed Ghidra is not installed. Run insight-cli ghidra install.');
  return {...values,java:selected.java,ghidraHome:selected.ghidraHome};
}
