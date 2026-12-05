import {readFileSync,existsSync} from 'node:fs';
import {join} from 'node:path';
import {fail} from './model.js';
export interface RuntimeSelection {schema:1;mode:'managed'|'external';id?:string;ghidraHome:string;java:string;fingerprint:string;selectedAt:string;uninstalledAt?:string}
export const runtimeRoot=(directory:string)=>join(directory,'runtime');
export function runtimeSelection(directory:string,_analysis=directory):RuntimeSelection|undefined {
  const path=join(runtimeRoot(directory),'selection.json');if(!existsSync(path))return;
  return JSON.parse(readFileSync(path,'utf8')) as RuntimeSelection;
}
export function runtimeValues(directory:string,values:Record<string,unknown>,analysis?:string):Record<string,unknown> {
  const selected=runtimeSelection(directory,analysis);
  if(!selected)return values;
  if(selected.uninstalledAt)fail('configuration','Selected Ghidra runtime was uninstalled. Run insight-cli ghidra install.');
  return {...values,java:selected.java,ghidraHome:selected.ghidraHome};
}
