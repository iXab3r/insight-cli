import {fail} from './model.js';

/** Initial import/analysis budget in milliseconds: execution policy, deliberately separate from immutable program load settings. */
export function ghidraBudget(values:Record<string,unknown>):number {
  const value=values.initialImportSeconds===undefined?3600:values.initialImportSeconds;
  if(typeof value!=='number'&&(typeof value!=='string'||!/^\d+$/.test(value)))fail('configuration','initialImportSeconds must be an integer number of seconds.');
  const seconds=Number(value);
  if(!Number.isSafeInteger(seconds)||seconds<1||seconds>86400)fail('configuration','initialImportSeconds must be between 1 and 86400 seconds.');
  return seconds*1000;
}
