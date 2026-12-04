// Installation hub settings (docs/HUB.md, Configuration).
import {CliError} from '@eyeauras/cli-factory';
import {readFile} from 'node:fs/promises';
import {isAbsolute,resolve} from 'node:path';
import {defaultHubSettings,hubSettingsPath,type HubSettings} from '../core/layout.js';
import {atomicWrite} from '../tool-runtime/store.js';
import type {HubErrorCode} from './contract.js';

/**
 * Factory's CliError accepts only codes without underscores, while the contract's HubErrorCode has them
 * ('hub.not_found', 'hub.runtime_mismatch'). The error is built with a valid code and then carries the contract code.
 */
export function hubError(code:HubErrorCode,message:string):CliError{
  const error=new CliError(message,{code:code.replace(/_(\w)/g,(_,c:string)=>c.toUpperCase())});
  Object.defineProperty(error,'code',{value:code,enumerable:true});return error;
}
export function invalid(message:string):never{throw hubError('hub.invalid',message);}

const host=(value:unknown,name:string)=>{
  if(typeof value!=='string'||!/^(?:[A-Za-z0-9.-]{1,253}|\[?[0-9A-Fa-f:.]{2,45}\]?)$/.test(value))invalid(name+' must be a host name or IP address.');
  return value as string;
};
export const port=(value:unknown,name='port')=>{
  const n=typeof value==='string'&&/^\d+$/.test(value)?Number(value):value;
  if(typeof n!=='number'||!Number.isInteger(n)||n<1||n>65532)invalid(name+' must be an integer from 1 to 65532 (Ghidra uses the next three ports).');
  return n as number;
};
export const remoteAddress=(value:unknown)=>{
  const text=String(value??''),at=text.lastIndexOf(':');
  if(at<1)invalid('Remote hub must be host:port.');
  host(text.slice(0,at),'Remote host');port(text.slice(at+1),'Remote port');return text;
};

export function validateHubSettings(value:unknown):HubSettings{
  if(!value||typeof value!=='object'||Array.isArray(value))invalid('Hub settings must be a JSON object.');
  const v=value as Record<string,unknown>;
  if(v.schema!==1)invalid('Hub settings schema must be 1.');
  if(v.hub!=='local'&&v.hub!=='remote')invalid("Hub mode must be 'local' or 'remote'.");
  const settings:HubSettings={schema:1,hub:v.hub as HubSettings['hub'],listen:host(v.listen,'Listen address'),port:port(v.port)};
  if(v.hub==='remote')settings.remote=remoteAddress(v.remote);
  else if(v.remote!==undefined)settings.remote=remoteAddress(v.remote);
  if(v.dataRoot!==undefined){if(typeof v.dataRoot!=='string'||!isAbsolute(v.dataRoot))invalid('Hub data root must be an absolute path.');settings.dataRoot=resolve(v.dataRoot as string);}
  return settings;
}

export async function readHubSettings(roaming:string):Promise<HubSettings>{
  let content:string;
  try{content=await readFile(hubSettingsPath(roaming),'utf8');}
  catch(error){if((error as NodeJS.ErrnoException).code==='ENOENT')return defaultHubSettings();throw error;}
  try{return validateHubSettings(JSON.parse(content));}
  catch(error){if(error instanceof CliError)throw error;return invalid('Hub settings at '+hubSettingsPath(roaming)+' are not valid JSON.');}
}
export async function writeHubSettings(roaming:string,settings:HubSettings){const valid=validateHubSettings(settings);await atomicWrite(hubSettingsPath(roaming),valid);return valid;}

/** Address a local client uses for its own hub: loopback unless the hub listens only on IPv6 loopback. */
export const localHubUrl=(s:HubSettings)=>s.listen==='::1'?`http://[::1]:${s.port}`:`http://127.0.0.1:${s.port}`;
export const hubUrl=(s:HubSettings)=>s.hub==='remote'?'http://'+s.remote:localHubUrl(s);
/** Fields whose change needs a restart of a running hub. */
export const restartFields=['hub','listen','port','dataRoot'] as const;
