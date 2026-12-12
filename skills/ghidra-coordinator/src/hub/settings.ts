// Installation hub settings (docs/HUB.md, Configuration).
import {CliError} from '@eyeauras/cli-factory';
import {readFile} from 'node:fs/promises';
import {isIP} from 'node:net';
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

/** A host name or IP address; IPv6 may be bracketed. Returns it unbracketed. */
const host=(value:unknown,name:string)=>{
  const text=typeof value==='string'?value:'',bare=/^\[.*\]$/.test(text)?text.slice(1,-1):text;
  if(!(isIP(bare)===6||(bare===text&&(isIP(text)===4||/^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)*$/.test(text)))))
    invalid(name+' must be a host name or IP address.');
  return bare;
};
/** True for an all-zero (wildcard) IPv4 or IPv6 address. */
export const isWildcard=(address:string)=>{const a=address.replace(/^\[|\]$/g,'');return isIP(a)!==0&&!/[1-9a-fA-F]/.test(a.replace(/^::ffff:/i,''));};
/**
 * The hub listen address: a concrete host. Ghidra Server advertises the address it binds to its clients, so a wildcard
 * (0.0.0.0, ::) would be handed to remote machines as an address to dial; it is refused.
 */
export const listenAddress=(value:unknown)=>{
  const address=host(value,'Listen address');
  if(isWildcard(address))invalid(`Listen address ${address} is a wildcard; use a concrete address: 127.0.0.1 for this machine only, or this machine's address on the shared network (e.g. its Tailscale IP).`);
  return address;
};
/** `host` for use in a URL: IPv6 is bracketed. */
export const urlHost=(address:string)=>isIP(address)===6?'['+address+']':address;
export const port=(value:unknown,name='port')=>{
  const n=typeof value==='string'&&/^\d+$/.test(value)?Number(value):value;
  if(typeof n!=='number'||!Number.isInteger(n)||n<1||n>65532)invalid(name+' must be an integer from 1 to 65532 (Ghidra uses the next three ports).');
  return n as number;
};
/** `host:port` of a remote hub; an IPv6 host is bracketed (`[fd7a::1]:13100`). */
export const remoteAddress=(value:unknown)=>{
  const text=String(value??''),at=text.lastIndexOf(':'),hostPart=text.slice(0,at);
  if(at<1)invalid('Remote hub must be host:port.');
  if(hostPart.includes(':')&&!/^\[.*\]$/.test(hostPart))invalid('Remote hub must be host:port with an IPv6 host in brackets, e.g. [fd7a::1]:13100.');
  host(hostPart,'Remote host');port(text.slice(at+1),'Remote port');return text;
};

export const minutes=(value:unknown)=>{
  const n=typeof value==='string'&&/^\d+$/.test(value)?Number(value):value;
  if(typeof n!=='number'||!Number.isInteger(n)||n<1)invalid('Ghidra idle minutes must be a positive integer.');
  return n as number;
};

export function validateHubSettings(value:unknown):HubSettings{
  if(!value||typeof value!=='object'||Array.isArray(value))invalid('Hub settings must be a JSON object.');
  const v=value as Record<string,unknown>;
  if(v.schema!==1)invalid('Hub settings schema must be 1.');
  if(v.hub!=='local'&&v.hub!=='remote')invalid("Hub mode must be 'local' or 'remote'.");
  const settings:HubSettings={schema:1,hub:v.hub as HubSettings['hub'],listen:listenAddress(v.listen),port:port(v.port)};
  if(v.hub==='remote')settings.remote=remoteAddress(v.remote);
  else if(v.remote!==undefined)settings.remote=remoteAddress(v.remote);
  if(v.dataRoot!==undefined){if(typeof v.dataRoot!=='string'||!isAbsolute(v.dataRoot))invalid('Hub data root must be an absolute path.');settings.dataRoot=resolve(v.dataRoot as string);}
  if(settings.dataRoot&&v.requireExistingDatabase===true)settings.requireExistingDatabase=true;
  if(v.ghidraIdleMinutes!==undefined)settings.ghidraIdleMinutes=minutes(v.ghidraIdleMinutes);
  return settings;
}

/** Our own file, written validated by writeHubSettings: reading only parses it. */
export async function readHubSettings(roaming:string):Promise<HubSettings>{
  let content:string;
  try{content=await readFile(hubSettingsPath(roaming),'utf8');}
  catch(error){if((error as NodeJS.ErrnoException).code==='ENOENT')return defaultHubSettings();throw error;}
  try{return JSON.parse(content) as HubSettings;}
  catch{return invalid('Hub settings at '+hubSettingsPath(roaming)+' are not valid JSON.');}
}
export async function writeHubSettings(roaming:string,settings:HubSettings){const valid=validateHubSettings(settings);await atomicWrite(hubSettingsPath(roaming),valid);return valid;}

/**
 * Loopback address of an own hub listening on `listen`. The hub always binds the loopback of its address family next to
 * the configured address (server.ts hubAddresses), so local clients, `hub status` and `hub stop` dial this.
 */
export const localDialHost=(listen:string)=>isIP(listen.replace(/^\[|\]$/g,''))===6?'::1':'127.0.0.1';
/** Address a local client uses for its own hub: the loopback of the listen address's family. */
export const localHubUrl=(s:Pick<HubSettings,'listen'|'port'>)=>`http://${urlHost(localDialHost(s.listen))}:${s.port}`;
export const hubUrl=(s:HubSettings)=>s.hub==='remote'?'http://'+s.remote:localHubUrl(s);
/** Fields whose change needs a restart of a running hub. */
export const restartFields=['hub','listen','port','dataRoot','ghidraIdleMinutes'] as const;
/**
 * An S3 object key (#189): 1-1024 characters without control characters or backslashes, `/`-separated segments that are
 * neither empty nor `.` or `..`, so a key is also a relative path when a prefix is downloaded as a folder.
 */
export function objectKey(value:unknown):string{
  const key=typeof value==='string'?value:'';
  if(!key||key.length>1024||/[\0-\x1f\x7f\\]/.test(key)||key.split('/').some(s=>!s||s==='.'||s==='..'))
    invalid('Object key must be 1-1024 characters of non-empty /-separated segments, without control characters, backslashes, . or ..');
  return key;
}
/**
 * A target's human-readable build version: trimmed, case kept, 1-128 printable characters; empty clears it (null).
 * It names the binary's product build, not a Ghidra version.
 */
export function versionLabel(value:unknown):string|null{
  if(value===null)return null;
  if(typeof value!=='string')invalid('versionLabel must be a string or null.');
  const label=(value as string).trim();if(!label)return null;
  if(label.length>128||/[\0-\x1f\x7f]/.test(label))invalid('versionLabel must be at most 128 printable characters.');
  return label;
}
/** A target tag: trimmed and lower-cased, 1-64 of a-z 0-9 . _ - + : starting with a letter or digit. */
export function targetTag(value:unknown):string{
  const tag=typeof value==='string'?value.trim().toLowerCase():'';
  if(!/^[a-z0-9][a-z0-9._+:-]{0,63}$/.test(tag))invalid(`Tag ${JSON.stringify(value)} must be 1-64 of a-z 0-9 . _ - + : starting with a letter or digit.`);
  return tag;
}
