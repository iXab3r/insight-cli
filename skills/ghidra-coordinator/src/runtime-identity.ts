// What a client and a hub's Ghidra Server must share (#161): the Ghidra version, which fixes the server protocol and
// the database formats. Read from application.properties; installations are never hashed, so the same version
// matches on every machine and operating system.
import {readFileSync} from 'node:fs';
import {join} from 'node:path';
import {fail} from './model.js';

export const supportedGhidraVersion = '12.1.4';
export function runtimeIdentity(ghidraHome:string):string{
  const properties=readFileSync(join(ghidraHome,'Ghidra','application.properties'),'utf8');
  const version=/^application.version=(.+)$/m.exec(properties)?.[1]?.trim();
  if(!version)fail('configuration','Ghidra application.properties names no version.');
  return 'ghidra-'+version;
}
/** An identity recorded by an older version: a hash of the whole installation, which compares with nothing. */
export const installationHash=(identity:unknown):boolean=>typeof identity==='string'&&/^[a-f0-9]{64}$/.test(identity);
/** The identity of a recorded runtime: an older installation hash is read again from its Ghidra home, if still there. */
export function currentIdentity(recorded:{ghidraHome:string;fingerprint:string}):string{
  if(!installationHash(recorded.fingerprint))return recorded.fingerprint;
  try{return runtimeIdentity(recorded.ghidraHome);}catch{return recorded.fingerprint;}
}
