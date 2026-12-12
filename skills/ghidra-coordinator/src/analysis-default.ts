import {CliError,type CommandContext} from '@eyeauras/cli-factory';
import {lstatSync,readFileSync} from 'node:fs';
import {link,lstat,open,realpath,unlink} from 'node:fs/promises';
import {isAbsolute,join,resolve} from 'node:path';
import {randomUUID} from 'node:crypto';
import {atomicWrite,withToolLock} from './tool-runtime/store.js';
import {defaultHubDataRoot,hubPaths} from './core/layout.js';
import {readHubSettings,writeHubSettings} from './hub/settings.js';

type Context=Pick<CommandContext,'profile'|'appArguments'>;
export const analysisTrees=['workspace','materials','temp','runtime','contexts','copies','version-tracking'];
export interface StorageDefault {
  schema:1;base:string;application:string;id:string;revision:string;
}
type Marker=Omit<StorageDefault,'revision'>;
const uuid=(value:unknown)=>typeof value==='string'&&/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/.test(value);
const absent=(error:unknown)=>(error as NodeJS.ErrnoException).code==='ENOENT';
function fail(code:string,message:string):never{throw new CliError(message,{code:'storage.'+code});}
const policyPath=(c:Context)=>join(c.appArguments.RoamingAppDataDirectory,'.analysis-storage-default.json');
const markerPath=(base:string)=>join(base,'.insight-storage-root.json');
function readOwnedJson(path:string):unknown{
  if(!lstatSync(path).isFile())fail('configuration','Storage default metadata must be an ordinary file.');
  return JSON.parse(readFileSync(path,'utf8'));
}
/** A base marker names its application and id: that is how a foreign or unmounted base is recognized. */
function valid(c:Context,value:unknown):value is Marker{
  if(!value||typeof value!=='object'||Array.isArray(value))return false;
  const v=value as Marker;
  return v.schema===1&&v.application===c.appArguments.AppName&&uuid(v.id)&&
    typeof v.base==='string'&&isAbsolute(v.base)&&v.base===resolve(v.base)&&!/[\0\r\n]/.test(v.base);
}
/**
 * Directory of the installation-wide `.cache` (binaries downloaded from the hub): next to the profiles on the storage
 * default base when one is set (an external disk stays the only data disk), else the installation's roaming directory.
 */
export function cacheBase(c:Context):string{
  const configured=storageDefault(c);
  return configured?join(configured.base,c.appArguments.AppName):c.appArguments.RoamingAppDataDirectory;
}
/** Storage control metadata, independent of Factory's profile/settings document. */
export function storageDefault(c:Context):StorageDefault|undefined{
  let value:unknown;
  try{value=readOwnedJson(policyPath(c));}
  catch(error){if(absent(error))return;fail('configuration','Installation storage default is unreadable; preserve its control metadata.');}
  if(!valid(c,value)||!uuid((value as StorageDefault).revision))fail('configuration','Installation storage default failed its application binding.');
  return value as StorageDefault;
}
export function validateStorageDefault(c:Context,value:StorageDefault):void{
  try{
    if(!valid(c,value)||!uuid(value.revision))throw Error('binding');
    const st=lstatSync(value.base),marker=readOwnedJson(markerPath(value.base));
    if(!st.isDirectory()||!valid(c,marker)||marker.id!==value.id||marker.base!==value.base)throw Error('binding');
  }catch{fail('unavailable','Installation analysis storage is missing or changed; mount its original volume. No fallback was created.');}
}
/** This application's marker on a base, or undefined when the base carries none (for example, an unmounted volume). */
export function storageBaseMarker(c:Context,base:string):Marker|undefined{
  try{const marker=readOwnedJson(markerPath(base));return valid(c,marker)&&marker.base===base?marker:undefined;}catch{return;}
}
/** Preserve pre-existing local analysis until it is explicitly migrated. */
export function legacyAnalysis(c:Context):boolean{
  return analysisTrees.some(tree=>{try{return !lstatSync(join(c.appArguments.AppDataDirectory,tree)).isSymbolicLink();}catch(error){if(absent(error))return false;throw error;}});
}
export function inheritedStorage(c:Context):StorageDefault|undefined{
  if(c.profile.values.analysisDirectory!==undefined||legacyAnalysis(c))return;
  return storageDefault(c);
}
export async function checkStorageDefaultBase(c:Context,base:string):Promise<void>{
  let marker:unknown;
  try{marker=readOwnedJson(markerPath(base));}catch(error){if(absent(error))return;fail('binding','Storage base ownership metadata is unreadable; preserve it.');}
  if(!valid(c,marker)||marker.base!==base)fail('binding','Storage base belongs to another application/control root; no data was adopted.');
}
/** Claim an existing base directory for this application, or return its existing claim. */
export async function claimStorageBase(c:Context,base:string):Promise<Marker>{
  await checkStorageDefaultBase(c,base);
  try{return readOwnedJson(markerPath(base)) as Marker;}
  catch(error){
    if(!absent(error))throw error;
    const marker:Marker={schema:1,base,application:c.appArguments.AppName,id:randomUUID()};
    const temporary=markerPath(base)+'.new-'+randomUUID(),file=await open(temporary,'wx',0o600);
    try{
      try{await file.writeFile(JSON.stringify(marker)+'\n');await file.sync();}finally{await file.close();}
      try{await link(temporary,markerPath(base));return marker;}
      catch(e){if((e as NodeJS.ErrnoException).code!=='EEXIST')throw e;}
    }finally{await unlink(temporary);}
    // Another process claimed the base first: its marker is the claim.
    await checkStorageDefaultBase(c,base);return readOwnedJson(markerPath(base)) as Marker;
  }
}
export async function writeStorageDefault(c:Context,base:string,revision:string=randomUUID(),expected?:string|null):Promise<{state:'configured'|'superseded';base:string|null;revision:string|null;binding?:StorageDefault}>{
  return withToolLock(c.appArguments.RoamingAppDataDirectory,'analysis-storage-default',async()=>{
    const current=storageDefault(c);
    if(current?.revision===revision){if(current.base!==base)fail('binding','Storage default intent changed.');return {state:'configured',base,revision,binding:current};}
    // A resumed migration must never overwrite a later user's default selection.
    if(expected!==undefined&&(current?.revision??null)!==expected)return {state:'superseded',base:current?.base??null,revision:current?.revision??null};
    const st=await lstat(base);
    if(!st.isDirectory()||await realpath(base)!==base)fail('path','Choose an existing ordinary storage base directory.');
    const roaming=c.appArguments.RoamingAppDataDirectory,settings=await readHubSettings(roaming);
    const implicitHub=settings.hub==='local'&&!settings.dataRoot;
    // On an unmounted volume, ENOENT cannot distinguish a new installation from an existing hub.
    if(implicitHub&&current)validateStorageDefault(c,current);
    const marker=await claimStorageBase(c,base);
    const next={...marker,revision};
    if(process.platform!=='win32'){const dir=await open(base,'r');try{await dir.sync();}finally{await dir.close();}}
    // Changing the profile default must not switch an existing local hub to an empty database.
    if(implicitHub&&current?.base!==base){
      const dataRoot=defaultHubDataRoot(roaming,current?.base,c.appArguments.AppName);
      const db=await lstat(hubPaths(dataRoot).db).catch(error=>{if(!absent(error))throw error;});
      if(db)await writeHubSettings(roaming,{...settings,dataRoot,requireExistingDatabase:true});
    }
    await atomicWrite(policyPath(c),next);
    return {state:'configured',base,revision,binding:next};
  },(c as CommandContext).signal);
}
