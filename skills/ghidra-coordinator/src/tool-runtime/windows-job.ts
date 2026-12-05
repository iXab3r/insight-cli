import {fileURLToPath} from 'node:url';
import {join,isAbsolute} from 'node:path';
import {CliError} from '@eyeauras/cli-factory';
import {atomicWrite,readJson} from './store.js';
import {processIdentity} from './identity.js';
/** The owner's birth identity is probed once per process. */
let ownerIdentity:ReturnType<typeof processIdentity>|undefined;
/** Stock Windows PowerShell loads the packaged first-party Job Object executor; no runtime compiler. */
export async function windowsJobLaunch(root:string,nonce:string,executable:string,args:string[],cwd:string,timeoutMs:number,options:{observedSubject?:{pid:number;birth:string};nativeMutex?:'procmon';nativeRegistry?:'procmon'}={}){
 if(process.platform!=='win32'||!Number.isInteger(timeoutMs)||timeoutMs<1000||timeoutMs>600000)throw new CliError('Owned Windows job deadline must be 1–600 seconds.',{code:'tool.configuration'});
 const native=fileURLToPath(new URL('../../../runtime/native/windows-job/',import.meta.url));
 const identity=await (ownerIdentity??=processIdentity(process.pid).then(value=>{if(!value)ownerIdentity=undefined;return value;},error=>{ownerIdentity=undefined;throw error;})),system=process.env.SystemRoot??process.env.WINDIR;
 if(!identity?.strong||!/^\d+$/.test(identity.birth)||!system||!isAbsolute(system))throw new CliError('Windows owner birth identity or system directory is unavailable.',{code:'tool.process.unverified'});
 if(options.observedSubject&&(!Number.isSafeInteger(options.observedSubject.pid)||options.observedSubject.pid<1||!/^\d+$/.test(options.observedSubject.birth)))throw new CliError('Borrowed Windows subject identity is invalid.',{code:'tool.process.unverified'});
 let registry:{}|{registryShim:string;registryShimSha256:string}={};
 if(options.nativeRegistry){const registryShim=join(native,'../insight-registry-win-x64.dll'),proof=await readJson<{sha256:string}>(join(native,'../windows-registry.provenance.json'));if(!proof)throw new CliError('Private Windows registry helper provenance is missing.',{code:'tool.binding'});registry={registryShim,registryShimSha256:proof.sha256};}
 const specification=join(root,'job-specification.json');await atomicWrite(specification,{schema:1,nonce,executable,arguments:args,cwd,timeoutMs,ownerPid:process.pid,ownerBirthTicks:identity.birth,...registry,...(options.observedSubject?{observedPid:options.observedSubject.pid,observedBirthTicks:options.observedSubject.birth}:{}),...(options.nativeMutex?{nativeMutex:'Local\\insight-cli-procmon-capture'}:{})});
 return {executable:join(system,'System32/WindowsPowerShell/v1.0/powershell.exe'),arguments:['-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',join(native,'windows-job.ps1'),'-Specification',specification]};
}
export async function windowsJobResult(root:string,nonce:string){
 const result=await readJson<{schema:number;nonce:string;launcherPid:number;phase:string;childExitCode:number;childPid:number;childBirthTicks:string}>(join(root,'job-result.json'));
 if(!result||result.nonce!==nonce||!['completed','timeout','owner_lost'].includes(result.phase)||!Number.isSafeInteger(result.childExitCode))throw new CliError('Owned Windows job result is missing; no successful outcome was assumed.',{code:'tool.process.unverified'});
 return result;
}
