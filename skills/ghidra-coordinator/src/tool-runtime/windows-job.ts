import {fileURLToPath} from 'node:url';
import {join} from 'node:path';
import {CliError} from '@eyeauras/cli-factory';
import {atomicWrite,readJson} from './store.js';
import {windowsHelper} from './windows-helper.js';
/**
 * The packaged Windows helper runs the child in an owned Job Object. Its owner is its parent, this process: the
 * helper holds a handle to it and ends the job when the owner exits.
 */
export async function windowsJobLaunch(root:string,nonce:string,executable:string,args:string[],cwd:string,timeoutMs:number,options:{observedSubject?:{pid:number;birth:string};nativeMutex?:'procmon';nativeRegistry?:'procmon'}={}){
 if(process.platform!=='win32'||!Number.isInteger(timeoutMs)||timeoutMs<1000||timeoutMs>600000)throw new CliError('Owned Windows job deadline must be 1–600 seconds.',{code:'tool.configuration'});
 if(options.observedSubject&&(!Number.isSafeInteger(options.observedSubject.pid)||options.observedSubject.pid<1||!/^\d+$/.test(options.observedSubject.birth)))throw new CliError('Borrowed Windows subject identity is invalid.',{code:'tool.process.unverified'});
 const registryShim=options.nativeRegistry?fileURLToPath(new URL('../../../runtime/native/insight-registry-win-x64.dll',import.meta.url)):undefined;
 const specification=join(root,'job-specification.json');await atomicWrite(specification,{schema:2,nonce,executable,arguments:args,cwd,timeoutMs,...(registryShim?{registryShim}:{}),...(options.observedSubject?{observedPid:options.observedSubject.pid,observedBirthTicks:options.observedSubject.birth}:{}),...(options.nativeMutex?{nativeMutex:'Local\\insight-cli-procmon-capture'}:{})});
 return {executable:windowsHelper,arguments:['job',specification]};
}
export async function windowsJobResult(root:string,nonce:string){
 const result=await readJson<{schema:number;nonce:string;launcherPid:number;phase:string;childExitCode:number;childPid:number;childBirthTicks:string}>(join(root,'job-result.json'));
 if(!result||result.nonce!==nonce||!['completed','timeout','owner_lost'].includes(result.phase)||!Number.isSafeInteger(result.childExitCode))throw new CliError('Owned Windows job result is missing; no successful outcome was assumed.',{code:'tool.process.unverified'});
 return result;
}
