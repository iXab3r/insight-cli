import {fileURLToPath} from 'node:url';
import {CliError} from '@eyeauras/cli-factory';
import {isAbsolute} from 'node:path';
/** For reviewed native helper execs started inside an adapter worker, never an external target. */
export async function inheritedDeadlineEnvironment(deadlineUnixSeconds:number,receipts:string){
 if(process.platform!=='darwin'||process.arch!=='arm64'||!Number.isInteger(deadlineUnixSeconds)||deadlineUnixSeconds<=Date.now()/1000||deadlineUnixSeconds>Date.now()/1000+600||!isAbsolute(receipts))throw new CliError('Invalid inherited native deadline.',{code:'tool.configuration'});
 const library=fileURLToPath(new URL('../../../runtime/native/deadline-alarm-darwin-universal.dylib',import.meta.url));
 if(library.includes(':'))throw new CliError('Inherited deadline library has an unsupported loader path.',{code:'tool.binding'});
 return {DYLD_INSERT_LIBRARIES:library,INSIGHT_NATIVE_DEADLINE_UNIX_SECONDS:String(deadlineUnixSeconds),INSIGHT_NATIVE_DEADLINE_RECEIPTS:receipts};
}
/** Internal, first-party exec helper. No service or timer in the owner is needed after exec. */
export async function deadlineLaunch(executable:string,args:string[],timeoutMs:number){
 if(process.platform==='linux'&&process.arch==='x64'){
  if(!Number.isInteger(timeoutMs)||timeoutMs<1000||timeoutMs>600000)throw new CliError('Native deadline must be 1–600 seconds.',{code:'tool.configuration'});
  const helper=fileURLToPath(new URL('../../../runtime/native/child-deadline-linux-x64',import.meta.url));
  return {executable:helper,arguments:[String(Math.ceil(timeoutMs/1000)),String(process.pid),executable,...args]};
 }
 if(process.platform!=='darwin'||process.arch!=='arm64')throw new CliError('A packaged native deadline is unavailable on this host.',{code:'tool.unsupported'});
 if(!Number.isInteger(timeoutMs)||timeoutMs<1000||timeoutMs>600000)throw new CliError('Native deadline must be between one and 600 seconds.',{code:'tool.configuration'});
 const helper=fileURLToPath(new URL('../../../runtime/native/deadline-exec-darwin-arm64',import.meta.url));
 return {executable:helper,arguments:[String(Math.ceil(timeoutMs/1000)),'--',executable,...args]};
}
