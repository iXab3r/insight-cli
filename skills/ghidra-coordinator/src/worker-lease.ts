import {AsyncLocalStorage} from 'node:async_hooks';

/**
 * Command-scoped holds on context worker idle leases. A command acquires a hold when it first uses a worker,
 * renews it every minute while it runs and releases it when it ends; the worker's idle time starts at that
 * release. A held worker never retires. Lease failures never change a command's outcome.
 */
interface Held {renew:()=>Promise<unknown>;release:()=>Promise<unknown>;timer:NodeJS.Timeout;holder?:string}
const scope=new AsyncLocalStorage<Map<string,Held>>();
/** Must stay well below the worker's hold expiry (three minutes). */
export const leaseHeartbeatMs=60000;

export async function withWorkerLeases<T>(action:()=>Promise<T>):Promise<T>{
  const held=new Map<string,Held>();
  try{return await scope.run(held,action);}
  finally{
    for(const lease of held.values())clearInterval(lease.timer);
    await Promise.all([...held.values()].map(lease=>lease.release().catch(()=>{})));
  }
}
export function inWorkerLeaseScope(){return scope.getStore()!==undefined;}
export function workerLeaseHeld(key:string){return scope.getStore()?.has(key)===true;}
/** The worker-side identity of this command's hold, when it has one. */
export function workerLeaseHolder(key:string){return scope.getStore()?.get(key)?.holder;}
/** Keep a worker held for the rest of the current command. Outside a command nothing is retained. */
export function holdWorkerLease(key:string,lease:{renew:()=>Promise<unknown>;release:()=>Promise<unknown>;holder?:string}){
  const held=scope.getStore();if(!held)return;
  const previous=held.get(key);
  if(previous){clearInterval(previous.timer);void previous.release().catch(()=>{});}
  const timer=setInterval(()=>{void lease.renew().catch(()=>{});},leaseHeartbeatMs);timer.unref();
  held.set(key,{...lease,timer});
}
/** Release this command's hold now (for example before asking the worker to stop). */
export async function releaseWorkerLease(key:string){
  const held=scope.getStore(),lease=held?.get(key);if(!lease)return;
  clearInterval(lease.timer);held!.delete(key);await lease.release().catch(()=>{});
}
/** A stopped worker needs no further renewal or release in this command. */
export function dropWorkerLease(key:string){
  const held=scope.getStore(),lease=held?.get(key);if(!lease)return;
  clearInterval(lease.timer);held!.delete(key);
}
