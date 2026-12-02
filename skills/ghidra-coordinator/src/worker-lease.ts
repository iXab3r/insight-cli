import {AsyncLocalStorage} from 'node:async_hooks';

/**
 * Command-scoped renewal of context worker idle leases. A worker cools down after its idle time counted from
 * the last renewal, so the coordinator renews when a command first uses a worker, every minute while the
 * command runs and once more when the command ends. Renewal failures never change a command's outcome.
 */
interface Held {renew:()=>Promise<unknown>;timer:NodeJS.Timeout}
const scope=new AsyncLocalStorage<Map<string,Held>>();
export const leaseHeartbeatMs=60000;

export async function withWorkerLeases<T>(action:()=>Promise<T>):Promise<T>{
  const held=new Map<string,Held>();
  try{return await scope.run(held,action);}
  finally{
    for(const lease of held.values())clearInterval(lease.timer);
    // The idle period starts when the command ends.
    await Promise.all([...held.values()].map(lease=>lease.renew().catch(()=>{})));
  }
}
/** Keep a worker leased for the rest of the current command. Outside a command scope nothing is retained. */
export function holdWorkerLease(key:string,renew:()=>Promise<unknown>){
  const held=scope.getStore();if(!held)return;
  const previous=held.get(key);if(previous)clearInterval(previous.timer);
  const timer=setInterval(()=>{void renew().catch(()=>{});},leaseHeartbeatMs);timer.unref();
  held.set(key,{renew,timer});
}
/** A stopped worker needs no further renewal in this command. */
export function dropWorkerLease(key:string){
  const held=scope.getStore(),lease=held?.get(key);if(!lease)return;
  clearInterval(lease.timer);held!.delete(key);
}
