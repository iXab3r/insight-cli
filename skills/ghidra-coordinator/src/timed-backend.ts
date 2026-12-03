import {timed} from './internal-timing.js';
import type {ResearchBackend} from './research.js';
/** Lifecycle boundaries whose duration is attributed in timings and lifecycle `--json` results. */
const lifecycle:Record<string,string>={
 close:'context.close',capture:'context.capture',releaseUnchanged:'context.release',updateNative:'native.update',publishNative:'native.publish',
 dropNative:'native.drop',finishEmptyNative:'native.finish-empty',recoverUpdate:'native.recover-update',recoverEmptyNative:'native.recover-empty',
 discardNative:'native.discard',settleUnsaved:'native.unsaved',recover:'native.recover-publication',collect:'storage.collect',
};
/** Observe existing boundaries; retain original method receivers and domain behavior. */
export function timedBackend(backend:ResearchBackend):ResearchBackend {
 return new Proxy(backend,{get(target,key){const member=Reflect.get(target,key);if(typeof member!=='function')return member;
  if(key==='open')return (...args:unknown[])=>timed('context.open','open',async()=>Reflect.apply(member,target,args));
  if(key==='saved')return (...args:unknown[])=>timed('context.save','saved',async()=>Reflect.apply(member,target,args));
  if(key==='call')return (...args:unknown[])=>timed('backend.operation',String(args[1]),async()=>Reflect.apply(member,target,args));
  if(typeof key==='string'&&Object.hasOwn(lifecycle,key))return (...args:unknown[])=>timed(lifecycle[key]!,key,async()=>Reflect.apply(member,target,args));
  return member.bind(target);
 }});
}
