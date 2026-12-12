import {AsyncLocalStorage} from 'node:async_hooks';

/** Bound at admission. A native reply must use the callback captured for its own request. */
export type MergeAudit=(phase:string,data?:Record<string,unknown>)=>void;
export const mergeAudit=new AsyncLocalStorage<MergeAudit>();
const phases=new Set(['queued','preparing','saving','worker','host','workerDeclined','reopen','previousPublication','checkin','openingVersion','creatingVersion','copyStarted','copyFinished','updatingCheckout','waiting','retrySummary','resolver','resolverDone','resolverFailed','nativeFailure','conflict','closing']);
export function mergeEvent(phase:string){return phases.has(phase)?'merge.'+phase:undefined;}
/** Auto-analysis (#213) runs for minutes to hours: its stages are recorded while it runs. */
const analysisPhases=new Set(['analyzing','analyzed','saved','nativeFailure']);
/** Commands whose native stages are recorded in the audit while they run, and the event name of each stage. */
export function progressEvent(command:string,phase:string){
  if(command==='ghidra merge')return mergeEvent(phase);
  if(command==='ghidra analysis run')return analysisPhases.has(phase)?'analysis.'+phase:undefined;
}
export const progressCommands=new Set(['ghidra merge','ghidra analysis run','ghidra open']);
