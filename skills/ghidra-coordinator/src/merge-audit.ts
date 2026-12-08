import {AsyncLocalStorage} from 'node:async_hooks';

/** Bound at admission. A native reply must use the callback captured for its own request. */
export type MergeAudit=(phase:string,data?:Record<string,unknown>)=>void;
export const mergeAudit=new AsyncLocalStorage<MergeAudit>();
const phases=new Set(['queued','preparing','saving','worker','host','workerDeclined','reopen','previousPublication','checkin','openingVersion','creatingVersion','copyStarted','copyFinished','updatingCheckout','waiting','retrySummary','resolver','resolverDone','resolverFailed','nativeFailure','conflict','closing']);
export function mergeEvent(phase:string){return phases.has(phase)?'merge.'+phase:undefined;}
