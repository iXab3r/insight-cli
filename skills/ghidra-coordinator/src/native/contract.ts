// Native Ghidra contract (#161). Owned by the integration lead; implementations live beside it in src/native/.
// Every result is derived from Ghidra's own state (repository versions, checkout, modified flag).
// No journals, receipts, request ids, roles or passwords. Repeating any call converges.
import type {GhidraEndpoint} from '../hub/contract.js';

/** A repository on a Ghidra Server reached through the hub. */
export interface RepositoryRef extends GhidraEndpoint {repository:string}

/** A working copy: a private Ghidra project directory holding one checkout of one program. */
export interface WorkingCopy {root:string;programPath:string}

export interface CheckoutStatus {
  /** False when the working copy has no project or no checkout yet. */
  checkedOut:boolean;
  /** Version the checkout is based on. */
  version:number;
  /** Latest version on the server. */
  latestVersion:number;
  /** Ghidra's modified flag of the checked-out file (unsaved-to-server work exists). */
  modified:boolean;
  checkoutId:string|null;
}

/** `summary` names what Ghidra would ask a person; `notes` of a merge that went through is what Ghidra told about it. */
export type NativeConflict={state:'conflict';conflicts:number;summary:string};

/**
 * A long native call (#220): `signal` cancels its Ghidra monitor (the call then fails), `progress` receives its native
 * stages while it runs.
 */
export interface NativeCall {signal?:AbortSignal;progress?:(phase:string,data?:Record<string,unknown>)=>void}
/** Ghidra's Auto Version Tracking options by Ghidra's names (#220); absent ones keep Ghidra's defaults. */
export interface TrackingOptions {summary?:boolean;options?:Record<string,unknown>}

export interface NativeWorker {
  pid:number;
  /** Program path the worker serves (optional for fakes). */
  program?:string;
  /** Calls the GhidraMCP bridge of this worker (loopback HTTP, no token). */
  request(method:'GET'|'POST',path:string,parameters:Record<string,unknown>):Promise<unknown>;
  /** Saves the program into the working copy (not to the server). */
  save():Promise<void>;
  stop():Promise<void>;
  /** False once the worker process has exited (optional for fakes). */
  readonly running?:boolean;
  /** Resolves when the worker process has exited, whether stopped or crashed. */
  readonly exited?:Promise<void>;
  /** How often the program was opened again after a version of others was taken in: what was bound to the open one is gone. */
  readonly reopened?:number;
  /**
   * NativeGhidra.checkin / update on the open program, which stays open: Ghidra moves it onto the new version. The caller
   * saves first. `undefined` = this worker cannot (another repository address, a lost check-in, an open transaction);
   * the caller stops it and uses NativeGhidra. Optional for fakes.
   */
  checkin?(repository:RepositoryRef,comment:string):Promise<{state:'published'|'unchanged';version:number;notes?:string[]}|NativeConflict|undefined>;
  update?(repository:RepositoryRef):Promise<{state:'updated'|'current';version:number;notes?:string[]}|NativeConflict|undefined>;
  /** True when the open program has edits not yet saved into the working copy. Optional for fakes. */
  changed?():Promise<boolean>;
  /**
   * Ghidra's Auto Version Tracking from the program GZF `source` into the open program, saved into the working copy;
   * `root` is an empty directory for the temporary source project (#195). Optional for fakes.
   */
  track?(source:string,root:string,options?:TrackingOptions,call?:NativeCall):Promise<Record<string,unknown>>;
  /**
   * The findings of the working copy `sourceRoot` for the open raw import of a later build (#224), saved into the working
   * copy; `report` and `mapOut` are files to write. Optional for fakes.
   */
  derive?(request:DeriveRequest,call?:NativeCall):Promise<Record<string,unknown>>;
  /**
   * Ghidra's auto-analysis of the open program, or of the selected ranges only, saved into the working copy (#213). It
   * runs without the script time limit. Optional for fakes.
   */
  analyze?(request:AnalyzeRequest):Promise<Record<string,unknown>>;
  /**
   * An agent's Ghidra script on the open program (#213): a resolved script `path`, or inline Java `code`. After
   * `timeoutMinutes` its monitor is cancelled; a script that does not stop within a minute more has the worker killed.
   * Answers success, console_output and, on failure, the failure. Optional for fakes.
   */
  script?(request:ScriptRequest):Promise<Record<string,unknown>>;
  /** Ends the worker process at once, without saving: edits since the last save are lost. Optional for fakes. */
  kill?():Promise<void>;
}
export interface DeriveRequest {sourceRoot:string;sourceProgram:string;report:string;mapOut?:string;mapOnly:boolean}
export type ScriptRequest=({path:string}|{code:string})&{args:string;timeoutMinutes:number};
/** Memory block names or inclusive `START-END` ranges; no `include` means all initialized memory. */
export interface AnalyzeRequest {include:string[];exclude:string[]}

/** Explicit loader choices for the first import of a program (all optional). */
export interface LoaderInputs {language?:string;compilerSpec?:string;imageBase?:string;loader?:string;loaderOptions?:Record<string,string|number|boolean>}

export interface NativeGhidra {
  /** Installation and managed extension roots (script inventory); optional for fakes. */
  readonly ghidraHome?:string;
  /** Java of the runtime; with ghidraHome it is offered to a local hub that has no runtime yet. Optional for fakes. */
  readonly java?:string;
  readonly extensionRoots?:readonly string[];
  /** Runs one file-level helper (InsightSdkFiles, InsightFunctionDatabases, InsightVersionTracking) in the native host; returns its value. */
  helper?(main:string,request:Record<string,unknown>,call?:NativeCall):Promise<unknown>;
  /** True if the program exists in the repository. */
  exists(repository:RepositoryRef,programPath:string):Promise<boolean>;
  /**
   * Imports `file`, optionally runs auto-analysis, and creates version 1 at programPath.
   * Atomic first-writer-wins: if the item already exists (another machine won), the local import is
   * discarded and the result is 'exists'.
   */
  importPublish(input:{repository:RepositoryRef;file:string;programPath:string;name:string;analysis:boolean;loader?:LoaderInputs}):
    Promise<{state:'published'|'exists';version:number}>;
  /**
   * Ensures the working copy holds a checkout of programPath. Idempotent: an existing copy is kept,
   * re-bound to the current repository address (ProjectData.updateRepositoryInfo) and its Ghidra recovery
   * data is applied. Creates the project and checks out the latest version otherwise.
   */
  checkout(repository:RepositoryRef,copy:WorkingCopy):Promise<CheckoutStatus>;
  status(repository:RepositoryRef,copy:WorkingCopy):Promise<CheckoutStatus>;
  /**
   * Starts a headless (or GUI) worker on the working copy. At most one worker per copy. It needs no server: the copy keeps
   * the address it is bound to, and its checkin/update decline another address, so the caller re-binds through checkout.
   */
  startWorker(copy:WorkingCopy,mode:'headless'|'gui'):Promise<NativeWorker>;
  /**
   * Publishes the working copy's changes with Ghidra's native merge, keeping the checkout.
   * Unmodified copy -> 'unchanged' with the current version (this is what makes repeats safe).
   * The caller stops the copy's worker first, or uses NativeWorker.checkin.
   */
  checkin(repository:RepositoryRef,copy:WorkingCopy,comment:string):
    Promise<{state:'published'|'unchanged';version:number;notes?:string[]}|NativeConflict>;
  /** Merges newer server versions into the working copy (Ghidra Update). Caller stops the worker first, or uses NativeWorker.update. */
  update(repository:RepositoryRef,copy:WorkingCopy):Promise<{state:'updated'|'current';version:number;notes?:string[]}|NativeConflict>;
  /**
   * Takes over a pooled copy for another session (#201): refuses, with `native.modified`, a copy with unpublished changes,
   * recovery data or files only it holds, and otherwise updates it to the latest version (Ghidra Update of a clean
   * checkout: only the buffers changed since its version). Its worker is stopped. Optional for fakes without a pool.
   */
  adopt?(repository:RepositoryRef,copy:WorkingCopy):Promise<CheckoutStatus>;
  /** Drops local changes: undo checkout and check out the latest version again. Caller stops the worker first. */
  discard(repository:RepositoryRef,copy:WorkingCopy):Promise<CheckoutStatus>;
  /**
   * Undoes the checkout and deletes the working copy. Refuses, with `native.modified` unless force, a copy with
   * unpublished changes or files only it holds (context scripts, other local project files); `modified` says whether a
   * forced release dropped unpublished changes. `preview` refuses or answers the same and changes nothing.
   */
  release(repository:RepositoryRef,copy:WorkingCopy,force:boolean,preview?:boolean):Promise<{modified:boolean}>;
  /** Stops the layer's long-lived Ghidra JVM after its running operations (owner shutdown, runtime change). Optional for fakes. */
  close?():Promise<void>;
}
