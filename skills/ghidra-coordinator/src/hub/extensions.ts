// Hub extension contract (#161 wave 2). Owned by the integration lead.
// An extension adds routes under `/<prefix>/...` to the hub process and takes part in project export/import.
import type {DatabaseSync} from 'node:sqlite';
import {ledgerExtension} from './ledger.js';

export interface HubExtensionRequest {
  method:string;
  /** Path segments after the prefix, URL-decoded. */
  parts:string[];
  /** Parsed JSON object body (max 1 MiB); call only for requests with a body. */
  body():Promise<Record<string,unknown>>;
  /** Client user name from `x-insight-client`. */
  client:string;
  /** Whether a hub project with this id exists (the hub already looked it up for this request). */
  exists(projectId:string):boolean;
}
export interface HubExtension {
  /** First path segment, e.g. 'ledger'. */
  prefix:string;
  /** Returns the JSON response value. Throw hubError(...) for failures. */
  handle(request:HubExtensionRequest):Promise<unknown>;
  /** Writes this extension's data of one project into `directory` (export bundle). */
  exportProject?(projectId:string,directory:string):Promise<void>;
  /** Reads data written by exportProject into the destination hub; ids are preserved. */
  importProject?(projectId:string,directory:string):Promise<void>;
  /**
   * Hub blobs (sha256) this extension's data refers to, of one project or of all: `hub gc` keeps them and
   * `hub export` puts a project's into its bundle.
   */
  referencedBlobs?(projectId?:string):Iterable<string>|Promise<Iterable<string>>;
  /** Whether a request changes data (refused for a frozen project). Default: every method other than GET and HEAD. */
  isWrite?(request:{method:string;parts:string[]}):boolean;
  /** Deletes this extension's data of a project (`hub purge` of a moved project). */
  purgeProject?(projectId:string):Promise<void>|void;
  close?():void;
}
export interface HubExtensionContext {db:DatabaseSync;dataRoot:string}
/** Extensions mounted by every hub. */
export const hubExtensionFactories:((context:HubExtensionContext)=>HubExtension|undefined)[]=[ledgerExtension];
