// Hub contract (#161). Owned by the integration lead; implementations live beside it in src/hub/.
// HTTP + JSON, no authentication. Errors: non-2xx with {error:{code,message}}.

export interface HubStatus {
  hubId:string;
  version:string;
  apiVersion:number;
  dataRoot:string;
  pid:number;
  listen:string;
  port:number;
  /** True while the configured listen address could not be bound yet (e.g. Tailscale still starting). */
  waitingForAddress:boolean;
  ghidra:{running:boolean;host:string;port:number;runtimeFingerprint:string|null};
}

export interface HubProject {
  id:string;name:string;repository:string;createdAt:string;
  /** What the project researches; null when unset. */
  description:string|null;
  /** Shared tags, lower-case and sorted (target tag rules). */
  tags:string[];
}
/** An S3 object of a project (#189): bucket = project, key = `/`-separated name; content lives in the hub's content store. */
export interface HubObject {key:string;sha256:string;size:number;lastModified:string;modifiedBy:string}
/** A ListObjectsV2 page (S3 field names, JSON body). */
export interface HubObjectPage {Name:string;Prefix:string;KeyCount:number;MaxKeys:number;IsTruncated:boolean;Contents:HubObject[];NextContinuationToken?:string}
/** A metadata edit of a project: description set or cleared (empty or null), tags added or removed one by one. */
export interface HubProjectChange {description?:string|null;addTags?:string[];removeTags?:string[]}

export interface HubTarget {
  id:string;
  projectId:string;
  sha256:string;
  name:string;
  size:number;
  createdAt:string;
  /** Client user name (`user.machine`) that registered it. */
  createdBy:string;
  /** Human-readable product/build version of the binary (not a Ghidra version); null when unset. */
  versionLabel:string|null;
  /** Shared tags, lower-case and sorted; empty when none. */
  tags:string[];
}
/**
 * A metadata edit of a target. `versionLabel` sets it (trimmed; empty or null clears it, last write wins); tags are
 * trimmed and lower-cased, and each is added or removed on its own, so edits of different tags by several clients all apply.
 */
export interface HubTargetChange {versionLabel?:string|null;addTags?:string[];removeTags?:string[]}

/** Where a client connects to Ghidra Server. Returned by POST /ghidra/ensure after the server is running. */
export interface GhidraEndpoint {host:string;port:number;runtimeFingerprint:string}

/**
 * HTTP routes (all JSON unless noted):
 *   GET    /status                               -> HubStatus
 *   POST   /shutdown                             -> {stopping:true}            (stops Ghidra Server, then exits)
 *   POST   /ghidra/ensure  {runtimeFingerprint,java?,ghidraHome?} -> GhidraEndpoint (starts Ghidra Server if needed; 409 on fingerprint mismatch)
 *   GET    /projects                             -> HubProject[]
 *   POST   /projects {name}                      -> HubProject                 (idempotent by name; repository 'insight_<id hex>')
 *   PATCH  /projects/:id HubProjectChange       -> HubProject
 *   GET    /projects/:id/targets                 -> HubTarget[]
 *   GET    /projects/:id/targets/:target         -> HubTarget
 *   POST   /projects/:id/targets {sha256,name,createdBy} -> {target:HubTarget;created:boolean}
 *                                                  (idempotent by sha256 within the project; the size is the stored binary's,
 *                                                   a `size` field is accepted and ignored; 409 if the blob is absent)
 *   PATCH  /projects/:id/targets/:target HubTargetChange -> HubTarget   (metadata only; id, binary and history unchanged)
 *   S3 subset (#189), bucket = project id, key with `/`; S3 error codes NoSuchBucket / NoSuchKey; bodies JSON:
 *   PUT    /s3/:project/:key (octet-stream)      -> HubObject                  (PutObject; streamed; replaces the key; ETag = sha256)
 *   GET    /s3/:project/:key                     -> octet-stream               (GetObject; ETag, Content-Length, Last-Modified)
 *   HEAD   /s3/:project/:key                     -> 200 | 404                  (HeadObject)
 *   DELETE /s3/:project/:key                     -> 204                        (DeleteObject; a missing key is no error, as in S3)
 *   GET    /s3/:project?list-type=2&prefix=&continuation-token=&max-keys= -> HubObjectPage (ListObjectsV2)
 *   HEAD   /blobs/:sha256                        -> 200 | 404
 *   PUT    /blobs/:sha256   (octet-stream body)  -> {sha256,size}               (present blob = no-op)
 *   GET    /blobs/:sha256                        -> octet-stream
 *
 * Target ids: 't_' + first 32 hex chars of sha256(projectId + ':' + sha256), so ids are stable across hubs.
 * Every request carries header `x-insight-client: <clientUserName()>` for logging only.
 */
export interface HubClient {
  /** The /status answer read while connecting this client (absent for clients that were not connected by `connect`). */
  readonly connectedStatus?:HubStatus;
  status():Promise<HubStatus>;
  /** `offer`: the caller's Java and Ghidra home of that fingerprint, which a local hub without a runtime adopts. */
  ensureGhidra(runtimeFingerprint:string,offer?:{java:string;ghidraHome:string}):Promise<GhidraEndpoint>;
  projects():Promise<HubProject[]>;
  project(name:string):Promise<HubProject>;
  targets(projectId:string):Promise<HubTarget[]>;
  target(projectId:string,targetId:string):Promise<HubTarget>;
  /** `alsoIn`: other projects that hold the same binary (absent from older hubs). */
  registerTarget(projectId:string,input:{sha256:string;name:string;size?:number}):Promise<{target:HubTarget;created:boolean;alsoIn?:string[]}>;
  updateTarget(projectId:string,targetId:string,change:HubTargetChange):Promise<HubTarget>;
  updateProject(projectId:string,change:HubProjectChange):Promise<HubProject>;
  hasBlob(sha256:string):Promise<boolean>;
  /** Streams the file unless the hub has it already; idempotent. True when this call uploaded it. */
  putBlob(sha256:string,file:string):Promise<boolean>;
  /** Downloads into `destination` (written atomically). */
  getBlob(sha256:string,destination:string):Promise<void>;
}

/** Failure reasons surfaced to users. No 'unknown'/'blocked'. */
export type HubErrorCode='hub.unavailable'|'hub.refused'|'hub.incompatible'|'hub.not_found'|'hub.invalid'|'hub.runtime_mismatch'|'hub.runtime_missing';
