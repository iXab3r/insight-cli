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

export interface HubProject {id:string;name:string;repository:string;createdAt:string}

export interface HubTarget {
  id:string;
  projectId:string;
  sha256:string;
  name:string;
  size:number;
  createdAt:string;
  /** Client user name (`user.machine`) that registered it. */
  createdBy:string;
}

/** Where a client connects to Ghidra Server. Returned by POST /ghidra/ensure after the server is running. */
export interface GhidraEndpoint {host:string;port:number;runtimeFingerprint:string}

/**
 * HTTP routes (all JSON unless noted):
 *   GET    /status                               -> HubStatus
 *   POST   /shutdown                             -> {stopping:true}            (stops Ghidra Server, then exits)
 *   POST   /ghidra/ensure  {runtimeFingerprint}  -> GhidraEndpoint             (starts Ghidra Server if needed; 409 on fingerprint mismatch)
 *   GET    /projects                             -> HubProject[]
 *   POST   /projects {name}                      -> HubProject                 (idempotent by name; repository 'insight_<id hex>')
 *   GET    /projects/:id/targets                 -> HubTarget[]
 *   GET    /projects/:id/targets/:target         -> HubTarget
 *   POST   /projects/:id/targets {sha256,name,size,createdBy} -> {target:HubTarget;created:boolean}
 *                                                  (idempotent by sha256 within the project; 409 if the blob is absent)
 *   HEAD   /blobs/:sha256                        -> 200 | 404
 *   PUT    /blobs/:sha256   (octet-stream body)  -> {sha256,size}               (hash verified; present blob = no-op)
 *   GET    /blobs/:sha256                        -> octet-stream
 *
 * Target ids: 't_' + first 32 hex chars of sha256(projectId + ':' + sha256), so ids are stable across hubs.
 * Every request carries header `x-insight-client: <clientUserName()>` for logging only.
 */
export interface HubClient {
  status():Promise<HubStatus>;
  ensureGhidra(runtimeFingerprint:string):Promise<GhidraEndpoint>;
  projects():Promise<HubProject[]>;
  project(name:string):Promise<HubProject>;
  targets(projectId:string):Promise<HubTarget[]>;
  target(projectId:string,targetId:string):Promise<HubTarget>;
  registerTarget(projectId:string,input:{sha256:string;name:string;size:number}):Promise<{target:HubTarget;created:boolean}>;
  hasBlob(sha256:string):Promise<boolean>;
  /** Streams the file; idempotent. */
  putBlob(sha256:string,file:string):Promise<void>;
  /** Downloads into `destination` (written atomically, hash verified). */
  getBlob(sha256:string,destination:string):Promise<void>;
}

/** Failure reasons surfaced to users. No 'unknown'/'blocked'. */
export type HubErrorCode='hub.unavailable'|'hub.incompatible'|'hub.not_found'|'hub.invalid'|'hub.runtime_mismatch'|'hub.runtime_missing';
