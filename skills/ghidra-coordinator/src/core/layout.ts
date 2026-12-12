// Shared contract for the hub rewrite (#161). Owned by the integration lead; agents do not edit it.
// See docs/HUB.md. No journals, receipts, tokens or request ids anywhere in the new code.
import {hostname,userInfo} from 'node:os';
import {join} from 'node:path';

/** Hub HTTP port. Ghidra Server uses the next three ports (base = port+1, plus base+1 and base+2). */
export const HUB_DEFAULT_PORT=13100;
export const ghidraBasePort=(hubPort:number)=>hubPort+1;
export const HUB_API_VERSION=1;
/** Idle exit of a hub without an OS autostart registration, and Ghidra Server idle stop. */
export const HUB_IDLE_EXIT_MS=30*60_000;
export const GHIDRA_IDLE_STOP_MS=60*60_000;

/**
 * Installation-level hub settings, stored as JSON at hubSettingsPath(roaming).
 * - hub 'local': this installation runs its own hub. listen '127.0.0.1' = local only; any other address
 *   (e.g. a Tailscale IP) = shared with other machines.
 * - hub 'remote': use the hub at `remote` (host:port); never start one.
 */
export interface HubSettings {
  schema:1;
  hub:'local'|'remote';
  remote?:string;
  listen:string;
  port:number;
  /** Absolute hub data root; absent = defaultHubDataRoot(). */
  dataRoot?:string;
  /** Changing the storage default pinned an existing hub. Never initialise a new database in its place. */
  requireExistingDatabase?:boolean;
  /** Minutes without clients after which the own hub stops its Ghidra Server; absent = 60. */
  ghidraIdleMinutes?:number;
}
export const defaultHubSettings=():HubSettings=>({schema:1,hub:'local',listen:'127.0.0.1',port:HUB_DEFAULT_PORT});
/** `roaming` is Factory's appArguments.RoamingAppDataDirectory (installation-level control root). */
export const hubSettingsPath=(roaming:string)=>join(roaming,'hub.json');
/** `storageBase` is the installation storage default base when configured (analysis-default.ts), else undefined. */
export const defaultHubDataRoot=(roaming:string,storageBase?:string,appName='insight-cli')=>
  storageBase?join(storageBase,appName,'.hub'):join(roaming,'.hub');

/** Hub data root layout. */
export const hubPaths=(dataRoot:string)=>({
  lock:join(dataRoot,'hub.lock'),
  db:join(dataRoot,'hub.db'),
  ghidra:join(dataRoot,'ghidra'),
  blobs:join(dataRoot,'blobs'),
  blob:(sha256:string)=>join(dataRoot,'blobs',sha256.slice(0,2),sha256),
});

/**
 * Machine-local layout. `analysis` is the profile's analysis directory (analysis-storage.ts analysisDirectory); `cacheBase`
 * holds the installation-wide `.cache` (cacheBase in analysis-default.ts: the storage default base, else roaming).
 */
export const localPaths=(analysis:string,cacheBase:string)=>({
  /** One working copy (Ghidra project) per session and target. */
  context:(session:string,target:string)=>join(analysis,'contexts',session,target),
  contexts:join(analysis,'contexts'),
  /** Installation-wide cache of binaries downloaded from the hub, by sha256. */
  blobCache:(sha256:string)=>join(cacheBase,'.cache','blobs',sha256.slice(0,2),sha256),
});

/** Path of a target's program inside its repository (kept from the previous layout). */
export const programPath=(targetId:string)=>'/'+targetId+'.bin';

/**
 * Ghidra user name of this client: `<os user>.<machine>`. Ghidra accepts only [A-Za-z0-9][A-Za-z0-9._-]*;
 * other characters become '-'. Every Ghidra JVM started by insight-cli gets -Duser.name=<this>.
 */
let osClient:string|undefined;
export function clientUserName(user?:string,machine?:string):string {
  // Explicit override, e.g. several simulated machines on one host in tests.
  const override=process.env.INSIGHT_CLIENT_USER;
  if(override&&/^[A-Za-z0-9][A-Za-z0-9._-]*$/.test(override))return override;
  // os.userInfo() costs ~170 ms on Windows; the OS identity does not change within a process.
  if(user===undefined&&machine===undefined)return osClient??=clientUserName(userInfo().username,hostname());
  user??=userInfo().username;machine??=hostname();
  const clean=(value:string)=>value.replace(/[^A-Za-z0-9._-]/g,'-').replace(/^[^A-Za-z0-9]+/,'')||'x';
  return clean(user)+'.'+clean(machine.split('.')[0]??machine);
}
