# Setup

Inspect `storage show --json` and read [analysis storage](storage.md) before moving databases.
Use `storage configure` for an empty profile or `storage migrate` for existing work. Factory
control metadata and secret-store identity stay in their original locations.

## Windows secret-store upgrade

Factory Core 0.5.2 uses DPAPI CurrentUser encrypted files under each profile's Factory
AppData `secrets/` directory. macOS Keychain and Linux keyring behavior is unchanged.
Windows Credential Manager entries are retained but are neither read nor migrated automatically.
Existing profiles, permissions and analysis data remain in place.

Before replacing an older Windows installation, close its owned contexts and stop its IPC owner
using that installation. External-server reader/publisher passwords and archive tokens must be
stored again through `auth login --role reader|publisher|archive --password-stdin` for each profile.
For an existing managed local server, retain its storage and restore the exact credentials named
by its `workspace/server/local.json` binding into the new Factory store before reuse. This includes
its reader/publisher passwords, keystore password and identity token; logging in with an external
role cannot replace them. Retained worker bindings likewise need their original referenced secrets
until normal verified cleanup completes. Do not delete server data, regenerate credentials for an
initialized repository, or discard journals to bypass a missing-secret error. This upgrade does
not provide a Credential Manager import command.

## Runtime setup

Use Node 24+ and `ghidra install` to deliver Ghidra 12.1.2, JDK 21, native components and
server support. See [managed runtime](managed-runtime.md) for download/install/offline archives,
external executable paths, status/doctor and safe removal. Existing Factory profile `java` and
`ghidraHome` paths remain supported when no managed/external selection exists.
The package contains the verified GhidraMCP 7.0.0 bridge, its Apache-2.0 license/notice and
artifact provenance. Its pinned functionality catalog is from source
`57e37a8bf388b1279cff46378f85be1554548f61`, with SHA256
`f4a9272e911466ed774c8cf73bc1adf1daef6009d895fda57aa0b28522fcdf32`.
`mcpJar` optionally selects another copy of those exact verified bytes. Runtime startup needs no
bridge/Factory source checkout or Python MCP bridge. Packaged native helper sources compile
against the installed Ghidra/JDK. Native merge additionally requires that installation's
unaltered Ghidra 12.1.2 source archives. Six upstream sources are hash-pinned before compiling
owned headless adapter classes; installed Ghidra JARs are not rewritten. License/provenance
is retained in `references/native/NATIVE-MERGE-NOTICE.txt` and the generated helper cache.

Fresh models use native checkouts/Update/check-in. Existing detached contexts and unmarked
legacy models are rejected for explicit migration; opening them does not auto-convert or clean
research. Do not mix an older snapshot writer with a native item. Use explicit `ghidra migrate --target <target> --dry-run`, then the same command
without `--dry-run` with Destructive permission; `--all` selects the whole profile.
Repeat execution to resume its journal. Detached private work without provable native
ancestry is explicitly refused and retained. See [migration](recovery.md#explicit-legacy-migration).

Omitting `server` enables owned local startup. The facade creates profile storage, a private
repository and distinct read-only/publisher accounts with random credentials in Factory's secret
store. It manages isolated headless contexts and introduces GUI mode on demand.

For an external server profile, configure `server` (`ghidra://host:port`), `repository`,
`readerUser` and `publisherUser`. They are distinct accounts with actual read-only and write
permissions respectively. Store each password using `auth login --role reader|publisher
--password-stdin`. Passwords are stdin/secret-store values, never profile JSON or argv values.
Connecting does not transfer ownership of that external server or allow the facade to stop it.

Factory's Update permission is initially disabled. Enable it through `permissions grant Update`
in the selected profile before creating contexts or editing. Research scope is explicit; local
skill discovery and help require no authentication or native process startup.
Deletion and replacement commands also require `permissions grant Destructive`.

Inspect `insight-cli --profile <name> storage show --json`: research bytes, snapshots, journals,
projects, managed runtimes and materials use its effective analysis `directory`. Factory's `appData`
is the profile directory. Its parent also holds shared control metadata: `profiles.json` and
`.analysis-storage-default.json`. Grant access to the profile, effective analysis directory and
those parent metadata files, including parent traversal and owned lock/temporary entries needed
for configuration writes, while keeping unrelated profile directories outside the grant.
Credentials remain in the platform secret store. These locations may differ after configuration, migration or installation-default
selection; use the supported
[storage workflow](storage.md). Stop the owner through `ipc-server stop` before changing its code/runtime
configuration. Restoring a saved context preserves its private view. Server settings and initial
loader settings remain bound to the target/workspace, so changing those cannot silently replace
retained work. This revision conservatively protects retained profile research state from deletion.
Runtime identity covers installed Ghidra code, language/compiler data, native modules and Python
inputs together with JDK tools, modules and configuration. Generated Python caches are isolated.
Changing those runtime inputs requires stopping the old owner before continuing with the new build.
Headless context workers outlive their owner: a worker of the previous runtime is stopped with the
reason `runtime_changed` when its context is next used, and an unused one stops by itself after
`contextIdleMinutes` (default 15, range 1–1440). `maxContexts` (default 4, range 1–16) bounds the
workers kept at once; at that limit the longest-idle one is stopped first.

Native acceptance separates macOS GUI/LLDB workflows from selected headless Windows/Linux
SDK, Version Tracking and FID/BSim workflows. Native Windows/Linux debugger/GUI acceptance
remains deferred. CI stays offline and refuses native proofs.

On macOS 15+ ARM64, `ghidra install` delivers an owned LLDB/Python debugger backend;
OS debugger authorization remains required. Other host profiles need their supported debugger. Its
Ghidra Python dependencies are prepared from the installed SDK wheels into owned GUI storage.
`debuggerPython` optionally configures a Python-backed offer; `windbgDir` configures the Windows
debugger runtime directory when relevant. These are runtime profile settings, not research scope.

Archive exchange is opt-in through `archiveUrl`; its optional token uses Factory secrets.
See [archive](archive.md) for the service contract and submission recovery behavior.

## Native operation budgets

Profile `initialImportSeconds` defaults to 3600 (1–86400 seconds); `saveSeconds`
defaults to 120 (1–3600 seconds). Configure them with `ghidra budgets set
--initial-import-seconds 7200 --save-seconds 300`; `ghidra budgets show` reads effective values.
This uses Factory ProfileStore without invalidating research or stopping native contexts.
Active requests retain their original budget. Generic `profile set` remains guarded for
profiles containing research; initial profile creation also accepts these fields. Both are execution policy, independent
of immutable target/load identity. Native save, opening a saved program (the bridge saves Ghidra's open-time rewrite), Update/check-in, exact-version verification and explicit packed export use the save budget;
discovery and ordinary HTTP queries keep their 30-second budget. Each native request has
its own budget, not a total command deadline. Cancellation remains independent.

After an import timeout, wait for the original worker to end, raise its budget and continue
the original scope. Incomplete private analysis restarts; a completed receipt is reused.
A save timeout reports `phase: save`, the effective budget and `saveSeconds`. Inspect
`sessions status`; a native log or broken response stream cannot prove a saved snapshot.

## Initial import and progress

New targets import **without automatic analysis**. Reuse existing selectors/projects before
opening another copy; `ghidra open --session <session> --target <target>` preserves its bound
load settings, including older analysis choices. `--no-analysis` makes the fast choice explicit;
`--analysis` opts into a full analysis only during the first import of a new target.
After a fast import, use scoped `ghidra analysis run` to process pending analysis, or
`ghidra analysis reanalyze` to deliberately queue full reanalysis. These are saved private
mutations; merge deliberately. For a narrow question prefer bounded function disassembly,
function creation and decompilation first; inspect help for the exact operation.

For long first opens, `ghidra progress --session <session> --target <target> --json`
reads retained progress without starting Java or repeating the operation. It reports the
current stage, elapsed time, heartbeat age and native task message/counters when available;
those counters belong to the current task, not the whole import. Human output also reports
progress through Factory; `--json` keeps one final JSON result on stdout and stays quiet.
If the execution host yields, keep its same running execution and inspect progress every
5-10 seconds when useful; relay stage changes or meaningful stalls, and do other independent
work. Do not silently extend waits to minutes or start a second import. Until selectors are
returned, use the existing `sessions list/status` and `tools processes` inventory to locate the
reserved scope. A stale heartbeat, dead worker or unknown result is not completion: inspect
`sessions status` and recovery before continuing. Pre-upgrade workers have no progress record;
null progress means unavailable, never success. Progress is observational, not a completion receipt. This command tracks first open only;
its old complete record does not describe later `analysis run`/`reanalyze` operations.
`operation: initial-model` completes after verified shared-model publication; the private
session context can still be opening. Inspect `sessions status` for context readiness.
