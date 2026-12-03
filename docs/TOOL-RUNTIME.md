# Shared tool runtime

This is the contract of CORE, the internal runtime shared by every managed tool. Use
[adding tools](ADDING-TOOLS.md) for the adapter and release recipe workflow.

## Ownership

CORE means an internal `tool-runtime` module in the existing insight-cli npm workspace.
Factory continues to own command parsing, output, profiles, secrets, permissions and the
CLI/IPC owner. No second daemon, public SDK, plugin loader, generator or Factory fork is needed.
Ghidra (several persistent processes and a server) and ILSpy (a one-shot CLI) are the reference
consumers; every other tool uses the same mechanisms.

| Common runtime owns | Tool adapter owns |
| --- | --- |
| Platform selection, pinned acquisition, cache and archive handling | Supported versions/platforms and component inventory |
| Staging, installation receipts, activation and external selection | Layout discovery, exceptional preparation and capability probes |
| Dependency preparation and installation-use guards | Required runtime components and compatibility rules |
| One-shot execution, deadlines, cancellation and output bounds | Executable, argv, accepted exit codes and result parsing |
| Persistent process records, ownership checks, stop/kill and reconciliation | Readiness, authenticated identity where available and graceful shutdown |
| Standard lifecycle command registration and profile storage | Research commands and operation-specific effects |

An installation is software; a process is a live execution; a tool context is research state.
One Ghidra installation can serve a server and several headless/GUI processes. The supervisor
records their roles separately. Targets/sessions remain above tools, and Ghidra continues to
own private state, publication, merge/refresh, conflict handling and unknown-outcome recovery.
Stateless tools need no artificial persistent context or merge implementation.

The author's minimum input is an ordinary typed definition plus tool-specific hooks. Standard
archives use a default installer; one-shot tools need no service hooks. Dependencies are explicit
pinned components, such as Ghidra plus JDK or ILSpy plus the required .NET runtime. Keep the
dependency model to these real compositions, including cycle rejection and same-profile reuse.
Do not introduce an ecosystem-wide package solver.

## Agent-facing lifecycle

These shared lifecycle commands are delivered under each tool namespace:

```text
insight-cli <tool> download [--offline]
insight-cli <tool> install [--archive PATH | --executable PATH] [--offline]
insight-cli <tool> status
insight-cli <tool> doctor
insight-cli <tool> uninstall [--purge-cache]
insight-cli tools processes [--tool NAME] [--session ID] [--target ID]
insight-cli tools processes stop <process-id>
insight-cli tools processes kill <process-id>
```

Reuse the delivered Ghidra dependency-specific options, including Java/archive paths. A single
`--archive` does not imply that a tool's other dependencies are bundled. Status reports installed
selection, capabilities, retained failures and processes without starting/downloading anything.
Doctor runs bounded declared probes and distinguishes installed, functional and unavailable
capabilities. Handlers return ordinary Factory data/errors for CLI JSON and API alike.
Install/download/start/stop use Update; uninstall and force kill use Destructive. Read-only
status/process inventory use ReadOnly. Doctor probes declare their effects and use Update
when they launch a process or write files. No generic restart or arbitrary shell command surface
is added. Tool-specific commands may expose supported lifecycle equivalents.

`stop` requests tool-aware graceful shutdown. Ghidra must save/close/reconcile according to its
existing semantics before termination. `kill` is an explicit forceful action on a verified owned
process; it reports interrupted/unknown work and preserves journals. Neither path treats process
exit as successful save, merge or completion of an arbitrary research operation.

## Distributions retained in our releases

Default runtime delivery reads exact assets from public releases in `iXab3r/insight-cli`. CLI/npm versions
and tool-distribution versions are independent. Example tag: `tool-ghidra-12.1.2-r1`; the revision
changes if packaging or any retained byte changes. Ghidra, JDK and .NET component releases can be
reused across compatible tool definitions without copying them into every CLI release.

The committed catalog pins repository, release tag, asset name, byte size and SHA256 for each
supported platform/component, including license/source companion assets. A tool release has a
manifest describing this same inventory and upstream provenance. Installed CLI downloads must
not trust a replacement manifest fetched from the same release to redefine their expected hashes.
No `latest` resolution or automatic upstream fallback occurs during installation. Upstream URLs
are acquisition provenance for the release procedure, not runtime dependencies.

Microsoft-only exception: ProcMon and WinDbg prohibit our redistribution. Their exact vendor
URLs, sizes, SHA256 values, terms and delivery reason are retained in
`scripts/vendor-tool-sources.json` and compiled into the installed catalog. They never enter
`tool-release.mjs`: the mirror publisher rejects a `vendor-direct` asset. A consuming adapter
must expose `--vendor-direct` for explicit network acquisition; normal installation cannot
silently fall back to Microsoft if a mirror fails. Already verified cache bytes work offline
without another download opt-in. A local archive or explicit external executable remains possible.
The shared runtime verifies size/hash before cache selection and refuses a corrupt cached entry.
These source-policy entries alone do not advertise an implemented/accepted ProcMon or WinDbg adapter.

Publish from a clean, reviewed `main` checkout (`diec-3.21` on macOS). The sequence is:

1. Read a reviewed, committed component recipe with exact upstream version, URLs and digests.
2. Acquire bytes and verify independent pinned digests; record whether each asset is an original
   archive or our derived package. Derived packages retain source digests and preparation steps.
3. Retain licenses, notices and corresponding source/build materials required for redistribution,
   including transitive components. An unresolved distribution right blocks mirroring that
   component; external-path use remains possible. A license label or upstream link alone is not
   considered fulfillment of a source-distribution requirement.
4. Create a draft, attach the complete manifest, binaries and required companion assets, then
   download/read back and verify every uploaded asset before publishing. Never overwrite an
   existing published asset or tag with different bytes. A matching retained draft can continue;
   unknown upload/publish responses require readback before retry.
5. Publish with GitHub immutable releases enabled and verify the resulting release/asset identity.
   Update the installer catalog only after publication and independent download verification.

One-time setup enables immutable releases through an administrator. Publication runs manually
with the maintainer's authenticated `gh`, reads that repository setting first and verifies that the
actual published release is immutable. Existing published releases are verified against the recipe
without requiring upstream availability again.

Run one publication per distribution identity at a time. It does not execute downloaded installer
scripts, add binaries to Git/npm, grant npm publishing rights or alter the npm release pipeline.
Mirror releases use `--latest=false` so they do not become the application's latest release.

GitHub currently requires each release asset to be below 2 GiB. Oversized distributions need an
explicit supported packaging strategy before admission; silently splitting an archive is excluded.
Releases protect against upstream removal, not a GitHub outage: verified cache and explicit local
archives remain required. Each admitted tool's transitive delivery must be inventoried, including
Ghidra macOS native components and debugger wheels; host developer tools/OS debugger authorization
remain reported prerequisites where redistribution/automatic installation is unavailable.

## Execution and storage guarantees

- All mutable files derive from profile AppData. Installations, cache, process records/logs and
  research data have distinct ownership. Existing Ghidra paths and receipts are inventoried before
  migration; no profile reset, lost selection or deletion of pending work is acceptable.
- Install from an owned staged copy, validate it and activate atomically. A failed or cancelled
  install retains useful diagnostics and the prior selection. Coordinate concurrent lifecycle calls
  across CLI clients. Installation-use reservations prevent deletion between resolve and launch;
  failed launches and crashed owners reconcile reservations conservatively.
- Launch an executable with argv and a controlled per-invocation environment/cwd. Secrets stay
  out of records and printed argv. Bounded output captures exit code, signal, elapsed time and
  truncation; raw logs receive the same secret handling as other tool diagnostics.
- A persistent process record binds profile, installation, role, executable and verified OS process
  identity; optional session/target associate research scope. PID existence is not ownership. Use
  retained OS handles/start identity or authenticated tool identity, with platform-specific proof.
- Track spawning/readiness failures as well as ready processes. The spawn-to-record crash window,
  child descendants, detached processes and owner death need an explicit supervision strategy and
  executable tests. Process groups alone do not establish cross-platform ownership or containment.
- Stop uses graceful shutdown and a bounded wait; kill uses explicit escalation only after ownership
  checks. Terminate owned descendants only where ownership can be proved. A reused PID or ambiguous
  orphan is never adopted or killed. A different canonical birth (exactly what this platform's probe
  emits) at the recorded PID proves the recorded process ended: its record is reported exited with
  an unknown outcome and reserves nothing, unless native helpers are still pending or this owner
  still holds the child; a stop that observes this between its reads sends no signal and records no
  stop. An unreadable, malformed or missing birth proves nothing and stays unverified, as does a
  receipt moved or copied from another profile location (a moved collector keeps blocking because
  its helpers cannot be inspected). A Ghidra worker or server binding whose PID is
  alive is settled or retired only for the same tool, role, PID and scanned root, and only by a fresh
  probe showing the PID now holds another process, read from a receipt of this profile; a stored
  state or phase is never proof, and a stored terminal state without its exact recorded end is
  ambiguous. A headless worker also retires on a strongly identified receipt with an exact recorded
  end, as before. Windows and Unix guarantees have
  separate acceptance evidence; an unsupported guarantee is a visible limitation.
- After restart, reconcile records without automatically replaying scripts, publication or debuggee
  execution. External installations are never deleted. External running servers/processes are not
  adopted as owned merely because their path or port matches.
- Retain runtime version, installation/process identity and timings for diagnosis. This does not add
  an evidence database, automatic research capture, a new finding format or an OS security sandbox.

## Sources

- [GitHub release limits](https://docs.github.com/en/repositories/releasing-projects-on-github/about-releases).
- [Immutable releases and draft-first publication](https://docs.github.com/en/code-security/concepts/supply-chain-security/immutable-releases).
- [Ghidra distribution notices](https://github.com/NationalSecurityAgency/ghidra/blob/master/NOTICE).

## ILSpy command contract

ILSpy consumes the same immutable targets as Ghidra. It does not create a Ghidra context,
require a session or merge a decompilation. Supply exactly one file or `--target ID`.
An optional `--session ID` validates and associates an existing research session with the run.
The selected managed distribution supplies ILSpy 11.1.0.9782 and private .NET 10.0.13;
`--dotnet-archive PATH` supplies the runtime archive during offline installation.
An external `--executable PATH` must expose the same pinned ilspycmd CLI version.

```text
insight-cli ilspy types [input] [--target ID] [--kind c,i,s,d,e]
insight-cli ilspy decompile [input] [--target ID] [--type FULL_NAME | --member XML_ID_OR_TOKEN]
insight-cli ilspy il [input] [--target ID] [--type FULL_NAME]
insight-cli ilspy resources [input] [--target ID]
insight-cli ilspy resource [input] --name NAME --output DIRECTORY
insight-cli ilspy project [input] --output DIRECTORY
insight-cli ilspy metadata [input] --table NAME_OR_NUMBER
```

Text operations return content with immutable target SHA, process identity, elapsed time and
diagnostics. `--output PATH` on text operations writes one new ordinary file; directory operations
require a new output directory. Existing output is never overwritten. These commands use Update
because they capture immutable input and start a tool. They perform static analysis; they do not
execute the analyzed assembly. Tool update checks are disabled. Output remains ordinary files that
agents may keep according to project conventions or explicitly save with `artifacts save`.

### Native helper deadlines

Reviewed adapters can opt into the packaged kernel deadline exec helper; a JavaScript timer
in the owner alone cannot bound execution after owner SIGKILL. LLDB also sets its native
kill-on-connection-loss policy. Frida SDK helpers create separate sessions, so its worker
provides an inherited deadline constructor only to those owned helper execs. The first-party
ARM64/ARM64e library arms the absolute deadline and records PID/birth/deadline before main.
It is never placed in the external target's environment. Both native components ship source
and reproducible build provenance; normal npm builds do not require a compiler.

A terminal collector with a still-present native child is unverified/native_children_pending;
selection/removal guards wait for the child. Per-receipt exit acknowledgments avoid later
PID-reuse false positives. A changed observable birth establishes an old child has exited;
ambiguous identities remain unverified. Child receipts grant no signaling authority.

Maintainer distribution recipes also support a source-set companion: exact bounded upstream
archives plus public origin/revision/hash metadata, without local build paths. Frida's Node
composition retains npm runtime bytes and native binding unchanged, indexes full notices
from its corresponding source set and runs no installation script.

### Windows owned Job Object executor

Adapters opting into `nativeDeadline` on Windows use the packaged first-party
`Insight.WindowsJob.dll` through stock Windows PowerShell. The launcher creates
a kill-on-close job, creates its native child suspended, assigns it before resume,
and persists the child birth identity. It waits on an authenticated owner handle
and terminates the job on timeout or owner exit. Killing the launcher closes the
last job handle. Child exit codes come from the verified result receipt, rather
than the PowerShell exit code. Missing receipts never mean success. The DLL has
source, locked build dependencies and reproducible SDK provenance; installation
does not compile code or change system policy. Native Windows acceptance is
tracked separately in the Windows workflow; other direct Windows launches retain
the existing direct-child-only contract.

Unreadable native helper receipts leave the affected process unverified and block
removal, while keeping the process list readable for recovery.

### Linux tracer deadline

The reviewed Linux x64 launcher uses its own kernel alarm and authenticates its
original parent before launching a native child. Both launcher and native child
set `PR_SET_PDEATHSIG` to `SIGKILL`; this closes owner-loss and launcher-loss paths.
It intentionally keeps the alarm in its parent, because strace replaces SIGALRM.
An adapter must still prove native descendant cleanup: strace supplies that contract
with `--kill-on-exit` and `PTRACE_O_EXITKILL`. This is not a general guarantee for
arbitrary grandchildren. The packaged first-party source, ELF and provenance are
checked during package preparation and launch. The Linux source-build receipt
records actual owned-file observation and timeout/kill/owner-loss tests; public
CLI and independent-model gates remain separate. Native startup failures also
retain a private structured `error.json`, with configured secrets redacted.

For Windows collectors observing an existing process, the job executor can hold
an authenticated subject handle for the capture lifetime. That subject is never
assigned to the owned job or signaled during collector cleanup. An optional
native ProcMon mutex serializes its upstream singleton across profiles and
refuses existing native instances before launching a collector. Native tests
cover borrowed-subject preservation and exclusion separately from the earlier
five lifetime cases. File-version probes use a minimal .NET property reader,
with no PowerShell module autoload. Native cases cover completion, timeout, launcher/owner
loss, overflow, singleton exclusion and borrowed-subject birth mismatch.

ProcMon runs on Windows x64. Its first-party native shim redirects HKCU to an application hive under the owned
run directory before the new collector's entry point. Pinned MIT Detours source,
license, reproducible native DLL and provenance are packaged; consumers need no compiler.
A temporary process-owned NT directory alias supports Unicode profile paths without
placing native DLLs outside AppData. Constructor nonce/PID/error receipts are required.
The alias and hive handles close on process death; global user preferences are untouched.

`procmon observe --pid PID [--path EXACT_NATIVE_PATH] --duration-seconds 5` loads
PID/path rules and destructive filtering before collection. An elevated authorized
owner is required; no automatic elevation occurs. The borrowed process is never
terminated. A global native singleton guard rejects existing ProcMon instances.
`procmon inspect PROCESS_ID` reads the retained PML/export without collecting again;
export receipts bind PML/CSV hashes. Both collector and export use private HKCU.
The native `/Runtime` capture returns 1 on the verified successful path; the facade
requires a verified job/constructor receipt and complete scoped native readback as
well. A lost/interrupted capture remains partial even if its PML can be read.
Native PML queries are bounded to 64 MiB and CSV to 16 MiB/100000 events. Earlier,
filtered or dropped activity is unknown; an empty interval does not establish absence.
Uninstall retains captures/checkpoints and external executables. Microsoft's driver
runs in the OS; this facade does not claim kernel isolation or remove shared drivers.
