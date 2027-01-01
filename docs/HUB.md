# Insight hub

Status: accepted direction (owner, 2026-12-04). Implementation is tracked in #161 (hub core),
a follow-up issue for the Work ledger, and later for saved artifacts. This document supersedes
the per-profile owned Ghidra Server, its credentials and roles; see [#158](https://github.com/iXab3r/insight-cli/issues/158)
for why they are removed.

## Goal

Several machines work on the same executable at the same time to speed up reverse engineering.
One machine can also work alone with no network. Both use the same code: a **hub** holds
everything that is shared, and a machine either runs its own hub or uses a remote one.

insight-cli runs on a trusted private network (Tailscale). The hub has no authentication,
no secrets and no roles. The listen address is the only boundary.

## Hub

The hub is an insight-cli server process, one per installation that hosts it. It owns:

- **Ghidra repositories.** The hub runs Ghidra Server as its child process on a neighbouring
  port. Programs, version history and checkouts live there.
- **Projects.** Project = one Ghidra repository plus insight metadata (name, settings).
- **Targets.** Registry `sha256 -> target id, name, size, uploaded by/at`. The hub assigns target
  ids; a target is unique per project by `sha256`.
- **Binaries.** Content-addressed store by `sha256` for the original input files.
- **Work ledger** (follow-up issue). Tasks, leases, packages, review, with fencing tokens issued by
  the hub and lease time measured by the hub clock.
- **Saved artifacts** (later, optional).

The hub is a separate long-running process (`insight-cli hub run`), not the Factory IPC owner.
The IPC owner idles out and restarts on CLI upgrade (it verifies the package build once when it
starts; ordinary CLI calls do not rehash the package); remote machines must not lose their hub
because of that.

## Lifecycle

Principle: the user never has to think about the hub. A command that needs it finds it running
or starts it. The hub keeps almost no lifecycle state of its own.

**State on disk.** Only `hub.lock` in the data root: an OS file lock that guarantees one hub per
data root, with the hub PID inside. No receipts, identity tokens or supervisor records. A hub started
detached or by the OS writes its log to `hub.log` in the data root (one previous file is kept as
`hub.log.1`) and runs with the data root as its working directory. Whether a
hub is running is answered by connecting to the configured port: `GET /status` returns hub id,
version, data root and PID.

**On-demand start** (mode local or shared):
1. Connect to the configured address. If it answers, use it.
2. If an autostart registration exists, ask the OS to start it; otherwise start `hub run`
   detached. Wait until `/status` answers.
3. Idle exit: after 30 minutes without requests (and none in progress, e.g. a long upload) and
   without a running Ghidra Server the hub
   checks the OS for an autostart registration of this installation. Registered: it keeps
   running. Not registered: it exits.

The decision is made at the moment of exit from the OS registration, not from a launch flag or a
mode stored in the process. So `hub service install` while an on-demand hub works keeps that hub
alive without a restart or handover, and `hub service uninstall` (or someone else removing the
registration) lets a running hub exit after its next idle period. There is nothing to keep in
sync.

**Ghidra Server only while used.** The hub process itself is light (Node, tens of MB, no CPU when
idle). Ghidra Server is not: an idle Ghidra Server 12.1.2 JVM measured 170–200 MB working set
(default heap and `-Xmx256m` alike). The hub therefore starts it on the first request that needs
Ghidra (`POST /ghidra/ensure` before a client connects) and stops it after 60 minutes with no
connected Ghidra clients (`hub config set --ghidra-idle-minutes`), also in autostart mode. Starting it
takes up to about a minute (it creates its self-signed certificate).

In remote mode the CLI never starts anything; an unreachable hub is reported as unavailable.

**Ghidra Server child.** The hub starts Ghidra Server as a child JVM and passes it a pipe. The JVM
exits when the pipe closes, so a killed hub never leaves an orphaned Ghidra Server, on every OS,
without process records. The hub restarts a child that exits unexpectedly.

**Stop.** `hub stop` asks the local hub to shut down (`POST /shutdown`). The hub stops Ghidra
Server and exits. `hub stop --force` kills the PID from `hub.lock` when the hub does not answer.
Working copies and open contexts survive a stop; operations that need the hub fail until it is
back. Clients do not stop a remote hub.

**Autostart.** Optional, cross-platform, managed only by explicit commands:

| Command | Effect |
|---|---|
| `hub service install [--at logon\|boot]` | Registers `insight-cli hub run` with the OS |
| `hub service uninstall` | Removes the registration |
| `hub service status` | Reads the registration from the OS |

| OS | Registration | `logon` | `boot` |
|---|---|---|---|
| Windows | Task Scheduler task | at user logon, no admin | at startup, `S4U` logon, needs admin once |
| Linux | systemd user unit | `systemctl --user enable` | plus `loginctl enable-linger` |
| macOS | launchd LaunchAgent | at login | not supported; use `logon` |

The OS registration is the only record. insight-cli does not store an "installed" flag, so a
registration removed by someone else is simply "not installed" and is never recreated unless the
user runs `install` again. On-demand start still works without it. The registration runs the
installed CLI entry point, so a CLI upgrade takes effect on the next hub start.

**Binding at boot.** A configured listen address may not exist yet at boot (e.g. Tailscale is
still starting). The hub retries binding until the address appears and reports this in `/status`.

**Upgrade.** Clients compare the hub version with their own. A local hub of an older version is
restarted by a newer CLI when no Ghidra client is connected and no other request is in progress;
until then a compatible API is used and `hub status` shows the pending restart. An older CLI never
restarts a newer hub, so two installations do not restart it back and forth. An incompatible remote hub is refused with both versions
in the message.

**Configuration.** `hub config` shows and sets mode, remote address, listen address, port and data
root. A change that needs a restart says so; it does not restart a running hub on its own.

**Ghidra runtime of the hub.** The hub records the Ghidra runtime (Java, Ghidra home, identity)
it runs Ghidra Server with in `hub.db` and uses it on every start, including a start by the OS
registration or a version restart. A hub without one adopts the runtime of the first local client
(`hub service install` and a detached start also pass the caller's runtime as the initial one). A
client with another runtime is refused with `hub.runtime_mismatch` naming both; the hub never
switches silently. `hub config set --runtime profile` on the hub machine switches it to the selected
profile's runtime while no Ghidra client is connected. A recorded runtime whose Java is gone is
dropped, so the next local client provides one. Creating a project needs Ghidra Server (its
repository is created with the row). When neither the hub nor the local client has a runtime, or
only a remote client offers one, creation fails with `hub.runtime_missing`, which says to run
`insight-cli ghidra install` or to start Ghidra on the hub machine. Lookups never create a project, so
they need no runtime.

For the 12.1.2 to 12.1.4 upgrade, install the new Insight build and run `insight-cli ghidra install`
on each client and on the hub machine. During a break in Ghidra activity run
`insight-cli hub config set --runtime profile` on the hub machine, then check
`insight-cli hub status --json` for `ghidra-12.1.4`. Existing repositories and working copies
stay in their current locations. Both releases use Java 21.

## Storage and garbage collection

Hub data root:

```
<hub root>/
  hub.lock
  hub.db        projects, targets, binary references, ledger, the hub's Ghidra runtime
  hub.log       log of a detached or OS-started hub
  ghidra/       Ghidra Server repositories and users
  blobs/        binaries by sha256
```

`hub storage move --to <dir>` moves the hub data root, e.g. to another disk: stop the hub, copy
(nothing writes the source meanwhile), switch the setting, start, and then delete the source. The source
`hub.lock` is held from the copy until the setting is switched, and the source is deleted only
while its lock is free again: a hub that started there meanwhile keeps it.
`--keep-source` keeps it. Changing the installation storage default pins an existing local hub
to its current directory. Keep the previous volume mounted while changing the default if the local
hub has no explicit directory. After the change, starting a pinned hub requires its existing
`hub.db`. If the volume is offline, remount it and retry. Use `hub storage move` to relocate it.

`storage migrate --directory DIR` moves the profile's analysis data, including `contexts`, `copies`
and `version-tracking`. The hub and shared binary cache are separate. Use `storage show --usage` for size.
`storage rollback` can undo an interrupted migration. Once a migration that includes working copies
completes, restoring old checkouts could lose later edits. To move again, keep the active profile,
run `storage cleanup` to delete the retained source, then migrate to an empty destination.
Older migrations keep their original tree list for resume, repair and rollback. If `migration.unmigrated`
lists paths, preserve both locations and inspect them before reconciling changes manually.

GC runs on both sides and only removes what nothing references:

| Command | Removes |
|---|---|
| `hub gc` | Ghidra items of deleted targets; binaries and files that no target, no `hub s3` object and no extension data (Work ledger attachments) references; tombstones older than their notice period |
| `hub gc --versions <keep>` | Older Ghidra versions of each program beyond `<keep>` (explicit only) |
| `gc` (machine) | Unmodified working copies, closed or open, without a running worker and not used for a day (released on the server and deleted; `open` runs it at most hourly per profile in the background); cached binaries that no open context of this profile uses and that were not used for a day (the cache is shared by the installation's profiles; files in use are skipped) |

Checkouts left by a machine that no longer exists are listed by `hub checkouts` and released by
`hub checkouts release` (explicit). GC never deletes unpublished work.

## Modes

| Mode | Hub | Listen | Used by |
|---|---|---|---|
| Local (default) | own | `127.0.0.1` | this machine |
| Shared | own | configured address, e.g. Tailscale | this machine and others |
| Remote | another machine's | — | this machine; no own hub |

There is no separate local implementation of the registry or ledger. Offline work is a local hub.

The listen address is a concrete address. Wildcards (`0.0.0.0`, `::`) are refused: Ghidra Server
hands its listen address to clients as the address to dial. A hub on a non-loopback address also
binds the loopback of the same family; clients on the hub machine, `hub status` and `hub stop` dial
`127.0.0.1`, or `[::1]` for an IPv6 listen address. A remote IPv6 hub is written in brackets,
e.g. `remote [fd7a:115c::5]:13100`.

Installation settings: `hub` = `local` or `remote <host:port>`; for an own hub also data root,
listen address and port. Profile setting: project name on the hub.

## Machine-local state

Sessions and contexts (`contexts/<session>/<target>.json`), working copies (`copies/<target>/<id>`, see
[Working copies](#working-copies-sessions-and-the-copy-pool)), the
Ghidra/JDK runtime, and a cache of downloaded binaries. Saved artifacts stay local until moved to
the hub.

## Working copies: sessions and the copy pool

A **session** is an id an agent holds; a **context** is a session and a target; its **working copy** is a
Ghidra project with a checkout of the target's program on this machine. Checking out downloads and writes the
whole program, so copies are reused through a pool (#201). The pool is only an optimisation: without a free
copy everything works as a new checkout, and nothing limits the number of copies.

### Agent workflow

```
ghidra open --target T --session new     # takes a free copy, or checks out
... research and edits with --session S --target T ...
ghidra merge --session S --target T      # publish; repeat per batch of items
ghidra close --session S --target T      # done: the copy goes back to the pool
```

- One session per task or per run, as convenient; `open --session new` is cheap when a free copy exists.
- `close` ends the work. Do not add `--release`: it deletes the copy, and the next agent downloads the program
  again. `merge --close` is `merge`, then `close`.
- After `close` the session is finished. Its commands answer `coordinator.closed`, and once another session took
  the copy, `coordinator.notFound`. Open a new session instead of reopening an old one.
- Unpublished edits are never handed on: they stay with the session that made them. Publish (`merge`) or drop
  them (`changes discard`) before `close`.

### Initial analysis and unpublished work

`ghidra open --analysis` publishes the raw import first. The same context queue then covers checkout,
worker startup, analysis and check-in. The response reports Ghidra's resulting version and whether it
published a change. Existing programs return `analysis: skipped`. Use `ghidra analysis run` explicitly
when needed. `audit list --command "ghidra open"` includes both analysis and merge stages.

A script returning `completed` can be read-only. A failed script can leave edits. For base comparisons,
`changes compare` includes Ghidra's `modified` flag and the scope of ProgramDiff. Even when the selected
categories are empty, other changes may remain. Discard only if you intend to lose local edits.

### Inspect a slow or failed merge

On the machine running the merge, use the same Insight profile. These commands read its local audit:

```sh
insight-cli audit list --command "ghidra merge" --session S --target T --json
insight-cli audit show OPERATION_ID --json
```

Events appear during the operation, newest first. Use `sequence` for their order. Native events
carry the client JVM's epoch timestamp (`nativeAtMs`), PID and Java thread ID. `at` records when
Insight wrote the event. Match target, time and published version with Ghidra Server's `server.log`.
The interval from `merge.queued` to `merge.preparing` covers admission to the checkout.
`merge.saving`, `merge.worker` and `merge.host` locate the save and check-in paths. A worker
that declines to publish records its reason. `merge.checkin` includes the local base and the
latest version observed before the attempt. `merge.retrySummary` totals the retries and time
spent sleeping while another check-in held the file.

On the Ghidra 12.1.x version-copy path, `merge.copyStarted` gives the number of source blocks
for the changed program database (`programBlocks`) or its change-data file (`changeData`).
`merge.copyFinished` gives the elapsed milliseconds for that copy. Three-way merges also report
the native resolver classes invoked and their durations. A resolver can run without finding
changes in its category. For individual edits, compare the working copy with its base **before**
publication using `insight-cli ghidra changes compare --session S --target T --json`.

On failure, inspect `merge.resolverFailed`, `merge.nativeFailure` and the terminal command event
for the failing phase, Java exception class and available source location. The audit keeps metadata
after the worker exits, subject to normal audit retention. A last progress event without a terminal
event identifies the last recorded boundary. Older merges retain their original audit coverage.

### Leases

The lease is derived from the context record and never stored: last use (the record's modification time; any
command on the context is a use), whether its worker runs, and when the machine booted.

| Lease | When | `open --session new` |
|---|---|---|
| `leased` | open, and its worker runs or it was used within 4 hours since boot | does not touch it |
| `free` | closed | takes it |
| `expired` | open, no worker, not used for 4 hours or not since the machine booted | takes it |
| `aside` | Ghidra refused to hand it on (`keptAsideReason`) | does not touch it |

`sessions list` and `sessions status <session>` show `state`, `worker`, `lastUse`, `lease` and
`keptAsideReason` for every context; `diagnostics` shows the same per context. Contexts opened by versions
before #201 show no lease and are never handed out.

### Hand-out

`open --session new` tries free and expired copies of the same hub project and target on this machine, most
recently used first (the smallest Update), skipping one that another command is using. For each, in the copy's
own order, one native step (`adopt`) decides:

- unpublished changes, Ghidra recovery data, or files only the copy holds (context scripts, other programs):
  refused; the copy is marked `aside` with the reason and stays with its session;
- otherwise Ghidra's Update of the clean checkout, which takes only the buffers changed since the copy's version;
  the record moves to the new session, with the same copy and checkout, and the session's own mode (headless
  unless `--mode`); the previous holder's `tmp/` and `debugger-run/` are removed.

When no copy is taken, `open` checks out as before. An unavailable hub fails the `open` and leaves the copy free.
Copies live under `copies/<target>/<id>` in the profile's analysis directory, independent of sessions, so a
session reopened by id after its copy was handed on gets a new copy, never the old one.

### When something goes wrong

| Situation | What happens |
|---|---|
| An agent forgets `close` or crashes | Its worker saves and stops after 15 idle minutes. After 4 idle hours the copy is `expired` and the next `open --session new` takes it if it is clean, or marks it `aside`. |
| The machine rebooted | Every open context is `expired`: nobody holds a lease. |
| An agent keeps using a closed or handed-on session | `coordinator.closed` or `coordinator.notFound`; it never reaches the new holder's copy. |
| An agent closes a copy with unpublished edits | `close` succeeds; the next hand-out marks it `aside`. Reopen that session (`ghidra open --session S --target T`), then `merge` or `changes discard`, and `close`: the copy rejoins the pool. |
| Two agents open at once | They never get the same copy: one takes it, the other another copy or a new checkout. |
| Ghidra cannot update a copy | It is marked `aside`; the agent gets another copy or a new checkout. |
| A transient failure (server, JVM, disk) during a hand-out | The copy stays free; the agent gets another copy or a new checkout. The pool never fails an `open` that a checkout could serve. |

### Cleanup

`gc` releases copies, closed or open, without a running worker and not used for a day: their checkout ends on
the server and the directory is deleted. Copies with unpublished changes or local files are kept. `open` starts
gc in the background at most hourly. `close --release [--force]` releases one copy explicitly.

## Identity

- **Client user name** is `<os user>.<machine>`, e.g. `Xab3r.HOSTA`. Ghidra allows only
  `[A-Za-z0-9][A-Za-z0-9._-]*`; other characters are replaced with `-`. Every Ghidra JVM that
  insight-cli starts gets `-Duser.name=<client user name>`, so the local project owner and the
  server user are the same name.
- **Ghidra Server runs without `-a`** ("No authentication"). Stock Ghidra rejects unknown users in
  this mode and `-autoProvision` applies only to authenticated modes. The hub wrapper therefore
  installs its own authentication module right after start: it accepts the client name, adds it
  to the user list if absent and grants it write access to every repository. This touches Ghidra
  internals (`GhidraServer.server`, `mgr`, `authModule`, `RepositoryManager.repositoryMap`), so a
  native test pins it to the runtime version. Verified on Ghidra 12.1.2: first login provisions,
  later logins and restarts keep users, invalid names are rejected.
- No keystore: Ghidra generates a temporary self-signed certificate on each start.
- **Repository identity is separate from its address.** Records keep a project id; the current hub
  address is applied when a checkout is opened (`ProjectData.updateRepositoryInfo`).

## Flows

**Open a new executable.** The CLI hashes the file and asks the hub for that `sha256` in the
project. If absent, it uploads the binary, the hub registers the target
atomically and returns its id; the machine imports, optionally analyses, and publishes version 1.
If present, there is no upload and no import: the machine takes a checkout. When two machines open
the same new file at once, the second receives the registered target.

**Work on another machine.** `hub targets list` shows the project's targets;
`ghidra open --target <id>` opens one. Ghidra work needs only the checkout. Tools that need the
file itself (debugger, ILSpy) download it into the local cache once.

**Target version and tags.** A target can carry a human-readable `versionLabel` (the binary's
product/build version, not a Ghidra version) and a list of `tags`, stored on the hub and shared by
every client of the project. `hub targets set --target <id> [--version-label <label> |
--clear-version-label] [--add-tags a,b] [--remove-tags c]` edits them;
In PowerShell quote comma-separated tags, for example `--tags "a,b,c"`.
Target registration validates the label and tags before uploading the binary.
`hub targets list [--tags a,b] [--version-label <label>]` shows them and selects targets that
have all the tags and exactly that label. Rules:

- A label is trimmed and keeps its case, 1–128 printable characters; an empty label clears it
  (`null`). Setting it is last-write-wins.
- A tag is trimmed and lower-cased, 1–64 of `a-z 0-9 . _ - + :` starting with a letter or digit;
  duplicates collapse, and one change cannot add and remove the same tag. Tags are added and
  removed one by one, so edits of different tags by several agents all apply; the list comes back
  sorted.
- Editing metadata changes nothing else: target id, sha256, Ghidra versions and Work references
  stay. Targets registered before this feature have `versionLabel: null` and `tags: []`.
- API: `PATCH /projects/:id/targets/:target {versionLabel?, addTags?, removeTags?}` returns the
  target; project export and import carry both fields.

**Files of a project: `hub s3`** (#189). The hub keeps files for a project, S3-style: the bucket is
the project, a key is a `/`-separated path. Agents use the CLI only:
`hub s3 put <file|dir> [--key <key or prefix/>]` (a folder goes up whole, key = prefix + relative
path; a file whose content is already under that key is not sent again), `hub s3 list [--prefix]`,
`hub s3 get --key <k> | --prefix <p> [--output]` (a prefix comes back as a folder) and
`hub s3 remove --key | --prefix`; `--project` defaults to the profile hub project. An object lives
as long as its project: it is removed by `remove` or with the project (`hub purge`), and it moves
with `hub export`/`import`; `hub gc` deletes content no object, target or plan refers to. Under the
hood: a subset of the S3 REST API (`PUT`/`GET`/`HEAD`/`DELETE /s3/<project id>/<key>`, ListObjectsV2
`GET /s3/<project id>?list-type=2&prefix=&continuation-token=`), JSON bodies, no multipart or tags;
content lives in the hub's content store, identical files once.

**Navigation: projects, targets, plans** (#186). A *project* is what is researched: one Ghidra
repository with its targets (builds) and plans (Work ledgers, each over one target). The three are
listed, shown and tagged the same way, with the tag rules above; `--project` always names a hub
project (default: the profile's), `--target` a target, `--plan` a plan.

| | Project | Target | Plan |
|---|---|---|---|
| list | `hub projects list [--tags]` | `hub targets list [--project] [--tags] [--version-label]` | `work list [--project] [--target] [--tags]` |
| show | `hub projects show [--project]` | (in the list) | `work show --plan` (with inventory sources) |
| edit | `hub projects set` description, tags | `hub targets set` version label, tags | `work set --plan` name, tags, `--target` |
| create | first `ghidra open [--project]` | `ghidra open <file> [--project]`, or `hub targets add <file>` without Ghidra import | `work create --plan --target --name [--tags]` |
| copy | | `ghidra derive` carries an analyzed build over to its next build; `ghidra version-tracking apply` carries matches between any two | `work copy --project DEST --from-project SOURCE --plan P [--as ID]` |
| remove | `hub projects remove --project [--force]` | `hub targets remove` | with its project |

**Consolidating** (#195). Work from several projects or builds is gathered into one project:
- `work copy --project DEST --from-project SOURCE --plan P` copies a plan with its whole history (functions,
  versions, tasks, reviews, events, attachments) beside DEST's plans. It binds to DEST's target of the same
  sha256 (`hub targets add` registers it). When DEST already has a plan with that id, `--as ID` copies it under
  another one. The source plan stays: remove its project when it is no longer needed. Event numbers continue
  DEST's stream, so restart event paging there.
- `ghidra version-tracking create --session S --target DEST --source-target SRC --correlators "Exact Function Bytes Match"`
  creates a saved VT project on snapshots. Review it with `matches`, `markup` and `decide`. Decisions stay
  in this project. `list --usage` includes sizes. `delete --tracking ID` requires Destructive permission
  and removes just that saved project. Working copy GC leaves these decisions alone.
- `ghidra version-tracking apply --session S --target DEST --source-target SRC` starts fresh Ghidra
  Auto VT, independent of saved decisions. Both contexts must be open. Specify `--source-session` if needed.
  Inspect the native status and working copy before publishing with `ghidra merge`. A cancelled create
  leaves no saved session. A cancelled or partial apply can leave local changes. If Ghidra has not initialized
  association markup status, `markupStatusKnown` is false and unavailable counts are omitted.
- `version-tracking options` lists Ghidra correlators and typed settings. Supply JSON by correlator for
  create, or by option name for apply. The AutoVersionTrackingTask defaults can differ from Ghidra's
  standalone script. In 12.1.4 the task enables duplicate matching with a 25-byte minimum. Repeated functions
  can produce millions of pairs. To skip that pass, pass
  `--options '{"Auto Version Tracking Options.Run Duplicate Function Correlator":false}'` to apply.
  The result lists settings Ghidra actually read. Cancellation is cooperative.
- `create --summary` and `matches --summary` use native match counts. Detailed pages still scan all matches
  for exact unmatched totals. `--limit` bounds output. `apply --summary` skips the association scan after Auto VT.

- `ghidra open --project P` opens in another hub project than the profile's; the context remembers it, so
  `merge`, `refresh`, `status` and the rest on that session and target use it. Every `work` command takes
  `--project` too (`work next --project ec2-native --plan poe2-packets`), so one profile serves every project.
- Registering a binary answers with `alsoIn`: other projects that already hold the same sha256. Their
  Ghidra analysis is separate; `ghidra open` shows them.
- `work set --plan P --target T` rebinds a plan to another target of its hub project with the same
  binary (sha256), e.g. when the plan's old registration is gone; another binary needs a new plan.
- `hub projects remove` deletes the Ghidra repository, targets, `hub s3` files, Work plans and the
  project; without `--force` it refuses while Work plans or Ghidra checkouts remain and names them.
  A frozen project (`hub export`) is removed the same way.

**No time or size limits** (#191, #195). Hub, Work ledger and Ghidra worker requests have no time limit, and a
native Ghidra operation runs until it ends: an operation over a large program takes as long as it
takes, including import analysis, queries, scans, emulation and the decompiler. Ghidra JVMs and Ghidra
Server are not killed on a clock while they start or stop; one that exits fails at once with its output.
Results, attachments and Work inventories have no size or count cap, and errors are not shortened. Paged
reads keep their page size and continue to the end; a scan budget (`--max-scan`) applies only when given.
Only the hub status probe (does a hub answer) and the wait for a starting local hub are bounded. A refusal by Ghidra Server is `hub.refused`, not `hub.unavailable`. A failure reports its whole cause
chain, and the top stack frames when the innermost exception has no message.

List rows are compact: projects carry state, description, tags and their numbers of targets and
plans; plans carry their target's name and version label and an ISO `createdAt`. `work next`
answers with the `target` to open in Ghidra. `work export` writes every function with its stage,
every graph node and edge, the tasks and the events, from which reports and progress graphs are built.
API: `PATCH /projects/:id {description?, addTags?, removeTags?}`, `POST /admin/projects`, and the
ledger operations `list`, `show` and `set`.

**Publish and refresh.** Unchanged: one context and checkout per agent, `merge` checks in,
refresh updates, Ghidra's multi-user merge resolves conflicts. Machines differ only by user name.
A running worker saves its program and runs the check-in or Update on it, as Ghidra's GUI does: Ghidra moves
the open program onto the new version, so the context keeps serving; a headless worker opens the program
again (well under a second) when that version holds edits of others. When the worker
cannot (another repository address, a check-in whose reply was lost, an open transaction), it is
stopped and the step runs on the closed working copy.

**Ghidra processes on a client.** Two kinds, and none started per command: one worker per open
context (its program stays open), and one native host per profile in the CLI owner
(`InsightNativeHost`). The host runs every operation that needs no open program — checkout,
status, closed-copy check-in/Update, import, export, release — and the file-level helpers (formats,
function databases, version tracking), each request on its own thread. It starts on the first such
request and stops after 10 minutes without one, when the owner exits, or before a runtime or profile
change; on stop, running operations finish first.

**Copy pool.** `open --session new` reuses a free working copy of the program; see [Working copies](#working-copies-sessions-and-the-copy-pool).

**Cleanup.** Working copies: `close` and `merge --close` keep the copy for the pool, idle cool-down stops the worker, and `gc` (also started by `open` at most hourly) releases unmodified copies, closed or open, not used for a day. A copy with unpublished changes or with files only it holds (context scripts, other programs in its project) is never released without `--force`, by gc or by `close --release`. Binary cache: an
entry may be removed when no context uses its target; it can be downloaded again. The hub deletes
nothing by itself: removing a target, a project or history is an explicit command; a binary is
removed with the last target that references it. Checkouts left by a machine that disappeared are
listed and released by an explicit command.

## Protocol

- HTTP + JSON for projects, targets, binaries and ledger; Ghidra Server protocol for repository data.
- Changing requests are idempotent by their content (see Determinism): registering a known
  `sha256` returns the existing target, uploading a present binary is a no-op.
- On connect the client checks the hub API version and the Ghidra runtime identity, which is the Ghidra
  version (`ghidra-12.1.4`) read from `application.properties`; a mismatch is a clear refusal, never a
  silent database upgrade. Installations are never hashed: the same version matches on every machine and
  operating system, and no file of an installation, cache, bundle or copy is re-hashed to detect tampering
  or corruption. A sha256 is computed only where it names content (a new binary, a cache key).
- The CLI owner connects once and keeps the connection and the hub project it looked up; it connects again
  (which starts a local hub that idled out) only after a request found the hub unavailable, and looks the
  project up again when the hub no longer knows it. A changing Ghidra step still asks for Ghidra Server
  (`POST /ghidra/ensure`) each time, because Ghidra Server stops when idle. Nothing is read back after
  Ghidra or the hub reports an outcome.
- **Hub unavailable:** open contexts keep working locally (reads, analysis, edits in the working
  copy). A context whose worker stopped (idle, owner restart) starts it again from the working copy
  alone: a worker needs neither the hub nor Ghidra Server, and its copy keeps the address it is bound to until the
  next open, merge or refresh re-binds it. `merge`/refresh, new targets, binary download and `work` fail with an explicit
  "hub unavailable" error. Nothing is queued silently.

## Moving between hubs

A project can move from one hub to another, e.g. from a local hub to a shared hub on another
machine:

1. The project is frozen on the source hub: no new checkouts, check-ins or ledger writes (ledger
   reads keep working).
2. Export bundles the repository directory, target registry, referenced binaries (targets and
   ledger attachments) and ledger. Import on the destination hands the repository to Ghidra Server before
   activation. Project id, target ids and ledger fencing counters are preserved.
3. The destination activates the project. The source hub accepts the tombstone only after the
   destination lists the project id, and keeps a tombstone "moved to <address>" so a
   machine still pointing at the old hub gets an explicit error naming the new address.
4. Machines switch their `hub` setting; checkouts re-bind to the new address on next open.
   Unpublished edits stay in the working copies.
5. Source data is deleted only by a separate explicit command (`hub purge`: repository, targets
   and ledger data; `hub gc` then removes the binaries nothing references any more).

Import refuses a project id that already exists on the destination. Binaries are deduplicated by
hash. Both hubs must run the same Ghidra version.

The migration of current per-profile servers uses the same import path: a legacy profile is an
export source (its repository, its `materials` inputs, its targets with their existing ids, its
ledger). Profile owners are rewritten from `publisher`/the OS user to the client user name.
`ec2-native` migrates last.

## Removed

Reader/publisher passwords and roles, keystore and its password, identity token, context worker
tokens, external authenticated server mode (`auth login --role`), `ghidra server admin`,
`server connect|disconnect`, and the #160 credential recovery.

## Determinism: no journals, receipts or unknown states

The system has one source of truth per kind of state: Ghidra Server and the working copy for
programs (versions, checkouts, modified flag), `hub.db` for the registry, the OS for processes
and autostart. Every command reads that truth and acts on it. Nothing else is persisted about
an operation in progress.

- No intent journals, completion receipts, process receipts, request ledgers or tickets.
- No `blocked`/`unknown` outcomes. A command either does its work or fails with a concrete
  reason (hub unavailable, merge conflict, invalid input).
- Changing operations are idempotent by construction, not by stored request ids. Example: merge
  publishes the working copy's changes; if a previous merge already checked them in, the checkout
  is unmodified and merge returns the current version. If the reply of that check-in was lost after
  the server committed it, the copy still has its old base and its changes; each check-in comment
  names its checkout and local version, so the repeat finds that version in the repository history,
  takes a fresh checkout instead of publishing again and returns that version.
- An interrupted operation leaves either the old or the new Ghidra state (check-in, checkout and
  version creation are atomic on the server). The next command observes which one.
- Ghidra recovery data after a crash is applied automatically on open.
- `hub.db` writes are single SQLite transactions.

Existing coordinator journals and receipts are removed in a follow-up issue; new hub code adds
none.

## Agent documentation

The current skill references (about 21,500 words, mostly internal receipts and edge cases) are
deleted. New agent documentation is written after the hub and the coordinator simplification,
in a separate issue. Until then the skills keep only a short entry pointing to generated help.

## Out of scope

Authentication, authorization and encryption beyond Ghidra's own TLS. A native Windows service
(Task Scheduler covers autostart without a service wrapper). Sharing sessions or contexts between
machines.
