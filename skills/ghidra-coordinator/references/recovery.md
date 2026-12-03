# Continue saved work

Retain the session/target returned by initial open. Continue the tuple through
`insight-cli ghidra open --session <id> --target <id> --json`. The native working project, checkout ID/base
and native change sets persist independently of the worker. Reopening uses that exact project
without importing a snapshot or silently receiving a newer shared version. Private workers
have no publisher credentials; service-only Update/check-in temporarily owns the stopped project.
Legacy detached contexts require explicit migration and remain retained.

If final checkout release refuses, saved private work remains retained. When the service
independently proves that the same checkout survived, reopen the same selectors to inspect
it. An empty merge can finish as failed/retained; an already published request keeps its
verified result. An unproved release or check-in outcome stays blocked for journal-based
recovery. Preserve its project and receipts rather than repeating a mutation with a new ID.

A check-in that was sent and ended without an answer is settled from its journal and the repository
history. When the checkout still stands at its base, Ghidra still reports it modified, no check-in is
active and no version carries the request's marker, nothing was published: repeating the merge with its
original request ID reports `conflict` with reason `not_published`, the private work stays, and a merge
with a new request ID publishes it.

If native `changes discard` loses its response, retry its original request ID or continue
the same session/target. Recovery requires a completed native discard journal and matching
new checkout identity/base, which Ghidra reports unmodified.
It does not repeat discard. An incomplete journal or mismatched checkout stays unknown;
preserve the project and any `.keep` file.

A Ghidra session that ends abruptly can leave unsaved changes as Ghidra recovery data in the
working copy. Opening the program would delete them, so `ghidra open` and every native
operation refuse with `blocked` and name the two ways out. Neither needs Ghidra itself:
`ghidra changes recover-unsaved --session <id> --target <id>` has Ghidra restore those changes
and save them into the working copy; `ghidra changes discard-unsaved --session <id> --target <id>`
(Destructive) has Ghidra delete them. Saved work stays in both cases, nothing is published, and
repeating either command is safe: with nothing left it reports `absent`. Then run the refused
command again.

First-import recovery uses the same scoped `ghidra open` or the original request ID/input.
Import/analysis writes a private snapshot and completion receipt before any initial publication.
If its worker is still running, continuation reports busy; wait and continue the same scope.
If that worker stopped before completing its receipt, continuation can repeat private analysis
from the immutable input while retaining previous attempts. A progressing analyzer can exceed the
default one-hour wall-clock budget: after verifying that worker has stopped, use `ghidra budgets set
--initial-import-seconds <seconds>` (up to 86400), then continue the same session/target. No partial
analysis checkpoint is implied. Terminal progress retains the last native message/counters; a new
attempt archives the previous observation as `progress-history-<uuid>.json`. A completed snapshot is reused.
Progress heartbeat, phase and terminal observation writes are diagnostic. An I/O failure replacing
`progress.json` cannot invalidate a completed private import or its prepared snapshot receipt.
A transient failure is cleared after a later successful observation; persistent observation failure
is reported privately while authoritative import and publication checks still run. Initial intent,
previous-observation retention and native completion receipts keep their existing validation.
If an older build reports a progress-persistence failure after preparing its snapshot, continue the
original scope: its validated prepared receipt reuses that full saved analysis without reimport.

Initial publication first creates a uniquely named staging object. A separate read-only process
verifies its complete saved DB buffers before a conditional server move to the absent canonical
path. It never checks in a new version of an existing canonical item. Lost promotion replies
are reconciled against the retained identity, one-version history and complete saved buffers.
Interrupted staging objects remain retained and can be replaced by another private stage;
they are not adopted as the canonical model. Foreign or mismatched canonical state stays blocked.
An older direct create that is provably owned and left only an incomplete `<Recovered>` entry
can be moved aside without deletion; its bytes and original receipt remain preserved.

Legacy first-import failures are also recoverable in the original profile. Continuation first
establishes that the old owned bootstrap worker has ended, then uses an authoritative repository
probe. An absent canonical item permits private preparation; an existing first version requires
independent readback. The old project, intent and original session/target remain preserved.

## Unresponsive headless backend

Continue the same session/target with ordinary `ghidra open` or a research read. When the
backend fails its identity preflight, the facade verifies the saved-view receipt
and independently authenticates the exact worker before retiring it and reopening the same native project.
This automatic retirement is limited to headless contexts without uncertain mutations, active
publication or a connected debugger. A failed health preflight is never permission to repeat a
script, save or publication. Journals, original projects and acknowledged pending edits remain.
Lifecycle diagnostics record `backend_unresponsive` followed by saved-project reopen.

On macOS ARM64 the packaged read-only kernel helper checks the same-user process, executable,
private root and digest of its unique context token without entering the JVM. It emits no token,
argument list or environment values. PID birth and profile bindings remain independently checked.
A missing/unreadable/mismatched proof stays blocked; never kill by port, basename or guessed PID.
Other platforms retain their existing ownership authentication; this does not claim equivalent
hang recovery where no independent proof is available. No compiler is required on installation.

A bridge/runtime upgrade can also be continued in the original scope. The old immutable
intent remains retained. Recovery checks input/settings/authority, stopped native ownership
and publication journals first. Existing canonical research is recovered from its latest
committed revision through independent exact-version/full-buffer readback; private pending
edits stay private. A revision change or live checkout blocks adoption. Only an authoritative
absent path permits a separately journaled preparation under the current verified runtime,
using the original lock and conditional creation. An unknown publication still freezes recovery.

## Merge or refresh that was never sent

A cancellation (or an unusable native service) can stop a merge or refresh before its native
Update or check-in ever left the CLI. That is provable, so it is not an unknown outcome: the request
ends as failed with `reason: not_sent`, a prepared publication intent is withdrawn (stored as a
refused publication), the lane stays open and local work remains pending. The original
`--request-id` then keeps reporting that terminal refusal (`coordinator.conflict`) with its `phase`,
`cause` and memory diagnosis (a suggested next command is given only in the first response); run the
merge or refresh again with a new request ID. The same applies when the worker pool was busy, blocked or
full, the worker could not be parked or stopped, or its server could not be reached before the step
was dispatched. Any other failure while the context was reopened or saved (a lost, failed or
unusable reply, an unacknowledged save) keeps its own unresolved outcome. A cancellation after a native step was sent keeps the
unknown-outcome rules below.

A native helper can also end before its step reached the server, most often because the machine
ran out of memory (many concurrent sessions or JVMs). The helper writes its operation journal
before its Update or check-in call (it may already have read from the server), so a helper that ended without an answer (exit, timeout, cancellation or
memory exhaustion) is reported as not sent (with `memory: exhausted`, `reason: out_of_memory`, the
concrete JVM cause such as a too-small paging file in `memoryCause` and the message, and the
original error as `cause`) when that journal is absent from the journal directory the coordinator
created and identified before dispatch (a moved or replaced checkout or directory proves nothing)
and no helper or publisher service that could still write it
remains: each has proved its exit, or is a publisher service the current owner still tracks as
serving. A helper that answered keeps its own outcome (refusal, migration, binding or unknown), and
a helper whose termination could not be proved keeps the outcome unknown. These proofs assume the
profile's single owner process; process records of any other owner must show their exit.

Only the live command, which itself observed its helper end, reports a step as not sent. An outcome
already recorded as unknown (for example after the owner process itself stopped) is never settled
from an absent journal: on Windows a machine crash can lose a written journal's directory entry,
and an Update that ran can leave the checkout unchanged (no incoming change, or a conflict). It
stays unknown until its own journal, or for a check-in the request marker in the server history,
establish the result; `insight-cli ghidra open --target <target> --session <session>` reconciles it.

Every refusal of a research or lifecycle command caused by an unresolved outcome
(`coordinator.blocked`) names the reconciling
command in its message and in `next.reconcile`, lists the owning context's unresolved requests
(ID, caller request ID, operation, state) and, when another session's publication holds the lane,
that publication. If a proof is missing, the lane stays frozen as described below; once the cause
(for example low memory or a busy server) is gone, run the reconciling open again. Never repeat the
unknown operation itself. While it stays frozen the saved project and its journals are retained.
A context-local outcome leaves the target free: research continues in a new session
(`next.continueElsewhere`, `insight-cli ghidra open --target <target> --session new`). An
unresolved publication or shared model holds the whole target (`targetHeld: true`, no
`continueElsewhere`): a new session of it waits as well, other targets are unaffected. When the
reconciling open cannot prove an outcome yet, it says so and when to run it again; replay an
original request ID to see how a reconciled request ended (`sessions status` lists only requests
that are still unresolved, so keep that ID). An open that failed while setting up (before any
reconciliation) is a plain failure; its replay reports that failure without running setup again.
A request settled as not sent is terminal: run the operation again with a new request ID. A merge or refresh
recorded as unknown keeps its error code and adds the same guidance to its message and result.
Commands in guidance name the profile (`--profile <name>`); machine-readable follow-ups (`next`)
always address the context that owns the outcome, never the refused one. `ghidra abandon` applies
only to legacy detached program attempts; for a native outcome it refuses with the same
reconciliation command.

## Interrupted save or close

After restoring profile storage, inspect the selected session and target with
`sessions status <session> --target <target>`. Retry the original save/close with the
same `--request-id`. If the original command had no caller ID, use the generated
`unresolvedRequests[].id` from status. This retrieves the original intent instead of
creating another close. A verified stopped worker lets close report `state: closed`
and retain the acknowledged private snapshot and pending changes; it sends no new save,
open, close or publication. Reopen the same session/target afterward.

If release cannot be proved, the command still fails with `coordinator.unknown`
and gives scoped status/process inspection commands. An authenticated live worker is not
closed again automatically. Retain its project and journals. After inspecting its retained
work, an operator may terminate that exact owned headless worker through
`tools processes kill <process>` with Destructive permission, accepting loss of any
unacknowledged in-memory work. Do not kill by guessed PID/port or stop the shared server.
Retrieve the same close request after that worker has ended. An unavailable endpoint or
changed process receipt is not proof of release; preserve the binding for investigation.

If a response was lost, inspect `sessions status <session> --target <target>`. Never infer
`applied` from a connection failure. A changing command's optional request ID binds one effective
intent inside the profile. Repeating the same ID/input retrieves its recorded outcome or
unresolved state; changing input under that ID fails. Without an ID, calls are new intentions.

For Java `scripts run-inline`, a versioned native executor records compilation, non-initializing
class resolution, initialization, construction and framework execution separately. A correlated
receipt proving `userCode: not_started` and `entrypointInvoked: false` before initialization
produces `state: rejected` with a terminal failed request. The context remains available and
its prior saved/pending work is unchanged. The CLI exits nonzero; the error result retains
bounded compiler/load diagnostics. Repeating that request ID retrieves the same rejection;
corrected source requires a new ID. Each attempt has isolated source/classes under profile
analysis storage, with annotation processing disabled and no reuse of older inline classes.

Initialization or constructor failure can have effects even when `run()` was never called.
These failures, framework/runtime failures and missing/malformed/lost acknowledgements remain
unknown. During framework execution `entrypointInvoked: null` means actual `run()` entry was
not independently observed. Console text cannot establish non-execution. This is not a sandbox
for adversarial same-JVM Java, and existing unknown script attempts are not reclassified from
their exception strings or an unchanged program snapshot. File/Python scripts retain their
existing conservative recovery semantics.

An unknown or partial effect retains its request intent, receipts and native project. Open the
same tuple to reconcile supported outcomes. A committed merge is recognised by its unique request
marker at the expected version in the repository history, read with read-only authority; it is never
checked in again merely because its response was lost. Until verification succeeds, publication
for this shared target is blocked across sessions. Saved private work remains retained.

Scalar reconciliation observes and saves an already present effect; it does not execute the
setter again. Supported structural/function edits can retain a saved-view receipt after an incomplete
response. For native contexts inspection must still match that receipt on the original saved
project; the receipt cannot recreate an older DB. Continuation adopts only fully verified effects
without replay. Unproved native work stays blocked and retained. An unproved program/script/external outcome remains unresolved. Preserve the profile
storage and credential store. Do not delete another session's project, stop a process by guessed
PID/port, or blindly repeat a script/external action to turn uncertainty into success.

The older prototype's `workers`, `findings`, `integrate` and batch `recover` commands are not the
public facade API. Its coordinator journals remain separate and are never silently migrated.

A lost UI navigation response can be verified from the live authenticated cursor without another
goto. If its original owned GUI process has exited, continuation reports the uncertain UI action
as disconnected and retains saved program work. It does not recreate the old cursor or re-enable
a previous prompt policy. Other unproved live UI effects remain retained until their outcome is
established or the original process is known to have ended.

## Native unknown attempts and legacy abandonment

For native contexts the snapshot-based `ghidra abandon` rollback is unsupported: replacing the
DB from a detached snapshot would lose native ancestry and could discard acknowledged private
work. Preserve the original project/journal and reconcile provable effects. Do not use discard,
GC, another request ID or a new server checkout as evidence that an unknown script did nothing.

The historical snapshot-based abandonment contract below applies only to its retained legacy
fixtures, not to native contexts admitted by the primary CLI.

### Historical detached abandonment

A post-mutation save timeout does not repeat the script or issue another save in the
error handler. Status exposes the original request identity and retained phase/budget.
Arbitrary script effects are never inferred from metadata or from an unverified DB.
After inspecting the retained attempt, explicitly stop only its verified owned worker
(`tools processes`, then `tools processes kill <process>` if required). Resume the
last acknowledged private snapshot with:

```sh
insight-cli permissions grant Destructive
insight-cli ghidra abandon --session <session> --target <target> \
  --request-id <original-request> --acknowledge-unknown-effects --json
insight-cli ghidra open --session <session> --target <target> --json
```

Abandon requires exactly one unresolved private program operation, an unchanged verified
previous snapshot/generation, a stopped original worker and no active publication or live
debugger. It retains the native project, candidate artifacts, original intent/execution and
previous diagnostic result. Its terminal request is `failed` / `state: abandoned` with
`outcome: unknown`; no effect is marked applied. Repeating abandonment retrieves the same
result. Earlier saved private edits remain pending. The original changing request ID cannot
execute again. Abandoning never undoes external effects or establishes what an arbitrary
script did; the acknowledgement explicitly accepts that uncertainty. Publication recovery,
initial import, UI and debugger attempts use their own protocols and cannot use this command.

## Explicit legacy migration

Legacy models require `ghidra migrate --target <target> --dry-run`, then the same
command without `--dry-run` (Destructive permission). Use `--all` for the profile.
Close selected workers first. Repeating migration resumes its retained journal; it never
retries an uncertain native check-in. Independent exact-version readback precedes checkout
release. Existing native models are unchanged. Detached snapshots with unproved native
ancestry/change sets are explicitly reported and retained, including private work.
A verified no-work failed open can be recovered without abandoning an arbitrary effect;
continue its original session/target with an ordinary new open request afterwards.

## Reclaim redundant storage

`ghidra gc --dry-run` reports reclaimable and retained copies by category. `ghidra gc`
(Destructive permission) removes unreferenced snapshots, duplicate exports, stopped detached
projects and caches, and releases checkouts Ghidra itself verifies as unchanged. Close workers
first; it never stops one. Pending, conflicted, uncertain and unverified work is retained with
a reason. Repeat the command after an interruption. Collection is not recovery: resolve an
unknown operation first.
