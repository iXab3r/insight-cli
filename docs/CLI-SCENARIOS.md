# Agent CLI scenarios

For CLI self-diagnosis, use `audit list --failures`, `audit show <operationId>` and
`audit export --output new-audit.json`. The [activity audit](ACTIVITY-AUDIT.md) explains
GC actions, request/trace correlation, retention, privacy and explicit coverage gaps.

The [business acceptance hierarchy](BUSINESS-SCENARIOS.md) defines agent-outcome scenarios,
including several CLIs on the same EXE; its executable Gherkin workflows are described in
[business acceptance](BUSINESS-ACCEPTANCE.md).

Interrupted first-import recovery uses the existing scoped open or original request ID. Private
analysis receipts and verified staging preserve the same profile/session/target without replaying
a canonical check-in; see the [recovery reference](../skills/ghidra-coordinator/references/recovery.md).

These are `insight-cli` commands with illustrative responses. They specify observable behavior;
exact output comes from the command's generated help and JSON. The
[design](DESIGN.md#product-model) owns the model. Factory supplies the same command
tree for CLI help, human/JSON output and API execution; no separate product RPC methods are invented.

## Fast first import and observable progress

```
insight-cli ghidra open ./client.exe --session new --json
insight-cli ghidra progress --session <session> --target <target> --json
insight-cli ghidra analysis run --session <session> --target <target> --json
```

New inputs skip full automatic analysis by default. The progress call reads first-open
observations without launching Ghidra: stage, elapsed/heartbeat and optional task-local
counters/message. It remains available while the original open runs; locate reserved selectors
through sessions list/status if the host has not yet returned the final result. Keep the same
host execution and report meaningful changes at roughly 5-10 second observation intervals.
`--analysis` is an explicit full-analysis opt-in for the first import; `--no-analysis` retains
its explicit fast spelling. Reopening existing selectors preserves their stored settings;
conflicting flags fail. Later analysis run/reanalyze is an ordinary scoped private mutation,
and is not described by the earlier initial-open progress record. Unknown or stale progress
is not successful completion; recovery and publication receipts remain authoritative.

## Command baseline

| Command | Purpose |
| --- | --- |
| `ghidra open <input> --session new` | Determine target identity and start independent work |
| `ghidra open <input> --session <id>` | Open another input in the same session |
| `ghidra open --session <id> --target <id>` | Continue the saved context, including after a failure |
| `ghidra strings search` | Find bounded string results |
| `ghidra xrefs to` | Locate references and their containing functions |
| `ghidra functions get/decompile/rename` | Inspect and update a function |
| `ghidra comments get/set` | Read and change a scoped comment |
| `ghidra refresh` | Receive shared changes while preserving local work |
| `ghidra merge [--close]` | Publish supported local changes with precondition/outcome checks; the context stays open at the published version unless `--close` |
| `sessions status <session> --target <id>` | Inspect context/publication status without replaying a write |

Research operations require both `--session` and `--target`, including when a session has only
one input. Input-opening calls may derive target identity from the supplied path. Scoped JSON
results echo both identifiers. Counts describe the selected context. Missing selectors fail
with a nonzero exit status rather than guessing an active input.

Merge and refresh are explicit. Opt-in per-context synchronization exists; manual remains the default. See [extensions and sync](../skills/ghidra-coordinator/references/extensions-and-sync.md).
Target source bytes are immutable; publishing analysis does not patch the EXE.

## Research one input

A opens the EXE; B independently runs the same command:

```sh
insight-cli ghidra open ./client.exe --session new --json
```

```json
{"session":"s_a","target":"t_client","state":"ready"}
```

B receives `s_b` and the same `t_client`. Both initially see the shared analysis at R1.

A searches for a string, then follows its address to references:

```sh
insight-cli ghidra strings search --session s_a --target t_client --contains "config.json" --limit 10 --json
```

```json
{
  "session":"s_a","target":"t_client",
  "items":[{"address":"0x140008040","text":"config.json"}],
  "truncated":false
}
```

```sh
insight-cli ghidra xrefs to --session s_a --target t_client --address 0x140008040 --json
```

```json
{
  "session":"s_a","target":"t_client",
  "items":[{
    "from":"0x140001027","to":"0x140008040","kind":"data",
    "function":{"address":"0x140001000","name":"LoadConfig"}
  }],
  "truncated":false
}
```

The containing function is directly usable in the next call:

```sh
insight-cli ghidra functions decompile --session s_a --target t_client --address 0x140001000 --json
```

```json
{
  "session":"s_a","target":"t_client",
  "address":"0x140001000","name":"LoadConfig",
  "code":"int LoadConfig(void) {\n  return read_settings_file(\"config.json\");\n}"
}
```

A interprets this evidence and chooses the new name and comment:

```sh
insight-cli ghidra functions rename --session s_a --target t_client --address 0x140001000 --name LoadConfigFile --json
insight-cli ghidra comments set --session s_a --target t_client --address 0x140001000 --kind eol --text "Reads settings from config.json" --json
```

Each returns:

```json
{"session":"s_a","target":"t_client","state":"applied","sharedState":"pending"}
```

```sh
insight-cli ghidra functions get --session s_a --target t_client --address 0x140001000 --json
```

```json
{
  "session":"s_a","target":"t_client",
  "address":"0x140001000","name":"LoadConfigFile",
  "comments":{"eol":"Reads settings from config.json"}
}
```

The edit acknowledgments mean the local work is recorded for recovery. B still sees the original
name/comment in its own context; publication by A will not silently replace B's view.

## Two inputs in one session

A opens another input without replacing the client context:

```sh
insight-cli ghidra open ./helper.exe --session s_a --json
```

```json
{"session":"s_a","target":"t_helper","state":"ready"}
```

The address `0x140001000` in helper is an unrelated function. A records a helper comment:

```sh
insight-cli ghidra comments set --session s_a --target t_helper --address 0x140001000 --kind eol --text "Initializes the worker" --json
```

```json
{"session":"s_a","target":"t_helper","state":"applied","sharedState":"pending"}
```

Calls selecting `t_client` still address client. Merge/refresh on client never include or reset
helper changes; pending counts in their replies are not session-wide totals.

## Disjoint changes and incoming updates

B changes a different function in client:

```sh
insight-cli ghidra comments set --session s_b --target t_client --address 0x140001100 --kind eol --text "Checks record count" --json
```

```json
{"session":"s_b","target":"t_client","state":"applied","sharedState":"pending"}
```

A publishes its two client changes:

```sh
insight-cli ghidra merge --session s_a --target t_client --json
```

```json
{"session":"s_a","target":"t_client","state":"merged","sharedRevision":"R2","applied":2,"pendingChanges":0}
```

A's helper comment remains pending. B explicitly receives the client updates:

```sh
insight-cli ghidra refresh --session s_b --target t_client --json
```

```json
{
  "session":"s_b","target":"t_client","state":"updated","sharedRevision":"R2",
  "receivedChanges":1,"preservedLocalChanges":1,"conflicts":[]
}
```

B now sees A's name/comment and its own record-count comment. B publishes the latter:

```sh
insight-cli ghidra merge --session s_b --target t_client --json
```

```json
{"session":"s_b","target":"t_client","state":"merged","sharedRevision":"R3","applied":1,"pendingChanges":0}
```

## Native conflicts

A refreshes client to R3. A and B change the same function/type differently; A publishes.
B's native Update/check-in requires a decision. The command exits nonzero, publishes nothing
and retains B's saved native project, checkout ID and original base. `sessions status` exposes
`engine: ghidra-native`, checkout identity/base/state and a bounded Ghidra conflict description.

No partial scalar refresh or TypeScript winner is applied. The old scalar
`--resolve-conflict --expect-shared` flags cannot resolve native decisions. The native decision/
resume transport is not implemented. Adjust work privately and let native Update evaluate it
again under a new request, or retain the old context and explicitly transfer intended work
onto a fresh context. Do not replay an arbitrary script as a merge algorithm.

## Failure and continuation

For this branch of the walkthrough, B leaves its R4 conflict unresolved. A edits the other
client function and publishes, but the service stops after publication commits and before the
successful response reaches A:

```sh
insight-cli ghidra comments set --session s_a --target t_client --address 0x140001100 --kind eol --text "Rejects invalid record counts" --json
insight-cli ghidra merge --session s_a --target t_client --json
```

A received `applied` for the local edit, then a connection failure for merge. A cannot infer
publication success or failure from that connection failure. After service restoration:

```sh
insight-cli sessions status s_a --target t_client --json
```

```json
{"session":"s_a","target":"t_client","ghidra":{"mergeState":"unknown"}}
```

```sh
insight-cli ghidra open --session s_a --target t_client --json
```

If durable evidence establishes that publication completed:

```json
{
  "session":"s_a","target":"t_client","state":"ready",
  "mergeState":"merged","sharedRevision":"R5","pendingChanges":0
}
```

The publication is not repeated. If evidence cannot establish the result, it remains unknown;
further publication affecting that shared model stays blocked rather than guessing or blindly
checking in again. Unknown check-in freezes the publication lane until the request journal and repository history establish the outcome.

B reopens its own context and still reads its unresolved local value:

```sh
insight-cli ghidra open --session s_b --target t_client --json
insight-cli ghidra comments get --session s_b --target t_client --address 0x140001000 --kind eol --json
```

```json
{
  "session":"s_b","target":"t_client","address":"0x140001000","kind":"eol",
  "text":"Loads settings from embedded data","sharedState":"conflict"
}
```

A can independently reopen `s_a / t_helper` and recover its unpublished worker comment. Reopening
either context does not replace the private view with the latest shared version.

## Several CLI processes

Different processes selecting `s_a / t_client` share its local work. Processes selecting
`s_b / t_client` or `s_a / t_helper` select separate contexts. Changing calls on the same context,
including merge/refresh, execute sequentially; simultaneous submission has no promised order.

For a concurrent setter and merge: if the setter executes first, its change is included; if
merge executes first, the later edit remains pending. A caller requiring inclusion waits for
the setter's `applied` response and then invokes merge. No process selector or manual lock is
added to the research API. The ordering rule does not claim atomic multi-call database updates.

## Optional request identity

An agent that needs to retry initial open after losing its response can supply a stable request ID:

```sh
insight-cli ghidra open ./client.exe --session new --request-id open-A-001 --json
```

```json
{"session":"s_a","target":"t_client","state":"ready"}
```

Repeating the same intent with `open-A-001` retrieves the same session/result or the request's
unresolved state; it does not create another session. Reusing it with changed effective input
fails. Without a supplied ID, each invocation is a new intent.

The same option is available for setters, merge, scripts, batches and other changing commands:

```sh
insight-cli ghidra merge --session s_a --target t_client --request-id merge-A-001 --json
```

If the response is lost, retrying with that ID observes/reconciles the original publication,
without submitting another check-in. Unknown/partial outcomes are not transformed into success.
Script/debugger/external actions are never blindly repeated under an unresolved request ID.

API execution uses the existing Factory method and command arguments, for example:

```json
{
  "method":"cli.execute",
  "params":{
    "argv":["ghidra","merge","--session","s_a","--target","t_client","--request-id","merge-A-001","--json"]
  }
}
```

This shows method/params only, not the full transport envelope. No separate product RPC method
or required agent-visible job entity is introduced.

## Complex changes and a diverged base

An agent can edit types, signatures, structures and other analysis through the facade.
A divergent base uses native Ghidra Update with native ancestry/change sets; there is no
coordinator category whitelist. Conflicts preserve the whole original native working copy.
The [primary native integration](NATIVE-CLI-INTEGRATION.md) identifies tested scope and limits.
An explicit new session remains available when the agent wants a separate current checkout;
it is not an automatic replay or whole-version replacement.

## Opt-in publication in the A/B workflow

```sh
insight-cli ghidra sync-policy set --session s_a --target t_client --publish after-edit --refresh manual
insight-cli ghidra comments set --session s_a --target t_client --address 0x140001000 --kind eol --text "A verified name" --request-id a_edit
insight-cli ghidra sync-policy set --session s_b --target t_client --publish after-save --refresh before-edit
insight-cli ghidra comments set --session s_b --target t_client --address 0x140001000 --kind pre --text "B evidence"
insight-cli ghidra save --session s_b --target t_client --request-id b_save
```

A's edit includes a verified `automatic.publication` result. B's edit first receives A's shared
change and saves B's local comment; B's scoped save then publishes its pending work. Ordinary
reads preserve B's private view until this refresh boundary or explicit refresh. If B already
changed the same field, before-edit refresh retains both values and refuses to start the edit.
If divergence appears before save's merge, save fails with the retained local acknowledgment
and publishes nothing. A lost merge reply follows the same reconciliation and no-replay rules
as explicit merge; the request ID retrieves this workflow after owner replacement.

## Choose storage and resume a cross-volume migration

Inspect `storage show --json`. Migration/configuration also select the base for new profiles;
`--profile-only` preserves the previous default. Use `storage default --directory BASE` to
select an already migrated base without moving initialized profiles. New profiles fail if
that disk is missing, rather than creating local data. An empty profile can use `storage configure --directory BASE`;
existing work uses `storage migrate --directory BASE --dry-run` then the same command without
`--dry-run`. Both require Update and append `insight-cli/<profile>` to BASE. Close this profile's
contexts and stop owned servers/processes first; other active profiles are preserved.

The complete workspace/materials/temp/runtime trees move, including snapshots, native DBs,
local repositories, unknown requests/candidates, temporary verification data, runtime installs
and caches. Factory settings/permissions/IPC/logs and platform secrets keep their locations.

An interrupted move freezes research. `storage resume` verifies retained copies and continues;
`storage rollback` restores source only when this cannot discard post-migration writes.
After independent native reopen/readback, grant Destructive and run `storage cleanup` to free
verified original copies. Cleanup intent disables rollback; interrupted cleanup uses resume.
Stable old paths remain compatibility links. A stopped unknown-operation profile can migrate
without replaying scripts/publications or declaring their effects applied. See the complete
[storage contract](../skills/ghidra-coordinator/references/storage.md).

### Sparse raw-byte code-reference search

On an owned no-analysis x86-64 target, a researcher supplies 1–64 exact targets, an inclusive
byte range and explicit supported forms to `ghidra analysis code-references`. ReadOnly CLI
and JSON-RPC return the same candidate evidence, widths, boundary status, coverage counters and
stateless cursor. A paged scan matches an unpaged scan without missing tail/overlapping starts.
Adjacent executable initialized blocks admit a crossing decode; gaps and ineligible memory do
not. Candidate/byte/result/deadline stops preserve the first unchecked start. Scope/selector
conflicts fail before dispatch; a restored process invalidates the old cursor. Saved snapshot,
generation and request journal remain unchanged during research reads.

### Sparse interior-address inspection

An owned sparse database has a known function entry at `180001000` but a saved one-byte body.
An agent has observed instruction address `18000108c`. Ordinary inspection remains a not-found
read; an explicit `functions inspect --functions 18000108c --resolve-address containing-or-preceding
--max-entry-distance 4096 --fields entry_point,decompiled_code --include-call-context false`
returns the selected entry and `resolution.kind=preceding-entry-candidate`, distance 140 and
`recordedBodyContainsAddress=false`. That is navigation evidence, not established membership.
The same guarded call can resolve 20 addresses with mixed policy misses. Shared entries are
read once; original result rows still consume the shared text budget. See the
[sparse-navigation reference](../skills/ghidra-coordinator/references/sparse-navigation.md).

### Raw literal discovery in a sparse database

An owned no-analysis PE has literal bytes but no defined strings. `ghidra strings anchors
--text Widget --encodings ascii,utf16le --scan-from START --scan-through END` returns exact
interior raw hits and separate bounded candidate text, retaining overlaps, both encodings and
odd-address UTF-16. Adjacent initialized blocks admit crossing hits; holes/uninitialized memory
do not. Missing/invalid context preserves hits. Page byte/candidate/result/deadline stops keep
the first unchecked pair in a stateless cursor. Old views fail before dispatch; changed views,
lost replies and malformed facts fail without replay. CLI/RPC share ReadOnly behavior and do
not change saved context or request journal. See the [sparse-navigation reference](../skills/ghidra-coordinator/references/sparse-navigation.md).

### Inspect current PE runtime regions in a sparse program

```sh
insight-cli ghidra functions inspect --session S --target T --functions 180100008,180100028 \
  --resolve-address containing-or-pe-runtime --max-unwind-bytes 4194304 \
  --fields entry_point,decompiled_code --include-call-context false --json
```

The whole current mapped PE32+/AMD64 Exception Directory is validated before any runtime entry
is accepted. DB conflicts/missing entries retain evidence; unavailable/incomplete/malformed
metadata prevents automatic selection. Runtime regions do not prove semantic whole-function
bounds or instruction starts; leaves can have no record. See the [sparse-navigation reference](../skills/ghidra-coordinator/references/sparse-navigation.md).

## Share a reconstruction between agents

The owner asks two agents to reconstruct functions of `client.exe` together. The orchestrator
binds a Work project to the target and imports the function inventory:

```sh
insight-cli -p RE targets add client.exe --json
insight-cli -p RE work create --project client --target TARGET --name Client --request-id create-client --json
insight-cli -p RE work import --project client --file functions.json --request-id import-1 --json
```

Agent A takes a nonoverlapping slice, gets its exact inputs as files and submits source plus a
passport for the whole slice. While it works it renews the lease:

```sh
insight-cli -p RE work next --project client --worker agent-a --count 10 --request-id a-next-1 --json
insight-cli -p RE work handoff --lease LEASE --materialize task-a --json
insight-cli -p RE work heartbeat --lease LEASE --request-id a-renew-1 --json
insight-cli -p RE work submit --lease LEASE --file task-a/submission.json --request-id a-submit-1 --json
```

Agent B cannot review its own work; it asks for a review slice, decides each package and submits:

```sh
insight-cli -p RE work next --project client --worker agent-b --kind review --request-id b-next-1 --json
insight-cli -p RE work handoff --lease LEASE --materialize review-b --json
insight-cli -p RE work review --lease LEASE --file review-b/review-manifest.json --request-id b-review-1 --json
```

A lost reply is retried with the same request ID and identical input; the saved receipt is
returned instead of a second mutation. An overlapping or expired lease fails with a stale error
instead of overwriting. `work brief` and `work dashboard` show progress; a package with declared
unknowns stays `partial` after approval, and `work certify` refuses strict 1:1 acceptance.
See [Work ledger](WORK.md) and the
[work tracking reference](../skills/ghidra-coordinator/references/work-tracking.md).
