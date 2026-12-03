# Activity audit

The activity audit is an automatically enabled troubleshooting history for the CLI's own work.
It complements the research ledger; it neither replaces recovery records nor proves native
completion. Read it without starting tools, opening a research workspace or requiring configured
analysis storage to be available.

```text
insight-cli --profile investigation audit status --json
insight-cli --profile investigation audit list --failures --json
insight-cli --profile investigation audit list --command "ghidra gc" --json
insight-cli --profile investigation audit list --session <session> --target <target> --json
insight-cli --profile investigation audit list --request <original-request-id> --json
insight-cli --profile investigation audit list --trace <traceId> --json
insight-cli --profile investigation audit list --event audit.gc --json
insight-cli --profile investigation audit show <operationId> --json
insight-cli --profile investigation audit export --output new-audit.json --limit 1000 --json
```

## Events and correlation

Every admitted service handler records `command.started`, followed by `command.succeeded` or
`command.failed`. Each invocation gets a fresh `operationId`, including a caller's retry which
returns a recorded ledger result. The audit does not dispatch or retry a tool operation itself.
An operation groups events across asynchronous phases; it is distinct from a durable request ID.

Records have schema version, monotonic `sequence`, UTC `at`, owner PID, static command name,
event kind and validated internal session/target/context/request IDs when available. The initial
record for `--session new` may lack a session; later request/outcome records link the generated
session. Session/target/request filters select the matching attempts, including their start.
`--trace` joins events to an existing transport trace. A caller-chosen request ID is stored only as SHA-256, even if it resembles `q_<UUID>` or
`a_<UUID>`. Canonical request IDs are bound by committed ledger notifications, not guessed from
caller inputs or generic command results; `--request` hashes it for lookup.

Research and administration `request.state` events follow a successful ledger transaction commit.
Rolled-back writes and cached replays do not produce fictitious state transitions. Accepted,
running, applied, failed and unknown remain distinguishable. They are observations; the durable
request/publication ledger still decides recovery and liveness.

HTTP failures record the safe transport stage (`fetch`, `body`, `status`), method, loopback port,
allowlisted cause codes and HTTP status when available. The terminal command record retains the
existing timing `traceId`, if present, to join `workspace/diagnostics/timings.jsonl`. Neither a
socket error nor an audit outcome identifies the peer's root cause by itself.

GC records start, finish or failure, per-category counts/bytes, conservative retention reasons,
and each coordinator removal/release action's start and observed result. Dry runs record
`gc.remove.planned`, never completed deletion. Resource locators are SHA-256 of their normalized
workspace-relative path, not filenames or absolute user paths. Recognized artifact SHA identities
and context IDs are retained explicitly so a deleted snapshot can still be identified. A directory removal is one action,
not a claim that every descendant has an individual record. Native release remains Ghidra's
operation. If its acknowledgment is missing, the audit does not declare it complete.

## Reading and export

`audit list` returns newest events first, at most 200 per page, with `hasMore` and exclusive
`nextBefore`. Pass it as `--before` for the next older page; concurrent appends do not shift the
cursor. `show` applies the same paging within one operation. Optional `--since`/`--until` use ISO
timestamps with explicit timezone; `--command` is an exact static command name and `--event`
selects an exact event kind (for example `audit.gc`). `--failures`
selects failure events, including recorded unknown request outcomes.

`export` writes one sanitized snapshot page, at most 10000 events, with the store ID, sequence
range, retention counts and the next cursor. It requires Update permission and an explicitly
named new file. Existing files and symlinks are refused; incomplete newly created exports are
preserved on write failure. Read another page explicitly when `hasMore` is true. No host paths,
request payloads or credentials are added to the exported document. Export is not automatic
upload. Audit inspection/export does not recursively audit itself.

## Persistence, retention and failures

Each Factory profile's control directory owns `audit/activity.sqlite`; `audit status` reports its
path. Operational audit stays with control metadata and application logs when analysis storage
moves. Ghidra GC never removes it. This separate SQLite store adds no schema migration to research
workspaces. SQLite serialized transactions, FULL synchronization and automatic free-page
reclamation support concurrent writers and durable command starts.

The shared per-profile policy bounds the committed main database to **16 MiB**, at most
20000 events and 30 days of history. Its policy and sweep counters are persisted in the store;
other processes opening the same profile use that policy, rather than allocating per-instance
journals or relaxing it to their defaults. SQLite has no waiter queue, so a continuously
re-entering writer could starve others. Each writer therefore registers an ordered marker
(`.writer-<time>-<pid>-<random>`) beside the database; only the oldest live waiter contends with
short, jittered lock attempts, and the marker is removed once the lock is held or the
three-second wait ends. Markers of dead processes or older than any admission wait are ignored
and removed. Under machine-wide I/O saturation a commit can still exceed that wait: the event is
then not recorded and the command continues with a warning. Only failure
to acquire the lock is retried; inserts, commits and tool operations are never replayed. Independent profiles have independent limits; this is
not a machine-wide quota over arbitrarily many profiles.

Count/byte pressure is checked on each append. An active profile also checks age at most every
five minutes. Cleanup is part of the append transaction, not an agent task, timer or external
schedule. Idle profiles generate no data; age cleanup occurs on subsequent activity. Pressure
cleanup leaves headroom instead of deleting one record on every append. SQLite FULL auto-vacuum
returns freed pages to the filesystem at commit, so bounding rows does not leave a growing file.
DELETE journal mode avoids a WAL accumulating behind readers. A transient rollback journal can
add roughly another database's size while a transaction runs; a legacy larger store's first
compaction can temporarily reflect its old size. Concurrent writers share this journal too.

Each sweep writes one `audit.gc` event directly in the same transaction as deletion and counters.
It is never recursively passed through the append/GC pipeline. The event includes its automatic
trigger, removed/expired counts, retained count and live-page byte observations. `liveBytesAfterPrune`
is measured before adding the summary itself; `status.bytes` is the actual file length. Periodic
checks with nothing to delete are recorded once per cadence, not once per instance or record.
GC reports themselves participate in retention. `maintenance.runs`, `lastSweepMs`, `lastRemoved`,
`prunedEvents` and sequence bounds disclose activity and expired history even after old reports go.

This is an event window, not a guarantee to retain every complete operation. Rows are never
rewritten as a new outcome. Explicitly exported reports belong to the caller and are not silently
deleted by automatic GC. The local owner can alter files; this is not signed compliance data.

Audit format 1 is readable without changes. Its first new write atomically upgrades only this
audit store to format 2, applies the shared policy and records any resulting sweep. Research
workspace schemas are untouched. A persistent insert guard fences a pre-admitted legacy writer
as well as normal version admission; an older audit implementation must warn and preserve the
new format, while its research command outcome remains unchanged. Linked/corrupt/incompatible
stores or unsupported storage modes are not reset or forcibly converted.

A start without a retained terminal event means **outcome not recorded**, not "still running" or
"safe to replay". `status` samples at most 20 such starts. Retention can also remove part of an
attempt. Abrupt owner exit, permission loss or a full disk can leave incomplete history.

Audit write failures produce a bounded warning on stderr in human, JSON and RPC execution. They
never change an acknowledged operation into a failure, replace its original exception or authorize
a replay. After the first failed audit write, remaining audit writes for that command are skipped;
the next command probes again. A blocked audit cannot cause repeated waits inside a long GC. `status.lastWriteFailure` is the current owner's last observed write failure; it is
in-memory and does not survive owner restart. A read-only status check does not guarantee the
next write. Unreadable, linked, corrupt or newer-schema audit files are refused and preserved,
never silently reset. Missing history is not proof that no action happened.

## Privacy and coverage

The writer constructs records from finite machine fields, not generic serialization/redaction.
It does not log argv/options, stdin, environment variables, paths, tokens, auth identities,
comments, decompiled code, response bodies, raw exception messages or stacks. Auth callback
outcomes are observed without their inputs. Numeric counts, internal IDs and resource/caller
hashes are diagnostic metadata and can still reveal activity patterns; share exports deliberately.

Factory owns parsing, permissions, profiles and IPC. This module uses its existing handler API;
it does not fork or copy Factory. Pre-dispatch parsing/permission failures, Factory profile
management, package-only metadata/help and client/IPC stages have no module handler and are not
claimed as covered. Background process lifetime remains observable through `tools processes` and
Ghidra lifecycle receipts, not inferred from a command's successful acknowledgment. `audit status`
reports these coverage boundaries. Audit records never grant native, mutation, cleanup or replay
authority, and retention cannot discard research journals, private edits or unknown-operation data.
