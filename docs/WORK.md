# Work ledger

`insight-cli work` is an opt-in, profile-owned ledger for reconstructing a program with several
agents. It records which functions exist, who is working on which slice, what each worker
submitted (source plus a structured "passport"), the evidence behind it and an independent
review. It does not launch agents, Ghidra or any other tool, and it never claims that a
reconstruction is proved 1:1 (`work certify` always fails closed).

The agent-facing contract, including every input format, is the packaged
[work tracking reference](../skills/ghidra-coordinator/references/work-tracking.md). This page
explains the model and where the code lives.

## When to use it

Use it when the project owner wants several agents to share reconstruction state of one binary:
assignments must not overlap, results must survive lost replies and restarts, and a different
worker must review each package. For a single agent or for free-form research, ordinary files plus
`insight-cli artifacts save` are enough (see the `insight-re` skill).

## Model

| Entity | Meaning |
| --- | --- |
| Project | One reconstruction of one immutable target (`targets add`), with a revision counter and an epoch |
| Function | `fn:<binary-sha256>:<rva>`; carries a stage, a version and its current package |
| Dependency graph | Immutable nodes (`global`, `type`, `vtable`, `dispatch-site`, …) and edges with confidence; writer edges reserve resources |
| Task | A leased slice of functions of kind `reconstruct` or `review`, guarded by a monotonic fence |
| Package | Retained source + passport submitted for a function version; reviewed by another worker |
| Event | Durable journal entry; every mutation also stores its request intent and receipt |

Function stages: `discovered` → `partial` / `reconstructed` → `corpus_match` / `mismatch` →
`reviewed`. A package with declared unknowns stays `partial` even after approval. A review state
(`none`, `approved`, `rejected`, `stale`) is derived from the current source, passport and
definition revision.

Key rules:

- **Fenced leases.** `next` (or `plan` + `claim`) reserves function IDs, explicit resource keys and
  the targets of the function's writer edges (`writes`, `initializes`, `owns`, `frees`). Calls and
  reads never lock. An expired lease can be reclaimed with a higher fence; stale writes fail.
- **Independent review.** The author of a package cannot review it.
- **Durable request IDs.** Every mutation needs a unique `--request-id`. After a lost reply, retry
  with the same ID and identical inputs to get the saved receipt; changed input fails.
- **Invalidation, not overwrite.** Revising a definition or adding a writer edge invalidates the
  affected packages and cancels the assignments that froze them; history is kept.
- **Epochs.** `restore` creates a fresh epoch and cancels historical leases, so old workers get
  `work.taskCancelled` instead of writing into restored state.

## Walkthrough

This sequence was run against a disposable profile; IDs are shortened.

```sh
insight-cli profile create RE
insight-cli -p RE permissions grant Update
insight-cli -p RE targets add client.exe --json          # -> target t_26f2…, binarySha256 6dc0…

insight-cli -p RE work create --project client --target t_26f2… --name Client \
  --request-id create-client --json
insight-cli -p RE work import --project client --file functions.json \
  --request-id import-1 --json                            # -> added: 2
```

`functions.json`:

```json
{"schema":1,"kind":"function-definitions","binarySha256":"6dc0…","reportedTotal":2,
 "functions":[{"rva":"0x1000","name":"LoadConfig","risk":"normal","resources":["global:6dc0…:4000"]},
              {"rva":"0x1200","name":"ParsePacket","risk":"high"}]}
```

A reconstruction worker takes a slice, materializes it and submits:

```sh
insight-cli -p RE work next --project client --worker agent-a --count 1 \
  --request-id agent-a-next-1 --json                      # -> task, fence, lease "wl1.…"
insight-cli -p RE work handoff --lease wl1.… --materialize task-a --json
insight-cli -p RE work heartbeat --lease wl1.… --request-id agent-a-renew-1 --json
insight-cli -p RE work submit --lease wl1.… --file out/submission.json \
  --request-id agent-a-submit-1 --json
```

`out/submission.json` points at the source and passport files, relative to the manifest:

```json
{"functions":[{"id":"fn:6dc0…:00001000","source":"LoadConfig.cpp","contract":"LoadConfig.passport.json"}]}
```

The passport has the text fields `signature`, `abi`, `inputs`, `outputs`, `memoryEffects`,
`errors`, `threading`, `nondeterminism`, `recheck` and the string lists `unknowns`,
`dependencies`, `observations`, `inferences`, `rejectedIdeas`.

A different worker reviews it. `handoff --materialize` writes `review-manifest.json` with
`approved: null`; the reviewer decides and submits:

```sh
insight-cli -p RE work next --project client --worker agent-b --kind review --count 1 \
  --request-id agent-b-next-1 --json
insight-cli -p RE work handoff --lease wl1.… --materialize review-b --json
# edit review-b/review-manifest.json: "approved": true, "note": "review.md"
insight-cli -p RE work review --lease wl1.… --file review-b/review-manifest.json \
  --request-id agent-b-review-1 --json
```

Observe progress:

```sh
insight-cli -p RE work brief --project client --json      # LoadConfig: partial, approved; ParsePacket: discovered
insight-cli -p RE work dashboard --project client --output client.html --json
insight-cli -p RE work timing --project client --json
insight-cli -p RE work certify --json                     # always fails: work.proofVerifierUnavailable
```

`backup`, `verify-backup` and `restore` move a ledger between profiles; `export` writes a
consistent JSONL checkpoint of one project.

## Storage

The ledger is `work.sqlite` (WAL, `synchronous=FULL`) in the profile workspace, next to
`workspace.sqlite`. Inputs and submitted files are captured as content-addressed artifacts in the
same workspace. The live dashboard is written to `workspace/work-views/<project>.html`. All
clients of a profile go through its Factory IPC owner; keep the profile on local storage, not SMB.

## Code

| Path | Responsibility |
| --- | --- |
| `skills/ghidra-coordinator/src/work/commands.ts` | Factory command tree, options, permissions, file capture, `--materialize` |
| `skills/ghidra-coordinator/src/work/store.ts` | SQLite schema and migration, planning, leases, submissions, reviews, invalidation, events |
| `skills/ghidra-coordinator/src/work/model.ts` | Validation, function identity, passport fields, review state, lease tokens |
| `skills/ghidra-coordinator/src/work/backup.ts` | Backup, verification and restore into a fresh epoch |
| `skills/ghidra-coordinator/src/work/dashboard.ts` | Read-only HTML projection |
| `skills/ghidra-coordinator/src/work/timing.ts` | Author/review timing from recorded events |

Tests are offline and live in `skills/ghidra-coordinator/tests/work*.test.ts`: `work.test.ts`
(store rules), `work-ledger.test.ts` (concurrency, invalidation, backup/restore, migration, timing),
`work-review-state.test.ts`, `work-reopen-review.test.ts`, and CLI/RPC tests
`work-cli`, `work-lease-cli`, `work-handoff-cli`, `work-rework-cli`, `work-reopen-cli`.

## Limits

- At most 5000 function definitions, 5000 graph nodes and 10000 edges per input; 8 MiB per JSON input.
- `next` reserves at most 50 functions; leases last 30–3600 s (default 600).
- `compare` checks only the supplied observation corpora; native execution is not attested.
- No strict 1:1 acceptance exists. Corpus matches, reviews and passed flags cannot unlock it.
