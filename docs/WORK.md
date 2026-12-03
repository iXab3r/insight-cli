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
| Task | A leased slice of functions of kind `reconstruct`, `review` or `discover`, guarded by a monotonic fence. A `discover` task maps the call graph around explicit roots, reserves nothing and retains a discovery report |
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

## Workflow

Orchestrator: `targets add` → `work create` → `work import` (function inventory) and optionally
`work import-graph`. Reconstruction worker: `next` → `handoff --materialize` → `heartbeat`… →
`submit`. A different worker: `next --kind review` → `handoff --materialize` → `review`. Progress:
`brief`, `dashboard`, `timing`. Graph discovery: `next --kind discover --functions ROOTS` → `handoff --materialize` → `submit` of the discovery report. `backup`/`verify-backup`/`restore` move a ledger between profiles;
`export` writes a JSONL checkpoint of one project. `certify` always fails closed.

The complete command sequence and every input format (function inventory, dependency graph,
submission manifest, passport, review manifest, comparison corpus) are in the shipped
[work tracking reference](../skills/ghidra-coordinator/references/work-tracking.md); keep examples
there only.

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
