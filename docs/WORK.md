# Work ledger

`insight-cli work` is a shared ledger for reconstructing a program with several agents, on one
machine or many. It records which functions exist, who works on which slice, what each worker
submitted (source plus a structured "passport"), the evidence behind it and an independent review.
It does not launch agents, Ghidra or any other tool, and it never claims that a reconstruction is
proved 1:1 (`work certify` always fails closed).

The ledger lives on the [hub](HUB.md). Every machine that uses the same hub and hub project sees the
same tasks, leases, packages and reviews. There is no local copy: offline work uses a local hub, and
when the hub cannot be reached every `work` command fails with `hub.unavailable`. Nothing is queued.

## When to use it

Use it when several agents share the reconstruction of one binary: assignments must not overlap,
results must survive lost replies, and a different worker must review each package. For a single
agent or free-form research, ordinary files plus `insight-cli artifacts save` are enough.

## Scope

- **Hub project.** The profile setting `project` (default: the profile name) selects the hub
  project, as for Ghidra targets. Ledger data of one hub project is invisible to another. Read
  commands never create it: before the first project exists, `work context` reports
  `hubProject.id: null`, `work projects` is empty and other reads fail with `work.notFound`. A
  changing command creates the hub project, and with it the Ghidra repository, so it needs a Ghidra
  runtime on the hub or on the local client.
- **Work project.** `--project <id>` names a reconstruction inside it, bound to one hub target
  (`work create --target <hub target id>`, see `ghidra targets list`).
- **Files.** Inputs, sources, passports, review notes and reports are uploaded to the hub as
  content-addressed blobs before the call that uses them. `handoff --materialize` and `evidence`
  download them again on any machine.

## Model

| Entity | Meaning |
| --- | --- |
| Project | One reconstruction of one hub target, with a revision counter and an epoch |
| Function | `fn:<binary-sha256>:<rva>`; carries a stage, a version and its current package |
| Dependency graph | Immutable nodes (`global`, `type`, `vtable`, `dispatch-site`, …) and edges with confidence; writer edges reserve resources |
| Task | A leased slice of functions of kind `reconstruct`, `review` or `discover`, guarded by a fence. A `discover` task maps the call graph around explicit roots and reserves nothing |
| Package | Retained source + passport submitted for a function version; reviewed by another worker |
| Event | Project history: what changed, when (hub clock) and from which hub client |

Function stages: `discovered` → `partial` / `reconstructed` → `corpus_match` / `mismatch` →
`reviewed`. A package with declared unknowns stays `partial` even after approval. The review state
(`none`, `approved`, `rejected`, `stale`) is derived from the current source, passport and
definition revision.

## Leases and fences

- The hub issues the fence and measures lease time with its own clock, so clocks of other machines
  do not matter. Every lease decision is one hub transaction.
- `next` (or `plan` + `claim`) reserves the functions, explicit resource keys and the targets of
  their writer edges (`writes`, `initializes`, `owns`, `frees`). Calls and reads never lock.
- `claim` of an expired lease issues the next fence. A write with an older fence fails with
  `work.staleFence`; one after expiry with `work.leaseExpired`; one by another worker with
  `work.leaseHeld`; one after release or submission with `work.staleLease`.
- `--worker` is a cooperative label chosen by the orchestrator, not an identity. Use a distinct
  label per agent.

## Repeats

Changing commands carry no request ids. After a lost reply, run the same command again:

- claiming a lease you already hold, or `next --functions` for the slice you already hold, returns it;
- the same `submit` or `review` on its task returns the stored outcome; different content is refused;
- the same `create`, `import`, `import-graph`, `revise-definition`, `reopen-review`, `compare`,
  `release` or `cancel` converges without a second change.

Anything else fails with a concrete reason (`work.staleRevision`, `work.staleFunction`,
`work.alreadyClaimed`, …). There is no unknown or pending outcome.

## Workflow

Orchestrator: `create` → `import` (function inventory) and optionally `import-graph`.
Reconstruction worker: `next` → `handoff --materialize` → `heartbeat`… → `submit`.
A different worker: `next --kind review` → `handoff --materialize` → `review`.
Graph discovery: `next --kind discover --functions ROOTS` → `handoff --materialize` → `submit` of the
discovery report. Progress: `brief`, `functions`, `events`, `timing`, `dashboard` (a read-only HTML
view written on this machine). `export` writes a JSONL checkpoint of one project.

Revising a definition or adding a writer edge invalidates the affected packages and cancels the
assignments that froze them (`work.taskCancelled` names the retry); history is kept.

## Moving and migrating

- Ledger data moves with its hub project (`docs/HUB.md`, "Moving between hubs"): ids, fences,
  revisions and event sequence are preserved; an import never merges into a project that already
  has other ledger data.
- `work import-legacy [--dry-run]` copies the profile-owned ledger of insight-cli 0.8.4
  (`workspace/work.sqlite`) and the files it references into the profile hub project, keeping
  ids, fences and epochs. The source file is left untouched. Repeating it converges; it is refused
  once the hub project holds different ledger data.

## Code

| Path | Responsibility |
| --- | --- |
| `skills/ghidra-coordinator/src/work/commands.ts` | Command tree, options, uploads, `--materialize`, `import-legacy` |
| `skills/ghidra-coordinator/src/work/client.ts` | Hub ledger client and the profile hub project |
| `skills/ghidra-coordinator/src/work/model.ts` | Validation, function identity, passport fields, review state, lease tokens |
| `skills/ghidra-coordinator/src/work/legacy.ts` | Read-only conversion of a 0.8.4 profile ledger |
| `skills/ghidra-coordinator/src/work/dashboard.ts`, `timing.ts` | Read-only HTML projection; author/review timing |
| `skills/ghidra-coordinator/src/hub/ledger.ts` | Hub extension: `/ledger/<hub project>/<operation>`, project export/import |
| `skills/ghidra-coordinator/src/hub/ledger-store.ts` | `ledger_*` tables in `hub.db`: planning, leases, submissions, reviews, invalidation |

Tests are offline: store rules in `work.test.ts`, `work-ledger.test.ts`, `work-discover.test.ts`,
`work-reopen-review.test.ts`, `work-review-state.test.ts`; the real hub over HTTP with two clients,
hub clock, races, unavailability and export/import in `ledger-hub.test.ts`; legacy import in
`ledger-legacy.test.ts`; CLI flows in `work-*-cli.test.ts`.

## Limits

- At most 5000 function definitions, 5000 graph nodes and 10000 edges per input; 8 MiB per JSON input.
- `next` reserves at most 50 functions; leases last 30–3600 s (default 600).
- `compare` checks only the supplied observation corpora; native execution is not attested.
- No strict 1:1 acceptance exists. Corpus matches, reviews and passed flags cannot unlock it.
