# Shared RE work ledger

Opt in when the project owner asks agents to share reconstruction state. Preserve existing
evidence. All clients use the same explicit profile and its Factory IPC owner. `work` launches
neither agents nor native tools. Its profile-owned SQLite is local, never shared over SMB.

```text
insight-cli -p RE work context --json
insight-cli -p RE targets add CLIENT.exe --json
insight-cli -p RE work create --project client --target TARGET --name Client --request-id create-client --json
insight-cli -p RE work context --project client --json
insight-cli -p RE work import --project client --file functions.json --request-id import-page-1 --json
insight-cli -p RE work next --project client --worker agent-a --count 10 --request-id agent-a-next-1 --json
insight-cli -p RE work handoff --lease LEASE --materialize task-a --json
#   write each <rva>/<rva>.cpp and <rva>/<rva>.contract.json named in task-a/submission.json
insight-cli -p RE work heartbeat --lease LEASE --request-id agent-a-renew-1 --json
insight-cli -p RE work submit --lease LEASE --file task-a/submission.json --request-id agent-a-submit-1 --json
insight-cli -p RE work next --project client --worker agent-b --kind review --request-id agent-b-next-1 --json
insight-cli -p RE work handoff --lease LEASE --materialize review-b --json
#   decide "approved" and write the note for every entry of review-b/review-manifest.json
insight-cli -p RE work review --lease LEASE --file review-b/review-manifest.json --request-id agent-b-review-1 --json
insight-cli -p RE work brief --project client --json
insight-cli -p RE work dashboard --project client --json
```

Worker happy path: `next` → `handoff` → `heartbeat`… → `submit`/`review`. `next` plans and claims
atomically at the current state and returns `lease`, one opaque token for task, worker, fence and
epoch. It is a convenience handle, not a secret or authentication. The explicit
`--task/--worker/--fence` form and `plan --expect-revision` + `claim` remain for orchestrators.
On `work.taskCancelled` stop that task and run its `result.retry` (`next --functions …`) or plain
`next`; on other `stale*` errors read a
fresh `brief`/`handoff`. Every retry with changed input needs a new request ID.

Read generated leaf help. Task and package mutations require Factory Update and a unique request ID (local
dashboard/export/backup outputs instead require a new destination). After a
lost response reuse the same ID with identical captured inputs: the saved receipt is replayed,
and changed intent fails. `result` is the saved mutation. Dashboard refresh is deferred by default;
use `--refresh-dashboard` on a mutation to render the current revision. A rendering failure does not undo saved workflow state.

Plan at a freshly observed revision, then pass `handoff` to an independent agent. Queued and
leased tasks reserve function IDs, explicit resource keys and the targets of the function's own
non-rejected writer edges (`writes`, `initializes`, `owns`, `frees`). Calls and reads never lock.
No ownership closure is inferred from a call graph. Expired leases can be reclaimed with a higher fence; stale writes fail.
Release keeps the reservation; cancel at the current revision frees it for replanning.
Worker labels are cooperative attribution, not authentication. Ghidra workers still use
different private sessions and the existing merge/refresh/recovery protocol.

JSON inputs are captured before parsing (8 MiB). Source limit: 16 MiB; review note: 2 MiB.
Command paths resolve against the invoking client's working directory, including over IPC.
Manifest paths are relative to that manifest. `work evidence --sha256 HASH --size BYTES`
verifies and locates saved bytes. Originals can change without rewriting saved evidence.

Inventory: `{schema:1,kind:"function-definitions",binarySha256:FULL_SHA,reportedTotal:N,
functions:[{rva:"0x1000",name:"label",risk:"unknown",resources:["global:FULL_SHA:1234"]}]}`.
At most 5000 definitions per input. `reportedTotal` is an upstream claim, not completeness.
Unwind regions and source declarations are distinct. Extra provenance/body fields are retained.
Changed definitions under existing IDs fail. Function IDs use the full SHA plus entry RVA.
Revise them explicitly with `work revise-definition --project ID --function FN --expect-version V
--file revision.json --request-id NEW-ID`. Input: `{schema:1,kind:"function-definition-revision",
binarySha256:FULL_SHA,reason:"evidence/reason",definition:{rva:"0x1000",name:"label",resources:[]}}`.
The entry anchor must stay unchanged. Revision cancels/fences affected assignments and retains
old packages as invalidated history. `work history --project ID --function FN` pages versions.
Migration seeds only the current retained version. A new reconstruction submission clears invalidation;
old finite comparisons/reviews cannot validate a changed definition. A new non-rejected edge invalidates
retained packages (functions with source) at its function endpoints and cancels assignments that froze
those packages. New nodes, rejected edges and identical imports invalidate nothing; in-flight work on
functions without a package keeps its lease unless a new exclusive edge expands its reserved scope. Automatic planning skips a function whose exclusive
resource frontier exceeds 10,000 keys and pages beyond busy frontiers.
`--functions ID,ID` selects an exact slice. `--after-rva` advances a bounded planning frontier.
Functions and graph keyset pages include revisions; restart multi-page reads if it changes.

Graph: `{schema:1,kind:"dependency-graph",binarySha256:FULL_SHA,nodes:[],edges:[]}`.
Node fields: `id,kind,label,confidence,evidence`. Kinds: `global,type,vtable,dispatch-site,
packet,asset-package,subsystem,source-declaration`. IDs start with `KIND:FULL_SHA:`.
Edge fields: `id,source,target,kind,confidence,evidence`; endpoints must exist or arrive in
the same import. Confidence: `observed,reported,hypothesis,rejected`. Keep unresolved dispatch
and candidate edges explicit. Extra fields retain callsite, opcode/framing, ownership and
initialization details. Records are immutable by ID; corrections use new evidence IDs and
explicit supersession fields. `work import-graph` admits at most 5000 nodes/10000 edges.

Submission: `{functions:[{id:FUNCTION_ID,source:"method.cpp",contract:"passport.json"}]}`.
Cover exactly the leased slice. Passport text fields: `signature,abi,inputs,outputs,
memoryEffects,errors,threading,nondeterminism,recheck`. String arrays: `unknowns,dependencies,
observations,inferences,rejectedIdeas`. Additional language/tool/branch/allocator/init details
and raw-evidence hashes are retained. Unknowns keep a function partial even after corpus matches
and approval. A partial package is not re-offered by `next --kind reconstruct`; it goes to review.
Only rejected, invalidated or source-less packages return to the reconstruct lane, after new functions.
No declared unknowns means author-reported reconstructed, never proved 1:1.
Prefix every unknown with its cause: `[tool]` when better native tooling could resolve it
(missing analysis, unrecovered callees/parameters, decompiler artifacts) or `[intrinsic]` when it
needs new evidence (indirect targets, ownership, runtime values). This is a convention, not schema.

`work handoff --lease LEASE --materialize NEW-DIR` writes every assigned function's retained
source/contract and a manifest skeleton (`submission.json` or `review-manifest.json`) with paths
relative to it; a review skeleton leaves `approved: null` to be decided. Rows of `functions`/`brief`
carry `reviewState` (`none`, `approved`, `rejected`, `stale`); with unknowns an approved package
stays `partial`. Passport errors name the field path, e.g. `functions[0].contract.inputs`.
`noWork` lists `awaitingReconstructionIds` and `reservedBy` (task, status, worker, leaseUntil). A released
lease keeps its reservation: the task returns to `queued` and its scope stays locked until
`work claim --task ID` or `work cancel`.
For rework, `--materialize` also writes `<rva>/previous-review.md` (the retained review note) and
`<rva>/rework-reason.json` (review decision and reviewer; comparison cases, mismatches and up to five
mismatching inputs). Read them before changing the source.

`work reopen-review --project ID --function FN --source-sha256 SHA --expect-version V
--reason "new evidence" --request-id NEW-ID` withdraws a current approval without changing the
source, passport or definition. The exact source, package version and optional `--epoch` guard
stale intent; any queued/leased reservation blocks reopening. Prior decisions and artifacts stay
in immutable history and handoff. The current review becomes `stale`, the function becomes
`partial`, and `next --kind review` can assign it again to a worker other than its author.
Finite corpus matches cannot close that requirement. A new independent decision or a new
reconstruction submission clears the marker; rejection and existing unknowns remain blockers.
Rejected, invalidated and already reopened packages cannot be reopened through this command.
It uses the ordinary durable request-ID protocol; retry lost replies with identical inputs.
Explicit reconstruction planning is still available when the passport itself needs correction.

Review is a separate `--kind review` assignment and worker. Manifest:
`{functions:[{id:FUNCTION_ID,sourceSha256:SOURCE_SHA,approved:true,note:"review.md"}]}`.
The author cannot review their own reconstruction. Approval records that worker's decision.

`work compare --layout layout.json` takes original/reconstruction JSON files with `schema:1,binarySha256,function`
and nonempty `cases:[{input:"canonical input bytes/ID",outcome:{encoding:"hex-bytes-v1",
bytes:"lowercase even hex",layoutSha256:FULL_SHA}}]`. Reconstruction also binds `sourceSha256`.
The layout file is captured too; each outcome hash must name those retained bytes. It needs
`schema:1,kind:"observation-layout",description:"..."` and the exact serialization rules.
Retention and hash binding do not attest that the schema captures all required effects.
The layout hash identifies that return/write/error/ordering schema. Do not
round floating values or pointers through JSON numbers. Input sets match; duplicates fail.
Comparison is exact over supplied outcomes; **native execution is not attested**. A trusted
native-vs-reconstruction runner remains a separate future verifier. Compare after submitting
reconstruction and before reserving review: comparisons reject queued/leased/reclaimed function
reservations so they cannot invalidate another worker's assigned version or fence.
An independent rejection remains attached to unchanged source across mismatch/match sequences.
Address it in a new reconstruction submission; corpus equality cannot resolve review findings.

`work certify` fails closed. No supported replayable exhaustive/formal verifier exists.
All strict accepted counts are zero. Tags, approvals, passed flags and finite matches cannot
unlock them. Unknown boundaries and unproven capture coverage remain blockers.

Generate the HTML on demand with `work dashboard`, or refresh it on selected mutations with
`--refresh-dashboard`. The open file reloads every 8s; it reflects the last render.
`--output NEW.html` writes a static snapshot without overwriting files. Revision/time and
limits are visible: 200 functions,100 tasks,50 events; graph draws at most12 edges/16 nodes.
No global game-completion percentage is inferred. Keyset commands expose rows beyond the view.
Preserve the workspace and artifacts together; HTML is not a backup or another writable ledger.
`work request --request-id ID` retrieves the saved intent/receipt after a lost acknowledgment.
`work events --project ID --after SEQ` pages the durable event journal. Events link their
originating administration requests, retaining prior source/passport inputs after later work.
`work export --project ID --output NEW.jsonl` streams the full project at one consistent
revision, including functions, dependency records, assignments, events and originating requests.
Its final record and returned SHA identify the complete export; artifact payloads remain external.
This is a checkpoint projection, not automatic restore or a whole-profile backup.

The ledger separates event `revision` from the latest planning barrier `planningRevision`. `next` does not
need an observed revision. The existing
`--expect-revision` accepts an observation between that barrier and the current revision.
Heartbeat/claim/release do not change the barrier; structural changes and competing plans do.
Storage schema 2 does not mean the proposed multi-artifact knowledge-model V2 is implemented.

```text
insight-cli -p RE work backup --output NEW-DIRECTORY --json
insight-cli -p RE work verify-backup --directory DIRECTORY --json
insight-cli -p FRESH work restore --directory DIRECTORY --request-id NEW-RESTORE-ID --json
insight-cli -p FRESH work brief --project client --json
insight-cli -p FRESH work next --project client --worker agent-a --request-id NEW-NEXT-ID --json
```

Backup includes all work metadata/history, administration intents/receipts, target bytes and
referenced payloads. It excludes native sessions, configuration, credentials and tool installs.
It refuses an existing destination or one inside the source workspace. The manifest is published
last; preserve failed partial output and use a new destination. Verification reads without changing
the external backup. Limits: state 2 GiB, record 16 MiB, manifest 32 MiB, 100,000 artifacts, 4 GiB
per artifact. Snapshot collection holds both local database write locks; payload copying does not.

Restore requires empty work storage. Its metadata transaction follows validation and immutable
payload/target staging; failed staging may leave unreferenced immutable materials. It never replaces
current work or resumes old locks. Outstanding tasks become cancelled/fenced in a fresh destination
epoch, so old workers receive `work.taskCancelled`. `--epoch` is optional everywhere; an explicit
mismatching epoch fails with `work.staleEpoch`. Use new request IDs.
The restore receipt exposes the total and at most 100 project summaries, with explicit completeness.
`claim` and `next` embed the epoch in the returned lease token. Historical requests remain inspectable through
`work request`, but cannot replay as mutations. A restore retry uses its exact backup and saved
local receipt after a lost ACK. No native context is restored and strict accepted counts stay zero.
If a caller label has outcomes from several incarnations, `work request` marks it ambiguous and
returns `histories`; every outcome is retained and none authorizes a new mutation.

## Discovery

A `discover` task asks one worker to map the call graph around explicit roots of the project's
module. Work stores the assignment and the report; the worker walks the graph itself, through Ghidra
xrefs or a pinned graph inventory. Work starts no agent and no native traversal.

```text
insight-cli -p RE work next --project client --worker agent-c --kind discover --functions fn:SHA:00401000,fn:SHA:00402000 --strategy breadth --direction callees --max-depth 2 --max-functions 50 --request-id agent-c-next-1 --json
insight-cli -p RE work handoff --lease LEASE --materialize discover-c --json
#   fill discover-c/discovery-report.json: model, visited, edges, frontier, summary
insight-cli -p RE work submit --lease LEASE --file discover-c/discovery-report.json --request-id agent-c-submit-1 --json
```

`--strategy` is `breadth` (BFS, default) or `depth` (DFS); `--direction` is `callees` (default),
`callers` or `both`; `--max-depth` counts the roots as 0 (default 2, at most 16); `--max-functions`
counts every visited function including the roots (default 50, at most 500), so it is at least the
number of roots. Up to 50 roots fit `--count`. A discovery reserves nothing: reconstruction and review of the same functions continue,
and their new versions do not make it stale; new writer evidence does not cancel it, a revised root
definition does. A cancelled discovery's `result.retry` repeats its traversal options. Leases, fences, heartbeat, release and cancel work as
for other tasks. Another scope, strategy or depth is a new task.

The report (`discovery-report.json`, at most 2 MiB) names its task, module and the model it reads:

```json
{"schema":1,"kind":"discovery-report","task":"w_…","binarySha256":"<module sha256>",
 "model":{"source":"ghidra","revision":"R387"},
 "visited":[{"function":"fn:<sha>:00401000","name":"root","depth":0,"xrefs":{"source":"ghidra references-from","complete":true}},
  {"function":"fn:<sha>:00403000","depth":1,"xrefs":{"source":"ghidra references-from","complete":false}}],
 "edges":[{"source":"fn:<sha>:00401000","target":"fn:<sha>:00403000","kind":"direct","evidence":"CALL at 0x401020"}],
 "frontier":[{"reason":"unresolved-indirect","from":"fn:<sha>:00403000","evidence":"CALL [RAX+0x18] at 0x403044"}],
 "summary":"Two levels of callees from the network dispatcher.",
 "recommended":["fn:<sha>:00403000"]}
```

- `visited`: each function once, by full module hash and RVA. The assigned roots, and only they, sit at
  depth 0; depths stay within `--max-depth` and the list within `--max-functions`.
- `xrefs` on every visited function states where its references came from and whether that
  observation was complete. An empty or incomplete xref list does not prove that a function calls
  nothing.
- `edges`: `direct` or `indirect`, with evidence; each touches a visited function, none repeats. Every
  non-root visit at depth N is reached by an edge from depth N-1 in the assigned direction: caller →
  callee for `callees`, callee → caller for `callers`, either for `both`.
- `frontier`: why the walk stopped there: `depth-limit` or `function-limit` (with the next
  `function`), `unresolved-indirect`, or `external` (a call into another module, named in
  `function` as text). `from` is a visited function.
- `recommended`: up to 50 functions worth taking next.

Submit retains the report as an artifact of the task and completes it; `handoff --task ID`,
`work events` and `work export` show it, and `work evidence` verifies its payload. Function stages
and packages do not change: register newly found functions with `work import`. `work timing`
lists the latest ten discoveries separately.

## Context, migration and timing

Start with `work context` to read the CLI version, profile and Work schema. Add
`--project ID` to see the bound target, binary SHA, epoch and revision. Register missing
definitions with `import` before assigning them. An older work database requires an Update
command such as `work migrate`. On an existing schema-2 profile the first writable open
reconciles under-reserved assignments and creates timing indexes once. Read-only access never migrates it. Standalone
`verify-backup` reads the supplied backup without opening the active ledger.

`work timing --project ID` reports the latest ten reconstruction tasks. Use
`--tasks ID1,ID2` for a reproducible cohort of up to 100. Queue counts cover the full
project. Rows pair each function's submitted version with its independent review.
Intervals are wall-clock milliseconds from recorded server events. Author and reviewer
durations use the final claim of each completed task; time to decision starts at the
author's first claim. A missing event yields null. The batch span is complete when
every selected row has a decision. For selected rework attempts, byFunction reports
the first verdict and first approval observed in that cohort. Approval is bounded by the
contract. Both pages and timing read stored metadata; neither rehashes the input binary.

On large inventories the automatic planner examines at most twenty 5,000-row pages
per lane. An empty result can describe that bounded window while later RVAs remain
eligible. Use `work plan --after-rva 0x... --expect-revision ...` to continue.
Timing uses the Work owner's wall clock; clock adjustments can affect intervals.
