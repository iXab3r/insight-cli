# insight-cli design

## Agreed product model

The owner agreed this model in the development discussion on 2026-10-14. The public executable
is `insight-cli`; Ghidra functionality belongs under `insight-cli ghidra ...`. The agent-facing
surface is our CLI/API. The service owns underlying instances, routing, isolation, lifecycle,
change capture and merge orchestration. Callers provide research intelligence and assignments.

### Native merge ownership

The owner reaffirmed this boundary on 2026-10-26: Ghidra owns the semantics of merging
analysis. Native merge/refresh uses Ghidra's multi-user engine, real checkout ancestry and
native change sets. insight-cli must not grow its legacy scalar merger into an alternative
object merger, maintain a competing resolver/category list or choose winners for unresolved
native conflicts. Native defects belong in narrowly scoped, version-pinned upstream fixes
with native regression evidence, rather than replacement coordinator merge rules.

The service owns isolated working copies, binding/authorization, durable intent, native
execution, conflict transport, publication readback, recovery and disposal. Ghidra Server
stores shared revisions/checkouts; the service worker invokes the native client merger.
Agents work on independent copies and publish through the shared repository. Native check-in
keeps the checkout; after verified publication the context continues in it at the published
version when the check-in's own observation proves it unchanged (backups proved disposable by its
journals are removed first). `merge --close`, or a continuation that cannot be proved, releases and
drops the verified copy, and continued work then takes a fresh checkout. Conflicts and uncertain publication
retain local work; [collection](GHIDRA-STORAGE-COLLECTION.md) cannot delete them merely because they are old. Factory retains
host/IPC ownership. The [native prototype and integration plan](NATIVE-MERGE-PROTOTYPE.md)
records implementation status and evidence; this accepted direction does not claim that the
historical prototype alone establishes production integration. The
[primary native CLI integration](NATIVE-CLI-INTEGRATION.md) records current routing,
checkout/save/Update/check-in lifecycle, migration admission and exact acceptance.

### RE workflow and saved materials

The owner chose a simple RE-skill workflow above the tool applications. The packaged
`insight-re` skill guides questions, assignments, tool choice, ordinary research files and
review. Agents can use any external CLI/MCP/script directly; an insight-cli adapter is not
required. `insight-cli ghidra` provides isolation and merge/refresh for several clients;
`insight-cli artifacts save <path>` retains ordinary files/directories independently of
Ghidra. No investigation database, evidence IDs, finding schemas or automatic capture hooks
are introduced. Applicable user/project RE rules own evidence layout, templates, confidence,
recheck steps, source of truth, tool choices and promotion. The skill fills unspecified gaps;
it does not require converting records or adding parallel `notes.md`/`finding.md` trees.
Ordinary short notes with raw links are a fallback when the project has no convention.
Artifact checkpoints preserve the selected project bytes without replacing canonical records.

`skill` still locates the original `insight-cli` skill; `skill insight-re` locates the RE
skill in the same relocatable package. Artifact saves need Update, store completed copies
under configured profile analysis storage, and return an ordinary path plus file/byte counts and a digest.
They neither execute tools nor publish Ghidra changes. The
[artifact reference](../skills/ghidra-coordinator/references/artifacts.md) owns save semantics.

This section records the implemented contract. The last combined M0–M5 and selected P0–P3
acceptance passed on its recorded build; the [full report](verification/full-facade-current.json)
identifies 33 native groups, 118 offline tests, the installed artifact and limits. The later
[production-EXE walkthrough](AGENT-CLI-WALKTHROUGH.md) keeps separate focused evidence for
the import timeout and open-error improvements. The
[original M0–M5 report](verification/full-facade.json) retains its historical source identity.
The earlier `insight-ghidra` implementation remains a scoped-comment regression fixture for
publication mechanisms, with its historical behavior recorded below. The agreed walkthroughs
are in [CLI scenarios](CLI-SCENARIOS.md); [the milestone plan](PLAN.md) and
[work items](WORK-ITEMS.md) retain the delivery contract and checkpoint history.

### Activity audit

The [activity audit](ACTIVITY-AUDIT.md) records admitted facade commands, committed request
transitions, GC actions and safe transport failures in a separate bounded profile control store.
It is available even when configured analysis storage is unavailable. Its history is diagnostic,
not recovery authority; Factory still owns admission and IPC. Its automatic self-GC shares a
per-profile 16-MiB/20000-event cap across instances and records each sweep atomically without
recursive logging. History deletion never grants research cleanup or replay authority. No research ledger migration or
mutation replay is introduced.

### Navigation observations and lifecycle diagnostics

The owner approved the benchmark diagnostic extension on 2026-10-20. ReadOnly
`ghidra analysis navigation` separates the initial facade analysis policy from bounded current
function/instruction/reference/defined-data observations. It does not run analysis or equate
`ready`, counts, a complete sample or a heuristic assessment with semantic completeness.
ReadOnly `ghidra diagnostics lifecycle` reads retained start/restore/stop observations without
starting or probing Ghidra. ReadOnly `ghidra diagnostics timings` summarizes the retained spans of
recent command attempts of one context per phase (target-lane wait, each native helper JVM, worker
launch/stop, launch-lock wait and process identity probes) without starting Ghidra. Headless context workers carry an authenticated loopback idle lease. A command acquires a hold at
first use, renews it every minute and releases it when it ends; a held worker never retires, and a
hold whose owner died expires after three minutes. Without holds the worker retires once
`contextIdleMinutes` (default 15) have passed since the last release. Retirement and every lease
request are serialized in the worker: once retiring it refuses all requests, writes
`idle-exit.json` and exits, so no command is admitted to a retiring worker. A host suspend shifts
the deadlines instead of retiring. A leased worker also runs this package's fixed helper scripts in-process on the same listener
(`/insight/script`, same bearer token). Their classes are already compiled into the worker's helper
directory, so a save receipt, a native query or a documentation edit does not compile its source
again for every call. Only the listed helper names, loaded from that helper directory, run there,
for an already open program and for a caller whose helper sources are the ones those classes were
compiled from (the classes are compiled from the very bytes that were hashed, the identity is
recorded beside them and every caller reads its own from disk).
The lease admits each execution: a retiring or parked worker admits none, a worker does not retire
while one runs or waits, at most four are admitted, and they run one at a time. Parking is itself a
lease request made under the parking command's own hold: it is refused while an execution runs or
waits (that worker is stopped instead), and no execution is admitted until that command reopens
the project or its hold ends, so an interrupted command cannot leave a worker refusing helpers. The coordinator writes its
`parked.json` marker before it closes the project and takes a hold before it reopens it: a command
interrupted at any point leaves a worker that the next command reopens or stops, and a worker never
retires under its reopening save.
The listener's threads are shared with heartbeats; a local client that can reach the loopback port
can still delay them, as it could delay the single lease thread before. A request the listener cannot serve is
refused before it runs (409 with a reason). For a missing listener, other helper sources or a
program it does not know, the coordinator uses the pinned inline provider as before; GUI and
unleased workers always use that provider, with the protection it always had: the command's hold,
not an admission, covers such a script. A retiring, parked or saturated worker receives nothing by
that route either: the command fails as busy with nothing run. A lost reply is never retried, because
the script may have run. Native checkouts are not hashed. Whether one holds
work is Ghidra's own modification status; a saved state is identified by what Ghidra keeps (the
file, its base version and the version of its local buffer file, which advances on every save),
and a repository version by its item and number. A worker opens its program without writing, so an
untouched checkout stays unmodified. A whole-database comparison remains only where the
coordinator itself copies or converts a database: initial publication and legacy migration. An explicit `retire` succeeds only without holds; it frees
capacity for another context (`capacity_evicted`, the worker idle for longest) and stops workers
of a previous runtime (`runtime_changed`). The coordinator turns each self-stop into an ordinary
stop receipt and releases the worker credential. Factory owner disposal detaches opened leased
workers instead of stopping them; the next owner adopts them through its inventory, never adopting
a retiring one. Starting, GUI and lease-less workers still stop with the owner.
Unknown historical causes stay unknown; owner disposal does not
establish a Factory idle timeout. Factory retains IPC/lifecycle ownership and the idle policy.
Internal correlated spans retain validated session/target IDs and allowlisted failure categories,
including HTTP phase/status and network cause codes without raw exception text or request data.
Traced transport errors carry a diagnostic `traceId` for locating their retained attempt. Diagnostic
failure cannot turn acknowledged research into a failed operation or authorize mutation replay.
These spans observe existing facade boundaries; they are not a public trace API
and cannot separately infer client startup/IPC/response stages absent Factory hooks. The
[research reference](../skills/ghidra-coordinator/references/research.md) specifies bounds and
interpretation. Diagnostic data resides in configured profile workspace storage.

### Persistent frontend and compact inspection

The owner approved the narrow V1 on 2026-10-20. The packaged `persistent` module is a bounded
client of Factory's existing `--json-rpc`/`cli.execute` stream: one child, ordered calls, original
typed results/errors, explicit close, no reconnect or replay. It creates no host, profile store
or IPC protocol. Factory dependencies and lifecycle remain unchanged. Connection creation
confirms frontend spawn, without a readiness command. Transport errors preserve dispatch
uncertainty and, after exit, retain exit/signal metadata plus a recognized fixed transport
explanation; raw stderr is not exposed. These observations never establish a command outcome.

`functions inspect` and `strings anchors` use the precompiled authenticated ReadOnly bridge endpoint
`GET /insight/research-view/v1?program=...`. It returns versioned modification/language/compiler
facts for an explicitly selected already-open program. Existing source/process verification,
before/after comparison, incarnation and `view.identity` inputs remain authoritative. Missing,
malformed or failed observations fail rather than weakening the guard. Other consumers retain
their previous observation path. The additive pinned bridge patch and its source/build identity
are retained in runtime provenance; the endpoint shares native auth and threading.

### Raw-byte code-reference candidates

The owner approved narrow V1 on 2026-10-20 after independent API critique.
`ghidra analysis code-references` is a ReadOnly x86-64 candidate scanner for explicit E8 rel32,
RIP LEA, GPR MOV 88/89/8A/8B and FF /2 pointer-slot forms. It tests every start in initialized
executable default-space memory and validates selected exact targets with native pseudo decode.
It does not create Listing/functions/xrefs or follow indirect targets. Adjacent eligible blocks
merge; holes do not. Entire instructions fit the inclusive byte range. Boundary evidence has
three states and never establishes execution or callgraph completeness.

Byte, candidate, deadline and result budgets have independent counters and a first-unchecked
frontier. Stateless untrusted cursors bind normalized selectors/budgets and observed context,
snapshot, generation, modification counter and process incarnation; selectors cannot change on
continuation. Before/after observations occur inside one ordered context action. Changed views
fail rather than mixing pages. No per-query state or save is introduced. The trusted native
helper uses the existing script transport; user scripts retain Update/save/recovery semantics.
The [sparse-navigation reference](../skills/ghidra-coordinator/references/sparse-navigation.md)
defines exact forms, prefix exclusions, coverage, bounds and cursor interpretation.

### Sparse function-entry inspection

After independent API approval on 2026-10-20, `functions inspect` has an explicit
`--resolve-address containing-or-preceding --max-entry-distance <bytes>` mode. It accepts
1–20 default-space hexadecimal addresses, prioritizes exact entries and recorded containment,
then considers only the nearest preceding known entry in the same initialized executable
memory block within 1–65536 bytes. That fallback is a navigation candidate, never inferred
function membership. Ordinary inspection retains its existing selection behavior.

One precompiled authenticated native batch lookup uses indexed function queries, without a
table scan, function creation, Listing repair or save. An ordered before/after view guard spans
lookup and deduplicated inspection; returned entries are checked against the selected facts.
Each original selector retains resolution metadata and selected entry regardless of projected
fields or read failure. Aliases share native work but consume the existing text budget in
original selector order. Current paging, hashes and owner-save rules remain. See
[sparse entries](SPARSE-FUNCTION-ENTRIES.md) for the contract and disposable verification.

### Sparse PE runtime-region evidence

After independent API review, `functions inspect --resolve-address containing-or-pe-runtime`
compares recorded Ghidra functions with fully validated current mapped PE32+/AMD64 runtime ranges.
Unavailable/malformed/incomplete table reads retain DB facts and prevent automatic selection;
conflicts and missing runtime entries retain evidence without creating functions. A runtime region
never proves instruction boundaries or whole-function semantic membership. The precompiled
ReadOnly endpoint has batch byte/deadline bounds, ordered failed-dispatch view guards and no cache,
analysis, save or Factory changes. See [V1 contract](SPARSE-FUNCTION-BOUNDARIES.md) for selection,
coverage, limitations and disposable matched-workload verification.

### Raw string anchors

After independent API approval, `ghidra strings anchors` searches one literal using explicit
ASCII/UTF-16LE encodings within an inclusive range of initialized default-space bytes.
Adjacent blocks merge; holes do not. Raw address/encoding pairs remain separate from bounded
NUL-delimited candidate context and its decoding/completeness. An authenticated precompiled
ReadOnly service, ordered native view guards and a stateless untrusted cursor provide bounded
paging without analysis, definitions, save or Factory changes. See the
[V1 contract](SPARSE-STRING-ANCHORS.md) for exact recovery, budgets and benchmark method.

### Profile analysis storage

The owner changed AppData-only placement in issue #76. Factory still owns profiles/settings,
permissions, secret-store identity and IPC. `storage show`, `configure`, `migrate --dry-run`, `migrate`,
`resume`, `rollback` and `cleanup` manage the non-secret `analysisDirectory` setting through
Factory ProfileStore, without another profile parser or host. Migration/configuration also
select an installation default base for subsequent new/empty profiles (`--profile-only` opts
out). `storage default` selects an existing base without moving initialized profiles. A custom
base appends application and exact profile name. Legacy ordinary AppData analysis trees remain
local until explicitly migrated; initialized profiles retain their own binding.

The shared base lives in bound storage-control metadata beside Factory profiles, with an
installation-bound ownership marker and directory identity on the storage base. New profiles
validate it before a durable empty initialization through the existing migration transaction.
Interrupted empty initialization resumes on the next ordinary command; only its owned empty
backup is automatically cleaned. Missing/replaced disks fail before any analysis write, with
no AppData fallback. Commands capture their effective location; a concurrent default change
cannot redirect ongoing work. Journaled default intents use revisions so recovery cannot
replace a later selection. Profile rollback preserves the shared selection because newer
profiles may already be using it.

The complete workspace/materials/temp/runtime trees move, including native/context DBs, local
server repositories, snapshots, unknown-operation journals, temporary verification/execution
state and runtime installations/caches. Factory control metadata, application logs and platform
secrets stay outside analysis storage. Missing configured storage fails without fallback.
[Storage](../skills/ghidra-coordinator/references/storage.md) defines scope and filesystem limits.

A quiescent profile freezes ordinary commands before copying. Hash verification, source-stability
checks and fsync precede the compatibility-alias transaction and Factory setting commit.
Permanent source aliases preserve native absolute references without rewriting research records.
Interrupted copy/activation resumes; rollback verifies retained source and unchanged destination.
Cleanup records irreversible intent before removing the original copy. Later writes require
forward migration instead of a stale rollback. Stopped profiles with unknown operations can
migrate without replay, forced abandonment or changed outcomes.

When a completed migration disagrees with a restored Factory profile snapshot, `resume`
fails with an actionable configuration error. Explicit `resume --repair-profile` restores
only the setting after verifying retained ownership, filesystem identities and every
compatibility link. It preserves later destination writes and refuses conflicting paths;
it does not roll back, merge or delete research to reconcile configuration.

### Toolbox discovery and packaged instructions

The product keeps one capability/skill inventory in `runtime/toolbox.json`. `tools list` and
`tools show <tool>` describe admitted analytical/supporting applications independently of native
installation. They do not inspect a profile or claim readiness; a runtime's `status` does that.
`skill [name]` retains the original entry/RE locators and adds dedicated tool instructions.
Factory's `localCommand` and parser-owned IPC classification keep these metadata leaves local
while `tools processes` remains in the owner. No argv dispatcher or replacement host is added.

Build admission checks each tool's adapter namespace, advertised command paths, packaged skill,
version and references. Each skill has self-contained resources generated from canonical files.
The release versioner enumerates that same inventory. The deterministic `skill-bundle` contains
all registered skills, ready for one explicit host connection; `skill` returns its `bundlePath`.
The selected Codex project integration links that bundle under `.agents/skills/insight-toolbox`.
Updates at a stable npm prefix replace its contents; disconnect removes only that owned link.
npm installation does not register skills or rewrite project guidance. Other hosts decide how
to register ordinary skill folders. This resource contract does not replace Factory's wider
skill policy issue #29 or prove native/agent acceptance of newly planned tools.

### Full delivery scope agreed on 2026-10-14

The owner chose one implementation pass covering the whole M0–M5 plan, with acceptance of the
combined result. Milestones are internal checkpoints; completing the research slice alone does
not complete delivery. The baseline is the pinned GhidraMCP 7.0.0 functionality, including server
management and GUI/debugger operations. [Coverage](GHIDRA-COVERAGE.md) inventories the actual source
catalog and bridge controls. Logical equivalents can replace underlying routing, checkout/check-in,
save/close and discovery operations; callers need not receive a literal backend passthrough.

Ordinary work uses owned headless instances. GUI-only operations use managed isolated GUI instances
for the appropriate contexts when needed. Combined native acceptance targets macOS; portable
CLI/CI remains required. Earlier selected headless Windows/Linux P2 checks retain their own
identity; full GUI/P3 native acceptance on those OSes remains deferred. Static PE research and
native macOS debugger fixtures are distinct acceptance cases; this does not claim macOS can execute
every imported EXE format. Saved analysis/trace state is recoverable; a crashed live debuggee is not
silently resumed from a prior CPU execution state.

The owner authorized full managed runtime delivery on 2026-10-16. `ghidra download/install/status/doctor/uninstall`
own the complete pinned Ghidra/JDK/native/bridge/server software slice. External launcher/directory
selection and legacy profile paths remain supported. The [runtime contract](../skills/ghidra-coordinator/references/managed-runtime.md)
defines archive/offline handling, installation activation, process guards and preserved research.
Code and caches derive from profile AppData, separately from server repositories and research.
macOS host debugger/display/keychain authorization remains an explicit OS prerequisite.

With an installed managed or external runtime, the facade starts its owned local server
and creates its own repository/storage for the ordinary open workflow. An externally configured
Ghidra Server is also supported through a profile. Factory continues to own profiles, permission
gates, credentials and host lifecycle. Managed resources live in configured profile analysis storage; starting local
infrastructure does not grant administrative control over unrelated external repositories.

Two catalog operations exchange documentation with an independently configured archive service.
The owner confirmed inclusion of their facade/configuration/contract verification while keeping
that service an external dependency; developing/provisioning a new archive product is excluded.
Server administration,
debugger actions, exports and archive exchange have immediate operation-specific effects rather
than being ordinary program-DB edits awaiting merge.

### Shared targets and sessions

The owner requested shared delivery/execution helpers for additional RE tools and retained tool
distributions in our GitHub Releases. [Tool runtime](TOOL-RUNTIME.md) now records the delivered
CORE, mirror policy and completed TR-01–TR-10 slice. Ghidra retains its research/publication
semantics; ILSpy consumes shared immutable targets without requiring a Ghidra context or merge.
[Combined acceptance](verification/tool-runtime.json) uses the globally installed packed candidate.
Factory still owns parsing, permissions, profiles, secrets and IPC; CORE adds no second host.

| Entity | Responsibility |
| --- | --- |
| Target | A specific immutable input revision, such as an EXE; shared identity for all tools |
| Session | Independent work by an agent or task across several targets and tools |
| Tool context | A tool's working state for a session and target |
| Shared tool model | The tool's agreed analysis/results for a target, from which working contexts are opened |

Targets and sessions belong above the Ghidra namespace. Names and input paths locate/display
targets; the service determines input identity. Changed input bytes identify a new target.
Tool-specific load settings and analysis data belong to the tool. Publishing Ghidra annotations
updates its shared analysis model while preserving the target's source bytes.

Sessions persist across CLI invocations, API reconnects and replacement of underlying processes.
Each independent worker in the A/B scenario has a separate session. A session may work on
multiple targets with multiple tools. The working context is selected by `(session, target, tool)`;
ordinary calls need no additional backend instance or worker identifier. Callers deliberately
using the same tuple share that working context. Labels do not substitute for identity.

Context state and merge rules are tool-owned. Shared target identity links outputs from different
tools and their provenance; it does not imply a uniform analysis database or an atomic snapshot
across tools. A stateless tool may use session/target scope without a mutable working copy.
No hypothetical second tool or general plugin framework is required to implement this model.

### A/B binding example

| Session | Target | Tool | Working state |
| --- | --- | --- | --- |
| s_a | t_client | ghidra | A's private work on client |
| s_a | t_helper | ghidra | A's private work on helper |
| s_b | t_client | ghidra | B's independent work on client |

The routine entry point opens an input and creates an independent session in one call:

```text
insight-cli ghidra open ./client.exe --session new --json
```

New target imports default to `autoAnalyze: false`. `--analysis` explicitly opts into
full initial analysis; `--no-analysis` is retained. Omitted switches preserve existing
load settings on continuation; explicit conflicting switches fail instead of changing a bound model.
After opening, scoped `ghidra analysis run` and `analysis reanalyze` are ordinary private mutations.
`ghidra progress --session <id> --target <id> --json` reads atomic persisted observations
without starting native processes: phase, heartbeat, elapsed time and optional task-local counters.
No overall percentage is inferred. `operation: initial-model` completes after verified shared-model
publication, independently of the subsequent private context startup. Factory owns human progress; JSON/RPC keep final-result output.
Completion receipts and independent publication readback remain authoritative.

The result supplies `session` and `target`, for example `s_a` and `t_client`. B independently
opening the same input receives a different session, such as `s_b`, and the same target identity.
The agent uses those identifiers on subsequent calls:

```text
insight-cli ghidra functions get --session s_a --target t_client --address 0x140001000 --json
insight-cli ghidra open --session s_a --target t_client --json
```

The second form continues an existing context after reconnecting or process replacement.
If native opening fails after its intent is reserved, the failure returns the retained session,
target and optional caller request ID, with follow-up commands to inspect status and continue.
An unresolved open retry exits nonzero and preserves the original intent; it never reimports
merely to obtain a successful response. Initial import/analysis defaults to a bounded one-hour native job budget; profile
`initialImportSeconds` can change that execution policy without changing immutable load settings. [First-import recovery](INITIAL-IMPORT-RECOVERY.md) uses private completion receipts,
independently verified staging and conditional canonical promotion; it also handles retained
legacy failures without resetting a profile. The earlier
[production-EXE walkthrough](AGENT-CLI-WALKTHROUGH.md) keeps its original timeout-fix evidence.
Separate target/session management can remain available, but is not required setup for each
research task. The combined native/installed acceptance covers opening and ordinary research/edit commands
together with the full inventoried facade.

Program-scoped research calls identify the session and target rather than changing a global
active program. The facade resolves backend bindings and captures changes automatically;
agents do not construct baseline/SHA/checkout/proposal journals. The intended tool surface
covers Ghidra/server functionality, with logical lifecycle and management operations exposed
through the facade. Functional editing support and automatic merge support are separately
specified for each operation. The prototype's comment-only scope is not the facade's API ceiling.

### Explicit scope across multiple inputs

The owner agreed the two-input walkthrough: a session may open another input without replacing
its existing context. Opening `helper.exe` in A's session creates or continues the context for
that target, while A's work on `client.exe` remains independently available:

```text
insight-cli ghidra open ./helper.exe --session s_a --json
```

```json
{
  "session": "s_a",
  "target": "t_helper",
  "state": "ready"
}
```

Research commands require explicit `--session` and `--target`. There is no active input that
opening another EXE silently switches. Omitting `--target` is an error with a nonzero exit status,
even if the session currently has only one target. Input-opening calls can establish target
identity from their supplied path and return it to the agent.

Every scoped research JSON result includes `session` and `target` alongside the operation's
data, so agents can associate responses from parallel calls with the intended input. An address
alone never identifies an object across targets; two EXEs can contain unrelated functions at
the same address.

`ghidra merge` and `ghidra refresh` affect only the selected session, target and tool context.
Result counts such as `pendingChanges`, `receivedChanges` and `preservedLocalChanges` refer to
that context, not all targets in the session. Publishing A's changes to `t_client` leaves A's
unpublished `t_helper` changes intact. B may open and refresh `t_client` without opening `t_helper`.
Reopening `(s_a, t_helper, ghidra)` after a failure preserves its local work under the continuation
rules below.

### Concurrent callers

Different CLI processes using the same `(session, target, tool)` operate on the same working
context, not independent copies. Independent agents use different sessions. Changing operations
on one context, including setters, merge and refresh, execute in sequence. Simultaneously submitted
calls have no promised order. If a setter executes before merge, its change is included; if it
executes after merge, its change remains pending. A caller requiring inclusion waits for the edit's
`state: applied` response before invoking merge. A failed or unknown publication never produces a
successful merge acknowledgment merely to allow the next call to proceed.

This does not define all calls as atomic database transactions, nor promise unlimited parallelism
across contexts. Tool resource limits and consistency for reads overlapping long mutations must be
specified for the supported operations. No agent-visible process ID or lock command is required.

### Publication and incoming updates

If A and B open a shared Ghidra model at R1, each context starts from R1 and accumulates its own
changes. A publishing produces shared R2. B retains its working view and local work until its
Ghidra context is updated. Updating `(s_b, t_client, ghidra)` does not update other targets or tools.
Ghidra's native multi-user engine compares the original, local and shared states using the
checkout ancestry/change sets. The service orchestrates that engine and retains unresolved
native conflicts. Context refresh and publication
are distinct operations; refresh does not itself approve replacing shared data with local values.

The manual A/B walkthrough uses `ghidra refresh` to receive shared changes and `ghidra merge`
to publish local changes, both scoped by `--session` and `--target`. A successful ordinary edit
is visible to subsequent reads in that context. An acknowledged `state: applied` means the local
edit is recorded for recovery; `sharedState: pending` means it has not yet been published.
This is a required facade behavior, not a durability claim about the existing prototype.

The owner selected explicit `merge` and `refresh` for this pass. Automatic publication and incoming
refresh strategies were deferred in M0–M5. The owner's subsequent P3 request adds explicit per-context `sync-policy`: publication after an edit/save
and incoming refresh before an edit; default behavior stays manual. See
[extensions and sync](../skills/ghidra-coordinator/references/extensions-and-sync.md). If any selected local change conflicts, merge publishes nothing
and preserves all local work. This is a publication gate, not a claim that separate backend calls
are atomic: incomplete stages remain recoverable and never receive a successful publication result.

Native Update receives incoming changes through Ghidra's resolvers, including their object
dependencies. An unresolved decision rejects the whole Update and preserves the original
saved native copy, checkout ID and base. There is no partial scalar receive or coordinator
category whitelist. Native conflict choice/resume transport remains separate work; whole-version
force replacement and replaying arbitrary scripts are not merge implementations.

### Agreed scalar conflict resolution

This subsection retains the historical scalar contract and examples for legacy regression
fixtures. It is superseded in the primary CLI by [native merge ownership](#native-merge-ownership).
The scalar resolution flags below cannot resolve native conflicts; do not extend this historical
algorithm or use its examples as the native implementation contract.

For supported scalar fields, conflict detection compares original, local and shared values.
A change on only one side can be preserved; equal resulting values do not conflict. Different
changes on both sides retain all three values as an explicit conflict. The service does not
choose a semantic winner. A failed merge returns a conflict result and a nonzero CLI exit status;
the conflicting local value remains available in the session.

The agent resolves a comment conflict through the ordinary setter, explicitly identifying the
shared value it considered. It can choose the existing shared text, its own text, or a new text:

```text
insight-cli ghidra comments set \
  --session s_b --target t_client \
  --address 0x140001000 --kind eol \
  --text "Loads settings from a file; falls back to embedded defaults" \
  --resolve-conflict \
  --expect-shared "Loads settings from a file" \
  --json
```

```json
{
  "session": "s_b",
  "target": "t_client",
  "state": "applied",
  "conflict": "resolved",
  "sharedState": "pending"
}
```

This acknowledges the observed shared value as the new comparison base for that field and
records the selected local value; it does not publish the choice. `--resolve-conflict` is an
explicit decision, not a side effect of ordinary editing. `--expect-shared` is required for this
form. If the shared value differs at resolution time, the command fails with `state: conflict`,
`reason: shared_changed`, and the expected, current shared and retained local values. It preserves
the local work and unresolved conflict. If the shared value changes after resolution, the next
merge compares it with the acknowledged base and checks for a new conflict.

```text
insight-cli ghidra merge --session s_b --target t_client --json
```

```json
{
  "session": "s_b",
  "target": "t_client",
  "state": "merged",
  "applied": 1,
  "pendingChanges": 0
}
```

These historical examples cover one non-null scalar comment. They do not define mergeable
fields or a resolver list for the native engine.

### Request identity and lost responses

For Java `ghidra scripts run-inline`, the facade-owned native executor compiles each attempt
separately with annotation processing disabled, resolves classes without initialization, then
marks the user-code barrier before initialization/construction. A correlated versioned receipt
can prove compile/load rejection before that barrier: the request becomes terminal failed,
the public error result is `rejected`, and saved/pending context work is unchanged. Same-ID
retries retrieve the retained failure. Source changes require a new request ID. Compiler and
load diagnostics are bounded at collection and retained in the ordinary error result/journal.
Console text is not proof. Initialization, constructor, framework/runtime failures and lost or
unproved acknowledgements retain the existing unknown/frozen semantics. Old unknown attempts
are not automatically cleared. The [recovery reference](../skills/ghidra-coordinator/references/recovery.md)
defines execution-field uncertainty. This changes no Factory host, permissions or lifecycle.

Changing commands accept an optional `--request-id`; API callers use the same command option
through Factory. The service records a request's identity and intent before acknowledging effects.
Within the selected profile, the same ID and same effective input identify the same request,
including initial `open --session new` before the session ID is known. Reuse with different input
fails. A retry retrieves the prior result or its current unresolved state rather than repeating
the operation. Scoped request retries also accept the generated request ID shown by status;
the original operation, scope and effective input must still match. Save/close retries run
evidence-based reconciliation directly, without opening or closing another native context.
Without a caller-provided ID, each invocation is a new intent; ordinary workflows remain unchanged.

An unknown or partially completed request must not be reported as successful or executed again
merely because its caller retries. Reconciliation can establish a terminal result; otherwise the
affected mutation/publication remains blocked as appropriate. Readback or remote-specific evidence
is required for effects outside the program DB. This is not a blanket exactly-once guarantee for
arbitrary scripts, debugger execution or external services.

### Continuation after failure

The same session and target reopen the saved private context, including unpublished changes
and unresolved conflicts. Reopening does not silently replace it with the latest shared model.
If a publication response is lost, continuation must establish the actual outcome from durable
evidence. A known completed publication is reported without repeating it; an unestablished
outcome stays unknown and blocks further publication that could duplicate or overwrite it.
Session pause/finish commands and additional lifecycle states are deferred until actual usage
demonstrates a need. Optional caller request identity does not require a separate job/operation
object in the ordinary research workflow.

## Current prototype implementation

This section records the retained comment-publication regression fixture. Its exclusive
checkout/scalar flow is historical, separate from the [primary native CLI](NATIVE-CLI-INTEGRATION.md).

One public agent repository ships real TypeScript/Node CLIs and version-matched skills. Each
executable helper has one canonical source under `skills/<product>` as an npm workspace.
No speculative product packages are generated. The prepared Factory 0.5.2 build supplies the command tree, output,
profiles, secrets, permissions and RPC. Reusable IPC/package identity is implemented in Factory
under its issue #50, as agreed with the owner in #49; no product-specific host exists here.

### Ownership

Stable applicationId insight-ghidra selects the Factory owner. Package-scoped artifact and
installed-runtime fingerprints reject incompatible builds. The same definition serves help,
human/JSON and JSON-RPC. Profile AppData owns SQLite/WAL, worker receipts, stages/backups/logs.
Passwords and per-publisher bridge tokens are injected from Factory secrets into owned process
environments, never profile JSON. Publisher HTTP/UDS endpoints require that private token; status
returns only a secret-key reference. Reader processes receive no publisher credential or token.
Readers and publisher use distinct server accounts. Native checkout operations and independent
reads run in long-lived trusted service JVMs of the CLI owner (`InsightNativeService`, at most two
per role), never in a context worker and never with agent code: a publisher service holds only
publisher credentials and a reader service only reader credentials. Ghidra initializes once per
service; each request keeps the one-shot helper's request file, journal, server connection and
result shape. Services are pooled per credential key (server, repository, account, runtime), so a
request never reaches a service of another key. A timeout, cancellation, protocol violation or
service exit terminates that service with escalation before its in-flight request is reported,
and an unproved termination is reported as such, as for a one-shot helper. A queued request that
waits too long or is cancelled was never sent: it runs as a one-shot helper or ends as cancelled.
A request that leaves the JVM in doubt (an `Error`, a failed cleanup) ends that service. Idle
services stop before exclusive maintenance, storage migration and profile changes; a busy one
refuses them. Three consecutive start failures leave one-shot helpers in charge for five minutes.

Native Update and check-in need the checkout project closed. Instead of stopping the worker's JVM,
the coordinator parks it: it records `parked.json`, the worker closes its project, and only a
proved release of Ghidra's project lock on disk (the bridge reports success even when closing
fails) lets the native operation use the checkout and records the project as closed in the marker.
Until then the marker says only that a close may be under way: such a worker is stopped and never
reopened, because that close may still complete, and it stays marked until it is stopped. A failure
before the native Update is dispatched reports the Update as not sent with its cause, memory
diagnosis and next step, under one rule. While the context is opened and saved, the worker may
reopen or save the program, so only a refusal that names itself settles the request: a busy,
blocked or full worker pool. Any other failure there (a lost, failed, unusable or mismatching
reply, an unacknowledged save) may follow an effect in the worker and keeps its own outcome.
Parking, a stop that was refused, the proof of owner and server and the journal directory write
nothing in the program, so a failure there is not sent. A worker that was asked to end and is not
proved gone may still save changed programs on its way out, so that failure keeps its own outcome. The same proof precedes a check-in, which is then
reported as a check-in that was not sent.
Known limits of parking, each needing a lost process receipt, a damaged marker or a full disk: a
failure to record the stop intent before any signal is sent keeps the request's own outcome although
the worker was not asked to end; a launch refused
because this owner still runs a worker in the root releases that context's capacity slot; first-time
capacity inventory verifies a live marked worker of an ended owner as an ordinary one and can fail
an unrelated launch until that worker exits.
Only a worker that never ran agent-supplied code (inline or selected Ghidra scripts) is parked:
such code could leave threads or domain objects that survive a project close, so that worker is
stopped as before. Resume and its fallback stop run even when the command was cancelled.
After the merge or refresh the worker reopens the project at its new base and continues; an
unresolved outcome, a disposed checkout or a failed reopen stops it instead, as before. A worker
left marked by an ended owner may or may not hold its project: its next open, or recovery, reopens
it only from a recorded proved close and otherwise stops it, and never treats the marker as a
released checkout. For the owned local server, the actual reader and publisher
role check runs once per authenticated server process and is recorded in `server/authority.json`;
a restarted server is checked again, and every native operation still verifies its own role. Investigator CLI operations expose inspection
and proposal submission only. Ghidra Server ACLs must restrict readers; advisory locks do not
prevent direct writes made with a separate privileged account under the same OS identity.
Native read-only proxies may accept transient in-memory comments. The canonical boundary is
server-enforced checkout/check-in denial, plus private authentication on publisher endpoints.
Investigator CLI leaves expose inspection/proposals; reader memory never becomes the publication base.

### Commands and permissions

| Leaf | Gate |
| --- | --- |
| targets register | Update |
| targets list/show | ReadOnly |
| workers start/stop | Update |
| workers list | ReadOnly |
| inspect | ReadOnly |
| findings submit | Update |
| findings list/show | ReadOnly |
| integrate/recover | Update |
| status | ReadOnly |
| skill (local builtin) | no service prerequisites |

Update defaults off. Factory owns standard configuration/auth/permission commands. Handlers return
values; unsuccessful integration throws CliError with the retained batch as result. Partial,
conflicting and uncertain outcomes are failures across every output transport. Querying that
batch is a successful read. There is no implicit grant, secret fallback or runtime data override.

### Durable comment lane

Immutable target identity includes profile/server/repository/program/SHA/language/compiler/base.
The lane key is profile/server/repository/program. A unique target per lane prevents cross-build
transfer. Independent actual PID/endpoint/project/path/SHA bindings identify each worker.
Unique request/finding IDs and canonical content hashes provide idempotent durable submission.
SQLite WAL/FULL and transactions persist acceptance and every state transition. A partial unique
index prevents another active batch for a target, including unresolved/failed publication stages.
In-memory per-lane tasks share an executing call within the elected Factory owner; different
programs may publish concurrently. Existing acknowledged proposals are never silently dropped.

Fresh exclusive checkout -> all before-value/baseline checks -> all comments applied and read back
-> save -> persisted check-in intent -> check-in with batch marker -> history + new independent
reader + checkout-release proof -> published_verified. Conflicts retain both proposals and current
values; fresh proposals explicitly reference the quarantined finding. Native DB merging is not
performed. Multiple calls are a recoverable stage, not an atomic transaction.

After persisted intent, any failure/kill leaves an uncertain lane. Recovery reads history/readback
and never replays check-in. A live prior PID blocks recovery without TTL expiry; PID reuse fails
conservatively. Pre-intent abandonment requires stopped identified writer, retained stage backup
and verified checkout release. Cleanup never terminates every checkout or kills by port/basename.
Profile invalidation must preserve unresolved journals rather than deleting AppData underneath work.

### Verification and distribution

Default CI executes only synthetic/offline boundaries; npm dependency acquisition is a separate
setup step. Unit fault injection proves state semantics; actual process kill tests prove durable
SQLite recovery. Real Ghidra write acceptance is a separate local-only disposable-fixture runner,
not Factory's ReadOnly service proof and not CI. Report limits at the tested revision/environment.

Core and MCP SDK use MIT; SQLite is provided by Node. Ghidra, JDK and GhidraMCP have their own retained license notices; the runtime manager delivers
the pinned distributions. Ghidra debugger Python wheels are isolated from the SDK, with a host debugger. The official prepared IPC dependency is pinned to an immutable
GitHub tarball URL with source/license/hash provenance; npm installs it automatically. The vendor
copy remains an offline mirror, and IPC is not separately published by this consumer.
Packing prepares Factory's manifest after compilation and includes skill/resources; installation
never edits an agent's personal settings. The owner separately authorized registry publication and
global-install verification on 2026-10-16 under `@eyeauras/insight-cli`; the command/application ID
remains `insight-cli`. See [npm distribution](NPM-RELEASE.md).
