# Executable agent business acceptance

The [scenario catalogue](BUSINESS-SCENARIOS.md) owns BS-01–BS-25 and their business criteria.
This page describes how the executable workflows prove them, the frozen timing protocol and how
to run the suite. Results are evidence for the exact build and machine that produced them; they
are not committed here and never transfer to a changed build.

## Open native gaps

The separate [Ghidra Server business suite](SERVER-BUSINESS-ACCEPTANCE.md) adds GS
public-CLI workflows, each with its own disposable server/profile state, for native
Update/check-in, rich findings, disagreement preservation, continuation, authority and
working-copy lifecycle.

BS-14 remains open for native delivery: the agent must inspect a disagreement, explicitly
choose the intended finding, deliver it, obtain fresh independent readback and continue
working with unrelated findings preserved. Refusing an Update safely establishes only
the preservation part. GS-14 has demonstrated deliberate public transfer of a chosen
name, both agents' notes and further work by both original agents. GS-15 requires the
same outcome for a contradictory type definition, but receiving it silently replaces
the private definition before settlement. GS-13 also exposes missing conflict details.
Native in-place conflict decision/continuation remains unimplemented. The goal is the
delivered, verified finding; passing public name transfer does not close these gaps.

The historical BS driver still uses legacy scalar `--resolve-conflict` /
`--expect-shared` flags and macOS fixture preparation. Those flags cannot resolve
native conflicts. The new GS workflows use their own native/public operations and
do not wrap that older driver in a passing step.

Use the [current business expectations](BUSINESS-SCENARIOS.md#current-native-collaboration-expectations)
to drive implementation and the Automation workflows. Retain the existing scenario IDs. Do not mark a business scenario passed by wrapping the technical proof
in one step, accepting a nonzero exit as successful resolution, or reusing an earlier run.

## Gherkin and public interface boundary

Five [business feature files](../tests/acceptance/Features/Business) contain 25 separate
scenarios, tagged `business`, `native` and their stable BS ID. BS-21–BS-25 additionally
carry `performance`. English Reqnroll/NUnit scenarios run through the pinned
[Automation runner](ACCEPTANCE-AUTOMATION.md).

[Product bindings](../tests/acceptance/Bindings/BusinessSteps.cs) launch the test-side
[driver](../scripts/business/driver.mjs) under Automation's process sentinel. The driver
starts actual installed `dist/src/bin.js` processes, using ordinary Factory IPC, AppData,
profiles, permissions and OS keyring. Research, edits, conflict handling, status,
continuation and verification use public CLI commands. The driver imports Node builtins
and test-side modules only. Product code, custom entry points, SDK calls, direct MCP
requests and runtime hooks are absent from the business workflow.

The [functional workflows](../scripts/business/cases.mjs) assert actual findings, private
and shared values, retained conflicts and independent readback. A lost reply in BS-19
and BS-20 is deliberately discarded at the CLI-client boundary; the actor then uses
public status, original request identity and independent readback. BS-17 kills a verified
owned first-import worker; BS-18 kills a verified owned active context. Private process
receipts are inspected only by fault injection and worker-identity observation.

Cases close their contexts through the CLI. Suite cleanup disconnects only its recorded
disposable profiles. It does not globally stop the ordinary IPC service; Factory's normal
idle policy owns its exit. Profiles, journals and diagnostic evidence remain retained.

## Corpus and independent oracle

The source-controlled [research fixture](../tests/acceptance/fixtures/research.c) builds
two actual x64 Windows PE executables with Clang/LLD. They have the same `client.exe`
basename and overlapping code addresses, differing version evidence and different hashes.
The independent PE export-table reader records expected addresses before Ghidra imports
anything. Each run records both exact EXE hashes and the installed npm artifact hash.

The fixture includes a string-to-function clue, exported scalar functions, and three
real byte-string hash implementations: FNV-1a, DJB2 and SDBM. An independent JavaScript
oracle computes expected hash matches. The benchmark emulates the actual executable's
instructions on Ghidra and requires every candidate to finish normally. Incomplete,
truncated and budget-exhausted results fail. Source/runtime and corpus identity are frozen
before Gherkin execution and checked again afterward.

This suite's corpus is a compiled research fixture. The benchmark measures CLI-assisted
investigation execution on the declared corpus; it makes no live-AI reasoning-speed claim.

## Frozen timing protocol

The machine-readable [protocol](../tests/acceptance/fixtures/benchmark-protocol.json)
declares 64 batches for each of three hash functions, 20 candidates per batch and
1024 ASCII characters per candidate. Both modes therefore verify 3,840 candidate/function
evaluations and publish three complete hash-to-candidate-ID lookup tables. Each finding
contains the function address, dictionary identity/generation parameters and every resolved
target hash with its matching candidate IDs. An ID `seed/part/batch/index` identifies the
corresponding input dictionary entry unambiguously; a digest is additional integrity evidence.
For this version, its ASCII bytes are the ID followed by `/`, padded to the declared
length with the character `a + ((index + batch) % 26)`. The published dictionary
descriptor and candidate ID therefore reconstruct the matched input without an internal
tool database or an opaque digest lookup.
Candidates, target hashes and oracle results match within each serial/parallel pair.

The serial mode completes all three parts with one CLI actor/Ghidra worker; the parallel
mode gives one part to each of three independent actors/workers. In both modes the lead
reads all producers' saved findings through the CLI. In parallel mode it copies the two
other producers' complete tables into its context and explicitly merges the combined
result once. Source contexts and private snapshots remain retained. Collection, copying,
publication and verification all remain inside the task clock. A fresh session validates
all three published findings. Digest equality checks equivalent results across modes.
The process observer verifies distinct owned native PIDs, overlapping work intervals and
CPU-time growth in all three processes during a common active interval.

Prepared-base trials begin after import, context readiness and a short separate warmup
that uses no measured candidates. The measured clock includes dispatch, CLI calls,
emulation, local findings, coordination, every merge and fresh-session verification.
Setup, research and completion durations are recorded separately. No sleep or artificial
wait is included in the executable's research workload.

BS-23 runs six paired trials, alternating `[1,3]` and `[3,1]`. Every pair must have a
correct equivalent result and `T3 < T1`. Under the paired-sign null model, six wins have
one-sided probability `1/64`; the predeclared comparison requires less than 0.05. There
is no 1.5x margin. All trials are retained; failures fail the run without automatic
exclusion or replacement. Fixing code requires a new complete acceptance run.

BS-24 uses fresh product profiles and canonical imports, with unflushed OS/tool/compiler
caches explicitly disclosed. It reports cold end-to-end times without requiring a speedup.
BS-25 uses an uneven `[128,32,32]` partition of the same total batch count and reports
the measured scaling outcome, including any slowdown.

## Reproduction

Prepare Node 24+, .NET SDK 10, the pinned private Automation submodule and ordinary npm
dependencies as in [Automation setup](ACCEPTANCE-AUTOMATION.md). Native business acceptance
targets local macOS with Ghidra 12.1.2, Java 21 and Clang/LLD; it does not run in ordinary CI.
Use only explicitly authorized disposable fixtures. The suite requires the ordinary
insight-cli IPC owner to be idle/stopped before setup and never stops unrelated work.

```sh
npm run build
INSIGHT_NATIVE_DISPOSABLE=1 \
INSIGHT_JAVA=/absolute/path/to/java \
INSIGHT_GHIDRA_HOME=/absolute/path/to/ghidra \
INSIGHT_CLANG=/absolute/path/to/clang \
INSIGHT_LLD=/absolute/path/to/lld-link \
npm run test:business
```

The suite packs and installs the current CLI in an isolated directory, builds the corpus,
creates a unique profile and runs all 25 scenarios. Allow enough time for repeated native
trials. Gherkin selection for development retains its narrower scope:

```sh
npm run test:business -- --tag BS-03
npm run test:business -- --filter 'TestCategory!=performance'
```

Each invocation prints its owned diagnostics directory. `manifest.json` records private
local paths, tool versions, machine resources, input and package identity. Automation
retains TRX, per-scenario receipts and CLI transcripts. Performance scenarios additionally
retain the frozen protocol, every trial, CPU/overlap observations, raw timings and paired
comparison. The outer suite accepts a full run only with all 25 distinct IDs passed,
one artifact, unchanged inputs and successful owned-resource cleanup. Publish only
sanitized evidence; private manifests and raw local logs remain outside Git.
