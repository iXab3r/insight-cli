---
name: insight-ghidra
description: Inspect or edit native binaries with Ghidra through insight-cli; use isolated contexts, multi-agent merge/refresh, server, GUI or debugger workflows. Choose this for static native behavior and references, not C# recovery from managed IL.
---

# Insight Ghidra 0.8.3

AppData/IPC access denied: follow [host execution permissions](references/agent-execution.md).
A lost mutation reply needs request/status recovery, never a blind retry.

Ghidra operations can exceed the host execution tool's first wait. If it returns a running
session/cell ID, await that same execution with the host's wait/poll facility until terminal
status and read its stdout/stderr. An empty first chunk is not a lost CLI response. Do not
start another open or repeat a CPU mutation while the original command is still running.

Each session/target owns one saved native checkout. Reopen the same selectors to keep its
project, checkout ID/base and native changes. `refresh` runs Ghidra Update; `merge` runs native
Update/check-in. After a successful merge, continue with the same session and target;
`merge --close` releases the checkout instead. Conflicts and unknown results retain the copy.
Private workers have no repository password. Legacy detached contexts need explicit migration.
Close unchanged work to release its checkout; `ghidra gc --dry-run` reports redundant copies.
See [research](references/research.md) and [recovery](references/recovery.md).

For research loops, use the packaged [persistent client](references/persistent.md) and keep
one connection across queries. It uses the existing CLI transport and preserves typed errors;
lost mutation replies still require request/status recovery.

New targets import **without automatic analysis**; `--analysis` opts in on the first open of
a new target. Reopening existing selectors keeps their load settings. For a long first open,
`ghidra progress --session <session> --target <target> --json` reads progress without repeating
the operation; never start a second import. See [setup](references/setup.md), "Initial import and progress".

Use `ghidra status` to inspect runtime readiness; `ghidra install` delivers the pinned runtime.
For static managed C#/IL research, locate `insight-cli skill insight-ilspy`.
For an unresponsive headless backend, continue the same session/target with `ghidra open`;
the facade authenticates and retires eligible hung workers, restoring acknowledged private work.
Uncertain mutation/publication outcomes remain blocked; see [recovery](references/recovery.md).
For owned process inventory use `tools processes`; `stop` saves Ghidra contexts, while
`kill` explicitly interrupts verified owned work and preserves its journals.
For archives, external launchers, server lifecycle or removal, read [managed runtime](references/managed-runtime.md).

This skill and its executable helper are one npm package. Run `insight-cli skill insight-ghidra` to locate
these installed resources. Use generated `--help` for syntax; read the references as needed.
Follow applicable project RE rules for tools, source of truth, evidence layout and format;
this package's walkthroughs fill gaps rather than replacing those conventions.

For coordinating a reverse-engineering investigation with ordinary files, external tools
and multiple agents, locate the RE workflow with `insight-cli skill insight-re`. When a retained checkpoint is useful, save
a completed project file or folder with
`insight-cli artifacts save <path>`; [save semantics](references/artifacts.md) describe the
ordinary saved copy and its receipt. Neither operation requires a Ghidra installation.

1. Select the configured runtime profile. Ordinary work uses a managed local server; an external
   server is optional. See [setup](references/setup.md). Factory permissions authorize changes.
2. Open the input with `ghidra open <input> --session new --json`. Retain the returned session and target.
   Another agent chooses `new` independently; one session can open several inputs.
3. Pass both `--session` and `--target` on research calls. Follow strings to xrefs and their
   function addresses, then inspect/decompile. Decompilation defaults to a 16000-character
   window; page with `--limit-chars`/`--offset-chars` and retain `textSha256`. Native
   truncation remains explicit even at the end of the observed text. See [research](references/research.md).
   If strings/xrefs are empty or function bodies are one byte, run `analysis navigation`
   and follow [sparse navigation](references/sparse-navigation.md). Try compact `functions inspect`
   at known entries before writing reconstruction scripts. `force-decompile` refreshes an
   existing entry; `decode` handles known bytes without an entry. Neither repairs stored xrefs.
   `analysis code-references` scans explicit RIP/CALL byte forms for exact targets with bounded
   coverage and a stateless cursor. Its decoded candidates retain boundary uncertainty; see the
   sparse-navigation reference before treating a candidate as an actual code reference.
4. Rename functions or set/clear comments through ordinary commands. An `applied` result means
   verified saved private work. Other sessions keep their own views; local edits remain unpublished in the default manual mode.
5. By default, publish explicitly with `ghidra merge`; receive safe shared changes with `ghidra refresh`.
   Ghidra resolves local and incoming analysis using native checkout ancestry and change sets.
   A native conflict prevents publication and retains the original checkout and base. Inspect
   scoped status and the [recovery guidance](references/recovery.md) before choosing a resolution.
6. Continue with `ghidra open --session <id> --target <id>`. For uncertain outcomes inspect
   `sessions status <id> --target <id>` and [recovery](references/recovery.md). Supplying a stable
   optional `--request-id` lets a repeated changing intent retrieve its outcome without rerunning.
   Java `scripts run-inline` returns bounded compile/load diagnostics. Only proven rejection
   before user-code initialization leaves the context available; constructor/static initializer
   failures and lost responses remain unknown. See the recovery reference for execution fields.
7. Finish by closing each context you own with scoped `ghidra close`, preserving private work.
   If this profile's local server belongs exclusively to your investigation and all its contexts
   are closed, use `ghidra server stop`, then verify `ghidra status` has no remaining processes.
   `ipc-server stop` stops the CLI owner; it does **not** stop Ghidra's local server. Stop that
   owner last when needed. For a shared profile/server, leave server shutdown to its coordinator;
   an individual worker closes only its own contexts and never kills unrelated processes.

The facade exposes the pinned static research/editing catalog, merge/refresh, project/server/GUI
controls, debugger, archive exchange and supported recovery. Preserve private work
and journals while an outcome is unresolved. The CLI supplies the investigation tools; agents
choose research goals and interpret findings.
Installing this package does not register this skill in an agent's configuration.

For project files, program export/import and configured-server administration, read
[administration](references/administration.md). These operations preserve separate research views;
their external effects do not participate in program merge.

For owned GUI execution, CPU state, breakpoints and retained traces, read
[debugger](references/debugger.md). Execution side effects remain separate from program publication.

For explicit external documentation exchange and retained submission outcomes, read
[archive](references/archive.md).

For selected native SDK extensions (VT, DB differences, byte/assembly edits, formats, GDT,
FID/BSim, namespaces and typed IR), read [native workflows](references/native-workflows.md).

For managed SDK extension modules, actual language/analyzer/plugin discovery and opt-in
automatic synchronization, read [extensions and sync](references/extensions-and-sync.md).

For authorized macOS local debugging, use `ghidra debugger launch --stop-at-entry`
with the returned session/target and `--json`; then inspect status, registers and stack
before resuming. The default launch runs immediately, so a short program may exit before
an interrupt. Before resuming from entry, map the selected function and set a live breakpoint at the
returned dynamic address. Resuming a short program without that breakpoint can run it to
exit before any call is observed. At the breakpoint verify PC, then read arguments/stack
and step out or over the call to inspect its actual return.
Repeat mapping and live breakpoint setup for every new launch. A saved breakpoint bookmark
does not prove placement in that new process; check its `trace_location_count` before resuming.
Use `new` only when creating a session; subsequent calls take its actual returned ID.

Long import/save budgets: see [setup](references/setup.md). Never replay an uncertain script.
