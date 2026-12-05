# Gherkin acceptance with EyeAuras.Automation

Native acceptance runs English Gherkin (Reqnroll 3.3.4 + NUnit 4) through
[EyeAuras.Automation](https://github.com/iXab3r/EyeAuras.Automation), pinned as the Git submodule
`tests/vendor/EyeAuras.Automation`. Automation supplies process ownership, deadlines, logs and
cleanup; feature files and bindings live in `tests/acceptance`. These suites are local developer
gates: they are not part of `npm test` or the Vivarium job, and they use only disposable fixtures.

## Setup

Requirements: Node 24+, .NET SDK 10 (selected by the root `global.json`) and read access to the
private Automation repository. Normal installation and use of insight-cli need neither .NET nor
the submodule; the bootstrap fails explicitly when the submodule is absent.

```sh
git submodule update --init tests/vendor/EyeAuras.Automation
npm ci --ignore-scripts
npm run cache:factory
npm run build
npm run automation -- list --suite acceptance
npm run test:acceptance
```

Each invocation builds the host and the test project into their own ignored per-run directories.
Restore uses the committed NuGet lockfiles; a dependency update needs an explicit unlocked restore
and lockfile review. Setup may need network; offline scenarios do not need Ghidra.

## Selections

| Command | Scenarios | Needs |
| --- | --- | --- |
| `npm run test:acceptance` | `@offline @technical`: isolated npm package/CLI/IPC and session CLI integration | Nothing native; fake Ghidra backend |
| `npm run test:business` | `@business @native` BS-01–BS-25 agent workflows, see [business acceptance](BUSINESS-ACCEPTANCE.md) | Installed public CLI, real Ghidra, versioned PE fixtures |
| `npm run test:business:server` | `@server-business`, see [server business acceptance](SERVER-BUSINESS-ACCEPTANCE.md) | Real disposable Ghidra Server |
| `--tag toolbox`, `--tag tshark`, `--tag ghidra-debugger` | Toolbox developer gates (`Toolbox.feature`) | Private manifest, see below |

Run a tag with:

```sh
npm run automation -- test --suite acceptance --tag TAG --property RestoreLockedMode=true --timeout-seconds 3600
```

Real-Ghidra coverage of the hub model (working copies, in-worker merge/refresh, research on a real
worker, project move and legacy import) is in the native node tests of `skills/ghidra-coordinator/tests`
(`native-wc-ghidra`, `native-wave2`, `hub-move-native`, `hub-legacy-native`); they run when
`INSIGHT_TEST_GHIDRA_HOME` and `INSIGHT_TEST_JAVA` are set and are skipped otherwise.

Empty selections, all-skipped runs and missing TRX evidence never produce a passing run.

## Results

Each `.automation/results/acceptance/<run-id>/` holds `tests.trx`, the runner's `run.json`,
bounded command logs and per-scenario `scenario.json`, `timing.json` and `command-timing.json`.
Command duration includes subprocess startup and teardown; runner build/restore time is separate.
A failed execution stays a failure even when process cleanup succeeds. Keep selected receipts and
TRX only; never commit dependency assemblies, build trees or private logs.

## Prerequisites per gate

### Toolbox (`@toolbox`, `@tshark`, `@ghidra-debugger`)

Set `INSIGHT_NATIVE_DISPOSABLE=1` and `INSIGHT_TOOLBOX_MANIFEST` to a private JSON manifest. Fields:

- `packageRoot`, `sevenzipArchive`, `sevenzipExecutable`, `container` — 7-Zip container workflow.
- `llvmArchive`, `nativeSubjects` — LLVM on owned PE/PDB, ELF and Mach-O images; prepare them with
  `scripts/toolbox/prepare-native-inputs.mjs` and explicit Clang/lld-link/ld.lld paths.
- `diagnosticsArchives`, `dotnetArchive`, `managedWorker` — managed stack/heap/trace; build
  `tests/acceptance/fixtures/diagnostics/Probe.csproj` into a disposable directory.
- `dieArchive` — DiE classification.
- `largeManagedAssembly` — bounded `overview` discovery; produce it with
  `scripts/toolbox/prepare-overview-agent-fixture.mjs` (needs the pinned .NET SDK).
- `ghidraHome`, `java`, `ghidraDebuggerWorker`, `ghidraRecursiveWorker`, `ghidraDebuggerArchive` —
  Ghidra GUI/LLDB cases; prepare the workers with `prepare-native-agent-fixture.mjs` (`fast` and
  `recursive` executables, source `fixtures/toolbox/debugger-fast.c`).

For TShark, prepare the manifest with `INSIGHT_NATIVE_DISPOSABLE=1 node scripts/toolbox/prepare-tshark-fixture.mjs
OUTPUT GLOBAL_PACKAGE_ROOT [SOURCE_BUNDLE] [RUNTIME_ARCHIVE]` and run `--tag tshark`; it uses no
live traffic. The driver creates a separate profile with a short temporary AppData root, so long
artifact paths cannot exceed the Unix socket path limit. No ordinary user profile or installed tool is reset.

### Standalone native runners

These local-only scripts are not wired into a Gherkin feature. Run them with `node`; each script's
argument parsing and guards are the authoritative usage (opt-in switch, required paths, platform
and CI refusal), so read them before running.

- `scripts/benchmark-cli-before-after.mjs` — counterbalanced comparison of two packages using
  `scripts/benchmark-cli-overhead.mjs` (one-shot versus persistent transport).

### Agent trials

`scripts/toolbox/run-agent.mjs MANIFEST` launches an opt-in real model trial with
`INSIGHT_NATIVE_DISPOSABLE=1 INSIGHT_RUN_AGENT_EVAL=1`. The manifest supplies absolute
`packageRoot`, `project`, `preload`, `outputDirectory` and the frozen package `artifact`,
project-relative `inputs`, a business-only `prompt`, and the chosen `model` and `reasoningEffort`.
Give the agent an input and a business question without command or tool names; run cold-runtime
and prepared-runtime cases. Its successful terminal state is `needs_review`: verify skill
selection, intended tool use, the answer, recovered bytes, saved checkpoint and process cleanup
yourself (Ghidra edits also need merge and independent readback). An external-tool fallback is not
acceptance of the intended adapter. A zero exit code is not a business verdict, and default
CI never makes model calls.
