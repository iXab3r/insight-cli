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
| `npm run test:acceptance:native` | `@native @facade`: installed multi-agent CLI/IPC, two EXEs/four contexts, merge/refresh/conflicts, owner/server restart | Real Ghidra, synthetic EXEs |
| `npm run test:acceptance:full` | `@native @full`: the combined facade gate (`scripts/acceptance-full.mjs`) with its fault phases | Full GUI/keyring prerequisites |
| `npm run test:business` | `@business @native` BS-01–BS-25 agent workflows, see [business acceptance](BUSINESS-ACCEPTANCE.md) | Installed public CLI, real Ghidra, versioned PE fixtures |
| `npm run test:business:server` | `@server-business`, see [server business acceptance](SERVER-BUSINESS-ACCEPTANCE.md) | Real disposable Ghidra Server |
| `--tag runtime` | Managed runtime delivery (`ManagedRuntime.feature`) | See below |
| `--tag tool-runtime` | Shared tool runtime (`SharedToolRuntime.feature`) | See below |
| `--tag toolbox`, `--tag tshark`, `--tag ghidra-debugger` | Toolbox developer gates (`Toolbox.feature`) | Private manifest, see below |

Run a tag with:

```sh
npm run automation -- test --suite acceptance --tag TAG --property RestoreLockedMode=true --timeout-seconds 3600
```

Native selections require explicit disposable-fixture authorization and tool paths, and fail when
they are missing:

```sh
INSIGHT_NATIVE_DISPOSABLE=1 \
INSIGHT_JAVA=/absolute/path/to/java \
INSIGHT_GHIDRA_HOME=/absolute/path/to/ghidra \
INSIGHT_CLANG=/absolute/path/to/clang \
INSIGHT_LLD=/absolute/path/to/lld-link \
npm run test:acceptance:native
```

Empty selections, all-skipped runs and missing TRX evidence never produce a passing run.

## Results

Each `.automation/results/acceptance/<run-id>/` holds `tests.trx`, the runner's `run.json`,
bounded command logs and per-scenario `scenario.json`, `timing.json` and `command-timing.json`.
Command duration includes subprocess startup and teardown; runner build/restore time is separate.
A failed execution stays a failure even when process cleanup succeeds. Keep selected receipts and
TRX only; never commit dependency assemblies, build trees or private logs.

## Prerequisites per gate

### Managed runtime (`@runtime`)

Runner: `scripts/proof-managed-runtime.mjs`. It covers fresh acquisition without configured
Java/Ghidra, native decompilation/server checks, two-agent publication/refresh on a real 7zr.exe,
live-process deletion guards, local archives, reinstall continuation and an external launcher.
Set `INSIGHT_GLOBAL_CLI`, `INSIGHT_RUNTIME_EXE` (the static 7zr fixture), `INSIGHT_EXTERNAL_GHIDRA`
(an external launcher) and `INSIGHT_GHIDRA_ARCHIVE` (the official pinned 12.1.2 zip). The globally
installed CLI must match the built candidate. The scenario downloads public runtime artifacts.

### Shared tool runtime (`@tool-runtime`)

Runner: `scripts/proof-tool-runtime.mjs`. It first runs the managed-runtime gate, then verifies
parallel clients, conflicts/refresh, owner replacement, process stop/kill, server failure with
saved private work, and ILSpy research, archives, external executable selection and uninstall.
In addition to the managed-runtime variables set `INSIGHT_MANAGED_ASSEMBLY`, `INSIGHT_ILSPY_ARCHIVE`
and `INSIGHT_DOTNET_ARCHIVE`. Build the managed fixture into a disposable directory outside the tree:
`dotnet build tests/acceptance/fixtures/managed/ResearchFixture.csproj -c Release -o /absolute/output`.
The runner clears global Java/Ghidra/.NET selectors and uses a PATH without a global `dotnet`.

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

These opt-in scripts are not wired into a Gherkin feature and refuse to run under CI.

- `scripts/acceptance-initial-import.mjs --ack-disposable --cli BIN --input EXE --java JAVA
  --ghidra-home DIR --artifact TGZ` (macOS) — crashes a real first import at its prepared,
  created and committed phases through the installed CLI, then checks snapshot reuse, one
  canonical version and no second create on replay.
- `INSIGHT_NATIVE_DISPOSABLE=1 node scripts/acceptance-re-skill.mjs prepare|finish|inspect
  RUN_DIR INSTALL_PREFIX 7ZR_EXE` (macOS) — prepares two agent sessions on the pinned 7zr.exe,
  then checks the artifacts and publication the live RE-skill agents left. It expects the exact
  7zr SHA-256 and Homebrew `openjdk@21`/`ghidra` paths written in the script.
- `scripts/benchmark-cli-before-after.mjs --ack-disposable --before PKG --after PKG --root DIR
  --java JAVA --ghidra-home DIR [--rounds N]` — counterbalanced comparison of two packages; it runs
  `scripts/benchmark-cli-overhead.mjs` (one-shot versus persistent transport, also `--ack-disposable`).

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
