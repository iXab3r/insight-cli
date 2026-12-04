# insight-cli

A CLI/API for reverse-engineering agents. Spend more time understanding a program and
less time managing Ghidra processes or writing scripts around missing analysis metadata.

- Search raw strings and code references, and inspect functions in sparse Ghidra databases.
- Give each agent its own working copy, with explicit merge/refresh through a shared hub, on one
  machine or several ([hub](https://github.com/iXab3r/insight-cli/blob/main/docs/HUB.md)).
- Coordinate several agents reconstructing one program with the `work` ledger.
- Use structured JSON results and a persistent client for sequences of research calls.

## Install

Requires **Node.js 24+**:

```sh
npm install --global @eyeauras/insight-cli
insight-cli profile create local
insight-cli profile set-default local
insight-cli permissions grant Update
insight-cli ghidra install
```

The last command downloads and verifies compatible Ghidra and JDK runtimes. No source
checkout or separate Java installation is needed. `insight-cli ghidra install --help` covers
existing installations and offline setup.

Agent skills ship with the package (`insight-cli skill`); generated `--help` is the syntax
authority while the agent documentation is rewritten (#165).

## Quick example

Open a binary in a new session (the hub starts on demand):

```sh
insight-cli ghidra open ./client.exe --session new --json
```

Reuse the returned session and target IDs in place of `SESSION` and `TARGET`:

```sh
insight-cli ghidra strings anchors --session SESSION --target TARGET \
  --text config --encodings ascii,utf16le --json
insight-cli ghidra status --session SESSION --target TARGET --json
insight-cli ghidra merge --session SESSION --target TARGET --json
```

The search reads raw literal bytes, so it does not require defined Ghidra strings.
Results include scan coverage and a continuation cursor when incomplete. New imports
skip full automatic analysis by default; add `--analysis` to the first `open` to opt in.
Another machine continues with `ghidra targets list` and `ghidra open --target TARGET --session new`.

## Other tools

Besides Ghidra, the CLI manages pinned runtimes for ILSpy, dnSpyEx, 7-Zip, LLVM, DiE, LLDB,
WinDbg, Frida, ProcMon, strace, TShark, mitmproxy and .NET diagnostics (dump, stack, trace,
heap, metadata). All of them share the same targets, sessions and profile storage.
`insight-cli tools list` shows what is available; `insight-cli tools show <tool>` describes one
tool and locates its agent skill (for example `insight-cli skill insight-ilspy`).

## Several agents on one reconstruction

`insight-cli work` is an opt-in ledger for agents that reconstruct functions of one binary
together: nonoverlapping leased slices, retained source and contracts, evidence, and review by
a different worker. Every change takes a request ID, so a lost reply can be retried safely.

```sh
insight-cli -p RE work create --project client --target TARGET --name Client --request-id create-client --json
insight-cli -p RE work import --project client --file functions.json --request-id import-1 --json
insight-cli -p RE work next --project client --worker agent-a --request-id agent-a-next-1 --json
```

[Work ledger](https://github.com/iXab3r/insight-cli/blob/main/docs/WORK.md) explains the model; `insight-cli work --help` has the commands.

## Development

```sh
git clone https://github.com/iXab3r/insight-cli.git
cd insight-cli
npm ci          # locked dependencies
npm run build   # TypeScript -> skills/ghidra-coordinator/dist
npm test        # build + offline tests (no Ghidra, no network)
node skills/ghidra-coordinator/dist/src/bin.js --help
```

[Contributing](https://github.com/iXab3r/insight-cli/blob/main/CONTRIBUTING.md) covers running from source, test rules, packaging and the
native acceptance suites.

| Path | Contents |
| --- | --- |
| `skills/ghidra-coordinator/` | The CLI package `@eyeauras/insight-cli` (npm workspace) |
| `…/src/` | TypeScript sources; `work/` and `tool-runtime/` are the Work ledger and shared tool runtime |
| `…/tests/` | Offline `node:test` suites, compiled to `dist/tests` |
| `…/SKILL.md`, `…/skills/` | Agent skill entrypoint and short per-tool skills shipped in the package |
| `…/runtime/` | Tool catalog (`toolbox.json`), pinned distributions and native helper binaries |
| `scripts/` | Build, packaging, release, coverage audit and native acceptance runners |
| `tests/acceptance/` | Gherkin acceptance (Reqnroll/.NET) for native, business and toolbox gates |
| `vendor/` | Note on Factory provenance; Factory Core and IPC now come from npm |
| `docs/` | Design and maintainer documentation |
| `build/teamcity.sh` | CI entrypoint for verification and npm release |

Documentation: [design](https://github.com/iXab3r/insight-cli/blob/main/docs/DESIGN.md), [CLI scenarios](https://github.com/iXab3r/insight-cli/blob/main/docs/CLI-SCENARIOS.md),
[Work ledger](https://github.com/iXab3r/insight-cli/blob/main/docs/WORK.md), [hub (accepted direction)](https://github.com/iXab3r/insight-cli/blob/main/docs/HUB.md), [tool runtime](https://github.com/iXab3r/insight-cli/blob/main/docs/TOOL-RUNTIME.md),
[adding tools](https://github.com/iXab3r/insight-cli/blob/main/docs/ADDING-TOOLS.md), [Gherkin acceptance](https://github.com/iXab3r/insight-cli/blob/main/docs/ACCEPTANCE-AUTOMATION.md),
[release CI](https://github.com/iXab3r/insight-cli/blob/main/docs/RELEASE-CI.md).
