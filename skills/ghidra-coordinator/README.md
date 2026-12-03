# insight-cli

A CLI/API for reverse-engineering agents. Spend more time understanding a program and
less time managing Ghidra processes or writing scripts around missing analysis metadata.

- Search raw strings and code references, and inspect functions in sparse Ghidra databases.
- Give each agent an isolated research context, with saved work and explicit merge/refresh.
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
checkout or separate Java installation is needed. See [runtime setup](https://github.com/iXab3r/insight-cli/blob/main/skills/ghidra-coordinator/references/managed-runtime.md)
for existing installations and offline setup.

For an AI agent, [connect the packaged skills](https://github.com/iXab3r/insight-cli/blob/main/skills/ghidra-coordinator/references/agent-setup.md).
For repeated API calls, use the [persistent client](https://github.com/iXab3r/insight-cli/blob/main/skills/ghidra-coordinator/references/persistent.md).

## Quick example

Open a binary in a new private research context:

```sh
insight-cli ghidra open ./client.exe --session new --json
```

Reuse the returned session and target IDs in place of `SESSION` and `TARGET`:

```sh
insight-cli ghidra strings anchors --session SESSION --target TARGET \
  --text config --encodings ascii,utf16le --json
insight-cli sessions status SESSION --target TARGET --json
```

The search reads raw literal bytes, so it does not require defined Ghidra strings.
Results include scan coverage and a continuation cursor when incomplete. New imports
skip full automatic analysis by default; add `--analysis` to the first `open` to opt in.
Continue with the [research guide](https://github.com/iXab3r/insight-cli/blob/main/skills/ghidra-coordinator/references/research.md).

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
insight-cli -p RE targets add client.exe --json
insight-cli -p RE work create --project client --target TARGET --name Client --request-id create-client --json
insight-cli -p RE work import --project client --file functions.json --request-id import-1 --json
insight-cli -p RE work next --project client --worker agent-a --count 10 --request-id agent-a-next-1 --json
insight-cli -p RE work submit --lease LEASE --file submission.json --request-id agent-a-submit-1 --json
insight-cli -p RE work dashboard --project client --json
```

See [Work ledger](https://github.com/iXab3r/insight-cli/blob/main/docs/WORK.md) for a complete walkthrough and the
[work tracking reference](https://github.com/iXab3r/insight-cli/blob/main/skills/ghidra-coordinator/references/work-tracking.md) for input formats.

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
| `…/SKILL.md`, `…/references/`, `…/skills/` | Agent skill entrypoint, references and per-tool skills shipped in the package |
| `…/runtime/` | Tool catalog (`toolbox.json`), pinned distributions and native helper binaries |
| `scripts/` | Build, packaging, release, coverage audit and native acceptance runners |
| `tests/acceptance/` | Gherkin acceptance (Reqnroll/.NET) for native, business and toolbox gates |
| `vendor/` | Prepared Factory dependency tarballs with provenance |
| `docs/` | Design and maintainer documentation |
| `build/teamcity.sh` | CI entrypoint for verification and npm release |

Documentation: [design](https://github.com/iXab3r/insight-cli/blob/main/docs/DESIGN.md), [CLI scenarios](https://github.com/iXab3r/insight-cli/blob/main/docs/CLI-SCENARIOS.md),
[Work ledger](https://github.com/iXab3r/insight-cli/blob/main/docs/WORK.md), [tool runtime](https://github.com/iXab3r/insight-cli/blob/main/docs/TOOL-RUNTIME.md),
[adding tools](https://github.com/iXab3r/insight-cli/blob/main/docs/ADDING-TOOLS.md), [Gherkin acceptance](https://github.com/iXab3r/insight-cli/blob/main/docs/ACCEPTANCE-AUTOMATION.md),
[release CI](https://github.com/iXab3r/insight-cli/blob/main/docs/RELEASE-CI.md).

## Benchmarks

In a fresh-agent PoE 2 investigation, installed insight-cli 0.4.0 with its persistent
client finished in **16:35**, versus **19:43** through Ghidra MCP: **15.9% less wall time**,
with comparable core findings. This is one adaptive research pair, not a general speed guarantee.
[Benchmarks](https://github.com/iXab3r/insight-cli/blob/main/BENCHMARKS.md) includes phases, earlier runs and comparison limits.
