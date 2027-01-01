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

If `insight-cli` is then "command not found", npm's global folder is not on your `PATH`:
add `$(npm config get prefix)/bin` to `PATH` (Windows: the folder `npm config get prefix` prints),
or point npm at a folder that is, e.g. `npm config set prefix ~/.local`, and install again.

The last command downloads compatible Ghidra and JDK runtimes. No source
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
insight-cli ghidra close --session SESSION --target TARGET --json
```

`close` keeps the working copy for the next `--session new` on this machine, which updates it instead of
downloading the whole program ([working copies](https://github.com/iXab3r/insight-cli/blob/main/docs/HUB.md#working-copies-sessions-and-the-copy-pool)).

The search reads raw literal bytes, so it does not require defined Ghidra strings.
Results include scan coverage and a continuation cursor when incomplete. New imports
skip full automatic analysis by default; add `--analysis` to the first `open` to opt in. On such a
program `open` reports `listing.state: sparse`, and Listing searches report themselves incomplete instead of
returning an empty result as complete. `ghidra analysis run` analyzes the whole program or selected memory blocks
without a time limit; `ghidra merge` publishes the result for every agent.
Another machine continues with `hub targets list` and `ghidra open --target TARGET --session new`.

## Other tools

Besides Ghidra, the CLI manages pinned runtimes for ILSpy, dnSpyEx, 7-Zip, LLVM, DiE, LLDB,
WinDbg, Frida, ProcMon, strace, TShark, mitmproxy and .NET diagnostics (dump, stack, trace,
heap, metadata). All of them share the same targets, sessions and profile storage.
`insight-cli tools list` shows what is available; `insight-cli tools show <tool>` describes one
tool and locates its agent skill (for example `insight-cli skill insight-ilspy`).

## Application traffic

On Windows x64, record an application's TCP or UDP traffic to one PCAPNG file. This works
with a CLI profile and Update permission, independently of Ghidra. Install Npcap separately
if needed. The first command extracts Wireshark 5 into the profile, leaving the system
installation alone. Use `traffic install --path <directory>` for an existing Wireshark 5.
UDP needs permission to start a Windows ETW session. Use `--transport tcp` for TCP only.

```powershell
insight-cli traffic install
$job = insight-cli traffic start --process Client.exe --port 7777 --output sample.pcapng --json | ConvertFrom-Json
# Launch the client once $job.ready is true. Repeated launches use the same capture.
insight-cli traffic stop --capture $job.capture --json
insight-cli traffic connections $job.capture --port 7777 --json
# Pick transport and stream from a connection row, for example TCP stream 0.
insight-cli traffic stream $job.capture --transport tcp --stream 0 --direction send --json
```

Very short connections can escape socket attribution. Packets without a matching process
are excluded. See `insight-cli skill insight-traffic` for capture limits, binary export and
reading existing files by path or capture ID.

## Several agents on one reconstruction

`insight-cli work` is an opt-in ledger for agents that reconstruct functions of one binary
together: nonoverlapping leased slices, retained source and contracts, evidence, and review by
a different worker.

```sh
insight-cli -p RE work create --plan client --target TARGET --name Client --json
insight-cli -p RE work import --plan client --file functions.json --json
insight-cli -p RE work next --plan client --worker agent-a --json
```

`insight-cli work --help` has the commands. Run the agents in the host's full-access mode, and brief them as
`insight-cli skill insight-re` describes (leads to try, an effort floor, named dead ends): per-command approval and a
thin brief mattered more than the model choice.

## Development

```sh
git clone https://github.com/iXab3r/insight-cli.git
cd insight-cli
npm ci          # locked dependencies
npm run build   # TypeScript -> skills/ghidra-coordinator/dist
npm test        # build + offline tests (no Ghidra, no network)
node skills/ghidra-coordinator/dist/src/bin.js --help
```

[Contributing](https://github.com/iXab3r/insight-cli/blob/main/CONTRIBUTING.md) covers running from source, test rules and packaging.

| Path | Contents |
| --- | --- |
| `skills/ghidra-coordinator/` | The CLI package `@eyeauras/insight-cli` (npm workspace) |
| `…/src/` | TypeScript sources; `work/` and `tool-runtime/` are the Work ledger and shared tool runtime |
| `…/tests/` | Offline `node:test` suites, compiled to `dist/tests` |
| `…/SKILL.md`, `…/skills/` | Agent skill entrypoint and short per-tool skills shipped in the package |
| `…/runtime/` | Tool catalog (`toolbox.json`), pinned distributions and native helper binaries |
| `vendor/` | Note on Factory provenance; Factory Core and IPC now come from npm |
| `docs/` | [Hub design](https://github.com/iXab3r/insight-cli/blob/main/docs/HUB.md) |
| `build.csproj`, `build/` | Cake Frosting build: `Compile`, `PrepareRelease`, `Publish`; see [Contributing](https://github.com/iXab3r/insight-cli/blob/main/CONTRIBUTING.md) |
