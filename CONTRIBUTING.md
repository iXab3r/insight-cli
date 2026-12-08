# Contributing

Read [AGENTS](AGENTS.md) first. The [README](README.md) has the repository map.

## Build and test

Use Node 24+ and, for the build, .NET 10.

```sh
npm ci                 # locked dependencies (separate from offline execution)
npm run build          # compiles skills/ghidra-coordinator to dist/ (TypeScript only)
npm test               # compile, then the offline tests
```

The build is Cake Frosting: `dotnet run --project build.csproj -- --target=<Task>`.

| Task | Does |
| --- | --- |
| `Compile` (default) | `npm ci`, compile, prepare package resources, run the offline tests, lay out the package tree in `output/package` |
| `PrepareRelease` | Pack `output/package` with its bundled locked dependencies into `output/release/*.tgz` |
| `Publish` | Stage `output/release/*.tgz` on npm with `NPM_TOKEN`; the owner approves the stage on npm |
| `Build`, `Test` | The compile and test parts of `Compile` |
| `SyncReadme` | Write the npm README from the root README |
| `Version --package-version=x.y.z` | Set the version in the package, lock entry and skill headings |

`npm test` runs only offline synthetic scenarios: no Ghidra, no network, no existing profile.
To run one compiled test file after a build:

```sh
node --test skills/ghidra-coordinator/dist/tests/work.test.js
```

The native tests stay skipped unless you point them at a real Ghidra and JDK with
`INSIGHT_TEST_GHIDRA_HOME` and `INSIGHT_TEST_JAVA`.

**Tests are platform-agnostic.** A test never skips or changes its assertions by operating
system; only fixture details may adapt (an `.exe` suffix, a junction for a directory link). If a
test can only pass on one platform, fix it or delete it. Use only explicitly created disposable
fixtures.

## Run from source

```sh
node skills/ghidra-coordinator/dist/src/bin.js --help
```

The built CLI uses the real profile store of your user. To experiment without touching it, point
the home directory at a disposable folder. Keep that path short: the IPC socket lives under it and
macOS limits socket paths to 104 bytes.

```sh
export HOME=/tmp/insight-dev           # Linux: XDG_DATA_HOME; Windows: APPDATA/LOCALAPPDATA
node skills/ghidra-coordinator/dist/src/bin.js profile create dev
node skills/ghidra-coordinator/dist/src/bin.js -p dev permissions grant Update
node skills/ghidra-coordinator/dist/src/bin.js ipc-server stop   # when done
```

Commands run through a Factory IPC owner that outlives a single call; stop it after rebuilding so
the next call loads the new build. Clients do not rehash the package per call: the starting owner
verifies the build once and refuses a stale build, so an in-place edit without a rebuilt manifest
is refused when the next owner starts.

## Change rules

- Public command changes include skill/reference updates in the same change.
- The root README is canonical. After editing it run the `SyncReadme` task (`Build` does too) to
  update the npm copy with GitHub links, and commit both.
- Do not commit AppData, personal runtime paths, private logs or credentials.
- Factory Core and IPC (`@eyeauras/cli-factory`, `@eyeauras/cli-factory-ipc`) are exact npm
  versions released together; IPC pins the same Core. Upgrade both in the root and the skill
  workspace and resolve the lockfile from `https://registry.npmjs.org/` (for example
  `npm install --registry https://registry.npmjs.org/ --@eyeauras:registry=https://registry.npmjs.org/`).
- Prepared dependency artifacts need license and exact upstream source/hash provenance.

The Ghidra runtime catalog uses the upstream distribution on Windows and Linux. For macOS on
Apple Silicon 15 and later it uses the Homebrew Sequoia bottle. Sonoma and Intel use the upstream
12.1.4 distribution plus the native tools from Homebrew's 12.1.3 Sonoma bottles. The upstream
source trees for the decompiler/SLEIGH, LZFSE and GNU demanglers are identical in those two tags.
Check those native sources again when updating the catalog. [Upstream tag comparison](https://github.com/NationalSecurityAgency/ghidra/compare/Ghidra_12.1.3_build...Ghidra_12.1.4_build).

## Packaging and release

CI on Vivarium runs the same three stages as jobs: Compile → Prepare release → Publish. Each stage
takes the previous one's artifact (`package.zip`, then the `.tgz`). Publish stages the version on npm;
it is public after the owner's 2FA approval. Do not publish npm packages as part of a source PR.
