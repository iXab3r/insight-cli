# Contributing

Read [AGENTS](AGENTS.md) first. The [README](README.md) has the repository map.

## Build and test

Use Node 24+.

```sh
npm ci                 # locked dependencies (separate from offline execution)
npm run build          # compiles skills/ghidra-coordinator to dist/ and prepares package resources
npm test               # build, offline unit tests, release/admission checks
```

The same steps run through Cake Frosting (.NET 10): `dotnet run --project build.csproj -- --target=Test`
(also `Build`, `Package`, and `Release --release-mode=verify|dry-run|stage|verify-registry` for CI).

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
- The root README is canonical. After editing it run `node scripts/sync-package-readme.mjs` to
  update the npm copy with GitHub links; builds reject a stale copy.
- Do not commit AppData, personal runtime paths, private logs or credentials.
- Factory Core and IPC (`@eyeauras/cli-factory`, `@eyeauras/cli-factory-ipc`) are exact npm
  versions released together; IPC pins the same Core. Upgrade both in the root and the skill
  workspace and resolve the lockfile from `https://registry.npmjs.org/` (for example
  `npm install --registry https://registry.npmjs.org/ --@eyeauras:registry=https://registry.npmjs.org/`);
  packaging refuses another registry or a mismatched pair.
- Prepared dependency artifacts need license and exact upstream source/hash provenance.

## Packaging and release

`npm run cache:factory` downloads the Factory archives and platform-specific keyring binaries once
(network) and checks them against the lockfile integrity;
then `npm run pack:cli` prepares immutable artifacts offline and `npm run test:package` checks an
isolated installation. Releases go through the Cake `Release` task; do not publish npm packages
as part of a source PR.
