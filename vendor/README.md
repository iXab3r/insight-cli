# Factory dependencies

Factory is no longer vendored. insight-cli depends on the published npm packages
`@eyeauras/cli-factory` and `@eyeauras/cli-factory-ipc` at one exact version (currently 0.7.2),
pinned in the root and `skills/ghidra-coordinator` `package.json`. Factory releases both together
from [EyeAuras.CliFactory](https://github.com/iXab3r/EyeAuras.CliFactory); IPC pins that exact Core.
Both are MIT licensed.

`package-lock.json` resolves them from `https://registry.npmjs.org/` with npm's SHA-512 integrity,
which npm verifies on install; the Cake `PrepareRelease` task bundles them from that locked install.

To upgrade, change both versions in both manifests and refresh the lockfile against the public
registry (a scoped `@eyeauras` registry in user npm configuration must be overridden too):

```sh
npm install --registry https://registry.npmjs.org/ --@eyeauras:registry=https://registry.npmjs.org/
```

The earlier prepared tarballs (`factory-core-*.tgz`, `factory-ipc-*.tgz`) and their provenance
records remain in git history; nothing in the repository references them any more.
