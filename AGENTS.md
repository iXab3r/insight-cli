# insight-cli

A CLI for reverse-engineering agents. The package lives in `skills/ghidra-coordinator`; build and test
commands are in [CONTRIBUTING](CONTRIBUTING.md). The hub model is described in [docs/HUB.md](docs/HUB.md);
new, shorter documentation is being written.

- Ghidra is the source of truth: merge, refresh, check-in, checkout, versions and the modified flag are
  Ghidra's. Do not invent merge winners, journals, receipts or request ids; repeating a command converges.
- No double checks: no read-back after a write, no re-validation of our own state or replies, no
  re-hashing, no integrity or anti-tamper checks, and no guards for scenarios that should not happen.
  Hashing that names content (cache keys, ids) is fine.
- Keep commands fast: no extra process, JVM, round trip or project open on a command's path.
- Default tests are offline and platform-agnostic. Real writes use only disposable fixtures.
- Before every commit check the staged diff for credentials, personal paths and runtime artifacts.
