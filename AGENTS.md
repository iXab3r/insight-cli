# insight-cli agent router

This repository develops the game-agnostic `insight-cli` facade and matching skills. Targets
and sessions are shared above tool namespaces such as `ghidra`. Read the relevant
[design](docs/DESIGN.md) and [CLI scenarios](docs/CLI-SCENARIOS.md) before changing a public contract.
The [README](README.md) has the repository map; [contributing](CONTRIBUTING.md) has build, run and
test commands. The earlier comment-publication prototype is only a regression fixture. Follow the
current task and its authorization. Do not reopen decisions recorded in the design, and never treat
an earlier test run as proof of a changed build; git history is the archive of past plans and evidence.

AGENTS.md and docs/roles/ are shared across current harnesses. Load these canonical files
explicitly when automatic instruction loading is unavailable; do not create duplicate role policy.

| Surface | Read next |
| --- | --- |
| Ghidra target/context binding, journals, merge/refresh and publication | [coordinator maintainer](docs/roles/coordinator-maintainer.md) |
| Shared tool runtime or another tool adapter | [tool runtime](docs/TOOL-RUNTIME.md), [adding tools](docs/ADDING-TOOLS.md), plus the affected tool contract |
| `work` ledger (`src/work/**`, work-tracking reference) | [Work ledger](docs/WORK.md), plus the [work tracking reference](skills/ghidra-coordinator/references/work-tracking.md) |
| `SKILL.md`, references, packaging | [skill maintainer](docs/roles/skill-maintainer.md) |
| CI, dependency updates, releases | [repository maintainer](docs/roles/repository-maintainer.md) |
| `tests/acceptance/**`, Automation runner | [Gherkin acceptance](docs/ACCEPTANCE-AUTOMATION.md), [business gate](docs/BUSINESS-ACCEPTANCE.md) |

Factory owns commands, output, profiles, secrets, permissions and IPC lifecycle. Do not copy
its core or build helper. Helpers live canonically under the skill npm workspace. Add another
CLI only for a real consumer. Factory owns profile configuration and AppData control state. Analysis data uses configured
profile storage (the installation default for new profiles; AppData before configuration) and migration-owned compatibility paths; no checkout-local
runtime state. Updates are disabled by default. Agents edit isolated working contexts;
the service coordinates shared publication. A local lock cannot enforce server authorization.

Ghidra owns merge semantics. Native merge/refresh must use its multi-user engine and native
checkout ancestry/change sets; do not extend the coordinator's legacy scalar merger into an
object merger or invent winners for native conflicts. The coordinator owns orchestration,
authorization, journals, recovery and working-copy lifecycle. See the accepted architecture
boundary in [design](docs/DESIGN.md#native-merge-ownership) and the
[native CLI integration](docs/NATIVE-CLI-INTEGRATION.md). Existing scalar code is legacy,
not a pattern for new native merge behavior.

Use Ghidra's operation outcome, checkout identity, version and modification status for native
Update, check-in and release; do not re-prove them by comparing database bytes. If a check-in reply
is lost, preserve the project and freeze the lane until the request journal and repository history
establish the outcome; release needs a separate check of local ownership, recovery data and
remaining private files. Never retry a check-in blindly or expire a live owner.
Default tests are offline and platform-agnostic: a test never skips or changes its assertions by
operating system. Fix or delete a platform-specific test; platform-only behavior belongs in a native
Gherkin scenario. Real writes use only explicitly created disposable fixtures.
Before every commit inspect the tracked tree and staged diff for credentials, personal paths,
private logs and accidental runtime artifacts. Close a task only after its scoped acceptance and delivery are verified.

## Independent architecture and review

Adopt the roles needed for the changed behavior; role adoption alone does not spawn an agent.
When delegation is authorized by the user or applicable instructions, start every architect and
reviewer with no parent conversation or previous-task history. With spawn_agent use
fork_turns="none"; use an equivalent fresh session elsewhere. Give one narrow neutral question
and let the recipient inspect sources and gather its own perspective.

Supply the absolute repository root, relevant guides, goal, accepted constraints, scope/exclusions,
and evidence locations; for review include exact base/head/target and acceptance criteria.
Separate accepted requirements from proposals and unverified claims. Do not forward the author's
reasoning, conversation summary, preferred verdict or another reviewer's conclusions. A proposal
or test result is an artifact to evaluate, not a prescribed answer.

Use a new independent reviewer for a completed candidate, distinct from its author and earlier
design/audit participants. It reports concrete findings, checks and evidence gaps without editing
files or external state. Reuse that reviewer to verify fixes in the same review; identify the final
revision. The integration lead records results and owns authorized Git/tracker/publication writes.
Workers receive disjoint file ownership and must preserve other writers' edits. Read-only prose
does not create a sandbox; actual permissions come from the invoking host.

Verify the changed risk. Docs/setup edits need routing/link and metadata checks, plus applicable
repository checks; do not invent runtime tests or reuse old runtime evidence as a new pass.
