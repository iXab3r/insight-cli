---
name: insight-re
description: Investigate shipped programs and binary artifacts with insight-cli and other available tools; retain ordinary research files, coordinate independent agents and publish Ghidra annotations. Use for reverse engineering behavior, not ordinary source-repository browsing.
---

# Insight RE 0.9.5

Discover capabilities with `insight-cli tools list --json` and `insight-cli tools show <tool> --json`;
each tool names its skill (`insight-cli skill <name>`). Update permission is required for tool preparation,
execution and saved changes: `insight-cli permissions grant Update`.

For several agents sharing Ghidra analysis, use one session per agent and explicit `ghidra merge`/`refresh`
(see `insight-cli skill insight-ghidra`). The Work ledger is under `insight-cli work --help`: `work next`, edit only
the leased functions, `ghidra merge`, then `work submit`, and `ghidra refresh` before the next `work next`. A released
or expired lease goes back to the pool and the next `work next` hands it out.

**Run research agents in the host's full-access (no-approval) mode** (#181). Research is hundreds of short
insight-cli commands; a per-command approval reviewer re-reads the agent's context on each one and cost about a third
of all tokens in a 10-agent run, for no safety gain: working copies are per session, publishing is an explicit
`ghidra merge`, conflicts are reported and never auto-resolved, and the hub keeps every version. If full access is
not available, prefer a static allowlist for `insight-cli` over a model-reviewed approval.

**Briefing an RE agent** (#185). The brief sets the yield more than the model does; on the same model a brief
with these points gave about twice the confirmed fields:
1. Go field by field: for every open item write the question, try each lead, then decide: known, partial (say what
   is missing) or a dead end.
2. Name the leads. Agents use what the brief lists: readers of a stored offset and of the state it lands in;
   registrations of listeners (xrefs to the register call) and their callbacks; the constructor or vtable that fills a
   virtual slot; sender chains up to the UI or input handler; nearby strings and data-table names.
3. "Not found" is not a dead end: a dead end names its reason ("indirect call at X installed only at runtime by Y").
4. Give an effort floor, not only a ceiling: do not submit while a lead is untried and budget remains; otherwise list
   the untried leads.
5. Keep the evidence standard: one readable piece of evidence on the item's own path; a different worker reviews.
6. Ask for a per-item attempt log (leads tried, dead end) so stalls are visible.
For many agents: plan tasks centrally and give each agent its task ids to `work claim`; one Ghidra session per
agent for the whole run, `ghidra refresh` and `ghidra merge` after each item, `ghidra close --release` at the end.

Generated `--help` is the syntax authority: `insight-cli --help`, then `--help` on any group or command.
Detailed agent documentation is being rewritten (#165); until then rely on generated help and JSON results.
