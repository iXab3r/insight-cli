---
name: insight-re
description: Investigate shipped programs and binary artifacts with insight-cli and other available tools; retain ordinary research files, coordinate independent agents and publish Ghidra annotations. Use for reverse engineering behavior, not ordinary source-repository browsing.
---

# Insight RE 0.9.13

Discover capabilities with `insight-cli tools list --json` and `insight-cli tools show <tool> --json`;
each tool names its skill (`insight-cli skill <name>`). Update permission is required for tool preparation,
execution and saved changes: `insight-cli permissions grant Update`.

For several agents sharing Ghidra analysis, use one session per agent and explicit `ghidra merge`/`refresh`
(see `insight-cli skill insight-ghidra`). The Work ledger is under `insight-cli work --help`: `work next`, edit only
the leased functions, `ghidra merge`, then `work submit`, and `ghidra refresh` before the next `work next`. A released
or expired lease goes back to the pool and the next `work next` hands it out.

**Run research agents in the host's full-access (no-approval) mode.** Research is hundreds of short
insight-cli commands; a per-command approval reviewer re-reads the agent's context on each one and cost about a third
of all tokens in a multi-agent run, for no safety gain: working copies are per session, publishing is an explicit
`ghidra merge`, conflicts are reported and never auto-resolved, and the hub keeps every version. If full access is
not available, prefer a static allowlist for `insight-cli` over a model-reviewed approval.

**Briefing an RE agent.** The brief sets the yield more than the model does; on the same model a brief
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
7. Ask for the results in Ghidra, not only in notes: names, prototypes and comments, published with `ghidra merge`.
   On an unanalyzed target (`ghidra open` shows `listing.state: sparse`) empty Listing results are not evidence;
   decide its analysis once, before the agents start (`insight-cli skill insight-ghidra`, "Unanalyzed programs").
For many agents: plan tasks centrally and give each agent its task ids to `work claim`. Working copies:
- Brief every agent: `ghidra open --target T --session new` per task, `ghidra merge`, then `ghidra close`, never
  `--release`. The next `--session new` on that machine takes the closed copy and updates it instead of
  downloading the whole program, so the number of copies stays near the number of agents working at once.
- An agent publishes or discards before `close`: unpublished edits keep the copy `aside` with its session.
- Check `sessions list` before a run, and after a reboot or a crashed agent:
  - `aside` copies hold someone's unpublished edits (`keptAsideReason`): reopen that session, `merge` or discard,
    then `close`;
  - `expired` copies (idle 4 h, or before a reboot) are taken by the next open; nothing to do.
- A closed or handed-on session answers `coordinator.closed` or `coordinator.notFound`: the agent opens a new one.

**Publication budget.** Every `ghidra merge` of a copy that is behind the latest version holds the program's
check-in lock while Ghidra merges whole versions: about 40 s for a 200 MB program, one publication at a time.
A new session without a free copy to take downloads and writes the whole program. So for one program:
- close sessions when done, without `--release`, so their copies are reused;
- merge once per several items, not per item; plan at most ~60 publications per hour across all agents;
- use about 5–8 parallel authors;
- keep free disk space for sessions × program size and the check-ins.

Generated `--help` is the syntax authority: `insight-cli --help`, then `--help` on any group or command.
