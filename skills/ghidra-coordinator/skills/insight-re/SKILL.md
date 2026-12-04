---
name: insight-re
description: Investigate shipped programs and binary artifacts with insight-cli and other available tools; retain ordinary research files, coordinate independent agents and publish Ghidra annotations. Use for reverse engineering behavior, not ordinary source-repository browsing.
---

# Insight RE 0.8.4

Discover capabilities with `insight-cli tools list --json` and `insight-cli tools show <tool> --json`;
each tool names its skill (`insight-cli skill <name>`). Update permission is required for tool preparation,
execution and saved changes: `insight-cli permissions grant Update`.

For several agents sharing Ghidra analysis, use one session per agent and explicit `ghidra merge`/`refresh`
(see `insight-cli skill insight-ghidra`). The Work ledger is under `insight-cli work --help`.

Generated `--help` is the syntax authority: `insight-cli --help`, then `--help` on any group or command.
Detailed agent documentation is being rewritten (#165); until then rely on generated help and JSON results.
