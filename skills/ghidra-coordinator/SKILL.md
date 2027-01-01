---
name: insight-cli
description: Choose and prepare reverse-engineering capabilities from the insight-cli toolbox for binary, managed-code and runtime investigations. Use to discover the appropriate tool or its packaged skill before installing native runtimes.
---

# insight-cli 0.9.17

Discover capabilities with `insight-cli tools list --json` and `insight-cli tools show <tool> --json`;
each tool names its skill (`insight-cli skill <name>`). Update permission is required for tool preparation,
execution and saved changes: `insight-cli permissions grant Update`.

Generated `--help` is the syntax authority: `insight-cli --help`, then `--help` on any group or command.

For application packet capture and binary protocol inspection use `insight-cli skill insight-traffic`.
Start by executable name before launching the program. No Ghidra session is required.

To gather work into one project: `work copy` copies a plan with its history from another hub project, and
`ghidra version-tracking apply` carries names, signatures and comments from one build's working copy to another's.
`ghidra derive` carries everything over to the next build of a large x64 program in minutes, without analyzing it anew.
