---
name: insight-ghidra
description: Inspect or edit native binaries with Ghidra through insight-cli; one working copy per agent, shared through the hub with explicit merge/refresh across agents and machines. Choose this for static native behavior and references, not C# recovery from managed IL.
---

# Insight Ghidra 0.9.7

Ghidra work is shared through a hub (`insight-cli hub --help`). The profile's hub project holds the targets;
each session and target has its own working copy on this machine.

- `ghidra open FILE --session new` uploads and registers a new file once, or checks out an existing one. A new
  session takes a closed, clean copy of the program on this machine when there is one (updated to the latest
  version), so end with `ghidra close`; `sessions list` shows each copy's lease (leased, free, expired, aside).
  `hub targets list` and `ghidra open --target ID --session new` continue on another machine.
- Research commands take `--session` and `--target`. `ghidra merge` publishes the working copy; repeating it
  is safe (`unchanged`). `ghidra refresh` receives others' versions; conflicts are reported, never guessed.
- `ghidra changes discard`, `ghidra close [--release]` and `ghidra gc` manage working copies.
- Register a build without importing it: `hub targets add <file> [--project] [--version-label] [--tags]`.
- Keep files for a project on the hub (binaries for reference, dumps): `hub s3 put <file|dir> [--key prefix/]`,
  `hub s3 list [--prefix]`, `hub s3 get --key|--prefix [--output]`, `hub s3 remove`. They live as long as the project.
- Work in another hub project without another profile: `ghidra open --project P ...` (the session remembers it)
  and `work <command> --project P --plan W`.
  `hub projects remove --project P` deletes a project you no longer need; `work set --plan --target` rebinds a plan.
- Find what to work on: `hub projects list [--tags]`, `hub targets list [--tags] [--version-label]`, then
  `work list [--target] [--tags]`. `--project` always names a hub project, `--plan` a plan in it.
- With the Work ledger: `work next --plan P` (its answer names the `target` to open), edit the leased functions,
  `ghidra merge`, then `work submit`, and `ghidra refresh` before the next `work next`.
- Debugger, GUI, version tracking and archive commands report `not_available` in this build.

Generated `--help` is the syntax authority: `insight-cli --help`, then `--help` on any group or command.
Detailed agent documentation is being rewritten (#165); until then rely on generated help and JSON results.
