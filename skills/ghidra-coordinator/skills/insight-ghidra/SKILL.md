---
name: insight-ghidra
description: Inspect or edit native binaries with Ghidra through insight-cli; working copies pooled per machine and shared through the hub with explicit merge/refresh across agents and machines. Choose this for static native behavior and references, not C# recovery from managed IL.
---

# Insight Ghidra 0.9.8

Ghidra work is shared through a hub (`insight-cli hub --help`). The profile's hub project holds the targets;
each session and target has its own working copy on this machine.

- `ghidra open FILE --session new` uploads and registers a new file once, or checks out an existing one.
  `hub targets list` and `ghidra open --target ID --session new` continue on another machine.
- Research commands take `--session` and `--target`. Edits land in your working copy only
  (`sharedState: unpublished`); `ghidra merge` publishes them to other agents. Repeating `merge` is safe (`unchanged`). `ghidra refresh` receives others' versions; conflicts are reported, never guessed.
Working copies are pooled on each machine: a new checkout downloads the whole program, a pooled copy only what
changed.
- Start every task with `ghidra open --target T --session new` and keep the returned `session`. It takes a free
  copy of the program, updated to the latest version, when one exists; otherwise it checks out.
- Publish with `ghidra merge`, then end with `ghidra close`: the copy goes back to the pool. Do not use
  `close --release`, which deletes the copy, unless you mean to free the disk.
- Publish, or `ghidra changes discard`, before `close`: a copy with unpublished edits is kept aside with your
  session and is not handed on.
- After `close` the session is finished. `coordinator.closed`, or `coordinator.notFound` once another session took
  the copy, means: open a new session; do not retry the old one.
- `sessions list` shows each copy's lease:
  - `leased`: in use;
  - `free`: closed;
  - `expired`: idle for 4 h or since before a reboot; the next open takes it;
  - `aside`: unpublished edits or local files; `keptAsideReason` says which.
- To return an aside copy: `ghidra open --session S --target T`, then `merge` or `changes discard`, then `close`.
- `ghidra gc` releases unmodified copies unused for a day; `open` also runs it in the background.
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
