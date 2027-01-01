---
name: insight-ghidra
description: Inspect or edit native binaries with Ghidra through insight-cli; working copies pooled per machine and shared through the hub with explicit merge/refresh across agents and machines. Choose this for static native behavior and references, not C# recovery from managed IL.
---

# Insight Ghidra 0.9.16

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
- `sessions list [--target T]` shows each copy's lease:
  - `leased`: in use;
  - `free`: closed;
  - `expired`: idle for 4 h or since before a reboot; the next open takes it;
  - `aside`: unpublished edits or local files; `keptAsideReason` says which.
- A crashed agent's session stays `open` and `leased` (worker `stopped`) until it expires after 4 h. To check it:
  `ghidra open --session S --target T` shows `modified` and how far behind it is; `changes compare` shows its edits.
  Publish them (`merge`) only if they still add to the latest version, else `changes discard`; then `close`.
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
- Debugger, GUI and archive commands report `not_available` in this build.
- A new build of a program that is analyzed already (x64 PE): `ghidra open NEW.exe --session S` without `--analysis`,
  `ghidra open --target OLD --session S`, then `ghidra derive --session S --target NEW --source-target OLD`. It copies
  the code that stayed the same with its names, types, comments and references, and analyzes only the rest: minutes
  instead of a full analysis. Then `ghidra merge` publishes it as usual.
  - Names go only where the pair of functions is certain. Read `report` (a TSV file): `function (tentative)` has a
    likely new address but got no name, `function (missing)` has none, `function carried, code changed` keeps its name
    while its code must be read again, and `label`, `comment` and `local variable` rows are what had no certain place.
  - `--map-only --map-out FILE` only compares the two builds; `--map-out` lists every old address range with its new one.
  - Derive refuses a target that has code already. To repeat it, `ghidra changes discard` the target first.
- `ghidra version-tracking create --source-target SRC --correlators ...` saves snapshots for review.
  Use `matches`, `markup` and `decide` with the returned `--tracking` ID. Decisions stay in that session.
  After releasing the working copy, omit `--project` and use the original session and target IDs.
  `list --usage` shows bytes. `delete --tracking ID` permanently removes those snapshots and decisions.
- `ghidra version-tracking apply --source-target SRC` runs fresh Auto VT into the current working copy.
  It ignores saved decisions. Inspect the result before `ghidra merge`. A cancelled or partial apply can leave
  local edits. When `markupStatusKnown` is false, headless Ghidra has no reliable per-association totals.
- `version-tracking options` lists Ghidra names, types, enum choices and known defaults.
  Use `create --options '{"<correlator>":{"<option>":value}}'` or `apply --options '{"<option>":value}'`.
  Ghidra supplies omitted settings. The apply result shows the settings actually read.
- Ghidra 12.1.4 Auto VT checks duplicates by default. Repeated functions can produce millions of pairs.
  To disable that pass use `apply --options '{"Auto Version Tracking Options.Run Duplicate Function Correlator":false}'`.
  Use `--summary` on create or matches to skip rows and unmatched functions, or on apply to skip association counts.
  Detailed pages scan whole match sets even with `--limit`. Cancellation takes effect at Ghidra monitor checks.

Recipes (`ghidra` subcommands: `insight-cli ghidra listing ...`; all take `--session S --target T`):
- Addresses are hexadecimal everywhere, printed with or without `0x` (`140002444` = `0x140002444`); input takes both.
- `comments set` replaces the whole comment of that kind: to add a sentence, start from `comments get`.
- Upstream queries (search, list, graph) may scan the whole program whatever `--limit` says: narrow them by
  name, address or function when you can.
- Hub project: the profile's (`profile show`) unless `--project P` is given; `hub targets list --project P`, then
  `ghidra open --project P --target T --session new`; the session remembers it.
- `open` gives the latest version; `refresh` only to receive what others published while your session is open.
- What others did: `functions search --has-custom-name true` lists every non-`FUN_` name (also `entry` and names from
  imports and analysis); the hub keeps every version. Lists stop at `--limit` (default 100): `total` says how many
  there are, `--offset` gives the rest.
- Callers of an API: `xrefs to --import CreateFileA` lists the call sites with their functions
  (`listing list-program-items --kind imports` lists the imports).
- `main` of a C program: `functions decompile --address <entry>` (`listing list-program-items --kind exports`),
  then follow the CRT startup call that passes argc/argv (it may be one function deeper than `entry`).
- Functions: `functions search --name-pattern` is a case-sensitive substring (`--regex true` for a regex);
  `--sort-by xref_count` finds the busiest ones. Read one with `functions decompile --address A --brief`; a long
  function is cut and its `next` is the command for the rest.
- Text: `strings search --contains` searches defined strings; usage text is often in message resources, so
  follow the code that prints it instead. Raw bytes: `strings anchors` with a `--scan-from/--scan-through` range.
- Globals: `listing list-globals` lists named globals only; name a `DAT_` global by address with
  `symbols rename-symbol --symbol 0xADDR --new-name N`. Parameters and locals: `functions rename-variables`
  `--function A --variable-renames '{"param_1":"file_name"}'`.
- Rename a function: `functions rename --address A --name N` (`symbols rename-symbol` on a function creates a label).
- `changes compare` reports the base version, Ghidra's `modified` flag and selected ProgramDiff categories. It does
  not list types, bookmarks, equates, function tags, memory blocks, program trees or program options, so an empty
  list can coexist with unpublished changes. `changes discard` drops all of them.
- Conflict on `merge` (another agent changed the same item first): the message names the item and its values:
  `Checked Out` is yours, `Latest` the published one, `Original` the common base. Nothing is published and your copy
  keeps everything. Set that one item back to its `Original` value and `merge` again, which publishes the rest; then
  make your edit of the item again if it should replace the published one. Do not `changes discard` for this: it
  drops every edit of the copy. Setting back does not work for an item your copy deleted (made again, it is a new
  item) and for the program tree: then a person resolves it in a Ghidra window (`ghidra open --mode gui`), or you
  note all your edits, `changes discard` and make them again. A function both sides created is set back by deleting
  yours and the label it leaves behind.
- `merge` that failed without an answer (server lost, process killed) may have published: run it again before you edit
  on. Edited first, the copy can no longer be merged, and the later edits have to be made again in a new session.
- `notes` in the answer of `merge` or `refresh` is what Ghidra reports about it, e.g. an item merged under another
  name. `unchanged` with a note means that the copy had edits and none was left to publish: check yours.
- Publish the analysis of a new program before anyone names its functions: analysis and a function name in a raw
  import conflict.
- Comments of many addresses: `comments inspect --addresses A,B,C --only-with-comments true`.
- Publish what you learn into Ghidra: function names (`functions rename`), prototypes (`functions
  set-function-prototype`), comments, then `merge`. Notes kept only outside Ghidra are lost to the next session.

### Unanalyzed programs

The default import runs no analysis, so Ghidra defines almost no instructions; functions the loader created can have
one-byte bodies. Instruction search, `xrefs`, defined strings and function bodies read that stored Listing, so
**an empty result there is not evidence of absence**.
- `ghidra open` shows `listing.state: sparse`. A search answers `scan.complete: false` with `reason: listing-sparse`
  (or `function-body-undefined` for one function); an empty `xrefs to` answers `complete: false` with `listing`.
- Reads of bytes do not need the Listing: `analysis search-byte-patterns`, `functions decode`,
  `analysis code-references`, `strings anchors`; `functions decompile` works on a known entry.
- `memory list` lists the blocks; `analysis navigation` counts instructions, functions and one-byte bodies.
- `analysis run` runs Ghidra's auto-analysis on the whole program, or only on `--include` blocks/`START-END` ranges
  minus `--exclude` ones, without a time limit (`audit list --command "ghidra analysis run"` shows its stages). Its
  answer counts instructions and those Ghidra created outside the selection. Afterwards Ghidra counts the program as
  analyzed: blocks you left out stay undefined, and searches there are no evidence. Publish with `ghidra merge`.
- `open --analysis` on a first import publishes version 1 without analysis, then analyzes the working copy and
  merges it. Existing programs return `analysis: skipped`. After a failure follow the reported recovery step.
  Inspect progress with `audit list --command "ghidra open"`.
- Anything else is a Ghidra script: `scripts run-inline --code '<class ... extends GhidraScript>'` or `scripts run`.
  `completed` means the script ran. Failed scripts can also leave edits. Use `ghidra status` for `modified`.
  A script is cancelled after `--timeout-minutes` (default 60): call `monitor.checkCancelled()` in long loops. A
  worker stuck in a script that does not stop: `ghidra close --kill` (edits since the last save are lost).

### Read several functions

When the addresses are known, inspect up to 20 together. Select only the fields you need:

```sh
insight-cli ghidra functions inspect --session SESSION --target TARGET --functions A,B,C --fields entry_point,signature --json
```

When the next read depends on an earlier result, keep one JSON-RPC client open. This example inspects the first page of up to 20 matches. With the global npm installation and Node 24+, save it as `read.cjs` and run `node read.cjs "$(npm root -g)" SESSION TARGET NAME_FRAGMENT` in your shell:

```js
const [modules, session, target, pattern] = process.argv.slice(2);
const { connectInsight } = require(require.resolve('@eyeauras/insight-cli/persistent', { paths: [modules] }));

async function main() {
  const cli = await connectInsight();
  const read = (...args) => cli.execute(['ghidra', 'functions', ...args, '--session', session, '--target', target]);
  try {
    const { value } = await read('search', '--name-pattern', pattern, '--limit', '20');
    const addresses = value.functions.map(f => f.address);
    if (addresses.length) {
      const { value: inspected } = await read('inspect', '--functions', addresses.join(','), '--fields', 'entry_point,signature');
      console.log(inspected.functions);
    }
  } finally {
    await cli.close();
  }
}
main().catch(error => { console.error(error.message); process.exitCode = 1; });
```

With a project-local install use `require('@eyeauras/insight-cli/persistent')` directly. `cli.close()` closes this client transport and leaves your research session available.

Generated `--help` is the syntax authority: `insight-cli --help`, then `--help` on any group or command.
