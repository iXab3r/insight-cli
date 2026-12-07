# Agent lab

Before a release, check the CLI, its help and its skills with weak agents: Sonnet, Haiku, small Codex models. Each
agent gets a task and the path to the CLI, and nothing about sessions, publishing or the skill. What it stumbles on
is what the next fix is (#203).

## Set up

1. Build the package: `dotnet run --project build.csproj -- --target=Compile`.
2. Create a lab on an existing hub with an installed Ghidra runtime. Use a short directory, and import a few small
   programs that have strings, imports and functions (analysed on import):

   ```sh
   node scripts/agent-lab.mjs setup --dir <lab> --hub <hub-host>:13100 \
     --java <jdk>/bin/java --ghidra-home <ghidra> --project agent-lab \
     --import findstr.exe --import sort.exe
   ```

   The lab has its own profile store, IPC owner and working copies under `<lab>`. The hub and its projects are
   shared, so use a lab project, never one that agents work in. Your own profiles and installed CLI stay untouched.
3. `setup` prints the brief template. `node scripts/agent-lab.mjs brief --dir <lab>` prints it again.

## Run a round

- Start three agents at once with different tasks, two of them on the same program. Good tasks:
  - find and name a function (by its strings, imports or callers);
  - name a global;
  - continue where other agents stopped;
  - two agents edit the same comment, so one of them meets a merge conflict;
  - a task cancelled after the first edits, so nothing should be published;
  - leftover work of a crashed agent.
- Read the reports for things two or more agents tripped on: wrong option names, empty or noisy output, missing
  recipes. Fix them in help, results or the skill, rebuild, and run the next round with new tasks.
- Check the machine after a round. `<lab>/bin/insight-cli sessions list` should show free copies, and nothing left
  open unless a task left it so on purpose.

## Rebuild and clean up

- Stop the lab's owner before every rebuild: `<lab>/bin/insight-cli ipc-server stop`. A running owner keeps files
  of `output/package` open, and the next owner refuses a stale build.
- When done, run `ghidra close --session S --target T --release` for the lab's sessions, then `ipc-server stop`, then
  delete `<lab>`. Remove the lab project from the hub when it is no longer needed:
  `hub projects remove --project agent-lab`.
