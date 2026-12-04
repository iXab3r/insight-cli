# Insight hub

Status: accepted direction (owner, 2026-12-04). Implementation is tracked in #161 (hub core),
a follow-up issue for the Work ledger, and later for saved artifacts. This document supersedes
the per-profile owned Ghidra Server, its credentials and roles; see [#158](https://github.com/iXab3r/insight-cli/issues/158)
for why they are removed.

## Goal

Several machines work on the same executable at the same time to speed up reverse engineering.
One machine can also work alone with no network. Both use the same code: a **hub** holds
everything that is shared, and a machine either runs its own hub or uses a remote one.

insight-cli runs on a trusted private network (Tailscale). The hub has no authentication,
no secrets and no roles. The listen address is the only boundary.

## Hub

The hub is an insight-cli server process, one per installation that hosts it. It owns:

- **Ghidra repositories.** The hub runs Ghidra Server as its child process on a neighbouring
  port. Programs, version history and checkouts live there.
- **Projects.** Project = one Ghidra repository plus insight metadata (name, settings).
- **Targets.** Registry `sha256 -> target id, name, size, uploaded by/at`. The hub assigns target
  ids; a target is unique per project by `sha256`.
- **Binaries.** Content-addressed store by `sha256` for the original input files.
- **Work ledger** (follow-up issue). Tasks, leases, packages, review, with fencing tokens issued by
  the hub and lease time measured by the hub clock.
- **Saved artifacts** (later, optional).

The hub is a separate long-running process, not the Factory IPC owner. The IPC owner idles out
and restarts on CLI upgrade; remote machines must not lose their hub because of that. In local
mode the IPC owner starts the hub on first need; in shared mode the hub keeps running.

## Modes

| Mode | Hub | Listen | Used by |
|---|---|---|---|
| Local (default) | own | `127.0.0.1` | this machine |
| Shared | own | configured address, e.g. Tailscale | this machine and others |
| Remote | another machine's | — | this machine; no own hub |

There is no separate local implementation of the registry or ledger. Offline work is a local hub.

Installation settings: `hub` = `local` or `remote <host:port>`; for an own hub also data root,
listen address and port. Profile setting: project name on the hub.

## Machine-local state

Sessions, contexts and working copies (checkouts), operation journals, process receipts, the
Ghidra/JDK runtime, and a cache of downloaded binaries. Saved artifacts stay local until moved to
the hub.

## Identity

- **Client user name** is `<os user>.<machine>`, e.g. `Xab3r.HOSTA`. Ghidra allows only
  `[A-Za-z0-9][A-Za-z0-9._-]*`; other characters are replaced with `-`. Every Ghidra JVM that
  insight-cli starts gets `-Duser.name=<client user name>`, so the local project owner and the
  server user are the same name.
- **Ghidra Server runs without `-a`** ("No authentication"). Stock Ghidra rejects unknown users in
  this mode and `-autoProvision` applies only to authenticated modes. The hub wrapper therefore
  installs its own authentication module right after start: it accepts the client name, adds it
  to the user list if absent and grants it write access to every repository. This touches Ghidra
  internals (`GhidraServer.server`, `mgr`, `authModule`, `RepositoryManager.repositoryMap`), so a
  native test pins it to the runtime version. Verified on Ghidra 12.1.2: first login provisions,
  later logins and restarts keep users, invalid names are rejected.
- No keystore: Ghidra generates a temporary self-signed certificate on each start.
- **Repository identity is separate from its address.** Records keep a project id; the current hub
  address is applied when a checkout is opened (`ProjectData.updateRepositoryInfo`).

## Flows

**Open a new executable.** The CLI hashes the file and asks the hub for that `sha256` in the
project. If absent, it uploads the binary (the hub verifies the hash), the hub registers the target
atomically and returns its id; the machine imports, optionally analyses, and publishes version 1.
If present, there is no upload and no import: the machine takes a checkout. When two machines open
the same new file at once, the second receives the registered target.

**Work on another machine.** `ghidra targets list` shows the project's targets;
`ghidra open --target <id>` opens one. Ghidra work needs only the checkout. Tools that need the
file itself (debugger, ILSpy) download it into the local cache and verify the hash.

**Publish and refresh.** Unchanged: one context and checkout per agent, `merge` checks in,
refresh updates, Ghidra's multi-user merge resolves conflicts. Machines differ only by user name.

**Cleanup.** Working copies: `merge --close`, idle cool-down, `gc`, as today. Binary cache: an
entry may be removed when no context uses its target; it can be downloaded again. The hub deletes
nothing by itself: removing a target, a project or history is an explicit command; a binary is
removed with the last target that references it. Checkouts left by a machine that disappeared are
listed and released by an explicit command.

## Protocol

- HTTP + JSON for projects, targets, binaries and ledger; Ghidra Server protocol for repository data.
- Changing requests carry a request id. A repeat with the same id returns the stored outcome and
  does not run the operation again.
- On connect the client checks the hub API version and the Ghidra runtime fingerprint; a mismatch
  is a clear refusal, never a silent database upgrade.
- **Hub unavailable:** open contexts keep working locally (reads, analysis, edits in the working
  copy). `merge`/refresh, new targets, binary download and `work` fail with an explicit
  "hub unavailable" error. Nothing is queued silently.

## Moving between hubs

A project can move from one hub to another, e.g. from a local hub to a shared hub on another
machine:

1. The project is frozen on the source hub: no new checkouts, check-ins or ledger writes.
2. Export bundles the repository directory, target registry, referenced binaries and ledger.
   Import on the destination verifies every hash and version count before activation.
   Project id, target ids and ledger fencing counters are preserved.
3. The destination activates the project. The source keeps a tombstone "moved to <address>" so a
   machine still pointing at the old hub gets an explicit error naming the new address.
4. Machines switch their `hub` setting; checkouts re-bind to the new address on next open.
   Unpublished edits stay in the working copies.
5. Source data is deleted only by a separate explicit command.

Import refuses a project id that already exists on the destination. Binaries are deduplicated by
hash. Both hubs must run the same Ghidra runtime.

The migration of current per-profile servers uses the same import path: a legacy profile is an
export source (its repository, its `materials` inputs, its targets with their existing ids, its
ledger). Profile owners are rewritten from `publisher`/the OS user to the client user name.
`ec2-native` migrates last.

## Removed

Reader/publisher passwords and roles, keystore and its password, identity token, context worker
tokens, external authenticated server mode (`auth login --role`), `ghidra server admin`,
`server connect|disconnect`, and the #160 credential recovery.

## Out of scope

Authentication, authorization and encryption beyond Ghidra's own TLS. A Windows service wrapper.
Sharing sessions or contexts between machines.
