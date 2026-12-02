# Upgrade packages with `aos maintain`

`aos maintain` discovers upstream releases, plans and applies package updates
in isolated Git worktrees, runs the required gates, and prepares an ordinary
pull request. Every step is a foreground command whose state survives shell
exit and reboot, so you can stop, inspect, edit by hand, and resume at any
point. The tool never merges or releases: a merged update enters the normal
[release process](release-checklist.md) like any other source change.

Run the commands from a maintainer checkout with the development shell. The
[package maintenance design](../engineering/package-maintenance/README.md)
explains the update contract, workflow states, and confinement boundary.

## Find stale packages

```sh
aos maintain inventory --check
aos maintain scan
aos maintain report --outdated
aos maintain status
```

`inventory` evaluates the repository's update units and binds them to the
exact Git commit, tree, and dirty state it evaluated; `--check` fails unless
every unit satisfies the closed contract. `scan` queries each unit's declared
primary upstream (GitHub releases or tags, or Go releases) and caches the
observations. A read-only GitHub token from `AOS_GITHUB_READ_TOKEN` (or
`--token-env NAME`) raises API limits. `--repology-fallback` additionally probes
Repology by project name for units without an explicit advisor; Repology
findings are advisory and never select source bytes. `--offline` uses only
sufficiently fresh cached observations. A clean `scan` with no updates needed
exits with code `0` while reporting `"status": "no_change"` and
`"no_change": true` in JSON output so shell scripts under `set -e` succeed.

`report` is a read-only inbox over the cached observations. Select one view
with `--outdated`, `--unknown` (incomplete upstream evidence), `--advisory`,
`--vulnerable`, or `--license-change`, and narrow it with `--family`. In human
output, advisory views include each finding's provider, Repology project,
candidate versions, and license changes. `ui` opens a read-only full-screen
cockpit over the same state, warns when the cached discovery snapshot is stale
or mismatches the cached inventory digest, cycles inbox filters with `f`
(`All`, `Outdated`, `Vulnerable`, `Unknown`, `Advisory`), filters live with
`/`, and renders vulnerability and license-change advisories in the selection
pane.

Packages without a typed update contract appear as manual units. Bootstrap
inputs that are deliberately pinned appear as frozen.

## Configure your branch prefix

Managed worktrees create branches named `<prefix>upgrade-<unit>-<version>`.
Pass `--branch-prefix <name>/` (or set `AOS_BRANCH_PREFIX`), or configure a
default once in Git. When the flag is omitted, `aos maintain` checks Git config
in order:

1. `git config --get aos.branchPrefix`
2. `git config --get spice.branchCreate.prefix`
3. `git config --get github.user` (normalized lowercase with a trailing `/`)

Prefixes must use lowercase ASCII letters, digits, `-`, `_`, `.`, or `/`, end
with `/`, and omit leading `/` or `..`. If none is configured, `run` fails
closed with instructions to pass `--branch-prefix` or set
`git config aos.branchPrefix <name>/`.

## Plan and run an update

```sh
aos maintain plan zlib-1
aos maintain run zlib-1
```

A plan freezes the candidate version of every component, the permitted edits,
materializers, risk, and gates without touching the checkout. Use
`--target VERSION` for a one-component unit or `--component NAME=IDENTITY` for
each component of a composite unit. `--campaign COHORT` plans every
update-ready unit of a cohort that must land atomically. For urgent security or
CVE updates that cannot wait for `minimumAgeDays`, pass
`--expedite --reason "<justification>"`; the expedite reason is frozen into the
plan and included in the pull-request draft body.

`run` creates a managed worktree at the planned base, rewrites the declared
version, URL, and hash literals, materializes declared fixed-output artifact
hashes (such as Cargo, Go, npm, and Bazel dependency hashes), validates the
semantic diff against the plan, and runs the quick gates. It stops at
`quick-gated` by default; use `--until worktree-ready`, `materialized`, or
`policy-valid` to stop earlier, and `run --plan PLAN --confirm-plan DIGEST` to
execute a plan created earlier. On an interactive human terminal (without
`--json` or `--jsonl`), omitting `--confirm` or `--confirm-plan` shows the
preview and digest and prompts `[y/N]`; non-interactive and machine modes
always fail closed until the exact confirmation token is passed. `--jsonl`
streams per-phase progress events (inventory, discovery, worktree, materialize,
policy, and gates) followed by one terminal result envelope.

Inspect progress at any time:

```sh
aos maintain inspect <run>
aos maintain inspect <run> --failure
aos maintain inspect <run> --log <gate>
aos maintain diff <run> --semantic
aos maintain diff <run> --patch
```

Run identities may be abbreviated when unambiguous. `resume <run>` continues
from the last verified boundary after an interruption using the run's immutable
inventory snapshot, so rebuilding `aos` (under the same contract version) or
running subsequent `scan` commands does not break concurrent in-flight runs.

## Repair a failure

When a gate fails, `repair <run>` returns typed manual repair instructions by
default. With `--agent local --adapter /abs/path/to/adapter`, it runs one
local adapter program, which speaks a closed JSON protocol on standard input
and output, inside the confinement boundary. The adapter has no Git, GitHub,
release, signing, SSH-agent, or unrelated filesystem access. A proposal is only
applied after you confirm its exact patch digest with `repair <run> --confirm
DIGEST`.

You can also edit the worktree yourself while a run is `policy-valid`,
`repairing`, or `quick-gated`. `accept <run> --adopt-worktree` records
validated manual edits—including adding, updating, or removing `.patch`/`.diff`
files inside the unit's package directory alongside planned owner files—as a
new attempt and transitions the run back to `policy-valid`; edits outside the
unit's package directory are rejected. Run `test <run> --quick` after adopting
edits; `test <run> --quick` refuses to run against unadopted worktree changes.

## Accept, commit, and run the final gates

```sh
aos maintain accept <run> --confirm <patch-digest>
aos maintain commit <run> --confirm <run>
aos maintain test <run> --final
```

`accept` and `commit` print a preview first and prompt `[y/N]` on an
interactive TTY (or require the exact `--confirm` value in non-TTY/machine
mode). The commit uses your Git identity and repository policy. Final gates are
risk-tiered and run against the exact commit: `low` and `normal` risk units run
formatting, `aos test eval`, `aos lint`, member builds across eligible targets,
and `aos test rust`; `high` and `critical` risk units additionally run
`nix-build --check` repeat-build verification, `aos build --all` per target,
and the `build`, `vm`, and `fleet` test layers. Any later edit invalidates
earlier results. `test <run> --quick` reruns the quick gates. The run's
retained records (journal, materialization, accepted repair attempts, and quick
and final gate results) are its evidence; there is no separate dossier.

## Publish and hand off

```sh
aos maintain prepare-pr <run>
aos maintain publish-pr <run> --expected-remote-head absent
aos maintain observe-pr <run>
aos maintain handoff <run> --confirm <merge-commit>
```

`prepare-pr` works offline. On a final-gated run it first verifies that the
retained materialization, accepted repair lineage, and quick and final gate
results bind one plan, the accepted patch, and the exact candidate commit with
every gate successful, then records the run as `ready-for-pr`. It renders the
title, body, and publication inputs, which bind the canonical digest of the
final gate results. Repeating it on a `ready-for-pr` run re-verifies the same
records and renders the same draft.
`publish-pr` pushes only the exact final-gated branch and creates the matching
pull request using a token from `AOS_GITHUB_TOKEN` (or `--token-env`); pass the
current remote branch head instead of `absent` when updating an existing
branch, and confirm interactively on a TTY or repeat with `--confirm` and the
digest shown by the preview.
`observe-pr` refreshes the exact head's checks, reviews, the required
contributor-authorization check (defaulting from `git config aos.authorizationCheck`
or `contributor-authorization`; override with `--authorization-check <name>`),
and merge state with a read token. When GitHub has not finished computing
mergeability (`mergeable: null`), `observe-pr` reports `computing` and directs
you to re-run it shortly. After a human merges the pull request, `handoff`
records the protected merge commit as ready for release.

Use `abandon <run>` to stop a run while keeping its evidence, and
`clean <run> --confirm <run>` to remove a clean managed worktree once the run
is published (`pr-published` or later) or terminal (`release-handoff`,
`abandoned`, etc.). Cleaning a `ready-for-pr` run is disallowed so `publish-pr`
cannot be broken.

## Migrate legacy packages to `mkUpstream`

To adopt automated discovery and updates for a package that still uses a bare
`version = "..."; src = fetchurl { ... };` recipe, generate its typed contract
with `aos maintain migrate`:

```sh
aos maintain migrate openssl systemd linux-pam
aos maintain migrate openssl --write --risk critical --series 4 --repology openssl
aos maintain migrate pkgs/security/openssl.nix --check
```

Each `<TARGET>` accepts either a package attribute name resolved under `pkgs/`
or a repository-relative `.nix` path. The generator parses the recipe with
`rnix`, extracts its literal `version`, `urls`, and SRI `hash`, selects
`mkGithubUpstream` for GitHub release and tag-archive URLs or `mkUpstream` for
non-GitHub HTTPS tarballs, injects the helper into the parameter list, and
formats the rewritten Nix expression with embedded `alejandra`:

- **Default (preview)**: prints a migration summary and unified diff (or a
  structured `--json` envelope carrying `status`, `files`, `patch`, `provider`,
  and `warnings`) without modifying files on disk.
- **`--write`**: verifies a clean `rnix` syntax round-trip and replaces files
  atomically. Multi-target batches fail closed without partial writes if any
  target is unsupported.
- **`--check`**: exits `0` only when every target already declares `mkUpstream`
  or `mkGithubUpstream`, making it suitable for CI enforcement.

Files already using `mkUpstream` or `mkGithubUpstream` report
`already-migrated`. Ambiguous or unsupported recipes (`fetchgit`, multiple
`fetchurl` calls, derived fixed-output materializers, non-HTTPS URLs, or custom
URL interpolations) fail closed with diagnostics instead of corrupting the
recipe. After migrating a recipe tracked in
`security/advisories/native-inventory.json`, confirm that its `field` selector
(`currentVersion` for `mkUpstream`, `version` for `mkGithubUpstream`) still
passes `aos maintain advisory check --offline`.

## Packages without an update contract

For a package that has no typed update contract yet, edit its version by hand
and refresh its fixed-output hashes:

```sh
aos maintain refresh-hashes <unit>
aos maintain refresh-hashes <unit> --check
```

The command replaces one known fetcher or dependency hash at a time with the
standard placeholder, asks Nix for the resulting fixed-output hash, and uses a
cancellation-safe restore guard so the original file is restored on any error,
`--check`, or Ctrl-C interruption. When all hashes already match, it exits `0`
with `"status": "no_change"` and `"no_change": true` in JSON output.

## Local state

State lives under `$XDG_STATE_HOME/aos/maintain` (default
`~/.local/state/aos/maintain`), with one directory per repository identity,
derived from the canonical remote and Git common directory. Override it with
`--state-dir`. It holds inventory envelopes, discovery snapshots, immutable
plans, managed worktrees, and per-run journals and attempts. Journals are
hash-chained to detect accidental corruption.

Candidate evaluation, network materialization, gates, and repair adapters run
inside a local confinement boundary built from Linux user, mount, PID, IPC, UTS,
and network namespaces plus the AOS Landlock wrapper. Commands that need it fail
rather than run unconfined when the host lacks either primitive.
