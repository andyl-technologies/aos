# Release commands

Reference for `aos maintain release` workflow commands and work-directory
layout. See [release checklist](release-checklist.md) for sequence,
[release step commands](release-step-commands.md) for low-level steps, and
[canonical release coordinator](canonical-releases.md) for the overview.

## Workflow commands

Run `aos maintain release <subcommand> --help` for full syntax. Commands accept
`--config PATH` ([maintainer configuration](release-maintainer-machine.md#maintainer-configuration))
and global `aos --json`. Destinations use `<surface role>/<channel>`
(`staging/edge`, `production/candidate`, `production/stable`). Without
`--work`, commands pick the sole active release under `work_root` (failing
closed if multiple are active; `status`, `explain`, and `review --dry-run` fall
back to the newest completed release).

| Command | Purpose |
| --- | --- |
| `new --registry R --version V [--images PATH]` | Derive request, verify live base/identities, freeze `plan.json` |
| `advance --to <dest> [--ring N]` | Drive automated steps until complete or `Waiting:` |
| `publish --to <dest> [--stage-revision N]` | Publish a reviewed `--stop-after-upload` candidate |
| `list` / `status` / `explain --to <dest>` | Inspect releases, journal state, and blocking gates offline |
| `review [--to <dest>] [--phase <p>]` | Inspect (`--dry-run`), approve, or reject (`--reject --reason`) pending decisions |
| `sign status\|prepare\|contribute\|collect` | Asynchronous multi-party threshold signing |
| `abort` / `discard` / `retire` | Close failed release, discard staged upload, or move stale attempt aside |
| `template images\|override` | Emit starter `--images` or profile override JSON |
| `fitness run <kind>` / `fitness status` | Record or inspect signed environment fitness attestations |

### Start a release

```sh
aos maintain release new --registry andyl/main --version 2026.10.0-rc.2
```

When `--images` is omitted, `new` auto-derives the canonical Linux image matrix
from the clean checkout by evaluating `systems.<variant>.config.system.build.unsignedImageAssembly`
for each non-deferred Linux platform (respecting `qualification/deferred-platforms.nix`).
Pass `--images PATH` as an explicit override for custom variant sets or
blocked/deferred platform decisions (`template images` emits a starter). `new`
derives `aos.release.plan-request/v1` from maintainer config, image decisions,
live staging state, surface identities, qualification contract, change scope
against `predecessor_bundle`, and tier/class destinations, then freezes
`plan.json` in `<work_root>/<release_id>` (default `release-<version>`).

- `--request-only` stops after writing `request.json`; rerun without it to
  freeze `plan.json`.
- Rerunning after a failed plan reuses the unfinished directory only if the
  derived request is byte-identical. Frozen plans are immutable.

#### Plan a registry's first release

When no surface holds a publication yet, plan from the single-commit clone
created by `apr create`:

```sh
aos maintain release new --registry andyl/experimental \
  --version 2026.9.0-dev.20260927.1 --images images.json \
  --first-release --source-registry ~/.local/share/apm/registries/andyl-experimental
```

`--first-release` and `--source-registry` require each other. `new` verifies
staging is empty, the clone is a clean non-bare sha256 Git repo at one
parentless commit, and `registry.toml` matches the registry alias/name, then
plans generation `0` with `"first_release": true`. Before publishing, run
[Bootstrap the first registry base](release-step-commands.md#bootstrap-the-first-registry-base)
into `<work>/bootstrap/{staging,production}` and copy the clean clone to
`inputs/source-registry/`.

### Advance to a destination

```sh
aos maintain release advance --to staging/candidate
aos maintain release advance --to production/candidate
aos maintain release advance --to production/stable --ring 2
```

Runs remaining steps in order (`build`, `finalize-image`, `prepare-registry`/
`finalize-registry`, `finalize-cache`, `assemble`/`finalize`/`verify`, staging
`qualify-run`, fitness check, `record`/`tuf`/`timestamp refresh`/
`compose-surface`/`publish`/`timestamp publish`, ring `qualify-run --phase
rollout` + `channel advance`, and for `soak` post-soak `qualify-run --phase
complete` + `channel complete`). Build/bundle steps run once per release;
non-`soak` profiles complete on their final ring.

Idempotent (skipping journal-verified outputs; failing closed on drift) and
exits 0 with `Waiting:` when human action is required:
- first-release `bootstrap/<role>/` evidence;
- `inputs/source-registry/`, `inputs/container/`, and `inputs/advisory-disposition.json`;
- `--accept-transaction` after `prepare-registry` when required;
- `review` approvals (qualification reports and `soak` completion);
- multi-party `sign` shares (`signing_mode = "multiparty"` or pending requests
  in `finalized/signing/` or `publish/<slug>/signing/`);
- fresh `fitness run` attestations and ring/soak windows.

`--ring N` stops after 1-indexed ring `N`. On failure, see
[if a step fails or is interrupted](release-checklist.md#if-a-step-fails-or-is-interrupted).

### Inspect progress and review decisions

- `list`: summarize all releases under `work_root`.
- `status`: reconcile the journal offline (`State:`, per-destination state,
  `Next:` / `Waiting:` / `Complete:`).
- `explain --to <dest>`: print active profile/overrides, change scope, case
  results, review counts, fitness status, and first blocker.
- `review [--to <dest>] [--phase <staging|rollout-N|complete>] [--dry-run] [--yes]`:
  sign pending `aos.release.qualification-review/v1` receipts
  (`qualification/<slug>/<phase>/review-<key_id>.json`) or `soak` completion
  approvals (`channels/<slug>/completion-<key_id>.json`) with `[reviewer]`.
  Prompts `[y/N]` unless `--yes` (fails closed on non-TTY). `--reject --reason`
  signs `accepted: false` for report reviews so `advance` recollects; completion
  refuses `--reject` (withhold approval instead). Run as an independent reviewer.

### Asynchronous multi-party threshold signing

Set `signing_mode = "multiparty"` (default `"local"`) or run `sign prepare`
when threshold keys live on separate hosts/HSMs:

```sh
aos maintain release sign prepare
aos maintain release sign status
# Each co-signer:
aos maintain release sign contribute --request signing-request.json --output share-evidence-1.json
# Coordinator:
aos maintain release sign collect --share share-evidence-1.json --share share-evidence-2.json
aos maintain release advance --to staging/edge
```

`sign prepare` writes `aos.release.threshold-signing-request/v1` under
`finalized/signing/` (manifest) or `publish/<slug>/signing/` (TUF round 1
targets/delegated, round 2 snapshot after round 1 reaches threshold, and
`timestamp/`). `sign contribute` prompts `[y/N]` unless `--yes` and
self-verifies; `sign collect` rejects foreign, tampered, unauthorized, or
duplicate shares and installs no-clobber.

### Lifecycle recovery and templates

- `abort --reason TEXT [--yes]`: writes `abort/abort-reason.json` and appends
  terminal `failed` to `abort/release-journal.jsonl`.
- `discard --to <dest> [--stage-revision N] [--yes]`: marks an unreleased
  `--stop-after-upload` candidate `discarded` under lock.
- `retire --target <image|registry|qualification|timestamp> [--to <dest>] [--phase <p>] [--yes]`:
  renames a stale/failed attempt to `<name>.retired-<n>` (refuses finalized
  build/image/registry outputs, completed qualification, or published timestamps).
- `template images --registry R` / `template override ...`: emit starter JSON.

### Plan an emergency override

Relaxes only `production/stable` soak (`>= 1` day) and rings (ending at 256)
via threshold `release-evidence` signatures over `aos.release.profile-override/v1`
([profile overrides](qualification.md#profile-overrides)):

1. Generate with `template override` and sign with `aos-release-signer sign-evidence`
   into `approvals/`.
2. Pass `--override approvals/` to `new`, or run `advance --to production/stable
   --override approvals/` before building (saves old plan as
   `plan.superseded-<n>.json`; rejected after build starts).

### Record fitness attestations

```sh
aos maintain release fitness run authority-recovery --report /srv/aos-release/restricted/authority-recovery-2026-09-14.json
aos maintain release fitness status
```

`fitness run` reads strict `aos.release.fitness-report/v1` JSON from `--report`
or stdin ([fitness attestations](qualification.md#fitness-attestations)), binds
live values from maintainer config, signs `aos.release.fitness-attestation/v1`
with `[reviewer]` (or single `release-evidence` key), and writes
`<fitness_root>/<kind>/<performed_at>.json` no-clobber. Neither command
requires an existing plan.

### Work directory layout

`<work_root>/<release_id>/` (write-once except atomic `release.toml` and
`journal.jsonl`; `<slug>` replaces `/` with `-`):

```text
release.toml                      index (registry, version, config digest, latest_journal)
request.json / plan.json          derived request and frozen plan (+ plan.superseded-<n>.json)
contract.json                     exported qualification contract
contributor-authorization.json    bound public contributor-authorization summary
inputs/                           source-registry/, container/, advisory-disposition.json
bootstrap/<role>/                 first-release signed-intents/ and bootstrap-evidence.json
build/                            build report, SBOM, build journal
images/<platform>/<variant>/      finalize-image work and finalized/ output
registry/                         prepared/, transaction.json, transaction-accepted.json, result.json
cache/                            signed static cache
assembled/                        closed unsigned payload and manifest payload
finalized/                        signing/, bundle/, release-journal.jsonl
verification.json                 offline verification record
publish/<slug>/                   release-record.json, signing/, tuf/, timestamp/ (+ .retired-<n>/),
                                  uploaded/ (stage.json, staged-upload.json), published/ (receipt.json)
qualification/<slug>/<phase>/     prepared/, review-<key_id>.json, signed/ (+ .retired-<n>/)
channels/<slug>/                  ring-<n>/, completion-<key_id>.json, complete/
abort/                            abort-reason.json, release-journal.jsonl
journal.jsonl                     symlink to latest journal
```

Only the first destination on a surface writes `tuf/` and `timestamp/`; expired
unpublished attempts rotate to `timestamp.retired-<n>/`.

## Stop after upload and publish the reviewed destination

Upload immutable artifacts without changing public visibility:

```sh
aos maintain release advance --to staging/edge --stop-after-upload --work "$WORK" --config "$CONFIG"
aos maintain release status --work "$WORK" --config "$CONFIG"
aos maintain release publish --to staging/edge --stage-revision 1 --work "$WORK" --config "$CONFIG"
```

While `publish/<slug>/uploaded/` holds an active candidate, `advance` stops
with `Waiting:` until `publish --stage-revision N` or `discard`. Identical
resumes keep the revision; inventory-changing recompositions require repeating
`advance --stop-after-upload --stage-revision N`. See
[registry release stages](../engineering/registry/release-stages.md).
