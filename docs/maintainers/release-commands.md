# Release commands

Reference for the `aos maintain release` workflow commands and their work directory.
Follow the [release checklist](release-checklist.md) for operator sequence and
[release step commands](release-step-commands.md) for underlying fail-closed
operations. Part of the [canonical release coordinator](canonical-releases.md)
reference.

## Workflow commands

Run `aos maintain release <subcommand> --help` for full flag syntax. Every
command accepts `--config PATH`
([maintainer configuration](release-maintainer-machine.md#maintainer-configuration))
and supports global `aos --json` where structured output applies. Destinations
use `<surface role>/<channel>` (e.g. `staging/edge`, `production/candidate`,
`production/stable`). Without `--work`, commands select the sole active
release under `work_root` (failing closed if multiple are active; read-only
`status`, `explain`, and `review --dry-run` fall back to the newest completed
release).

| Command | Purpose |
| --- | --- |
| `new --registry R --version V --images PATH` | Derive request, verify live base/identities, and freeze `plan.json` |
| `advance --to <dest> [--ring N]` | Drive automated steps until complete or a `Waiting:` human decision |
| `publish --to <dest> [--stage-revision N]` | Publish a reviewed `--stop-after-upload` candidate |
| `list` / `status` / `explain --to <dest>` | Read-only inspection of releases, journal state, and blocking gates |
| `review [--to <dest>] [--phase <p>]` | Inspect (`--dry-run`), approve, or reject (`--reject --reason`) pending decisions |
| `sign status\|prepare\|contribute\|collect` | Asynchronous multi-party threshold signing workflow |
| `abort` / `discard` / `retire` | Terminal close, discard staged upload, or move stale attempt aside |
| `template images\|override` | Emit valid starter `--images` or canonical profile override JSON |
| `fitness run <kind>` / `fitness status` | Record or inspect signed environment fitness attestations |

### Start a release

```sh
aos maintain release new --registry andyl/main --version 2026.10.0-rc.2 --images images.json
```

`--images PATH` supplies a strict JSON array of explicit Linux architecture
decisions per public system variant (`template images` generates a starter).
`new` derives `aos.release.plan-request/v1` from maintainer config, `--images`,
live staging registry state (Hub RPC or static root `HEAD`), live surface
identities, exported qualification contract, change scope against
`predecessor_bundle`, and tier/class destinations, then freezes `plan.json` in
`<work_root>/<release_id>` (default `release-<version>`).

- `--request-only` stops after writing `request.json` for review; rerun without
  it to freeze `plan.json`.
- Rerunning after a failed plan reuses the unfinished directory only if the
  derived request is byte-identical. Frozen plans are immutable: start a new
  release to change anything.

#### Plan a registry's first release

When no surface holds a publication yet, plan from the single-commit authoring
clone created by `apr create`:

```sh
aos maintain release new --registry andyl/experimental \
  --version 2026.9.0-dev.20260927.1 --images images.json \
  --first-release --source-registry ~/.local/share/apm/registries/andyl-experimental
```

`--first-release` and `--source-registry` require each other. `new` verifies
that staging holds no publication (opposite of normal mode), the clone is a
clean non-bare sha256 Git repo whose refs all point to one parentless root
commit, and `registry.toml` names the registry alias or bare name. It plans
that root commit at generation `0` with `"first_release": true`. Before
publishing, run
[Bootstrap the first registry base](release-step-commands.md#bootstrap-the-first-registry-base)
into `<work>/bootstrap/staging` and `<work>/bootstrap/production` and copy the
clean clone to `inputs/source-registry/`.

### Advance to a destination

```sh
aos maintain release advance --to staging/candidate
aos maintain release advance --to production/candidate
aos maintain release advance --to production/stable --ring 2
```

`advance` runs the remaining steps in order (`step build`, `finalize-image`,
`prepare-registry`/`finalize-registry`, `finalize-cache`, `assemble`/`finalize`/
`verify`, production `qualify-run --phase staging`, fitness check, surface
`record`/`tuf`/`timestamp refresh`/`compose-surface`/`publish`/`timestamp publish`,
ring `qualify-run --phase rollout` + `channel advance`, and for `soak`
destinations post-soak `qualify-run --phase complete` + `channel complete`).
Build/bundle steps run once per release; non-`soak` profiles (`build`, `smoke`,
`functional`) mark `complete` on their final ring automatically.

`advance` is idempotent (skipping journal-verified outputs and failing closed
on disagreement) and exits zero with `Waiting:` whenever human action is
needed:

- First-release `bootstrap/<role>/` evidence.
- Operator inputs: `inputs/source-registry/`, `inputs/container/` (when OCI
  applies), and `inputs/advisory-disposition.json`.
- `--accept-transaction` after `prepare-registry` when a profile requires
  transaction review.
- `review` approvals (qualification reports and `soak` completion).
- Multi-party `sign` shares when `signing_mode = "multiparty"` or pending
  requests exist in `finalized/signing/` or `publish/<slug>/signing/`.
- Fresh `fitness run` attestations and ring/soak observation windows.

`--ring N` stops after 1-indexed ring `N`. On failure, follow
[if a step fails or is interrupted](release-checklist.md#if-a-step-fails-or-is-interrupted).

### Inspect progress and review decisions

- `list` summarizes every release under `work_root`.
- `status` reconciles the journal offline (`State:`, per-destination state, and
  `Next:` / `Waiting:` / `Complete:`).
- `explain --to <dest>` prints the active profile/overrides, expanded change
  scope and case results, review counts, fitness binding status, and the first
  unmet blocker.
- `review [--to <dest>] [--phase <staging|rollout-N|complete>] [--dry-run] [--yes]`
  signs pending `aos.release.qualification-review/v1` receipts (written to
  `qualification/<slug>/<phase>/review-<key_id>.json`) or `soak` completion
  approvals (`channels/<slug>/completion-<key_id>.json`) using the `[reviewer]`
  key. Prompts `[y/N]` unless `--yes` (fails closed on non-TTY without `--yes`).
  `--reject --reason TEXT` signs `accepted: false` for report reviews so
  `advance` retires and recollects them; completion decisions refuse `--reject`
  (withhold approval instead). Run as the independent reviewer, not the
  operator who collected the report.

### Asynchronous multi-party threshold signing

Set `signing_mode = "multiparty"` (default `"local"`) or invoke `sign prepare`
directly when threshold keys live on separate machines or HSMs:

```sh
# Coordinator: prepare requests and check share status
aos maintain release sign prepare
aos maintain release sign status

# Each co-signer: verify request and produce share-<key_id>.json
aos maintain release sign contribute --request signing-request.json --output share-evidence-1.json

# Coordinator: verify/install shares and continue advance
aos maintain release sign collect --share share-evidence-1.json --share share-evidence-2.json
aos maintain release advance --to staging/edge
```

`sign prepare` writes canonical `aos.release.threshold-signing-request/v1`
files under `finalized/signing/` (manifest) or `publish/<slug>/signing/` (TUF
round 1 targets/delegated, round 2 snapshot once round 1 reaches threshold, and
`timestamp/`). `sign contribute` prompts `[y/N]` unless `--yes` and verifies
its own signature; `sign collect` rejects foreign, tampered, unauthorized, or
duplicate shares and installs verified shares no-clobber.

### Lifecycle recovery and templates

- `abort --reason TEXT [--yes]` — records `abort/abort-reason.json` and
  appends terminal `failed` to `abort/release-journal.jsonl` (refuses
  already-complete/failed releases).
- `discard --to <dest> [--stage-revision N] [--yes]` — marks an unreleased
  `--stop-after-upload` candidate `discarded` under lock.
- `retire --target <image|registry|qualification|timestamp> [--to <dest>] [--phase <p>] [--yes]` —
  atomically renames a stale/failed directory to `<name>.retired-<n>` (refuses
  finalized build/image/registry outputs, completed qualification, or published
  timestamps).
- `template images --registry R` / `template override ...` — emit canonical
  starter JSON for `new` and `aos-release-signer sign-evidence`.

### Plan an emergency override

An emergency override relaxes only `production/stable` soak (`>= 1` day) and
rings (ending at 256) via threshold `release-evidence` signatures over an
`aos.release.profile-override/v1` naming the incident
([profile overrides](qualification.md#profile-overrides)):

1. Generate the override payload (`template override`) and sign with threshold
   keys (`aos-release-signer sign-evidence`) into `approvals/`.
2. Pass `--override approvals/` to `new`, or run
   `aos maintain release advance --to production/stable --override approvals/`
   immediately before anything is built (re-freezes `plan.json` and saves the
   old plan as `plan.superseded-<n>.json`; rejected once built).

### Record fitness attestations

```sh
aos maintain release fitness run authority-recovery --report /srv/aos-release/restricted/authority-recovery-2026-09-14.json
aos maintain release fitness status
```

`fitness run` reads strict `aos.release.fitness-report/v1` JSON from `--report`
or stdin (exact checks for one [fitness kind](qualification.md#fitness-attestations)),
binds live values from maintainer config (`surface`/`hub-schema`,
`signer-roster`, `tooling`, `alert-config`), signs
`aos.release.fitness-attestation/v1` with `[reviewer]` (or single
`release-evidence` key), and writes `<fitness_root>/<kind>/<performed_at>.json`
no-clobber. Neither `fitness run` nor `fitness status` requires an existing
plan (resolving contract from newest plan, `contract.json`, or repo checkout).

### Work directory layout

`<work_root>/<release_id>/` (all files write-once except atomically replaced
`release.toml` and `journal.jsonl` symlink; `<slug>` replaces `/` with `-`):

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

Only the first destination published on a surface writes `tuf/` and `timestamp/`.
Expired unpublished timestamp attempts are moved aside as `timestamp.retired-<n>/`.

## Stop after upload and publish the reviewed destination

To upload immutable artifacts for review without changing public visibility:

```sh
aos maintain release advance --to staging/edge --stop-after-upload --work "$WORK" --config "$CONFIG"
aos maintain release status --work "$WORK" --config "$CONFIG"
aos maintain release publish --to staging/edge --stage-revision 1 --work "$WORK" --config "$CONFIG"
```

While `publish/<slug>/uploaded/` holds an active candidate, plain `advance`
stops with `Waiting:` until you run `publish --stage-revision N` or `discard`.
Identical resumes keep the revision; recompositions that change inventory (such
as timestamp renewal) require repeating `advance --stop-after-upload
--stage-revision N` with the observed revision. See
[registry release stages](../engineering/registry/release-stages.md).
