# Release checklist

Operator checklist for publishing an AOS release to any registry. Each
destination's [profile](qualification.md#profiles) (`build`, `smoke`,
`functional`, `soak`) governs its required tests, reviews, rollout rings, and
fitness attestations (inspect exact frozen values with `aos maintain release
explain`). To publish only to staging without qualifying production, complete
sections 1–3 and stop before section 4.

**Checklist rules:** keep a copy outside the source checkout with the release's
operator records, enable `set -o noclobber` in the shell, record operator name,
UTC time, and evidence path beside each checked item, and never advance past an
unchecked required item. `aos maintain release advance` executes automated
steps and stops with `Waiting:` at every human decision; verify states with
`aos maintain release status`.

**Qualification readiness:** install the exact `release-tooling` platform
closures ([executor setup](qualification-executors.md#native-executors)) before
treating environments as ready. Report-backed scenarios require real campaign
or operator evidence (never synthetic fleet reports). `andyl/main` remains
closed until its [launch requirements](registry-main.md) are satisfied.

## 1. Prepare the release

- [ ] **Record release metadata.** Record version, registry, destinations,
  source commit, operator, and reviewer. Match version class to channel:
  `-dev.YYYYMMDD.N` (`edge`, either registry), `-rc.N` (`andyl/main`
  candidate), or `YYYY.M.P` (`andyl/main` candidate + stable).
- [ ] **Verify maintainer configuration and shell.** Confirm
  [maintainer config](release-maintainer-machine.md#maintainer-configuration)
  targets this single registry, `work_root`/`fitness_root` are private outside
  the checkout, `[signer.roles.<role>]` matches the approved roster, `[git]`
  names the organization identity, and the shell uses the installed
  [release tooling closure](release-maintainer-machine.md#release-tooling-environment).
- [ ] **Verify source and contributor authorization.** From the clean protected
  branch head (`git status --porcelain` empty; hotfixes follow the
  [hotfix rule](release-step-commands.md#generate-the-plan)), verify
  [contributor authorization](contributor-licensing.md) and confirm
  `contributor_authorization` points at its public summary.
- [ ] **Confirm executors.** Every required platform executor exists under the
  installed closure's `libexec/aos-release/executors/<platform>/` with a
  matching `identity` file (no generic runner or fixture stub).
- [ ] **Verify registry and both surfaces.** Follow
  [experimental](registry-experimental.md#preconditions) or
  [main](registry-main.md#inspect-live-state) live-state checks. Confirm
  `[surfaces.staging]` and `[surfaces.production]` identities match the live
  Hub deployment ID or static `.aos-surface`, and record base commit/generation
  and trust-root epoch (or verified empty destinations for first-time
  bootstrap; main requires recorded go-live approval).
- [ ] **Check environment fitness.** Run `aos maintain release fitness status`.
  Confirm every fitness kind required by production destinations is fresh and
  binding-matched (none required for `andyl/experimental`). Perform any missing
  [fitness exercise](#fitness-exercises) on its own procedure first.

## 2. Freeze what will be released

- [ ] **Record support matrix and acceptance criteria.** Using the
  [target support matrix](qualification-acceptance.md#target-support-matrix),
  assign all four mandatory reference targets at required assurance (`A2` for
  `smoke`/`functional`, `A3` for `soak`) plus any extra physical/cloud/device
  claims, keeping broad compatibility assessments separate from directly tested
  configurations.
- [ ] **Verify predecessor bundle.** Confirm `predecessor_bundle` verifies
  offline with independent keys and names this registry. For a registry's first
  public release, first create a retained
  [qualification snapshot](release-step-commands.md#create-a-first-qualification-predecessor).
- [ ] **Prepare emergency override (if needed).** Mark inapplicable unless an
  incident requires relaxing `production/stable` soak (`>= 1` day) or rings
  (ending at 256). Otherwise obtain threshold `release-evidence` signatures
  over the [profile override](qualification.md#profile-overrides) naming the
  incident; no other check is waived.
- [ ] **Confirm downstream toolchain coverage.** Run
  `nix-build -A checks.downstream.toolchain-release --no-out-link` from the
  clean checkout and confirm exit zero
  ([downstream toolchains](release-step-commands.md#publish-the-downstream-toolchain-closures)).
- [ ] **Freeze the plan.** Write reviewed Linux image decisions (`images.json`)
  and run `aos maintain release new --registry <R> --version <V> --images images.json`
  (adding `--first-release --source-registry <clone>` for a
  [first release](release-commands.md#plan-a-registrys-first-release), or
  `--override DIR` for an
  [emergency override](release-commands.md#plan-an-emergency-override)). Verify
  the printed summary, save the plan digest, and move this checklist into the
  release work directory. Never edit a frozen plan.
- [ ] **Bootstrap first registry base (if `--first-release`).** Otherwise mark
  inapplicable. Run
  [step bootstrap](release-step-commands.md#bootstrap-the-first-registry-base)
  for staging (`<work>/bootstrap/staging`) then production
  (`<work>/bootstrap/production`) with separate signed intents; verify read-back
  and matching base commits.

## 3. Publish to staging

Drive staging with `aos maintain release advance --to staging/edge` (edge) or
`--to staging/candidate` (main candidate/final; repeat `--to staging/stable`
for final). Supply `inputs/container/`, `inputs/source-registry/`,
`--accept-transaction` (when required), and `inputs/advisory-disposition.json`
as prompted ([release commands](release-commands.md)).

- [ ] **Build and repeat-build frozen outputs.** Let `advance` run
  [step build](release-step-commands.md#build-the-frozen-package-matrix) and
  run `nix-build -A checks.qualification.all --no-out-link`. Confirm both exit
  zero, `State: built`, and `reproducibility: "reproduced"` on production-tier
  plans.
- [ ] **Finalize Linux images and OCI bundle.** Confirm both Linux targets have
  `finalized/` outputs with disk byte-equivalence verified
  ([step finalize-image](release-step-commands.md#finalize-each-linux-image)),
  place externally signed multi-platform OCI bundle in `inputs/container/`, and
  place clean base authoring clone in `inputs/source-registry/`.
- [ ] **Review isolated registry transaction (`andyl/main`).** Mark
  inapplicable for `andyl/experimental`. Inspect `registry/transaction.json`
  and `registry/prepared/` together, then run
  `aos maintain release advance --to staging/candidate --accept-transaction`
  ([prepare and finalize registry](release-step-commands.md#prepare-and-finalize-the-isolated-registry)).
- [ ] **Review advisories and close bundle.** Write canonical
  `inputs/advisory-disposition.json`
  ([close and sign](release-step-commands.md#close-and-sign-the-bundle)),
  verify no release-blocking unresolved advisories, and confirm
  `State: finalized`.
- [ ] **Verify bundle offline.** Run
  [step verify](release-step-commands.md#verify-a-captured-bundle-offline) on
  `finalized/bundle/` and `finalized/release-journal.jsonl` using independent
  public keys; confirm exit zero and `finalized` state.
- [ ] **Confirm staging publication.** Confirm staging-only credentials were
  used, `publish/staging-<channel>/published/receipt.json` exists, and
  `aos maintain release status` reports staging `complete` (repeat for
  `staging/stable` when planned).
- [ ] **Verify downstream toolchains from staging.** Run
  [`toolchain-cache-check --realise`](release-step-commands.md#publish-the-downstream-toolchain-closures)
  into a fresh `--store` against only the staging cache and key; confirm exit
  zero for both Linux platforms.

## 4. Publish to production

Switch to production-only credentials before production publication. Complete
the subsection(s) matching the frozen plan.

### 4a. `production/edge` (`smoke`, `andyl/main` or `andyl/experimental`)

- [ ] **Confirm change scope.** Run `aos maintain release explain --to production/edge`
  and verify predecessor and affected targets match source changes.
- [ ] **Run staging qualification.** Run
  `aos maintain release advance --to production/edge`
  ([qualify-run](release-step-commands.md#run-the-native-qualification-matrix))
  and confirm every scoped case passed with retained logs.
- [ ] **Test physical-hardware claims (if any).** Otherwise mark inapplicable.
  Run claimed functions on exact published candidate and retain hardware,
  firmware, driver, storage, and TPM inventory.
- [ ] **Publish and verify clean clients.** Confirm `advance` writes
  `publish/production-edge/published/receipt.json` and
  `channels/production-edge/ring-1/channel-receipt.json`, `status` reports
  `production/edge` `complete`, OCI release tags are published, and clean-client
  checks in the
  [experimental runbook](registry-experimental.md#publish-the-first-or-a-later-edge-release)
  pass.

### 4b. `andyl/main`: `production/candidate` (`functional`)

- [ ] **Assign all cases & test hardware claims.** Run
  `aos maintain release explain --to production/candidate`; verify every
  mandatory configuration and additional claim has an assigned executor/owner,
  and run any physical-hardware claims as in 4a.
- [ ] **Collect and review staging report.** Run
  `aos maintain release advance --to production/candidate`, inspect logs and
  committed-data checks across all cases, update achieved assurance, and have
  an independent reviewer sign the exact report via `aos maintain release review`
  ([collect, review, and sign](qualification-results.md#collect-review-and-sign)).
- [ ] **Confirm fitness and publish.** Verify fitness in `explain`, rerun
  `advance`, confirm `production/candidate` is `published` with its public
  release record, and finish OCI release-tag publication.
- [ ] **Approve rollout health.** Review the rollout-phase report with
  `aos maintain release review` within 10 minutes of collection; confirm clean
  clients consume intended artifacts and `production/candidate` reports
  `complete`.

### 4c. `andyl/main`: `production/stable` (`soak`)

Publish the final version to `production/candidate` first, then promote the
same bundle to `production/stable`.

- [ ] **Confirm complete matrix & test A3 hardware claims.** Run
  `aos maintain release explain --to production/stable`; confirm zero blocked
  cells, all staging/rollout/complete cases assigned, and any A3
  power-interruption/storage-replacement tests executed on disposable data
  (never live production).
- [ ] **Collect, review, and publish.** Run
  `aos maintain release advance --to production/stable`, review staging report
  with `review`, confirm fitness including `key-rotation`, and rerun `advance`
  until `production/stable` is `published`.
- [ ] **Start workload observation.** Launch the configured workload monitor on
  exact production artifacts recording real operations, failures, reboots,
  resource growth, and data integrity (a bare timer is not evidence).
- [ ] **Advance and verify each ring (repeat per ring `N`).** Run
  `aos maintain release advance --to production/stable --ring N`, review the
  fresh rollout report within 10 minutes
  ([channel advance](release-step-commands.md#advance-a-planned-channel-ring)),
  confirm `channels/production-stable/ring-N/channel-receipt.json`, and verify
  reached clients before widening.
- [ ] **Complete soak and collect completion approvals.** After full soak
  duration with real operation counts, review the complete-phase report with
  `review`, then collect threshold `release-evidence` completion approvals
  (`channels/production-stable/completion-<key_id>.json`; withhold rather than
  `--reject` to block) so `advance` runs
  [channel complete](release-step-commands.md#complete-a-rollout) and `status`
  reports `production/stable` `complete`.

## 5. Close the release

- [ ] **Verify retention and ongoing owners.** Confirm retained artifacts,
  backups, renewal timer schedule (next run precedes TUF timestamp expiry),
  named monitoring/recovery owners, and known limitations.
- [ ] **Verify downstream toolchains from production.** Repeat
  `toolchain-cache-check --realise` against each published production surface
  cache and key for both Linux platforms; save output.
- [ ] **Confirm all destinations complete.** Run `aos maintain release status`,
  confirm every planned destination is `complete`, and archive the output with
  this checklist.

## Fitness exercises

Periodic environment recovery drills (not per-release steps; record in the
operations log). Each produces a signed
[fitness attestation](qualification.md#fitness-attestations) via
`aos maintain release fitness run <kind> --report <file>` (strict
`aos.release.fitness-report/v1`; keep reports in restricted storage). Required
for `andyl/main` production destinations.

| Kind | Runner | Cadence / Max age | Invalidated by |
| --- | --- | --- | --- |
| `storage-restore` | `aos-release-restore-check.timer` | weekly / 14 days | installed release tooling closure |
| `alert-delivery` | `aos-release-alert-check.timer` | weekly / 14 days | `[alert]` config |
| `authority-recovery` | operator | quarterly / 90 days | signer roster |
| `hub-restore` | operator | quarterly & pre-migration / 90 days | production surface ID or Hub schema |
| `key-rotation` | operator | quarterly / 90 days | signer roster or production surface ID |

- [ ] **`storage-restore` (automated):** `aos-release-backup.service` and
  `aos-release-restore-check.service` succeed after restoring the independent
  encrypted backup into a clean directory and verifying bundles offline.
- [ ] **`alert-delivery` (automated):** synthetic alert delivered and
  acknowledged on-call with no secret material leaked.
- [ ] **`authority-recovery` (quarterly, isolated):** restore encrypted
  authority backup, match public identities to roster, sign/verify a non-public
  test payload per role (never record private keys).
- [ ] **`hub-restore` (quarterly, isolated):** follow
  [capture a recovery point](aos-hub-backup-recovery.md#capture-a-planned-recovery-point)
  and [routine restore exercise](aos-hub-backup-recovery.md#routine-restore-exercise)
  with portable DB export/import (not in-place PITR), or restore static origin
  objects/generations; verify anonymous reads and reconcile counts.
- [ ] **`key-rotation` (quarterly, isolated):** follow
  [experimental rotation](registry-experimental.md#rotate-keys-without-resetting-trust)
  or [main key policy](registry-main.md#keys-rollback-recovery-and-removal);
  verify clean client accepts successor, rejects unauthorized replacement, and
  handles interrupted pre/post-commit publication cleanly.

## If a step fails or is interrupted

Stop further publications or channel changes. Preserve commands, logs, and work
directories, run `aos maintain release status`, and inspect live surfaces
before retrying any network operation (a local timeout does not prove the
remote write failed).

`advance` is idempotent and skips completed steps whose journal matches. Use
built-in recovery commands instead of manual edits or evidence deletion:

- `aos maintain release retire --target <image|registry|qualification|timestamp>` —
  atomically moves a failed/stale attempt aside as `<name>.retired-<n>`.
- `aos maintain release discard --to <destination>` — cancels an unreleased
  `--stop-after-upload` candidate.
- `aos maintain release abort --reason "<reason>"` — permanently closes an
  active release before starting a replacement.

Changed source, artifacts, or policy require a new release; after public
discovery changes, publish a reviewed corrective release. One destination's
failure does not undo another destination's admission, and an experimental root
reset is never an automatic response to a failed release.
