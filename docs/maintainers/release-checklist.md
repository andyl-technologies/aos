# Release checklist

Operator checklist for publishing a canonical AOS release to any registry. Each
destination's [profile](qualification.md#profiles) (`build`, `smoke`,
`functional`, `soak`) governs its required tests, reviews, rollout rings, and
fitness attestations (inspect exact frozen values with `aos maintain release
explain --to <destination>`). To publish only to staging without qualifying
production, pass `--to staging/<channel>` and stop before section 4.

**Six-stage engine:** `aos maintain release run` executes the canonical release
pipeline end-to-end across six durable stages:

```text
plan -> build -> sign -> publish -> verify -> promote
```

Each release work directory (`<work_root>/<release_id>/`) stores its
authoritative stage transitions, resumable item checkpoints, rollout halts, and
emergency overrides in `<work>/state.sqlite` and exports one canonical
hash-chained `<work>/journal.jsonl`. Local staging uses atomic sibling `.tmp-*`
directories (`RENAME_NOREPLACE` + `fsync`), and resuming `aos maintain release
run` automatically cleans orphaned `.tmp-*` directories and skips settled
checkpoints without re-signing or re-uploading already-settled artifacts.

**Checklist rules:** keep a copy outside the source checkout with the release's
operator records, enable `set -o noclobber` in the shell, record operator name,
UTC time, and evidence path beside each checked item, and never advance past an
unchecked required item. `aos maintain release run` (and `advance`) executes
automated steps and stops with `Waiting:` at every human decision; inspect state
offline with `aos maintain release status`.

**Qualification readiness:** install the exact `release-tooling` platform
closures ([executor setup](qualification-executors.md#native-executors)) before
treating environments as ready. Report-backed scenarios require real campaign
or operator evidence (never synthetic fleet reports). `andyl/main` remains
closed until its [launch requirements](registry-main.md) are satisfied.

## 1. Prepare the release

- [ ] **Record release metadata and validate canonical version grammar.**
  Record version, registry, destinations, source commit, operator, and reviewer.
  All release surfaces share one strict grammar (`aos-core/src/version.rs`) with
  no leading `v`, no zero-padded numeric components (`2026.1.0`, never
  `2026.01.0`), and no SemVer `+build` metadata:
  - `ReleaseVersion`: `YYYY.M.P-dev.<YYYYMMDD>.<N>` (`edge`, either registry),
    `YYYY.M.P-rc.<N>` (`andyl/main` `candidate`), or `YYYY.M.P` (`andyl/main`
    `candidate` then `stable`).
  - `ReleaseId`: `release-<version>` (derived automatically; never `aos-*` or a
    bare version).
  - `ReleaseSourceTag`: `release/<version>`.
  - `OciReleaseTag`: `<version>`.
- [ ] **Verify maintainer configuration and shell.** Confirm
  [maintainer config](release-maintainer-machine.md#maintainer-configuration)
  targets this single registry, `work_root`/`fitness_root` are private outside
  the checkout, `[signer.roles.<role>]` (including `container` for planned OCI
  containers) matches the approved roster, `[git]` names the organization
  identity, and the shell uses the installed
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
  and trust-root epoch (or verified empty destinations for `--first-release`;
  main requires recorded go-live approval).
- [ ] **Check environment fitness.** Run `aos maintain release fitness status`.
  Confirm every fitness kind required by production destinations is fresh and
  binding-matched (none required for `andyl/experimental`). Perform any missing
  [fitness exercise](#fitness-exercises) on its own procedure first.

## 2. Stage 1 — Plan

- [ ] **Record support matrix and acceptance criteria.** Using the
  [target support matrix](qualification-acceptance.md#target-support-matrix),
  assign all four mandatory reference targets at required assurance (`A2` for
  `smoke`/`functional`, `A3` for `soak`) plus any extra physical/cloud/device
  claims, keeping broad compatibility assessments separate from directly tested
  configurations.
- [ ] **Confirm predecessor or first-release bootstrap.**
  - **Ordinary releases:** Confirm `predecessor_bundle` in maintainer config
    verifies offline with independent keys and names this registry. Planning
    evaluates per-platform Nix inventories in parallel (deterministic canonical
    ordering) and binds `qualification_predecessor` so incremental reuse and
    change-scoped qualification apply.
  - **Generation-0 first release:** Pass `--first-release --source-registry
    <clone>` pointing at the clean single-commit authoring clone from `apr
    create`. Planning sets `"first_release": true` at generation `0` and
    authorizes omitting `qualification_predecessor` cleanly.
- [ ] **Prepare profile override (if needed).** Mark inapplicable unless an
  incident requires relaxing `production/stable` soak (`>= 1` day) or rings
  (ending at 256). Otherwise obtain threshold `release-evidence` signatures
  over `aos.release.profile-override/v1`
  ([profile overrides](qualification.md#profile-overrides)) naming the incident
  and pass `--override DIR`; no other gate is waived.
- [ ] **Confirm downstream toolchain coverage.** Run
  `nix-build -A checks.downstream.toolchain-release --no-out-link` from the
  clean checkout and confirm exit zero
  ([downstream toolchains](release-step-commands.md#publish-the-downstream-toolchain-closures)).
- [ ] **Freeze the plan (or start `run`).** Linux images are auto-derived from
  Nix (`systems.<variant>.config.system.build.unsignedImageAssembly`,
  respecting `qualification/deferred-platforms.nix`); omit `--images` unless an
  explicit custom override is required. Start the pipeline with:

  ```sh
  aos maintain release run --version <V> --to staging/<channel>
  ```

  (Add `--first-release --source-registry <clone>` for generation `0`,
  `--override DIR` for a signed profile override, or `--no-delta-reuse` to
  force full `--check`, `.narinfo` signing, and image finalization without
  predecessor reuse. You may also freeze the plan alone first with
  `aos maintain release new --registry <R> --version <V>`.) Verify the printed
  summary, save the plan digest, and move this checklist into the release work
  directory. Never edit a frozen plan.
- [ ] **Bootstrap first registry base (if `--first-release`).** Otherwise mark
  inapplicable. Run
  [step bootstrap](release-step-commands.md#bootstrap-the-first-registry-base)
  for staging (`<work>/bootstrap/staging`) then production
  (`<work>/bootstrap/production`) with separate threshold-signed intents; verify
  read-back and matching base commits.

## 3. Stages 2–5 (Staging) — Build, sign, verify, and publish to staging

Drive staging with `aos maintain release run --to staging/edge` (edge) or
`--to staging/candidate` (main candidate/final; repeat `--to staging/stable`
for final). Provide the clean authoring clone at `<work>/inputs/source-registry/`
and `--accept-transaction` when prompted.

- [ ] **Build and repeat-check frozen outputs (Stage 2: `build`).** Let `run`
  execute [step build](release-step-commands.md#build-the-frozen-package-matrix)
  and run `nix-build -A checks.qualification.all --no-out-link`. On
  production-tier plans with a verified `qualification_predecessor` (and without
  `--no-delta-reuse`), unchanged derivations reuse predecessor-attested
  `--check` proofs while changed derivations run live Nix `--check`. Confirm
  both exit zero, `State: built`, and `reproducibility: "reproduced"` on
  production-tier plans.
- [ ] **Finalize Linux images, OCI containers, registry, cache, and advisories
  (Stage 3: `sign`).** Confirm `run` completes:
  - **Linux images:** Concurrent per-target `finalize-image` writes
    `images/<platform>/<variant>/finalized/` with disk byte-equivalence
    verified; unchanged verified predecessor image assemblies reuse finalized
    outputs automatically unless `--no-delta-reuse` is set or signing keys
    rotated.
  - **First-class OCI containers:** Planned `ContainerPlan` targets are signed
    automatically over `sign-exchange-v1` under `SignerRole::Container`
    (`SigningContext::Container`, SSHSIG namespace
    `aos-container-signature-dsse-v1`) and installed atomically at
    `containers/<repo>/<image>/finalized/` (standalone `aos container publish`
    remains available for ad-hoc container publishing outside canonical
    releases).
  - **Isolated registry transaction:** Place the clean authoring clone at
    `<work>/inputs/source-registry/`. For `andyl/main`, inspect
    `registry/transaction.json` and `registry/prepared/` together, then resume
    with `--accept-transaction`
    ([prepare and finalize registry](release-step-commands.md#prepare-and-finalize-the-isolated-registry)).
  - **Static Nix cache:** `finalize-cache` reuses active-key-verified
    predecessor `.narinfo` signatures for unchanged store paths (unless
    `--no-delta-reuse` is set) and signs all new/changed paths under the
    `cache` role.
  - **Automatic advisory disposition:** `run` evaluates repository advisory
    policy (`security/advisories/`) against the frozen plan and built SBOM and
    writes `<work>/inputs/advisory-disposition.json` automatically, failing
    closed on any blocking unresolved production advisory.
  - **Closed bundle:** `assemble` and `finalize` threshold-sign the manifest
    and confirm `State: finalized`.
- [ ] **Verify bundle offline (Stage 5: `verify`).** `run` verifies
  `finalized/bundle/` and `<work>/journal.jsonl` offline against pinned public
  keys; confirm `verification.json` exists and optionally re-run
  [step verify](release-step-commands.md#verify-a-captured-bundle-offline) on
  an independent machine.
- [ ] **Confirm staging publication and index convergence (Stage 4: `publish`).**
  Confirm staging-only credentials were used. Incremental Hub releases use
  server-side `BeginDeltaRegistryPublication` (cloning unchanged verified
  objects from `parent_publication_id` in SQL with exact canonical
  `expected_inventory_digest` parity verification), and post-publish indexing
  converges deterministically via `registry_index_jobs` (bounded inline
  indexing for small deltas, polled via `GetRegistryIndexStatus`). Confirm
  `publish/staging-<channel>/published/receipt.json` exists and
  `aos maintain release status` reports staging `complete` (repeat for
  `staging/stable` when planned).
- [ ] **Verify downstream toolchains from staging.** Run
  [`toolchain-cache-check --realise`](release-step-commands.md#publish-the-downstream-toolchain-closures)
  into a fresh `--store` against only the staging cache and key; confirm exit
  zero for both Linux platforms.

## 4. Stages 4–6 (Production) — Publish, qualify, and promote to production

Switch to production-only credentials before production publication. Complete
the subsection(s) matching the frozen plan. During channel promotion
(`AdvanceReleaseChannel`), Hub atomically updates the channel frontier,
rollout partitions, and verified OCI release tags (`:<version>`, `:<channel>`,
and `:latest` on `stable`) inside one checked database transaction.

### 4a. `production/edge` (`smoke`, `andyl/main` or `andyl/experimental`)

- [ ] **Confirm change scope.** Run `aos maintain release explain --to production/edge`
  and verify predecessor (or `--first-release` full scope) and affected targets
  match source changes.
- [ ] **Run staging qualification, publish, and promote.** Run
  `aos maintain release run --to production/edge`
  ([qualify-run](release-step-commands.md#run-the-native-qualification-matrix))
  and confirm every scoped case passed with retained logs.
- [ ] **Test physical-hardware claims (if any).** Otherwise mark inapplicable.
  Run claimed functions on exact published candidate and retain hardware,
  firmware, driver, storage, and TPM inventory.
- [ ] **Verify receipts and clean clients.** Confirm `run` writes
  `publish/production-edge/published/receipt.json` and
  `channels/production-edge/ring-1/channel-receipt.json`, `status` reports
  `production/edge` `complete`, OCI tags `:<version>` and `:edge` resolve to
  the verified index digest, and clean-client checks in the
  [experimental runbook](registry-experimental.md#publish-the-first-or-a-later-edge-release)
  pass.

### 4b. `andyl/main`: `production/candidate` (`functional`)

- [ ] **Assign all cases & test hardware claims.** Run
  `aos maintain release explain --to production/candidate`; verify every
  mandatory configuration and additional claim has an assigned executor/owner,
  and run any physical-hardware claims as in 4a.
- [ ] **Collect and review staging report.** Run
  `aos maintain release run --to production/candidate`, inspect logs and
  committed-data checks across all cases, update achieved assurance, and have
  an independent reviewer sign the exact report via `aos maintain release review`
  ([collect, review, and sign](qualification-results.md#collect-review-and-sign)).
- [ ] **Confirm fitness and publish.** Verify fitness in `explain`, rerun
  `run --to production/candidate`, confirm `production/candidate` is
  `published` with its public release record and converged index.
- [ ] **Approve rollout health and promote.** Review the rollout-phase report
  with `aos maintain release review` within 10 minutes of collection; confirm
  clean clients consume intended artifacts, OCI tags `:<version>` and
  `:candidate` promoted atomically, and `production/candidate` reports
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
  `aos maintain release run --to production/stable`, review staging report
  with `review`, confirm fitness including `key-rotation`, and rerun `run`
  until `production/stable` is `published`.
- [ ] **Start workload observation.** Launch the configured workload monitor on
  exact production artifacts recording real operations, failures, reboots,
  resource growth, and data integrity (a bare timer is not evidence).
- [ ] **Advance and verify each ring (repeat per ring `N`).** Run
  `aos maintain release run --to production/stable --ring N`, review the
  fresh rollout report within 10 minutes
  ([channel advance](release-step-commands.md#advance-a-planned-channel-ring)),
  confirm `channels/production-stable/ring-N/channel-receipt.json`, and verify
  reached clients before widening.
- [ ] **Complete soak and collect completion approvals.** After full soak
  duration with real operation counts, review the complete-phase report with
  `review`, then collect threshold `release-evidence` completion approvals
  (`channels/production-stable/completion-<key_id>.json`; withhold rather than
  `--reject` to block) so `run` executes
  [channel complete](release-step-commands.md#complete-a-rollout), OCI tags
  `:<version>`, `:stable`, and `:latest` reflect the release, and `status`
  reports `production/stable` `complete`.

## 5. Close the release

- [ ] **Verify retention and ongoing owners.** Confirm retained artifacts
  (including `<work>/state.sqlite` and `<work>/journal.jsonl`), backups,
  renewal timer schedule (next run precedes TUF timestamp expiry), named
  monitoring/recovery owners, and known limitations.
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
- [ ] **`alert-delivery` (automated):** test alert delivered and acknowledged
  on-call with no secret material leaked.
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

`aos maintain release run` is idempotent and resumable: on rerun it
automatically cleans orphaned `.tmp-*` staging directories, reloads settled
checkpoints from `<work>/state.sqlite`, and skips verified completed steps
without re-signing or re-uploading already-settled artifacts. Use built-in
operational recovery commands instead of manual edits or evidence deletion:

- `aos maintain release halt --to <destination> --reason "<reason>"` —
  writes `channels/<slug>/halt-<n>.json`, records an active destination halt in
  `<work>/state.sqlite`, and appends a hash-chained `rollout-halt` audit entry
  to `<work>/journal.jsonl`, immediately stopping further ring expansion.
- `aos maintain release revert --bad <release-id> --to-commit <sha>` —
  prepares (and, unless `--prepare-only`, freezes the plan for) a strictly
  higher fix-forward patch release from a known-good commit, preserving
  monotonic TUF anti-rollback and channel floors while reusing unchanged
  predecessor artifacts.
- `aos maintain release override-emergency --to <destination> --reason "<incident>" --justification "<text>"`
  (or `aos maintain release run --to <destination> --emergency-override --emergency-reason "<incident>" --emergency-justification "<text>"`) —
  records an audited emergency override (`overrides/emergency-<slug>-<n>.json`)
  in `<work>/state.sqlite` and `<work>/journal.jsonl` without weakening
  cryptographic signature verification, signer thresholds, or TUF anti-rollback
  floors.
- `aos maintain release discard --to <destination>` — cancels an unreleased
  `--stop-after-upload` candidate.
- `aos maintain release abort --reason "<reason>"` — permanently closes an
  active release before starting a replacement.

Changed source, artifacts, or policy require a new release; after public
discovery changes, fix forward with a reviewed corrective release (`revert`).
One destination's failure does not undo another destination's admission, and an
experimental root reset is never an automatic response to a failed release.
