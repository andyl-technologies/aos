# Qualification results and approvals

How the [release qualification](qualification.md) contract expands into cases,
digests, journal transitions, reviews, and public release records.

## Requirements, cases, and scoped gate digests

The qualification catalog evaluates through `lib.evalModules` over
`qualification/modules/` (`profiles.nix`, `destinations.nix`, `fitness.nix`,
etc.; `_`-prefixed files excluded).

| Requirement | Phase | Scope | Selected by |
| --- | --- | --- | --- |
| `build-integrity` | build | release | every profile |
| `staging-delivery`, `package-function`, 5 native ability reqs | staging | release / packages | `smoke`, `functional`, `soak` |
| `image-installation`, `image-lifecycle`, `image-update-recovery`, `container-lifecycle` | staging | image / container targets | functional claims |
| `rollout-health` | rollout | release | `functional`, `soak` |
| `rollout-observation`, `image-observation`, `container-observation` | complete | release / targets | `soak` / qualified claims |

The coordinator expands selected requirements into exact
`aos.release.qualification-case/v2` cases binding the plan, artifact byte
digests/sizes, and (for update cases) the frozen predecessor. Failed attempts
are always retained.

- **Age limits (`aos_release_format::qualification::limits`):** rollout
  observations/approvals expire after **10 minutes**; all other observations
  expire after **30 days**; A3 cases also require duration `>=` active soak.
- **Target inventories & capabilities:** every target observation binds a
  reviewed assessment to its canonical environment-profile digest. A2/A3 add a
  typed `aos.release.environment-inventory/v1` (verified for topology, CPU,
  runtime, boot, security, and device bindings). Finalized images carry
  `aos.image.metadata/v2` + `aos.image.capabilities/v1` (kernel config,
  `modules.builtin`, signed modules, and firmware across runtime, initrd, and
  recovery); the coordinator verifies capability digests against the manifest.
- **Coordinator-derived outcomes:** `aos.release.qualification-report/v1`
  records coordinator-computed claim outcomes (executors cannot self-assign
  assurance). Optional claims remain visible without blocking, but malformed or
  misbound optional results still fail closed. Build checks fail `step assemble`
  directly; rollout/completion records never mutate the finalized manifest.
- **Scoped gate digests (`aos.release.gate-policy/v1`):** requirement gates
  digest only the requirement; claim gates (`claim-<id>`) digest only the claim,
  target, and referenced requirements; each destination carries a
  `profile_digest` (`aos.release.qualification-profile/v1`). Editing an
  unrelated target never invalidates surviving gate results.

## Release journal

Each release maintains an append-only, hash-chained
`aos.release.journal-entry/v1` journal:

```text
planned -> built -> finalized -+-> published(staging/c)    -> rolling -> complete
                               +-> published(production/c) -> rolling -> complete
any non-terminal state -> failed
```

`planned`, `built`, and `finalized` are linear and global. Each destination
becomes `published` once `finalized` and its `after` prerequisites (staging for
production) are published; destinations may interleave independently. There is
no separate `qualified` state: signed staging, rollout, and completion
approvals attach by digest to `published`, `rolling`, and `complete` entries so
failure on one destination never invalidates another.

## Collect, review, and sign

`aos maintain release advance` orchestrates these steps automatically; inspect
cases beforehand with:

```sh
aos maintain release step qualification cases \
  --plan "$WORK/plan.json" --manifest "$WORK/finalized/bundle/release-manifest.json" \
  --to production/candidate --phase staging
```

1. **Collect (`--prepare-only`):** Run `step qualify-run --to <dest> --phase
   staging --prepare-only` (supplying `--predecessor-bundle` for staging image
   updates; see [run the native qualification matrix](release-step-commands.md#run-the-native-qualification-matrix)).
2. **Review:** Independent reviewer(s) inspect the prepared report and
   `reports/` directory, then sign `aos.release.qualification-review/v1` via
   `aos maintain release review` (Ed25519 over `RECEIPT_SIGNATURE_DOMAIN`,
   `aos.hub.release-evidence-signature/v1\0` + canonical JSON, using a planned
   `release-evidence` key outside the Nix store):

   ```json
   {
     "schema_version": "aos.release.qualification-review/v1",
     "plan_digest": "sha256:<canonical-plan-hash>",
     "report_digest": "sha256:<exact-prepared-report-hash>",
     "authority_id": "<planned-reviewer-key-id>",
     "accepted": true
   }
   ```

   `functional` and `soak` require 1 reviewer; `smoke` and `build` require 0.
   `"accepted": false` rejects the report and forces recollection.
3. **Sign:** Rerun `step qualify-run` with `--report-input` and each
   `--review-receipt` (omitting `--prepare-only`). Retain the entire signed
   directory and `.aos-qualification-attempt-*` directories (`step publish` and
   `step record` recheck full report bodies and reviews).
4. **Rollout & completion:** Rollout runs use `--phase rollout --ring N
   --prior-generation G` against the destination's `--publication-receipt` and
   current journal (10-minute freshness window; recollected per ring).
   Completion runs use `--phase complete` after full soak (multi-day campaigns
   import retained observations).

## Execution boundaries, reuse, and release records

- **Per-cell & execution-image rules:** Every published package/platform cell
  runs natively on its target architecture (only `smoke` narrows via
  [change scoping](qualification.md#change-scoping)). Recovery and K3s cases
  bind `qualification.packageExecutionImageVariant` (default `aos-experimental`;
  validated at plan time). Package executors run natively inside each platform
  environment; image tests boot the exact unmodified published image via
  supported provisioning and serial/SSH (never rebuilding to inject agents).
- **Policy check:** `nix-build -A checks.qualification.policy --no-out-link`
  keeps Rust schema fixtures synchronized with `qualification/default.nix`.
- **Reuse:** Observations may be reused only while subjects, scoped gate digest,
  executor, and environment remain unchanged within the age limit. Firmware,
  kernel, bootloader, initrd, storage, updater, harness, or predecessor changes
  invalidate dependent observations; live surface health is always fresh.
- **Public release record:** After staging approval for a production
  destination, `step record` derives `aos.release-record/v1` (outcome, policy,
  authority, `qualified_at`, per-claim required/achieved assurance, train
  support statement, provenance digests, and signed qualification envelope) and
  serves it beside the manifest via TUF
  ([compose the public release record](release-step-commands.md#compose-the-public-release-record)).
  Later invalidation is recorded in a subsequent release, never by mutating an
  existing record.
