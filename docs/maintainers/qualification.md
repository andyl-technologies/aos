# Release qualification

AOS uses one versioned qualification contract
([`qualification/`](../../qualification/default.nix)) for every registry and
destination. Each **destination** selects a named **profile** defining gates,
claims, soak, review count, matrix completeness, environment fitness, and
rollout rings. Operators cannot waive individual gates; the only permitted
relaxation is a signed [profile override](#profile-overrides). Follow the
[release checklist](release-checklist.md) for sequence and
[canonical releases](canonical-releases.md) for commands.

## Pages

| Page | Contents |
| --- | --- |
| [Qualification support matrix and acceptance checks](qualification-acceptance.md) | Assurance levels, test axes, required coverage, per-target acceptance checks, and package roles |
| [Qualification results and approvals](qualification-results.md) | Requirements, scoped gate digests, release journal, collecting/reviewing/signing reports, reuse, and release records |
| [Qualification executors](qualification-executors.md) | Executor packaging, ability/image/container scenarios, request/report schemas, and operator setup |

## Destinations and profiles

### Surfaces and destinations

A **surface** is a `staging` or `production` endpoint (AOS Hub deployment or
[static origin](#static-surfaces)), independent of unpublished
[release stages](../engineering/registry/release-stages.md). A **destination**
is `<surface role>/<channel>` within the plan's registry:

| Destination | Registry tier | Profile | Published after |
| --- | --- | --- | --- |
| `staging/edge` | production (`andyl/main`), testing (`andyl/experimental`, `-vN`) | `build` | nothing |
| `production/edge` | production and testing | `smoke` | staging publication |
| `staging/candidate`, `staging/stable` | production | `build` | nothing |
| `production/candidate` | production | `functional` | staging publication |
| `production/stable` | production | `soak` | staging publication |

Per-train channels (e.g. `stable-2026.3`) select the destination of their
prefix. Version class restricts planned destinations: `-dev.YYYYMMDD.N` plans
`edge` only; `-rc.N` plans `candidate` only; final `YYYY.M.P` plans `candidate`
and `stable` (same bundle); qualification snapshots plan none.

### Profiles

Defined in [`qualification/modules/profiles.nix`](../../qualification/modules/profiles.nix):

| Profile | Requirements | Claims | Change scoped | Soak | Reviews | Complete matrix | Tx review | Fitness (max age) | Rings (partitions @ observe) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `build` | `build-integrity` | none | no | none | 0 | no | no | none | 256 @ 0 |
| `smoke` | `build-integrity`, `staging-delivery`, `package-function`, 5 native ability reqs | functional (A2) | yes | none | 0 | no | no | none | 256 @ 0 |
| `functional` | `smoke` + `rollout-health` | functional (A2) | no | none | 1 | no | yes | `storage-restore` 14d, `alert-delivery` 14d, `authority-recovery` 90d, `hub-restore` 90d | 256 @ 0 |
| `soak` | `functional` + `rollout-observation` | qualified (A2 + A3) | no | 7 days | 1 | yes | yes | `functional` + `key-rotation` 90d | 4@24h, 32@24h, 128@48h, 256@0 |

- **Native ability requirements:** `ability-native-activation`,
  `ability-native-kubernetes`, `ability-native-recovery`,
  `ability-crucible-baseline`, and `ability-native-adapter-matrix`.
- **Floors (enforced in Nix and Rust):** every profile requires
  `build-integrity`; `qualified` claims require `rollout-observation` and soak
  `>= 1` day; rings strictly increase and end at 256; candidate/stable
  destinations with claims require `>= 1` reviewer (`release-evidence` key).
- **Hold points:** `staging/*` runs `build` only; `production/edge` adds
  staging-phase tests (changed targets/cells); `production/candidate` tests all
  targets/cells at staging plus `rollout-health`; `production/stable` adds
  per-ring `rollout-health`, 7-day soak `complete`-phase tests, and threshold
  completion approvals. Non-`soak` destinations complete automatically on their
  final ring.

### Change scoping

`smoke` scopes obligations via `aos.release.change-scope/v1` comparing image,
OCI, and per-cell package digests against the predecessor manifest. `qualify-run`
and publication recompute it from the finalized manifest and fail on
disagreement. Missing predecessor or qualification-snapshot predecessor marks
everything affected; non-scoped profiles ignore change scope.

```json
{
  "schema_version": "aos.release.change-scope/v1",
  "predecessor_manifest_digest": "sha256:<predecessor-manifest-hash>",
  "image_affecting": false,
  "container_affecting": true,
  "changed_package_cells": [["nginx", "aarch64-linux"], ["nginx", "x86_64-linux"]],
  "reason": "image artifact digests unchanged; OCI index and nginx cells differ"
}
```

### Fitness attestations

Periodic recovery drills (`aos.release.fitness-attestation/v1`, stored under
`<fitness_root>/<kind>/<performed_at>.json` signed by `release-evidence`)
replace per-release recovery exercises. Automated kinds expire after **14 days**;
operator kinds expire after **90 days**. Any binding mismatch invalidates an
attestation regardless of age.

| Kind | Runner | Bindings | Required checks |
| --- | --- | --- | --- |
| `storage-restore` | `aos-release-restore-check` (weekly) | `tooling` | `independent-encrypted-backup`, `restore-to-clean-environment`, `offline-verification-of-restored-bundle` |
| `alert-delivery` | `aos-release-alert-check` (weekly) | `alert-config` | `failed-unit-alert-delivered`, `acknowledged-by-on-call`, `no-secret-material-in-alert` |
| `authority-recovery` | operator (quarterly) | `signer-roster` | `key-custody`, `recover-encrypted-authority-backup`, `test-signature-per-role-verifies` |
| `hub-restore` | operator (quarterly) | `surface`, `hub-schema` | `isolated-hub-restore`, `portable-database-export-import`, `anonymous-readback-of-restored-deployment` |
| `key-rotation` | operator (quarterly) | `signer-roster`, `surface` | `registry-key-rotation-trust-continuity`, `unauthorized-replacement-rejected`, `interrupted-publication-single-final-state` |

Bindings compare against live values: `surface` (Hub deployment ID or static
`.aos-surface`), `hub-schema` (Hub schema version, or `null` for static
surfaces), `signer-roster` (canonical `aos.release.signer-roster/v1` digest),
`tooling` (release tooling closure store-path digest), and `alert-config`
(`[alert]` config digest). Record operator drills via `aos maintain release
fitness run <kind> --report PATH` (strict `aos.release.fitness-report/v1`; keep
the raw report in restricted storage — the attestation carries only its
`evidence_digest`). See [fitness exercises](release-checklist.md#fitness-exercises).

### Profile overrides

An emergency relaxes **only** fields marked overridable (`soak_seconds >= 86400`
and `rings` ending at 256 on `production/stable`) via threshold
`release-evidence` signatures over `aos.release.profile-override/v1`:

```json
{
  "schema_version": "aos.release.profile-override/v1",
  "registry": "andyl/main",
  "release_id": "release-2026.9.1",
  "destination": "production/stable",
  "incident_reference": "INC-2026-0914",
  "soak_seconds": 86400,
  "rings": [{"partitions": 32, "observe_seconds": 43200}, {"partitions": 256, "observe_seconds": 0}],
  "authority_id": "release-evidence-v1",
  "approved_at": "2026-09-14T16:00:00Z"
}
```

Overrides never waive gates, claims, reviews, matrix completeness, transaction
review, fitness, thresholds, authorization, read-back, or staging-before-production.
Because the plan embeds override digests, overrides must be supplied before
building (allowing a reviewed `<prefix>hotfix-*` branch per
[generate the plan](release-step-commands.md#generate-the-plan)); post-build
overrides fail closed.

## Inspecting contracts, static surfaces, and train support

Inspect or export the contract (`aos.release.qualification-contract/v1`,
embedded in `aos.release.plan/v1` by `new`):

```sh
aos maintain release step contract --registry andyl/main --to production/stable
```

Every plan binds a `qualification_predecessor` (retained signed bundle + keys
for change scoping and image update executors; first public releases use a
[qualification snapshot](release-step-commands.md#create-a-first-qualification-predecessor)).

### Static surfaces

All requirements apply unchanged to [static origins](release-static-surfaces.md#static-surfaces)
(filesystem, S3, SFTP read back over HTTPS or `file://`): surface identity
comes from `<readback>/.aos-surface`, receipts are `aos.release.publication-receipt/v1`
signed by `surface-receipt`, `hub-schema` binding is `null`, and `hub-restore`
restores origin objects + generation records into isolation.

### Release-train support

Declared in [`qualification/modules/support.nix`](../../qualification/modules/support.nix)
and carried in the exported contract and signed `registry.toml` `[support]`:

```nix
qualification.support = {
  default = { kind = "standard"; superseded_after_trains = 2; };
  trains."2026.9" = { kind = "lts"; supported_until = "2028-09-30"; };
};
```

A stable release `major.minor.patch` belongs to train `major.minor`. `master`
declares `default`; each `train/YYYY.M` branch declares only its own
`trains."YYYY.M"` (registry finalization rejects contracts naming another train,
so backports can extend only their own train). Validated in Nix and Rust (no
leading-zero train keys, valid dates, LTS requires `supported_until`, rolling
count `> 0`).

Contract changes are reviewed as release-authority changes; historical policy
bytes are retained per release, and unknown schemas fail closed. The assurance
structure draws on ISO/IEC/IEEE 15026-2 and ISO/IEC 25010 as engineering
references, not formal certification claims.
