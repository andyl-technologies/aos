# Release qualification

AOS applies one versioned qualification contract
([`qualification/`](../../qualification/default.nix)) across all registries and
destinations. Each **destination** selects a **profile** defining gates, claims,
soak, reviews, matrix completeness, fitness, and rollout rings. Individual gates
cannot be waived; only a signed [profile override](#profile-overrides) can relax
overridable fields. See [release checklist](release-checklist.md) and
[canonical releases](canonical-releases.md).

## Pages

| Page | Contents |
| --- | --- |
| [Qualification support matrix and acceptance checks](qualification-acceptance.md) | Assurance levels, test axes, coverage, acceptance checks, package roles |
| [Qualification results and approvals](qualification-results.md) | Requirements, gate digests, journal, review/signing, reuse, release records |
| [Qualification executors](qualification-executors.md) | Executor packaging, ability/image/container scenarios, schemas, operator setup |

## Destinations and profiles

### Surfaces and destinations

A **surface** is a `staging` or `production` endpoint (Hub or
[static origin](#static-surfaces)), distinct from
[release stages](../engineering/registry/release-stages.md). A **destination**
is `<surface role>/<channel>`:

| Destination | Registry tier | Profile | Published after |
| --- | --- | --- | --- |
| `staging/edge` | production (`andyl/main`), testing (`andyl/experimental`, `-vN`) | `build` | nothing |
| `production/edge` | production and testing | `smoke` | staging publication |
| `staging/candidate`, `staging/stable` | production | `build` | nothing |
| `production/candidate` | production | `functional` | staging publication |
| `production/stable` | production | `soak` | staging publication |

Per-train channels (`stable-2026.3`) inherit their prefix destination. Version
class restricts destinations: `-dev.YYYYMMDD.N` plans `edge` only; `-rc.N` plans
`candidate` only; final `YYYY.M.P` plans `candidate` and `stable` (same bundle);
snapshots plan none.

### Profiles

Defined in [`qualification/modules/profiles.nix`](../../qualification/modules/profiles.nix):

| Profile | Requirements | Claims | Change scoped | Soak | Reviews | Complete matrix | Tx review | Fitness (max age) | Rings (partitions @ observe) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `build` | `build-integrity` | none | no | none | 0 | no | no | none | 256 @ 0 |
| `smoke` | `build-integrity`, `staging-delivery`, `package-function`, 4 native ability reqs | functional (A2) | yes | none | 0 | no | no | none | 256 @ 0 |
| `functional` | `smoke` + `rollout-health` | functional (A2) | no | none | 1 | no | yes | `storage-restore` 14d, `alert-delivery` 14d, `authority-recovery` 90d, `hub-restore` 90d | 256 @ 0 |
| `soak` | `functional` + `rollout-observation` | qualified (A2 + A3) | no | 7 days | 1 | yes | yes | `functional` + `key-rotation` 90d | 4@24h, 32@24h, 128@48h, 256@0 |

- **Native ability requirements:** `ability-native-activation`,
  `ability-native-kubernetes`, `ability-native-recovery`,
  `ability-native-adapter-matrix`.
- **Floors (Nix + Rust):** every profile requires `build-integrity`; `qualified`
  requires `rollout-observation` and soak `>= 1` day; rings strictly increase to
  256; candidate/stable with claims require `>= 1` `release-evidence` reviewer.
- **Hold points:** `staging/*` runs `build`; `production/edge` tests changed
  targets/cells; `production/candidate` tests all targets/cells plus
  `rollout-health`; `production/stable` adds per-ring `rollout-health`, 7-day
  soak `complete` tests, and threshold completion approvals. Non-`soak`
  destinations complete on their final ring.

### Change scoping

`smoke` computes `aos.release.change-scope/v1` from image, OCI, and per-cell
package digests against the predecessor manifest. `qualify-run` and publication
recompute it and fail closed on drift; missing or snapshot predecessors mark
everything affected.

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

Signed recovery drills (`aos.release.fitness-attestation/v1` at
`<fitness_root>/<kind>/<performed_at>.json`, signed by `release-evidence`)
replace per-release drills. Automated kinds expire after **14 days**; operator
kinds after **90 days**. Any live binding mismatch invalidates an attestation.

| Kind | Runner | Bindings | Required checks |
| --- | --- | --- | --- |
| `storage-restore` | `aos-release-restore-check` (weekly) | `tooling` | `independent-encrypted-backup`, `restore-to-clean-environment`, `offline-verification-of-restored-bundle` |
| `alert-delivery` | `aos-release-alert-check` (weekly) | `alert-config` | `failed-unit-alert-delivered`, `acknowledged-by-on-call`, `no-secret-material-in-alert` |
| `authority-recovery` | operator (quarterly) | `signer-roster` | `key-custody`, `recover-encrypted-authority-backup`, `test-signature-per-role-verifies` |
| `hub-restore` | operator (quarterly) | `surface`, `hub-schema` | `isolated-hub-restore`, `portable-database-export-import`, `anonymous-readback-of-restored-deployment` |
| `key-rotation` | operator (quarterly) | `signer-roster`, `surface` | `registry-key-rotation-trust-continuity`, `unauthorized-replacement-rejected`, `interrupted-publication-single-final-state` |

Live bindings: `surface` (Hub deployment ID or `.aos-surface`), `hub-schema`
(Hub schema version or `null` for static), `signer-roster`
(`aos.release.signer-roster/v1` digest), `tooling` (closure store-path digest),
and `alert-config` (`[alert]` digest). Record operator drills with
`aos maintain release fitness run <kind> --report PATH`
(`aos.release.fitness-report/v1`; keep raw reports restricted, as the
attestation stores only `evidence_digest`). See
[fitness exercises](release-checklist.md#fitness-exercises).

### Profile overrides

Threshold `release-evidence` signatures over `aos.release.profile-override/v1`
may relax **only** `soak_seconds >= 86400` and `rings` (ending at 256) on
`production/stable`:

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
review, fitness, thresholds, authorization, read-back, or staging-first order.
Must be supplied before building (enabling an overridden `<prefix>hotfix-*`
branch per [generate the plan](release-step-commands.md#generate-the-plan));
post-build overrides fail closed.

## Inspecting contracts, static surfaces, and train support

Inspect the exported contract (`aos.release.qualification-contract/v1`):

```sh
aos maintain release step contract --registry andyl/main --to production/stable
```

Plans bind `qualification_predecessor` (generation-0 first releases omit it via
[`--first-release`](release-commands.md#plan-a-registrys-first-release),
skipping only predecessor-dependent transition obligations).

### Static surfaces

Requirements apply identically to [static origins](release-static-surfaces.md#static-surfaces)
(filesystem/S3/SFTP with HTTPS or `file://` read-back): surface identity is
`<readback>/.aos-surface`, receipts are `aos.release.publication-receipt/v1`
signed by `surface-receipt`, `hub-schema` is `null`, and `hub-restore` restores
origin objects and generation records into isolation.

### Release-train support

Declared in [`qualification/modules/support.nix`](../../qualification/modules/support.nix)
and published in signed `registry.toml` `[support]`:

```nix
qualification.support = {
  default = { kind = "standard"; superseded_after_trains = 2; };
  trains."2026.9" = { kind = "lts"; supported_until = "2028-09-30"; };
};
```

`major.minor.patch` belongs to train `major.minor`. `master` declares `default`;
`train/YYYY.M` branches declare only `trains."YYYY.M"` (finalization rejects
foreign trains). Validated in Nix and Rust (no leading zeros, valid dates, LTS
requires `supported_until`, rolling count `> 0`). Contract changes are
release-authority changes; unknown schemas fail closed. The assurance structure
references ISO/IEC/IEEE 15026-2 and ISO/IEC 25010 as engineering guides, not
formal certifications.
