# Qualification executors

Packaging, scenarios, request/report bindings, and operator setup for the
native [release qualification](qualification.md) executors.

## Native executors

`lib.testing.mkQualificationExecutor` (in `lib/testing`) packages a runner with
`platform`, `identity`, `scenarios` (mapping case policy IDs, including
`claim-<id>`, to absolute executables in AOS Nix closures), absolute `workRoot`,
and `timeoutSeconds`. Missing implementations fail closed; empty adapters never
pass. Source regression suites live at `checks.qualification.<requirement-id>`
and `checks.qualification.all` — they are separate from release staging cases
and never substitute for fresh executor observations over exact published bytes.

The flake exports `qualification-executor-<platform>` for all four platforms
under `packages.x86_64-linux` plus a native `qualification-executor` alias.
`release-tooling` bundles the native executor under
`libexec/aos-release/executors/<platform>/` for automatic discovery by `advance`.

### Native ability, package, and image-rollout scenarios

- **Package smoke tests:** Driven by the signed `aos.package.qualification`
  companion (`smokeTest` recipe probe) with frozen artifact bindings. Covers
  only `package-function`, never whole-system activation or recovery.
- **Native ability gates:** `ability-native-activation`,
  `ability-native-kubernetes`, `ability-native-recovery`,
  `ability-crucible-baseline`, and `ability-native-adapter-matrix` are
  release-scoped over the complete finalized artifact set (`aos.qualification.native-operation-spec`
  and per-cohort `native-operation-matrix-spec`, including interruption,
  cancellation, rejection, and teardown cases). Every dispatched attempt binds
  transaction, effect, semantic revision, action, and journal sequence alongside
  independent host/backend ownership and foreign-state snapshots; retirement
  requires explicit `retire` entries. Passing `aos.qualification.native-runtime-audit`
  checks runtime boundaries only and does not cover domain flights.
- **Booted image & NAR verification:** Mapped x86_64 scenarios verify the
  downloaded finalized QCOW2, slot-A UKI, metadata, unsigned assembly,
  finalized-set controls, initrd, and `admission.json` roots, boot with KVM +
  UEFI Secure Boot + swtpm, confirm guest running generation / UKI / kernel /
  root hash / retained transactions, and import-verify the complete published
  NAR graph rooted at `aos`, `apm`, `apr`, and `packageRuntime`. Passing
  scenarios emit fresh reports in the private attempt directory (precreated
  files under `/run/aos-release/qualification-reports` are never accepted for
  mapped staging cases).
- **Image rollout:** Requires the offline-verified predecessor bundle and runs
  independent healthy and failed-health flights from exact predecessor QCOW2
  copies, fetching the candidate via the baked trust anchor redirected to the
  staging Hub origin pinned to the release-version tag, verifying commit,
  expiry retirement, fallback, and native journal state.
- **Cross-architecture disk testing:** Linux disk scenarios run build-host QEMU
  with target firmware, so `disk-aarch64-linux` runs under QEMU TCG on an
  x86_64 host (recording outer host and guest separately); `disk-x86_64-linux`
  requires x86_64 KVM.

### Request, response, and report contract

The runner reads a canonical v2 request on stdin, downloads and hash-verifies
every anonymous HTTPS object (including transitive manifest relationships) into
a private attempt directory, writes `request.json`, `scenario-registry.json`,
and `objects.json`, and invokes the scenario with no inherited environment.

Scenarios write an `aos.release.qualification-scenario-report/v1` report and
delegate binding/validation into `QualificationExecutorResponse` to the CLI:

```sh
aos maintain release step qualification respond \
  --request request.json --scenarios scenario-registry.json \
  --report scenario-report.json --identity linux-x86-v1
```

- `executor_digest` binds the SHA-256 of `scenario-registry.json`.
- Target reports include both `assessment` and typed `environment` (with
  `environment_digest` = canonical JSON SHA-256; A1 uses the reviewed profile
  digest and omits `environment`).
- `qualification respond` validates registry, release, publication receipt,
  manifest, case digest, exact check set, non-empty details, UTC timestamps,
  `observed_seconds <= (finished_at - started_at)`, and environment shape.
- Multi-machine/package report importers may use `--report-root DIR`, selecting
  `DIR/<case-digest-without-sha256-prefix>.json`. Never overwrite failed
  attempts.

```json
{
  "schema_version": "aos.release.qualification-scenario-report/v1",
  "registry": "andyl/experimental",
  "release_id": "release-2026.9.0",
  "staging_receipt_digest": "sha256:<staging-receipt-hash>",
  "manifest_digest": "sha256:<manifest-hash>",
  "case_digest": "sha256:<qualification-case-hash>",
  "started_at": "2026-09-06T18:00:00Z",
  "finished_at": "2026-09-06T18:02:00Z",
  "observed_seconds": 120,
  "checks": {"anonymous-download": {"passed": true, "detail": "Verified retained public object inventory."}},
  "operations": {"verified_objects": 3},
  "environment": {"runner": "qualification-host-01"}
}
```

### Container scenarios and operator setup

- **Assessments (required before running):** Place each target's reviewed
  canonical `CompatibilityAssessment` matching `environment_profile_digests` as
  a regular file (no symlink) at
  `/etc/aos-release/qualification-assessments/<target-id>.json`.
- **`container-x86_64-linux`:** Executes natively inside the x86_64 executor,
  reconstructing the OCI layout from anonymous downloads into a private
  `containerd`/`runc` instance for 10 create/network/state/stop/remove cycles
  and recording live host/runtime inventory.
- **`container-aarch64-linux`:** Uses report import over a three-layer observed
  report (physical x86_64 host + QEMU TCG `virt` guest + ARM64 container).
  Build `mkQualificationContainerScenario` with `reportOnly = true` inside the
  guest, attach outer host/QEMU inventory on the host, and bind with
  `qualification respond` (two-layer guest-only reports fail closed).
- **Report-backed and soak campaigns:** Because `soak` exceeds the 6-hour
  executor bound, completion container/workload claims consume retained
  campaign reports installed as single-link canonical files at
  `/run/aos-release/qualification-reports/<platform>/<case-digest>.json`.
  Environment recovery exercises are separate
  [fitness attestations](qualification.md#fitness-attestations). Synthetic
  fleet fixture records test approval mechanics only and never establish
  release reliability.
