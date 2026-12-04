# Package assessment

AOS evaluates package update currency and security vulnerabilities through one
pure, deterministic Rust engine (`crates/release/aos-assessment`) shared by
local `aos maintain` workflows and hosted AOS Hub deployments (native server
and Cloudflare Worker).

## Design invariants

1. **Declarative security identities**: package recipes declare optional
   `security` metadata on components inside `mkUpstream`
   (`pkgs/build-support/_upstream.nix`) without modifying `fetchurl` or build
   derivation inputs. Adding or updating security identities never alters a
   package's `drvPath`.
2. **Deterministic, I/O-free evaluation**: `aos_assessment::evaluator::evaluate`
   performs no network, filesystem, database, clock, or credential I/O. Given
   equal frozen inputs and an explicit `evaluated_at` timestamp, local CLI,
   native Hub, and Worker runtimes compute byte-identical canonical JSON and
   SHA-256 `assessment_digest` values.
3. **Fail-closed coverage**: missing security identities, unmapped components,
   stale observations, truncated responses, unsupported version schemes, and
   provider failures remain explicitly visible in `ProfileCoverage` (`partial`,
   `stale`, `failed`, `unassessed`). They never degrade into `complete`.
4. **Non-destructive dispositions**: time-bounded security dispositions
   (`not-affected`, `mitigated`, `accepted-risk`) attach to matched findings
   without erasing the underlying advisory record; expired dispositions stop
   suppressing risk automatically.
5. **Portable reproduction and handoffs**: `AssessmentBundleV1` carries a
   frozen input closure and expected `assessment_digest` for offline
   verification, and `UpdateIntentV1` passes verified candidate updates into
   `aos maintain` without granting mutation or release authority.

## Crate layout

| Module | Responsibility |
| --- | --- |
| `model` | Validated timestamps, assessment profiles, `SecurityIdentity` (`cpe`, `ecosystem`, `purl`, `git`, `unmapped`), `AdvisoryRecord`, `CoverageState`, and `SecurityDisposition`. |
| `ranges` | Deterministic semver and numeric version comparisons and advisory range evaluation without lexical fallback. |
| `providers` | Bounded, runtime-independent parsers for OSV (`querybatch` and `/v1/vulns`), NVD API v2, CISA KEV, GitHub releases/tags, and Go releases. |
| `evaluator` | Canonical evaluation of `AssessmentInput` into `PackageAssessmentV1` with alias deduplication, KEV enrichment, disposition application, and coverage accounting. |
| `policy` | Deterministic `--fail-on updates,vulnerabilities,coverage` gate evaluation returning exit code `20` on match. |
| `bundle` | Offline bundle verification (`AssessmentBundleV1`) and portable update handoff (`UpdateIntentV1`). |
