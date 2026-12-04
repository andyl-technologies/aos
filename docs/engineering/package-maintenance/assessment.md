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

## Local CLI

`aos maintain assess` executes the shared engine directly against a local repository checkout:

- `aos maintain assess run [--offline] [--profile updates,vulnerabilities] [--fail-on ...] [--export-bundle PATH] [--export-intent PATH]`: evaluates the package inventory, writes the latest local assessment snapshot to the maintenance state store, optionally exports a self-contained `AssessmentBundleV1` or `UpdateIntentV1`, and exits with code `20` when a `--fail-on` policy gate triggers.
- `aos maintain assess reproduce <BUNDLE> [--fail-on ...]`: verifies the frozen bundle offline without network I/O and checks byte-identical digest reproduction.
- `aos maintain assess status`: prints the last recorded local assessment summary.

## Hosted Hub integration

Both the native Hub server and the Cloudflare Worker share the same normalized SQL schema (migration 20: `assessment_inventories`, `assessment_scans`, `assessment_heads`, `assessment_advisory_cache`, `assessment_alerts`, `assessment_schedules`, `assessment_dispositions`), scan coordinator (`aos-hub-service::assessment`), and webhook emission (`assessment.scan.completed`, `assessment.scan.failed`, `assessment.alert.opened`, `assessment.alert.resolved`).

Outbound upstream and advisory feeds cross the narrow `AssessmentProviderPort` trait. The native adapter (`aos-hub-native::assessment::NativeAssessmentProvider`) enforces SSRF host checks (`aos_hub_model::url_guard::is_safe_remote_url`) and bounded payload decoding before handing normalized observations to `aos_assessment::evaluator::evaluate`.

### Permissions and control plane

Access is gated by five scoped permissions on the registry's non-reusable authorization scope:

| Permission | Purpose |
| --- | --- |
| `assessment.read` | Read persisted heads, assessments, scans, alerts, schedules, and dispositions (never triggers outbound provider I/O). |
| `assessment.scan` | Request, cancel, or retry scans for a registry. |
| `assessment.alert.acknowledge` | Acknowledge open alerts with optimistic-concurrency revision checks. |
| `assessment.schedule.manage` | Create, update, or delete recurring scan schedules. |
| `assessment.disposition.review` | Record or revoke time-bounded vulnerability dispositions. |

All 21 typed `aos.hub.v1.AssessmentService` and `aos.hub.v1.ScanService` RPCs follow the Hub's immutable plan/apply mutation contract and are exposed identically through `aos hub maintain` (`status`, `get`, `scan`, `alerts`, `schedules`, `dispositions`) and the Console's **Assessments** registry settings page (`/{registry}/-/settings/assessments`).
