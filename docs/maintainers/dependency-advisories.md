# Dependency advisory gate

`checks.advisories` evaluates the two shipped Rust dependency graphs and the
native libraries selected by those graphs. The check runs hermetically without
network access or wall-clock dependencies. It builds `cargo-deny` from its
pinned source package, reads a fixed RustSec revision, resolves every supported
application target with all features, and validates the independent accache
workspace.

Native components are listed in
`security/advisories/native-inventory.json`. Each entry is tied either to a
literal AOS package version or to an exact `*-sys` package in a lockfile.
Entries that carry security backports (such as `libssh2`) also declare each
patch's identity, repository-relative path, and SHA-256 digest. Both
`tools/advisory-gate.py` and `aos maintain advisory check` resolve every
declared patch file, compute its SHA-256 digest, cross-check recipe `backports`
declarations when present, and fail closed if a patch file is missing or its
digest does not match. A package or patch update therefore fails the gate until
the native identity, patch hashes, and snapshot are reviewed together.

## Hermetic gate vs. live wall-clock checks

Because `checks.advisories` is a cached Nix derivation, it invokes
`tools/advisory-gate.py --hermetic`. Hermetic validation verifies snapshot
structure, RustSec `cargo-deny` output, native-inventory versions and patch
SHA-256 digests, and deterministic exception bounds (every exception must expire
on or after `generated_on` and no more than 90 days after `generated_on`)
without reading the host clock.

Live wall-clock freshness (the 31-day snapshot window) and live exception
expiry against the current UTC date are enforced by `aos maintain advisory
check` (or `tools/advisory-gate.py --today YYYY-MM-DD`).

## Maintainer advisory commands

Use `aos maintain advisory` to inspect, validate, refresh, and produce
release-ready dispositions:

```sh
# Summarize snapshot age, native inventory & patch hashes, exceptions, and cached Repology signals
aos maintain advisory status
aos --json maintain advisory status

# Enforce live UTC snapshot freshness, exception expiry, native versions/patches, and checks.advisories
aos maintain advisory check
aos maintain advisory check --offline

# Scan native inventory or an SPDX SBOM offline or against live OSV/GHSA APIs
aos maintain advisory scan
aos maintain advisory scan --sbom sbom.spdx.json --live --output osv-report.json
aos --json maintain advisory scan --sbom sbom.spdx.json --live --ghsa

# Check for or apply native-inventory version and patch SHA-256 updates
aos maintain advisory refresh-inventory --check
aos maintain advisory refresh-inventory

# Validate or update snapshot.json metadata cleanly
aos maintain advisory refresh-snapshot --check
aos maintain advisory refresh-snapshot --today 2026-10-25 --rustsec-rev <40-hex-commit>

# Produce and verify canonical release advisory-disposition.json for `aos maintain release step assemble`
aos maintain advisory generate-disposition \
  --plan plan.json \
  --sbom sbom.spdx.json \
  --output inputs/advisory-disposition.json
aos maintain advisory generate-disposition \
  --plan plan.json \
  --sbom sbom.spdx.json \
  --output inputs/advisory-disposition.json \
  --live
aos maintain advisory verify-disposition \
  --plan plan.json \
  --sbom sbom.spdx.json \
  --disposition inputs/advisory-disposition.json
```

`scan` parses packages (name, version, PURL, and CPE external references) from
`--sbom <SPDX_JSON>`, or falls back to `security/advisories/native-inventory.json`
when `--sbom` is omitted. In offline mode (default), it evaluates `--osv-report`
and local `security/advisories/{snapshot,exceptions,native-inventory}.json`. With
`--live`, it batch-queries OSV (`POST /v1/querybatch` followed by deduplicated
`GET /v1/vulns/<id>` detail lookups over `--osv-url`, defaulting to
`https://api.osv.dev`, with strict timeouts and bounded response sizes) and
optionally queries the GitHub Advisory Database (`--ghsa`, honoring `--token-env`).
Findings are matched against bounded exceptions in `security/advisories/exceptions.json`
by canonical ID or alias (CVE/GHSA/RUSTSEC), emitted as a human table or
`aos.maintain.advisory-scan/v1` JSON, and optionally written via `--output` in
standard OSV report JSON format directly consumable by `generate-disposition --osv-report`.
`scan` fails closed whenever any vulnerability remains unresolved.

`generate-disposition` computes exact canonical `plan_digest` and `sbom_digest`
identities matching `aos maintain release step assemble`, validates snapshot
freshness and native patch integrity, optionally merges an offline OSV JSON
report via `--osv-report <PATH>` or runs a live OSV/GHSA scan directly against
the SBOM packages via `--live` (recording `osv-live` and optional `ghsa-live`
provenance entries), and fails closed if any advisory remains unresolved
(unless `--allow-unresolved` is explicitly passed for draft inspection or
testing-tier workflows). `verify-disposition` validates an existing disposition
completely offline against the plan, SBOM, and registry tier policy before
assembly.

## Refreshing the advisory snapshot

Refresh the snapshot at least every 31 days:

1. Select a reviewed RustSec commit, run
   `aos maintain advisory refresh-snapshot --today YYYY-MM-DD --rustsec-rev <COMMIT>`
   (or `--check` first to validate the 40-hex commit SHA, UTC date, native
   inventory integrity, and exception 90-day bounds), and update the matching
   `fetchgit` hash in `tests/advisory-gate/default.nix`.
2. Review every native component against its primary upstream advisory and
   stable-release records. Run `aos maintain advisory refresh-inventory --check`
   to verify versions and backport patch SHA-256 digests match the repository,
   and record applicable findings in `native_findings` with an exact component
   coordinate, corrected stable version, and source URL.
3. Run `aos maintain advisory check` (which runs live freshness/expiry checks
   plus `nix-build -A checks.advisories --no-out-link`). Resolve new findings in
   focused package updates whenever a stable correction exists.
4. When an immediate correction is unavailable, add an exact disposition to
   `security/advisories/exceptions.json`. It must state an owner, reason,
   correction, and expiry no more than 90 days away. Cargo findings are parsed
   from the scanner's complete JSON output and matched to that exact coordinate.

The validator rejects stale snapshots (under live `--today` checks), expired or
oversized dispositions, package-version drift, missing or tampered backport
patches, unused dispositions, scanner failures, and native findings without a
disposition. Its regression suite includes a deliberately affected component and
tampered-patch fixtures proving that undisposed or modified inputs fail closed.
