# Release step commands

Reference for `aos maintain release step`, the fail-closed low-level operations
driven by [release commands](release-commands.md). Use these steps for manual
recovery, offline verification, qualification snapshots, and evidence audit;
run `aos maintain release step <subcommand> --help` for full flag syntax. Part
of the [canonical release coordinator](canonical-releases.md) reference.

## Step commands

Each `step` subcommand verifies explicit inputs and writes outputs atomically
without overwriting existing paths.

| Command | Operation |
| --- | --- |
| `step contract` | Print the destination table, or one destination's profile and gates |
| `step plan` | Derive and freeze a plan from a request, Git, and the Nix inventory |
| `step build` | Realize and repeat-check every planned output |
| `step signer invoke` | Exercise one external signer exchange |
| `step sign-share` | Sign one multi-party threshold signing request with a single key |
| `step finalize-image` | Sign and finalize one Linux image assembly |
| `step prepare-registry`, `step finalize-registry` | Author, review, and sign the isolated registry release |
| `step finalize-cache` | Generate and sign the static Nix cache |
| `step assemble`, `step finalize` | Close the payload and threshold-sign the bundle |
| `step verify` | Verify a captured bundle and journal offline |
| `step tuf` | Construct immutable TUF metadata |
| `step record` | Compose the public release record |
| `step compose-surface` | Compose registry, release, and TUF bytes for one destination |
| `step timestamp refresh`, `step timestamp publish` | Renew and publish TUF timestamp metadata |
| `step bootstrap` | Install the first registry base on an empty surface |
| `step publish` | Publish the bundle to one destination |
| `step qualification cases`, `execute`, `respond` | Inspect cases; run a scenario over public objects; bind executor response |
| `step qualify-run` | Execute and sign one destination's qualification phase |
| `step channel advance`, `step channel complete` | Advance one rollout ring; close a `soak` destination's rollout |
| `step status` | Reconcile a captured journal, optionally against its plan |

### Prepare a plan request

`aos maintain release new` derives the request automatically. Manual planning
takes canonical `aos.release.plan-request/v1` JSON (unknown/duplicate fields
fail closed): release ID, calendar version/class, authorized registry
([`registries.md`](registries.md)) with base commit and generation, protected
branch, unused source tag, contributor authorization summary SHA-256 (public
file; never commit private records), Linux image decisions, signer
roles/thresholds, [surface pair](release-static-surfaces.md#supported-surface-pairs),
destinations, change scope, profile overrides, retention policy, and policy
digests.

Package eligibility comes from `platformSupport` via
[`pkgs/_target-policy.nix`](../../pkgs/_target-policy.nix) (packages on all
four `{x86_64,aarch64}-{linux,darwin}` targets; disk images on Linux only).
`soak` rejects blocked cells. Platforms in
[`qualification/deferred-platforms.nix`](../../qualification/deferred-platforms.nix)
(currently empty) block package cells with `platform-release-deferred`, require
blocked/not-applicable image cells binding a deferral-note digest, and forbid
`soak`:

```json
{"platform": "aarch64-linux",
 "decision": {"state": "blocked",
              "required_work": "Release aarch64-linux images in a later edge release.",
              "failure_evidence": "sha256:<digest of the retained deferral note>"}}
```

### Generate the plan

Run from a clean checkout on the maintainer host:

```sh
aos maintain release step plan --request release-request.json \
  --contributor-authorization contributor-authorization.json \
  --predecessor-manifest predecessor/bundle/release-manifest.json --output release-plan.json
```

- **Change scope & overrides:** `--predecessor-manifest` computes change scope
  (omitting it marks all targets affected). Pass repeatable `--override DIR`
  and `--override-key KEY_ID=PATH` for [profile overrides](qualification.md#profile-overrides).
- **Source branch & tag:** Checkout must equal the protected branch head (or an
  overridden `<prefix>hotfix-*` branch reachable from it; prefix resolves from
  `--branch-prefix`, `AOS_BRANCH_PREFIX`, maintainer `branch_prefix`, or git
  config `aos.branchPrefix` / `spice.branchCreate.prefix` / `github.user`).
  Source tags must be unused, except main and experimental edge releases of the
  same version share `release/<version>` on the same commit.
- **Immutability:** Read-only except `--output`, refuses dirty trees, never
  overwrites; its SHA-256 binds every later step.

### Create a first qualification predecessor

When a registry has no prior signed release, build a non-public qualification
snapshot from an older protected commit. Omit `qualification_predecessor` and
set:

```json
{
  "release_id": "qualification-snapshot-2026.9.0-dev.20260904.0",
  "version": "2026.9.0-dev.20260904.0",
  "source": { "source_tag": "qualification-snapshot/2026.9.0-dev.20260904.0" },
  "destinations": []
}
```

Snapshots do not use `new`. Run `step plan`, `build`, `finalize-image`,
`prepare-registry`/`finalize-registry`, `finalize-cache`, `assemble`/`finalize`,
`tuf`, `timestamp refresh`, and `compose-surface`. Do **not** run `bootstrap`,
`publish`, `qualify-run`, `record`, `timestamp publish`, or `channel` (all
reject snapshots). Verify offline (`aos --json maintain release step verify ... >
qualification-snapshot-verification.json`), copy `verification.release_id` and
`verification.manifest_digest` into the first public plan's
`qualification_predecessor`, and retain the closed bundle, journal, verification
JSON, keys, and tag.

### Build the frozen package matrix

```sh
aos maintain release step build --plan release-plan.json --output release-build --started-at 2026-09-03T10:00:00Z
```

Realizes exact frozen outputs, refuses deriver/store-path drift, binds upstream
source NARs (or repo source for internal packages), and writes
`release-plan.json`, `evidence/build-report.json`, `evidence/sbom.spdx.json`,
and `release-journal.jsonl`.

- **Production tier (`andyl/main`):** runs Nix `--check` on every derivation;
  `step assemble` requires `reproduced` (single-host nondeterminism check, not
  an independent SLSA builder).
- **Testing tier (`andyl/experimental` and epochs):** skips `--check` and
  records `not-checked` (`step assemble` accepts `not-checked`/`not-reproduced`).

### Exercise an external signer

Signing steps take `--signer-executable` (`--authority-executable` for
`qualify-run`, `--executable` for `signer invoke`) and `--signer-config`
(`AOS_RELEASE_SIGNER_CONFIG`). Executables must be absolute, single-linked
(Nix store links excepted), and not group/world-writable.

`sign-exchange-v1` sends `aos.release.signer-exchange/v1\0` + length-prefixed
canonical request JSON + payload on stdin, expecting
`aos.release.signer-exchange-response/v1\0` + response JSON + transformed bytes
(`0` length for detached signatures) on stdout. The coordinator validates
request digest, role, operation, key ID, provider revision, public material
digest, and signature without ever passing private-key paths.

```sh
aos maintain release step signer invoke --executable /opt/aos-signers/bin/provider-adapter \
  --request request.json --payload payload.json \
  --trusted-key release-2026=/media/keys/release-2026.pub --verification-identity device-slot-7 --output response.json
```

#### File-backed signer for registries without an HSM

`aos-release-signer` (bundled in `release-tooling` and `nix develop .#release`)
implements `sign-exchange-v1` for file-custody deployments
(`andyl/experimental`). Leave `[signer] executable` unset and set `[signer]
config` to the restricted JSON config mapping key IDs to private keys, roles,
and verification identities (never place keys or config in the repo or Nix
store).

Signs Ed25519 in-process, OpenSSH SSHSIG (`registry`/`provenance`), RSA PCR
policies/recovery manifests, and delegates Authenticode/kernel modules to
`sbsign`/`openssl`. Helpers: `aos-release-signer show` and
`aos-release-signer sign-evidence --key-id KEY --payload intent.json --output approval.json`
(`aos.hub.signed-release-evidence/v1`).

### Finalize each Linux image

Invoke once for `x86_64-linux` and once for `aarch64-linux` (Darwin has no
images):

```sh
aos maintain release step finalize-image --plan release-plan.json --assembly /nix/store/…-unsigned-assembly \
  --signer-key secure-boot-db=db-2026 --signer-key kernel-module=module-2026 --signer-key pcr-policy=pcr-2026 \
  --work /var/lib/aos-release/2026.9.0/x86_64-linux
```

`--work` must be an absolute nonexistent path (created `0700`). Captures inputs
no-follow, pins helpers to store NAR hashes, binds each signer request with a
256-bit nonce, and accepts raw/QCOW2/VMDK/VHD only after all four decode to
identical logical GPT bytes. Emits `WORK/finalized` (`unsigned-image-assembly.json`,
`finalized-image-set.json`, and artifacts); failures leave no `finalized/`.

### Prepare and finalize the isolated registry

Run `step prepare-registry`, review `aos.registry-release-transaction/v1` and
the clone diff without editing either, then run `step finalize-registry`:

```sh
aos maintain release step prepare-registry --plan release-plan.json \
  --build-report release-build/evidence/build-report.json \
  --source-registry /srv/aos-registry/authoring --output "$WORK/registry" \
  --transaction registry-transaction.json [--container-release ... --container-signature-input ... --container-layout ...]

aos maintain release step finalize-registry --plan release-plan.json \
  --build-report release-build/evidence/build-report.json --transaction registry-transaction.json \
  --prepared-registry "$WORK/registry" --result "$WORK/registry-result.json" \
  --git-name "AOS Release" --git-email release@aos.andyl.org --git-unix-seconds 1788436800 --git-offset-minutes 0
```

- **Review & immutability:** Source clone must be clean at the plan base without
  the release tag. Profiles requiring review pause `advance` until
  `--accept-transaction`. Finalization revalidates all inputs and digests before
  signing and never mutates the authoring ref.
- **Outputs & support:** Each package/platform requires one `out` output; extra
  outputs bind in `named_outputs`. Optional `support` updates `registry.toml`
  `[support]` for the release's train (and `default` only from the newest train).
  Omit container flags when no OCI artifact applies.
- **Signing & catalog TUF:** Provenance (`aos-package-provenance-dsse-v1`), Git
  (`git`), and catalog TUF (`aos-registry-tuf-v1`) use single-key threshold-1
  `<local-alias>:Ed25519:<base64>` trust lines (`andyl` or `andyl-experimental`).
  Catalog TUF enforces monotonic version floors across all published tags.

### Generate and sign the static cache

```sh
aos maintain release step finalize-cache --plan release-plan.json \
  --build-report release-build/evidence/build-report.json --registry "$WORK/registry" \
  --cache-key cache-2026=/media/trust/cache-2026.pub --verification-identity provider-cache-slot \
  --priority 40 --jobs 8 --output "$WORK/cache"
```

Verifies every built coordinate in the finalized registry, expands the blessed
store-graph closure, writes deterministic compressed NARs, signs each Nix
fingerprint under the threshold-1 `cache` role, verifies signatures, and
publishes `--output` atomically.

### Publish the downstream toolchain closures

Downstream flakes consume compilers and build tools from the cache
([`lib/downstream-toolchains.nix`](../../lib/downstream-toolchains.nix);
[toolchain set](../engineering/downstream/flake-api.md#toolchain-set)), planned
on both Linux platforms (`aarch64-linux` via `crossSystem`) and enforced by
`checks.downstream.toolchain-release`. Verify an empty store realizes both
platforms with zero local builds:

```sh
store=$(mktemp -d)
nix run .#toolchain-cache-check -- --realise --store "$store" -- \
  --option substituters https://cdn.aos.staging.andyl.org/andyl/experimental/ \
  --option trusted-public-keys "$CACHE_PUBLIC_KEY"
chmod -R u+w "$store" && rm -rf "$store"
```

### Close and sign the bundle

Author canonical `aos.release.advisory-disposition/v1` binding plan and SBOM
(`unresolved_advisories` must be empty for `andyl/main`; allowed for
`andyl/experimental`; see [dependency advisories](dependency-advisories.md)):

```json
{"authority_id":"release-security-review","plan_digest":"sha256:...","reviewed_at":"2026-09-03T13:30:00Z","sbom_digest":"sha256:...","schema_version":"aos.release.advisory-disposition/v1","sources":[{"name":"osv","snapshot":"sha256:..."}],"unresolved_advisories":[]}
```

Run `step assemble` (verifies narinfos, NAR hashes, `authenticated-by` closure,
finalized images, and OCI graph; records finalized `HEAD` at
`evidence/registry-head` while pinning `registry/HEAD` to `registry_base_commit`
until channel advance; keeps TUF outside the manifest) then `step finalize`
(threshold-signs the manifest and appends `finalized` to the journal):

```sh
aos maintain release step assemble --plan release-plan.json --build-report release-build/evidence/build-report.json \
  --sbom release-build/evidence/sbom.spdx.json --contributor-authorization contributor-authorization.json \
  --advisory-disposition advisory-disposition.json --cache "$WORK/cache" --registry "$WORK/registry" \
  --registry-result "$WORK/registry-result.json" --image-set "$WORK/x86_64-linux/finalized" \
  --image-set "$WORK/aarch64-linux/finalized" --container final-container --completed-at 2026-09-03T14:00:00Z --output release-assembled

aos maintain release step finalize --plan release-plan.json --payload release-assembled/payload \
  --manifest-payload release-assembled/release-manifest-payload.json --journal release-build/release-journal.jsonl \
  --signing-key release-1=/media/trust/release-1.pub --verification-identity release-1=provider-release-slot-1 \
  --recorded-at 2026-09-03T14:00:00Z --output "$WORK/finalized"
```

For multi-party signing, run `step finalize --prepare-only`
(`aos.release.threshold-signing-request/v1`), collect
`aos.release.signature-share/v1` via `step sign-share`, and rerun `step finalize`
with repeatable `--signature-share PATH`.

### Verify a captured bundle offline

On any offline machine with independently obtained public keys:

```sh
aos maintain release step verify ./release-bundle --trusted-key release-2026=/media/keys/release-2026.pub --journal ./release-journal.jsonl
```

Streams artifact digests, rejects links/hard-links/path-escapes/non-canonical
JSON/mismatches/incomplete matrices, and checks journal ordering and `after`
prerequisites.

### Construct immutable TUF metadata

Run after `step finalize` (and `step record` on production) with an
independently trusted root (plus predecessor root on rotation):

```sh
aos maintain release step tuf --plan release-plan.json --bundle finalized/bundle \
  --root 12.root.json --trusted-root-key root-1=/media/trust/root-1.pub --trusted-root-threshold 2 \
  --targets-version 43 --delegated-version 19 --snapshot-version 44 \
  --targets-expires 2027-09-03T00:00:00Z --delegated-expires 2027-09-03T00:00:00Z \
  --snapshot-expires 2026-12-03T00:00:00Z --now 2026-09-03T14:30:00Z --output finalized-tuf
```

Binds delegated targets to `release-manifest.json` (and `--release-record` on
production) and re-verifies against root trust before atomic rename. Multi-party
signing uses two `--prepare-only` rounds (round 1: targets + delegated; round 2:
snapshot with round-1 shares; final: rerun `step tuf` with all shares and
consistent `--to`).

### Compose the public release record

For the first production destination on a surface (staging has none; later
destinations reuse it), derive `aos.release-record/v1` from verified staging
evidence and pass `--release-record` to `step tuf` and `step compose-surface`
(served at `releases/<class>/<version>/release-record.json`):

```sh
aos maintain release step record --to production/candidate --bundle release-final \
  --staging-receipt release-staging-candidate/receipt.json \
  --signed-qualification qualification-candidate-staging/signed-qualification.json \
  --qualification-report qualification-candidate-staging/qualification-report.json \
  --trusted-key manifest-2026=/media/trust/manifest-2026.pub \
  --qualification-key qualification-authority=/media/trust/qualification.pub --output release-record-candidate.json
```

### Refresh TUF timestamp metadata

Refresh `tuf/timestamp.json` (`<= 48h` window, supports `--prepare-only` +
`step sign-share`), compose the surface, and publish:

```sh
aos maintain release step timestamp refresh --to production/stable --plan release-plan.json \
  --root 12.root.json --snapshot 41.snapshot.json --previous-timestamp timestamp.json \
  --version 87 --issued-at 2026-09-03T12:00:00Z --expires 2026-09-05T12:00:00Z --output timestamp.json.next

aos maintain release step compose-surface --to production/stable --plan release-plan.json --bundle finalized/bundle \
  --base-surface finalized-registry-surface --root finalized-tuf/12.root.json --targets finalized-tuf/43.targets.json \
  --delegated finalized-tuf/19.stable.json --snapshot finalized-tuf/44.snapshot.json \
  --timestamp timestamp.json.next --previous-timestamp-version 86 --now 2026-09-03T12:05:00Z --output complete-registry-surface

aos maintain release step timestamp publish --to production/stable --plan release-plan.json \
  --root 12.root.json --snapshot 41.snapshot.json --timestamp timestamp.json.next --previous-version 86 \
  --registry-surface complete-registry-surface --output timestamp-publication-87
```

Version continuity (`--version` must equal prior + 1; expired prior timestamps
stay verifiable at issuance time):

| Prior timestamp | Snapshot supplied | Valid new timestamp |
| --- | --- | --- |
| None (first publication) | Any authorized snapshot | Version 1 |
| Same snapshot | Same snapshot | Version `N+1` (freshness renewal) |
| Older snapshot | Newer authorized snapshot | Version `N+1` (new release) |

Hub surfaces reserve the next version atomically via RPC (retry-safe); static
surfaces use [compare-and-swap](release-static-surfaces.md#static-surfaces) plus
anonymous read-back.

### Bootstrap the first registry base

One-time setup for a new empty surface so the first release does not
self-authorize its CAS parent:

1. Create empty topology (`aos hub registry create` or static `.aos-surface`).
2. Plan via [`new --first-release --source-registry`](release-commands.md#plan-a-registrys-first-release).
3. Author one `aos.release.registry-bootstrap-intent/v1` per environment and
   threshold-sign identical bytes with `release-evidence` (`aos-release-signer sign-evidence`):

   ```json
   {"schema_version":"aos.release.registry-bootstrap-intent/v1","environment":"staging","deployment_id":"staging-2026-09","registry":"andyl/experimental","base_commit":"<plan base_commit>","plan_digest":"sha256:<plan digest>","authority_id":"andyl-release-evidence","approved_at":"2026-10-02T12:00:00Z"}
   ```

4. Export root commit (`apr origin upload --registry <alias> --upload-url file:///.../base-registry-surface`).
5. Run `step bootstrap` for `staging` (`$WORK/bootstrap/staging`) then `production`
   (`$WORK/bootstrap/production`), copy the clean clone to
   `$WORK/inputs/source-registry/`, and continue with `advance`:

```sh
aos maintain release step bootstrap --plan "$WORK/plan.json" --registry-surface base-registry-surface \
  --environment staging --signed-intent approvals/staging-bootstrap-1.json \
  --approval-key evidence-1=/media/keys/evidence-1.pub --config /etc/aos-release/maintainer.toml --output "$WORK/bootstrap/staging"
```

Refuses non-empty surfaces, checks surface identity before/after upload, runs
full + ranged public read-back, and writes `bootstrap-evidence.json`.

### Publish to a destination

Dispatches on `hub` or [static](release-static-surfaces.md#static-surfaces).
Staging (`build` profile) rejects `--evidence`/`--predecessor-receipt`;
production requires the staging receipt, signed qualification, and fresh fitness
attestations (`--fitness` or `--config`):

```sh
aos maintain release step publish --to production/candidate --bundle release-bundle \
  --journal release-staging-candidate/release-journal.jsonl --surface production-candidate-surface \
  --trusted-root-key root-2026=/media/keys/root-2026.pub --trusted-key release-2026=/media/keys/release-2026.pub \
  --receipt-key production-hub-2026=/media/keys/production-hub-2026.pub \
  --predecessor-receipt release-staging-candidate/receipt.json --predecessor-receipt-key staging-hub-2026=/media/keys/staging-hub-2026.pub \
  --evidence qualification-candidate-staging --qualification-key qualifier-2026=/media/keys/qualifier-2026.pub \
  --fitness /var/lib/aos-release-coordinator/fitness --output release-production-candidate
```

Verifies bundle, threshold, `after` prerequisites, TUF chain, surface identity,
and full + ranged anonymous read-back (re-verifying without re-uploading when
already present). Keep staging and production credentials separate; Hub auth
follows [Hub credentials](release-maintainer-machine.md#hub-credentials). Emits
`receipt.json` and successor `release-journal.jsonl`.

### Run the native qualification matrix

Install each Linux host's reviewed assessment at
`/etc/aos-release/qualification-assessments/<target-id>.json` (matching
`environment_profile_digests` from `step qualification cases --to <dest>`).
Adapters read one canonical request on stdin, write
`aos.release.qualification-executor-response/v1` on stdout, and hash-verify
public downloads (plus `--predecessor-bundle` for image updates).

```sh
aos maintain release step qualify-run --to production/candidate --phase staging --bundle release-bundle \
  --staging-receipt release-staging-candidate/receipt.json --predecessor-bundle /srv/aos-release/qualification-snapshot/bundle \
  --executor x86_64-linux=/run/aos-release/executors/x86_64-linux --executor-identity x86_64-linux=linux-x86-v1 \
  --authority-executable /run/aos-release/signers/qualification --authority-key qualifier-2026=/media/keys/qualifier-2026.pub \
  --executor-nonce <64-hex> --authority-nonce <64-hex> --qualified-at now --prepare-only --output qualification-prepared
```

Review `qualification-prepared/qualification-report.json`, then rerun without
`--prepare-only`/`--predecessor-bundle` using `--report-input` and repeatable
`--review-receipt`
([collect, review, and sign](qualification-results.md#collect-review-and-sign)).
`rollout` adds `--ring N --prior-generation G --journal`; `complete` adds
`--journal` against `--publication-receipt`.

### Advance a planned channel ring

1-indexed rings in profile order; requires previous ring's `observe_seconds`
elapsed and (when gated) a signed `rollout` report:

```sh
aos maintain release step channel advance --to production/stable --ring 2 --prior-generation 7 \
  --qualification qualification-stable-rollout-2 --bundle release-bundle \
  --journal release-stable-ring-1/release-journal.jsonl --publication-receipt release-production-stable/receipt.json \
  --channel-receipt release-stable-ring-1/channel-receipt.json --output release-stable-ring-2
```

Omit `--qualification` for `build`/`smoke`; static surfaces may omit
`--prior-generation`. Commits generation/frontier/partitions atomically
([channels and receipts](release-static-surfaces.md#channels-and-receipts)),
reads public partitions back, and appends `rolling` (or `complete` on the final
ring of non-`soak` destinations).

### Complete a rollout

`soak` destinations only (no surface mutation or token). Collect threshold
`aos.release.completion-receipt/v1` approvals via `review` plus the post-soak
`complete` qualification report:

```sh
aos maintain release step channel complete --to production/stable --qualification qualification-stable-complete \
  --bundle release-bundle --journal release-stable-ring-4/release-journal.jsonl \
  --publication-receipt release-production-stable/receipt.json --channel-receipt release-stable-ring-1/channel-receipt.json \
  --completion-receipt approvals/completion-release-evidence-1.json --output release-stable-complete
```

Verifies every ring receipt with zero generation gaps, checks public partitions,
verifies identical completion bytes across signers, and appends `rolling → complete`.

### Inspect a captured journal

```sh
aos maintain release step status --journal release-stable-complete/release-journal.jsonl --plan plan.json
```

Verifies hash chains, transitions, and pending destinations offline without Nix
or network access.
