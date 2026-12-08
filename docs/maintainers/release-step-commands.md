# Release step commands

Reference for `aos maintain release step`, the fail-closed low-level operations
driven by [release commands](release-commands.md). Use these steps for manual
recovery, offline verification, qualification snapshots, and evidence audit;
run `aos maintain release step <subcommand> --help` for full flag syntax. Part
of the [canonical release coordinator](canonical-releases.md) reference.

## Step commands

Every `step` subcommand takes explicit inputs, verifies everything it consumes,
and writes new outputs atomically without replacing existing paths.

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

`aos maintain release new` derives the request automatically. For manual
planning, supply a canonical `aos.release.plan-request/v1` JSON object (unknown
and duplicate fields fail closed) with: release ID, calendar version/class,
authorized registry ([`registries.md`](registries.md)) with exact base commit
and generation, protected source branch, unused source tag, contributor
authorization summary SHA-256 (separate public file; never commit private
records), decisions for both Linux image targets, signer roles/thresholds,
supported [staging/production surface pair](release-static-surfaces.md#supported-surface-pairs),
contract-matching destinations, change scope, profile overrides, retention
policy, and policy digests.

Package eligibility is derived from recipe `platformSupport` via
[`pkgs/_target-policy.nix`](../../pkgs/_target-policy.nix) (packages across all
four `{x86_64,aarch64}-{linux,darwin}` platforms; disk images for Linux only).
Any `soak` destination rejects blocked cells. Platforms in
[`qualification/deferred-platforms.nix`](../../qualification/deferred-platforms.nix)
(currently empty) block package cells with `platform-release-deferred`, require
blocked/not-applicable image cells binding a retained deferral-note digest, and
forbid `soak`:

```json
{"platform": "aarch64-linux",
 "decision": {"state": "blocked",
              "required_work": "Release aarch64-linux images in a later edge release.",
              "failure_evidence": "sha256:<digest of the retained deferral note>"}}
```

### Generate the plan

Run from a clean checkout on the designated maintainer host:

```sh
aos maintain release step plan --request release-request.json \
  --contributor-authorization contributor-authorization.json \
  --predecessor-manifest predecessor/bundle/release-manifest.json --output release-plan.json
```

- **Change scope & overrides:** `--predecessor-manifest` computes change scope
  (omitting it marks every target affected). For
  [profile overrides](qualification.md#profile-overrides), pass repeatable
  `--override DIR` and `--override-key KEY_ID=PATH`.
- **Source branch & tag:** Checkout must equal the protected branch head (or,
  with an accepted override, a reviewed `<prefix>hotfix-*` branch reachable
  from it; prefix resolves from `--branch-prefix`, `AOS_BRANCH_PREFIX`,
  maintainer `branch_prefix`, or git config `aos.branchPrefix` /
  `spice.branchCreate.prefix` / `github.user`). Source tag must be unused,
  except main and experimental edge releases of the same version share one
  `release/<version>` tag on the same protected commit.
- **Immutability:** Read-only except `--output`, refuses dirty checkouts, never
  overwrites; its SHA-256 binds every later step.

### Create a first qualification predecessor

When a registry has no prior signed release, build one retained, non-public
qualification snapshot from an older protected commit and calendar version.
Omit `qualification_predecessor` and set these reserved request fields
(retaining all other required fields):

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
`tuf`, `timestamp refresh`, and `compose-surface` with normal contract
authorities. Do **not** run `bootstrap`, `publish`, `qualify-run`, `record`,
`timestamp publish`, or `channel` (they reject snapshots before surface
effects). Verify offline (`aos --json maintain release step verify ... >
qualification-snapshot-verification.json`) and copy `verification.release_id`
and `verification.manifest_digest` into the first public plan's
`qualification_predecessor`. Retain the closed bundle, journal, verification
JSON, keys, and tag so image update executors can re-verify exact bytes.

### Build the frozen package matrix

```sh
aos maintain release step build --plan release-plan.json --output release-build --started-at 2026-09-03T10:00:00Z
```

Realizes exact frozen named outputs, refuses deriver/store-path drift, binds
upstream source NARs (or protected repo source for internal packages), and
writes `release-plan.json`, `evidence/build-report.json`,
`evidence/sbom.spdx.json`, and `release-journal.jsonl`.

- **Production tier (`andyl/main`):** runs Nix `--check` on every planned
  derivation; `step assemble` accepts only `reproduced` outputs (nondeterminism
  evidence on one maintainer machine, not an independent SLSA builder).
- **Testing tier (`andyl/experimental` and epochs):** skips `--check` and
  records `not-checked` (`step assemble` accepts `not-checked`/`not-reproduced`).

### Exercise an external signer

Signing steps take `--signer-executable` (`--authority-executable` for
`qualify-run`, `--executable` for `signer invoke`) and `--signer-config`
(forwarded via `AOS_RELEASE_SIGNER_CONFIG`). Executables must be absolute,
single-linked (read-only Nix store files may share optimization links), and not
group/world-writable.

`sign-exchange-v1` sends `aos.release.signer-exchange/v1\0` + length-prefixed
canonical request JSON + payload bytes on stdin, and expects
`aos.release.signer-exchange-response/v1\0` + response JSON + transformed bytes
(`0` length for detached signatures) on stdout. The coordinator checks request
digest, role, operation, key ID, provider revision, public material digest, and
Ed25519 signature, and never passes private-key paths.

```sh
aos maintain release step signer invoke --executable /opt/aos-signers/bin/provider-adapter \
  --request request.json --payload payload.json \
  --trusted-key release-2026=/media/keys/release-2026.pub --verification-identity device-slot-7 --output response.json
```

#### File-backed signer for registries without an HSM

`aos-release-signer` (bundled in `release-tooling` and on `PATH` inside
`nix develop .#release`) implements `sign-exchange-v1` for file-custody
deployments (`andyl/experimental`). Leave `[signer] executable` unset and set
`[signer] config` to the restricted JSON config mapping key IDs to private
keys, allowed roles, and pinned verification identities (never place config or
private keys in the repo or Nix store).

Signs Ed25519 requests in-process, OpenSSH SSHSIG (`registry`/`provenance`),
RSA PCR policies/recovery manifests, and delegates Authenticode/kernel modules
to configured `sbsign`/`openssl` tools (`verification_material_digest` is the
SHA-256 of the configured public file or trust line). Helpers:
`aos-release-signer show` (list public identities) and
`aos-release-signer sign-evidence --key-id KEY --payload intent.json --output approval.json`
(wrap canonical approvals in `aos.hub.signed-release-evidence/v1`).

### Finalize each Linux image

Invoke once for `x86_64-linux` and once for `aarch64-linux` (Darwin has no
images):

```sh
aos maintain release step finalize-image --plan release-plan.json --assembly /nix/store/…-unsigned-assembly \
  --signer-key secure-boot-db=db-2026 --signer-key kernel-module=module-2026 --signer-key pcr-policy=pcr-2026 \
  --work /var/lib/aos-release/2026.9.0/x86_64-linux
```

`--work` must be an absolute nonexistent path (created `0700`). Captures inputs
no-follow, pins helper executables to owning store NAR hashes, binds each
signer request with a fresh 256-bit nonce, and accepts disk formats only after
raw, QCOW2, stream-optimized VMDK, and dynamic VHD reconstruct identical
logical GPT bytes. Emits `WORK/finalized` (`unsigned-image-assembly.json`,
`finalized-image-set.json`, and artifacts); failures leave no `finalized/`.

### Prepare and finalize the isolated registry

Author once (`step prepare-registry`), review `aos.registry-release-transaction/v1`
and the uncommitted clone diff without editing either, then sign and commit
(`step finalize-registry`):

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

- **Review & immutability:** Source clone must be clean at the exact plan base
  without the release tag. When a profile requires transaction review, `advance`
  pauses until `--accept-transaction`. Finalization revalidates plan, build
  report, OCI input, store graph, base ref, and catalog/store-graph/policy
  digests before requesting Git signatures, and never mutates the authoring ref.
- **Outputs & support:** Each package/platform coordinate must have one `out`
  output; extra outputs bind in `named_outputs` with their own store-graph and
  cache roots. Optional `support` writes `registry.toml` `[support]` for the
  release's own train (and rolling `default` only from the newest train). Omit
  container flags when no OCI artifact applies.
- **Signing & catalog TUF:** Provenance (`aos-package-provenance-dsse-v1`),
  Git commit/tag (`git`), and catalog TUF (`aos-registry-tuf-v1`) use single-key
  threshold-1 `<local-alias>:Ed25519:<base64>` trust lines (`andyl` or
  `andyl-experimental`). Catalog TUF enforces monotonic role version floors
  across all published tags, including hotfixes on older release lines.

### Generate and sign the static cache

```sh
aos maintain release step finalize-cache --plan release-plan.json \
  --build-report release-build/evidence/build-report.json --registry "$WORK/registry" \
  --cache-key cache-2026=/media/trust/cache-2026.pub --verification-identity provider-cache-slot \
  --priority 40 --jobs 8 --output "$WORK/cache"
```

Verifies every built coordinate in the finalized isolated registry, expands the
blessed store-graph closure, writes deterministic compressed NARs, signs each
canonical Nix fingerprint under the single threshold-1 `cache` role, verifies
every returned signature, and atomically publishes `--output`.

### Publish the downstream toolchain closures

Downstream flakes consume compilers and build tools from the published cache
([`lib/downstream-toolchains.nix`](../../lib/downstream-toolchains.nix);
[toolchain set](../engineering/downstream/flake-api.md#toolchain-set)). Every
member is a public package planned on both Linux platforms (`aarch64-linux` via
`crossSystem` from `x86_64-linux`) and enforced by
`checks.downstream.toolchain-release`.

After publishing, verify from the clean planned checkout that an empty store
realizes both Linux platforms with zero local builds:

```sh
store=$(mktemp -d)
nix run .#toolchain-cache-check -- --realise --store "$store" -- \
  --option substituters https://cdn.aos.staging.andyl.org/andyl/experimental/ \
  --option trusted-public-keys "$CACHE_PUBLIC_KEY"
chmod -R u+w "$store" && rm -rf "$store"
```

### Close and sign the bundle

Prepare canonical `aos.release.advisory-disposition/v1` binding plan and SBOM
(`unresolved_advisories` must be empty for `andyl/main`; `andyl/experimental`
accepts listed unresolved advisories; see [dependency advisories](dependency-advisories.md)):

```json
{"authority_id":"release-security-review","plan_digest":"sha256:...","reviewed_at":"2026-09-03T13:30:00Z","sbom_digest":"sha256:...","schema_version":"aos.release.advisory-disposition/v1","sources":[{"name":"osv","snapshot":"sha256:..."}],"unresolved_advisories":[]}
```

Run `step assemble` (verifies every narinfo signature, compressed/uncompressed
NAR hash, transitive `authenticated-by` closure, finalized images, and OCI
graph; preserves finalized author `HEAD` at `evidence/registry-head` while
setting `registry/HEAD` to `registry_base_commit` so discovery stays pinned
until channel advance; keeps TUF outside the manifest payload) then
`step finalize` (threshold-signs the manifest envelope and appends the
`finalized` journal entry):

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

For asynchronous multi-party finalization, pass `step finalize --prepare-only`
to emit `aos.release.threshold-signing-request/v1`, collect verified
`aos.release.signature-share/v1` files via `step sign-share --request ...
--key-id ... --config ... --output share.json`, and rerun `step finalize` with
repeatable `--signature-share PATH`.

### Verify a captured bundle offline

On any offline machine with independently obtained public keys (never keys
copied only from the bundle):

```sh
aos maintain release step verify ./release-bundle --trusted-key release-2026=/media/keys/release-2026.pub --journal ./release-journal.jsonl
```

Streams artifact digests, rejects links/hard-links/path-escapes/non-canonical
JSON/digest mismatches/incomplete matrices, and validates journal ordering
(including destination `after` prerequisites).

### Construct immutable TUF metadata

Run after `step finalize` (and after `step record` on production surfaces) with
an independently trusted root (plus predecessor root on rotation):

```sh
aos maintain release step tuf --plan release-plan.json --bundle finalized/bundle \
  --root 12.root.json --trusted-root-key root-1=/media/trust/root-1.pub --trusted-root-threshold 2 \
  --targets-version 43 --delegated-version 19 --snapshot-version 44 \
  --targets-expires 2027-09-03T00:00:00Z --delegated-expires 2027-09-03T00:00:00Z \
  --snapshot-expires 2026-12-03T00:00:00Z --now 2026-09-03T14:30:00Z --output finalized-tuf
```

Binds delegated targets to the exact signed `release-manifest.json` (and
`--release-record` on production) and re-verifies against root trust before
atomic rename. For asynchronous multi-party signing, run two `--prepare-only`
rounds: (1) emit `targets` + delegated requests and collect shares; (2) rerun
`--prepare-only --signature-share ...` to emit `snapshot-signing-request.json`;
(3) rerun `step tuf` with all shares (passing `--to <destination>` consistently).

### Compose the public release record

For the first production destination published on a surface (staging carries no
record; later destinations on the same surface reuse it), derive
`aos.release-record/v1` from verified staging evidence and pass it to
`step tuf --release-record` and `step compose-surface --release-record`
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
`step sign-share`), compose the closed surface, and publish:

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

Continuity (`--version` must equal prior + 1; expired prior timestamps remain
verifiable at issuance time so recovery never resets versions):

| Prior timestamp | Snapshot supplied | Valid new timestamp |
| --- | --- | --- |
| None (first publication on surface) | Any authorized snapshot | Version 1 |
| Names same snapshot | Same snapshot | Version `N+1` (freshness renewal) |
| Names older snapshot | Newer authorized snapshot | Version `N+1` (new release on surface) |

On a Hub surface, `timestamp publish` uploads an invisible preparing
publication and reserves the next version atomically via RPC (safe to retry on
lost response); on a static surface it uses
[compare-and-swap](release-static-surfaces.md#static-surfaces) followed by full
anonymous read-back.

### Bootstrap the first registry base

One-time step for a new empty surface so the first release does not
self-authorize its compare-and-swap parent:

1. Create empty registry topology (`aos hub registry create` or static `.aos-surface`).
2. Plan via [`new --first-release --source-registry`](release-commands.md#plan-a-registrys-first-release).
3. Author one canonical `aos.release.registry-bootstrap-intent/v1` per
   environment (fixed `authority_id` and `approved_at`) and threshold-sign
   identical bytes with `release-evidence` (`aos-release-signer sign-evidence`):

   ```json
   {"schema_version":"aos.release.registry-bootstrap-intent/v1","environment":"staging","deployment_id":"staging-2026-09","registry":"andyl/experimental","base_commit":"<plan base_commit>","plan_digest":"sha256:<plan digest>","authority_id":"andyl-release-evidence","approved_at":"2026-10-02T12:00:00Z"}
   ```

4. Export root commit (`apr origin upload --registry <alias> --upload-url file:///.../base-registry-surface`).
5. Run `step bootstrap` for `staging` (`$WORK/bootstrap/staging`) then
   `production` (`$WORK/bootstrap/production`), copy the clean clone to
   `$WORK/inputs/source-registry/`, and continue with `advance`:

```sh
aos maintain release step bootstrap --plan "$WORK/plan.json" --registry-surface base-registry-surface \
  --environment staging --signed-intent approvals/staging-bootstrap-1.json \
  --approval-key evidence-1=/media/keys/evidence-1.pub --config /etc/aos-release/maintainer.toml --output "$WORK/bootstrap/staging"
```

Refuses non-empty surfaces, checks surface identity before/after upload, runs
full + ranged public read-back, and writes `bootstrap-evidence.json`.

### Publish to a destination

Dispatches on surface kind (`hub` or
[static](release-static-surfaces.md#static-surfaces)). Staging (`build`
profile) rejects `--evidence` and `--predecessor-receipt`; production requires
the staging receipt, signed staging qualification, and fresh fitness
attestations (`--fitness` + live bindings, or `--config`):

```sh
aos maintain release step publish --to production/candidate --bundle release-bundle \
  --journal release-staging-candidate/release-journal.jsonl --surface production-candidate-surface \
  --trusted-root-key root-2026=/media/keys/root-2026.pub --trusted-key release-2026=/media/keys/release-2026.pub \
  --receipt-key production-hub-2026=/media/keys/production-hub-2026.pub \
  --predecessor-receipt release-staging-candidate/receipt.json --predecessor-receipt-key staging-hub-2026=/media/keys/staging-hub-2026.pub \
  --evidence qualification-candidate-staging --qualification-key qualifier-2026=/media/keys/qualifier-2026.pub \
  --fitness /var/lib/aos-release-coordinator/fitness --output release-production-candidate
```

Verifies bundle, threshold, `after` prerequisites, TUF chain, surface identity
before/after upload, and full anonymous read-back (including prefix/suffix HTTP
byte ranges). Keep staging and production credentials in separate steps; Hub
auth uses `--token`/`AOS_TOKEN`, `token_credential`, or auto-refreshed
`aos hub` login ([Hub credentials](release-maintainer-machine.md#hub-credentials)).
Re-verifies via read-back without re-uploading when the surface already holds
this release. Emits `receipt.json` and successor `release-journal.jsonl`.

### Run the native qualification matrix

Install each Linux executor host's reviewed assessment at
`/etc/aos-release/qualification-assessments/<target-id>.json` (matching
`environment_profile_digests` from `step qualification cases --to <dest>`).
Each platform adapter reads one canonical request on stdin, writes
`aos.release.qualification-executor-response/v1` on stdout (no extra
diagnostics), and hash-verifies anonymous public downloads (plus retained
`--predecessor-bundle` for image updates).

```sh
aos maintain release step qualify-run --to production/candidate --phase staging --bundle release-bundle \
  --staging-receipt release-staging-candidate/receipt.json --predecessor-bundle /srv/aos-release/qualification-snapshot/bundle \
  --executor x86_64-linux=/run/aos-release/executors/x86_64-linux --executor-identity x86_64-linux=linux-x86-v1 \
  --authority-executable /run/aos-release/signers/qualification --authority-key qualifier-2026=/media/keys/qualifier-2026.pub \
  --executor-nonce <64-hex> --authority-nonce <64-hex> --qualified-at now --prepare-only --output qualification-prepared
```

Review `qualification-prepared/qualification-report.json`, then rerun without
`--prepare-only`/`--predecessor-bundle` passing `--report-input` and repeatable
`--review-receipt`
([collect, review, and sign](qualification-results.md#collect-review-and-sign)).
`rollout` adds `--ring N --prior-generation G --journal` and `complete` adds
`--journal` against `--publication-receipt`. `--qualified-at now` resolves
after collection.

### Advance a planned channel ring

1-indexed rings in profile order; requires previous ring's `observe_seconds`
elapsed and (when the profile has a rollout gate) a signed `rollout` report:

```sh
aos maintain release step channel advance --to production/stable --ring 2 --prior-generation 7 \
  --qualification qualification-stable-rollout-2 --bundle release-bundle \
  --journal release-stable-ring-1/release-journal.jsonl --publication-receipt release-production-stable/receipt.json \
  --channel-receipt release-stable-ring-1/channel-receipt.json --output release-stable-ring-2
```

Omit `--qualification` for `build`/`smoke`; static surfaces may omit
`--prior-generation`. Commits generation/frontier/partitions atomically (Hub
transaction or static CAS; [channels and receipts](release-static-surfaces.md#channels-and-receipts)),
reads every selected public partition back, and appends `rolling` (marking
non-`soak` destinations `complete` on their final ring).

### Complete a rollout

Only for `soak` destinations (no surface mutation, no access token). Collect
threshold `aos.release.completion-receipt/v1` approvals via `review` plus the
post-soak `complete` qualification report:

```sh
aos maintain release step channel complete --to production/stable --qualification qualification-stable-complete \
  --bundle release-bundle --journal release-stable-ring-4/release-journal.jsonl \
  --publication-receipt release-production-stable/receipt.json --channel-receipt release-stable-ring-1/channel-receipt.json \
  --completion-receipt approvals/completion-release-evidence-1.json --output release-stable-complete
```

Verifies every planned ring receipt against the journal with zero generation
gaps, checks anonymous public partitions, verifies identical completion bytes
across signers, and appends `rolling → complete`.

### Inspect a captured journal

```sh
aos maintain release step status --journal release-stable-complete/release-journal.jsonl --plan plan.json
```

Verifies hash chains, transitions, and pending destinations offline without Nix
or network access.
