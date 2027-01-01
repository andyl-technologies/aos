# `andyl/experimental` registry runbook

Routine operations for the public `andyl/experimental` hosted registry. It runs
only the `edge` channel (`staging/edge` `build` → `production/edge` `smoke`),
rehearses changes to the release mechanism ahead of `andyl/main`, and keeps all
signing material completely separate from `andyl/main`.

- **Custody & TUF:** Uses the bundled
  [file-backed signer](release-step-commands.md#file-backed-signer-for-registries-without-an-hsm)
  (no HSM) with separate 1-of-1 keys per role — including `SignerRole::Container`
  for unified OCI DSSE attestations (public keys in
  [`registry-experimental-public-keys.json`](registry-experimental-public-keys.json);
  custody/recovery records stay in restricted storage). `configured` means
  public keys/settings are loaded, not activated.
- **Canonical identities:** Versions follow strict CalVer-SemVer
  `YYYY.M.P-dev.<YYYYMMDD>.<N>` (no leading `v`, no zero-padded components, no
  `+build`), automatically deriving release ID `release-<version>`, Git source
  tag `release/<version>`, and OCI tag `<version>`.
- **Endpoints & direct-to-R2 uploads:** Baked APM URL
  `https://cdn.aos.andyl.org/andyl/experimental/` (alias `andyl-experimental`);
  Hub API `https://aos.andyl.org`; OCI references
  `<host>/andyl/experimental/aos:<tag>`. In hybrid deployments,
  `HUB_HYBRID_UPLOAD_MODE=direct` uses the declarative, secret-free
  `HUB_DIRECT_UPLOAD_PROFILE_FILE` (`checksum_algorithm: "sha256"`) paired with
  `HUB_DIRECT_UPLOAD_GUARD_KEY_FILE` ([configure direct uploads](../users/aos-hub/direct-upload.md)):
  clients upload parts directly to R2 with signed `x-amz-content-sha256`
  (64-character lowercase hex SHA-256) checksums, and the Worker promotes
  verified private-stage objects into final keys via server-side
  `UploadPartCopy` under `HybridObjectGuard`. While a CDN attachment is
  pending, browse pages withhold setup commands; after activation only verified
  public OCI blob GETs redirect to CDN.
- Follow the shared [qualification contract](qualification.md) and
  [release checklist](release-checklist.md).

## Preconditions

1. Clean `origin/master` checkout on the designated maintainer machine and
   completed [contributor authorization](contributor-licensing.md).
2. Deployed/validated Hub builds in staging and production
   ([`aos-hub-deployment.md`](aos-hub-deployment.md) and
   [`aos-hub-hybrid-deployment.md`](aos-hub-hybrid-deployment.md)), or verified
   origin, read-back route, and `.aos-surface` for a
   [static surface](release-static-surfaces.md#static-surfaces).
3. Verified backups ([`aos-hub-backup-recovery.md`](aos-hub-backup-recovery.md))
   unless performing an approved empty rebuild.
4. Load only experimental credentials (never `andyl/main` keys or production
   Hub tokens during authoring/staging). Experimental destinations require no
   fitness attestations.

Record commit, surface identities, registry base commit/generation, root epoch,
operator, UTC start, and version in the operation log.

## Inspect live state

Run before and after every mutation (repeat against `https://aos.staging.andyl.org`
for staging passes; treat mirrors/cache stacks as part of the recovery
inventory per [registry hosting](../users/registry/hosting.md)):

```sh
aos hub registry show --hub https://aos.andyl.org andyl/experimental
aos hub registry releases --hub https://aos.andyl.org andyl/experimental
aos hub registry cache-stack show --hub https://aos.andyl.org andyl/experimental
aos hub registry cache-stack validate --hub https://aos.andyl.org andyl/experimental
aos hub registry mirror show --hub https://aos.andyl.org andyl/experimental
```

## Create epoch one and image authorities

The epoch-one image pins this public anchor (never regenerate a different key
under an already-published identity; verify the restored private key via
`ssh-keygen -y` before loading):

```text
andyl-experimental:Ed25519:AAAAC3NzaC1lZDI1NTE5AAAAIPYTer3cRwGWxUbdiEA2FRYkWlY9YmSHkCRyZEKtCXp4
```

1. **Create the single-commit authoring clone** (for a future epoch, mint with
   `apr keys generate <id> --registry <alias>` first; `--roster-key` commits
   the provenance signer into the root commit):

   ```sh
   apr create andyl-experimental \
     --trust-key "$ANDYL_EXPERIMENTAL_TRUST_KEY" \
     --trust-key-id experimental-v1 \
     --roster-key andyl-experimental-provenance-v1="$ANDYL_EXPERIMENTAL_PROVENANCE_TRUST_KEY" \
     --key "$ANDYL_EXPERIMENTAL_REGISTRY_KEY"
   ```

2. **Create Hub topology rows** (staging first, then production with its own
   access profile and idempotency key; creating the row publishes no base):

   ```sh
   aos hub registry create plan --hub https://aos.staging.andyl.org \
     --org andyl --name experimental --visibility public \
     --trust-key "$ANDYL_EXPERIMENTAL_TRUST_KEY" --if-version "" \
     --idempotency-key create-andyl-experimental-v1-plan
   aos hub registry create apply --hub https://aos.staging.andyl.org \
     --plan-id <plan-id> --confirm-hash <effect-manifest-hash> \
     --idempotency-key create-andyl-experimental-v1-apply --yes
   ```

3. **Verify signing authorities:** `aos-experimental` builds only
   `unsignedImageAssembly` and signs externally via `step finalize-image`. Keep
   Secure Boot db, kernel module, and PCR policy as three distinct keys (`PK`
   and `KEK` stay offline after generating deterministic `.auth` blobs), and
   bind `SignerRole::Container` in the signer config for unified OCI container
   DSSE signing over `sign-exchange-v1`:

   | Custody file | Public half in repo | Signer key ID |
   | --- | --- | --- |
   | `image/db.{key,crt}` | `systems/andyl-experimental-authorities/db.crt` | `andyl-experimental-secure-boot-db-v1` |
   | `image/modsign.{key,crt}` | `systems/andyl-experimental-authorities/modsign.crt` | `andyl-experimental-kernel-module-v1` |
   | `image/pcr.key` | `systems/andyl-experimental-authorities/pcr.pem` | `andyl-experimental-pcr-policy-v1` |
   | `image/{PK,KEK}.key` | `systems/andyl-experimental-authorities/enrollment/*.auth` | offline only |
   | `provenance/andyl-experimental-provenance-v1` | registry roster trust line | `andyl-experimental-provenance-v1` |

   Confirm the bundled signer resolves every role:
   `nix develop .#release -c aos-release-signer --config /etc/aos-release/signer.json show`.

## Publish the first or a later edge release

Pass the target calendar SemVer (`YYYY.M.P-dev.<YYYYMMDD>.<N>`) via `--version`
to `aos maintain release new` or `aos maintain release run`. The release engine
plumbs `--argstr releaseVersion <version>` into `default.nix`, stamping
unsigned image assemblies and OCI container release inputs with the planned
version automatically without editing `modules/profiles/experimental-release.nix`.
Committed policy documents bound by the plan are
[`release-contributor-authorization.json`](release-contributor-authorization.json)
and [`release-retention-policy.md`](release-retention-policy.md)
(`restricted_operator_policy_digest` remains in operator custody).

Sign in to both `https://aos.staging.andyl.org` and `https://aos.andyl.org`
with `aos hub login` ([Hub credentials](release-maintainer-machine.md#hub-credentials)).
Linux images and advisory dispositions are derived automatically by the
6-stage engine (`plan -> build -> sign -> publish -> verify -> promote`),
backed by `<work>/state.sqlite` and one canonical `<work>/journal.jsonl`.

### First release (generation 0)

For an empty registry epoch, pass `--first-release --source-registry <clone>`
to plan generation `0` directly without building any prior snapshot:

```sh
aos maintain release new --registry andyl/experimental \
  --version 2026.10.0-dev.20261002.1 \
  --first-release --source-registry ~/.local/share/apm/registries/andyl-experimental
```

Install the base on staging (`$WORK/bootstrap/staging`) then production
(`$WORK/bootstrap/production`) via
[step bootstrap](release-step-commands.md#bootstrap-the-first-registry-base),
copy the clean clone to `$WORK/inputs/source-registry/`, and drive the release:

```sh
aos maintain release run --to staging/edge
aos maintain release run --to production/edge
```

### Subsequent edge releases (incremental fast path)

Set `predecessor_bundle` in maintainer config to the prior verified release
bundle, place the clean base authoring clone at `$WORK/inputs/source-registry/`
(after Stage 1 freezes the plan, or when `run` pauses for it), and drive both
destinations with `aos maintain release run`:

```sh
aos maintain release run --version 2026.10.0-dev.20261003.1 --to staging/edge
aos maintain release run --to production/edge
```

Incremental cuts automatically enable the fail-closed fast path (pass
`--no-delta-reuse` to opt out):

- **Local reuse:** Parallel Nix plan evaluation, verified predecessor `.narinfo`
  reuse in `finalize-cache`, and cryptographically verified unchanged finalized
  image reuse in `finalize-image`.
- **Delta Hub publication:** `BeginDeltaRegistryPublication` clones unchanged
  verified objects from `parent_publication_id` server-side in SQL and transfers
  only changed objects over the wire, checking exact canonical
  `expected_inventory_digest` parity before sealing.
- **Deterministic index convergence:** `CommitRegistryPublication` creates a
  durable `registry_index_jobs` record, executes bounded inline synchronous
  indexing for small delta publications (up to 500 changed objects / 25 s), and
  the client polls `GetRegistryIndexStatus` until the signed index is fresh.

### Unified OCI container publication and deferred platforms

Planned `ContainerPlan` targets in `plan.json` are signed automatically during
Stage 3 (`sign`) over `sign-exchange-v1` using `SignerRole::Container` (SSHSIG
namespace `aos-container-signature-dsse-v1`), installed atomically at
`$WORK/containers/<repo>/<image>/finalized/`, staged as immutable graph objects
during publication, and promoted atomically inside `AdvanceReleaseChannel`
(`:<version>` and `:edge` update in the same checked transaction as the channel
advance). Standalone `aos container publish` remains available for ad-hoc
container publishing outside canonical releases. Never skip `staging/edge`
(`production/edge` requires staging smoke evidence).

[`qualification/deferred-platforms.nix`](../../qualification/deferred-platforms.nix)
is currently empty, so edge releases ship both Linux platforms (the x86_64
maintainer closure includes the hosted QEMU TCG `aarch64` executor). If a
platform is deferred, its package cells block with `platform-release-deferred`,
auto-derived image planning records its blocked decision (or use `--images PATH`
for an explicit override), and the container bundle omits its manifest.

### Clean-client verification

After publication and promotion complete, verify from a clean client carrying
only the baked anchor:

```sh
apm update --registry andyl-experimental
apm search aos --registry andyl-experimental
```

Boot the published disk image and pull/run both `:<version>` and `:edge` OCI
tags to confirm `/etc/aos/release-profile`, console/SSH/entrypoint warnings,
and `AOS_REGISTRY=andyl/experimental` in `/etc/os-release`. For routine package
source updates before cutting the next edge release, follow
[Upgrade packages with `aos maintain`](package-upgrades.md).

## Rotate keys without resetting trust

1. Generate and add the overlap key in APR:
   `apr keys generate <new-id> --registry andyl-experimental --add`.
2. Update Hub publication trust with the complete overlap set (staging first,
   then production) using exact `--if-version` from `registry show`:

   ```sh
   aos hub registry update plan --hub https://aos.andyl.org andyl/experimental \
     --trust-key "$OLD_TRUST_KEY" --trust-key "$NEW_TRUST_KEY" \
     --if-version <ver> --idempotency-key overlap-andyl-experimental-keys-plan
   aos hub registry update apply --hub https://aos.andyl.org \
     --plan-id <plan-id> --confirm-hash <hash> \
     --idempotency-key overlap-andyl-experimental-keys-apply --yes
   ```

3. Publish an overlap release, verify a clean client learns the new key from
   the old anchor, then retire the old key in APR and remove it from Hub in a
   second reviewed `registry update` plan/apply.

TUF, release-evidence, qualification, receipt, image, container, and cache keys
rotate separately. Other registry config updates (`--visibility`,
`--crawl-policy`, `--llms-txt-body`, `--clear-llms-txt`) use the same
staging-first plan/apply contract without authorizing release or key mutations.

## Destructive root reset, audit, and retirement

If experimental history or trust root must be replaced: never overwrite bytes
behind `andyl/experimental`. Stop releases, archive public evidence, pick a new
epoch identity (`andyl/experimental-v2` / `andyl-experimental-v2`), mint fresh
keys (never signed by the old root), update the profile and rebuild artifacts,
bootstrap (`--first-release`) and qualify the new epoch in staging then
production, verify mutual rejection with old images, and delete the retired Hub
row via `aos hub registry delete plan/apply` (staging and production
independently; reconcile retained object storage separately).

Audit retained bundles offline with `aos maintain release step verify`. If an
edge rollout must stop, run `aos maintain release halt --to production/edge
--reason "..."` and fix forward with a strictly higher release via
`aos maintain release revert --bad release-<version> --to-commit <sha>`; use
[`aos-hub-backup-recovery.md`](aos-hub-backup-recovery.md) or an approved new
epoch reset for Hub state loss.
