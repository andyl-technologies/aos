# `andyl/experimental` registry runbook

Routine operations for the public `andyl/experimental` hosted registry. It runs
only the `edge` channel (`staging/edge` `build` → `production/edge` `smoke`),
rehearses changes to the release mechanism ahead of `andyl/main`, and keeps all
signing material completely separate from `andyl/main`.

- **Custody & TUF:** Uses the bundled
  [file-backed signer](release-step-commands.md#file-backed-signer-for-registries-without-an-hsm)
  (no HSM) with separate 1-of-1 keys per TUF role (public keys in
  [`registry-experimental-public-keys.json`](registry-experimental-public-keys.json);
  custody/recovery records stay in restricted storage). `configured` means
  public keys/settings are loaded, not activated.
- **Endpoints:** Baked APM URL `https://cdn.aos.andyl.org/andyl/experimental/`
  (alias `andyl-experimental`); Hub API `https://aos.andyl.org`; OCI references
  `<host>/andyl/experimental/aos:<tag>` (`aos container publish` strips the
  `andyl/experimental/` prefix when recording the Hub repository). While a CDN
  attachment is pending, browse pages withhold setup commands; after activation
  only verified public OCI blob GETs redirect to CDN.
- Follow the shared [qualification contract](qualification.md) and
  [release checklist](release-checklist.md).

## Preconditions

1. Clean `origin/master` checkout on the designated maintainer machine and
   completed [contributor authorization](contributor-licensing.md).
2. Deployed/validated Hub builds in staging and production
   ([`aos-hub-deployment.md`](aos-hub-deployment.md)), or verified origin,
   read-back route, and `.aos-surface` for a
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

3. **Verify image signing authorities:** `aos-experimental` builds only
   `unsignedImageAssembly` and signs externally via `step finalize-image`. Keep
   Secure Boot db, kernel module, and PCR policy as three distinct keys (`PK`
   and `KEK` stay offline after generating deterministic `.auth` blobs):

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

Update `aos.system.version` in the experimental profile to the next calendar
SemVer (`YYYY.M.P-dev.YYYYMMDD.N`) via reviewed PR before planning. Committed
policy documents bound by the plan are
[`release-contributor-authorization.json`](release-contributor-authorization.json)
and [`release-retention-policy.md`](release-retention-policy.md)
(`restricted_operator_policy_digest` remains in operator custody).

### Qualification predecessor and first-release bootstrap

- **First public release only:** Land the `.0` profile revision on `master`,
  create and offline-verify the non-public
  [qualification snapshot](release-step-commands.md#create-a-first-qualification-predecessor)
  while `.0` is still `master` HEAD (`step plan` refuses non-HEAD commits), and
  only then land `.1` on `master`. Never upload the `.0` snapshot.
- Sign in to both `https://aos.staging.andyl.org` and `https://aos.andyl.org`
  with `aos hub login` ([Hub credentials](release-maintainer-machine.md#hub-credentials)),
  set `predecessor_bundle` to the verified snapshot (or prior release), and
  write `images.json`.
- For the epoch's first release, plan with `--first-release --source-registry`,
  then install the base on staging and production via
  [step bootstrap](release-step-commands.md#bootstrap-the-first-registry-base)
  (`$WORK/bootstrap/{staging,production}`) and copy the clean clone to
  `$WORK/inputs/source-registry/`. Later edge releases omit `--first-release`
  and `--source-registry`.

```sh
aos maintain release new --registry andyl/experimental \
  --version 2026.10.0-dev.20261002.1 --images images.json \
  --first-release --source-registry ~/.local/share/apm/registries/andyl-experimental

aos maintain release advance --to staging/edge
aos maintain release advance --to production/edge
```

### Deferred platforms

[`qualification/deferred-platforms.nix`](../../qualification/deferred-platforms.nix)
is currently empty, so edge releases ship both Linux platforms (the x86_64
maintainer closure includes the hosted QEMU TCG `aarch64` executor). If a
platform is deferred, its package cells block with `platform-release-deferred`,
`images.json` gives its image cell the
[blocked decision](release-step-commands.md#prepare-a-plan-request), and the
container bundle omits its manifest.

### OCI signing, staging, and clean-client verification

Externally sign the experimental OCI inputs with the active experimental
registry key (never a main key) and upload the immutable graph with
`--stage-only` before `prepare-registry`:

```sh
nix build .#container-aos-experimental-publication-inputs
openssh="$(nix build .#pkg-openssh --no-link --print-out-paths)"
aos container prepare-signature ./result --output container-signature.pae
"$openssh/bin/ssh-keygen" -Y sign -f "$ANDYL_EXPERIMENTAL_REGISTRY_KEY" \
  -n aos-container-signature-dsse-v1 container-signature.pae
aos container finalize-signature ./result \
  --signer "$ANDYL_EXPERIMENTAL_TRUST_KEY" \
  --signature container-signature.pae.sig --output final-experimental-container

aos container publish aos "$TESTING_OCI_REFERENCE" \
  --release final-experimental-container/container-release.json \
  --release-layout final-experimental-container/layout \
  --signature-input final-experimental-container/signature-input.json \
  --registry andyl/experimental --stage-only \
  --idempotency-key "experimental-${AOS_RELEASE_VERSION}-oci-stage" \
  --registry-origin "$TESTING_OCI_ORIGIN" --registry-token "$TESTING_OCI_TOKEN"
```

Place `final-experimental-container` in `$WORK/inputs/container/`. Never skip
`staging/edge` (`production/edge` requires staging smoke evidence). Once
`production/edge` is published and indexed, rerun `aos container publish`
without `--stage-only` using production Hub credentials and a new idempotency
key (never a generic OCI push).

After publication, verify from a clean client carrying only the baked anchor:

```sh
apm update --registry andyl-experimental
apm search aos --registry andyl-experimental
```

Boot the published disk image and run the OCI image to confirm
`/etc/aos/release-profile`, console/SSH/entrypoint warnings, and
`AOS_REGISTRY=andyl/experimental` in `/etc/os-release`. For routine package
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

TUF, release-evidence, qualification, receipt, image, and cache keys rotate
separately. Other registry config updates (`--visibility`, `--crawl-policy`,
`--llms-txt-body`, `--clear-llms-txt`) use the same staging-first plan/apply
contract without authorizing release or key mutations.

## Destructive root reset, audit, and retirement

If experimental history or trust root must be replaced: never overwrite bytes
behind `andyl/experimental`. Stop releases, archive public evidence, pick a new
epoch identity (`andyl/experimental-v2` / `andyl-experimental-v2`), mint fresh
keys (never signed by the old root), update the profile and rebuild artifacts,
bootstrap and qualify the new epoch in staging then production, verify mutual
rejection with old images, and delete the retired Hub row via `aos hub registry
delete plan/apply` (staging and production independently; reconcile retained
object storage separately).

Audit retained bundles offline with `aos maintain release step verify`. Fix bad
edge releases forward with a new immutable release; use
[`aos-hub-backup-recovery.md`](aos-hub-backup-recovery.md) or an approved new
epoch reset for Hub state loss.
