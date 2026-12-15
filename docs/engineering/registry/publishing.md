# Registry publishing pipeline

This page covers the `apr` producer pipeline end to end: turning a build commit
into a signed, packed, fetchable bare sha256 Git registry over dumb HTTP,
including unpublished release stages, atomic upload ordering, and channel
rollout. See [`http-layout.md`](http-layout.md) (paths and CDN TTLs),
[`packs-and-deltas.md`](packs-and-deltas.md) (delta graph and zstd),
[`signing-and-trust.md`](signing-and-trust.md) (keys, tags, and name-binding),
[`versioning-and-channels.md`](versioning-and-channels.md) (256-partition
rollout), [`release-stages.md`](release-stages.md) (candidate staging), and
[`implementation.md`](implementation.md) (module map).

---

## 1. Two-phase mental model and release stages

Publishing is the asymmetric-cost half of the design: the producer pays once
(full packs, thin deltas, zstd compression, static narinfos) so every consumer
fetches cheaply. Public origin uploads have two strictly ordered halves:

1. **Materialize and upload immutable artifacts first:** build the release
   commit, create and sign the semver tag, write loose objects to root
   `/objects/`, build full/delta packs and per-release `objects/info/packs`,
   and upload static NAR cache payloads (if any). Content-addressed sha256
   objects are immutable and idempotent to retry.
2. **Flip mutable pointers last:** regenerate `HEAD`, `info/refs`,
   `objects/info/packs`, and `objects/info/alternates`; advance
   `refs/heads/<channel>` to the frontier; and update the signed
   `/channels/<name>/00..ff` partition tags.

```mermaid
flowchart LR
    A[Author candidate] --> B[Immutable artifacts and inventory]
    B --> C[Upload candidate bytes]
    C --> D[Inspect exact stage revision]
    D --> E[Finalize release visibility]
    E --> F[Publish release pointers]
    F --> G[Promote channel partitions]
```

**Release stages:** `apr release <version> --stage <id>` stops after uploading
immutable candidate bytes and retaining a revision-checked inventory, leaving
the default public catalog and channel partitions untouched (`apr stage
list/show/discard` inspect or discard it; `--from-stage <id> --stage-revision
<N>` finalizes the reviewed revision; staging rejects channel convenience
flags). Maintainer branches hold authoring workspaces while configured channel
names reserve `refs/heads/<channel>` for published frontiers. Note that a known
ref, digest, or cache URL can still serve uploaded candidate bytes. See
[operator examples](../../users/registry/publishing.md#upload-an-unpublished-candidate)
and [`release-stages.md`](release-stages.md).

AOS-specific release planning and qualification run through `aos maintain
release` (`advance --stop-after-upload` and `publish --to <destination>`);
there is no `aos release` command.

---

## 2. Producer commands (`apr`) and `--dry-run`

`apr` is a standalone binary (`RegistryCommand` in
[`commands.rs`](../../../crates/registry/aos-registry-authoring/src/commands.rs))
backed by handlers in
[`registry_ops/`](../../../crates/registry/aos-registry-authoring/src/registry_ops/)
(re-exported by
[`registry_ops.rs`](../../../crates/registry/aos-registry-authoring/src/registry_ops.rs)).
All Git operations run in-process via libgit2 (`aos_registry_client::registry::git` and `aos_registry_client::registry::repo`).

**`--dry-run` barrier:** Every mutating `apr` subcommand accepts `--dry-run`
(`apr release` takes `--dry-run` after the subcommand; read-only subcommands
reject it). Validation runs normally and stops before the first mutation,
enforced by a process-wide barrier in
`crates/registry/aos-registry-client/src/dry_run.rs` that blocks any mutating
Git operation (allowing only read-only `git fetch` for change-request previews).

| Command | Module | Behavior |
|---|---|---|
| `apr create <name> [--remote URL] [--trust-key ...] [--roster-key id=key ...] [--key \| --key-id]` | `lifecycle.rs` | Creates sha256 repo (`HEAD → refs/heads/stable`), `packages/`, `registry.toml`, schema-1 `keys.toml`, initial signed commit (when seeded), and dumb-HTTP indexes. |
| `apr keys generate <id> [--add] [--no-commit]` | `trust.rs` | Mints Ed25519 keypair in-process via `aos-sshsig` (no `ssh-keygen`), writes `0600` private key under `apm/keys/<registry>-<id>.key`, records `[registry.signing_keys]`, optionally adds to `keys.toml` via signed commit. |
| `apr keys list/add/retire` | `trust.rs` | Lists or updates `keys.toml` via signed commit (`retire` requires a different surviving key, preserves immutable semver tags, and fails closed on lost release trust unless `--no-resign`). |
| `apr publish <store-path> [...]` | `publish/` | Evaluates `DerivationInventoryV1`, requires `<store-path>` to be the exact primary output, and atomically commits metadata, generated docs, named outputs, subpackages, contract/selector bindings, provenance, and `store/` graph. Manual metadata / `--no-commit` are allowed only for `--sysroot` image entries. When `[registry] require_signed_ukis = true`, verifies primary/slot UKIs against active `sb-certs.toml` signers and local `sb-certs/db.pem`. |
| `apr commit <path>... --message <text>` | `workflow/` | Commits explicit registry-relative paths with the in-process SSH signer (refuses absolute/traversal paths and pre-staged index; requires active key whenever `keys.toml` is non-empty) and refreshes indexes. |
| `apr store bless/revoke/verify/backfill` | `store_commands.rs` | Manages the `store/` realisation graph (`bless` records local closure, `revoke` removes a blessed realisation, `verify --deep` checks local NAR hashes, `backfill` covers existing releases). |
| `apr tag <name>` / `apr sign <tag>` | `tags.rs` | `tag` creates an immutable SSH-Ed25519 annotated tag (semver tags also prepare release pack dirs); `sign` signs only non-release maintenance tags. |
| `apr channel init/advance/status` | `channels.rs` | Writes signed `/channels/<name>/00..ff` partition tags, bumps `refs/heads/<channel>` to the frontier, and reports rollout counts. |
| `apr cache generate` / `apr cache gc` | `crates/registry/aos-registry-authoring/src/registry_ops/distribution/cache.rs` | `generate` emits `nix-cache-info`, signed `.narinfo`, and `nar/*.nar.zst`, uploads to `--upload-url`, and can update `[caches]`; `gc` prunes aged internal cache pairs (default 30 days) and expired stage CAS objects past the 24-hour grace under the producer lock. |
| `apr origin upload --upload-url <backend>...` | `distribution/origin.rs` | Refreshes static Git indexes and uploads the full dumb-HTTP origin immutable-first, mutable-last. |
| `apr release <semver> [...]` | `release.rs` | Guarded end-to-end orchestrator under a local publisher lock: optional `apr publish`, internal cache staging + `[caches]` commit, AOS-TUF metadata, signed release commit/tag, full packs at `X.Y.0` + thin deltas, index refresh, optional channel update, and ordered upload. Supports `--stage`/`--from-stage`, `--dry-run`, `--no-skip`, `--resume`. |
| `apr push [--branch] [--set-upstream] [--force]` | `workflow/` | Pushes the authoring branch to `origin`. |

**Signed-UKI custody note:** `[registry] require_signed_ukis = true` is a
release gate. The in-build Secure Boot module copies signing keys into the Nix
store and is acceptable only for disposable dev/staging keys; production
releases must use `aos.boot.secureBoot.externalFinalization`
([Secure Boot](../boot/secure-boot.md)).

---

## 3. Pipeline stages and pack generation

Every mutating `apr` command refreshes `info/refs`, `objects/info/packs`, and
`objects/info/alternates`. `apr release <semver>` executes the full sequence:

1. **Commit and signed semver tag:** Commit `packages/`, `store/`, `[caches]`,
   and AOS-TUF `tuf/` metadata, then create the SSH-Ed25519 signed annotated
   tag `refs/tags/<semver>` (bare semver, no `v` prefix; pure signed pointer
   carrying no structured payload). Release artifacts live under
   `/releases/<major>/<minor>/<patch[-pre][+build]>/`.
2. **Full and thin packs (`registry::pack`, `registry::thinpack`):**
   - Every `X.Y.0` anchor emits a self-contained `pack-<sha256>.pack` + `.idx`
     via libgit2 `PackBuilder`/`Indexer` and lists it in per-release
     `objects/info/packs`.
   - Guaranteed thin deltas (`delta-<from-semver>.pack.zst`,
     [`packs-and-deltas.md`](packs-and-deltas.md)) are emitted by
     `registry::thinpack` with stored (un-DEFLATEd) zlib framing so
     `zstd --ultra -22 --long=27` entropy-codes the delta-encoded stream
     (no trained dictionary). Thin deltas ship without `.idx` and are never
     listed in `info/packs`.
3. **Root loose objects and per-release index:** Every object exists loose
   under root `/objects/<xx>/<62-hex>` (completeness floor); per-release
   `objects/` directories remain pack-only.
4. **Root dumb-HTTP indices:** Rewrite `info/refs`, `HEAD`, root
   `objects/info/packs`, and host-independent relative
   `objects/info/alternates` (newest → oldest, `../releases/…/objects/`).
5. **Frontier and channel partitions:** Bump `refs/heads/<channel>` to the
   rollout frontier and write fresh signed partition tags under
   `/channels/<name>/00..ff` whose embedded tag name equals `<name>` and target
   equals the semver tag ([`signing-and-trust.md`](signing-and-trust.md)).
6. **Ordered CDN upload:** Upload immutable payloads (`objects/**`,
   `releases/**/pack/*.pack`, `*.pack.zst`, `nar/**`, `*.narinfo`) before
   replaceable pointers (`HEAD`, `info/refs`, `objects/info/**`, `channels/**`,
   `nix-cache-info`, `tuf/timestamp.json`), applying the `Cache-Control`
   classes from [`http-layout.md`](http-layout.md).

---

## 4. Atomicity, concurrency, and coordination

Because dumb HTTP has no native compare-and-swap, safety comes from **upload
ordering** plus **content-addressed immutability**:

- **Ordering invariant:** Every object a pointer can reach is uploaded before
  any pointer flips. A concurrent reader sees either the complete old state or
  the complete new state, never a dangling reference.
- **Idempotent object writes:** Two publishers producing the same sha256 object
  write identical bytes.
- **Pointer serialization:** Locally, `apr release` holds a publisher lock.
  Across multiple publishers advancing the same channel, serialize mutable
  pointer flips (e.g. upstream Git ref CAS or origin conditional-PUT /
  `If-Match`); the worst-case race yields a stale-but-consistent pointer, and
  consumer monotonic floors prevent downgrades. Stage updates and finalization
  compare-and-swap `--stage-revision` ([`release-stages.md#retention`](release-stages.md#retention)).
- **Aborting a bad rollout:** Always **fix-forward** by publishing a higher
  semver release; never decrement partitions.

---

## 5. Configuration and walkthrough

```sh
apr create acme --remote git@github.com:acme/registry.git

apr release 1.2.0 \
    --store-path /nix/store/<hash>-curl-8.5.0 \
    --description "URL transfer tool" --license MIT --maintainer acme \
    --key-id initial \
    --channel stable --init-channel \
    --cache-key ./nix_cache_signing_key \
    --cache-url https://registry.example/cache \
    --s3-region us-east-1 --s3-profile registry-prod \
    --s3-endpoint https://s3.example \
    --ssh-key /run/secrets/registry_sftp_key \
    --upload-url s3://registry-origin \
    --upload-url sftp://deploy@origin.example/srv/registry
apr push --set-upstream --branch stable
```

`apr cache generate`, `apr origin upload`, and `apr release` share the same
upload backends (`file://`, `http(s)://`, `s3://`, `sftp://`/`ssh://`) and
auth flags (`--token`/`AOS_TOKEN`, `--view`/`AOS_VIEW`, `--http-user`,
`--http-password`/`AOS_HTTP_PASSWORD`, `--header`, `--s3-region`/`AWS_REGION`,
`--s3-profile`, `--s3-endpoint`, `--ssh-key`, `--ssh-password`/`AOS_SSH_PASSWORD`,
`--ssh-ask-pass`). Persistent defaults live in `registries.d/<name>.toml`
(managed via `apr origin config` for `[registry.upload_auth]`, with env/CLI
flags overriding):

```toml
[registry.signing_keys]
initial = "/run/secrets/acme_registry_initial"
next = "/run/secrets/acme_registry_next"

[registry.upload_auth]
upload_urls = ["s3://registry-bucket/"]
token = "..."
view = "prod"
s3_region = "us-west-2"
s3_profile = "registry-prod"
s3_endpoint = "https://s3.example"
ssh_key = "/run/secrets/registry_sftp_key"
```

End-to-end upload ordering and CDN metadata are validated by
`checks.vm.apm.registry-validation-origin-cdn-layout`, and mixed cache uploads
by `checks.vm.apm.registry-validation-stock-nix-backend-array`.
