# Registry signing and trust

Trust in an AOS registry (a bare sha256 Git repository served over dumb HTTP)
is rooted in **SSH-format Ed25519 signed Git tag objects**, plus signed commits
and AOS-TUF release metadata. See [`architecture.md`](architecture.md),
[`http-layout.md`](http-layout.md),
[`versioning-and-channels.md`](versioning-and-channels.md),
[`publishing.md`](publishing.md), and [`nix-cache.md`](nix-cache.md) for
sibling layers.

---

## 1. What is signed (and what is not)

| Path / ref | What | Signed? | In trust chain? | Consumer |
|---|---|---|---|---|
| `HEAD` | symref → `refs/heads/<default-channel>` | no | no | stock git + AOS |
| `refs/heads/<channel>` | channel branch head (rollout **frontier**) | no | **no** | stock git convenience |
| `refs/tags/<semver>` | release: annotated tag → commit | **yes** | **yes** | stock (`git verify-tag`) + AOS |
| `/channels/<name>/<00..ff>` | 256 partition tag objects (tag name == `<name>`) → semver tag | **yes** | **yes** | AOS rollout only |

Branch refs carry no authority: `refs/heads/<channel>` is an unsigned frontier
pointer for stock `git pull`. Release tags are independently verifiable with
`git verify-tag`. Channel partition tags live outside `info/refs`, so stock Git
never sees them.

The signed commit's tree carries the `store/` realisation graph (blessed NAR
hashes, sizes, and dependency edges; [`repository-layout.md`](repository-layout.md)),
so the signature binds exact content bytes, not just store-path names.
Cache-served narinfos are advisory transport metadata, never a trust source.

---

## 2. Signing primitives, trust store, and `keys.toml` roster

### 2.1 Key format and generation

A signing key is a single line `<registry>:Ed25519:<base64>`, parsed strictly
by `parse_signing_key` in
[`crates/registry/aos-registry-client/src/security/mod.rs`](../../../crates/registry/aos-registry-client/src/security/mod.rs)
(exactly three colon-separated fields, non-empty name/key, `Ed25519` only). The
display fingerprint is the first 8 hex characters of the SHA-256 of the decoded
key bytes (`key_fingerprint`).

`apr keys generate <id>` mints an Ed25519 keypair in-process via
[`crates/core/aos-sshsig/`](../../../crates/core/aos-sshsig/) (no `ssh-keygen`
shellout), writes the OpenSSH private key to
`$XDG_CONFIG_HOME/apm/keys/<registry>-<id>.key` (`0600` in a `0700` dir,
refusing to overwrite), records it under `[registry.signing_keys]` in
`registries.d/<name>.toml`, and prints the public key and fingerprint.

### 2.2 In-process SSHSIG production and verification

Neither `apr` nor `apm` invokes `git` or `ssh-keygen`:

- **Production:** `sign_tag` in
  [`crates/registry/aos-registry-authoring/src/registry_ops/tags.rs`](../../../crates/registry/aos-registry-authoring/src/registry_ops/tags.rs)
  builds standard annotated tag objects with an appended SSHSIG block matching
  `git tag -s` (`gpg.format = ssh`). A signed tag is a **pure signed pointer**
  (`object`, `type`, tag name, `tagger`, signature, optional freeform message)
  with no structured payload.
  - `apr tag <name>` creates immutable signed semver tags (existing semver refs
    cannot be overwritten or repaired in place).
  - `apr sign <tag>` signs only non-release maintenance tags.
  - `apr channel init/advance` signs the 256 partition tag files.
  - All signing commands accept mutually exclusive `--key <path>` or
    `--key-id <id>` (resolved through active `keys.toml` +
    `[registry.signing_keys]`).
- **Verification:** `verify_commit_signature` and `verify_tag_signature` in
  [`crates/registry/aos-registry-client/src/security/mod.rs`](../../../crates/registry/aos-registry-client/src/security/mod.rs)
  extract the signed payload via
  [`crates/registry/aos-registry-client/src/registry/repo/`](../../../crates/registry/aos-registry-client/src/registry/repo/)
  and verify the `git` SSHSIG namespace against `trusted_keys: &[String]`
  (`verify_sshsig_any`), passing if **any** active trusted key matches. An
  empty key set is always an error; revoked keys fail closed.
- Stock Git users need a sha256-capable Git (floor **Git 2.42.0**, verified by
  `checks.vm.apm.registry-validation-stock-git-matrix`).

### 2.3 Trust store (`trusted-keys.d`) and `APM_SYSTEM_CONFIG_DIR`

`KeyStore` (`crates/registry/aos-registry-client/src/security/mod.rs`) searches
`<registry>.pub` files across a writable directory followed by a read-only
image anchor (`ProfileScope::trusted_keys_dirs` in
[`crates/registry/aos-registry-client/src/types/mod.rs`](../../../crates/registry/aos-registry-client/src/types/mod.rs)):

- **User scope:** `$XDG_CONFIG_HOME/apm/trusted-keys.d` (writable), then
  `/etc/apm/trusted-keys.d` (read-only anchor).
- **System scope:** `/var/lib/apm/trusted-keys.d` (writable), then
  `/etc/apm/trusted-keys.d` (read-only anchor).

`/etc/apm` can be redirected for local development via `APM_SYSTEM_CONFIG_DIR`
(must be a non-empty absolute path; empty/relative values are ignored).

- `KeyStore::lookup_all` merges keys across all search directories and filters
  out any key masked by a `# revoked: <key>` line in the writable store, so a
  revoked read-only image anchor key is excluded without mutating `/etc/apm`.
- `apr trust pin <registry> <key> [--replace]`, `apr trust list [registry]`,
  and `apr trust remove <registry>` (alias `unpin`) manage local pins.
- **No silent TOFU:** when signing is enforced and the trusted set is empty,
  sync aborts until an anchor is provisioned out-of-band (image-baked
  `aos.apm.registries`, `apr trust pin`, or `[registry.signing] public_key`).

### 2.4 Committed `keys.toml` roster, rotation, and revocation

The committed repo-root `keys.toml` ([`repository-layout.md`](repository-layout.md))
is the authoritative active/revoked key roster (kept out of `registry.toml` to
avoid circularity).

- **Rotation:** `apr keys add <id> <key>` commits a new active key alongside
  the existing key in a commit signed by a currently trusted key. Clients
  verify the commit, pin the new key, and a later commit may retire the old one.
- **Retirement / compromise:** `apr keys retire <id> [--vouched-by <survivor-id>] [--reason ...]`
  moves `<id>` to `[[revoked]]` in a commit signed by a *different* surviving
  active key. Because published semver tags are immutable, `retire` fails
  closed if any published release would lose its last active signer unless
  replacement higher-version releases exist first or `--no-resign` explicitly
  accepts untrusted releases. For compromised read-only image anchors,
  operators run `apr trust pin --replace`, which records `# revoked:` masks.
- Every `apr keys add/retire` commit must be signed (only `apr create --trust-key`
  seeds an initial empty roster).

### 2.5 Sync continuity and baked image anchors

`sync_git` in
[`crates/registry/aos-registry-client/src/registry/git/`](../../../crates/registry/aos-registry-client/src/registry/git/)
enforces signing by default (only `[registry.signing] required = false`, set by
`apm registry add --no-verify`, opts out). Sync tracks two commits separately:
the **roster head** (origin `HEAD` for tag/version/channel tracking, or the
selected commit for branch/commit tracking) and the **selected release**.

1. Assemble prior trusted set `T` via `KeyStore::lookup_all`; consult
   `[registry.signing] public_key` only when `T` is empty (so a revoked config
   key cannot stay trusted).
2. Fail closed if signing is enforced and `T` is empty.
3. Fetch refs and resolve the roster head.
4. Verify the roster head commit signature against `T`.
5. Enforce fast-forward of the roster head from `last_roster_commit`.
6. Validate `keys.toml` at the verified roster head (non-empty `active`, valid
   keys matching registry name); its active keys form the **post-pin** set.
7. Verify the selected release against the post-pin set: `tag → tag → commit`
   chain, release commit signature, fast-forward from the prior selected
   commit, and AOS-TUF metadata.
8. Extract the tree, then persist active pins and `# revoked:` masks via
   `pin_rotated_keys`
   ([`crates/registry/aos-registry-client/src/registry/keys.rs`](../../../crates/registry/aos-registry-client/src/registry/keys.rs))
   last, so any verification failure leaves the trust store unchanged.

Steps 4 and 5 enforce **continuity**: even a completely disjoint rotated roster
is trusted only when introduced by a fast-forward commit signed by a key in `T`.

Out-of-the-box hosts get their bootstrap anchor from
[`modules/base/apm-registries.nix`](../../../modules/base/apm-registries.nix)
(`aos.apm.registries.<name>`), which writes `/etc/apm/registries.d/<name>.toml`
(setting `public_key` to the first `trustKeys` entry) and
`/etc/apm/trusted-keys.d/<name>.pub` (all `trustKeys`, validated at eval time
to match `<name>:Ed25519:<base64>`).

---

## 3. Trust chain: `tag → tag → commit` with name-binding

```text
  /channels/<name>/<bucket>          refs/tags/<semver>            commit
  ┌────────────────────────┐        ┌────────────────────┐       ┌──────────┐
  │ SIGNED partition tag    │ ────▶ │ SIGNED release tag  │ ────▶ │  commit  │
  │ tag-name == <name>      │       │ tag-name == <semver>│       │  (tree)  │
  └────────────────────────┘        └────────────────────┘       └──────────┘
   verify sig + name == channel      verify sig + name == semver
```

Both hops require two checks:

1. **Signature check:** valid Ed25519 SSHSIG by any key in the post-pin set.
2. **Name-binding check:** the tag object's embedded tag-name field equals the
   expected path name (`<name>` for `/channels/<name>/<00..ff>`, `<semver>` for
   `refs/tags/<semver>`). This prevents cross-serving a validly signed tag at
   the wrong channel or release path.

Only after both hops pass and the anti-rollback floor is cleared does the
consumer trust and fetch the underlying commit's objects. `refs/heads/<channel>`
is never consulted for trust.

---

## 4. Freshness and anti-rollback

### 4.1 Freshness (AOS-TUF + channel policy)

Signed tags carry no expiry field. Moving-ref syncs require AOS-TUF metadata
under `tuf/` (`root.json`, `targets.json` hashing the non-`tuf/` catalog,
`snapshot.json`, and short-lived `timestamp.json`) and verify `timestamp.json`
expiry before accepting the catalog. Explicit commit, tag, and version pins
verify TUF signatures, hashes, and version floors when present without expiring
historical snapshots.

Channel rollout pointers layer three defenses:

- **Low CDN TTL** on `/channels/**`, `info/refs`, and `objects/info/**`
  ([`http-layout.md`](http-layout.md)).
- **Consumer max-staleness:** `apm` persists `[registry.state].last_update`
  (refreshed only on first sync or semver advancement, never on unchanged
  targets) and fails closed once `max_staleness_seconds` (default 14 days) is
  exceeded on refresh failure or unchanged target.
- **Monotonic anti-rollback floor.**

### 4.2 Monotonic floor and fix-forward

Each consumer persists the highest accepted semver and rejects any target lower
than that floor even if validly signed and name-bound. Sync also enforces Git
commit ancestry via libgit2 (`enforce_fast_forward` in
`crates/registry/aos-registry-client/src/registry/git/`; `check_downgrade` in
`crates/registry/aos-registry-client/src/security/mod.rs` classifies
`FastForward`, `SameCommit`, `Downgrade`, or `Diverged`).

Because consumer floors never retreat, aborting a bad rollout is strictly
**fix-forward**: publish a higher semver (e.g. `1.4.1`) and point affected
partitions at it rather than decrementing partitions back to `1.3.x`.

---

## 5. Separate registry and Nix-cache signing roles

Origins serving both registry metadata and a static Nix binary cache use two
separate Ed25519 keypairs:

- **Registry role** (`<name>:Ed25519:<base64>`, `keys.toml`) signs Git tags and
  commits.
- **Cache role** (`<name>:<base64>`, Nix `trusted-public-keys`) signs narinfo
  fingerprints for stock Nix (`NarInfoSigner` in `aos-nar`).

Keys must not be reused across roles; cache compromise cannot grant release
authority, and cache keys rotate independently. Every NAR downloaded by `apm`
is SHA-256-verified against the signed `store/` graph regardless of narinfo
signatures ([`nix-cache.md`](nix-cache.md)).

---

## 6. Implementation map

| Capability | Location |
|---|---|
| Key format, `KeyStore`, `# revoked:` masking, `verify_*_signature`, `check_downgrade` | `crates/registry/aos-registry-client/src/security/` |
| Pure-Rust Ed25519 OpenSSH keygen and SSHSIG | `crates/core/aos-sshsig/` |
| Key generation and roster CLI (`apr keys generate/add/retire/list`) | `crates/registry/aos-registry-authoring/src/registry_ops/trust.rs` |
| In-process tag signing (`apr tag`, `apr sign`, `apr channel init/advance`) | `crates/registry/aos-registry-authoring/src/registry_ops/tags.rs` |
| Client sync, roster continuity, and fast-forward enforcement | `crates/registry/aos-registry-client/src/registry/git/` |
| Roster key pinning | `crates/registry/aos-registry-client/src/registry/keys.rs` |
| Baked image anchor module (`aos.apm.registries`) | `modules/base/apm-registries.nix` |
| `APM_SYSTEM_CONFIG_DIR` and profile key search paths | `crates/registry/aos-registry-client/src/types/mod.rs` |
| Static narinfo signing (`NarInfoSigner`) | `crates/artifacts/aos-nar/src/cache.rs` |

Note on tests: CLI unit tests exercise the in-process verifier directly, while
focused security, Hub, and change-request interoperability tests generate
stock-Git signatures (using a build-only preload identity shim in Nix checks)
to verify independent parser compatibility; production artifacts carry no
OpenSSH or shim runtime path.
