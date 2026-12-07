# Registry Nix binary cache

An AOS registry's Nix binary cache is a **strict superset** of the standard
static Nix substituter protocol, pre-generated ahead of time at publish with
**no running cache server** (`nix-cache-info`, `<storehash>.narinfo`, and
`nar/<storehash>-sha256-<filehash>.nar.{zst,xz}`). Stock `nix` and `apm` read
the same static CDN files; the live `aos-build-server` cache is a separate
host-serving use case that a registry never runs.

Related docs: [`architecture.md`](architecture.md),
[`repository-layout.md`](repository-layout.md),
[`http-layout.md`](http-layout.md),
[`store-realisation-graph.md`](store-realisation-graph.md),
[`signing-and-trust.md`](signing-and-trust.md),
[`publishing.md`](publishing.md), and [`implementation.md`](implementation.md).

---

## 1. Two orthogonal layers and cache discovery

The **Git metadata layer** (signed `tag → tag → commit` chain) is `apm`'s trust
root. The **static NAR-cache layer** is orthogonal and not part of `apm`'s
trust chain. Signed tags never carry cache URLs; instead, cache bases are
resolved in order from:

1. **Committed `registry.toml` `[caches]`** (authoritative, authenticated
   transitively by the signed tag; parsed as `RegistryRootConfig` in
   `crates/registry/aos-registry-format/src/manifest/root.rs`). Must be a single
   stack expression (`endpoint`, `try`, or `mirror` in
   `crates/registry/aos-registry-format/src/stack.rs` — array `[[caches]]` is a
   schema error):

   ```toml
   [caches]
   kind = "try"
   members = [
     { endpoint = "https://cache.aos.dev" },
     { endpoint = "https://cache-backup.aos.dev" },
   ]
   ```

   `RegistryRootConfig::cache_entries` flattens the stack depth-first with
   descending priorities starting at `100`.
2. **Client-side `registries.d/<name>.toml`** (`[[registry.caches]]` with `url`
   and optional `priority`, default `100`): merged with committed caches by
   `resolve_mirrors_for_registry`
   (`crates/registry/aos-registry-client/src/registry/mirrors.rs`) and sorted
   descending by priority (higher wins).
3. **Registry URL fallback:** if neither lists a cache, `apm` uses the registry
   URL itself.

In `crates/packages/aos-package-manager/src/download/`, `apm` fetches
`<base>/<storehash>.narinfo` across the mirror chain (falling through on 404),
joins `narinfo.url` via `join_cache_url`, prechecks wire bytes against
`FileHash`, and verifies decompressed NAR bytes against the signed `store/`
realisation graph (`crates/packages/aos-package-manager/src/verify.rs`).

Note that AOS mirror priority (descending, higher first) is distinct from
Nix's `nix-cache-info` `Priority` (ascending, lower preferred).

---

## 2. Static file formats

### 2.1 `nix-cache-info`

Written at `{cache-base}/nix-cache-info` and uploaded verbatim through
`aos-nix-cache` so upload backends preserve `--priority`:

```text
StoreDir: /nix/store
WantMassQuery: 1
Priority: 40
```

- `StoreDir`: store prefix the NARs were built against.
- `WantMassQuery: 1`: enables batch queries against the static CDN.
- `Priority`: operator knob (`apr cache generate --priority`; raise above `40`
  to defer to `cache.nixos.org`).
- `Capabilities`: omitted on static caches (only the separate dynamic
  `aos-build-server` emits extension capabilities).

### 2.2 `<storehash>.narinfo` and `nar/` blob URLs

Emitted by `render_static_narinfo` (`crates/artifacts/aos-nar/src/cache.rs`)
using `NarInfo` (`crates/artifacts/aos-nar/src/info.rs`):

| Field | Source | Notes |
|---|---|---|
| `StorePath` | `<store_dir>/<basename(store_path)>` | Full store path |
| `URL` | `nar_url(store_path, file_hash, compression)` | `nar/{store_hash}-sha256-{lowercase_hex}.{ext}`; colon-free for CDN safety; keyed by compressed `FileHash` so recompression yields a new immutable URL |
| `Compression` | `zstd`, `xz`, or `none` | From `NarCompression` |
| `FileHash` / `FileSize` | Compressed bytes SHA-256 and length | Wire integrity precheck |
| `NarHash` / `NarSize` | Uncompressed NAR hash and size (`nix path-info --json`) | Advisory for `apm` (signed `store/` graph wins on conflict); authoritative under `Sig:` for stock `nix` |
| `References` | Space-separated `<hash>-<name>` store-path basenames | Required by stock `nix`; independent of bare-hash `ia:sha256:...` edges in `store/` |
| `Deriver` | Optional `.drv` basename | Omitted when absent |
| `Sig` | `NarInfoSigner` Ed25519 signature over `1;{StorePath};{NarHash};{NarSize};{References}` | Required for stock `nix` with `require-sigs = true` |

`System` and `CA` are omitted (AOS store paths are input-addressed; `NarInfo::parse`
ignores unknown keys). Sysroot images (`SysrootImageEntry` in `PackageMeta.images`)
are ordinary store paths and receive their own `<storehash>.narinfo` with no
special case.

Example static narinfo:

```text
StorePath: /nix/store/abc123def456abc123def456abc123de-curl-8.5.0
URL: nar/abc123def456abc123def456abc123de-sha256-1f2e3d4c….nar.zst
Compression: zstd
FileHash: sha256:1f2e3d4c5b6a79880011223344556677889900aabbccddeeff00112233445566
FileSize: 1894572
NarHash: sha256:aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899
NarSize: 6553600
References: r4q1m2kp8v3x…-glibc-2.39 xr5is7by89v3q…-zlib-1.3.1
Deriver: q8mn2pv73w0x…-curl-8.5.0.drv
Sig: aos-core:base64signature==
```

---

## 3. Signing role separation

Production origins use a dedicated **cache-role** Ed25519 keypair distinct from
the registry tag-signing key ([`signing-and-trust.md`](signing-and-trust.md)):

- **`apm`** verifies NARs transitively via `signed tag → store/ graph → NAR SHA-256`
  and does not rely on narinfo `Sig:` (falling back to `NarHash` with a warning
  only when a registry publishes no `store/` graph).
- **Stock `nix`** verifies per-narinfo `Sig:` against `trusted-public-keys`
  (`<name>:<base64>`), keeping `require-sigs = true` enabled.

---

## 4. Stock Nix substituter configuration

Configure a non-AOS host via `/etc/nix/nix.conf` (or `~/.config/nix/nix.conf`):

```ini
extra-substituters = https://registry.aos.dev/core/nar
extra-trusted-public-keys = aos-core:base64publickeyhere==
```

Or in a flake's `nixConfig` (accepted interactively or via
`--accept-flake-config`) or on the command line with `--extra-substituters` and
`--extra-trusted-public-keys`. Always use `extra-*` so `cache.nixos.org` is
retained, and never disable `require-sigs`.

---

## 5. Producer pipeline and implementation map

`apr cache generate` walks every package and sysroot-image store path in the
registry, fails if any path is missing from the local Nix store, writes
compressed NARs, signed `.narinfo` files, and `nix-cache-info`, optionally
uploads them to repeatable `--upload-url` destinations (honoring
`[registry.upload_auth]` from `apr origin config` with env/CLI overrides), and
can commit the root `registry.toml` `[caches]` pointer.

| Capability | Location |
|---|---|
| `NarInfo` parsing and formatting | `crates/artifacts/aos-nar/src/info.rs` |
| Static narinfo rendering, `nar_url`, `nix_cache_info`, `NarInfoSigner` | `crates/artifacts/aos-nar/src/cache.rs` |
| `apr cache generate` orchestration and completeness checks | `crates/registry/aos-registry-authoring/src/registry/nixcache/`, `registry_ops/distribution.rs` |
| Static object upload backends (`fs`, `http`, `s3`, `sftp`) | `crates/packages/aos-nix-cache/src/backend/` |
| Narinfo-driven consumer download | `crates/packages/aos-package-manager/src/download/` |

End-to-end validation runs in VM check
`checks.vm.apm.registry-validation-stock-nix-backend-array` (stock Nix with
`require-sigs = true` plus mixed `file://`, `s3://`, and `sftp://` upload
destinations). Lower-level host-store-mutating Rust e2e tests remain gated
behind `AOS_PACKAGE_TEST_REAL_NIX_CACHE=1`.
