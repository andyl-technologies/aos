# Registry HTTP and object-store layout

This page specifies *what bytes live at what URLs* on an AOS registry origin —
a bare sha256 Git repository published as static files over dumb HTTP — and
*how a CDN must cache each path*. Sibling pages cover the rest of the model:
[`architecture.md`](architecture.md) (three ref layers, asymmetric cost),
[`repository-layout.md`](repository-layout.md) (committed tree schema),
[`versioning-and-channels.md`](versioning-and-channels.md) (semver, channels,
256-partition rollout), [`packs-and-deltas.md`](packs-and-deltas.md) (pack and
delta graph), [`signing-and-trust.md`](signing-and-trust.md) (signatures and
trust), [`publishing.md`](publishing.md) (publish pipeline),
[`nix-cache.md`](nix-cache.md) (static Nix cache superset),
[`release-stages.md`](release-stages.md) (unpublished candidates), and
[`implementation.md`](implementation.md) (crate map).

---

## 1. Transport floor and producer/consumer responsibilities

Neither `apr` nor `apm` shells out to `git`. The producer creates sha256
repositories through libgit2, writes `info/refs` and `objects/info/packs` in
`git update-server-info` format (`refresh_server_info` in
`crates/registry/aos-registry-authoring/src/registry/objectstore.rs`), and writes
host-independent relative `objects/info/alternates` entries.

`apm update` syncs into a local bare sha256 repository managed through libgit2.
Because libgit2 implements only the smart protocol, static `http(s)://` and
exported local `file://` origins are read by a pure-Rust static reader
(`crates/registry/aos-registry-client/src/registry/dumb_http/mod.rs`), while
`git://` and `ssh://` origins use libgit2's smart transport.

Plain `http(s)://` origins are first checked for `HEAD` and `info/refs`. If
those are absent but `bundle-list.toml` is present, the consumer rejects the
origin with a bundle-mode error (bundle layouts are not supported). If both
exist, the git-native files win.

A Git version floor applies only to stock `git` users: because dumb HTTP has no
capability negotiation, stock `git clone` requires a sha256-capable Git with a
minimum floor of **Git 2.42.0** (verified by
`checks.vm.apm.registry-validation-stock-git-matrix` against
`pkgs/tools/git-2_42.nix` and the current Git package).

`/channels/<name>/00..ff` partition tags are written by `apr channel
init/advance`. Release packs are built by `registry::pack`, and channel
consumers fetch via `registry::fetch` (preferring AOS thin deltas, falling back
to release full-pack anchors, then loose objects). Static-origin uploads apply
the content types and `Cache-Control` headers below (verified by
`checks.vm.apm.registry-validation-origin-cdn-layout`).

---

## 2. Origin layout

```text
/                                  ← bare sha256 git repo root (dumb HTTP)
  HEAD                             ← "ref: refs/heads/<default-channel>"        [low TTL]
  info/refs                        ← update-server-info: channels + semver tags [low TTL]
  objects/
    info/packs                     ← typically empty (full packs live per-release) [low TTL]
    info/alternates                ← relative "../releases/*/objects/", newest→oldest [low TTL]
    <xx>/<62-hex>                  ← ALL loose objects, sha256 2/62 split       [low TTL]
  channels/
    <name>/00 .. ff                ← 256 signed tag objects (tag name == <name>),
                                     each targeting a semver tag                [low TTL]
  releases/
    <major>/<minor>/<patch[-pre][+build]>/
      objects/                     ← PACK-ONLY (no loose objects, no alternates)
        info/packs                 ← lists this release's full pack(s)          [low TTL]
        pack/pack-<sha256>.pack    ← self-contained full pack at X.Y.0 anchors  [immutable]
        pack/pack-<sha256>.idx     ← pack index for stock git                   [low TTL]
        pack/delta-<from>.pack.zst ← thin AOS-only delta (never in info/packs)  [immutable]
```

Three structural invariants hold by construction:

1. **Superset of Git dumb HTTP:** stock `git clone <url>` resolves channel
   branches and semver tags using loose objects and full packs.
2. **Superset of the Nix binary cache:** the same origin may serve
   `nix-cache-info`, `<storehash>.narinfo`, and `nar/` signed by a separate
   cache-role Ed25519 key ([`nix-cache.md`](nix-cache.md)); cache URLs live in
   the committed `registry.toml` `[caches]` stack (plus optional client
   `registries.d`), never inside signed tags.
3. **Purely additive AOS extensions:** `/channels/<name>/00..ff` and thin
   `delta-*.pack.zst` files stay outside `info/refs` and `info/packs`, so stock
   Git ignores them cleanly.

---

## 3. Object store and refs

### 3.1 sha256 loose objects (completeness guarantee)

All Git object IDs are 64-hex-character sha256 hashes, stored loose at
`objects/<xx>/<62-hex>` (2-char fan-out directory, 62-char filename). **Every
object any published release needs exists loose at the single root store**;
per-release `releases/<…>/objects/` directories are pack-only. Any client can
always reconstruct any commit via plain HTTP GETs of loose objects, making
packs a pure performance layer.

The committed Git tree (`registry.toml`, `keys.toml`, `packages/`, `store/`,
`.gitattributes`) is stored inside `/objects` rather than served at literal HTTP
paths; see [`repository-layout.md`](repository-layout.md).

### 3.2 Per-release pack stores and `objects/info/alternates`

Full and thin packs are segregated per release under
`releases/<major>/<minor>/<patch[-pre][+build]>/objects/` (for example,
`1.0.0-beta+exp.sha.5114f85` maps to
`/releases/1/0/0-beta+exp.sha.5114f85/`).

- Root `objects/info/alternates` lists every release's `objects/` directory
  newest-first using one **relative** path per line (`../releases/1/2/0/objects/`).
  Git resolves relative alternates against `objects/`, so one `../` lands at
  the repo root. Because no hostname is embedded, the file is byte-identical
  across CDN, mirror, and localhost and serves both HTTP (via `http-alternates`
  fallback) and local-FS transports.
- `objects/info/alternates` also doubles as the complete ordered release index.
- Per-release `objects/` directories carry their own `info/packs` and **no**
  `info/alternates` (they are pack-only leaves).

### 3.3 Full packs vs. thin delta packs

| Pack | Filename | Self-contained? | In `info/packs`? | Audience |
|---|---|---|---|---|
| **Full pack** | `pack-<sha256>.pack` (+ `.idx`) | yes | **yes** | stock git + AOS |
| **Thin delta pack** | `delta-<from-semver>.pack.zst` | no (needs base) | **no** | AOS only |

Full packs are emitted at every `X.Y.0` anchor release with a companion `.idx`
for stock Git; AOS clients rebuild and verify `.idx` locally instead of
trusting the server copy. Thin delta packs are never listed in `info/packs`
(stock dumb Git cannot apply them); AOS clients discover them by filename,
decompress, and complete them with local libgit2 pack indexing
([`packs-and-deltas.md`](packs-and-deltas.md)).

### 3.4 `HEAD`, `info/refs`, and `/channels`

- `HEAD` is `ref: refs/heads/<default-channel>` (e.g. `stable`).
- `info/refs` is rewritten on every publish in `git update-server-info` format
  with channel branches (`refs/heads/<channel>`) and peeled release tags
  (`refs/tags/<semver>` and `refs/tags/<semver>^{}`).
- `/channels/<name>/00`…`ff` are **256 signed annotated Git tag objects**
  served outside `info/refs`. Each raw tag object has tag-name `<name>` and
  targets a semver tag (`tag → tag → commit`), verified for both signature and
  name binding ([`signing-and-trust.md`](signing-and-trust.md),
  [`versioning-and-channels.md`](versioning-and-channels.md)).
- A finalized release emits one canonical signed catalog at
  `releases/<class>/<version>/release-catalog.json`
  (`aos.release.catalog-envelope/v1` wrapping `aos.release.catalog/v1`,
  SSHSIG-signed under namespace `aos-release-catalog-v1`), consolidating the
  release's packages, pre-extracted native documentation search rows, container
  release root, and system image delivery contracts for single-fetch Hub
  indexing.
- A qualified release may also serve
  `releases/<class>/<version>/release-record.json` (`aos.release-record/v1`),
  authorized by the same delegated TUF role, carrying qualification outcome,
  per-claim assurance, train support statement, provenance digests, and the
  signed qualification envelope.

---

## 4. CDN cache policy

Mutable pointer/index paths are small and separated from immutable bulk
payloads. `cache_control` in `crates/registry/aos-registry-format/src/keymap.rs`
assigns every path one of two `Cache-Control` values, applied by
`crates/registry/aos-registry-authoring/src/registry/static_upload/`:

| Class | `Cache-Control` |
|---|---|
| immutable | `public, max-age=31536000, immutable` |
| replaceable (low TTL) | `public, max-age=60, must-revalidate` |

| Path | Contents | Class |
|---|---|---|
| `/HEAD`, `/info/refs` | Default channel symref and advertised refs | low TTL |
| `/objects/info/**`, `releases/**/objects/info/**` | Pack indices and release alternates list | low TTL |
| `/objects/<xx>/<62-hex>` | Root loose objects (path names decompressed object, not zlib encoding) | low TTL |
| `pack-<sha256>.idx` | Pack index (encoding may vary across Git versions) | low TTL |
| `/channels/**` | 256 signed rollout partition tag objects per channel | low TTL |
| `pack-<sha256>.pack`, `delta-*.pack.zst`, other `/releases/**` | Immutable pack, delta, `release-catalog.json`, and release-record payloads | immutable |
| `/objects/aos-index-v1/<xx>`, `/objects/aos-index-v1/all` | Optional loose-object transport bundles (`crates/registry/aos-registry-format/src/object_bundle.rs`); clients hash-check every object and fall back to loose paths | low TTL |
| `/nar/**` | Compressed NAR blobs ([`nix-cache.md`](nix-cache.md)) | immutable |
| `/<storehash>.narinfo`, `/nix-cache-info` | Static Nix binary-cache metadata | low TTL |
| `/tuf/**` | AOS-TUF metadata: versioned files immutable; `tuf/timestamp.json` replaceable | immutable, except `timestamp.json` |
| `/publication-receipts/<commit>.json` | Durable marker that immutable upload phases completed for a commit | immutable |
| `/index.html`, `/browse/**`, `/web/config.json`, `/web/index.json`, `/web/packages/**` | Generated web pages and JSON snapshots ([`web-surface.md`](web-surface.md)) | low TTL |
| other `/web/**` | Hash-named SPA assets | immutable |

Low CDN TTL on `/channels`, `info/refs`, and `objects/info` bounds rollout
pointer propagation; moving-ref catalog freshness is enforced cryptographically
via `tuf/timestamp.json` (while explicit commit/tag/version pins verify signed
metadata and catalog hashes without expiring historical snapshots).

---

## 5. Stock Git compatibility and worked example

Because `HEAD`, `info/refs`, `objects/info/alternates`, loose objects, and
per-release `pack-<sha256>.pack` (+ `.idx`) follow standard dumb HTTP:

- **Stock `git clone <url>`** checks out the default channel branch (the
  rollout **frontier**, with no cohort gating), fetches the `X.Y.0` full pack
  via `info/alternates` plus any newer patch loose objects from root `objects/`,
  ignores `delta-*.pack.zst` and `/channels/**`, and can verify releases with
  `git verify-tag <semver>`.
- **Requirement:** stock Git must support sha256 (Git 2.42.0+); there is no
  sha1 fallback.

**Worked mid-rollout example** (`1.0.0` and `1.1.0` published; `stable` rolling
`1.1.0` to buckets `00`–`03`, holding `04`–`ff` on `1.0.0`):

- `HEAD` → `ref: refs/heads/stable`; `info/refs` advertises `stable` (at
  `1.1.0`), `1.0.0`, and `1.1.0`.
- `objects/info/alternates` lists `../releases/1/1/0/objects/` then
  `../releases/1/0/0/objects/`.
- `channels/stable/00..03` → signed tag `stable` → `1.1.0`; `04..ff` → `1.0.0`.
- `releases/1/1/0/objects/pack/` holds `pack-<sha256>.pack` (+ `.idx`, in
  `info/packs`) and `delta-1.0.0.pack.zst` (omitted from `info/packs`).
- An AOS host in bucket `b7` stays on `1.0.0`; a host in bucket `01` already on
  `1.0.0` fetches `delta-1.0.0.pack.zst`; a stock `git clone` gets `1.1.0` from
  the full pack.
