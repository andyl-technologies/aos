# Terrane content-addressed tree store

Terrane is a content-addressed object store with branchable filesystem trees
and a unified labeled-multimap catalog. Bytes live in an object store — an
S3/R2/GCS bucket or a local POSIX directory — with no external database beside
it. Every filesystem namespace is a Merkle tree, every mutable namespace (branch
and tag CRDT refs, sharded job cursors, Nix/REAPI/OCI/Actions artifact caches,
and LRU access touches) is written as signed L0 write-ahead log (WAL) segments
and compacted into L1 Prolly labeled-multimap shards with provenance-aware
routing, cryptographic endorsements, and fail-closed recalls.

The Lean 4 formal model under [`formal/terrane/`](../../formal/terrane/Terrane.lean)
is the single specification of Terrane's wire formats, state machines, ordering
invariants, and security guarantees. The Rust implementation under
`crates/terrane/` (backed by three Linux kernel-API crates under
`crates/linux/`) reproduces 100% of the checked-in conformance vectors and
integrates into AOS via [`modules/services/terrane.nix`](../../modules/services/terrane.nix).

This page is the single-page executive summary. For component-level deep dives,
use the [Terrane engineering guide](terrane/README.md) — covering
[architecture](terrane/architecture.md), [glossary](terrane/glossary.md),
[crate structure](terrane/crate-structure.md),
[data model and formats](terrane/data-model-and-formats.md),
[catalog compaction and GC](terrane/catalog-compaction-and-gc.md),
[authz and provenance](terrane/authz-and-provenance.md),
[wire protocol and edge worker](terrane/wire-and-edge.md),
[host cache and sealing](terrane/host-cache-and-sealing.md),
[mounts and FUSE](terrane/mounts-and-fuse.md),
[protocol surfaces](terrane/protocol-surfaces.md),
[CLI procedures and jobs](terrane/cli-procedures-and-jobs.md),
[packaging](terrane/packaging.md), and
[testing and gates](terrane/testing-and-gates.md). Operator procedures live in
[`docs/users/terrane/`](../users/terrane/README.md).

## System overview and 10-layer architecture

Terrane is organized into ten strictly acyclic specification and implementation
layers:

| Layer | Formal modules (`formal/terrane/Terrane/`) | Implementation crates | Responsibility |
| --- | --- | --- | --- |
| 1. Core primitives & canonical CBOR | `Base`, `Ident`, `Blake3`, `Sha256`, `Cbor` | `terrane-cbor`, `terrane-core` | 32-byte BLAKE3/SHA-256 domain-separated object IDs and strict 5-type deterministic CBOR (RFC 8949 core deterministic encoding subset, max depth `32`, UTF-8 validated text) |
| 2. Content, Prolly trees & algebra | `Chunker`, `Content`, `Tree`, `Algebra`, `Prolly`, `History`, `Refs` | `terrane-core` | FastCDC gear-hash chunking, file manifests (`MAX_CHUNKS = 381_300`), Prolly directory trees, three-way merge, commit history, and CRDT `RefOp` codecs (`ns = "refs"`) |
| 3. Binary & key formats | `Format.*` (`Gear`, `Manifest`, `Node`, `TreeLoad`, `Commit`, `Pack`, `PackIndex`, `Keys`, `KeyListing`, `Records`, `Token`, `Index.*`), `Wal.Keys` | `terrane-format`, `terrane-pack`, `terrane-index` | Wire codecs for stored objects, unified bucket/catalog/WAL key layout, `StoreRecord.catalog_id`, pack framing and `.idx` tables, and validated flat structural indexes |
| 4. Authorization, trust & unified catalog | `Authz.*`, `Trust.*`, `Domains.*`, `Wal.*`, `Multimap.*`, `Provenance.*`, `Collect.Catalog.*` | `terrane-authz`, `terrane-trust`, `terrane-catalog` | Attenuated Ed25519 capability tokens (`RootBlock.claims`, `Caveat::Provenance`, `Terrane-Selector` header), disclosure domains, WASM-clean L0 WAL validation, L1 Prolly labeled multimap, Hotcache + `pack-dir`, endorsements/quorums/recalls, compaction retention, and catalog GC/promotion state machines |
| 5. HTTP wire protocol & edge reader | `Wire.*`, `Edge` | `terrane-wire`, `terrane-edge` | Raw-URI 15-route HTTP protocol, pure gateway state machine with active token revocation and stale-shelf gap quarantine, stateless 6-route WebAssembly zero-trust Hotcache edge worker, and SigV4 presigning |
| 6. Object storage, tiers, compaction & GC | `Store`, `Tiers`, `Collect.*` | `terrane-store`, `terrane-tiers`, `terrane-compact`, `terrane-gc` | `ReadWrite` / `CreateSwap` / `CreateOnly` / `ReadOnly` conditional-write probes, FS/S3/GCS/HTTP backends, read-through tiers with home-only catalog writes, non-deleting L0->L1 compactor, and lease-fenced two-mark catalog collector |
| 7. Linux kernel primitives | Platform assumptions in `Host.*`, `Fuse`, `Mount`, `Realize` | `aos-linux-fsverity`, `aos-linux-project-quota`, `aos-linux-seccomp` | Narrow wrappers for `FS_IOC_ENABLE_VERITY` / `FS_IOC_MEASURE_VERITY`, ext4 `FS_IOC_FSSETXATTR` / `quotactl` project quotas, and `TSYNC` seccomp-bpf allowlists (`terrane_seal_profile`, `terrane_cached_profile`, `terrane_compact_profile`) |
| 8. Host cache, sealing & FUSE/composefs | `Host.*`, `Surface`, `Overlay`, `Mount`, `Fuse.*`, `Composefs`, `Realize` | `terrane-host-model`, `terrane-host-ipc`, `terrane-seal`, `terrane-cached`, `terrane-mount`, `terrane-fuse` | Privilege-separated sealed host cache with verity digest verification, `SCM_RIGHTS` + `SO_PEERCRED` IPC, FUSE 7.40 passthrough server, and composefs/overlayfs writable mounts |
| 9. Protocol surfaces | `Nar`, `Nix.*`, `Cache.*` | `terrane-nar`, `terrane-cache-core`, `terrane-surfaces` | Unified WAL + L1 multimap Nix binary cache (NAR/narinfo), REAPI v2 CAS/AC, OCI Distribution v1.1 registry, and GitHub Actions Cache v2 with `ContentRef` emission and compaction-driven retention |
| 10. Public SDK, config, procedures, jobs & daemons | `Config`, `Cli`, `Procedure`, `Checkout`, `Jobs`, `Programs` | `terrane-sdk`, `terrane-config`, `terrane-procedure`, `terrane-checkout`, `terrane-jobs`, `terraned`, `terrane-cli`, `terrane-conformance`, `terrane-bench` | Capability-safe public Rust SDK, strict TOML/JSON config validation, 17-effect CLI procedures, descriptor-relative checkout, WAL-backed sharded tree jobs (`ns = "jobs"`), Axum HTTP/2 gateway, 29-command CLI, 100% conformance replay, and benchmark regression gates |

All 32 Terrane crates under `crates/terrane/` use deterministic `BTreeMap` /
`BTreeSet` collections, forbid `.unwrap()` and `.expect()` in production code,
and enforce `#![forbid(unsafe_code)]` everywhere except narrow kernel-API
wrappers in `terrane-mount`, `terrane-fuse`, `terrane-seal`, and the three
`crates/linux/aos-linux-*` crates.

### Public Rust SDK (`terrane-sdk`) and Bazel visibility lockdown

`crates/terrane/terrane-sdk` is the **sole public Rust library boundary** for
Terrane — shared by external applications and first-party AOS crates
(`aos-sandbox`, `aos-build-broker`, `terrane-cli`, `terrane-jobs`,
`terrane-tiers`, and `terrane-fuse`'s host-cache client):

- **Compile-time capability handles**: `TerraneClient<M: AccessMode>` and
  `DomainClient<M: AccessMode>` (with aliases `ReadOnlyClient`, `Client`,
  `ReadOnlyDomainClient`, `ReadWriteDomainClient`) keep all mutating operations
  off read-only handles and issue zero write probes on `ReadOnlyClient`.
- **Fail-closed security contracts**: `TrustPolicy` has no `Default`,
  `Credentials` wraps Ed25519 token bundles and offline monotonic attenuation
  without exposing raw token issuance, and direct-store `WriteCapability`
  restricts bucket routes to `OpenMode::CreateOnly` (never `ReadWrite` or
  `CreateSwap`).
- **Orthogonal features, custom caches, and test support**: Cargo features map
  to six Bazel targets (`:terrane_sdk_types`, network-less
  `:terrane_sdk_host_cache`, `:terrane_sdk`, `:terrane_sdk_local`,
  `:terrane_sdk_full`, and `testonly` `:terrane_sdk_test_support`). `CustomCache`
  (`GenericCacheMeta` v1 / `TRNCACHE1`) provides custom user namespaces with
  priority retention and protection refs; `TestStore`, `FaultInjector`, and
  `TestHostCache` provide deterministic in-memory test doubles.
- **Visibility lockdown & automated audits**: `crates/terrane/BUILD.bazel`
  restricts all internal crates to `//crates/terrane:terrane_internal`,
  `compactor_only`, or `gc_only`, and `terrane-conformance:capability_audit`
  fails closed on non-Terrane boundary leaks, privileged SDK dependencies,
  `terrane-fuse` network/async leaks, Bazel visibility regressions, or public
  re-export of internal Terrane types.

### Formal model and conformance gate

- `formal/terrane/` compiles under `checks.formal.terrane` with warnings treated
  as errors and an axiom audit (`TerraneAudit`) that rejects any axiom beyond
  Lean's standard three. Platform properties enter only as explicit hypotheses
  and are qualified against the live Linux kernel in VM tests.
- `crates/terrane/terrane-conformance` replays all **876** checked-in vector
  pairs (**875** model vectors across **65** `modelCommands` plus
  `programs/table` across **66** vector directories) generated by
  `terrane-model`, runs daemon-level conformance (`daemon_conformance`) and
  automated capability-isolation audits (`capability_audit`), and
  `tests/completeness_gate.rs` fails closed if any command or vector pair is
  missing, unpaired, or untested.

## Data model, unified catalog, compaction, and garbage collection

### Gear-hash CDC chunking, Prolly trees, and CRDT refs

Every file's content identity is a pure function of its bytes:

- **FastCDC chunking (`terrane-core::chunker`)**: A 256-entry 64-bit gear table
  is derived deterministically from `BLAKE3-XOF("terrane-gear-v1\0", 2048)`.
  The production profile cuts byte streams with `min = 256 KiB`
  (`262_144`), `target = 1 MiB` (`1_048_576`), `max = 4 MiB` (`4_194_304`),
  `mask_small = 0x0000_b6db_6db7_0000` (while `len <= target`), and
  `mask_large = 0x0000_aab5_56ab_0000` (after `target`). Single-chunk files
  store a direct chunk reference; multi-chunk files store a canonical CBOR
  manifest referencing up to `381_300` ordered chunks.
- **Prolly directory trees (`terrane-core::prolly`, `terrane-format::tree_load`)**:
  Every directory is its own history-independent search tree of regular files
  (with an executable bit), symlinks (up to `4095` bytes), and nested
  directories. Levels (`<= 16`) partition lexicographically ordered
  entries into nodes of at most `1024` items with disjoint `(lo, hi]` sibling
  key-bound verification on load. Equal trees always produce identical root
  digests regardless of edit history (`Prolly.shape_unique`,
  `Format.Node.rootId_injective`), allowing diff and three-way merge to skip
  unchanged subtrees in O(1).
- **Commits and CRDT refs (`terrane-core::refs`, `terrane-catalog::refs`)**: A
  commit binds a tree root digest, parent commit digests, timestamp, token
  identifier, and strict Ed25519 signature (RFC 8032). Branch and tag refs live
  in the unified catalog under `ns = "refs"` as `RefOp::Advance` and
  `RefOp::Delete` entries. Branch resolution computes minimal active DAG heads
  from authenticated commit ancestry (filtering tombstoned variants first so
  post-tombstone re-creation succeeds); tag resolution deterministically picks
  the earliest admitted variant (`tag_earlier`).

### L0 WAL, L1 Prolly labeled multimap, Hotcache, and `terrane-compact`

Objects are grouped into immutable zstd-or-raw framed packs paired with sorted
binary `.idx` tables (`terrane-pack`). Every store backend (`FsStore` on local
POSIX directories or `S3Store` on S3/R2/GCS-compatible object stores) runs a
role-specific startup probe (`Terrane.Store`) before serving traffic:

- **`terraned` (`OpenMode::CreateOnly`)**: 3-step `probe_create_only` — creates
  packs, WAL delta packs, signed WAL segments, endorsements, and recalls using
  `If-None-Match: *` without ever issuing `swap` or `delete`.
- **`terrane-compact` (`OpenMode::CreateSwap`)**: 9-step `probe_create_swap`
  using non-zero absent-swap sentinel tag `"1"` (never `"0"`, preventing GCS
  `x-goog-if-generation-match: 0` creation) — structurally incapable of issuing
  `DELETE`.
- **`terrane-gc` (`OpenMode::ReadWrite`)**: 11-step `probe_store` — the sole
  program permitted to delete objects.

Writers publish immutable data packs and append signed sequential L0 WAL
segments (`<domain>/wal/<writer>/<seq20>.wal`, chained via `prev_wal_hash`,
bound to `StoreRecord.catalog_id()` and a capability token). `terrane-compact`
(UID `425`, running under `terrane_compact_profile()` `TSYNC` seccomp) acquires
the per-domain `<domain>/leases/compact` lease (`CLOCK_BOOTTIME` fenced), folds
validated L0 WAL segments into the L1 Prolly labeled multimap, enforces
compaction-driven retention (TTL, byte quotas, priority-LRU using server-clamped
`ns = "access"` touches from `trusted_touch_writers`), and commits in strict
crash-safe order:

1. Immutable `pack-dir` shards and root (`<domain>/catalog/pack-dir/<id>.cbor`)
2. Immutable multimap shards (`<domain>/catalog/shards/<id>.cbor`)
3. Immutable `Hotcache` with LSB-first Bloom filter (`<domain>/catalog/hotcache/<digest>.cbor`)
4. Immutable epoch-keyed L1 `Manifest` (`<domain>/manifests/<epoch20>-<seq20>.manifest`)
5. Signed epoch-keyed `Snapshot` (`<domain>/provenance/snapshots/<epoch20>-<seq20>.cbor`, signed by `snapshotKeyFile`)
6. Signed short-TTL `Timestamp` (`<domain>/provenance/timestamp.cbor`, signed by distinct `tsKeyFile`) and best-effort `_latest` hint

Multi-tier readers (`terrane-tiers`) consult read-through blob cache tiers in
order ending with the single `home = true` tier while keeping WAL and catalog
operations strictly home-only (`catalog_home_only`).

### Two-mark catalog garbage collection (`terrane-gc`)

`terrane-gc` (UID `421`) enforces a lease-fenced two-mark catalog protocol
(`Terrane.Collect.Catalog` / `Terrane.Collect.Check`) governed by
`CatalogTiming` (`writerTtl = 3600`, `readerTtl = 3600`, `listLag = 3600`,
`grace = 86400`, `variantTtl = 2592000`, satisfying
`writerTtl + 2 * listLag < grace` and `readerTtl + 2 * listLag < grace`):

1. **Mark phase (`markStart` -> `markEnd`)**: Acquires `gc/lease`, walks latest
   accepted L1 manifests, uncompacted L0 WALs, `ContentRef` closures across all
   domains (preserving cross-domain `private/<name> -> public` references),
   active recalls, and probes within `timing.mark_budget()`.
2. **Two-phase pack and metadata reclamation**: Unreachable packs and
   `StoredMeta` (manifests, hotcaches, shards, pack-dirs, snapshots) past grace
   are first tombstoned under `gc/trash/`, `gc/trash-wal/`, and `gc/trash-meta/`
   (restorable on mark resurgence) and only deleted in strict `.idx` -> `.pack`
   -> tombstone order once aged past the second grace check.
3. **WAL quarantine and recall drain**: Compacted WAL segments are deleted once
   superseded; corrupt or gap-blocked WAL segments are quarantined under
   `gc/quarantine-wal/` only on concrete evidence before eventual deletion.
   `ContentDigest` and `UnsignedPayload` recalls are never auto-pruned; only
   drained `TokenId` recalls past expiry may be pruned.

## Authorization, provenance, wire protocol, and edge reader

### Capability tokens, provenance selectors, endorsements, and recalls

Authorization uses chained, offline-attenuable Ed25519 capability tokens
(`terrane-authz`) paired with unified provenance routing (`terrane-catalog`):

- **Root block**: Signed by a configured 32-byte Ed25519 issuer public key,
  naming `subject`, `grants` (`domain`, glob `pattern`, and `verbs`: `read`,
  `fork`, `commit`, `tag`, `admin`), hard `expiry`, `holder` public key, and
  optional sorted `claims` (`<= 64`, including `writer_id` for WAL writers).
- **Attenuation links**: Any holder may derive a narrower token offline by
  appending a link intersecting grants (`attenuation_monotone`) and adding
  `Caveat::Before(timestamp)`, `Caveat::Ref(pattern)`, or
  `Caveat::Provenance(labels)` (`origin.*` and `endorsed.*` keys only; CBOR
  tag `2` is permanently reserved and rejected).
- **Possession proof & `Terrane-Selector`**: Authenticated HTTP requests carry
  `Terrane-Proof` (Ed25519 signature over method, raw target, SHA-256 body hash,
  timestamp, nonce, and optional BLAKE3 hash of canonical CBOR `Terrane-Selector`
  bytes encoded as unpadded base64url, RFC 4648 section 5). Active caller token
  revocation (`RecallTarget::TokenId`) is enforced on every authenticated
  request.
- **Endorsements, quorums, promotion, and recalls**: Authorized endorsers sign
  `Endorsement` objects verified against `[catalog.quorumRules]`; tiered
  `Selector` evaluation admits variants matching tier requirements while
  enforcing fail-closed deny-overrides on `RecallTarget::{ContentDigest,
  UnsignedPayload, TokenId}`. Cross-domain `promote` checks live recalls and
  copies required objects so recalled content can never be laundered across
  domains.

### Disclosure domains and existence hiding

Every store object and domain route lives in either `public` or
`private/<name>` (`1..=63` bytes from `[a-z0-9.-]`, excluding `.`, `..`, and
`"public"`). Unauthorized requests on any domain route return an
existence-hiding **`404 Not Found`**, and every `/v1/private/...` response
emits `Cache-Control: private, no-store`. Route parsing operates strictly on
raw wire targets before URL normalization and rejects `%2F`.

### The 15-route HTTP wire protocol (`Terrane.Wire`)

`terraned` (Axum over HTTP/1.1 and HTTP/2 with optional `rustls` TLS advertising
ALPN `["h2", "http/1.1"]`) serves the complete 15-route protocol:

| Method | Route | Purpose | Served by `terrane-edge`? |
| --- | --- | --- | --- |
| `GET` | `/v1/store` | Unauthenticated canonical CBOR `StoreRecord` (`STORE` UUID + `catalog_id`) | Yes (`200`) |
| `POST` | `/v1/<domain>/has` | Batch existence check for object IDs | No (`421`) |
| `GET` | `/v1/<domain>/packs/<id>` | Fetch pack bytes (validated byte range or `307` SigV4 redirect) | Yes (`307` redirect) |
| `PUT` | `/v1/<domain>/packs/<id>` | Upload verified pack (`maxPack` limit) | No (`421`) |
| `GET` | `/v1/<domain>/packs/<id>.idx` | Fetch binary pack index (`application/octet-stream`) | Yes (`200`) |
| `POST` | `/v1/<domain>/presign` | Batch presigned GET URLs (up to `256` validated ranges) | Yes (`200`) |
| `GET` | `/v1/<domain>/wal/<writer>` | Read writer's next expected WAL `(seq, prev_hash)` | No (`421`) |
| `POST` | `/v1/<domain>/wal/<writer>` | Create-if-absent (`If-None-Match: *`) signed L0 WAL append | No (`421`) |
| `PUT` | `/v1/<domain>/wal/<writer>/packs/<id>` | Upload writer-scoped WAL delta pack (returns 16-byte nonce) | No (`421`) |
| `GET` | `/v1/<domain>/catalog/<ns>/<key>[?all=1]` | Point lookup of winning variant (or all admitted variants with `?all=1`) | Yes when `?all=1` is absent and no uncompacted WALs exist (`200`, else `421`) |
| `GET` | `/v1/<domain>/catalog/<ns>?prefix=<p>&n=<k>[&after=<a>]` | Sorted catalog prefix scan with cursor pagination | No (`421`) |
| `GET` | `/v1/<domain>/catalog/_manifest` | Read latest verified L1 manifest, snapshot, and timestamp summary | Yes (`200`) |
| `POST` | `/v1/<domain>/provenance/endorse` | Submit policy-bound Ed25519 endorsement | No (`421`) |
| `POST` | `/v1/<domain>/provenance/recall` | Submit domain-scoped content, payload, or token recall | No (`421`) |
| `POST` | `/v1/provenance/recall` | Submit global content, payload, or token recall | No (`421`) |

Outside `/v1/`, `terraned` exposes `GET /healthz` (`status`, `packs`,
`wal_segments`), `GET /metrics` (Prometheus request counters), periodic
multi-replica hydration via `refresh_from_store`
(`TERRANE_REFRESH_INTERVAL_SECS`), stale-shelf WAL gap quarantine retry, and
optional authenticated `ns = "access"` LRU touch emission
(`gateway.accessTouchTokenFile`).

### Stateless zero-trust Hotcache edge worker (`terrane-edge`)

`terrane-edge` compiles to `wasm32-unknown-unknown` and is packaged by
[`pkgs/tools/terrane-edge-dist.nix`](../../pkgs/tools/terrane-edge-dist.nix)
into a Cloudflare Worker bundle (`shim.mjs` + `index.wasm`). Its object-store
port exposes only `get_object` and `list_prefix` — never write, swap, or
delete — and serves the 6 read-only routes (`Store`, `PackGet`, `Index`,
`Presign`, `CatalogManifest`, and single-variant `CatalogGet`). On catalog
lookups it verifies `Snapshot` and `Timestamp` signatures, checks that
`hotcache_digest(&hc) == manifest.hotcache_hash` and
`shard_tree_root(&hc.shards) == manifest.tree_root`, applies immediate global
and domain recalls, checks active caller token revocation, and returns
`421 Misdirected Request` (`NotServed(home)`) whenever uncompacted L0 WAL
segments exist for the domain or an unserved route is requested.

## Host cache security boundary

On a Linux host running Terrane daemons, content verification, disk accounting,
compaction signing authority, and filesystem presentation are split across six
privilege-separated system accounts (`Terrane.Programs`):

| Account | UID:GID | Extra groups | Network | Exclusive write ownership |
| --- | --- | --- | --- | --- |
| `terraned` | `420:420` | none | `AF_INET`, `AF_INET6`, `AF_UNIX` | Local `file://` home store (`CreateOnly` — packs, WALs, provenance) |
| `terrane-gc` | `421:421` | `terraned` (directory store) | `AF_INET`, `AF_INET6`, `AF_UNIX` | `gc/lease`, tombstones, quarantine, and pack/meta deletion (`ReadWrite`) |
| `terrane-cache` | `422:422` | `terraned` (directory store) | `AF_INET`, `AF_INET6`, `AF_UNIX` | Cache `chunks/`, `quarantine/`, `state/` |
| `terrane-seal` | `423:423` | `terrane-cache` | `PrivateNetwork=yes`, `AF_UNIX` only | Cache `staging/`, `sealed/`, `pending/` |
| `terrane-fuse` | `424:424` | `terrane-cache` | `AF_UNIX` only (`RestrictAddressFamilies=AF_UNIX`, host mount namespace) | None (read-only FUSE server over `/dev/fuse`) |
| `terrane-compact` | `425:425` | `terraned` (directory store) | `AF_INET`, `AF_INET6`, `AF_UNIX` (client-only seccomp) | L1 manifests, shards, Hotcache, `pack-dir`, signed `Snapshot`/`Timestamp`, `<domain>/leases/compact` (`CreateSwap` — never deletes); exclusive read access (`0400`) to `snapshotKeyFile` and `tsKeyFile` |

### Directory layout, ext4 project quotas, and fs-verity sealing

`terrane-cache-setup.service` executes `terrane-cached --setup-root` as root
before either cache daemon starts:

1. Verifies the cache root lies on an ext4 filesystem mounted with `prjquota`
   and formatted with `-O verity,project,quota`, binds the configured non-zero
   `project_id` with `FS_XFLAG_PROJINHERIT` (`aos-linux-project-quota`), and
   installs the kernel hard byte and inode limits via `quotactl(Q_SETQUOTA)`.
2. Creates the privilege-separated directory hierarchy inside one filesystem
   mount (`<root>` `422:422 0750`, `staging/` `423:422 2700`, `sealed/`
   `423:422 2750` with 256 fanout buckets, `pending/` `423:422 0700`, and
   `chunks/` / `quarantine/` / `state/` `422:422 0700`).

`terrane-seal` re-hashes staged files, enables and verifies `FS_IOC_ENABLE_VERITY`
/ `FS_IOC_MEASURE_VERITY`, publishes immutable `0440` sealed files via `linkat`,
and enforces fail-closed verity digest verification during crash recovery
(`Reason::VerityDigestMismatch`).

### Seccomp-bpf confinement and systemd lifecycle coupling

- `terrane-seal`, `terrane-cached`, and `terrane-compact` each install a
  default-deny `SECCOMP_MODE_FILTER` classic-BPF allowlist with
  `SECCOMP_FILTER_FLAG_TSYNC` (`aos-linux-seccomp`) so every thread shares the
  filter (`Seccomp: 2`):
  - `terrane_seal_profile()`: already-bound Unix-socket server IPC + fs-verity
    ioctls; excludes `socket`, `bind`, `listen`, `connect`, and all quota escapes.
  - `terrane_cached_profile()`: local cache + outbound client/IPC sockets +
    read-only `FS_IOC_MEASURE_VERITY`; excludes `FS_IOC_ENABLE_VERITY` and all
    quota escapes.
  - `terrane_compact_profile()`: local store + outbound client sockets only +
    `FIONBIO`/`FIOCLEX`; intentionally denies `bind`, `listen`, `accept`,
    `accept4`, `execve`/`fork`/`vfork`/`unshare`/`setns`, quota escapes, and
    all `FS_IOC_*_VERITY` ioctls.
- `terrane-cached.service` and `terrane-seal.service` remain coupled via
  `BindsTo=` / `PartOf=`.

## FUSE 7.40 passthrough, composefs, and writable mounts

Terrane supports two observationally equivalent read-only mount realizations
(`Realize.same_view`) plus writable overlayfs mounts:

- **FUSE 7.40 passthrough (`terrane-fuse`)**: Runs as UID `424`, GID `424` with
  supplementary group `terrane-cache` (`422`), `RestrictAddressFamilies=AF_UNIX`,
  `DeviceAllow=/dev/fuse rw`, ambient `CAP_SYS_ADMIN`, and zero mount-namespace
  directives so mounts propagate into the host mount namespace. Uses unlimited
  kernel entry/attribute timeouts (`Timeout::Unlimited`), reuses existing
  `backing(ino)` descriptors across concurrent opens without redundant IPC,
  closes backing descriptors only on `1 -> 0` refcount transition or `Destroy`,
  and rejects all post-destroy requests with `EIO`. Supports `--mode pinned`
  and `--mode following` (`SIGHUP` atomic `MOVE_MOUNT_BENEATH` swap).
- **Composefs and writable overlayfs (`terrane-mount`)**: Emits deterministic
  11-field `mkcomposefs --from-file` dumps for EROFS + overlayfs
  `verity=require`, and mounts writable upperdirs with
  `redirect_dir=nofollow,metacopy=off,index=off,userxattr`, committing mutations
  under per-mountpoint `flock` and swapping atomically via `MOVE_MOUNT_BENEATH`.

## Protocol surfaces and compaction-driven retention

`terraned` exposes four opt-in, fail-closed artifact-cache protocols backed
directly by the unified L0 WAL + L1 multimap catalog (`terrane-nar`,
`terrane-cache-core`, `terrane-surfaces`). Every surface emits real
`Format::Manifest::ContentRef` metadata so `terrane-gc` traces all live blobs
uniformly, filters reads through canonical attribution and `RecallSet` barriers,
and enforces retention (`retention` TTL and `quotaBytes`) during
`terrane-compact` compaction runs:

| Surface | `surface` value | Catalog namespace(s) | Key invariant |
| --- | --- | --- | --- |
| Nix binary cache | `nix` | `nix` | Wire-hash checked before NAR parse, co-signer token tracking, bounded staging with fixed-point settlement, pinned/unpinned recall barriers (`Nix.Catalog`, `Nix.Serve`) |
| REAPI v2 | `reapi` | `reapi-ac`, `reapi-cas` | Fail-closed transitive `ActionResult` output blob/tree verification and recall barrier; priority-stratified retention (`reapi-ac = 0`, `reapi-cas = 1`) |
| OCI Distribution v1.1 | `oci` | `oci` (`b/`, `m/`, `t/`, `r/`) | Manifest blobs guaranteed present; content-recalled tags refused; 6-stratum acyclic DAG retention policy |
| GitHub Actions Cache v2 | `actions` | `actions` | Exact and native `Multimap::prefix_scan` restore lookup with `%00`/`%25`/`%2F` escaping; baseline vs PR priority retention |

## AOS module, packaging, and qualification suites

### System module (`modules/services/terrane.nix`)

`modules/services/terrane.nix` is an opt-in Dendritic service module gated by
`options.aos.terrane.enable`:

- **Store, tiers, and timing**: `storeKind` / `storeLocation` define the
  `home = true` tier; `extraTiers` prepend read-through tiers; `timing`
  configures `CatalogTiming` (`writerTtl`, `readerTtl`, `listLag`, `grace`,
  `variantTtl`) with evaluation-time grace-margin assertions.
- **Catalog, compactor, gateway, and GC**: `catalog` renders `[catalog]`
  (`catalogId`, `snapshotKeys`, `tsKeys`, `compactLeaseTerm`,
  `compactLeaseMargin`, `minFreshness`, `quorumRules`, `routes`); `compactor`
  provisions UID `425` and hardened `terrane-compact.service` (`ReadOnlyPaths=`
  for signing keys, `TSYNC` seccomp); `gateway` renders `defaultSelector`,
  `maxScanLimit`, and `accessTouchTokenFile`; `gc` renders `[gc]` for
  `terrane-gc --config /etc/terrane/config.toml`; `exposures` supports
  `selector`, `freshness`, `retention`, and `quotaBytes` across all four
  expiring surfaces (`nix`, `reapi`, `oci`, `actions`).
- **Accounts and credential isolation**: Provisions UIDs/GIDs `420..425` via
  `aos.users` and `sysusers.d/terrane.conf`; `environmentFile` is scoped only to
  `terraned`, `terrane-gc`, `terrane-compact`, and `terrane-cached`.

### Packaging

- [`pkgs/tools/terrane.nix`](../../pkgs/tools/terrane.nix) builds
  `//crates/terrane:package` via `mkAosBazelPackage` (`-c opt`, `x86_64-linux`
  and `aarch64-linux`), bundling all **eight** native binaries (`terrane`,
  `terraned`, `terrane-gc`, `terrane-compact`, `terrane-cached`, `terrane-seal`,
  `terrane-fuse`, `terrane-job`).
- [`pkgs/tools/terrane-edge-dist.nix`](../../pkgs/tools/terrane-edge-dist.nix)
  builds `//crates/terrane/terrane-edge:wasm_package` for
  `wasm32-unknown-unknown` and packages the Cloudflare Worker bundle (`shim.mjs`
  + `index.wasm`) with `wasm-bindgen` and `esbuild`.

### Qualification suites

| Check attribute | Scope |
| --- | --- |
| `checks.formal.terrane` | Builds `formal/terrane/`, checks every Lean 4 proof with `-Werror`, runs `TerraneAudit`, and replays all 876 vectors in `terrane-model` |
| `checks.build.bazel.terrane` | Runs all 62 Bazel test targets across the 32 Terrane crates and 3 `aos-linux-*` crates — including `terrane-sdk` (unit, public-API, feature, clippy, doc, and doctest targets), `terrane-conformance` (`876/876` vectors, `completeness_gate`, `daemon_conformance`, `capability_audit`), `terrane-bench:regression_gates` (`TrackingAllocator`), and `//crates/terrane:package` |
| `checks.build.kernel-config` | Verifies `CONFIG_FS_VERITY=y` and `CONFIG_FUSE_PASSTHROUGH=y` in the AOS kernel |
| `checks.vm.terrane-kernel-primitives` | Headless Firecracker KVM VM qualifying ext4 `verity,project,quota` + `prjquota`, `terrane-cached` eviction past `> 512` items (`> 256` pinned), `terrane-seal` `> 8` idle connections + `SyncRecoverPage`, `terrane-fuse` passthrough + lease renewal past `2 * --lease-ttl`, `> 256 MiB` streaming commit/checkout, and composefs/overlayfs `verity=require` |
| `checks.vm.terrane-end-to-end-services` | Headless Firecracker KVM VM qualifying live TLS HTTP/2 `terraned`, trailing `HEADERS` gRPC `grpc-status`, all 4 surfaces across restart, `> 64 MiB` packs + `130 MiB` object, `terrane-compact`/`endorse`/`promote`/`recall`, `terrane-job` resume/fold, `quotaBytes`/`idle_ttl` GC reclamation, and `pkgs.terrane-edge-dist` in `pkgs.nodejs` |
| `checks.vm.terrane-systemd-stack` | Full AOS systemd server VM qualifying `modules/services/terrane.nix`, per-role `0400` `EnvironmentFile`, `ReadOnlyPaths`/`InaccessiblePaths`, `Type=notify` + `MemoryMax`, `Seccomp: 2` on all 4 seccomp daemons including `terrane-fuse --require-verity`, multi-domain `[[caches]]`, and `terrane-compact --all-domains` |
| `checks.vm.terrane-ci-scale` | Full AOS systemd VM qualifying `terraned`, `terrane-compact`, and `terrane-gc` under strict `MemoryMax=256M` cgroups with `> 256 MiB` cumulative packs + single `> 200 MiB` artifact, restart, refresh, compaction, GC, 100% SHA-256 read integrity, and zero OOM kills |
| `checks.vm.terrane-stock-clients` | Headless Firecracker KVM VM qualifying stock AOS-built `bazel` (`remote cache hit`, `> 10 MiB` CAS, output symlinks), stock AOS-built `nix` (`> 150 MiB` zstd closure over loopback sidecar + `nix store verify`), OCI v1.1, and GitHub Actions Cache v2 |
| `checks.vm.terrane-retention-gc-chaos` | Headless Firecracker KVM VM qualifying payload-byte `quotaBytes` + `idle_ttl` + sparse-pack repacking disk shrinkage, `reapi-ac -> reapi-cas` & Nix closure protection, and all 5 GC/compactor/S3 fault-injection chaos scenarios |
| `checks.vm.terrane-ha-resilience` | Headless Firecracker KVM VM qualifying `1,200` concurrent idle keep-alive/slowloris sockets, `> 500 req/s` Ed25519 `Terrane-Proof` traffic with slow uploads in flight, 2-replica round-robin staging + refresh coherence, and `< 20 KiB` deeply nested `.nar.zst` 4xx rejection |
| `checks.vm.terrane-host-cache-soak` | Headless Firecracker KVM VM qualifying `> 5,000`-item `terrane-cached` eviction under tight `prjquota`, `terrane-fuse` background lease renewal past `2 * --lease-ttl`, and dynamic post-boot gateway pack discovery without restart |
