# Architecture

Terrane is a content-addressed object store with branchable filesystem trees
and a unified L0 write-ahead log (WAL) / L1 Prolly labeled-multimap catalog.
Every byte lives in one object store (`file://`, `s3://`, or `gs://`) with zero
external database beside it; concurrency, compaction, provenance, and garbage
collection are coordinated solely through atomic conditional create
(`If-None-Match: *` / `ifGenerationMatch=0`) and conditional swap
(`If-Match` / `ifGenerationMatch=<gen>`).

This page maps the nine programs, their trust boundaries, the public
`terrane-sdk` library boundary, the demand-driven streaming pipeline, storage
backends, stock client surfaces, and host-cache isolation. See
[crate-structure.md](crate-structure.md) for the 32-crate dependency graph and
[glossary.md](glossary.md) for terminology.

## Nine-program privilege split (`Terrane.Programs`)

`formal/terrane/Terrane/Programs.lean` proves eighteen capability-isolation
theorems over Terrane's nine programs (eight native Linux binaries packaged by
[`pkgs/tools/terrane.nix`](../../../pkgs/tools/terrane.nix) plus one
WebAssembly edge worker packaged by
[`pkgs/tools/terrane-edge-dist.nix`](../../../pkgs/tools/terrane-edge-dist.nix)),
continuously audited against
[`modules/services/terrane.nix`](../../../modules/services/terrane.nix) and
`terrane-cli` by `terrane-conformance:capability_audit`:

| Program | System user (`UID:GID`) | Store `OpenMode` | Seccomp & systemd confinement | Exclusive authority |
| --- | --- | --- | --- | --- |
| `terrane` | Caller | Direct or Gateway | — | Holds caller's `0600` token bundle; delegates compaction to `terrane-compact`; never writes host cache dirs |
| `terraned` | `terraned` (`420:420`) | `CreateOnly` (or `ReadOnly` with `--read-only`) | `Type=notify`, `MemoryMax`, role `0400` `EnvironmentFile`, `InaccessiblePaths` on `store/gc` | Serves 15 `/v1` routes, admin `/healthz`/`/readyz`/`/metrics`, loopback Nix sidecar, REAPI Unix socket, and opt-in Nix/REAPI/OCI/Actions surfaces; holds public keys only |
| `terrane-gc` | `terrane-gc` (`421:421`) | `ReadWrite` | `Type=notify`, `MemoryMax`, role `0400` `EnvironmentFile` | Sole program allowed to `DELETE` store objects (`one_collector`) |
| `terrane-cached` | `terrane-cache` (`422:422`) | `ReadOnly` | `terrane_cached_profile()` (`TSYNC`), `Type=notify`, `MemoryMax`, `ReadOnlyPaths` on local store, `InaccessiblePaths` on `store/gc`, role `0400` `EnvironmentFile` | Sole writer of `chunks/`, `quarantine/`, `state/` (`one_cache_writer`); fetches upstream blobs, discovers gateway packs dynamically, and manages `O(1)` S3-FIFO + incremental lease journal |
| `terrane-seal` | `terrane-seal` (`423:423`) | None | `terrane_seal_profile()` (`TSYNC`), `Type=notify`, `MemoryMax`, `PrivateNetwork=yes`, `AF_UNIX` only | Sole writer of `staging/`, `sealed/`, `pending/` (`one_sealed_writer`, `sealer_isolated`); `poll(2)` reactor decoupling persistent clients from fs-verity sealing workers |
| `terrane-fuse` | `terrane-fuse` (`424:424`) | None | `terrane_fuse_profile()` (`TSYNC`), `MemoryMax`, `RestrictAddressFamilies=AF_UNIX`, `--require-verity` | Read-only FUSE 7.40 passthrough over `/dev/fuse` in host mount namespace (`fuse_isolated`) with background lease renewal and pinned-mode capability drop |
| `terrane-compact` | `terrane-compact` (`425:425`) | `CreateSwap` | `terrane_compact_profile()` (`TSYNC`), `Type=notify`, `MemoryMax`, role `0400` `EnvironmentFile` | Non-deleting L0->L1 compactor (`compactor_never_deletes`), online sparse-pack repacker, and sole reader (`0400`) of Snapshot and Timestamp signing seeds (`one_compactor_signing_keys`) |
| `terrane-job` | Caller | Direct or Gateway | — | Runs sharded tree jobs, writes `ns = "jobs"` WAL `CursorRecord`s, folds shards |
| `terrane-edge` | Cloudflare Worker | Read-only R2 (`get_object`, `list_prefix`) | WASM sandbox | Stateless 6-route zero-trust Hotcache reader; returns `421` to home gateway for everything else |

## Public Rust SDK boundary (`terrane-sdk`)

[`crates/terrane/terrane-sdk`](../../../crates/terrane/terrane-sdk/Cargo.toml)
is the **sole public Rust library boundary** into Terrane — used both by
external applications and by first-party AOS crates (`aos-sandbox`,
`aos-build-broker`, `terrane-cli` user commands, `terrane-jobs`,
`terrane-tiers`, and `terrane-fuse`'s host-cache client). All internal
protocol, format, HTTP, IPC, and cloud-SDK types remain hidden behind opaque
wrappers; internal `crates/terrane/*` crates are private implementation
details.

- **Capability-generic client handles**: `TerraneClient<M: AccessMode>` and
  `DomainClient<M: AccessMode>` parameterize read vs. write authority with a
  sealed `AccessMode` marker (`ReadOnly` / `ReadWrite`), exposed through
  ergonomic aliases `ReadOnlyClient`, `Client` (`TerraneClient<ReadWrite>`),
  `ReadOnlyDomainClient`, and `ReadWriteDomainClient`. Mutating methods exist
  strictly on `ReadWrite` handles so attempting a write on `ReadOnlyClient`
  fails at compile time, and connecting a `ReadOnlyClient` opens direct stores
  in `OpenMode::ReadOnly` with zero write probes.
- **Fail-closed trust, credentials, and write capabilities**: `TrustPolicy`
  deliberately omits `Default` and requires explicit issuer/snapshot/timestamp
  trust roots (or an explicit `TrustPolicy::unverified_local_dev()` opt-in).
  `Credentials` encapsulates mode-`0600` Ed25519 token bundles and offline
  monotonic attenuation without ever exposing raw token minting. Direct-store
  mutations require a `WriteCapability` that opens bucket routes strictly in
  `OpenMode::CreateOnly` on `<domain>/wal/<writer>/` and provenance prefixes —
  never `OpenMode::ReadWrite` (delete) or `OpenMode::CreateSwap` (compactor).
- **Orthogonal Cargo features and Bazel targets**: callers pay only for the
  capabilities they link. Cargo features (`auth`, `serde`, `gateway`,
  `direct-fs`, `direct-s3`, `direct-gcs`, `direct-all`, `host-cache`, `index`,
  `trees`, `mount`, `surfaces`, `archive`, `test-support`, `full`) map to six
  Bazel targets in `crates/terrane/terrane-sdk/BUILD.bazel`:
  - `:terrane_sdk_types` (`auth`, `serde`) — transport-free validated types
  - `:terrane_sdk_host_cache` (`host-cache`, `index`) — strictly network-less,
    Tokio-less, auth-less Unix-socket IPC client and structural index reader
    linked by `terrane-fuse`
  - `:terrane_sdk` (`auth`, `gateway`, `serde`) — default HTTP gateway client
  - `:terrane_sdk_local` (`gateway`, `direct-fs`, `trees`, `host-cache`,
    `index`, `mount`, `surfaces`, `archive`, `serde`) — local + gateway stack
    linked by `aos-sandbox` and `aos-build-broker`
  - `:terrane_sdk_full` (`full`) — all transports including S3 and GCS
  - `:terrane_sdk_test_support` (`testonly = True`) — deterministic in-memory
    `TestStore`, `FaultInjector`, and `TestHostCache` test doubles
- **Custom user cache namespaces (`TRNCACHE1`)**: `CustomCache` (under feature
  `surfaces`) encodes custom application cache metadata with `GenericCacheMeta`
  v1 (`TRNCACHE1`), supporting eviction priority strata, bounded user metadata,
  and `verify_refs_exist` cross-entry protection references traced uniformly by
  `terrane-compact` retention and `terrane-gc`.
- **Bazel visibility lockdown and automated audit**:
  [`crates/terrane/BUILD.bazel`](../../../crates/terrane/BUILD.bazel) defines
  three package groups (`//crates/terrane:terrane_internal`,
  `//crates/terrane:compactor_only`, and `//crates/terrane:gc_only`). Every
  internal `crates/terrane/*/BUILD.bazel` crate is locked to its narrowest
  package group — only `terrane-sdk` keeps `//visibility:public` as a library
  target — and `terrane-conformance:capability_audit` fails closed if any
  non-Terrane crate bypasses `terrane-sdk`, if `terrane-sdk` pulls a privileged
  daemon crate or leaks internal symbols, if `terrane-fuse` pulls network or
  async dependencies, or if any internal Bazel package re-widens visibility.

## Storage backends and streaming `ObjectStore`

`terrane-store` provides a unified streaming `ObjectStore` trait
(`get_stream`, `get_range_stream`, `create_stream`, paginated `list_prefix_page`,
conditional `create` and `swap`) backed by:

- **`FsStore` (`file://`)**: POSIX directory store with V2 sidecar ETag/mtime
  caching for `O(1)` `head()`, torn-window hardening, and bounded directory
  caches.
- **`S3Store` (`s3://` and GCS HMAC interop)**: Multipart `create_stream`,
  explicit request timeouts, per-attempt header capture resets, fail-closed
  `Last-Modified` validation, and automatic SDK retries disabled on conditional
  `PutObject` so post-commit 5xx/transport drops never turn into false `412`
  `Taken`/`Mismatch` outcomes.
- **`GcsJsonStore` (`gs://`)**: Native Google Cloud Storage JSON API client
  using `ifGenerationMatch=0` / `ifGenerationMatch=<gen>` conditional writes,
  resumable `create_stream` uploads, ranged streaming reads, paginated listing,
  and pluggable `GcsTokenSource` authentication (static/env, GCE metadata
  server, and ADC/WIF STS + IAM impersonation).

All lease-holding daemons (`terrane-compact` and `terrane-gc`) share
`FencedLease<L>` (`terrane-store::fenced_lease`), sampling monotonic
`CLOCK_BOOTTIME` strictly before acquisition/renewal RPCs, renewing proactively
at half-window, and verifying `STORE` UUID before destructive phases.

## Demand-driven catalog and streaming pack pipeline

Every Terrane reader and writer (`terraned`, `terrane-cli`, `terrane-jobs`,
`terrane-tiers`, and — strictly via `terrane-sdk` — `aos-sandbox` and
`aos-build-broker`) runs on four bounded-memory abstractions in
`terrane-store` rather than eagerly hydrating whole stores or buffering large
artifacts in RAM:

- **`CatalogClient`**: Resolves verified L1 manifests (`_latest` hint +
  Ed25519 `Snapshot`/`Timestamp` verification + fail-closed global and domain
  recalls) overlaid with incremental L0 WAL segments behind byte-budgeted LRU
  caches (`shard_cache_bytes`).
- **`DemandPackReader`**: Serves arbitrary object reads via ranged `.pack`
  frame fetches (`get_range` / HTTP `206 Partial Content`) with per-frame
  digest verification and chunked streaming (`read_stream`).
- **`StreamingPackWriter`**: Chunks incoming streams through `StreamingChunker`
  (FastCDC), deduplicates live objects in `O(log N)`, seals zstd `TRNPACK`
  packs at `32 MiB` (`SEAL_AT`), and uploads `.pack` before `.idx` in strict
  create-before-reference order.
- **`WalPublisher`**: Appends signed sequential L0 WAL segments with CAS
  `Taken` retry loops that preserve already-uploaded `delta_packs` across
  retries.

## End-to-end data flows

### Write path (CLI / surface -> L0 WAL)

```text
terrane / terrane-job / stock surface client
  │  1. Stream chunks (StreamingChunker) + deduplicate via POST /v1/<domain>/has
  │  2. Stream 32 MiB TRNPACKs via StreamingPackWriter (PUT /packs/<id> or /wal/<w>/packs/<id>)
  │  3. Append signed sequential WAL segment via WalPublisher (If-None-Match: *)
  ▼
terraned (UID 420, OpenMode::CreateOnly, zero-copy pack persistence)
  │  Verifies token chain, PoP (64-shard ShardedReplayCache), active recalls,
  │  pack framing/digests, WAL chain (seq, prev_wal_hash, catalog_id)
  │  Multi-step surface uploads stream directly to disk-backed stagingDir
  ▼
Home Object Store (file:// | s3:// | gs://)
```

Direct-store writes (`file://`, `s3://`, `gs://`) run the same four-phase
`terrane-procedure` plan with sibling `.idx` uploads (`Transport::Direct`),
while gateway writes strip `Effect::PutDeltaIndex` (`Transport::Gateway`) so
`terraned` verifies the pack and derives `.idx` server-side.

### Zonal read-only sidecar and stock client surfaces

`terraned` supports two deployment roles over the same bucket:

- **Home read/write gateway (`OpenMode::CreateOnly`)**: Accepts `/v1` writes
  and opt-in Nix, REAPI v2, OCI Distribution v1.1, and GitHub Actions Cache v2
  mutations using either `Authorization: Terrane` + `Terrane-Proof` or opt-in
  per-surface/per-repo `Authorization: Bearer` rules
  (`gateway.surfaceBearerTokens`), `SO_PEERCRED`-scoped local REAPI Unix
  sockets (`--reapi-unix-socket` for stock `bazel --remote_cache=unix://...`),
  and loopback-only Nix sidecar listeners (`--loopback-nix-listener` strictly
  bound to `127.0.0.1` / `[::1]` for stock `nix copy` / `nix build`).
- **Zonal read-only reader (`--read-only --write-gateway <URL>`)**: Opens the
  home store strictly in `OpenMode::ReadOnly` with zero write probes, serves
  all reads locally via `CatalogClient` + `DemandPackReader`, and forwards
  mutating stock-client surface requests (such as local `nix copy --to` on the
  loopback Nix listener) to the upstream home `--write-gateway`.

All four protocol surfaces share `SurfaceCatalogDescriptor` and an `O(N log N)`
`ProtectionIndex` (`terrane-surfaces::descriptor`) so WAL metadata carries real
payload byte sizes and cross-record closure references (`reapi-ac -> reapi-cas`,
Nix `References:`, OCI 6-stratum DAG, and Actions baseline vs PR priority).

### Compaction and online sparse-pack repacking (`terrane-compact`)

```text
terrane-compact (UID 425, OpenMode::CreateSwap, TSYNC seccomp, --all-domains)
  │  1. Acquire <domain>/leases/compact (FencedLease, CLOCK_BOOTTIME fenced)
  │  2. Validate per-writer L0 WAL prefixes (isolate corrupt/equivocating writers)
  │  3. Fold O(Delta) into L1 Prolly multimap + decoupled periodic retention
  │     sweeps (payload-byte quota_bytes, idle_ttl, ProtectionIndex closures)
  │  4. Optional online sparse-pack repacking (--repack-threshold): stream
  │     single-witness live objects from fragmented packs into consolidated
  │     32 MiB main packs (zero DELETE calls)
  │  5. Commit crash-safely:
  │     pack-dir shards -> multimap shards -> dynamic Hotcache (Bloom) ->
  │     Manifest -> signed Snapshot -> signed Timestamp -> _latest hint
  ▼
Home Object Store (zero DELETE calls)
```

### Read path (gateway, edge, and host cache)

```text
Edge read:  client -> terrane-edge (WASM) -> R2 (get/list only)
                      ├─ 6 served routes & no uncompacted WAL -> verify Snapshot/Timestamp/Hotcache/Recalls -> 200 / 307
                      └─ write / scan / ?all=1 / live WAL -> 421 NotServed(home) -> client re-signs to terraned

Host mount: workload -> kernel VFS -> terrane-fuse (UID 424, FUSE 7.40 passthrough, TSYNC seccomp)
                                         │  SCM_RIGHTS + SO_PEERCRED (cache.sock) + background lease renewal
                                         ▼
                                      terrane-cached (UID 422, O(1) arena S3-FIFO + append-only lease journal)
                                         │  dynamic gateway pack discovery (GET /v1/<domain>/packs)
                                         │  reassemble fd -> SCM_RIGHTS (seal.sock)
                                         ▼
                                      terrane-seal (UID 423, PrivateNetwork=yes, poll(2) reactor)
                                         │  FS_IOC_ENABLE_VERITY + Step-7 BLAKE3 check + linkat(staging -> sealed)
                                         ▼
                                      ext4 (-O verity,project,quota, -o prjquota)
```

`terrane-cached` maintains an `O(1)` arena-indexed S3-FIFO eviction engine with
persisted partial eviction progress, an append-only incremental lease journal
with compaction (`state/leases.journal`), a bounded LRU pack-index cache, and
dynamic gateway pack discovery (`GET /v1/<domain>/packs`) so newly pushed packs
are resolved without restarting the cache daemon.

### Reclamation path (two-mark catalog GC)

`terrane-gc` (UID `421`, `OpenMode::ReadWrite`) acquires `gc/lease` via
`FencedLease`, runs a deduplicated, bounded-concurrency Phase 1 mark across all
domains (validating WAL signatures against configured `issuer_keys`, verifying
companion `Snapshot` signatures against `snapshot_keys`, preserving cross-domain
`private/<name> -> public` references, and isolating corrupt WALs) and a Phase 2
pack reachability walk. Unreachable and repacked sparse packs and metadata past
`timing.grace` are tombstoned under `gc/trash/`, `gc/trash-wal/`, and
`gc/trash-meta/`, restored on mark resurgence, and deleted strictly in `.idx` ->
`.pack` -> tombstone order after a second mark past `grace`. Accepted L1
manifests are deleted strictly tail-only (`min(seq)`) so pinned older manifests
never cause interior chain holes, while orphaned snapshot-less manifests and
domain-scoped `PROBE` artifacts age out cleanly past `grace`.

## Key invariants across subsystem boundaries

- **Single source of specification**: every wire codec, state transition, and
  security check is mirrored in `formal/terrane/` and locked by 876
  conformance vectors plus daemon-level conformance and capability-isolation
  audits in `terrane-conformance`
  ([testing-and-gates.md](testing-and-gates.md)).
- **Existence hiding**: every unauthorized `/v1/<domain>/...` request maps to
  `404 Absent` (`Wire.Gateway.handle_agree`, `Domains.observe_agree`), and
  every `/v1/private/*` response carries `Cache-Control: private, no-store`.
- **Fail-closed conditional probes**: `terraned`, `terrane-compact`, and
  `terrane-gc` refuse to serve if their role-specific startup probe fails.
- **No external metadata database**: `STORE`, packs, WAL segments, L1 shards,
  Hotcache, manifests, snapshots, timestamps, endorsements, recalls, and leases
  all live in the single object store under disjoint key prefixes.
