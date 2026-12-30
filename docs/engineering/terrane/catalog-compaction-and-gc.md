# Catalog, compaction, and garbage collection

This page covers Terrane's storage backends (`terrane-store`), multi-tier
read-through caches (`terrane-tiers`), unified L0 WAL / L1 Prolly labeled
multimap (`terrane-catalog`), non-deleting compaction (`terrane-compact`), and
lease-fenced two-mark garbage collection (`terrane-gc`).

## Object-store backends and conditional-write probes (`terrane-store`)

Terrane coordinates all concurrency through four `OpenMode` capability levels
and four `KeyClass` mutation classes (`Immutable`, `Swap`, `Tombstone`,
`Probe`):

- **`FsStore` (`file://`)**: stores objects under `<root>/objects/d_<dir>/.../f_<leaf>.obj`
  plus a 24-byte sidecar `m_<leaf>.obj` `(gen, created, modified)`, serialized
  across 256 `flock` shards (`<root>/locks/00.lock..ff.lock` indexed by
  `blake3(key)[0]`). `create` uses `linkat` (`EEXIST` -> `Taken`); `swap`
  stream-verifies ETag before `renameat` + `fsync(parent_dir)`.
- **`S3Store` (`s3://` and `gs://`)**: S3/R2 uses `If-None-Match: *` and
  `If-Match`, mapping **both** HTTP `412` and HTTP `409` to `Taken`/`Mismatch`.
  GCS (`S3Config::for_gcs`, `gcs_interop = true`) uses
  `x-goog-if-generation-match: 0` / `<gen>` and prefers `x-goog-generation` as
  the response tag. Server wall time (`store_now`) is parsed from HTTP `Date:`
  headers.
- **`ScopedStore`**: longest-prefix routes (`[[catalog.routes]]`) binding each
  prefix to `(cred, bucket, OpenMode)` (`Store.ScopedStore.confined`).

Before opening in a writable mode, `TypedStore` runs a role-specific probe on
a fresh `PROBE/<nonce32>` key using two distinct payloads (`alpha` vs `bravo`),
falling back to `ReadOnly` on any unexpected response:

| Role | Probe | Steps | Key checks |
| --- | --- | --- | --- |
| `terraned` (`CreateOnly`) | `probe_create_only` | 3 | `create(a) -> Created(t)`, `create(b) -> Taken`, `get -> Some(a, t)`. Never calls `swap` or `delete`. |
| `terrane-compact` (`CreateSwap`) | `probe_create_swap` | 9 | `swap("1", b) -> Mismatch` (absent sentinel `"1"`, never `"0"` so GCS cannot create), `get -> None`, create+duplicate, wrong-tag swap, good swap (`u != t`), stale-tag swap, `get -> Some(b, u)`. Never calls `delete`. |
| `terrane-gc` (`ReadWrite`) | `probe_store` | 11 | Create+duplicate (if step 1 is `Taken`, stops immediately without deleting), wrong/good/stale swap, `delete`, `get -> None`, post-delete `swap(u, a) -> Mismatch`, `get -> None`. |

## Read-through tiers (`terrane-tiers`)

`terrane-tiers` stacks ordered `BlobTier` caches in front of one `HomeStore`:

- **Verified read-through (`Tiers.read_exact`)**: every cached blob is
  re-verified with `object_id(kind, bytes) == id`; mismatches count as misses
  and repair writable tiers atomically (`tmp/` + `fsync` + `renameat`).
  Read-only tiers (`writable == false`) are never written.
- **Write-home-first**: `HomeStore` accepts writes first; cache-tier fills are
  best-effort and never fail an acknowledged write.
- **Home-only catalog & WAL (`catalog_home_only`)**: `has`, WAL reads/appends,
  and L1 manifest lookups bypass cache tiers completely.

## L0 WAL and L1 Prolly labeled multimap (`terrane-catalog`)

### L0 WAL segments

Each writer inbox appends strictly sequential, hash-chained segments at
`<domain>/wal/<writer>/<seq20>.wal` (`seq >= 1`, `If-None-Match: *`). Each
segment commits to `catalog_id`, `prev_wal_hash`, a binary Merkle tree over its
`WalEntry` items (`"terrane-wal-merkle-v1"` with `0x02` empty, `0x00||CBOR`
leaf, `0x01||L||R` inner), `delta_packs`, and a strict Ed25519 signature over
`"terrane-wal-segment-sig-v1"`.

`Wal.silent_wal_gap_freedom` and `Wal.equivocation_detected_not_gap` guarantee
that missing sequences or broken `prev_wal_hash` chains are isolated per writer
rather than silently skipped.

### L1 Prolly multimap, Hotcache, and `pack-dir`

Compacted records are keyed by `(ns, key)` and hold a normalized set of
provenance-labeled `Variant`s (`variant_id` derived under
`"terrane-variant-id-v1"`). Prolly multimap shards use `limit = 256`,
`natural_levels = 8`, and boundary threshold `2^26` (`"terrane-shard-v1"`,
`"terrane-multimap-inner-v1"`, `"terrane-multimap-root-v1"`). Merging L1
shards with L0 WAL overlay is associative (`Multimap.merge_assoc`).

`Hotcache` (`"terrane-hotcache-v1"`) bundles the shard directory and an
LSB-first Bloom filter (`bloomBits`, default `65536`) so stateless readers like
`terrane-edge` verify `hotcache_digest(&hc) == manifest.hotcache_hash` and
`shard_tree_root(&hc.shards) == manifest.tree_root` before reading a single
leaf shard (`Multimap.hotcache_lookup_equiv`). Object-to-pack locations are
indexed separately in immutable `pack-dir` Prolly shards
(`"terrane-pack-dir-shard-v1"`, `"terrane-pack-dir-root-v1"`).

## Non-deleting compaction (`terrane-compact`)

`terrane-compact` (`crates/terrane/terrane-compact/src/engine.rs`) opens the
home store via `TypedStore::open_create_swap` (structurally incapable of
`DELETE`; `Multimap.compactor_never_deletes`), installs
`terrane_compact_profile()` `TSYNC` seccomp-bpf on Linux, acquires
`<domain>/leases/compact`, and re-checks both its `CLOCK_BOOTTIME` deadline
(`expires_at - margin`) and `STORE` UUID before every write.

Crash-safe 6-step commit order:

1. Upload immutable `pack-dir` leaf shards and root (`<domain>/catalog/pack-dir/<id>.cbor`).
2. Upload immutable multimap leaf shards (`<domain>/catalog/shards/<id>.cbor`).
3. Upload immutable `Hotcache` (`<domain>/catalog/hotcache/<digest>.cbor`).
4. Create immutable epoch-keyed L1 `Manifest` (`<domain>/manifests/<epoch20>-<seq20>.manifest`, `If-None-Match: *`; aborts on `ManifestSlotTaken`).
5. Create immutable signed `Snapshot` (`<domain>/provenance/snapshots/<epoch20>-<seq20>.cbor`, signed with `snapshotKeyFile`).
6. Create/CAS signed short-TTL `Timestamp` (`<domain>/provenance/timestamp.cbor`, signed with distinct `tsKeyFile`), then best-effort update `<domain>/manifests/_latest`.

During compaction, `terrane-compact` folds only each writer's contiguous valid
prefix (isolating gaps or corrupt segments), enforces exposure TTL/quota/LRU
retention using `ns = "access"` touches exclusively from
`trusted_touch_writers`, and emits a `Timestamp`-only refresh tick whenever no
new WAL segments or recall changes arrived.

On clean exit in `--once` mode (`Compactor::run_once`) and on graceful
`SIGTERM`/`SIGINT` shutdown in daemon mode, `terrane-compact` releases its
active `<domain>/leases/compact` lease via `Compactor::release_lease` by
CAS-swapping `expires_at` to `store_now` under `OpenMode::CreateSwap` — never
issuing `DELETE` and strictly preserving the monotonic `epoch`. Back-to-back
one-shot invocations with distinct per-process holder IDs therefore take over
immediately at `epoch + 1` without contending on `lease_term_secs`.

## Two-mark catalog garbage collection (`terrane-gc`)

`terrane-gc` (`crates/terrane/terrane-gc/src/runner.rs`,
`crates/terrane/terrane-catalog/src/gc_model.rs`) is the sole `OpenMode::ReadWrite`
daemon. `CatalogTiming` defaults to `writer_ttl = 3600`, `reader_ttl = 3600`,
`list_lag = 3600`, `grace = 86_400`, `variant_ttl = 2_592_000`, requiring:

```text
max(writer_ttl, reader_ttl) + 2 * list_lag < grace
mark_budget = grace - (max(writer_ttl, reader_ttl) + 2 * list_lag)   # default 21h
```

Each `Collector::run_cycle()` runs 9 ordered steps under a `CLOCK_BOOTTIME`-fenced
`gc/lease`:

1. Acquire/renew `gc/lease` (re-verified before every destructive step).
2. Sweep orphan pack tombstones (`gc/trash/`, `gc/trash-wal/`) whose `.idx` is
   already gone and `since + grace <= mark_taken`.
3. **Two-phase mark**:
   - **Phase 1** (bounded strictly `< mark_budget`): lists keys, verifies
     manifests, hotcaches, shards, pack-dirs, WALs, and recalls (failing closed
     on any corrupt/missing metadata). Live manifests include the latest
     accepted manifest, manifests newer than `grace`, manifests pinned by any
     listed WAL's `base_l1_epoch`, and manifests not yet superseded past `grace`.
   - **Phase 2**: walks the reachable `TRNPACK` object graph (`Commit -> Node
     -> Manifest -> Chunk` plus every surface's `catalog_variant_objects`
     roots) across all domains respecting `Domain::may_reference`, renewing the
     lease every 64 steps and failing closed on `MissingReachableObject`.
4. **Two-phase pack GC**: waited tombstones (`max(written, modified) + grace <=
   mark_taken`) are **restored** if needed again, or deleted strictly in
   **`.idx` -> `.pack` -> tombstone** order. Unpaired orphan `.pack` files past
   grace are tombstoned; unpaired `.idx` files past grace are deleted. Spare
   duplicate packs are tombstoned sequentially while decrementing live witness
   counts so all copies of a live object are never tombstoned together
   (`Collect.Catalog.catalog_gc_no_dedup_toctou`).
5. **Two-phase `StoredMeta` GC** (`gc/trash-meta/<domain>/<blake3(key)>`):
   restores resurgent metadata, deletes waited dead metadata (`target_key` ->
   tombstone), and tombstones unreferenced hotcaches, shards, pack-dirs, and
   snapshots past grace.
6. **WAL deletion & evidence-based quarantine** (`gc/quarantine-wal/`):
   deletes previously quarantined WALs past a second `grace`; deletes compacted
   WALs where `w.seq <= watermark.seq` and both `latest.created_at` and
   `w.created_at` are past `grace`; quarantines bad WALs only when
   `w.created_at + list_lag < latest.created_at`, `w.created_at + grace <=
   mark_taken`, and concrete evidence (`"corrupt"`, `"gap"`, or
   `"chain_broken"`) holds (`Collect.Catalog.catalog_gc_no_silent_wal_gap`).
7. Delete superseded, non-WAL-pinned manifests past `grace`.
8. Prune only expired, fully drained `TokenId` recalls (`may_prune_tombstone`);
   `ContentDigest` and `UnsignedPayload` recalls are never auto-pruned
   (`Collect.Catalog.catalog_anti_resurrection_reach`).
9. Delete stale `PROBE/` and `<domain>/wal/<writer>/PROBE/` objects past `grace`.
