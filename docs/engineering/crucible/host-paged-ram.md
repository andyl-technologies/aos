# Bounded Host RAM, Paging, and Scalable Store

Crucible runs many deterministic guest worlds concurrently and stores large
campaign object graphs without letting guest RAM, SQLite page caches, packed
content-store indices, or control-plane RPC frames grow unbounded in host RAM.
Every mechanism in this design is operational-only: none of these limits or
paging transitions alter guest-visible deterministic execution or content
identities.

## Host RAM policy and cgroup-v2 containment

`crates/crucible/crucible-qemu-host/src/ram_policy/` defines the explicit host
memory policy and admission budget:

- **`RamPolicy`** validates five operational parameters at construction:
  - `host_ram_budget_bytes`: aggregate host RAM budget across managed VMs.
  - `per_vm_soft_limit_bytes`: per-VM soft reclaim ceiling (`memory.high`).
  - `per_vm_hard_limit_bytes`: per-VM hard resident ceiling (`memory.max`).
  - `swap_mode`: [`SwapMode::Disabled`] (`memory.swap.max = 0`) or
    [`SwapMode::KernelSwapResidency { swap_max_bytes }`]
    (`memory.swap.max = <swap_max_bytes>`).
  - `cold_page_eviction_threshold_bytes`: resident-byte watermark at which
    paused-boundary cold-page eviction triggers.
- **`LinuxQemuCgroupLimits::from_ram_policy`** integrates `RamPolicy` directly
  with `linux_cgroup`, writing exact `memory.max`, `memory.high`, and
  `memory.swap.max` control values into the delegated attempt cgroup directory.
- **`MemoryBudget` and `MemoryBudgetPermit`** provide a lock-free RAII byte
  budget (`try_acquire`, `shrink`, `grow`, `release`, and automatic reclamation
  on `Drop`) so resident allocations and page-in operations fail closed before
  exceeding the host RAM ceiling.

## Native SQLite allocator bounds (`crucible-sqlite-heap`)

`crates/crucible/crucible-sqlite-heap/` is an Apache-2.0 host crate wrapping
the thread-safe integer-only allocator API of the linked `libsqlite3-sys`
library:

- `install_limit` (`sqlite3_hard_heap_limit64`) and `install_soft_limit`
  (`sqlite3_soft_heap_limit64`) enforce process-wide soft and hard SQLite heap
  ceilings via `install_limits(soft, hard)`.
- `memory_used` (`sqlite3_memory_used`) and `memory_highwater`
  (`sqlite3_memory_highwater(0)`) report live and peak native SQLite heap usage.
- `release_memory` (`sqlite3_release_memory`) triggers cache reclamation on
  pressure or pause boundaries.

`crucible-store`'s `SqliteBlobBackend` applies `SqliteHeapPolicy` on open
(installing process-wide limits plus per-connection `PRAGMA cache_size`,
`PRAGMA mmap_size = 0`, and `PRAGMA temp_store = FILE`), exposes
`release_cached_memory`, and reclaims cache memory after planned deletions.
`crucible-campaign` re-exports these configuration and release hooks for
campaign runtimes.

## Scalable B-tree packed index and `DecodeBudget`

`crates/crucible/crucible-store/src/content_store/packed/` replaces the flat
65,536-entry v1 packed index with a paged, Merkle-authenticated Copy-on-Write
B-tree:

- **Fixed 8 KiB pages** (`CRUCBTP1`) store canonical 37-byte order-preserving
  `ContentId` keys (`ObjectKind` tag + `schema_version` + 32-byte digest) and
  48-byte `(pack_id, offset, length)` entries (`MAX_LEAF_ENTRIES = 95`,
  `MAX_INTERNAL_CHILDREN = 106`).
- **O(log N) lookup in bounded RAM**: three page reads (24 KiB RAM) cover over
  1,000,000 indexed objects, lifting `MAX_LOGICAL_OBJECTS` from 65,536 to
  16,777,216.
- **Crash safety and tamper detection**: every page carries a BLAKE3 checksum
  verified against its parent's `(child_page_id, child_digest)` pointer, and
  root superblock updates in `.packed-admin/index-v1` publish via `fsync` +
  atomic `rename`. CoW inserts/deletes append O(height) pages without modifying
  live pages; `apply_repack` rebuilds a fresh densely compacted `.pages` file
  in O(N) streaming time and O(height) RAM.
- **`DecodeBudget`** (`crates/crucible/crucible-store/src/decode_budget.rs`)
  enforces explicit byte, item-count, and nesting-depth limits across
  `ContentEnvelope::from_canonical_bytes_with_budget`,
  `BlobHandle::read_all_budgeted`, `BudgetedReader`, and packed B-tree/manifest
  decoding so oversized or malformed inputs fail closed.

## Bounded control-plane RPC resume payloads

`crucible-control-api`, `crucible-control-client`, and `crucible-control-server`
bound inline HTTP/2 resume frames so single RPCs cannot allocate hundreds of
MiB of hex-encoded payloads in host RAM:

- Inline `ResumeSession` caps are tightened to 8 MiB for the model envelope
  (`RESUME_INLINE_MODEL_ENVELOPE_MAX_BYTES`), 4 MiB each for inline replay
  closures (`RESUME_REPLAY_CLOSURE_MAX_BYTES`) and observation sources
  (`RESUME_OBSERVATION_SOURCE_MAX_BYTES`), 24 MiB total inline resume body
  (`RESUME_SESSION_RPC_INLINE_MAX_BYTES`), and 64 MiB aggregate in-flight RPC
  body budget.
- Oversized inline payloads fail closed with `LifecycleApiError::PayloadTooLarge`
  (HTTP 413 `PAYLOAD_TOO_LARGE` / `resume-inline-payload-too-large`) on both
  client encoding and server admission.
- Larger artifacts transfer via bounded 256 KiB chunks (`ResumePayloadChunk`,
  `split_resume_payload_chunks`, `ResumePayloadAssembler`) with digest
  authentication, or via content-addressed durable references
  (`ResumeDurableArtifactRef`).

## Paused-boundary host RAM paging

`crates/crucible/crucible-qemu-host/src/ram_paging/` provides paused-boundary
cold-page eviction and on-demand page-in:

- **`PageResidencyBitset`** tracks resident versus evicted 4 KiB host pages.
- **`PagedRamRegion`** requires a paused guest boundary (`set_paused(true)`)
  before `evict_cold_range` persists dirty/resident 4 KiB pages to durable
  backing storage (`sync_data`), discards physical pages via
  `madvise(MADV_DONTNEED)`, updates the bitset, and shrinks the region's
  `MemoryBudgetPermit`. `restore_page_range` re-acquires `MemoryBudget` bytes
  (failing closed on exhaustion) and restores bit-exact pages from backing.
- **`probe_userfaultfd` and `UserfaultfdPager`** probe kernel `userfaultfd(2)`
  availability cleanly without panicking in unprivileged sandboxes. When
  permitted, `UserfaultfdPager` registers `UFFDIO_REGISTER_MODE_MISSING`,
  reserves `MemoryBudget` per faulted 4 KiB page, and resolves missing faults
  from durable backing via `UFFDIO_COPY`. When restricted (`EPERM`/`ENOSYS`),
  `select_paused_restore_mode` falls back to explicit eager page-range restore.

## Page-granular durable RAM store and lazy restore

`crates/crucible/crucible-store/src/ram/` integrates `crucible-ram`'s 4 KiB
logical page identities (`PageDigest`, `RegionTree`, `RamSnapshot`,
`RootRecord`) with `crucible-store`'s `ImmutableBlobBackend` and `DecodeBudget`:

- **`PageGranularRamStore`** persists 4 KiB logical guest RAM pages under
  `ObjectKind::RamExtent`, deduplicating identical pages by BLAKE3-256
  `PageDigest` and content identity both within a snapshot and across
  checkpoints (`persist_snapshot` and `persist_incremental_snapshot`).
- **`RamSnapshotManifest`** stores the `Scope::Exact` `RootRecord` alongside a
  canonical sorted unique-page palette and run-length encoded region page tables
  under `ObjectKind::ExactManifest`, failing closed when `DecodeBudget` byte,
  item, or depth ceilings are exceeded.
- **`LazyRamRestorer`** opens and verifies only the manifest and its Merkle
  `RegionTree` commitments without fetching page blobs eagerly, then loads
  requested 4 KiB page indices strictly on demand under `DecodeBudget` while
  authenticating every fetched page against its Merkle `PageDigest` and
  `ContentId`.
