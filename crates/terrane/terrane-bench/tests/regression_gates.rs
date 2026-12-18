//! Fail-closed memory, allocation, I/O amplification, and algorithmic scaling
//! regression gates for Terrane using [`alloc_track::TrackingAllocator`].
//!
//! Every assertion in this suite measures deterministic quantities — peak/live
//! heap bytes, allocation counts, S3-FIFO examination counts, and exact object
//! store `GET`/`LIST` call counts — so CI never suffers wall-clock CPU-load
//! flakiness while failing closed if a change regresses:
//!
//! 1. **Bounded `O(LRU)` heap growth** (`ShardedReplayCache`, `IndexedQueues`
//!    S3-FIFO steady-state churn, and `DemandPackReader` `O(target)` demand
//!    checkout vs `O(store)`).
//! 2. **`O(N log N)` 50,000-entry compaction retention/pack-dir & 1,000-manifest
//!    GC scaling** (bounded per-entry / per-manifest heap and shared-shard I/O
//!    deduplication).
//! 3. **`O(1)` 16,384-key host-cache S3-FIFO eviction & durable leases** (zero
//!    heap allocations on access, `O(1)` examined nodes and `< 4 KiB` heap delta
//!    on single-victim eviction, bounded heap for 16,384-key leases).
//! 4. **`terrane-edge` `/presign` & `_latest`-miss I/O bounds + all four
//!    protocol surfaces** (Nix, REAPI v2, OCI v1.1, Actions Cache v2).

#[path = "../src/alloc_track.rs"]
mod alloc_track;

use std::sync::{Arc, LazyLock};

use bytes::Bytes;
use ed25519_dalek::SigningKey;
use terrane_authz::{SKEW_SECONDS, ShardedReplayCache};
use terrane_bench::counting::CountingStore;
use terrane_bench::metrics::AllocTracker;
use terrane_bench::suites::deterministic_bytes;
use terrane_bench::suites::scale::{
    probe_edge_presign_and_latest_miss, run_host_cache_lease_scale, run_multi_manifest_gc_scale,
    run_retention_and_pack_dir_scale,
};
use terrane_bench::suites::surfaces::verify_all_four_surfaces_roundtrip;
use terrane_cached::IndexedQueues;
use terrane_core::base::{ContentRef, Digest, Kind};
use terrane_core::ident::object_id;
use terrane_format::commit::{
    Ed25519StrictScheme, StoredCommit, decode_commit, encode_commit, sign_commit,
};
use terrane_format::domain::Domain;
use terrane_format::keys::{NONCE_BYTES, StoreKey};
use terrane_format::node::{StoredEntry, StoredNode, decode_node, encode_node};
use terrane_format::records::StoreRecord;
use terrane_pack::{PackBody, PackBuilder, encode_index, index_of};
use terrane_store::{
    CatalogClient, CatalogClientConfig, DEFAULT_OBJECT_CACHE_BYTES, DemandPackReader, MemoryBucket,
    ObjectStore,
};
use tokio::sync::Mutex;

#[global_allocator]
static ALLOCATOR: alloc_track::TrackingAllocator = alloc_track::TrackingAllocator::new();

/// Process-wide serialization lock so parallel `cargo test` / Bazel test
/// threads never overlap their `TrackingAllocator` measurement windows.
static ALLOC_WINDOW_LOCK: LazyLock<Mutex<()>> = LazyLock::new(|| Mutex::new(()));

#[tokio::test]
async fn gate_bounded_lru_heap_growth_and_demand_checkout() {
    let _guard = ALLOC_WINDOW_LOCK.lock().await;

    // 1. `ShardedReplayCache` steady-state churn across 4x total capacity MUST
    //    NOT grow live heap linearly with total operations processed.
    //    Use `REPLAY_CAP / 2` per wave so per-shard hash skew never trips a
    //    single 64-slot shard cap within one wave while exercising 4x total
    //    capacity across 8 expiry waves (16,384 recorded nonces).
    const REPLAY_CAP: usize = 4_096;
    const WAVE_SIZE: u64 = (REPLAY_CAP / 2) as u64;
    let replay = ShardedReplayCache::new(REPLAY_CAP, 30);
    let mut now = 1_700_000_000u64;
    for i in 0..WAVE_SIZE {
        let mut nonce = [0u8; 16];
        nonce[..8].copy_from_slice(&i.to_le_bytes());
        assert!(replay.record(now, now, nonce.to_vec()));
    }

    let live_before_replay_churn = ALLOCATOR.live_bytes();
    ALLOCATOR.reset_window();
    for wave in 1u64..=8 {
        now += SKEW_SECONDS + 10;
        for j in 0..WAVE_SIZE {
            let id = wave * WAVE_SIZE + j;
            let mut nonce = [0u8; 16];
            nonce[..8].copy_from_slice(&id.to_le_bytes());
            assert!(replay.record(now, now, nonce.to_vec()));
        }
    }
    let live_after_replay_churn = ALLOCATOR.live_bytes();
    let replay_snap = ALLOCATOR.snapshot_window();
    let replay_live_growth = live_after_replay_churn.saturating_sub(live_before_replay_churn);
    assert!(
        replay.len() <= REPLAY_CAP,
        "ShardedReplayCache exceeded capacity: {} > {REPLAY_CAP}",
        replay.len()
    );
    assert!(
        replay_live_growth <= 512 * 1024,
        "ShardedReplayCache live heap grew by {replay_live_growth} B across 4x-capacity churn (limit 512 KiB)"
    );
    let replay_peak_delta = replay_snap
        .peak_live_heap_bytes
        .saturating_sub(live_before_replay_churn);
    assert!(
        replay_peak_delta <= 1024 * 1024,
        "ShardedReplayCache peak live heap delta {replay_peak_delta} B exceeded 1 MiB"
    );

    // 2. `IndexedQueues` S3-FIFO steady-state churn at fixed resident count
    //    (2,048 entries, churning 8,192 insert+evict operations) MUST reuse
    //    arena slots with bounded live heap growth.
    const QUEUE_ENTRIES: usize = 2_048;
    const ITEM_SIZE: u64 = 4096;
    let mut queues: IndexedQueues<u64> = IndexedQueues::empty(QUEUE_ENTRIES as u64 * ITEM_SIZE);
    for i in 0..QUEUE_ENTRIES as u64 {
        queues.insert_in_place(i, ITEM_SIZE);
    }

    let live_before_queue_churn = ALLOCATOR.live_bytes();
    ALLOCATOR.reset_window();
    for step in 0..8_192u64 {
        let plan = queues.plan_in_place(|_| false, 16, ITEM_SIZE);
        assert!(plan.satisfied, "steady-state eviction plan must succeed");
        let new_key = (QUEUE_ENTRIES as u64) + step;
        queues.insert_in_place(new_key, ITEM_SIZE);
        if step.is_multiple_of(4) {
            queues.access_in_place(&new_key);
        }
    }
    let live_after_queue_churn = ALLOCATOR.live_bytes();
    let queue_live_growth = live_after_queue_churn.saturating_sub(live_before_queue_churn);
    assert_eq!(queues.len(), QUEUE_ENTRIES);
    assert!(
        queue_live_growth <= 512 * 1024,
        "IndexedQueues arena churn grew live heap by {queue_live_growth} B (limit 512 KiB)"
    );

    // 3. `DemandPackReader` demand checkout of one 16 KiB file from a 12 MiB
    //    store MUST transfer and allocate `O(target)` rather than `O(store)`.
    let bucket = MemoryBucket::with_clock(1_700_000_000, 0);
    let store_rec = StoreRecord::new([0xA7; 16]);
    let _ = bucket
        .create(
            "STORE",
            Bytes::from(store_rec.encode().unwrap_or_else(|e| panic!("{e}"))),
        )
        .await;

    // 12 MiB of unrelated packs (12 x 1 MiB).
    for p in 0..12u64 {
        let mut pb = PackBuilder::new();
        for c in 0..4u64 {
            let data = deterministic_bytes(p * 17 + c + 1, 256 * 1024);
            pb.add(PackBody::store_raw(Kind::Chunk, data))
                .unwrap_or_else(|e| panic!("add bulk: {e}"));
        }
        let pack_bytes = pb.close().unwrap_or_else(|e| panic!("close bulk: {e}"));
        let pack_id = object_id(Kind::Pack, &pack_bytes);
        let idx = index_of(&pack_bytes).unwrap_or_else(|e| panic!("index bulk: {e}"));
        let idx_bytes = encode_index(&idx).unwrap_or_else(|e| panic!("enc idx: {e}"));
        let mut nonce = [0u8; NONCE_BYTES];
        nonce[..8].copy_from_slice(&(p + 1).to_le_bytes());
        let _ = bucket
            .create(
                &StoreKey::Pack {
                    domain: Domain::Public,
                    id: pack_id,
                    nonce,
                }
                .render()
                .unwrap_or_else(|e| panic!("{e}")),
                Bytes::from(pack_bytes),
            )
            .await;
        let _ = bucket
            .create(
                &StoreKey::Index {
                    domain: Domain::Public,
                    id: pack_id,
                    nonce,
                }
                .render()
                .unwrap_or_else(|e| panic!("{e}")),
                Bytes::from(idx_bytes),
            )
            .await;
    }

    // One 16 KiB target file + commit.
    let target_payload = deterministic_bytes(0xBEEF, 16 * 1024);
    let target_chunk_id = object_id(Kind::Chunk, &target_payload);
    let leaf = StoredNode::Leaf(vec![(
        b"target.bin".to_vec(),
        StoredEntry::File {
            content: ContentRef::Inline(target_chunk_id),
            size: target_payload.len() as u64,
            executable: false,
        },
    )]);
    let leaf_bytes = encode_node(&leaf).unwrap_or_else(|e| panic!("enc node: {e}"));
    let leaf_id = object_id(Kind::Node, &leaf_bytes);
    let signer_sk = SigningKey::from_bytes(&[0x71; 32]);
    let signed = sign_commit(
        &Ed25519StrictScheme,
        &signer_sk.to_bytes(),
        &StoredCommit {
            tree: leaf_id,
            parents: Vec::new(),
            author: "gate".to_owned(),
            time: 1_700_000_000,
            message: "demand gate".to_owned(),
            token: Digest::ZERO,
            signer: signer_sk.verifying_key().to_bytes().to_vec(),
            signature: Vec::new(),
        },
    )
    .unwrap_or_else(|e| panic!("sign commit: {e}"));
    let commit_bytes = encode_commit(&signed).unwrap_or_else(|e| panic!("enc commit: {e}"));
    let commit_id = object_id(Kind::Commit, &commit_bytes);

    for (tag, bodies) in [
        (
            200u64,
            vec![PackBody::store_raw(Kind::Chunk, target_payload.clone())],
        ),
        (
            201u64,
            vec![
                PackBody::store_raw(Kind::Node, leaf_bytes),
                PackBody::store_raw(Kind::Commit, commit_bytes),
            ],
        ),
    ] {
        let mut pb = PackBuilder::new();
        for b in bodies {
            pb.add(b).unwrap_or_else(|e| panic!("add target: {e}"));
        }
        let pack_bytes = pb.close().unwrap_or_else(|e| panic!("close target: {e}"));
        let pack_id = object_id(Kind::Pack, &pack_bytes);
        let idx = index_of(&pack_bytes).unwrap_or_else(|e| panic!("idx target: {e}"));
        let idx_bytes = encode_index(&idx).unwrap_or_else(|e| panic!("enc idx: {e}"));
        let mut nonce = [0u8; NONCE_BYTES];
        nonce[..8].copy_from_slice(&tag.to_le_bytes());
        let _ = bucket
            .create(
                &StoreKey::Pack {
                    domain: Domain::Public,
                    id: pack_id,
                    nonce,
                }
                .render()
                .unwrap_or_else(|e| panic!("{e}")),
                Bytes::from(pack_bytes),
            )
            .await;
        let _ = bucket
            .create(
                &StoreKey::Index {
                    domain: Domain::Public,
                    id: pack_id,
                    nonce,
                }
                .render()
                .unwrap_or_else(|e| panic!("{e}")),
                Bytes::from(idx_bytes),
            )
            .await;
    }

    let counting = CountingStore::new(bucket);
    let dyn_store: Arc<dyn ObjectStore> = Arc::new(counting.clone());
    let live_before_demand = ALLOCATOR.live_bytes();
    ALLOCATOR.reset_window();
    counting.reset_counters();
    let catalog = Arc::new(CatalogClient::new(
        dyn_store,
        CatalogClientConfig::default(),
    ));
    let state = catalog
        .resolve_domain(&Domain::Public)
        .await
        .unwrap_or_else(|e| panic!("resolve domain: {e}"));
    let reader = DemandPackReader::new(Arc::clone(&catalog), DEFAULT_OBJECT_CACHE_BYTES);
    let commit_raw = reader
        .get_object_in_state(&state, Kind::Commit, commit_id)
        .await
        .unwrap_or_else(|e| panic!("load commit: {e}"))
        .unwrap_or_else(|| panic!("commit missing"));
    let commit = decode_commit(&commit_raw).unwrap_or_else(|e| panic!("decode commit: {e}"));
    let tree_raw = reader
        .get_object_in_state(&state, Kind::Node, commit.tree)
        .await
        .unwrap_or_else(|e| panic!("load tree: {e}"))
        .unwrap_or_else(|| panic!("tree missing"));
    let _tree = decode_node(&tree_raw).unwrap_or_else(|e| panic!("decode tree: {e}"));
    let fetched = reader
        .get_object_in_state(&state, Kind::Chunk, target_chunk_id)
        .await
        .unwrap_or_else(|e| panic!("load file: {e}"))
        .unwrap_or_else(|| panic!("chunk missing"));
    let demand_snap = ALLOCATOR.snapshot_window();
    let demand_io = counting.snapshot();

    assert_eq!(fetched.as_ref(), target_payload.as_slice());
    let total_transferred = demand_io.get_bytes + demand_io.get_range_bytes;
    assert!(
        total_transferred <= 1024 * 1024,
        "demand checkout transferred {total_transferred} B from 12 MiB store (limit 1 MiB)"
    );
    let demand_peak_delta = demand_snap
        .peak_live_heap_bytes
        .saturating_sub(live_before_demand);
    assert!(
        demand_peak_delta <= 4 * 1024 * 1024,
        "demand checkout peak live heap delta {demand_peak_delta} B exceeded 4 MiB on 12 MiB store"
    );
}

#[tokio::test]
async fn gate_50k_compaction_retention_pack_dir_and_1k_manifest_gc_scaling() {
    let _guard = ALLOC_WINDOW_LOCK.lock().await;

    // 1. Full 50,000-entry `terrane-compact` retention + Prolly pack-dir scaling gate.
    const ENTRY_COUNT: usize = 50_000;
    let live_before_compact = ALLOCATOR.live_bytes();
    ALLOCATOR.reset_window();
    let summary = run_retention_and_pack_dir_scale(ENTRY_COUNT)
        .unwrap_or_else(|e| panic!("50k retention/pack-dir failed: {e}"));
    let compact_snap = ALLOCATOR.snapshot_window();

    assert_eq!(summary.surviving_variants, 37_500);
    assert_eq!(summary.evicted_variants, 12_500);
    assert_eq!(summary.pack_dir_entries, ENTRY_COUNT);
    assert!(summary.pack_dir_shards >= 1);

    let compact_peak_delta = compact_snap
        .peak_live_heap_bytes
        .saturating_sub(live_before_compact);
    assert!(
        compact_peak_delta <= 128 * 1024 * 1024,
        "50k retention + pack-dir peak live heap delta {} MiB exceeded 128 MiB budget",
        compact_peak_delta / (1024 * 1024)
    );

    // 2. Full 1,000-manifest `terrane-gc` `Collector::run_cycle()` scaling & shard-dedup gate.
    const MANIFEST_COUNT: usize = 1_000;
    let live_before_gc = ALLOCATOR.live_bytes();
    ALLOCATOR.reset_window();
    let gc = run_multi_manifest_gc_scale(MANIFEST_COUNT)
        .await
        .unwrap_or_else(|e| panic!("1,000-manifest GC failed: {e}"));
    let gc_snap = ALLOCATOR.snapshot_window();

    assert_eq!(gc.manifests_scanned, MANIFEST_COUNT);
    assert_eq!(gc.manifests_deleted, MANIFEST_COUNT - 1);
    // Shared hotcache/shards MUST be deduplicated across all 1,000 manifests
    // (1 GET per manifest + 1 GET per snapshot + O(1) shared hotcache/shard/pack GETs).
    assert!(
        gc.io.get_calls <= (MANIFEST_COUNT as u64) * 2 + 128,
        "1,000-manifest GC performed {} GETs (expected <= {}, shard deduplication regression!)",
        gc.io.get_calls,
        (MANIFEST_COUNT as u64) * 2 + 128
    );

    let gc_peak_delta = gc_snap.peak_live_heap_bytes.saturating_sub(live_before_gc);
    assert!(
        gc_peak_delta <= 128 * 1024 * 1024,
        "1,000-manifest GC peak live heap delta {} MiB exceeded 128 MiB budget",
        gc_peak_delta / (1024 * 1024)
    );
}

#[tokio::test]
async fn gate_16k_host_cache_o1_s3fifo_eviction_and_leases() {
    let _guard = ALLOC_WINDOW_LOCK.lock().await;

    // 1. `IndexedQueues` at 16,384 entries: strict `O(1)` access & eviction!
    const N: usize = 16_384;
    const ITEM_SIZE: u64 = 4096;
    let mut queues: IndexedQueues<u64> = IndexedQueues::empty(N as u64 * ITEM_SIZE);
    for i in 0..N as u64 {
        queues.insert_in_place(i, ITEM_SIZE);
    }

    // `access_in_place` on an existing key MUST perform ZERO heap allocations.
    ALLOCATOR.reset_window();
    queues.access_in_place(&12_345);
    let access_snap = ALLOCATOR.snapshot_window();
    assert_eq!(
        access_snap.alloc_bytes, 0,
        "IndexedQueues::access_in_place must be zero-allocation, allocated {} B",
        access_snap.alloc_bytes
    );

    // Single-victim S3-FIFO eviction on 16,384 entries MUST examine O(1) nodes
    // and allocate < 4 KiB (proving zero `O(N)` queue cloning).
    ALLOCATOR.reset_window();
    let single_plan = queues.plan_in_place(|_| false, 32, ITEM_SIZE);
    let single_snap = ALLOCATOR.snapshot_window();
    assert!(single_plan.satisfied);
    assert_eq!(single_plan.victims.len(), 1);
    assert!(
        single_plan.examined <= 4,
        "single-victim S3-FIFO eviction examined {} nodes at N={N} (expected O(1) <= 4)",
        single_plan.examined
    );
    assert!(
        single_snap.alloc_bytes <= 4 * 1024,
        "single-victim S3-FIFO eviction allocated {} B at N={N} (expected < 4 KiB, no O(N) clone)",
        single_snap.alloc_bytes
    );

    // 64-victim batch eviction at N=16,384 MUST examine O(64) nodes (NOT O(N)).
    ALLOCATOR.reset_window();
    let batch_plan = queues.plan_in_place(|_| false, 256, 64 * ITEM_SIZE);
    let batch_snap = ALLOCATOR.snapshot_window();
    assert!(batch_plan.satisfied);
    assert_eq!(batch_plan.victims.len(), 64);
    assert!(
        batch_plan.examined <= 128,
        "64-victim eviction examined {} nodes at N={N} (expected O(64) <= 128)",
        batch_plan.examined
    );
    assert!(
        batch_snap.alloc_bytes <= 64 * 1024,
        "64-victim eviction allocated {} B at N={N} (limit 64 KiB)",
        batch_snap.alloc_bytes
    );

    // 2. Real `HostCacheDaemon` + `Sealer` durable lease covering 16,384 keys.
    let live_before_lease = ALLOCATOR.live_bytes();
    ALLOCATOR.reset_window();
    let lease_id = run_host_cache_lease_scale(N)
        .await
        .unwrap_or_else(|e| panic!("16k-key HostCacheDaemon lease failed: {e}"));
    let lease_snap = ALLOCATOR.snapshot_window();
    assert!(lease_id >= 1);

    let lease_peak_delta = lease_snap
        .peak_live_heap_bytes
        .saturating_sub(live_before_lease);
    assert!(
        lease_peak_delta <= 32 * 1024 * 1024,
        "16k-key HostCacheDaemon lease peak live heap delta {} MiB exceeded 32 MiB budget",
        lease_peak_delta / (1024 * 1024)
    );
}

#[tokio::test]
async fn gate_edge_presign_latest_miss_and_all_four_surfaces() {
    let _guard = ALLOC_WINDOW_LOCK.lock().await;

    // 1. `EdgeRuntime` `/presign` batch-8 & `_latest`-miss I/O ceilings.
    //    `/presign` shares the domain WAL + WAL-trash + recall LISTs once and
    //    runs per-pack index/tombstone LISTs concurrently in one RTT wave
    //    (`<= 4 + 2 * batch_size` LISTs, `sequential_rtt_depth <= 5`).
    const PRESIGN_BATCH: usize = 8;
    let edge = probe_edge_presign_and_latest_miss(PRESIGN_BATCH)
        .await
        .unwrap_or_else(|e| panic!("edge probe failed: {e}"));
    assert_eq!(edge.presign_status, 200);
    assert_eq!(edge.presign_links, PRESIGN_BATCH);
    assert!(
        edge.presign_io.list_calls <= 4 + (PRESIGN_BATCH as u64) * 2,
        "/presign batch-{PRESIGN_BATCH} performed {} LIST calls (limit {})",
        edge.presign_io.list_calls,
        4 + (PRESIGN_BATCH as u64) * 2
    );
    assert!(
        edge.presign_io.sequential_rtt_depth <= 5,
        "/presign batch-{PRESIGN_BATCH} took {} sequential RTT waves (limit 5)",
        edge.presign_io.sequential_rtt_depth
    );
    assert!(
        edge.presign_io.get_calls <= 16,
        "/presign batch-{PRESIGN_BATCH} performed {} GET calls (limit 16)",
        edge.presign_io.get_calls
    );

    assert_eq!(edge.latest_miss_status, 200);
    assert!(
        edge.latest_miss_io.list_calls >= 1 && edge.latest_miss_io.list_calls <= 6,
        "_latest-miss CatalogGet expected 1..=6 LIST calls, observed {}",
        edge.latest_miss_io.list_calls
    );
    assert!(
        edge.latest_miss_io.sequential_rtt_depth <= 6,
        "_latest-miss CatalogGet took {} sequential RTT waves (limit 6)",
        edge.latest_miss_io.sequential_rtt_depth
    );
    assert!(
        edge.latest_miss_io.get_calls <= 16,
        "_latest-miss CatalogGet performed {} GET calls (limit 16)",
        edge.latest_miss_io.get_calls
    );

    // 2. All four protocol surfaces (Nix, REAPI v2, OCI v1.1, Actions Cache v2)
    //    round-trip on real `TerranedService` within bounded heap.
    let live_before_surf = ALLOCATOR.live_bytes();
    ALLOCATOR.reset_window();
    verify_all_four_surfaces_roundtrip(8 * 1024)
        .await
        .unwrap_or_else(|e| panic!("four-surface roundtrip failed: {e}"));
    let surf_snap = ALLOCATOR.snapshot_window();
    let surf_peak_delta = surf_snap
        .peak_live_heap_bytes
        .saturating_sub(live_before_surf);
    assert!(
        surf_peak_delta <= 32 * 1024 * 1024,
        "four-surface roundtrip peak live heap delta {} MiB exceeded 32 MiB budget",
        surf_peak_delta / (1024 * 1024)
    );
}
