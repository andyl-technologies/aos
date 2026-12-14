//! Unit and host-level integration tests for live M7 RAM paging, `CRUCRAM2`
//! page-granular deduplication, budget enforcement, and pre-quantum guards.

#![allow(clippy::expect_used)]

use std::io::Cursor;
use std::sync::Arc;

use crucible_engine::{NodeId, QuantumLoop, QuantumRequest, SchedulerError};
use crucible_qemu_host::{
    CrucramLayer, CrucramRecord, CrucramRegion, HOST_PAGE_SIZE, MemoryBudget, MemoryBudgetError,
    QmpCheckpointRamKind, RamPolicy, SwapMode, read_crucram_layer_bounded,
};
use crucible_store::content_store::{ImmutableBlobBackend, MemoryBlobBackend};
use crucible_store::decode_budget::DecodeBudget;
use crucible_store::ram::PageGranularRamStore;
use tempfile::TempDir;

use super::*;
use crate::vm_lifecycle::{ProductionNodeServiceState, ProductionVmLifecycleConfig};

const TEST_STORE_MAX_BYTES: u64 = 16 * 1024 * 1024;

fn patterned_page(seed: u8) -> Vec<u8> {
    (0..HOST_PAGE_SIZE)
        .map(|idx| seed.wrapping_add((idx & 0xFF) as u8))
        .collect()
}

fn synthetic_direct_layer(page_count: usize) -> CrucramLayer {
    let mut records = Vec::new();
    // Place distinct pages at even indices and identical shared pages at odd
    // indices to exercise intra-snapshot BLAKE3-256 page deduplication.
    for page in 0..page_count {
        let seed = if page % 2 == 0 {
            0x20_u8.wrapping_add(page as u8)
        } else {
            0xEE
        };
        records.push(CrucramRecord {
            region: 0,
            offset: (page * HOST_PAGE_SIZE) as u64,
            bytes: patterned_page(seed),
        });
    }
    CrucramLayer {
        kind: QmpCheckpointRamKind::Direct,
        page_size: HOST_PAGE_SIZE as u32,
        regions: vec![CrucramRegion {
            name: String::from("pc.ram"),
            length: (page_count * HOST_PAGE_SIZE) as u64,
            maximum_length: (page_count * HOST_PAGE_SIZE) as u64,
            backing_page_size: HOST_PAGE_SIZE as u64,
        }],
        records,
    }
}

fn synthetic_delta_layer(page_count: usize, dirty_pages: &[(usize, u8)]) -> CrucramLayer {
    let records = dirty_pages
        .iter()
        .map(|&(page, seed)| CrucramRecord {
            region: 0,
            offset: (page * HOST_PAGE_SIZE) as u64,
            bytes: patterned_page(seed),
        })
        .collect();
    CrucramLayer {
        kind: QmpCheckpointRamKind::Delta,
        page_size: HOST_PAGE_SIZE as u32,
        regions: vec![CrucramRegion {
            name: String::from("pc.ram"),
            length: (page_count * HOST_PAGE_SIZE) as u64,
            maximum_length: (page_count * HOST_PAGE_SIZE) as u64,
            backing_page_size: HOST_PAGE_SIZE as u64,
        }],
        records,
    }
}

#[test]
fn crucram_direct_and_delta_persist_deduplicated_pages_and_lazy_restore() {
    let page_count = 16;
    let direct_layer = synthetic_direct_layer(page_count);
    let encoded_direct = direct_layer
        .encode(&[[0x11; 32]; 6])
        .expect("encode direct CRUCRAM2 layer");
    let mut cursor = Cursor::new(encoded_direct.as_slice());
    let parsed_direct = read_crucram_layer_bounded(&mut cursor, encoded_direct.len() as u64)
        .expect("parse direct CRUCRAM2 layer");

    let backend: Arc<dyn ImmutableBlobBackend> = Arc::new(MemoryBlobBackend::new(
        "ram-page-test",
        TEST_STORE_MAX_BYTES,
    ));
    let direct_snapshot = persist_crucram_layer_to_store(&backend, &parsed_direct, None, 1 << 24)
        .expect("persist direct snapshot");

    // 8 distinct even pages + 1 shared odd page = 9 unique blobs, 7 reused.
    assert_eq!(direct_snapshot.summary.total_pages, page_count as u64);
    assert_eq!(direct_snapshot.summary.unique_pages, 9);
    assert_eq!(direct_snapshot.summary.pages_written, 9);
    assert_eq!(direct_snapshot.summary.pages_reused, 7);

    // Delta modifies exactly 2 pages (indices 3 and 10) with fresh content.
    let delta_layer = synthetic_delta_layer(page_count, &[(3, 0x91), (10, 0x92)]);
    let encoded_delta = delta_layer
        .encode(&[[0x22; 32]; 6])
        .expect("encode delta CRUCRAM2 layer");
    let mut delta_cursor = Cursor::new(encoded_delta.as_slice());
    let parsed_delta = read_crucram_layer_bounded(&mut delta_cursor, encoded_delta.len() as u64)
        .expect("parse delta CRUCRAM2 layer");

    let delta_snapshot =
        persist_crucram_layer_to_store(&backend, &parsed_delta, Some(&direct_snapshot), 1 << 24)
            .expect("persist incremental delta snapshot");

    assert_eq!(delta_snapshot.summary.total_pages, page_count as u64);
    assert_eq!(delta_snapshot.summary.pages_written, 2);
    assert_eq!(delta_snapshot.summary.pages_reused, (page_count - 2) as u64);
    assert_ne!(delta_snapshot.root_digest, direct_snapshot.root_digest);

    // Verify lazy authenticated restore fetches dirty and unchanged pages bit-for-bit.
    let store = PageGranularRamStore::new(Arc::clone(&backend));
    let mut open_budget = DecodeBudget::for_cbor_snapshot();
    let restorer = store
        .open_restorer(
            delta_snapshot.manifest_id,
            Some(delta_snapshot.root_digest),
            &mut open_budget,
        )
        .expect("open authenticated lazy RAM restorer");

    assert_eq!(
        restorer.read_page("pc.ram", 3).expect("read dirty page 3"),
        patterned_page(0x91)
    );
    assert_eq!(
        restorer
            .read_page("pc.ram", 10)
            .expect("read dirty page 10"),
        patterned_page(0x92)
    );
    assert_eq!(
        restorer
            .read_page("pc.ram", 4)
            .expect("read unchanged even page 4"),
        patterned_page(0x24)
    );
    assert_eq!(
        restorer
            .read_page("pc.ram", 5)
            .expect("read unchanged shared odd page 5"),
        patterned_page(0xEE)
    );
}

#[test]
fn config_defaults_are_none_and_policy_budget_bounds_fail_closed() {
    let temp = TempDir::new().expect("temp dir");
    let default_config =
        ProductionVmLifecycleConfig::new("qemu", "plugin", "kernel", "root", temp.path());
    assert!(default_config.ram_policy().is_none());
    assert!(default_config.memory_budget().is_none());
    assert!(default_config.ram_page_store().is_none());
    assert!(
        ProductionVmRamPagingAuthority::from_config(
            &default_config,
            temp.path().join("ram-paging")
        )
        .expect("default config produces no paging authority")
        .is_none()
    );

    let policy = RamPolicy::new(
        64 * 1024,
        32 * 1024,
        64 * 1024,
        SwapMode::Disabled,
        32 * 1024,
    )
    .expect("valid RAM policy");

    // Budget exceeding policy host budget must fail closed.
    let oversized_budget = MemoryBudget::new(128 * 1024).expect("oversized budget");
    let mismatch_config = default_config
        .clone()
        .with_ram_policy(policy)
        .with_memory_budget(oversized_budget);
    assert!(matches!(
        ProductionVmRamPagingAuthority::from_config(
            &mismatch_config,
            temp.path().join("ram-paging")
        ),
        Err(ProductionVmRamPagingError::PolicyBudgetMismatch { .. })
    ));

    // VM exceeding per-VM hard limit must fail closed on admission.
    let valid_config = default_config.with_ram_policy(policy);
    let mut authority =
        ProductionVmRamPagingAuthority::from_config(&valid_config, temp.path().join("ram-paging"))
            .expect("valid policy config")
            .expect("authority constructed");
    assert_eq!(authority.policy(), Some(policy));
    let _ = authority.restore_mode();

    let node_a = NodeId {
        name: String::from("vm-a"),
    };
    assert!(matches!(
        authority.admit_live_node_bytes(&node_a, 128 * 1024),
        Err(ProductionVmRamPagingError::VmExceedsPolicyHardLimit { .. })
    ));
    assert_eq!(authority.budget().used_bytes(), 0);
}

#[test]
fn paused_eviction_reclaims_shared_budget_and_restore_enforces_fail_closed_guard() {
    let temp = TempDir::new().expect("temp paging dir");
    let page_count = 16;
    let vm_bytes = (page_count * HOST_PAGE_SIZE) as u64; // 64 KiB
    let shared_budget = MemoryBudget::new(vm_bytes).expect("1-VM shared budget");
    let policy = RamPolicy::new(
        vm_bytes,
        vm_bytes / 2,
        vm_bytes,
        SwapMode::Disabled,
        vm_bytes / 2,
    )
    .expect("valid policy");

    let config = ProductionVmLifecycleConfig::new("qemu", "plugin", "kernel", "root", temp.path())
        .with_ram_policy(policy)
        .with_memory_budget(shared_budget.clone());
    let mut authority =
        ProductionVmRamPagingAuthority::from_config(&config, temp.path().join("ram-paging"))
            .expect("create authority")
            .expect("authority enabled");
    let mut stats = ProductionVmRamPagingStats::default();

    let vm_a = NodeId {
        name: String::from("vm-a"),
    };
    let vm_b = NodeId {
        name: String::from("vm-b"),
    };

    // Admit VM-A; VM-B is rejected while VM-A is resident.
    authority
        .admit_live_node_bytes(&vm_a, vm_bytes)
        .expect("admit VM-A");
    assert_eq!(shared_budget.used_bytes(), vm_bytes);
    assert!(matches!(
        authority.admit_live_node_bytes(&vm_b, vm_bytes),
        Err(ProductionVmRamPagingError::Budget(
            MemoryBudgetError::Exhausted { .. }
        ))
    ));
    authority
        .ensure_node_runnable(&vm_a)
        .expect("resident VM-A is runnable");

    // Paused boundary: sync CRUCRAM2 pages and evict cold pages via MADV_DONTNEED.
    let direct_layer = synthetic_direct_layer(page_count);
    let report = authority
        .sync_and_evict_crucram_node(&vm_a, 0, &direct_layer, &mut stats)
        .expect("paused eviction succeeds")
        .expect("eviction threshold met");
    assert_eq!(report.evicted_pages, page_count);
    assert_eq!(report.reclaimed_bytes, vm_bytes);
    assert_eq!(shared_budget.used_bytes(), 0);
    assert_eq!(stats.eviction_passes, 1);
    assert_eq!(stats.evicted_pages, page_count as u64);
    assert_eq!(stats.reclaimed_bytes, vm_bytes);

    // Pre-quantum runnable guard must reject un-restored evicted VM-A.
    assert!(matches!(
        authority.ensure_node_runnable(&vm_a),
        Err(ProductionVmRamPagingError::NodePausedOrEvicted {
            paused: true,
            evicted_pages: 16,
            ..
        })
    ));

    // With VM-A evicted, VM-B now fits in the shared budget.
    authority
        .admit_live_node_bytes(&vm_b, vm_bytes)
        .expect("admit VM-B while VM-A is evicted");
    assert_eq!(shared_budget.used_bytes(), vm_bytes);

    // Attempting to restore VM-A while VM-B holds the budget fails closed.
    assert!(matches!(
        authority.restore_node_before_resume(&vm_a, &mut stats),
        Err(ProductionVmRamPagingError::Paging(RamPagingError::Budget(
            MemoryBudgetError::Exhausted { .. }
        )))
    ));
    assert!(authority.ensure_node_runnable(&vm_a).is_err());

    // Release VM-B (simulating PermanentlyFailed or shutdown), then restore VM-A.
    authority.release_node(&vm_b);
    assert_eq!(shared_budget.used_bytes(), 0);

    let restored = authority
        .restore_node_before_resume(&vm_a, &mut stats)
        .expect("restore VM-A after VM-B release")
        .expect("restore report returned");
    assert_eq!(restored.restored_pages, page_count);
    assert_eq!(restored.reserved_bytes, vm_bytes);
    assert_eq!(shared_budget.used_bytes(), vm_bytes);
    assert_eq!(stats.restore_passes, 1);
    assert_eq!(stats.restored_pages, page_count as u64);
    authority
        .ensure_node_runnable(&vm_a)
        .expect("restored VM-A is runnable again");

    // Verify every single restored 4 KiB page matches pre-eviction bytes bit-for-bit.
    let region = authority
        .node_region(&vm_a)
        .expect("VM-A paged region retained");
    for page in 0..page_count {
        let expected_seed = if page % 2 == 0 {
            0x20_u8.wrapping_add(page as u8)
        } else {
            0xEE
        };
        assert_eq!(
            region
                .read_page(page)
                .expect("read restored page")
                .as_slice(),
            patterned_page(expected_seed).as_slice(),
            "restored page {page} must match bit-exact pre-eviction contents"
        );
    }

    // Shutdown releases 100% of permits cleanly.
    authority.shutdown();
    assert_eq!(shared_budget.used_bytes(), 0);
}

#[test]
fn lifecycle_loop_preserves_state_root_v0_and_enforces_pre_quantum_guard_and_shutdown_cleanup() {
    let source = super::super::runtime::tests::nonterminal_signal_replay_scenario();
    let mut baseline_loop = super::super::runtime::tests::production_loop_without_backends(&source);
    let mut paged_loop = super::super::runtime::tests::production_loop_without_backends(&source);

    let vm_node = source
        .world()
        .vm_nodes()
        .iter()
        .next()
        .expect("scenario has at least one VM node")
        .id
        .clone();
    baseline_loop
        .arena
        .node_service_states
        .insert(vm_node.clone(), ProductionNodeServiceState::Running);
    paged_loop
        .arena
        .node_service_states
        .insert(vm_node.clone(), ProductionNodeServiceState::Running);

    let baseline_root = baseline_loop
        .compute_state_root_v0()
        .expect("baseline StateRootV0");

    // Attach RAM policy + shared budget + page-granular store to the live loop
    // (non-canonical operational state only; RunArena stays untouched).
    let vm_bytes = (16 * HOST_PAGE_SIZE) as u64;
    let shared_budget = MemoryBudget::new(vm_bytes).expect("shared budget");
    let policy = RamPolicy::new(
        vm_bytes,
        vm_bytes / 2,
        vm_bytes,
        SwapMode::Disabled,
        vm_bytes / 2,
    )
    .expect("policy");
    let store_backend: Arc<dyn ImmutableBlobBackend> = Arc::new(MemoryBlobBackend::new(
        "lifecycle-ram-store",
        TEST_STORE_MAX_BYTES,
    ));

    paged_loop.inputs.config = paged_loop
        .inputs
        .config
        .clone()
        .with_ram_policy(policy)
        .with_memory_budget(shared_budget.clone())
        .with_ram_page_store(store_backend);
    let mut authority = ProductionVmRamPagingAuthority::from_config(
        &paged_loop.inputs.config,
        paged_loop
            .authority
            ._run_directory
            .path()
            .join("ram-paging"),
    )
    .expect("authority from lifecycle config")
    .expect("authority enabled");
    authority
        .admit_live_node_bytes(&vm_node, vm_bytes)
        .expect("admit running node");
    paged_loop.authority.ram_paging = Some(authority);
    assert!(paged_loop.ram_paging_stats().is_some());
    assert_eq!(shared_budget.used_bytes(), vm_bytes);

    // StateRootV0 MUST be bit-identical with RAM policy, budget, and store enabled.
    let paged_root = paged_loop
        .compute_state_root_v0()
        .expect("paged StateRootV0");
    assert_eq!(baseline_root, paged_root);

    // Evict the running node at a paused boundary and verify QuantumLoop::drive_quantum
    // fails closed before touching QEMU while the node is evicted.
    paged_loop
        .authority
        .ram_paging
        .as_mut()
        .expect("ram_paging installed")
        .evict_paused_node(&vm_node, &mut paged_loop.caches.ram_paging_stats)
        .expect("evict running node while paused");
    assert_eq!(shared_budget.used_bytes(), 0);

    let configuration = paged_loop
        .authority
        .inner
        .loop_impl()
        .configuration()
        .clone();
    let blocked = paged_loop.drive_quantum(QuantumRequest {
        configuration,
        control: Vec::new(),
    });
    assert!(matches!(
        blocked,
        Err(SchedulerError::BoundaryViolation { ref message })
            if message.contains("unrestored paged RAM")
    ));

    // Restoring clears the paused/evicted state and re-acquires the budget permit.
    paged_loop
        .authority
        .ram_paging
        .as_mut()
        .expect("ram_paging installed")
        .restore_node_before_resume(&vm_node, &mut paged_loop.caches.ram_paging_stats)
        .expect("restore running node");
    assert_eq!(shared_budget.used_bytes(), vm_bytes);

    // StateRootV0 remains bit-identical after evict + restore cycle.
    let post_restore_root = paged_loop
        .compute_state_root_v0()
        .expect("post-restore StateRootV0");
    assert_eq!(baseline_root, post_restore_root);

    // Shutdown cleanly releases all permits back to the shared budget.
    let _ = baseline_loop.shutdown();
    let _ = paged_loop.shutdown();
    assert_eq!(shared_budget.used_bytes(), 0);
}

#[test]
fn crucram_sparse_direct_capture_matches_dense_and_fails_closed_on_duplicates() {
    use crucible_store::ram::RegionInput;

    let tail_len = 777_usize;
    let region_len = (5 * HOST_PAGE_SIZE + tail_len) as u64;
    let page1 = patterned_page(0x41);
    let page3 = patterned_page(0x7B);
    let tail_page: Vec<u8> = (0..tail_len)
        .map(|i| (i as u8).wrapping_add(0x13))
        .collect();

    // Omitted pages (0, 4) and an explicit all-zero page (2) must produce a
    // bit-identical snapshot to dense `persist_snapshot`.
    let sparse_layer = CrucramLayer {
        kind: QmpCheckpointRamKind::Direct,
        page_size: HOST_PAGE_SIZE as u32,
        regions: vec![CrucramRegion {
            name: String::from("pc.ram"),
            length: region_len,
            maximum_length: region_len,
            backing_page_size: HOST_PAGE_SIZE as u64,
        }],
        records: vec![
            CrucramRecord {
                region: 0,
                offset: HOST_PAGE_SIZE as u64,
                bytes: page1.clone(),
            },
            CrucramRecord {
                region: 0,
                offset: (2 * HOST_PAGE_SIZE) as u64,
                bytes: vec![0_u8; HOST_PAGE_SIZE],
            },
            CrucramRecord {
                region: 0,
                offset: (3 * HOST_PAGE_SIZE) as u64,
                bytes: page3.clone(),
            },
            CrucramRecord {
                region: 0,
                offset: (5 * HOST_PAGE_SIZE) as u64,
                bytes: tail_page.clone(),
            },
        ],
    };

    let mut dense = vec![0_u8; region_len as usize];
    dense[HOST_PAGE_SIZE..2 * HOST_PAGE_SIZE].copy_from_slice(&page1);
    dense[3 * HOST_PAGE_SIZE..4 * HOST_PAGE_SIZE].copy_from_slice(&page3);
    dense[5 * HOST_PAGE_SIZE..].copy_from_slice(&tail_page);

    let sparse_backend: Arc<dyn ImmutableBlobBackend> = Arc::new(MemoryBlobBackend::new(
        "ram-sparse-test",
        TEST_STORE_MAX_BYTES,
    ));
    let dense_backend: Arc<dyn ImmutableBlobBackend> = Arc::new(MemoryBlobBackend::new(
        "ram-dense-test",
        TEST_STORE_MAX_BYTES,
    ));

    let sparse_snapshot =
        persist_crucram_layer_to_store(&sparse_backend, &sparse_layer, None, 1 << 24)
            .expect("persist sparse direct layer");
    let dense_descriptor =
        RegionDescriptor::new(String::from("pc.ram"), RegionClass::MutableMain, region_len)
            .expect("dense descriptor");
    let dense_snapshot = PageGranularRamStore::new(Arc::clone(&dense_backend))
        .persist_snapshot(&[RegionInput {
            descriptor: dense_descriptor,
            bytes: dense.as_slice(),
        }])
        .expect("persist dense snapshot");

    assert_eq!(sparse_snapshot.manifest_id, dense_snapshot.manifest_id);
    assert_eq!(sparse_snapshot.root_digest, dense_snapshot.root_digest);
    assert_eq!(sparse_snapshot.summary, dense_snapshot.summary);

    // Duplicate non-zero page must fail closed.
    let mut duplicate_layer = sparse_layer.clone();
    duplicate_layer.records.push(CrucramRecord {
        region: 0,
        offset: HOST_PAGE_SIZE as u64,
        bytes: patterned_page(0x99),
    });
    assert!(matches!(
        persist_crucram_layer_to_store(&sparse_backend, &duplicate_layer, None, 1 << 24),
        Err(ProductionVmRamPagingError::InvalidCrucramLayout { .. })
    ));

    // Unaligned record offset must fail closed.
    let mut unaligned_layer = sparse_layer;
    unaligned_layer.records[0].offset = 128;
    assert!(matches!(
        persist_crucram_layer_to_store(&sparse_backend, &unaligned_layer, None, 1 << 24),
        Err(ProductionVmRamPagingError::InvalidCrucramLayout { .. })
    ));
}

#[test]
fn formal_trace_sink_is_channel_gated_panic_isolated_and_zero_perturbation() {
    use crucible_engine::{
        FormalEventSink, FormalTraceEvent, TraceChannel, TraceChannelMask, VecFormalEventSink,
    };

    struct PanickingRamSink;
    impl FormalEventSink for PanickingRamSink {
        fn channel_mask(&self) -> TraceChannelMask {
            TraceChannel::RAM_PAGING.mask()
        }

        fn record(&self, _event: FormalTraceEvent) {
            panic!("formal observer panic must never perturb host RAM paging");
        }
    }

    let page_count = 16;
    let vm_bytes = (page_count * HOST_PAGE_SIZE) as u64;
    let direct_layer = synthetic_direct_layer(page_count);
    let vm_a = NodeId {
        name: String::from("vm-a"),
    };

    let run_cycle = |sink: Option<Arc<dyn FormalEventSink>>| -> (
        EvictionReport,
        RestoreReport,
        ProductionVmRamPagingStats,
        Vec<[u8; HOST_PAGE_SIZE]>,
        u64,
    ) {
        let temp = TempDir::new().expect("temp paging dir");
        let budget = MemoryBudget::new(vm_bytes).expect("budget");
        let policy = RamPolicy::new(
            vm_bytes,
            vm_bytes / 2,
            vm_bytes,
            SwapMode::Disabled,
            vm_bytes / 2,
        )
        .expect("policy");
        let mut config =
            ProductionVmLifecycleConfig::new("qemu", "plugin", "kernel", "root", temp.path())
                .with_ram_policy(policy)
                .with_memory_budget(budget.clone());
        if let Some(sink) = sink {
            config = config.with_formal_sink(sink);
        }
        let mut authority =
            ProductionVmRamPagingAuthority::from_config(&config, temp.path().join("ram-paging"))
                .expect("create authority")
                .expect("authority enabled");
        let mut stats = ProductionVmRamPagingStats::default();

        authority
            .admit_live_node_bytes(&vm_a, vm_bytes)
            .expect("admit vm-a");
        let eviction = authority
            .sync_and_evict_crucram_node(&vm_a, 0, &direct_layer, &mut stats)
            .expect("evict vm-a")
            .expect("eviction report");
        let restore = authority
            .restore_node_before_resume(&vm_a, &mut stats)
            .expect("restore vm-a")
            .expect("restore report");
        let pages = {
            let region = authority.node_region(&vm_a).expect("region allocated");
            (0..page_count)
                .map(|idx| region.read_page(idx).expect("read restored page"))
                .collect::<Vec<_>>()
        };
        authority.shutdown();
        (eviction, restore, stats, pages, budget.used_bytes())
    };

    // 1. Default baseline (no formal sink attached).
    let baseline = run_cycle(None);

    // 2. Active RAM_PAGING sink records RamPagingPass & MemoryBudgetDelta.
    let ram_sink = Arc::new(VecFormalEventSink::new(TraceChannel::RAM_PAGING.mask()));
    let observed = run_cycle(Some(Arc::clone(&ram_sink) as Arc<dyn FormalEventSink>));

    // 3. Sink with RAM_PAGING disabled receives zero events.
    let disabled_sink = Arc::new(VecFormalEventSink::new(TraceChannel::BARRIER.mask()));
    let disabled = run_cycle(Some(Arc::clone(&disabled_sink) as Arc<dyn FormalEventSink>));

    // 4. Panicking sink is isolated via catch_unwind with zero perturbation.
    let panicked = run_cycle(Some(Arc::new(PanickingRamSink)));

    assert_eq!(observed, baseline);
    assert_eq!(disabled, baseline);
    assert_eq!(panicked, baseline);
    assert_eq!(baseline.4, 0);
    assert!(disabled_sink.is_empty());

    let events = ram_sink.snapshot();
    assert_eq!(
        events,
        vec![
            FormalTraceEvent::MemoryBudgetDelta {
                node_id: String::from("vm-a"),
                used_permits: vm_bytes,
                max_permits: vm_bytes,
            },
            FormalTraceEvent::RamPagingPass {
                node_id: String::from("vm-a"),
                paused: true,
                backing_written: true,
                evicted_pages: page_count as u64,
                resident_pages: 0,
            },
            FormalTraceEvent::MemoryBudgetDelta {
                node_id: String::from("vm-a"),
                used_permits: 0,
                max_permits: vm_bytes,
            },
            FormalTraceEvent::RamPagingPass {
                node_id: String::from("vm-a"),
                paused: true,
                backing_written: true,
                evicted_pages: 0,
                resident_pages: page_count as u64,
            },
            FormalTraceEvent::MemoryBudgetDelta {
                node_id: String::from("vm-a"),
                used_permits: vm_bytes,
                max_permits: vm_bytes,
            },
            FormalTraceEvent::MemoryBudgetDelta {
                node_id: String::from("vm-a"),
                used_permits: 0,
                max_permits: vm_bytes,
            },
        ]
    );

    // Confirm set_formal_sink can also clear an active sink cleanly.
    let temp = TempDir::new().expect("temp dir");
    let config = ProductionVmLifecycleConfig::new("qemu", "plugin", "kernel", "root", temp.path())
        .with_memory_budget(MemoryBudget::new(vm_bytes).expect("budget"))
        .with_formal_sink(Arc::clone(&ram_sink) as Arc<dyn FormalEventSink>);
    let mut authority =
        ProductionVmRamPagingAuthority::from_config(&config, temp.path().join("ram-paging"))
            .expect("create authority")
            .expect("authority enabled");
    let before = ram_sink.len();
    authority.set_formal_sink(None);
    authority
        .admit_live_node_bytes(&vm_a, vm_bytes)
        .expect("admit with cleared sink");
    authority.shutdown();
    assert_eq!(ram_sink.len(), before);
}
