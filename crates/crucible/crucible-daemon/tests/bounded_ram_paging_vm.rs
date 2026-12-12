//! End-to-end live 2-node QEMU integration test for M7 bounded host RAM paging.
//!
//! Exercises [`ProductionVmLifecycleLoop`] with `RamPolicy`, shared
//! [`MemoryBudget`], paused-boundary `MADV_DONTNEED` eviction, restore on
//! resume, and `CRUCRAM2` 4 KiB BLAKE3-256 page-granular deduplication in
//! [`PageGranularRamStore`] backed by a real on-disk [`DirectoryBlobBackend`].
//!
//! Proves:
//! - Over-budget multi-node topologies fail closed at admission before
//!   spawning QEMU processes.
//! - Paused checkpoint boundaries enforce `peak_budget_used_bytes <=
//!   policy.host_ram_budget_bytes()`, evict cold pages via `MADV_DONTNEED`,
//!   persist deduplicated 4 KiB pages into `PageGranularRamStore`, and restore
//!   evicted pages prior to resuming guest execution.
//! - Live cgroup v2 `memory.current` remains strictly bounded while both QEMU
//!   processes run.
//! - Per-boundary and terminal execution fingerprints (`ram_digest`,
//!   `device_state_digest`, and vCPU registers), [`StateRootV0`], and the full
//!   canonical event log are 100% bit-identical to an unpaged baseline run
//!   with the identical seed.

use std::collections::BTreeMap;
use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use crucible_campaign::AttemptResourceLimits;
use crucible_daemon::{
    LinuxQemuAttemptHostConfig, ProductionVmLifecycleConfig, ProductionVmLifecycleLoop,
    ProductionVmRamPagingStats, build_guarded_interactive_qemu_session,
};
use crucible_engine::{
    Configuration, ContentAddressedBlobRef, ContentHash, EventGraph, FingerprintSample,
    FormalEventSink, FormalTraceEvent, GuestTapeRecorder, Icount, LinkDef, LinkId,
    LinkLossProbability, NodeId, ObservableEventPayload, Plan, Properties, QuantumLoop,
    QuantumRequest, ReadyPoint, ScenarioDefForm, SchedulerEventLogEntry, SchedulerEventLogPayload,
    Seed, SimDuration, TraceChannel, VecFormalEventSink, VirtualTime, VmArchitecture,
    WhiteBoxPolicy, World, WorldNode,
};
use crucible_qemu_host::{
    MemoryBudget, PausedRestoreMode, QemuRootImageFormat, RamPolicy, SwapMode,
    select_paused_restore_mode,
};
use crucible_store::content_store::{DirectoryBlobBackend, ImmutableBlobBackend};
use crucible_store::decode_budget::DecodeBudget;
use crucible_store::ram::PageGranularRamStore;

const BYTES_PER_MIB: u64 = 1024 * 1024;

/// Guest RAM per VM node in MiB (256 MiB combined across both live nodes).
const NODE_MEMORY_MIB: u32 = 128;

/// Tight over-constrained budget strictly below the combined 256 MiB guest RAM
/// of both live nodes, used to prove fail-closed admission before launch.
const REJECTED_HOST_RAM_BUDGET_BYTES: u64 = 192 * BYTES_PER_MIB;

/// Bounded host RAM budget for the 2-node paged run: admits two 128 MiB guests
/// plus their `pc-q35-9.2` firmware/ROM regions in `CRUCRAM2` while remaining
/// strictly bounded below a third guest or default 512 MiB per-VM sizing.
const PAGED_HOST_RAM_BUDGET_BYTES: u64 = 320 * BYTES_PER_MIB;
const PAGED_PER_VM_SOFT_LIMIT_BYTES: u64 = 96 * BYTES_PER_MIB;
const PAGED_PER_VM_HARD_LIMIT_BYTES: u64 = 160 * BYTES_PER_MIB;

/// Eviction threshold set strictly below a single node's 128 MiB guest RAM so
/// paused-boundary `MADV_DONTNEED` eviction fires for both nodes on every
/// exact checkpoint boundary.
const PAGED_COLD_EVICTION_THRESHOLD_BYTES: u64 = 64 * BYTES_PER_MIB;

/// Cgroup v2 resident ceiling covering two 128 MiB QEMU processes plus their
/// TCG code buffers and plugin shared-memory mappings.
const CGROUP_ATTEMPT_RESIDENT_CEILING_BYTES: u64 = 1024 * BYTES_PER_MIB;
const ATTEMPT_DISK_CEILING_BYTES: u64 = 3 * 1024 * BYTES_PER_MIB;
const ATTEMPT_MAX_QUANTA: u64 = 5_000;

/// 50 ms virtual rendezvous and link latency for fast parallel boot and
/// deterministic frame exchange between the two diskless network guests.
const LINK_LATENCY_TICKS: u64 = 50_000_000_000;
const RENDEZVOUS_INTERVAL_TICKS: u64 = 50_000_000_000;
const RUN_CEILING_TICKS: u64 = 120_000_000_000_000;
const COMPLETION_TIMEOUT: Duration = Duration::from_secs(240);

const POST_CHECKPOINT_QUANTA: u64 = 4;
const TERMINAL_TAIL_QUANTA: u64 = 4;
const SCENARIO_SEED: u64 = 0x2A;

const ACK_PAYLOAD: &[u8] = b"crucible-network-ack-v1";
const CONTINUATION_PAYLOAD: &[u8] = b"crucible-network-continuation-v1";

struct GatePaths {
    qemu: PathBuf,
    plugin: PathBuf,
    kernel: PathBuf,
    root_image: PathBuf,
    initrd: PathBuf,
    cgroup_root: PathBuf,
    storage_root: PathBuf,
    run_state_root: PathBuf,
    page_store_root: PathBuf,
    child_uid: u32,
    child_gid: u32,
}

impl GatePaths {
    fn from_environment() -> Result<Self, Box<dyn Error>> {
        Ok(Self {
            qemu: required_path("CRUCIBLE_BOUNDED_RAM_QEMU")?,
            plugin: required_path("CRUCIBLE_BOUNDED_RAM_PLUGIN")?,
            kernel: required_path("CRUCIBLE_BOUNDED_RAM_KERNEL")?,
            root_image: required_path("CRUCIBLE_BOUNDED_RAM_ROOT")?,
            initrd: required_path("CRUCIBLE_BOUNDED_RAM_INITRD")?,
            cgroup_root: required_path("CRUCIBLE_BOUNDED_RAM_CGROUP")?,
            storage_root: required_path("CRUCIBLE_BOUNDED_RAM_STORAGE")?,
            run_state_root: required_path("CRUCIBLE_BOUNDED_RAM_RUN_STATE")?,
            page_store_root: required_path("CRUCIBLE_BOUNDED_RAM_PAGE_STORE")?,
            child_uid: required_u32("CRUCIBLE_BOUNDED_RAM_UID")?,
            child_gid: required_u32("CRUCIBLE_BOUNDED_RAM_GID")?,
        })
    }
}

#[derive(Debug, PartialEq, Eq)]
struct BoundarySnapshot {
    quantum: u64,
    frontier: VirtualTime,
    state_root: ContentHash,
    fingerprints: BTreeMap<NodeId, FingerprintSample>,
}

#[derive(Debug)]
struct RunTranscript {
    checkpoint_1: BoundarySnapshot,
    checkpoint_2: BoundarySnapshot,
    terminal: BoundarySnapshot,
    canonical_event_log: Vec<SchedulerEventLogEntry>,
    peak_cgroup_memory_bytes: u64,
    paging_stats: Option<ProductionVmRamPagingStats>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RunMode {
    UnpagedBaseline,
    PagedBoundedRam,
}

fn required_path(name: &str) -> Result<PathBuf, Box<dyn Error>> {
    std::env::var_os(name)
        .map(PathBuf::from)
        .ok_or_else(|| format!("required environment variable {name} is not set").into())
}

fn required_u32(name: &str) -> Result<u32, Box<dyn Error>> {
    let raw = std::env::var(name)
        .map_err(|_| format!("required environment variable {name} is not set"))?;
    raw.parse::<u32>()
        .map_err(|error| format!("invalid unsigned integer for {name} (`{raw}`): {error}").into())
}

fn hash_file_blake3(path: &Path) -> Result<ContentHash, Box<dyn Error>> {
    let bytes = fs::read(path)
        .map_err(|error| format!("read asset {} for BLAKE3 pinning: {error}", path.display()))?;
    Ok(ContentHash::from_bytes(&bytes))
}

fn build_two_node_network_scenario(
    paths: &GatePaths,
) -> Result<(ScenarioDefForm, LinkId, [NodeId; 2]), Box<dyn Error>> {
    let kernel_hash = hash_file_blake3(&paths.kernel)?;
    let root_hash = hash_file_blake3(&paths.root_image)?;
    let initrd_hash = hash_file_blake3(&paths.initrd)?;

    let node_a_id = NodeId {
        name: String::from("node-a"),
    };
    let node_b_id = NodeId {
        name: String::from("node-b"),
    };

    let cmdline = String::from(
        "console=ttyS0 net.ifnames=0 rdinit=/init quiet nokaslr norandmaps random.trust_cpu=off",
    );

    let node_a = WorldNode {
        id: node_a_id.clone(),
        arch: VmArchitecture::X86_64,
        memory_mib: NODE_MEMORY_MIB,
        cmdline: cmdline.clone(),
        ready_point: ReadyPoint::FixedIcount {
            icount: Icount { retired: 0 },
        },
        white_box: WhiteBoxPolicy::Disabled,
        smp_vcpus: 1,
        kernel: Some(ContentAddressedBlobRef::from_hash(kernel_hash)),
        root_image: Some(ContentAddressedBlobRef::from_hash(root_hash)),
        initrd: Some(ContentAddressedBlobRef::from_hash(initrd_hash)),
    };
    let node_b = WorldNode {
        id: node_b_id.clone(),
        ..node_a.clone()
    };

    let link = LinkDef::with_transport(
        node_a_id.clone(),
        node_b_id.clone(),
        SimDuration {
            ticks: LINK_LATENCY_TICKS,
        },
        SimDuration { ticks: 0 },
        LinkLossProbability::ZERO,
        None,
    )?;
    let link_id = LinkId::for_endpoints(&node_a_id, &node_b_id);
    let world = World::from_nodes_and_links(vec![node_a, node_b], vec![link])?;
    let graph = EventGraph::builder().build_for_world(&world)?;
    let plan = Plan::from_event_graph_for_world(&world, graph)?;
    let source = ScenarioDefForm::from_components(
        &world,
        &plan,
        &Properties::empty(),
        Seed::from_u64(SCENARIO_SEED),
    )?;

    Ok((source, link_id, [node_a_id, node_b_id]))
}

fn base_lifecycle_config(paths: &GatePaths, run_state_dir: PathBuf) -> ProductionVmLifecycleConfig {
    ProductionVmLifecycleConfig::new(
        &paths.qemu,
        &paths.plugin,
        &paths.kernel,
        &paths.root_image,
        run_state_dir,
    )
    .with_root_image_format(QemuRootImageFormat::Raw)
    .with_initrd(&paths.initrd)
    .with_run_ceiling_ticks(RUN_CEILING_TICKS)
    .with_rendezvous_interval_ticks(RENDEZVOUS_INTERVAL_TICKS)
    .with_quantum_budget(ATTEMPT_MAX_QUANTA)
    .with_completion_timeout(COMPLETION_TIMEOUT)
}

fn host_config_for_lane(
    paths: &GatePaths,
    lane: &str,
    first_project_id: u32,
) -> Result<LinuxQemuAttemptHostConfig, Box<dyn Error>> {
    LinuxQemuAttemptHostConfig::new(
        paths.cgroup_root.join(lane),
        paths.storage_root.join(lane),
        format!("bounded-ram-{lane}"),
        first_project_id,
        16,
        paths.child_uid,
        paths.child_gid,
        64,
        4096,
        Duration::from_secs(15),
    )
    .map_err(|error| format!("build Linux QEMU host config for lane `{lane}`: {error}").into())
}

fn attempt_resource_limits() -> Result<AttemptResourceLimits, Box<dyn Error>> {
    AttemptResourceLimits::new(
        4,
        CGROUP_ATTEMPT_RESIDENT_CEILING_BYTES,
        ATTEMPT_DISK_CEILING_BYTES,
        ATTEMPT_MAX_QUANTA,
    )
    .map_err(|error| format!("construct attempt resource limits: {error}").into())
}

fn payload_delivered(entries: &[SchedulerEventLogEntry], link_id: &LinkId, needle: &[u8]) -> bool {
    entries.iter().any(|entry| {
        matches!(
            entry.payload(),
            SchedulerEventLogPayload::Observable(ObservableEventPayload::NetworkDelivered {
                link,
                payload,
            }) if link.as_ref().is_none_or(|observed| observed == link_id)
                && payload.windows(needle.len()).any(|window| window == needle)
        )
    })
}

fn read_cgroup_memory_current(cgroup_dir: &Path) -> Result<u64, Box<dyn Error>> {
    let raw = fs::read_to_string(cgroup_dir.join("memory.current")).map_err(|error| {
        format!(
            "read cgroup memory.current under {}: {error}",
            cgroup_dir.display()
        )
    })?;
    raw.trim().parse::<u64>().map_err(|error| {
        format!(
            "parse cgroup memory.current (`{}`) under {}: {error}",
            raw.trim(),
            cgroup_dir.display()
        )
        .into()
    })
}

fn capture_boundary_snapshot(
    lifecycle: &mut ProductionVmLifecycleLoop,
    nodes: &[NodeId; 2],
    quantum: u64,
    frontier: VirtualTime,
) -> Result<BoundarySnapshot, Box<dyn Error>> {
    let state_root = lifecycle.compute_state_root_v0()?.as_hash();
    let mut fingerprints = BTreeMap::new();
    for node in nodes {
        let sample = lifecycle.sample_fingerprint(node.clone())?;
        fingerprints.insert(node.clone(), sample);
    }

    Ok(BoundarySnapshot {
        quantum,
        frontier,
        state_root,
        fingerprints,
    })
}

fn verify_over_budget_admission_fails_closed(
    paths: &GatePaths,
    source: &ScenarioDefForm,
) -> Result<(), Box<dyn Error>> {
    let rejected_policy = RamPolicy::new(
        REJECTED_HOST_RAM_BUDGET_BYTES,
        PAGED_PER_VM_SOFT_LIMIT_BYTES,
        PAGED_PER_VM_HARD_LIMIT_BYTES,
        SwapMode::Disabled,
        PAGED_COLD_EVICTION_THRESHOLD_BYTES,
    )?;
    let rejected_budget = MemoryBudget::new(REJECTED_HOST_RAM_BUDGET_BYTES)?;
    let run_state_dir = paths.run_state_root.join("admission-rejected");
    fs::create_dir_all(&run_state_dir)?;

    let config = base_lifecycle_config(paths, run_state_dir)
        .with_ram_policy(rejected_policy)
        .with_memory_budget(rejected_budget.clone());
    let host_config = host_config_for_lane(paths, "admission-rejected", 10_000)?;
    let resources = attempt_resource_limits()?;

    let scenario = source.scenario_def();
    let launch_result =
        build_guarded_interactive_qemu_session(&scenario, source, config, host_config, resources);
    let error = match launch_result {
        Ok(mut unexpected) => {
            let _ = unexpected.shutdown();
            return Err(
                "2-node scenario unexpectedly admitted under 192 MiB host RAM budget (combined guest RAM is 256 MiB)"
                    .into(),
            );
        }
        Err(error) => error,
    };

    let error_text = error.to_string();
    assert!(
        error_text.contains("memory budget exhausted")
            || error_text.contains("admit host RAM budget"),
        "expected host RAM budget admission rejection, got: {error_text}"
    );
    assert_eq!(
        rejected_budget.used_bytes(),
        0,
        "failed admission must not leak MemoryBudget permits"
    );
    eprintln!("bounded-ram phase=admission-rejection-verified error={error_text}");
    Ok(())
}

fn execute_two_node_run(
    paths: &GatePaths,
    source: &ScenarioDefForm,
    link_id: &LinkId,
    nodes: &[NodeId; 2],
    lane: &str,
    first_project_id: u32,
    mode: RunMode,
    paging_config: Option<(RamPolicy, MemoryBudget, Arc<dyn ImmutableBlobBackend>)>,
) -> Result<RunTranscript, Box<dyn Error>> {
    let run_state_dir = paths.run_state_root.join(lane);
    fs::create_dir_all(&run_state_dir)?;

    let mut config = base_lifecycle_config(paths, run_state_dir.clone());
    let (formal_ram_sink, guest_tape_recorder) =
        if let Some((policy, budget, store_backend)) = paging_config.clone() {
            let sink = Arc::new(VecFormalEventSink::new(TraceChannel::RAM_PAGING.mask()));
            let tape_recorder = GuestTapeRecorder::default();
            config = config
                .with_ram_policy(policy)
                .with_memory_budget(budget)
                .with_ram_page_store(store_backend)
                .with_formal_sink(Arc::clone(&sink) as Arc<dyn FormalEventSink>)
                .with_guest_tape_sink(tape_recorder.sink());
            (Some(sink), Some(tape_recorder))
        } else {
            (None, None)
        };

    let host_config = host_config_for_lane(paths, lane, first_project_id)?;
    let resources = attempt_resource_limits()?;
    let scenario = source.scenario_def();
    let mut lifecycle =
        build_guarded_interactive_qemu_session(&scenario, source, config, host_config, resources)?;
    let guest_tape_header = guest_tape_recorder
        .as_ref()
        .map(|_| lifecycle.guest_tape_header("bounded-ram-paging-vm"));

    match mode {
        RunMode::UnpagedBaseline => {
            assert!(
                lifecycle.ram_paging_stats().is_none(),
                "unpaged baseline must not initialize ram_paging_stats"
            );
            assert!(
                lifecycle.ram_paging_budget().is_none(),
                "unpaged baseline must not initialize ram_paging_budget"
            );
        }
        RunMode::PagedBoundedRam => {
            let (policy, budget, _) = paging_config
                .as_ref()
                .ok_or("paged mode requires RamPolicy, MemoryBudget, and page store")?;
            let expected_initial_bytes = u64::from(NODE_MEMORY_MIB) * BYTES_PER_MIB * 2;
            assert_eq!(
                budget.used_bytes(),
                expected_initial_bytes,
                "both live 128 MiB nodes must be admitted into shared MemoryBudget at launch"
            );
            assert!(
                budget.used_bytes() <= policy.host_ram_budget_bytes(),
                "initial budget usage must remain within host_ram_budget_bytes"
            );
        }
    }

    let cgroup_lane_dir = paths.cgroup_root.join(lane);
    let mut configuration = Configuration::genesis(scenario);
    let mut canonical_event_log = Vec::new();
    let mut observed_ack = false;
    let mut observed_continuation = false;
    let mut checkpoint_1: Option<BoundarySnapshot> = None;
    let mut checkpoint_2: Option<BoundarySnapshot> = None;
    let mut terminal: Option<BoundarySnapshot> = None;
    let mut peak_cgroup_memory_bytes = 0_u64;

    for quantum in 0..ATTEMPT_MAX_QUANTA {
        let outcome = lifecycle.drive_quantum(QuantumRequest {
            configuration,
            control: Vec::new(),
        })?;
        observed_ack |= payload_delivered(&outcome.event_log_entries, link_id, ACK_PAYLOAD);
        observed_continuation |=
            payload_delivered(&outcome.event_log_entries, link_id, CONTINUATION_PAYLOAD);
        canonical_event_log.extend(outcome.event_log_entries);
        configuration = outcome.configuration;

        let current_cgroup_bytes = read_cgroup_memory_current(&cgroup_lane_dir)?;
        peak_cgroup_memory_bytes = peak_cgroup_memory_bytes.max(current_cgroup_bytes);

        if checkpoint_1.is_none() && observed_ack && lifecycle.exact_checkpoint_ready()? {
            if mode == RunMode::PagedBoundedRam {
                let closure_id = lifecycle
                    .capture_checkpoint(&configuration)?
                    .ok_or("paged checkpoint 1 returned no closure identity")?;
                let stats = *lifecycle
                    .ram_paging_stats()
                    .ok_or("paged lifecycle lost ram_paging_stats after checkpoint 1")?;
                eprintln!(
                    "bounded-ram phase=checkpoint-1 lane={lane} quantum={quantum} frontier={} closure={} evictions={} evicted_pages={} restored_pages={} snapshots={} reused_pages={} peak_budget={} cgroup_bytes={}",
                    outcome.frontier.ticks,
                    closure_id.to_hex(),
                    stats.eviction_passes,
                    stats.evicted_pages,
                    stats.restored_pages,
                    stats.snapshots_persisted,
                    stats.store_pages_reused,
                    stats.peak_budget_used_bytes,
                    current_cgroup_bytes,
                );
                assert!(
                    stats.eviction_passes >= 2,
                    "checkpoint 1 must evict both nodes at paused boundary (got {})",
                    stats.eviction_passes
                );
                assert!(stats.evicted_pages > 0, "checkpoint 1 must evict pages");
                assert!(
                    stats.restore_passes >= 2,
                    "checkpoint 1 must restore both nodes before resume (got {})",
                    stats.restore_passes
                );
                assert!(stats.restored_pages > 0, "checkpoint 1 must restore pages");
                assert!(
                    stats.snapshots_persisted >= 2,
                    "checkpoint 1 must persist snapshots for both nodes (got {})",
                    stats.snapshots_persisted
                );
            } else {
                eprintln!(
                    "bounded-ram phase=checkpoint-1 lane={lane} quantum={quantum} frontier={} cgroup_bytes={}",
                    outcome.frontier.ticks, current_cgroup_bytes
                );
            }

            checkpoint_1 = Some(capture_boundary_snapshot(
                &mut lifecycle,
                nodes,
                quantum,
                outcome.frontier,
            )?);
            continue;
        }

        if let Some(cp1) = &checkpoint_1
            && checkpoint_2.is_none()
            && observed_continuation
            && quantum >= cp1.quantum.saturating_add(POST_CHECKPOINT_QUANTA)
            && lifecycle.exact_checkpoint_ready()?
        {
            if mode == RunMode::PagedBoundedRam {
                let closure_id = lifecycle
                    .capture_checkpoint(&configuration)?
                    .ok_or("paged checkpoint 2 returned no closure identity")?;
                let stats = *lifecycle
                    .ram_paging_stats()
                    .ok_or("paged lifecycle lost ram_paging_stats after checkpoint 2")?;
                eprintln!(
                    "bounded-ram phase=checkpoint-2 lane={lane} quantum={quantum} frontier={} closure={} evictions={} evicted_pages={} restored_pages={} snapshots={} reused_pages={} peak_budget={} cgroup_bytes={}",
                    outcome.frontier.ticks,
                    closure_id.to_hex(),
                    stats.eviction_passes,
                    stats.evicted_pages,
                    stats.restored_pages,
                    stats.snapshots_persisted,
                    stats.store_pages_reused,
                    stats.peak_budget_used_bytes,
                    current_cgroup_bytes,
                );
                assert!(
                    stats.eviction_passes >= 4,
                    "checkpoint 2 must perform second eviction pass on both nodes (got {})",
                    stats.eviction_passes
                );
                assert!(
                    stats.restore_passes >= 4,
                    "checkpoint 2 must perform second restore pass on both nodes (got {})",
                    stats.restore_passes
                );
                assert!(
                    stats.snapshots_persisted >= 4,
                    "checkpoint 2 must persist incremental snapshots for both nodes (got {})",
                    stats.snapshots_persisted
                );
                assert!(
                    stats.store_pages_reused > 0,
                    "incremental CRUCRAM2 checkpoint must reuse unchanged 4 KiB BLAKE3 pages"
                );
            } else {
                eprintln!(
                    "bounded-ram phase=checkpoint-2 lane={lane} quantum={quantum} frontier={} cgroup_bytes={}",
                    outcome.frontier.ticks, current_cgroup_bytes
                );
            }

            checkpoint_2 = Some(capture_boundary_snapshot(
                &mut lifecycle,
                nodes,
                quantum,
                outcome.frontier,
            )?);
            continue;
        }

        if let Some(cp2) = &checkpoint_2
            && quantum >= cp2.quantum.saturating_add(TERMINAL_TAIL_QUANTA)
        {
            eprintln!(
                "bounded-ram phase=terminal lane={lane} quantum={quantum} frontier={} cgroup_bytes={}",
                outcome.frontier.ticks, current_cgroup_bytes
            );
            terminal = Some(capture_boundary_snapshot(
                &mut lifecycle,
                nodes,
                quantum,
                outcome.frontier,
            )?);
            break;
        }
    }

    let checkpoint_1 = checkpoint_1.ok_or_else(|| {
        format!("lane `{lane}` did not observe guest ack and reach checkpoint 1 within {ATTEMPT_MAX_QUANTA} quanta")
    })?;
    let checkpoint_2 = checkpoint_2.ok_or_else(|| {
        format!("lane `{lane}` did not observe continuation traffic and reach checkpoint 2 within {ATTEMPT_MAX_QUANTA} quanta")
    })?;
    let terminal = terminal.ok_or_else(|| {
        format!("lane `{lane}` did not complete post-checkpoint tail quanta within {ATTEMPT_MAX_QUANTA} quanta")
    })?;

    let paging_stats = lifecycle.ram_paging_stats().copied();

    // Verify durable on-disk page-granular manifests authenticate cleanly
    // through PageGranularRamStore::open_restorer before shutting down.
    if let Some((_, _, store_backend)) = &paging_config {
        let store = PageGranularRamStore::new(Arc::clone(store_backend));
        for node in nodes {
            let manifest = lifecycle.ram_snapshot_manifest(node).ok_or_else(|| {
                format!(
                    "paged lifecycle missing persisted RAM manifest for `{}`",
                    node.name
                )
            })?;
            let mut decode_budget = DecodeBudget::for_cbor_snapshot();
            let restorer = store.open_restorer(
                manifest.manifest_id,
                Some(manifest.root_digest),
                &mut decode_budget,
            )?;
            let page_zero = restorer.read_page("pc.ram", 0)?;
            assert_eq!(
                page_zero.len(),
                4096,
                "authenticated lazy page read must return one full 4 KiB page for `{}`",
                node.name
            );
        }
    }

    lifecycle.shutdown()?;
    let _ = fs::remove_dir_all(&run_state_dir);

    if let Some(sink) = formal_ram_sink {
        let events = sink.snapshot();
        assert!(
            events
                .iter()
                .any(|event| matches!(event, FormalTraceEvent::RamPagingPass { .. })),
            "live paged run must emit at least one RamPagingPass formal trace event"
        );
        assert!(
            events
                .iter()
                .any(|event| matches!(event, FormalTraceEvent::MemoryBudgetDelta { .. })),
            "live paged run must emit at least one MemoryBudgetDelta formal trace event"
        );
        if let Some(trace_path) = std::env::var_os("CRUCIBLE_BOUNDED_RAM_FORMAL_TRACE") {
            let ndjson = sink.to_ndjson()?;
            fs::write(&trace_path, ndjson)?;
        }
    }

    if let (Some(recorder), Some(header)) = (guest_tape_recorder, guest_tape_header) {
        let recorded_steps = recorder.snapshot_tape().steps;
        assert!(
            recorded_steps.len() >= 2,
            "live paged run must record at least two QEMU quanta on GuestTapeRecorder (got {})",
            recorded_steps.len()
        );
        if let Some(tape_path) = std::env::var_os("CRUCIBLE_BOUNDED_RAM_GUEST_TAPE") {
            let live_tape =
                crucible_daemon::vm_lifecycle::seal_live_guest_tape(header, &recorded_steps, 64)?;
            live_tape.write_to_path(Path::new(&tape_path))?;
        }
    }

    Ok(RunTranscript {
        checkpoint_1,
        checkpoint_2,
        terminal,
        canonical_event_log,
        peak_cgroup_memory_bytes,
        paging_stats,
    })
}

#[test]
#[ignore = "requires packaged qemu-crucible, cgroup v2, and ext4 project quotas"]
fn live_two_node_bounded_ram_paging_matches_unpaged_baseline() -> Result<(), Box<dyn Error>> {
    let paths = GatePaths::from_environment()?;
    let (source, link_id, nodes) = build_two_node_network_scenario(&paths)?;

    // 1. Fail-closed admission check under a budget strictly below the combined
    //    256 MiB guest RAM of both nodes.
    verify_over_budget_admission_fails_closed(&paths, &source)?;

    // 2. Unpaged baseline run: default ProductionVmLifecycleConfig with no
    //    RamPolicy, no MemoryBudget, and no PageGranularRamStore.
    let baseline = execute_two_node_run(
        &paths,
        &source,
        &link_id,
        &nodes,
        "baseline",
        20_000,
        RunMode::UnpagedBaseline,
        None,
    )?;

    // 3. Paged bounded-RAM run with identical seed, RamPolicy, shared
    //    MemoryBudget, and on-disk DirectoryBlobBackend PageGranularRamStore.
    fs::create_dir_all(&paths.page_store_root)?;
    let policy = RamPolicy::new(
        PAGED_HOST_RAM_BUDGET_BYTES,
        PAGED_PER_VM_SOFT_LIMIT_BYTES,
        PAGED_PER_VM_HARD_LIMIT_BYTES,
        SwapMode::Disabled,
        PAGED_COLD_EVICTION_THRESHOLD_BYTES,
    )?;
    let shared_budget = MemoryBudget::new(PAGED_HOST_RAM_BUDGET_BYTES)?;
    let page_store_backend: Arc<dyn ImmutableBlobBackend> = Arc::new(DirectoryBlobBackend::new(
        "bounded-ram-paging-vm-store",
        &paths.page_store_root,
    ));

    let paged = execute_two_node_run(
        &paths,
        &source,
        &link_id,
        &nodes,
        "paged",
        30_000,
        RunMode::PagedBoundedRam,
        Some((policy, shared_budget.clone(), page_store_backend)),
    )?;

    // Shutdown must release every MemoryBudget permit cleanly.
    assert_eq!(
        shared_budget.used_bytes(),
        0,
        "shared MemoryBudget must return to 0 reserved bytes after lifecycle shutdown"
    );

    // Verify RAM policy budget, paused eviction/restore, and store deduplication.
    let stats = paged
        .paging_stats
        .ok_or("paged run produced no ProductionVmRamPagingStats")?;
    assert!(
        stats.peak_budget_used_bytes > 0
            && stats.peak_budget_used_bytes <= policy.host_ram_budget_bytes(),
        "peak budget usage ({} B) must stay within host_ram_budget_bytes ({} B)",
        stats.peak_budget_used_bytes,
        policy.host_ram_budget_bytes()
    );
    assert!(
        paged.peak_cgroup_memory_bytes > 0
            && paged.peak_cgroup_memory_bytes <= CGROUP_ATTEMPT_RESIDENT_CEILING_BYTES,
        "live cgroup memory.current ({} B) must remain bounded within {} B",
        paged.peak_cgroup_memory_bytes,
        CGROUP_ATTEMPT_RESIDENT_CEILING_BYTES
    );
    println!("bounded_ram_budget_enforced=true");

    assert!(
        stats.eviction_passes >= 1,
        "expected at least 1 eviction pass, observed {}",
        stats.eviction_passes
    );
    assert!(
        stats.evicted_pages > 0,
        "expected nonzero evicted pages, observed {}",
        stats.evicted_pages
    );
    assert!(
        stats.restored_pages > 0,
        "expected nonzero restored pages, observed {}",
        stats.restored_pages
    );
    let restore_mode = select_paused_restore_mode();
    if restore_mode == PausedRestoreMode::OnDemandUserfaultfd {
        assert!(
            stats.uffd_faults_serviced > 0,
            "OnDemandUserfaultfd mode is active, so uffd_faults_serviced must be > 0"
        );
    }
    eprintln!(
        "bounded-ram phase=paging-summary restore_mode={restore_mode:?} eviction_passes={} evicted_pages={} restored_pages={} uffd_faults={} snapshots={} written_pages={} reused_pages={} peak_budget_bytes={} peak_cgroup_bytes={}",
        stats.eviction_passes,
        stats.evicted_pages,
        stats.restored_pages,
        stats.uffd_faults_serviced,
        stats.snapshots_persisted,
        stats.store_pages_written,
        stats.store_pages_reused,
        stats.peak_budget_used_bytes,
        paged.peak_cgroup_memory_bytes,
    );
    println!("bounded_ram_eviction_and_restore_exercised=true");

    assert!(
        stats.snapshots_persisted >= 2,
        "expected >= 2 persisted RAM snapshots, observed {}",
        stats.snapshots_persisted
    );
    assert!(
        stats.store_pages_reused > 0,
        "expected page-granular BLAKE3 deduplication to reuse unchanged 4 KiB pages"
    );
    println!("bounded_ram_store_dedup_verified=true");

    // Verify genuine guest progress across boundaries and 100% bit-identical
    // execution fingerprints (ram_digest + device_state_digest + vCPU state),
    // StateRootV0, and canonical event logs vs the unpaged baseline.
    assert_ne!(
        paged.checkpoint_1.fingerprints, paged.checkpoint_2.fingerprints,
        "guest RAM/device fingerprints must advance between checkpoint 1 and checkpoint 2"
    );
    assert_ne!(
        paged.checkpoint_2.fingerprints, paged.terminal.fingerprints,
        "guest RAM/device fingerprints must advance between checkpoint 2 and terminal boundary"
    );
    assert_eq!(
        paged.checkpoint_1, baseline.checkpoint_1,
        "checkpoint 1 fingerprints and StateRootV0 must be bit-identical to unpaged baseline"
    );
    assert_eq!(
        paged.checkpoint_2, baseline.checkpoint_2,
        "checkpoint 2 fingerprints and StateRootV0 must be bit-identical to unpaged baseline"
    );
    assert_eq!(
        paged.terminal, baseline.terminal,
        "terminal fingerprints and StateRootV0 must be bit-identical to unpaged baseline"
    );
    assert_eq!(
        paged.canonical_event_log, baseline.canonical_event_log,
        "canonical event log must be 100% bit-identical to unpaged baseline"
    );
    println!("bounded_ram_bit_identical_to_unpaged=true");

    Ok(())
}
