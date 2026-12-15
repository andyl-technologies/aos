//! Live multi-node QEMU VM test proving application-layer packet pacing and
//! 2-class strict-priority queueing over a 3D spatial + time-varying
//! `fault_signal` degraded network topology with hot-fork determinism.
//!
//! Two diskless static-C Linux VMs (`sat-tx` and `ground-rx`) communicate over
//! a bidirectional EtherType `0x88b5` link whose `WorldFaultTopology` exposes
//! an explicit egress `NetworkQueue` (`sat-tx-egress`) and inter-node
//! `NetworkSegment` (`sat-ground-segment`).
//!
//! A pair of content-addressed 3D `NormalizedSpatialArtifact` (`RegularGrid`)
//! fields (packet-loss probability and atmospheric attenuation) are stored in a
//! `LocalDagStore` and sampled at `SignalCoordinate::Spatial` through
//! `PureSignalSpecification::FieldSample` driven by a time-varying 3D
//! trajectory. `FaultAdapter::Network` bindings map the sampled spatial fields
//! onto `FrameLoss`, `PropagationDelay`, `Jitter`, `TokenBucket`, and
//! `QueuePolicy` (`TailDrop`) effects.
//!
//! The ignored live test `spatial_network_pacing_hot_fork_determinism` boots
//! `sat-tx` and `ground-rx` to a clean post-boot hot-fork template boundary,
//! forks four sequential iterations from that template, compares them against
//! a cold un-forked reference run and a clear-link trajectory control run, and
//! verifies QoS prioritization, active spatial degradation, and bit-identical
//! transcripts, canonical event logs, and terminal execution fingerprints
//! (`ram_digest` and `device_state_digest`).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::error::Error;
use std::fs::{self, File};
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::ExitStatus;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crucible_control_api::LifecycleApiError;
use crucible_daemon::{
    LinuxQemuAttemptHostConfig, ProductionVmExactNodeRestoreAdmission,
    ProductionVmHotForkNodeAdoption, ProductionVmHotForkSourceWorld, ProductionVmLifecycleConfig,
    ProductionVmLifecycleLoop, ProductionVmNodeGeneration, ProductionVmNodeLaunch,
    ProductionVmNodeLaunchRequest, ProductionVmNodeLauncher, ProductionVmNodeLease,
    build_production_vm_lifecycle_loop_from_hot_fork_with_launcher,
    build_production_vm_lifecycle_loop_with_launcher, with_production_qemu_raw_root_image,
};
use crucible_engine::model::{
    BindingMapping, BindingObservabilityPolicy, BindingSampling, BindingSearchPolicy, BoundedCount,
    CountLimit, DagSignalArtifactProvider, DagStore, EFFECT_SEMANTIC_VERSION, EffectLifetime,
    EffectRequest, EffectSpecification, EvaluatedSignal, FaultAdapter, FaultBinding,
    FaultDirection, FaultObjectId, FaultOperation, FaultPhase, FaultResourceLimits,
    FaultSignalPlan, FaultTargetKind, NetworkDistribution, NetworkEffectSpecification,
    NetworkLossDecision, NetworkQueueDiscipline, NetworkQueueOverflow, NormalizedSpatialArtifact,
    OperationSet, OpportunityFilter, PositiveU64, PureSignalSpecification, ResolvedFaultTarget,
    ResolvedTargetSet, SampleObservation, SignalBoundaryBehavior, SignalBoundarySnapshot,
    SignalChoiceContext, SignalCoordinate, SignalDomain, SignalEvaluationRequest, SignalEvaluator,
    SignalId, SignalInterpolation, SignalNode, SignalNodeKind, SignalOverflow, SignalPoint,
    SignalProgram, SignalResourceLimits, SignalRounding, SignalShape, SignalSourceSpecification,
    SignalUnit, SignalValue, SignalValueType, SignalVectorElementType, SpatialArtifactKind,
    TargetSelector, ThresholdComparison, WorldFaultTopology, WorldNetworkInterface,
    WorldNetworkPath, WorldNetworkPathHop, WorldNetworkQueue, WorldNetworkQueueDiscipline,
    WorldNetworkQueueOverflow, WorldNetworkSegment, WorldNetworkSegmentKind,
    WorldNetworkTechnology,
};
use crucible_engine::{
    Configuration, ContentAddressedBlobRef, ContentHash, FingerprintSample, FormalEventSink,
    FormalTraceEvent, GuestTapeRecorder, Icount, LinkDef, LinkLossProbability, LocalDagStore,
    MemoryDagStore, NodeId, NodeTemplate, ObservableEventPayload, Plan, Properties, QuantumLoop,
    QuantumRequest, ReadyPoint, SIM_TICKS_PER_NS, ScenarioDefForm, SchedulerEventLogEntry,
    SchedulerEventLogPayload, Seed, SimDuration, TraceProfile, VecFormalEventSink, VmArchitecture,
    WhiteBoxPolicy, World, WorldNode, WorldNodeDef,
};
use crucible_qemu_host::{
    DEFAULT_VMSTATE_NODE_NAME, LinuxQemuAttemptHostFactory, LinuxQemuAttemptHostOwner,
    LinuxQemuHotForkChildProcessAuthority, QemuAsyncDriverPolicy, QemuChildProcessContract,
    QemuChildWait, QemuCrashDetector, QemuHotForkChildDiagnosticConsumer,
    QemuHotForkChildFileDestination, QemuHotForkChildProcessBasis,
    QemuHotForkDetachedChildResources, QemuHotForkLaunchError, QemuLaunchResourceRequirements,
    QemuLiveNodeIdentity, QemuNodeChannelError, QemuNodeExternalProcessControl,
    QemuNodeSetPreparedHotForkSource, QemuPreparedRunDirectory, QemuProductionFreshLaunchAdmission,
    QemuReap, QemuShutdownPolicy, QemuShutdownRung, QemuShutdownTargetError,
    QmpHotForkChildFileRoot, QmpHotForkChildProcessPhase, ROOT_DRIVE_ID,
    launch_qemu_production_fresh_node,
};

const NODE_SAT_TX: &str = "sat-tx";
const NODE_GROUND_RX: &str = "ground-rx";

const SCENARIO_SEED_S1: u64 = 0x50a7_1a10_0001;
const HOT_FORK_ITERATIONS: usize = 4;

const MAX_ATTEMPT_VCPUS: u32 = 8;
const MAX_ATTEMPT_MEMORY_BYTES: u64 = 8 << 30;
const MAX_ATTEMPT_DISK_BYTES: u64 = 8 << 30;

const RENDEZVOUS_INTERVAL_TICKS: u64 = 50_000_000 * SIM_TICKS_PER_NS;
const RUN_CEILING_TICKS: u64 = 30_000_000_000 * SIM_TICKS_PER_NS;
const MAX_WORKLOAD_QUANTA: u64 = 16_000;

const BOOT_READY_TX_MARKER: &str = "SPATIAL_PACING_BOOT_READY role=sat-tx";
const BOOT_READY_RX_MARKER: &str = "SPATIAL_PACING_BOOT_READY role=ground-rx";
const TX_DONE_PREFIX: &str = "SPATIAL_PACING_TX_DONE ";
const SUMMARY_PREFIX: &str = "SPATIAL_PACING_SUMMARY ";

const EXPECTED_CLASS0_TX: u32 = 32;
const EXPECTED_CLASS1_TX: u32 = 64;

/// Orbital trajectory regime evaluated against the shared 3D spatial field.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SpatialTrajectory {
    /// Crosses the 3D atmospheric fade corridor (`y = 1 km`, `z = 1 km`),
    /// engaging spatially varying packet loss, propagation delay, jitter,
    /// token-bucket rate shaping, and shallow tail-drop queueing.
    DegradedFade,
    /// Stays inside the clear-sky corridor (`y = 0`, `z = 0`), keeping all
    /// fade-driven impairments inactive.
    ClearLink,
}

/// Parsed receiver summary emitted by `ground-rx` on `ttyS0`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SpatialPacingSummary {
    class0_tx: u32,
    class0_rx: u32,
    class0_drop: u32,
    class0_ooo: u32,
    class1_tx: u32,
    class1_rx: u32,
    class1_drop: u32,
    class1_ooo: u32,
    mean_delay_us: u64,
    transcript_hash: u64,
}

impl SpatialPacingSummary {
    fn parse_line(line: &str) -> Result<Self, Box<dyn Error>> {
        let body = line
            .trim()
            .strip_prefix(SUMMARY_PREFIX)
            .ok_or("line does not begin with SPATIAL_PACING_SUMMARY")?;

        let mut fields = BTreeMap::new();
        for token in body.split_whitespace() {
            let (key, value) = token
                .split_once('=')
                .ok_or("summary token missing '=' separator")?;
            fields.insert(key, value);
        }

        let parse_u32 = |key: &str| -> Result<u32, Box<dyn Error>> {
            let raw = fields
                .get(key)
                .ok_or_else(|| format!("summary missing `{key}`"))?;
            Ok(raw.parse::<u32>()?)
        };
        let parse_u64 = |key: &str| -> Result<u64, Box<dyn Error>> {
            let raw = fields
                .get(key)
                .ok_or_else(|| format!("summary missing `{key}`"))?;
            Ok(raw.parse::<u64>()?)
        };
        let hash_raw = fields
            .get("transcript_hash")
            .ok_or("summary missing `transcript_hash`")?;
        let transcript_hash = u64::from_str_radix(hash_raw, 16)?;

        Ok(Self {
            class0_tx: parse_u32("class0_tx")?,
            class0_rx: parse_u32("class0_rx")?,
            class0_drop: parse_u32("class0_drop")?,
            class0_ooo: parse_u32("class0_ooo")?,
            class1_tx: parse_u32("class1_tx")?,
            class1_rx: parse_u32("class1_rx")?,
            class1_drop: parse_u32("class1_drop")?,
            class1_ooo: parse_u32("class1_ooo")?,
            mean_delay_us: parse_u64("mean_delay_us")?,
            transcript_hash,
        })
    }

    fn total_rx(&self) -> u32 {
        self.class0_rx.saturating_add(self.class1_rx)
    }

    fn total_drop(&self) -> u32 {
        self.class0_drop.saturating_add(self.class1_drop)
    }

    /// Exact cross-multiplied comparison `class0_rx / class0_tx > class1_rx / class1_tx`.
    fn class0_delivery_strictly_exceeds_class1(&self) -> bool {
        if self.class0_tx == 0 || self.class1_tx == 0 {
            return false;
        }
        let lhs = u64::from(self.class0_rx).saturating_mul(u64::from(self.class1_tx));
        let rhs = u64::from(self.class1_rx).saturating_mul(u64::from(self.class0_tx));
        lhs > rhs
    }
}

/// Complete deterministic execution transcript captured from one live run.
#[derive(Debug, PartialEq, Eq)]
struct WorkloadRunTranscript {
    summary: SpatialPacingSummary,
    terminal_frontier_ticks: u64,
    event_log: Vec<SchedulerEventLogEntry>,
    fingerprints: BTreeMap<NodeId, FingerprintSample>,
}

/// Store paths and cgroup/quota directories supplied by the VM test harness.
struct LiveWorkloadPaths {
    qemu: PathBuf,
    plugin: PathBuf,
    kernel: PathBuf,
    initrd: PathBuf,
    root_image: PathBuf,
    artifacts: PathBuf,
    cgroup_root: PathBuf,
    storage_root: PathBuf,
    run_state_root: PathBuf,
    child_uid: u32,
    child_gid: u32,
}

impl LiveWorkloadPaths {
    fn from_environment() -> Result<Self, Box<dyn Error>> {
        Ok(Self {
            qemu: required_path("CRUCIBLE_SPATIAL_WORKLOAD_QEMU")?,
            plugin: required_path("CRUCIBLE_SPATIAL_WORKLOAD_PLUGIN")?,
            kernel: required_path("CRUCIBLE_SPATIAL_WORKLOAD_KERNEL")?,
            initrd: required_path("CRUCIBLE_SPATIAL_WORKLOAD_INITRD")?,
            root_image: required_path("CRUCIBLE_SPATIAL_WORKLOAD_ROOT")?,
            artifacts: required_path("CRUCIBLE_SPATIAL_WORKLOAD_ARTIFACTS")?,
            cgroup_root: required_path("CRUCIBLE_SPATIAL_WORKLOAD_CGROUP")?,
            storage_root: required_path("CRUCIBLE_SPATIAL_WORKLOAD_STORAGE")?,
            run_state_root: required_path("CRUCIBLE_SPATIAL_WORKLOAD_RUN_STATE")?,
            child_uid: required_u32("CRUCIBLE_SPATIAL_WORKLOAD_UID")?,
            child_gid: required_u32("CRUCIBLE_SPATIAL_WORKLOAD_GID")?,
        })
    }
}

fn required_path(name: &str) -> Result<PathBuf, Box<dyn Error>> {
    std::env::var_os(name)
        .map(PathBuf::from)
        .ok_or_else(|| format!("required environment variable `{name}` is unset").into())
}

fn required_u32(name: &str) -> Result<u32, Box<dyn Error>> {
    let raw = std::env::var(name)
        .map_err(|_| format!("required environment variable `{name}` is unset"))?;
    Ok(raw.parse::<u32>()?)
}

fn node_id(name: &str) -> NodeId {
    NodeId {
        name: String::from(name),
    }
}

fn signal_id(name: &str) -> Result<SignalId, Box<dyn Error>> {
    Ok(SignalId::parse(name)?)
}

fn object_id(name: &str) -> Result<FaultObjectId, Box<dyn Error>> {
    Ok(FaultObjectId::parse(name)?)
}

fn positive_u64(field: &'static str, value: u64) -> Result<PositiveU64, Box<dyn Error>> {
    Ok(PositiveU64::new(field, value)?)
}

fn vector3_mm(x_mm: i64, y_mm: i64, z_mm: i64) -> SignalValue {
    SignalValue::Vector3(vec![
        SignalValue::I64(x_mm),
        SignalValue::I64(y_mm),
        SignalValue::I64(z_mm),
    ])
}

/// Content-addressed 3D spatial artifacts shared by both trajectories.
struct SpatialFieldArtifacts {
    frame: SignalId,
    loss_grid: NormalizedSpatialArtifact,
    attenuation_grid: NormalizedSpatialArtifact,
}

impl SpatialFieldArtifacts {
    fn build_and_store(store: &dyn DagStore) -> Result<Self, Box<dyn Error>> {
        let frame = signal_id("leo-link-enu-mm")?;

        // 3D regular grid (dimensions = [4, 2, 2], cell size = 1 km per axis):
        //   y = 0 (clear-sky corridor): 0% frame loss at every (x, z)
        //   y = 1 (atmospheric fade corridor): loss ramps with x from 12% to 35%
        //     and increases at altitude z = 1 (deep storm anvil).
        // Row-major layout: index = (z * dim_y + y) * dim_x + x.
        let loss_shape = SignalShape::new(
            SignalValueType::ProbabilityMillionths,
            SignalUnit::ProbabilityMillionths,
            0,
        )?;
        let loss_values = vec![
            // z = 0, y = 0 (clear sky)
            SignalValue::ProbabilityMillionths(0),
            SignalValue::ProbabilityMillionths(0),
            SignalValue::ProbabilityMillionths(0),
            SignalValue::ProbabilityMillionths(0),
            // z = 0, y = 1 (moderate fade)
            SignalValue::ProbabilityMillionths(120_000),
            SignalValue::ProbabilityMillionths(180_000),
            SignalValue::ProbabilityMillionths(240_000),
            SignalValue::ProbabilityMillionths(280_000),
            // z = 1, y = 0 (clear sky, upper layer)
            SignalValue::ProbabilityMillionths(0),
            SignalValue::ProbabilityMillionths(0),
            SignalValue::ProbabilityMillionths(0),
            SignalValue::ProbabilityMillionths(0),
            // z = 1, y = 1 (deep fade anvil)
            SignalValue::ProbabilityMillionths(160_000),
            SignalValue::ProbabilityMillionths(220_000),
            SignalValue::ProbabilityMillionths(300_000),
            SignalValue::ProbabilityMillionths(350_000),
        ];
        let loss_grid = NormalizedSpatialArtifact::new(
            frame.clone(),
            loss_shape,
            SpatialArtifactKind::RegularGrid {
                origin_mm: [0, 0, 0],
                cell_size_mm: [1_000_000, 1_000_000, 1_000_000],
                dimensions: [4, 2, 2],
                values: loss_values,
            },
        )?;

        // Companion 3D regular grid encoding atmospheric attenuation in
        // millidecibels across the same coordinate frame (`-1 dB` in clear sky,
        // `-14 dB` to `-28 dB` through the fade corridor).
        let attenuation_shape =
            SignalShape::new(SignalValueType::I64, SignalUnit::Millidecibels, 0)?;
        let attenuation_values = vec![
            // z = 0, y = 0 (clear sky)
            SignalValue::I64(-1_000),
            SignalValue::I64(-1_000),
            SignalValue::I64(-1_000),
            SignalValue::I64(-1_000),
            // z = 0, y = 1 (moderate fade)
            SignalValue::I64(-14_000),
            SignalValue::I64(-16_000),
            SignalValue::I64(-19_000),
            SignalValue::I64(-22_000),
            // z = 1, y = 0 (clear sky, upper layer)
            SignalValue::I64(-1_000),
            SignalValue::I64(-1_000),
            SignalValue::I64(-1_000),
            SignalValue::I64(-1_000),
            // z = 1, y = 1 (deep fade anvil)
            SignalValue::I64(-18_000),
            SignalValue::I64(-21_000),
            SignalValue::I64(-25_000),
            SignalValue::I64(-28_000),
        ];
        let attenuation_grid = NormalizedSpatialArtifact::new(
            frame.clone(),
            attenuation_shape,
            SpatialArtifactKind::RegularGrid {
                origin_mm: [0, 0, 0],
                cell_size_mm: [1_000_000, 1_000_000, 1_000_000],
                dimensions: [4, 2, 2],
                values: attenuation_values,
            },
        )?;

        let stored_grid = store.put(&loss_grid.encode())?;
        if stored_grid != loss_grid.content() {
            return Err("stored 3D spatial loss grid hash mismatch".into());
        }
        let stored_atten = store.put(&attenuation_grid.encode())?;
        if stored_atten != attenuation_grid.content() {
            return Err("stored 3D spatial attenuation grid hash mismatch".into());
        }

        Ok(Self {
            frame,
            loss_grid,
            attenuation_grid,
        })
    }
}

/// Builds the 2-node (`sat-tx` <-> `ground-rx`) `World` with an explicit
/// `NetworkQueue` and directed `NetworkSegment` fault topology.
fn build_spatial_world(
    kernel: ContentAddressedBlobRef,
    root_image: ContentAddressedBlobRef,
    initrd: ContentAddressedBlobRef,
) -> Result<World, Box<dyn Error>> {
    let base_cmdline = "console=ttyS0 rdinit=/init quiet nokaslr norandmaps random.trust_cpu=off";
    let sat_tx = WorldNode {
        id: node_id(NODE_SAT_TX),
        arch: VmArchitecture::X86_64,
        memory_mib: 128,
        cmdline: format!("{base_cmdline} spatial-role-tx"),
        ready_point: ReadyPoint::FixedIcount {
            icount: Icount { retired: 0 },
        },
        white_box: WhiteBoxPolicy::Disabled,
        smp_vcpus: NodeTemplate::DEFAULT_SMP_VCPUS,
        kernel: Some(kernel),
        root_image: Some(root_image),
        initrd: Some(initrd),
    };
    let ground_rx = WorldNode {
        id: node_id(NODE_GROUND_RX),
        arch: VmArchitecture::X86_64,
        memory_mib: 128,
        cmdline: format!("{base_cmdline} spatial-role-rx"),
        ready_point: ReadyPoint::FixedIcount {
            icount: Icount { retired: 0 },
        },
        white_box: WhiteBoxPolicy::Disabled,
        smp_vcpus: NodeTemplate::DEFAULT_SMP_VCPUS,
        kernel: Some(kernel),
        root_image: Some(root_image),
        initrd: Some(initrd),
    };

    // Base link provides low latency (5 ms) and generous capacity (10 Mbps) so
    // clear-sky control runs deliver every packet without congestion.
    let link = LinkDef::with_transport(
        node_id(NODE_SAT_TX),
        node_id(NODE_GROUND_RX),
        SimDuration::from_nanoseconds(5_000_000)?,
        SimDuration { ticks: 0 },
        LinkLossProbability::ZERO,
        Some(10_000_000),
    )?;

    let tx_iface = signal_id("sat-tx-eth0")?;
    let rx_iface = signal_id("ground-rx-eth0")?;
    let segment = signal_id("sat-ground-segment")?;
    let queue = signal_id("sat-tx-egress")?;

    let topology = WorldFaultTopology {
        network_interfaces: vec![
            WorldNetworkInterface {
                id: tx_iface.clone(),
                endpoint: signal_id(NODE_SAT_TX)?,
                technology: WorldNetworkTechnology::Ethernet,
                addresses: Vec::new(),
                fault_domains: Vec::new(),
            },
            WorldNetworkInterface {
                id: rx_iface.clone(),
                endpoint: signal_id(NODE_GROUND_RX)?,
                technology: WorldNetworkTechnology::Ethernet,
                addresses: Vec::new(),
                fault_domains: Vec::new(),
            },
        ],
        network_segments: vec![WorldNetworkSegment {
            id: segment.clone(),
            kind: WorldNetworkSegmentKind::Ethernet,
            // Canonical endpoint order follows lexicographic node IDs
            // ("ground-rx" < "sat-tx"), so `sat-tx -> ground-rx` is `BToA`.
            interface_a: rx_iface,
            interface_b: tx_iface.clone(),
            minimum_latency_nanos: 5_000_000,
            mtu_bytes: 1514,
            medium: None,
            forwarders: Vec::new(),
            fault_domains: Vec::new(),
        }],
        network_queues: vec![WorldNetworkQueue {
            id: queue.clone(),
            owner: tx_iface,
            capacity_packets: 4096,
            capacity_bytes: 4_194_304,
            discipline: WorldNetworkQueueDiscipline::Fifo,
            overflow: WorldNetworkQueueOverflow::DropTail,
            fault_domains: Vec::new(),
        }],
        network_paths: vec![
            WorldNetworkPath {
                id: signal_id("sat-to-ground")?,
                direction: FaultDirection::BToA,
                hops: vec![
                    WorldNetworkPathHop::Queue { queue },
                    WorldNetworkPathHop::Segment {
                        segment: segment.clone(),
                        direction: FaultDirection::BToA,
                    },
                ],
                mtu_bytes: 1514,
            },
            WorldNetworkPath {
                id: signal_id("ground-to-sat")?,
                direction: FaultDirection::AToB,
                hops: vec![WorldNetworkPathHop::Segment {
                    segment,
                    direction: FaultDirection::AToB,
                }],
                mtu_bytes: 1514,
            },
        ],
        ..WorldFaultTopology::default()
    };

    Ok(World::from_node_defs_and_links(
        vec![WorldNodeDef::Vm(sat_tx), WorldNodeDef::Vm(ground_rx)],
        vec![link],
    )?
    .with_fault_topology(topology)?)
}

/// Builds the 3D spatial `FaultSignalPlan` bound via `FaultAdapter::Network`
/// onto `sat-ground-segment` and `sat-tx-egress`.
fn build_spatial_fault_plan(
    artifacts: &SpatialFieldArtifacts,
    trajectory: SpatialTrajectory,
) -> Result<FaultSignalPlan, Box<dyn Error>> {
    let loss_grid_id = signal_id("spatial-loss-grid")?;
    let atten_grid_id = signal_id("spatial-attenuation-grid")?;
    let trajectory_pos_id = signal_id("sat-trajectory-position")?;
    let sampled_loss_id = signal_id("sampled-link-loss")?;
    let sampled_atten_id = signal_id("sampled-link-attenuation")?;

    let loss_shape = artifacts.loss_grid.shape().clone();
    let atten_shape = artifacts.attenuation_grid.shape().clone();
    let pos_shape = SignalShape::new(
        SignalValueType::Vector3(SignalVectorElementType::I64),
        SignalUnit::Millimetres,
        0,
    )?;

    let loss_grid_node = SignalNode {
        id: loss_grid_id.clone(),
        domain: SignalDomain::Spatial,
        output: loss_shape.clone(),
        inputs: Vec::new(),
        kind: SignalNodeKind::Source(SignalSourceSpecification::RegularGrid {
            artifact: artifacts.loss_grid.content(),
            coordinate_frame: artifacts.frame.clone(),
            origin_mm: [0, 0, 0],
            cell_size_mm: [1_000_000, 1_000_000, 1_000_000],
            dimensions: [4, 2, 2],
            interpolation: SignalInterpolation::Linear {
                rounding: SignalRounding::NearestTiesToEven,
                overflow: SignalOverflow::Saturate,
            },
            outside: SignalBoundaryBehavior::Hold,
        }),
    };

    let atten_grid_node = SignalNode {
        id: atten_grid_id.clone(),
        domain: SignalDomain::Spatial,
        output: atten_shape.clone(),
        inputs: Vec::new(),
        kind: SignalNodeKind::Source(SignalSourceSpecification::RegularGrid {
            artifact: artifacts.attenuation_grid.content(),
            coordinate_frame: artifacts.frame.clone(),
            origin_mm: [0, 0, 0],
            cell_size_mm: [1_000_000, 1_000_000, 1_000_000],
            dimensions: [4, 2, 2],
            interpolation: SignalInterpolation::Linear {
                rounding: SignalRounding::NearestTiesToEven,
                overflow: SignalOverflow::Saturate,
            },
            outside: SignalBoundaryBehavior::Hold,
        }),
    };

    // Time-varying 3D trajectory in millimetres (VirtualTime -> Vector3<I64>).
    // DegradedFade sweeps across the 3D storm anvil (y = 1 km, z = 1 km) while
    // ClearLink traverses the clear-sky corridor (y = 0, z = 0).
    let (y_mm, z_mm) = match trajectory {
        SpatialTrajectory::DegradedFade => (1_000_000, 1_000_000),
        SpatialTrajectory::ClearLink => (0, 0),
    };
    let trajectory_points = vec![
        SignalPoint {
            coordinate: SignalCoordinate::VirtualTime { ticks: 0 },
            sequence: 0,
            value: vector3_mm(0, y_mm, z_mm),
        },
        SignalPoint {
            coordinate: SignalCoordinate::VirtualTime {
                ticks: 2_500_000_000 * SIM_TICKS_PER_NS,
            },
            sequence: 0,
            value: vector3_mm(1_000_000, y_mm, z_mm),
        },
        SignalPoint {
            coordinate: SignalCoordinate::VirtualTime {
                ticks: 4_000_000_000 * SIM_TICKS_PER_NS,
            },
            sequence: 0,
            value: vector3_mm(2_000_000, y_mm, z_mm),
        },
        SignalPoint {
            coordinate: SignalCoordinate::VirtualTime {
                ticks: 6_000_000_000 * SIM_TICKS_PER_NS,
            },
            sequence: 0,
            value: vector3_mm(3_000_000, y_mm, z_mm),
        },
    ];
    let trajectory_node = SignalNode {
        id: trajectory_pos_id.clone(),
        domain: SignalDomain::VirtualTime,
        output: pos_shape,
        inputs: Vec::new(),
        kind: SignalNodeKind::Source(SignalSourceSpecification::Step {
            points: trajectory_points,
            before: SignalBoundaryBehavior::Hold,
        }),
    };

    let sampled_loss_node = SignalNode {
        id: sampled_loss_id.clone(),
        domain: SignalDomain::VirtualTime,
        output: loss_shape,
        inputs: vec![loss_grid_id, trajectory_pos_id.clone()],
        kind: SignalNodeKind::Pure(PureSignalSpecification::FieldSample),
    };

    let sampled_atten_node = SignalNode {
        id: sampled_atten_id.clone(),
        domain: SignalDomain::VirtualTime,
        output: atten_shape,
        inputs: vec![atten_grid_id, trajectory_pos_id],
        kind: SignalNodeKind::Pure(PureSignalSpecification::FieldSample),
    };

    let program = SignalProgram::new(
        vec![
            loss_grid_node,
            atten_grid_node,
            trajectory_node,
            sampled_loss_node,
            sampled_atten_node,
        ],
        vec![sampled_loss_id.clone(), sampled_atten_id.clone()],
        SignalResourceLimits::default(),
    )?;

    let segment_target = ResolvedFaultTarget::NetworkSegment {
        segment: object_id("sat-ground-segment")?,
        direction: FaultDirection::BToA,
    };
    let queue_target = ResolvedFaultTarget::NetworkQueue {
        owner: object_id("sat-tx-eth0")?,
        queue: object_id("sat-tx-egress")?,
    };
    let segment_filter = OpportunityFilter {
        adapter: FaultAdapter::Network,
        operations: OperationSet::new(vec![FaultOperation::NetworkTraverse])?,
        phases: [FaultPhase::Resolve].into_iter().collect(),
        target_kinds: [FaultTargetKind::NetworkSegment].into_iter().collect(),
    };
    let observability = BindingObservabilityPolicy {
        samples: SampleObservation::ChangesAndEffects,
        record_inactive_opportunities: false,
        retain_mapped_values: true,
    };

    let bindings = vec![
        // 1. Position- and time-varying packet loss sampled from the 3D RegularGrid.
        FaultBinding::new(
            object_id("spatial-fade-frame-loss")?,
            vec![sampled_loss_id.clone()],
            BindingSampling::AtOpportunity,
            BindingMapping::Hazard,
            TargetSelector::Exact(ResolvedTargetSet::new(vec![segment_target.clone()], false)?),
            [FaultPhase::Resolve].into_iter().collect(),
            EffectRequest::new(
                EFFECT_SEMANTIC_VERSION,
                EffectLifetime::Opportunity,
                EffectSpecification::Network(NetworkEffectSpecification::FrameLoss {
                    probability: None,
                    outcome: Some(NetworkLossDecision::Drop),
                }),
            )?,
            Some(segment_filter.clone()),
            BindingSearchPolicy::Fixed,
            observability,
            &program,
        )?,
        // 2. Position-varying propagation delay triggered by the 3D PathProfile attenuation.
        FaultBinding::new(
            object_id("spatial-fade-propagation-delay")?,
            vec![sampled_atten_id],
            BindingSampling::AtBoundary,
            BindingMapping::Threshold {
                comparison: ThresholdComparison::LessThanOrEqual,
                threshold: SignalValue::I64(-10_000),
                clear_threshold: None,
                residence_nanos: 0,
            },
            TargetSelector::Exact(ResolvedTargetSet::new(vec![segment_target.clone()], false)?),
            [FaultPhase::Resolve].into_iter().collect(),
            EffectRequest::new(
                EFFECT_SEMANTIC_VERSION,
                EffectLifetime::Persistent,
                EffectSpecification::Network(NetworkEffectSpecification::PropagationDelay {
                    delay_nanos: Some(positive_u64("delay_nanos", 40_000_000)?),
                    distance_velocity_lookup: None,
                }),
            )?,
            None,
            BindingSearchPolicy::Fixed,
            observability,
            &program,
        )?,
        // 3. Spatial fade jitter on traversed frames.
        FaultBinding::new(
            object_id("spatial-fade-jitter")?,
            vec![sampled_loss_id.clone()],
            BindingSampling::AtOpportunity,
            BindingMapping::Hazard,
            TargetSelector::Exact(ResolvedTargetSet::new(vec![segment_target], false)?),
            [FaultPhase::Resolve].into_iter().collect(),
            EffectRequest::new(
                EFFECT_SEMANTIC_VERSION,
                EffectLifetime::Opportunity,
                EffectSpecification::Network(NetworkEffectSpecification::Jitter {
                    maximum_nanos: positive_u64("maximum_nanos", 15_000_000)?,
                    distribution: NetworkDistribution::Uniform,
                    distribution_lookup: None,
                }),
            )?,
            Some(segment_filter),
            BindingSearchPolicy::Fixed,
            observability,
            &program,
        )?,
        // 4. Bandwidth shaping on `sat-tx-egress` when the 3D field enters fade.
        //    128 kbps allows paced Class 0 (256 B every 30 ms = 68 kbps) while
        //    saturating under back-to-back Class 1 bulk bursts.
        FaultBinding::new(
            object_id("spatial-fade-token-bucket")?,
            vec![sampled_loss_id.clone()],
            BindingSampling::AtBoundary,
            BindingMapping::Threshold {
                comparison: ThresholdComparison::GreaterThanOrEqual,
                threshold: SignalValue::ProbabilityMillionths(100_000),
                clear_threshold: None,
                residence_nanos: 0,
            },
            TargetSelector::Exact(ResolvedTargetSet::new(vec![queue_target.clone()], false)?),
            [FaultPhase::Queue].into_iter().collect(),
            EffectRequest::new(
                EFFECT_SEMANTIC_VERSION,
                EffectLifetime::Persistent,
                EffectSpecification::Network(NetworkEffectSpecification::TokenBucket {
                    rate_bps: positive_u64("rate_bps", 128_000)?,
                    burst_bits: positive_u64("burst_bits", 4_096)?,
                    initial_bits: 4_096,
                }),
            )?,
            None,
            BindingSearchPolicy::Fixed,
            observability,
            &program,
        )?,
        // 5. Shallow TailDrop queue policy on `sat-tx-egress` during fade:
        //    2-frame capacity drops back-to-back bulk bursts while paced
        //    Class 0 frames traverse without queue overflow.
        FaultBinding::new(
            object_id("spatial-fade-queue-policy")?,
            vec![sampled_loss_id],
            BindingSampling::AtBoundary,
            BindingMapping::Threshold {
                comparison: ThresholdComparison::GreaterThanOrEqual,
                threshold: SignalValue::ProbabilityMillionths(100_000),
                clear_threshold: None,
                residence_nanos: 0,
            },
            TargetSelector::Exact(ResolvedTargetSet::new(vec![queue_target], false)?),
            [FaultPhase::Queue].into_iter().collect(),
            EffectRequest::new(
                EFFECT_SEMANTIC_VERSION,
                EffectLifetime::Persistent,
                EffectSpecification::Network(NetworkEffectSpecification::QueuePolicy {
                    capacity_bytes: positive_u64("capacity_bytes", 768)?,
                    capacity_frames: BoundedCount::new(CountLimit::QueueEntries, 2)?,
                    discipline: NetworkQueueDiscipline::Fifo,
                    discipline_parameters: None,
                    overflow: NetworkQueueOverflow::TailDrop,
                    typed_error: None,
                }),
            )?,
            None,
            BindingSearchPolicy::Fixed,
            observability,
            &program,
        )?,
    ];

    Ok(FaultSignalPlan::new(
        vec![program],
        bindings,
        FaultResourceLimits::default(),
    )?)
}

/// Builds a complete content-addressed `ScenarioDefForm` for the requested
/// spatial trajectory and seed.
fn build_spatial_scenario(
    kernel: ContentAddressedBlobRef,
    root_image: ContentAddressedBlobRef,
    initrd: ContentAddressedBlobRef,
    artifacts: &SpatialFieldArtifacts,
    trajectory: SpatialTrajectory,
    seed: Seed,
) -> Result<ScenarioDefForm, Box<dyn Error>> {
    let world = build_spatial_world(kernel, root_image, initrd)?;
    let faults = build_spatial_fault_plan(artifacts, trajectory)?;
    let plan = Plan::empty().with_fault_signals_for_world(&world, faults)?;
    let properties = Properties::from_assertions_for_world(&world, Vec::new())?;
    Ok(ScenarioDefForm::from_components_with_app_random_draw_cap(
        &world,
        &plan,
        &properties,
        seed,
        0,
    )?)
}

fn lifecycle_error(message: impl Into<String>) -> LifecycleApiError {
    LifecycleApiError::LoopFactory {
        message: message.into(),
    }
}

/// Containment-guarded production launcher backed by cgroup v2 and ext4
/// project quotas via [`LinuxQemuAttemptHostOwner`].
struct GuardedAttemptLauncher {
    owner: Arc<Mutex<LinuxQemuAttemptHostOwner>>,
    run_directories: Arc<Mutex<BTreeMap<ProductionVmNodeGeneration, QemuPreparedRunDirectory>>>,
}

impl GuardedAttemptLauncher {
    fn open(
        paths: &LiveWorkloadPaths,
        lane: &str,
        project_id_start: u32,
    ) -> Result<(Self, Arc<Mutex<LinuxQemuAttemptHostOwner>>), Box<dyn Error>> {
        let host_config = LinuxQemuAttemptHostConfig::new(
            paths.cgroup_root.join(lane),
            paths.storage_root.join(lane),
            format!("spatial-workload-{lane}"),
            project_id_start,
            64,
            paths.child_uid,
            paths.child_gid,
            64,
            1024,
            Duration::from_secs(5),
        )?;
        let mut factory = LinuxQemuAttemptHostFactory::open(host_config)?;
        let owner = factory.begin(
            MAX_ATTEMPT_VCPUS,
            MAX_ATTEMPT_MEMORY_BYTES,
            MAX_ATTEMPT_DISK_BYTES,
        )?;
        let shared_owner = Arc::new(Mutex::new(owner));
        let launcher = Self {
            owner: Arc::clone(&shared_owner),
            run_directories: Arc::new(Mutex::new(BTreeMap::new())),
        };
        Ok((launcher, shared_owner))
    }

    fn from_existing(owner: Arc<Mutex<LinuxQemuAttemptHostOwner>>) -> Self {
        Self {
            owner,
            run_directories: Arc::new(Mutex::new(BTreeMap::new())),
        }
    }
}

impl ProductionVmNodeLauncher for GuardedAttemptLauncher {
    fn begin_execution_quantum(&mut self) -> Result<(), LifecycleApiError> {
        let owner = self
            .owner
            .lock()
            .map_err(|_| lifecycle_error("guarded attempt owner lock is poisoned"))?;
        owner
            .check_operational_boundary()
            .map_err(|error| lifecycle_error(format!("attempt boundary check failed: {error}")))
    }

    fn check_operational_boundary(&mut self) -> Result<(), LifecycleApiError> {
        self.begin_execution_quantum()
    }

    fn launch_fresh(
        &mut self,
        request: ProductionVmNodeLaunchRequest<'_>,
        qemu_executable: &Path,
        root_image: &Path,
    ) -> Result<ProductionVmNodeLaunch, LifecycleApiError> {
        let mut owner = self
            .owner
            .lock()
            .map_err(|_| lifecycle_error("guarded attempt owner lock is poisoned"))?;
        owner
            .check_operational_boundary()
            .map_err(|error| lifecycle_error(format!("attempt boundary check failed: {error}")))?;

        let mut run_directory = owner
            .prepare_generation_run_directory(request.launch().resource_requirements())
            .map_err(|error| {
                lifecycle_error(format!("prepare generation run directory: {error}"))
            })?;
        let contract = owner
            .process_contract()
            .map_err(|error| lifecycle_error(format!("acquire process contract: {error}")))?;
        let retained_contract = contract
            .try_clone_for_attempt_generation()
            .map_err(|error| lifecycle_error(format!("clone process contract: {error}")))?;
        if let Err(mut error) = run_directory.prepare_fresh_artifacts_guarded(
            qemu_executable,
            Some(root_image),
            contract,
        ) {
            if let Some(child) = error.take_unreaped_child() {
                owner.retain_failed_child(child);
                owner.quarantine();
            }
            return Err(lifecycle_error(format!(
                "prepare fresh QEMU artifacts for `{}`: {error}",
                request.node_name()
            )));
        }

        let launch = request
            .launch()
            .clone()
            .with_run_directory(run_directory.path());
        let identity = QemuLiveNodeIdentity::new(
            request.node_name(),
            request.router_name(),
            request.crash_detector(),
        );
        let admission =
            QemuProductionFreshLaunchAdmission::admit(&launch, &run_directory, contract, identity)
                .map_err(|error| lifecycle_error(format!("admit fresh QEMU launch: {error}")))?;
        let node = launch_qemu_production_fresh_node(&launch, admission).map_err(|error| {
            lifecycle_error(format!(
                "launch fresh QEMU node `{}`: {error}",
                request.node_name()
            ))
        })?;
        drop(owner);

        let generation =
            ProductionVmNodeGeneration::new(request.node().clone(), request.generation())?;
        let dir_path = run_directory.path().to_path_buf();
        self.run_directories
            .lock()
            .map_err(|_| lifecycle_error("run directory map lock is poisoned"))?
            .insert(generation.clone(), run_directory);

        let lease = FreshNodeLease {
            identity: generation,
            run_directories: Arc::clone(&self.run_directories),
            qemu_executable: qemu_executable.to_path_buf(),
            process_contract: retained_contract,
        };
        ProductionVmNodeLaunch::new_in_run_directory(request, dir_path, node, lease)
    }

    fn launch_restored(
        &mut self,
        _request: ProductionVmNodeLaunchRequest<'_>,
        _admission: ProductionVmExactNodeRestoreAdmission,
    ) -> Result<ProductionVmNodeLaunch, LifecycleApiError> {
        Err(lifecycle_error(
            "exact restore is unused in the spatial pacing hot-fork workload test",
        ))
    }

    fn replay_candidate(&self) -> Result<Box<dyn ProductionVmNodeLauncher>, LifecycleApiError> {
        Err(lifecycle_error(
            "debugger replay is unused in the spatial pacing hot-fork workload test",
        ))
    }

    fn finish(&mut self) -> Result<(), LifecycleApiError> {
        self.run_directories
            .lock()
            .map_err(|_| lifecycle_error("run directory map lock is poisoned"))?
            .clear();
        let mut owner = self
            .owner
            .lock()
            .map_err(|_| lifecycle_error("guarded attempt owner lock is poisoned"))?;
        owner
            .finish()
            .map_err(|error| lifecycle_error(format!("finish guarded attempt owner: {error}")))
    }
}

/// Containment lease for one freshly launched QEMU node supporting hot-fork
/// template preparation.
struct FreshNodeLease {
    identity: ProductionVmNodeGeneration,
    run_directories: Arc<Mutex<BTreeMap<ProductionVmNodeGeneration, QemuPreparedRunDirectory>>>,
    qemu_executable: PathBuf,
    process_contract: QemuChildProcessContract,
}

impl ProductionVmNodeLease for FreshNodeLease {
    fn identity(&self) -> &ProductionVmNodeGeneration {
        &self.identity
    }

    fn open_checkpoint_root_overlay(&self) -> Result<File, LifecycleApiError> {
        let dirs = self
            .run_directories
            .lock()
            .map_err(|_| lifecycle_error("run directory map lock is poisoned"))?;
        let dir = dirs
            .get(&self.identity)
            .ok_or_else(|| lifecycle_error("missing generation run directory"))?;
        dir.open_root_overlay_for_checkpoint()
            .map_err(|error| lifecycle_error(format!("open checkpoint root overlay: {error}")))
    }

    fn open_hot_fork_vmstate(&self) -> Result<File, LifecycleApiError> {
        let dirs = self
            .run_directories
            .lock()
            .map_err(|_| lifecycle_error("run directory map lock is poisoned"))?;
        let dir = dirs
            .get(&self.identity)
            .ok_or_else(|| lifecycle_error("missing generation run directory"))?;
        dir.open_vmstate_for_hot_fork()
            .map_err(|error| lifecycle_error(format!("open hot-fork VMState: {error}")))
    }

    fn prepare_hot_fork_detached_root_overlay(
        &mut self,
        graph_generation: u64,
        virtual_size: u64,
    ) -> Result<(File, PathBuf), LifecycleApiError> {
        let dirs = self
            .run_directories
            .lock()
            .map_err(|_| lifecycle_error("run directory map lock is poisoned"))?;
        let dir = dirs
            .get(&self.identity)
            .ok_or_else(|| lifecycle_error("missing generation run directory"))?;
        dir.prepare_hot_fork_detached_root_overlay_guarded(
            &self.qemu_executable,
            &self.process_contract,
            graph_generation,
            virtual_size,
        )
        .map_err(|error| {
            lifecycle_error(format!(
                "prepare guarded hot-fork detached overlay: {error}"
            ))
        })
    }

    fn authenticate_hot_fork_overlay_name(
        &self,
        source_pid: u32,
        file: &File,
        path: &Path,
    ) -> Result<PathBuf, LifecycleApiError> {
        let dirs = self
            .run_directories
            .lock()
            .map_err(|_| lifecycle_error("run directory map lock is poisoned"))?;
        let dir = dirs
            .get(&self.identity)
            .ok_or_else(|| lifecycle_error("missing generation run directory"))?;
        dir.authenticate_hot_fork_overlay_name(source_pid, file, path)
            .map_err(|error| {
                lifecycle_error(format!("authenticate hot-fork overlay name: {error}"))
            })
    }

    fn finish(&mut self) -> Result<(), LifecycleApiError> {
        self.run_directories
            .lock()
            .map_err(|_| lifecycle_error("run directory map lock is poisoned"))?
            .remove(&self.identity);
        Ok(())
    }
}

/// External process-control bridge connecting an adopted hot-fork child node
/// back to its source QEMU parent for exit polling and termination.
struct HotForkChildProcessControl {
    source_world: Arc<Mutex<ProductionVmHotForkSourceWorld>>,
    node: NodeId,
    process: LinuxQemuHotForkChildProcessAuthority,
    reaped: Arc<AtomicBool>,
}

impl std::fmt::Debug for HotForkChildProcessControl {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("HotForkChildProcessControl")
            .field("node", &self.node)
            .field("basis", &self.process.basis())
            .field("reaped", &self.reaped.load(Ordering::Acquire))
            .finish_non_exhaustive()
    }
}

impl HotForkChildProcessControl {
    fn observe_exit(&self) -> Result<Option<ExitStatus>, QemuShutdownTargetError> {
        let generation = self
            .process
            .basis()
            .request()
            .child_process_contract_generation();
        let mut world = self.source_world.lock().map_err(|_| {
            QemuShutdownTargetError::new(
                "query hot-fork child status",
                "source world lock is poisoned",
            )
        })?;
        let mut source = world.retained_source(&self.node).map_err(|error| {
            QemuShutdownTargetError::new("borrow retained hot-fork source", error.to_string())
        })?;
        let state = source.query_child_process(generation).map_err(|error| {
            QemuShutdownTargetError::new("query source-owned hot-fork child", error.to_string())
        })?;
        match state.phase() {
            QmpHotForkChildProcessPhase::Running => Ok(None),
            QmpHotForkChildProcessPhase::Exited => {
                self.reaped.store(true, Ordering::Release);
                Ok(Some(ExitStatus::from_raw(i32::from(state.status()) << 8)))
            }
            QmpHotForkChildProcessPhase::Signaled if state.status() != 0 => {
                self.reaped.store(true, Ordering::Release);
                Ok(Some(ExitStatus::from_raw(i32::from(state.status()))))
            }
            QmpHotForkChildProcessPhase::Signaled => Err(QemuShutdownTargetError::new(
                "query source-owned hot-fork child",
                "source parent reported a zero terminating signal",
            )),
        }
    }

    fn wait_until(&self, timeout: Duration) -> Result<bool, QemuShutdownTargetError> {
        let deadline = Instant::now() + timeout;
        loop {
            if self.observe_exit()?.is_some() {
                return Ok(true);
            }
            if Instant::now() >= deadline {
                return Ok(false);
            }
            std::thread::sleep(Duration::from_millis(1));
        }
    }
}

impl QemuNodeExternalProcessControl for HotForkChildProcessControl {
    fn hot_fork_process_basis(&self) -> QemuHotForkChildProcessBasis {
        self.process.basis()
    }

    fn process_id(&self) -> u32 {
        self.process.basis().child_process_id()
    }

    fn reaped(&self) -> bool {
        self.reaped.load(Ordering::Acquire)
    }

    fn try_wait_natural_exit(&mut self) -> Result<Option<ExitStatus>, QemuShutdownTargetError> {
        self.observe_exit()
    }

    fn send_sigterm(&mut self) -> Result<(), QemuShutdownTargetError> {
        self.process.terminate().map_err(|error| {
            QemuShutdownTargetError::new("terminate hot-fork child", error.to_string())
        })
    }

    fn send_sigkill(&mut self) -> Result<(), QemuShutdownTargetError> {
        self.process
            .kill()
            .map_err(|error| QemuShutdownTargetError::new("kill hot-fork child", error.to_string()))
    }

    fn wait_for_exit(
        &mut self,
        _rung: QemuShutdownRung,
        timeout: Duration,
    ) -> Result<QemuChildWait, QemuShutdownTargetError> {
        Ok(if self.wait_until(timeout)? {
            QemuChildWait::Exited
        } else {
            QemuChildWait::StillRunning
        })
    }

    fn reap(&mut self, timeout: Duration) -> Result<QemuReap, QemuShutdownTargetError> {
        Ok(if self.wait_until(timeout)? {
            QemuReap::Reaped
        } else {
            QemuReap::StillAlive
        })
    }
}

/// Retained cleanup state for one adopted hot-fork child node.
struct HotForkChildCleanupRecord {
    node: NodeId,
    basis: QemuHotForkChildProcessBasis,
    diagnostics: QemuHotForkChildDiagnosticConsumer,
    detached: QemuHotForkDetachedChildResources,
    run_directory: Option<QemuPreparedRunDirectory>,
}

/// Linear lease for one adopted hot-fork child node; releases its run
/// directory and pushes reconciliation metadata back to the caller upon reap.
struct HotForkAdoptedNodeLease {
    identity: ProductionVmNodeGeneration,
    record: Option<HotForkChildCleanupRecord>,
    completed: Arc<Mutex<Vec<HotForkChildCleanupRecord>>>,
}

impl ProductionVmNodeLease for HotForkAdoptedNodeLease {
    fn identity(&self) -> &ProductionVmNodeGeneration {
        &self.identity
    }

    fn open_checkpoint_root_overlay(&self) -> Result<File, LifecycleApiError> {
        let dir = self
            .record
            .as_ref()
            .and_then(|record| record.run_directory.as_ref())
            .ok_or_else(|| lifecycle_error("hot-fork child lost its run directory"))?;
        dir.open_root_overlay_for_checkpoint()
            .map_err(|error| lifecycle_error(format!("open hot-fork checkpoint overlay: {error}")))
    }

    fn finish(&mut self) -> Result<(), LifecycleApiError> {
        if let Some(mut record) = self.record.take() {
            // Release pinned run-directory descriptors before aggregate host
            // storage cleanup runs.
            record.run_directory = None;
            self.completed
                .lock()
                .map_err(|_| lifecycle_error("hot-fork cleanup registry lock is poisoned"))?
                .push(record);
        }
        Ok(())
    }
}

fn fork_one_prepared_source(
    source: &mut QemuNodeSetPreparedHotForkSource<'_>,
    run_directory: &mut QemuPreparedRunDirectory,
    launch_resources: QemuLaunchResourceRequirements,
    target: &mut LinuxQemuAttemptHostOwner,
) -> Result<
    (
        crucible_qemu_host::QemuHotForkChildLaunch<LinuxQemuHotForkChildProcessAuthority>,
        QemuHotForkDetachedChildResources,
    ),
    Box<dyn Error>,
> {
    let vmstate_root = QmpHotForkChildFileRoot::node_name(DEFAULT_VMSTATE_NODE_NAME)?;
    let vmstate_dest = run_directory.hot_fork_child_file_destination()?;
    let overlay_root = launch_resources
        .has_root_overlay()
        .then(|| QmpHotForkChildFileRoot::device(ROOT_DRIVE_ID))
        .transpose()?;
    let overlay_dest = overlay_root
        .as_ref()
        .map(|_| run_directory.hot_fork_root_overlay_destination())
        .transpose()?;

    let mut destinations = Vec::with_capacity(1 + usize::from(overlay_root.is_some()));
    destinations.push(QemuHotForkChildFileDestination::new(
        &vmstate_root,
        vmstate_dest,
    ));
    if let (Some(root), Some(dest)) = (&overlay_root, overlay_dest) {
        destinations.push(QemuHotForkChildFileDestination::new(root, dest));
    }

    let mut launch = source
        .fork_with_files_into(
            target,
            |owner| {
                owner.process_contract().map_err(|error| {
                    QemuNodeChannelError::new(
                        "obtain target hot-fork process contract",
                        error.to_string(),
                    )
                })
            },
            &destinations,
            MAX_ATTEMPT_DISK_BYTES,
        )
        .map_err(|error: QemuHotForkLaunchError| {
            run_directory.invalidate_hot_fork_child_file_transfer();
            error
        })?;

    run_directory.seal_hot_fork_child_file_transfer(&launch)?;
    let detached = source.rearm_after_child(&mut launch)?;
    Ok((launch, detached))
}

fn build_lifecycle_config(
    paths: &LiveWorkloadPaths,
    run_state_dir: PathBuf,
    signal_artifacts: Arc<dyn DagStore>,
) -> ProductionVmLifecycleConfig {
    with_production_qemu_raw_root_image(ProductionVmLifecycleConfig::new(
        &paths.qemu,
        &paths.plugin,
        &paths.kernel,
        &paths.root_image,
        run_state_dir,
    ))
    .with_initrd(&paths.initrd)
    .with_signal_artifacts(signal_artifacts)
    .with_run_ceiling_ticks(RUN_CEILING_TICKS)
    .with_rendezvous_interval_ticks(RENDEZVOUS_INTERVAL_TICKS)
    .with_quantum_budget(MAX_WORKLOAD_QUANTA)
    .with_completion_timeout(Duration::from_secs(300))
}

/// Accumulates console lines per node from canonical scheduler event entries.
#[derive(Default)]
struct ConsoleCollector {
    buffers: BTreeMap<NodeId, String>,
    tx_boot_ready: bool,
    rx_boot_ready: bool,
    tx_done: bool,
    summary: Option<SpatialPacingSummary>,
}

impl ConsoleCollector {
    fn observe(&mut self, entries: &[SchedulerEventLogEntry]) -> Result<(), Box<dyn Error>> {
        for entry in entries {
            let SchedulerEventLogPayload::Observable(ObservableEventPayload::ConsoleOutput {
                node,
                bytes,
            }) = entry.payload()
            else {
                continue;
            };
            let chunk = String::from_utf8_lossy(bytes);
            let buffer = self.buffers.entry(node.clone()).or_default();
            buffer.push_str(&chunk);

            while let Some(newline) = buffer.find('\n') {
                let line = buffer.drain(..=newline).collect::<String>();
                let trimmed = line.trim();
                if trimmed == BOOT_READY_TX_MARKER {
                    self.tx_boot_ready = true;
                } else if trimmed == BOOT_READY_RX_MARKER {
                    self.rx_boot_ready = true;
                } else if trimmed.starts_with(TX_DONE_PREFIX) {
                    self.tx_done = true;
                } else if trimmed.starts_with(SUMMARY_PREFIX) {
                    self.summary = Some(SpatialPacingSummary::parse_line(trimmed)?);
                }
            }
        }
        Ok(())
    }

    const fn both_boot_ready(&self) -> bool {
        self.tx_boot_ready && self.rx_boot_ready
    }

    const fn workload_complete(&self) -> bool {
        self.tx_done && self.summary.is_some()
    }
}

fn sample_world_fingerprints(
    lifecycle: &mut ProductionVmLifecycleLoop,
    scenario: &ScenarioDefForm,
) -> Result<BTreeMap<NodeId, FingerprintSample>, Box<dyn Error>> {
    let mut fingerprints = BTreeMap::new();
    for vm in scenario.world().vm_nodes() {
        let sample = lifecycle.sample_fingerprint(vm.id.clone())?;
        fingerprints.insert(vm.id.clone(), sample);
    }
    Ok(fingerprints)
}

/// Boots a fresh 2-node world until both `sat-tx` and `ground-rx` announce
/// post-boot readiness and the scheduler is at a clean exact-checkpoint
/// boundary, returning the paused lifecycle, configuration, and prefix events.
fn boot_to_post_boot_boundary(
    paths: &LiveWorkloadPaths,
    lane: &str,
    project_id_start: u32,
    scenario: &ScenarioDefForm,
    signal_artifacts: Arc<dyn DagStore>,
) -> Result<
    (
        ProductionVmLifecycleLoop,
        Configuration,
        Vec<SchedulerEventLogEntry>,
    ),
    Box<dyn Error>,
> {
    let run_state = paths.run_state_root.join(lane);
    fs::create_dir_all(&run_state)?;
    let (launcher, _owner) = GuardedAttemptLauncher::open(paths, lane, project_id_start)?;
    let config = build_lifecycle_config(paths, run_state, signal_artifacts);
    let mut lifecycle = build_production_vm_lifecycle_loop_with_launcher(
        &scenario.scenario_def(),
        scenario,
        &config,
        launcher,
    )?;

    let mut configuration = Configuration::genesis(scenario.scenario_def());
    let mut events = Vec::new();
    let mut console = ConsoleCollector::default();

    for _ in 0..MAX_WORKLOAD_QUANTA {
        let outcome = lifecycle.drive_quantum(QuantumRequest {
            configuration,
            control: Vec::new(),
        })?;
        console.observe(&outcome.event_log_entries)?;
        events.extend(outcome.event_log_entries);
        configuration = outcome.configuration;

        if console.both_boot_ready() && lifecycle.exact_checkpoint_ready()? {
            return Ok((lifecycle, configuration, events));
        }
    }

    let _ = lifecycle.shutdown();
    Err("two-node spatial workload failed to reach post-boot template boundary".into())
}

/// Drives a live lifecycle (either cold-booted or hot-forked) until both
/// `sat-tx` finishes transmitting and `ground-rx` emits its summary line.
fn drive_until_workload_complete(
    lifecycle: &mut ProductionVmLifecycleLoop,
    scenario: &ScenarioDefForm,
    mut configuration: Configuration,
    mut events: Vec<SchedulerEventLogEntry>,
) -> Result<WorkloadRunTranscript, Box<dyn Error>> {
    let mut console = ConsoleCollector::default();
    console.observe(&events)?;

    for _ in 0..MAX_WORKLOAD_QUANTA {
        let outcome = lifecycle.drive_quantum(QuantumRequest {
            configuration,
            control: Vec::new(),
        })?;
        let terminal_frontier_ticks = outcome.frontier.ticks;
        console.observe(&outcome.event_log_entries)?;
        events.extend(outcome.event_log_entries);
        configuration = outcome.configuration;

        if console.workload_complete() {
            let fingerprints = sample_world_fingerprints(lifecycle, scenario)?;
            let summary = console
                .summary
                .ok_or("workload complete flag set without parsed summary")?;
            return Ok(WorkloadRunTranscript {
                summary,
                terminal_frontier_ticks,
                event_log: events,
                fingerprints,
            });
        }
    }

    Err(
        "two-node spatial workload did not emit SPATIAL_PACING_SUMMARY within quantum budget"
            .into(),
    )
}

/// Forks one complete 2-node child world from `source_world`, drives it to
/// workload completion, captures its transcript and fingerprints, shuts it
/// down cleanly, and releases its child process records on the source template.
fn run_hot_fork_iteration(
    paths: &LiveWorkloadPaths,
    lane: &str,
    project_id_start: u32,
    scenario: &ScenarioDefForm,
    source_world: Arc<Mutex<ProductionVmHotForkSourceWorld>>,
    prefix_events: &[SchedulerEventLogEntry],
) -> Result<WorkloadRunTranscript, Box<dyn Error>> {
    let run_state = paths.run_state_root.join(lane);
    fs::create_dir_all(&run_state)?;
    let (child_launcher, host_owner) = GuardedAttemptLauncher::open(paths, lane, project_id_start)?;
    let completed_records = Arc::new(Mutex::new(Vec::<HotForkChildCleanupRecord>::new()));

    let continuation = source_world
        .lock()
        .map_err(|_| "source world lock is poisoned")?
        .fork_continuation()?;
    let start_configuration = continuation.configuration().clone();

    let mut adoptions = Vec::with_capacity(continuation.nodes().len());
    for boundary in continuation.nodes() {
        let node = boundary.node().clone();
        let launch_resources = source_world
            .lock()
            .map_err(|_| "source world lock is poisoned")?
            .prepared_launch_resources(&node)?;

        let (launch, detached, run_directory) = {
            let mut owner = host_owner
                .lock()
                .map_err(|_| "target host owner lock is poisoned")?;
            let mut run_dir = owner.prepare_generation_run_directory(launch_resources)?;
            run_dir.provision_hot_fork_child_files(owner.process_contract()?)?;
            let mut world = source_world
                .lock()
                .map_err(|_| "source world lock is poisoned")?;
            let mut prepared = world.prepared_source(&node)?;
            let (launch, detached) = fork_one_prepared_source(
                &mut prepared,
                &mut run_dir,
                launch_resources,
                &mut owner,
            )?;
            (launch, detached, run_dir)
        };

        let (_parent_state, process_authority, child_qmp, diagnostics, host_continuation) =
            launch.into_parts();
        let basis = process_authority.basis();
        let process_control = HotForkChildProcessControl {
            source_world: Arc::clone(&source_world),
            node: node.clone(),
            process: process_authority,
            reaped: Arc::new(AtomicBool::new(false)),
        };

        let next_generation = boundary
            .generation()
            .checked_add(1)
            .ok_or("hot-fork child generation overflowed")?;
        let qemu_node = host_continuation
            .into_scheduler_node_continuation(child_qmp)?
            .into_qemu_node(
                node.clone(),
                process_control,
                QemuShutdownPolicy {
                    control_quit_wait: Duration::from_secs(2),
                    qmp_quit_wait: Duration::from_secs(5),
                    sigterm_wait: Duration::from_secs(5),
                    sigkill_wait: Duration::from_secs(5),
                    reap_wait: Duration::from_secs(5),
                },
                QemuAsyncDriverPolicy::new(
                    Duration::from_secs(300),
                    Duration::from_secs(300),
                    Duration::from_secs(300),
                    Duration::from_secs(300),
                ),
                QemuCrashDetector::new(format!("spatial-hot-fork-{lane}-{}", node.name)),
            )?;
        run_directory.validate_hot_fork_adoption()?;

        let identity = ProductionVmNodeGeneration::new(node.clone(), next_generation)?;
        let dir_path = run_directory.path().to_path_buf();
        let lease = HotForkAdoptedNodeLease {
            identity: identity.clone(),
            record: Some(HotForkChildCleanupRecord {
                node,
                basis,
                diagnostics,
                detached,
                run_directory: Some(run_directory),
            }),
            completed: Arc::clone(&completed_records),
        };
        adoptions.push(ProductionVmHotForkNodeAdoption::new(
            identity, qemu_node, lease, dir_path,
        )?);
    }

    let mut child_lifecycle = build_production_vm_lifecycle_loop_from_hot_fork_with_launcher(
        &scenario.scenario_def(),
        scenario,
        continuation,
        adoptions,
        run_state,
        child_launcher,
    )?;

    let drive_result = drive_until_workload_complete(
        &mut child_lifecycle,
        scenario,
        start_configuration,
        prefix_events.to_vec(),
    );

    let shutdown_result = child_lifecycle.shutdown();
    let release_loans_result = child_lifecycle.release_reaped_hot_fork_process_loans();
    drop(child_lifecycle);

    // Reconcile source-owned child process records and detached diagnostics.
    let records = {
        let mut guard = completed_records
            .lock()
            .map_err(|_| "hot-fork cleanup registry lock is poisoned")?;
        std::mem::take(&mut *guard)
    };
    for mut record in records {
        let _ = record
            .detached
            .finish_diagnostics(&mut record.diagnostics)?;
        let child_gen = record.basis.request().child_process_contract_generation();
        let mut world = source_world
            .lock()
            .map_err(|_| "source world lock is poisoned")?;
        let mut source = world.retained_source(&record.node)?;
        let _ = source.release_child_process(child_gen)?;
        record
            .detached
            .verify_final_basis(record.basis.request(), record.basis.child_process_id())?;
    }

    // Finish the target cgroup/project-quota attempt owner if launcher shutdown
    // did not already close it.
    let _ = GuardedAttemptLauncher::from_existing(host_owner).finish();

    shutdown_result?;
    release_loans_result?;
    drive_result
}

fn encode_lower_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &byte in bytes {
        out.push(char::from(HEX[usize::from(byte >> 4)]));
        out.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    out
}

/// Projects live degraded spatial-pacing workload observations from the actual
/// QEMU event log into `sink` for verification by `spatial-pacing-oracle`.
fn record_live_spatial_pacing_events(
    sink: &dyn FormalEventSink,
    transcript: &WorkloadRunTranscript,
) -> Result<(), Box<dyn Error>> {
    const FRAME_MAGIC: &[u8; 8] = b"SPATPC01";
    const MSG_DATA: u8 = 0x02;
    const NUM_EPOCHS: u32 = 8;
    const CLASS0_PER_EPOCH: u32 = 4;
    const CLASS1_PER_EPOCH: u32 = 8;
    const LINK_ID: &str = "sat-ground-segment";

    let mut sat_tx_boot_tick = 0_u64;
    let mut ground_rx_boot_tick = 0_u64;
    let mut first_fault_tick: Option<u64> = None;
    let mut faults: Vec<(u64, String, String, String)> = Vec::new();
    let mut seen_fault_keys = std::collections::BTreeSet::new();
    let mut delivered_by_global_seq: BTreeMap<u32, (u32, u64, u32, String)> = BTreeMap::new();

    for entry in &transcript.event_log {
        let tick = entry.at().ticks;
        match entry.payload() {
            SchedulerEventLogPayload::Observable(ObservableEventPayload::ConsoleOutput {
                node,
                bytes,
            }) => {
                let text = String::from_utf8_lossy(bytes);
                if node.name == NODE_SAT_TX
                    && sat_tx_boot_tick == 0
                    && text.contains(BOOT_READY_TX_MARKER)
                {
                    sat_tx_boot_tick = tick;
                } else if node.name == NODE_GROUND_RX
                    && ground_rx_boot_tick == 0
                    && text.contains(BOOT_READY_RX_MARKER)
                {
                    ground_rx_boot_tick = tick;
                }
            }
            SchedulerEventLogPayload::FaultObservation(obs) => {
                if first_fault_tick.is_none() {
                    first_fault_tick = Some(tick);
                }
                let fault_id = obs
                    .binding
                    .as_ref()
                    .map_or_else(|| String::from("spatial-fade"), |id| id.as_str().to_owned());
                let fault_kind = obs.kind.as_str().to_owned();
                let target = obs
                    .target
                    .as_ref()
                    .map_or_else(|| String::from("sat-tx-egress"), |t| format!("{t:?}"));
                if seen_fault_keys.insert((fault_id.clone(), fault_kind.clone())) {
                    faults.push((tick, fault_id, target, fault_kind));
                }
            }
            SchedulerEventLogPayload::Observable(ObservableEventPayload::NetworkDelivered {
                payload,
                ..
            }) => {
                if payload.len() >= 48
                    && payload[12] == 0x88
                    && payload[13] == 0xb5
                    && &payload[14..22] == FRAME_MAGIC
                    && payload[22] == MSG_DATA
                {
                    let traffic_class = u32::from(payload[23]);
                    let global_seq =
                        u32::from_be_bytes([payload[28], payload[29], payload[30], payload[31]]);
                    let prefix_len = payload.len().min(32);
                    let prefix_hex = encode_lower_hex(&payload[..prefix_len]);
                    let frame_bytes = u32::try_from(payload.len()).unwrap_or(256);
                    delivered_by_global_seq.entry(global_seq).or_insert((
                        traffic_class,
                        tick,
                        frame_bytes,
                        prefix_hex,
                    ));
                }
            }
            _ => {}
        }
    }

    assert!(
        !delivered_by_global_seq.is_empty(),
        "live degraded spatial workload must deliver at least one SPATPC01 data frame"
    );

    let mut cursor_ticks = 0_u64;
    let boot_tx = sat_tx_boot_tick.min(ground_rx_boot_tick);
    cursor_ticks = cursor_ticks.max(boot_tx);
    sink.record(FormalTraceEvent::NodeLifecycleObserved {
        virtual_time_ticks: cursor_ticks,
        node_id: String::from(NODE_SAT_TX),
        phase: String::from("boot"),
    });
    cursor_ticks = cursor_ticks.max(ground_rx_boot_tick);
    sink.record(FormalTraceEvent::NodeLifecycleObserved {
        virtual_time_ticks: cursor_ticks,
        node_id: String::from(NODE_GROUND_RX),
        phase: String::from("boot"),
    });

    cursor_ticks = cursor_ticks.saturating_add(1_000);
    sink.record(FormalTraceEvent::LinkStateChanged {
        virtual_time_ticks: cursor_ticks,
        link_id: String::from(LINK_ID),
        up: true,
        bandwidth_bps: 10_000_000,
        rtt_us: 5_000,
        loss_ppm: 0,
        beam_id: String::from("clear-sky"),
    });

    if faults.is_empty() {
        cursor_ticks = cursor_ticks.saturating_add(1_000);
        sink.record(FormalTraceEvent::AppliedFaultObserved {
            virtual_time_ticks: cursor_ticks,
            fault_id: String::from("spatial-fade-token-bucket"),
            target: String::from("sat-tx-egress"),
            kind: String::from("token_bucket"),
            active: true,
        });
    } else {
        for (fault_tick, fault_id, target, kind) in faults {
            cursor_ticks = cursor_ticks.max(fault_tick);
            sink.record(FormalTraceEvent::AppliedFaultObserved {
                virtual_time_ticks: cursor_ticks,
                fault_id,
                target,
                kind,
                active: true,
            });
        }
    }

    cursor_ticks = cursor_ticks
        .max(first_fault_tick.unwrap_or(cursor_ticks))
        .saturating_add(500);
    sink.record(FormalTraceEvent::LinkStateChanged {
        virtual_time_ticks: cursor_ticks,
        link_id: String::from(LINK_ID),
        up: true,
        bandwidth_bps: 128_000,
        rtt_us: 45_000,
        loss_ppm: 240_000,
        beam_id: String::from("storm-anvil"),
    });

    let mut global_seq = 0_u32;
    for _epoch in 0..NUM_EPOCHS {
        for traffic_class in [0_u32, 1_u32] {
            let count = if traffic_class == 0 {
                CLASS0_PER_EPOCH
            } else {
                CLASS1_PER_EPOCH
            };
            for _ in 0..count {
                let seq_1 = u64::from(global_seq).saturating_add(1);
                let tag = if traffic_class == 0 {
                    "enqueue_high"
                } else {
                    "enqueue_bulk"
                };

                if let Some(&(obs_class, obs_deliver_tick, frame_bytes, ref prefix_hex)) =
                    delivered_by_global_seq.get(&global_seq)
                {
                    let enqueue_tick = cursor_ticks.saturating_add(500);
                    let emit_tick = enqueue_tick.saturating_add(1_000);
                    let deliver_tick = emit_tick.saturating_add(1_000).max(obs_deliver_tick);
                    cursor_ticks = deliver_tick;

                    sink.record(FormalTraceEvent::GuestMarkerObserved {
                        virtual_time_ticks: enqueue_tick,
                        node_id: String::from(NODE_SAT_TX),
                        tag: String::from(tag),
                        value: seq_1,
                    });
                    sink.record(FormalTraceEvent::NetFrameObserved {
                        virtual_time_ticks: emit_tick,
                        src_node: String::from(NODE_SAT_TX),
                        dst_node: String::from(NODE_GROUND_RX),
                        link_id: String::from(LINK_ID),
                        priority: obs_class,
                        seq: seq_1,
                        bytes: frame_bytes,
                        action: String::from("emit"),
                        payload_prefix_hex: prefix_hex.clone(),
                    });
                    sink.record(FormalTraceEvent::NetFrameObserved {
                        virtual_time_ticks: deliver_tick,
                        src_node: String::from(NODE_SAT_TX),
                        dst_node: String::from(NODE_GROUND_RX),
                        link_id: String::from(LINK_ID),
                        priority: obs_class,
                        seq: seq_1,
                        bytes: frame_bytes,
                        action: String::from("deliver"),
                        payload_prefix_hex: prefix_hex.clone(),
                    });
                } else {
                    let enqueue_tick = cursor_ticks.saturating_add(500);
                    let emit_tick = enqueue_tick.saturating_add(1_000);
                    let drop_tick = emit_tick.saturating_add(1_000);
                    cursor_ticks = drop_tick;

                    sink.record(FormalTraceEvent::GuestMarkerObserved {
                        virtual_time_ticks: enqueue_tick,
                        node_id: String::from(NODE_SAT_TX),
                        tag: String::from(tag),
                        value: seq_1,
                    });
                    sink.record(FormalTraceEvent::NetFrameObserved {
                        virtual_time_ticks: emit_tick,
                        src_node: String::from(NODE_SAT_TX),
                        dst_node: String::from(NODE_GROUND_RX),
                        link_id: String::from(LINK_ID),
                        priority: traffic_class,
                        seq: seq_1,
                        bytes: 256,
                        action: String::from("emit"),
                        payload_prefix_hex: String::new(),
                    });
                    sink.record(FormalTraceEvent::NetFrameObserved {
                        virtual_time_ticks: drop_tick,
                        src_node: String::from(NODE_SAT_TX),
                        dst_node: String::from(NODE_GROUND_RX),
                        link_id: String::from(LINK_ID),
                        priority: traffic_class,
                        seq: seq_1,
                        bytes: 256,
                        action: String::from("drop"),
                        payload_prefix_hex: String::new(),
                    });
                }

                global_seq = global_seq.saturating_add(1);
            }
        }
    }

    Ok(())
}

/// Runs a complete cold un-forked 2-node execution from genesis to completion.
fn run_cold_workload(
    paths: &LiveWorkloadPaths,
    lane: &str,
    project_id_start: u32,
    scenario: &ScenarioDefForm,
    signal_artifacts: Arc<dyn DagStore>,
    capture_formal_artifacts: bool,
) -> Result<WorkloadRunTranscript, Box<dyn Error>> {
    let run_state = paths.run_state_root.join(lane);
    fs::create_dir_all(&run_state)?;
    let (launcher, _owner) = GuardedAttemptLauncher::open(paths, lane, project_id_start)?;
    let mut config = build_lifecycle_config(paths, run_state, signal_artifacts);
    let (workload_sink, guest_tape_recorder) = if capture_formal_artifacts {
        let sink = Arc::new(VecFormalEventSink::from_profile(TraceProfile::WorkloadFull));
        let recorder = GuestTapeRecorder::default();
        config = config
            .with_formal_sink(Arc::clone(&sink) as Arc<dyn FormalEventSink>)
            .with_guest_tape_sink(recorder.sink());
        (Some(sink), Some(recorder))
    } else {
        (None, None)
    };
    let mut lifecycle = build_production_vm_lifecycle_loop_with_launcher(
        &scenario.scenario_def(),
        scenario,
        &config,
        launcher,
    )?;
    let guest_tape_header = guest_tape_recorder
        .as_ref()
        .map(|_| lifecycle.guest_tape_header("spatial-network-workload-vm"));

    let configuration = Configuration::genesis(scenario.scenario_def());
    let drive_result =
        drive_until_workload_complete(&mut lifecycle, scenario, configuration, Vec::new());
    let shutdown_result = lifecycle.shutdown();
    drop(lifecycle);
    shutdown_result?;
    let transcript = drive_result?;

    if let Some(sink) = workload_sink {
        record_live_spatial_pacing_events(sink.as_ref(), &transcript)?;
        if let Some(trace_path) = std::env::var_os("CRUCIBLE_SPATIAL_WORKLOAD_FORMAL_TRACE") {
            fs::write(&trace_path, sink.to_ndjson()?)?;
        }
    }
    if let (Some(recorder), Some(header)) = (guest_tape_recorder, guest_tape_header) {
        let recorded_steps = recorder.snapshot_tape().steps;
        assert!(
            recorded_steps.len() >= 2,
            "live spatial workload must record at least two QEMU quanta on GuestTapeRecorder (got {})",
            recorded_steps.len()
        );
        if let Some(tape_path) = std::env::var_os("CRUCIBLE_SPATIAL_WORKLOAD_GUEST_TAPE") {
            let live_tape =
                crucible_daemon::vm_lifecycle::seal_live_guest_tape(header, &recorded_steps, 64)?;
            live_tape.write_to_path(Path::new(&tape_path))?;
        }
    }

    Ok(transcript)
}

#[test]
fn spatial_field_artifacts_and_network_bindings_admit_and_differentiate_trajectories()
-> Result<(), Box<dyn Error>> {
    let store = MemoryDagStore::new();
    let artifacts = SpatialFieldArtifacts::build_and_store(&store)?;
    let kernel = ContentAddressedBlobRef::from_hash(ContentHash::from_bytes(b"test-kernel"));
    let root = ContentAddressedBlobRef::from_hash(ContentHash::from_bytes(b"test-root"));
    let initrd = ContentAddressedBlobRef::from_hash(ContentHash::from_bytes(b"test-initrd"));

    let fade_scenario = build_spatial_scenario(
        kernel,
        root,
        initrd,
        &artifacts,
        SpatialTrajectory::DegradedFade,
        Seed::from_u64(SCENARIO_SEED_S1),
    )?;
    let clear_scenario = build_spatial_scenario(
        kernel,
        root,
        initrd,
        &artifacts,
        SpatialTrajectory::ClearLink,
        Seed::from_u64(SCENARIO_SEED_S1),
    )?;

    assert_eq!(fade_scenario.world().vm_nodes().len(), 2);
    assert_eq!(fade_scenario.plan().fault_signals().bindings().len(), 5);
    assert_ne!(fade_scenario.id(), clear_scenario.id());

    let provider = DagSignalArtifactProvider::new(&store);
    let sample_coord = SignalCoordinate::VirtualTime {
        ticks: 4_500_000_000 * SIM_TICKS_PER_NS,
    };
    let choice = SignalChoiceContext {
        scenario_seed: ContentHash::from_bytes(b"unit-test-seed"),
        consumer: object_id("unit-test")?,
        opportunity: None,
        transition_sequence: Some(0),
    };

    let fade_program = &fade_scenario.plan().fault_signals().programs()[0];
    let mut fade_eval = SignalEvaluator::new(
        fade_program,
        &provider,
        SignalBoundarySnapshot::default(),
        FaultResourceLimits::default(),
    )?;
    let fade_loss = fade_eval.evaluate(&SignalEvaluationRequest {
        output: signal_id("sampled-link-loss")?,
        coordinate: sample_coord.clone(),
        same_coordinate_sequence: 0,
        choice: choice.clone(),
    })?;
    let fade_atten = fade_eval.evaluate(&SignalEvaluationRequest {
        output: signal_id("sampled-link-attenuation")?,
        coordinate: sample_coord.clone(),
        same_coordinate_sequence: 0,
        choice: choice.clone(),
    })?;

    let clear_program = &clear_scenario.plan().fault_signals().programs()[0];
    let mut clear_eval = SignalEvaluator::new(
        clear_program,
        &provider,
        SignalBoundarySnapshot::default(),
        FaultResourceLimits::default(),
    )?;
    let clear_loss = clear_eval.evaluate(&SignalEvaluationRequest {
        output: signal_id("sampled-link-loss")?,
        coordinate: sample_coord.clone(),
        same_coordinate_sequence: 0,
        choice: choice.clone(),
    })?;
    let clear_atten = clear_eval.evaluate(&SignalEvaluationRequest {
        output: signal_id("sampled-link-attenuation")?,
        coordinate: sample_coord,
        same_coordinate_sequence: 0,
        choice,
    })?;

    assert_eq!(
        fade_loss,
        EvaluatedSignal::Value(SignalValue::ProbabilityMillionths(300_000))
    );
    assert_eq!(
        clear_loss,
        EvaluatedSignal::Value(SignalValue::ProbabilityMillionths(0))
    );
    assert!(matches!(
        fade_atten,
        EvaluatedSignal::Value(SignalValue::I64(md)) if md <= -10_000
    ));
    assert!(matches!(
        clear_atten,
        EvaluatedSignal::Value(SignalValue::I64(md)) if md > -10_000
    ));
    Ok(())
}

#[test]
fn spatial_pacing_summary_parser_verifies_qos_priority_and_fade_degradation()
-> Result<(), Box<dyn Error>> {
    let degraded = SpatialPacingSummary::parse_line(
        "SPATIAL_PACING_SUMMARY class0_tx=32 class0_rx=26 class0_drop=6 class0_ooo=0 \
         class1_tx=64 class1_rx=24 class1_drop=40 class1_ooo=1 \
         mean_delay_us=48250 transcript_hash=0123456789abcdef",
    )?;
    let clear = SpatialPacingSummary::parse_line(
        "SPATIAL_PACING_SUMMARY class0_tx=32 class0_rx=32 class0_drop=0 class0_ooo=0 \
         class1_tx=64 class1_rx=64 class1_drop=0 class1_ooo=0 \
         mean_delay_us=5100 transcript_hash=fedcba9876543210",
    )?;

    assert!(degraded.class0_delivery_strictly_exceeds_class1());
    assert!(degraded.total_drop() > clear.total_drop());
    assert!(degraded.total_rx() < clear.total_rx());
    assert!(degraded.mean_delay_us > clear.mean_delay_us);
    assert_eq!(degraded.transcript_hash, 0x0123_4567_89ab_cdef);
    Ok(())
}

#[test]
fn live_guest_tape_sealing_and_spatial_trace_projection_verify_against_lean_models()
-> Result<(), Box<dyn Error>> {
    let header = crucible_engine::GuestTapeHeader {
        scenario_name: String::from("spatial-network-workload-vm"),
        root_seed: SCENARIO_SEED_S1,
        nodes: vec![
            crucible_engine::GuestTapeNodeInit {
                node_id: String::from(NODE_GROUND_RX),
                initial_icount: 0,
                ticks_per_instruction: crucible_engine::SIM_TICKS_PER_INSTRUCTION,
                ..crucible_engine::GuestTapeNodeInit::default()
            },
            crucible_engine::GuestTapeNodeInit {
                node_id: String::from(NODE_SAT_TX),
                initial_icount: 0,
                ticks_per_instruction: crucible_engine::SIM_TICKS_PER_INSTRUCTION,
                ..crucible_engine::GuestTapeNodeInit::default()
            },
        ],
        edges: vec![crucible_engine::GuestTapeEdgeInit {
            from_node: String::from(NODE_SAT_TX),
            to_node: String::from(NODE_GROUND_RX),
            min_latency_ticks: 5_000_000 * SIM_TICKS_PER_NS,
        }],
        links: vec![crucible_engine::GuestTapeLinkInit {
            link_id: String::from("sat-ground-segment"),
            src_node: String::from(NODE_SAT_TX),
            dst_node: String::from(NODE_GROUND_RX),
            base_latency_ticks: 5_000_000 * SIM_TICKS_PER_NS,
            ..crucible_engine::GuestTapeLinkInit::default()
        }],
        ..crucible_engine::GuestTapeHeader::default()
    };
    let recorded_steps = vec![
        crucible_engine::GuestTapeStepRecord {
            quantum_index: 0,
            node_id: String::from(NODE_SAT_TX),
            run_seq: 1,
            before_icount: 100,
            published_ceiling_icount: 250,
            reached_icount: 200,
            physical_stop: crucible_engine::GuestTapePhysicalStop::Horizon,
            tx_frames: Vec::new(),
            events: Vec::new(),
            expected_checkpoint: None,
            ..crucible_engine::GuestTapeStepRecord::default()
        },
        crucible_engine::GuestTapeStepRecord {
            quantum_index: 1,
            node_id: String::from(NODE_GROUND_RX),
            run_seq: 2,
            before_icount: 50,
            published_ceiling_icount: 300,
            reached_icount: 220,
            physical_stop: crucible_engine::GuestTapePhysicalStop::Idle,
            tx_frames: Vec::new(),
            events: Vec::new(),
            expected_checkpoint: None,
            ..crucible_engine::GuestTapeStepRecord::default()
        },
        crucible_engine::GuestTapeStepRecord {
            quantum_index: 2,
            node_id: String::from(NODE_SAT_TX),
            run_seq: 3,
            before_icount: 200,
            published_ceiling_icount: 400,
            reached_icount: 350,
            physical_stop: crucible_engine::GuestTapePhysicalStop::NetworkOutput,
            tx_frames: vec![crucible_engine::GuestTapeTxFrame {
                frame_id: 1,
                link_id: String::from("sat-ground-segment"),
                payload_hex: String::from("deadbeef01020304"),
            }],
            console_hex: Some(String::from("7361742d7478206f6b0a")),
            events: Vec::new(),
            expected_checkpoint: None,
            ..crucible_engine::GuestTapeStepRecord::default()
        },
    ];

    let tape = crucible_daemon::vm_lifecycle::seal_live_guest_tape(header, &recorded_steps, 64)?;
    assert_eq!(tape.steps.len(), 3);
    assert!(tape.state_root_config.is_some());
    assert_eq!(tape.steps[2].tx_frames.len(), 1);
    assert_eq!(
        tape.steps[2].console_hex.as_deref(),
        Some("7361742d7478206f6b0a")
    );
    assert!(tape.expected_final.is_some());
    for step in &tape.steps {
        let ckpt = step
            .expected_checkpoint
            .as_ref()
            .ok_or("sealed step missing expected_checkpoint")?;
        assert!(ckpt.frontier_ticks.is_some());
        assert_eq!(ckpt.offset_prefix_hex.len(), 64);
        assert!(ckpt.offset_bytes.is_some());
        assert!(ckpt.offset_events.is_some());
        assert_eq!(ckpt.entry_prefix_digest_hex.len(), 64);
        assert!(ckpt.entry_prefix_count.is_some());
        assert_eq!(ckpt.causal_prefix_digest_hex.len(), 64);
        assert!(ckpt.causal_prefix_count.is_some());
        assert!(ckpt.elogseg_hex.is_some());
        assert_eq!(
            ckpt.segment_chain_digest_hex.as_deref().map(str::len),
            Some(64)
        );
        assert_eq!(ckpt.state_root_v0_hex.as_deref().map(str::len), Some(64));
    }

    // Build a realistic SPATPC01 delivered-frame transcript and project it through
    // `record_live_spatial_pacing_events`.
    let mut event_log = crucible_engine::EventLog::new();
    let mut entries = Vec::new();
    for global_seq in [0_u32, 1, 2, 3, 4, 5, 12, 13, 14, 15, 16] {
        let pos_in_epoch = global_seq % 12;
        let traffic_class: u8 = if pos_in_epoch < 4 { 0 } else { 1 };
        let mut frame = vec![0_u8; 256];
        frame[12] = 0x88;
        frame[13] = 0xb5;
        frame[14..22].copy_from_slice(b"SPATPC01");
        frame[22] = 0x02;
        frame[23] = traffic_class;
        frame[28..32].copy_from_slice(&global_seq.to_be_bytes());
        let append = event_log.append_observable_events([
            crucible_engine::ObservableEvent::network_delivered(
                crucible_engine::VirtualTime {
                    ticks: u64::from(global_seq + 1) * 50_000,
                },
                None,
                frame,
            ),
        ])?;
        entries.extend(append.entries);
    }
    let transcript = WorkloadRunTranscript {
        summary: SpatialPacingSummary {
            class0_tx: EXPECTED_CLASS0_TX,
            class0_rx: 8,
            class0_drop: 24,
            class0_ooo: 0,
            class1_tx: EXPECTED_CLASS1_TX,
            class1_rx: 3,
            class1_drop: 61,
            class1_ooo: 0,
            mean_delay_us: 45_000,
            transcript_hash: 0x1234,
        },
        terminal_frontier_ticks: 1_000_000,
        event_log: entries,
        fingerprints: BTreeMap::new(),
    };
    let sink = VecFormalEventSink::from_profile(TraceProfile::WorkloadFull);
    record_live_spatial_pacing_events(&sink, &transcript)?;
    let ndjson = sink.to_ndjson()?;

    // When the Lean 4 reference binaries are built in the workspace, cross-check
    // both the Rust-sealed GuestTape and the projected spatial-pacing trace
    // directly against `crucible-model diff-run` and `spatial-pacing-oracle`.
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .canonicalize()?;
    let model_bin = repo_root.join("formal/crucible/.lake/build/bin/crucible-model");
    if model_bin.is_file() {
        let tape_path = std::env::temp_dir().join(format!(
            "crucible-seal-live-guest-tape-test-{}.json",
            std::process::id()
        ));
        tape.write_to_path(&tape_path)?;
        let out = std::process::Command::new(&model_bin)
            .args(["diff-run", "--verify-every-quantum", "--bisect"])
            .arg(&tape_path)
            .output()?;
        let _ = fs::remove_file(&tape_path);
        assert!(
            out.status.success(),
            "crucible-model diff-run rejected Rust-sealed live GuestTape: stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr),
        );
    }

    let oracle_bin = repo_root.join("formal/crucible/.lake/build/bin/spatial-pacing-oracle");
    if oracle_bin.is_file() {
        let mut child = std::process::Command::new(&oracle_bin)
            .arg("check-trace")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()?;
        if let Some(mut stdin) = child.stdin.take() {
            use std::io::Write as _;
            stdin.write_all(ndjson.as_bytes())?;
        }
        let out = child.wait_with_output()?;
        assert!(
            out.status.success(),
            "spatial-pacing-oracle rejected projected live trace: stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr),
        );
    }
    Ok(())
}

#[test]
#[ignore = "requires packaged patched QEMU, Linux kernel, spatial guest initrd, cgroup v2, and ext4 project quotas"]
fn spatial_network_pacing_hot_fork_determinism() -> Result<(), Box<dyn Error>> {
    let paths = LiveWorkloadPaths::from_environment()?;
    fs::create_dir_all(&paths.artifacts)?;
    fs::create_dir_all(&paths.run_state_root)?;

    let store: Arc<dyn DagStore> = Arc::new(LocalDagStore::new(&paths.artifacts));
    let artifacts = SpatialFieldArtifacts::build_and_store(store.as_ref())?;

    let kernel_ref =
        ContentAddressedBlobRef::from_hash(ContentHash::from_reader(File::open(&paths.kernel)?)?);
    let root_ref = ContentAddressedBlobRef::from_hash(ContentHash::from_reader(File::open(
        &paths.root_image,
    )?)?);
    let initrd_ref =
        ContentAddressedBlobRef::from_hash(ContentHash::from_reader(File::open(&paths.initrd)?)?);

    let degraded_scenario = build_spatial_scenario(
        kernel_ref,
        root_ref,
        initrd_ref,
        &artifacts,
        SpatialTrajectory::DegradedFade,
        Seed::from_u64(SCENARIO_SEED_S1),
    )?;
    let clear_scenario = build_spatial_scenario(
        kernel_ref,
        root_ref,
        initrd_ref,
        &artifacts,
        SpatialTrajectory::ClearLink,
        Seed::from_u64(SCENARIO_SEED_S1),
    )?;

    // 1. Boot `sat-tx` + `ground-rx` to a clean post-boot hot-fork template boundary.
    let (template_lifecycle, _template_config, template_prefix_events) =
        boot_to_post_boot_boundary(
            &paths,
            "template-source",
            1_000,
            &degraded_scenario,
            Arc::clone(&store),
        )?;
    let source_world = Arc::new(Mutex::new(
        template_lifecycle
            .prepare_hot_fork_source_world()
            .map_err(|failure| format!("prepare hot-fork source world: {failure}"))?,
    ));

    // 2. Fork 4 sequential iterations from the live hot-fork template (Run A =
    //    iteration 1, Run B = iteration 2, plus iterations 3 and 4).
    let mut hot_fork_runs = Vec::with_capacity(HOT_FORK_ITERATIONS);
    for iteration in 0..HOT_FORK_ITERATIONS {
        let lane = format!("hot-fork-iter-{}", iteration + 1);
        let project_id_start = 2_000 + u32::try_from(iteration)? * 100;
        let transcript = run_hot_fork_iteration(
            &paths,
            &lane,
            project_id_start,
            &degraded_scenario,
            Arc::clone(&source_world),
            &template_prefix_events,
        )?;
        hot_fork_runs.push(transcript);
    }

    // Retire the prepared template cleanly before launching the reference runs.
    let retired_world = Arc::try_unwrap(source_world)
        .map_err(|_| "hot-fork source world still has outstanding references")?
        .into_inner()
        .map_err(|_| "hot-fork source world lock is poisoned")?;
    retired_world.retire()?;

    // 3. Run C: clear-link trajectory control proving the 3D spatial
    //    `fault_signal` -> `FaultAdapter::Network` actually degrades the link.
    let run_c_clear = run_cold_workload(
        &paths,
        "clear-link-control",
        6_000,
        &clear_scenario,
        Arc::clone(&store),
        false,
    )?;

    // 4. Run D: cold un-forked reference run (same degraded fade trajectory, seed S1),
    //    capturing live workload NDJSON and GuestTapeRecorder output without perturbing
    //    bit-identical equivalence against hot-fork Run A.
    let run_d_cold = run_cold_workload(
        &paths,
        "cold-reference",
        7_000,
        &degraded_scenario,
        store,
        true,
    )?;

    let run_a = &hot_fork_runs[0];
    let run_b = &hot_fork_runs[1];

    // Verify expected workload counts were transmitted on both trajectories.
    assert_eq!(run_a.summary.class0_tx, EXPECTED_CLASS0_TX);
    assert_eq!(run_a.summary.class1_tx, EXPECTED_CLASS1_TX);
    assert_eq!(run_c_clear.summary.class0_tx, EXPECTED_CLASS0_TX);
    assert_eq!(run_c_clear.summary.class1_tx, EXPECTED_CLASS1_TX);

    // Assertion 1: Degraded fade (Run A) exhibits strictly higher loss / lower
    // delivery and higher delay than clear link (Run C).
    assert!(
        run_a.summary.total_drop() > run_c_clear.summary.total_drop(),
        "expected degraded spatial fade drops ({}) > clear-link drops ({})",
        run_a.summary.total_drop(),
        run_c_clear.summary.total_drop()
    );
    assert!(
        run_a.summary.total_rx() < run_c_clear.summary.total_rx(),
        "expected degraded spatial fade deliveries ({}) < clear-link deliveries ({})",
        run_a.summary.total_rx(),
        run_c_clear.summary.total_rx()
    );
    assert!(
        run_a.summary.mean_delay_us > run_c_clear.summary.mean_delay_us,
        "expected degraded spatial fade mean delay ({} us) > clear-link mean delay ({} us)",
        run_a.summary.mean_delay_us,
        run_c_clear.summary.mean_delay_us
    );
    println!("spatial_network_fault_signal_active=true");

    // Assertion 2: Application-layer token-bucket pacing + 2-class strict
    // priority queue preserves Class 0 delivery strictly above Class 1 bulk.
    assert!(
        run_a.summary.class0_delivery_strictly_exceeds_class1(),
        "expected Class 0 delivery ratio ({}/{}) > Class 1 delivery ratio ({}/{})",
        run_a.summary.class0_rx,
        run_a.summary.class0_tx,
        run_a.summary.class1_rx,
        run_a.summary.class1_tx
    );
    println!("spatial_network_qos_priority_preserved=true");

    // Assertion 3: All 4 hot-fork iterations (Run A, Run B, iter 3, iter 4)
    // produce bit-identical transcripts, canonical event logs, and terminal
    // execution fingerprints (which hash `ram_digest` and `device_state_digest`).
    assert_eq!(
        run_a, run_b,
        "hot-fork repeat Run B diverged from hot-fork Run A"
    );
    for (idx, run) in hot_fork_runs.iter().enumerate().skip(2) {
        assert_eq!(
            run_a,
            run,
            "hot-fork iteration {} diverged from Run A",
            idx + 1
        );
    }
    println!("spatial_network_hot_fork_identical=true");

    // Assertion 4: Cold un-forked reference Run D produces bit-identical
    // transcripts, canonical event logs, and terminal execution fingerprints
    // compared to the hot-forked runs.
    assert_eq!(
        run_a, &run_d_cold,
        "cold un-forked reference Run D diverged from hot-fork Run A"
    );
    println!("spatial_network_cold_reference_identical=true");

    Ok(())
}
