//! Engine error types and human-readable diagnostics.

use super::*;

/// An engine-spine error.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EngineError {
    /// A cached checkpoint is not a fat loadable snapshot.
    CheckpointNotLoadable {
        /// The checkpoint that cannot be loaded.
        checkpoint: ContentHash,
        /// The checkpoint storage kind.
        kind: CheckpointKind,
    },
    /// A cached checkpoint names a different configuration than requested.
    CheckpointConfigurationMismatch {
        /// The checkpoint whose metadata was invalid.
        checkpoint: ContentHash,
        /// The requested configuration id.
        expected: ContentHash,
        /// The configuration id recorded by the checkpoint.
        actual: ContentHash,
    },
    /// A checkpoint's recorded node id does not match its configuration id.
    CheckpointIdentityMismatch {
        /// The checkpoint whose identity was invalid.
        checkpoint: ContentHash,
        /// The expected checkpoint id.
        expected: ContentHash,
        /// The actual checkpoint id.
        actual: ContentHash,
    },
    /// A checkpoint's parent/delta/scenario fields do not match its configuration.
    CheckpointTopologyMismatch {
        /// The checkpoint whose topology was invalid.
        checkpoint: ContentHash,
        /// Stable reason for the topology rejection.
        reason: &'static str,
    },
    /// A fat checkpoint does not carry enough materialized state for descriptor restore.
    CheckpointMaterializedStateIncomplete {
        /// The checkpoint whose materialized state is incomplete.
        checkpoint: ContentHash,
        /// Stable reason for the state rejection.
        reason: &'static str,
    },
    /// A checkpoint DAG node was requested before it was recorded.
    CheckpointNotRecorded {
        /// The absent checkpoint id.
        checkpoint: ContentHash,
    },
    /// No baked genesis checkpoint exists for the scenario.
    MissingBakedGenesis {
        /// The scenario id missing a baked genesis checkpoint.
        scenario: ContentHash,
    },
    /// A genesis snapshot was registered through the ordinary snapshot cache.
    GenesisSnapshotMustBeBaked {
        /// The genesis configuration that must use the baked genesis cache.
        configuration: ContentHash,
    },
    /// A world contains duplicate node identifiers.
    DuplicateWorldNodeId {
        /// The duplicate node id.
        node: NodeId,
    },
    /// A world link connects a node to itself.
    WorldLinkSelfLoop {
        /// The repeated endpoint node.
        node: NodeId,
    },
    /// A world link references a node that is not declared in the world.
    WorldLinkUnknownNode {
        /// The invalid link.
        link: LinkDef,
        /// The undeclared endpoint.
        node: NodeId,
    },
    /// A world link references an I/O scheduling node instead of a VM endpoint.
    WorldLinkNonVmEndpoint {
        /// The invalid link.
        link: LinkDef,
        /// The declared non-VM endpoint.
        node: NodeId,
    },
    /// A world contains duplicate canonical links.
    DuplicateWorldLink {
        /// The duplicated link.
        link: LinkDef,
    },
    /// A world contains duplicate device identifiers across its I/O families.
    DuplicateWorldDeviceId {
        /// The duplicate device id.
        device: DeviceId,
    },
    /// A world I/O node names an owner that is not a declared VM node.
    WorldIoNodeUnknownOwner {
        /// The invalid I/O node.
        node: NodeId,
        /// The undeclared or non-VM owner.
        owner: NodeId,
    },
    /// A link's one-way base latency is below the model floor.
    WorldLinkLatencyBelowFloor {
        /// The invalid link.
        link: LinkDef,
        /// The configured one-way base latency.
        latency: SimDuration,
        /// The minimum legal link latency.
        minimum: SimDuration,
    },
    /// A link's configured jitter can drive effective latency below the floor.
    WorldLinkJitterBelowLatencyFloor {
        /// The invalid link.
        link: LinkDef,
        /// The configured one-way base latency.
        latency: SimDuration,
        /// The configured maximum jitter.
        jitter: SimDuration,
        /// The minimum legal effective link latency.
        minimum: SimDuration,
    },
    /// A fixed-point link loss probability is outside `[0.0, 1.0]`.
    LinkLossProbabilityOutOfRange {
        /// The invalid probability in millionths.
        millionths: u32,
        /// The maximum legal probability in millionths.
        maximum: u32,
    },
    /// An agent-signal ready point was configured without white-box opt-in.
    WhiteBoxReadyPointWithoutOptIn {
        /// The node whose ready-point configuration is invalid.
        node: NodeId,
    },
    /// A network-idle ready point configured an empty idle window.
    ReadyPointNetworkIdleWindowZero {
        /// The node whose ready-point configuration is invalid.
        node: NodeId,
    },
    /// A network-idle ready point has no incident world link to observe.
    ReadyPointNetworkIdleWithoutLinks {
        /// The node whose ready-point configuration is invalid.
        node: NodeId,
    },
    /// A console-marker ready point configured an empty marker.
    ReadyPointConsoleMarkerEmpty {
        /// The node whose ready-point configuration is invalid.
        node: NodeId,
    },
    /// A world node has no vCPUs.
    WorldNodeSmpVcpuCountZero {
        /// The invalid node.
        node: NodeId,
    },
    /// A world node has no guest memory.
    WorldNodeMemoryMibZero {
        /// The invalid node.
        node: NodeId,
    },
    /// A world node selected an unsupported reserved workload value.
    WorldNodeUnsupportedWorkload {
        /// The invalid node.
        node: NodeId,
        /// The unsupported workload scenario-parameter value.
        value: String,
    },
    /// A world node selected more than one reserved workload value.
    WorldNodeDuplicateWorkload {
        /// The invalid node.
        node: NodeId,
    },
    /// A world node configured an invalid explicit workload seed.
    WorldNodeInvalidWorkloadSeed {
        /// The invalid node.
        node: NodeId,
        /// The invalid workload-seed scenario-parameter value.
        value: String,
    },
    /// A world node selected more than one explicit workload seed.
    WorldNodeDuplicateWorkloadSeed {
        /// The invalid node.
        node: NodeId,
    },
    /// A scalar workload parameter carried an invalid command-line value.
    WorkloadParameterInvalidValue {
        /// The invalid parameter key.
        parameter: String,
        /// The invalid parameter value.
        value: String,
    },
    /// A world node selected more than one value for a scalar workload parameter.
    WorldNodeDuplicateWorkloadParameter {
        /// The invalid node.
        node: NodeId,
        /// The duplicated workload parameter key.
        parameter: String,
    },
    /// A world node selected an invalid scalar workload-parameter value.
    WorldNodeInvalidWorkloadParameterValue {
        /// The invalid node.
        node: NodeId,
        /// The invalid workload parameter key.
        parameter: String,
        /// The invalid workload parameter value.
        value: String,
    },
    /// A structured workload config tree used a non-portable guest mount path.
    WorkloadConfigTreeInvalidMount {
        /// The invalid guest mount path.
        mount: String,
    },
    /// A world node selected an invalid workload config-tree reference.
    WorldNodeUnsupportedWorkloadConfigTree {
        /// The invalid node.
        node: NodeId,
        /// The unsupported config-tree scenario-parameter value.
        value: String,
    },
    /// A world node selected more than one structured workload config tree.
    WorldNodeDuplicateWorkloadConfigTree {
        /// The invalid node.
        node: NodeId,
    },
    /// A rootfs-backed workload config tree had no matching root image.
    WorldNodeWorkloadConfigTreeRootfsMissingRootImage {
        /// The invalid node.
        node: NodeId,
        /// The content-addressed config tree that must be the node root image.
        export: ContentAddressedBlobRef,
    },
    /// A rootfs-backed workload config tree did not match the node root image.
    WorldNodeWorkloadConfigTreeRootfsMismatchedRootImage {
        /// The invalid node.
        node: NodeId,
        /// The content-addressed config tree declared by `wcfg`.
        export: ContentAddressedBlobRef,
        /// The node root image actually configured.
        root_image: ContentAddressedBlobRef,
    },
    /// A world node selected an unsupported load-pattern value.
    WorldNodeUnsupportedWorkloadPattern {
        /// The invalid node.
        node: NodeId,
        /// The unsupported load-pattern scenario-parameter value.
        value: String,
    },
    /// A world node selected more than one load-pattern value.
    WorldNodeDuplicateWorkloadPattern {
        /// The invalid node.
        node: NodeId,
    },
    /// A world node selected an unsupported spike-mode value.
    WorldNodeUnsupportedWorkloadSpikeMode {
        /// The invalid node.
        node: NodeId,
        /// The unsupported spike-mode scenario-parameter value.
        value: String,
    },
    /// A world node selected more than one spike-mode value.
    WorldNodeDuplicateWorkloadSpikeMode {
        /// The invalid node.
        node: NodeId,
    },
    /// A world node selected `load_pattern=spike` without selecting a spike mode.
    WorldNodeWorkloadSpikePatternMissingMode {
        /// The invalid node.
        node: NodeId,
    },
    /// A world node selected a spike mode without selecting `load_pattern=spike`.
    WorldNodeWorkloadSpikeModeWithoutSpikePattern {
        /// The invalid node.
        node: NodeId,
    },
    /// A world node selected an unsupported load-shape time source.
    WorldNodeUnsupportedWorkloadTimeSource {
        /// The invalid node.
        node: NodeId,
        /// The unsupported load-shape time-source scenario-parameter value.
        value: String,
    },
    /// A world node selected more than one load-shape time source.
    WorldNodeDuplicateWorkloadTimeSource {
        /// The invalid node.
        node: NodeId,
    },
    /// A time-varying load pattern omitted its virtual-time source declaration.
    WorldNodeWorkloadTimeVaryingPatternMissingVirtualTimeSource {
        /// The invalid node.
        node: NodeId,
    },
    /// A non-time-varying load pattern selected a load-shape time source.
    WorldNodeWorkloadTimeSourceWithoutTimeVaryingPattern {
        /// The invalid node.
        node: NodeId,
    },
    /// A properties bundle contains duplicate assertion identifiers.
    PropertyDuplicateAssertionId {
        /// The duplicated assertion id.
        id: AssertionId,
    },
    /// A property predicate references an undeclared node.
    PropertyPredicateUnknownNode {
        /// The undeclared node.
        node: NodeId,
    },
    /// A property predicate references an undeclared assertion.
    PropertyPredicateUnknownAssertion {
        /// The undeclared assertion.
        assertion: AssertionId,
    },
    /// A property predicate uses `GuestMarker` without any white-box-enabled node.
    PropertyPredicateGuestMarkerRequiresWhiteBoxOptIn {
        /// The guest marker that requires a white-box-enabled node.
        marker: MarkerId,
    },
    /// A compound property predicate has no child predicates.
    PropertyPredicateEmptyCompound {
        /// Stable name of the empty compound predicate kind.
        kind: &'static str,
    },
    /// A property predicate uses a trigger-only edge-shaped predicate.
    PropertyPredicateTriggerOnly {
        /// Stable name of the trigger-only predicate kind.
        kind: &'static str,
    },
    /// A property predicate contains an invalid regex program.
    PropertyPredicateInvalidRegex {
        /// Regex pattern that failed validation.
        pattern: String,
        /// Stable validation failure text from the regex compiler.
        reason: String,
    },
    /// A scenario-builder node template reference names no concrete node.
    ScenarioBuilderUnknownNodeTemplate {
        /// The node that requested a copied template.
        node: NodeId,
        /// The missing template node name.
        template: NodeId,
    },
    /// A serialized scenario form is malformed.
    ScenarioSerialization {
        /// Stable reason for the serialization failure.
        reason: String,
    },
    /// A serialized image/kernel/initrd reference is not content-addressed.
    ScenarioImageReferenceNotContentAddressed {
        /// The serialized field being validated.
        field: &'static str,
        /// The non-portable reference value.
        value: String,
    },
    /// A serialized content address did not match the parsed component content.
    ScenarioSerializedIdMismatch {
        /// The component whose serialized id was invalid.
        component: &'static str,
        /// The content address carried in the serialized form.
        expected: ContentHash,
        /// The content address recomputed from parsed content.
        actual: ContentHash,
    },
    /// A reproduction artifact was captured with the wrong scenario form.
    ReproductionScenarioMismatch {
        /// Scenario id required by the configuration.
        expected: ContentHash,
        /// Scenario id carried by the supplied form.
        actual: ContentHash,
    },
    /// A schedule contains more app-random decisions than its scenario admits.
    AppRandomDrawCapExceeded {
        /// The scenario whose app-random cap was exceeded.
        scenario: ContentHash,
        /// The configured per-scenario draw cap.
        cap: u64,
        /// The number of app-random decisions present in the schedule.
        actual: u64,
    },
    /// A debugger gdb-protocol endpoint was not stable non-empty text.
    DebugGdbEndpointInvalid {
        /// Endpoint field being validated.
        field: &'static str,
        /// Rejected endpoint value.
        value: String,
    },
    /// A debug attach requested a node absent from the instantiated runtime.
    DebugAttachUnknownNode {
        /// Requested node.
        node: NodeId,
        /// Configuration being attached to.
        configuration: ContentHash,
    },
    /// A canonical breakpoint would require guest-memory mutation.
    DebugBreakpointRequiresAllowMutate {
        /// Requested node.
        node: NodeId,
        /// Breakpoint target that has no canonical out-of-band mechanism.
        target: DebugBreakpointTarget,
        /// Client breakpoint kind that could not be satisfied canonically.
        requested_client_kind: DebugBreakpointClientKind,
    },
    /// A non-canonical debug branch trigger lacked a matching first recorded action.
    DebugNonCanonicalBranchMissingTriggerEvidence {
        /// Trigger that was not backed by an action.
        trigger: DebugNonCanonicalBranchTrigger,
        /// Configuration where the branch was requested.
        configuration: ContentHash,
    },
    /// `--at-failure` found no assertion violation in the supplied event log.
    DebugTargetResolverFailureNotFound {
        /// Configuration where the target was requested.
        configuration: ContentHash,
    },
    /// A debug `goto` request did not start at the attached configuration.
    DebugGotoAttachMismatch {
        /// Configuration currently attached.
        attached: ContentHash,
        /// Configuration supplied as the request's current coordinate.
        requested_current: ContentHash,
    },
    /// A debug `goto` target belongs to a different scenario than the current coordinate.
    DebugGotoScenarioMismatch {
        /// Current configuration.
        current: ContentHash,
        /// Target configuration.
        target: ContentHash,
    },
    /// A debug `goto` replay-oracle mismatch with bisection coordinates.
    DebugGotoReplayOracleMismatch {
        /// Bisection request localizing the first differing prefix.
        bisection: Box<DebugReplayOracleBisectionRequest>,
        /// The fat checkpoint under test.
        checkpoint: ContentHash,
        /// The materialized-state identity reconstructed by thin replay.
        expected: ContentHash,
        /// The supplied checkpoint's materialized-state identity.
        actual: ContentHash,
    },
    /// A reverse operation had no earlier coordinate for the requested grain.
    DebugTimeTravelNoEarlierCoordinate {
        /// Reverse-step grain being resolved.
        grain: DebugReverseStepGrain,
        /// Current configuration.
        current: ContentHash,
    },
    /// A reverse operation selected an event-log entry without a coordinate mapping.
    DebugTimeTravelMissingEventCoordinate {
        /// Event-log sequence that lacked a mapping.
        sequence: u64,
    },
    /// A debug coordinate could not be resolved in the temporal graph.
    DebugTimeTravelCoordinateNotFound {
        /// Coordinate that had no graph checkpoint at or before it.
        coordinate: DebugCoordinate,
    },
    /// A debug time-travel operation named a node absent from the runtime.
    DebugTimeTravelUnknownNode {
        /// Node that lacked runtime material.
        node: NodeId,
        /// Configuration whose runtime was inspected.
        configuration: ContentHash,
    },
    /// A reverse-continue scan could not build a checked condition prefix.
    DebugReverseContinueInvalidPrefix {
        /// Event-log sequence at the attempted prefix boundary.
        sequence: u64,
        /// Stable debug rendering of the prefix validation error.
        reason: String,
    },
    /// A scenario family has an invalid finite parameter space.
    ScenarioFamilyInvalidSpace {
        /// Stable reason for the parameter-space rejection.
        reason: &'static str,
    },
    /// A requested family parameter point is outside the family space.
    ScenarioFamilyParameterOutOfSpace {
        /// Stable parameter axis name.
        parameter: &'static str,
    },
    /// A runtime was replayed from a configuration it does not materialize.
    RuntimeConfigurationMismatch {
        /// The runtime-state id whose metadata was invalid.
        runtime: ContentHash,
        /// The configuration expected by the replay start.
        expected: ContentHash,
        /// The configuration recorded by the runtime state.
        actual: ContentHash,
    },
    /// Replaying a suffix did not reconstruct the requested configuration.
    ReplayTargetMismatch {
        /// The requested target configuration.
        expected: ContentHash,
        /// The configuration produced by replaying the suffix.
        actual: ContentHash,
    },
    /// Typed operation evidence did not match the operation output it claims.
    UnifiedOperationEvidenceMismatch {
        /// Stable operation label.
        operation: &'static str,
        /// Stable reason for the evidence rejection.
        reason: &'static str,
    },
    /// Pure temporal replay cannot advance a retained event-log offset.
    EventLogReplayUnsupported {
        /// The configuration replay started from.
        start: ContentHash,
        /// The requested target configuration.
        target: ContentHash,
        /// Event-log entries already retained at the replay start.
        events: u64,
    },
    /// A fat checkpoint did not match its thin replay derivation.
    ReplayOracleMismatch {
        /// The fat checkpoint under test.
        checkpoint: ContentHash,
        /// The materialized-state identity reconstructed by thin replay.
        expected: ContentHash,
        /// The supplied fat checkpoint's materialized-state identity.
        actual: ContentHash,
    },
    /// A sampled search materialization failed the replay oracle and needs bisection.
    SearchReplayOracleMismatch {
        /// Bisection request for the fat/thin reconstruction pair.
        bisection: Box<SearchReplayOracleBisectionRequest>,
        /// The fat checkpoint under test.
        checkpoint: ContentHash,
        /// The materialized-state identity reconstructed by thin replay.
        expected: ContentHash,
        /// The supplied fat checkpoint's materialized-state identity.
        actual: ContentHash,
    },
    /// A self-contained reproduction artifact did not replay to its recorded state.
    ReproductionArtifactReplayMismatch {
        /// The artifact whose replay failed.
        artifact: ContentHash,
        /// The reduced state recorded in the artifact.
        expected: ContentHash,
        /// The reduced state reached by replaying the embedded scenario/schedule.
        actual: ContentHash,
    },
    /// Active-search replay-oracle sampling was configured with an invalid rate.
    InvalidSearchReplayOracleSamplingConfig {
        /// Stable reason for the validation failure.
        reason: &'static str,
    },
    /// A schedule prefix or suffix could not be constructed.
    SchedulePrefix(
        /// The schedule prefix error.
        ScheduleError,
    ),
}

impl fmt::Display for EngineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CheckpointNotLoadable { kind, .. } => {
                write!(
                    f,
                    "checkpoint is not loadable because it is {}",
                    checkpoint_kind_label(*kind)
                )
            }
            Self::CheckpointConfigurationMismatch { .. } => {
                f.write_str("checkpoint configuration does not match requested configuration")
            }
            Self::CheckpointIdentityMismatch { .. } => {
                f.write_str("checkpoint id does not match requested configuration")
            }
            Self::CheckpointTopologyMismatch { reason, .. } => {
                write!(f, "checkpoint topology is invalid: {reason}")
            }
            Self::CheckpointMaterializedStateIncomplete { reason, .. } => {
                write!(f, "checkpoint materialized state is incomplete: {reason}")
            }
            Self::CheckpointNotRecorded { .. } => {
                f.write_str("checkpoint is not recorded in the temporal graph")
            }
            Self::MissingBakedGenesis { .. } => {
                f.write_str("missing baked genesis checkpoint for scenario")
            }
            Self::GenesisSnapshotMustBeBaked { .. } => {
                f.write_str("genesis snapshots must be registered as baked genesis checkpoints")
            }
            Self::DuplicateWorldNodeId { .. } => f.write_str("world contains a duplicate node id"),
            Self::WorldLinkSelfLoop { .. } => f.write_str("world link endpoints must be distinct"),
            Self::WorldLinkUnknownNode { .. } => {
                f.write_str("world link references an undeclared node")
            }
            Self::WorldLinkNonVmEndpoint { .. } => {
                f.write_str("world link endpoints must be declared VM nodes")
            }
            Self::DuplicateWorldLink { .. } => {
                f.write_str("world contains a duplicate canonical link")
            }
            Self::DuplicateWorldDeviceId { .. } => {
                f.write_str("world contains a duplicate device id")
            }
            Self::WorldIoNodeUnknownOwner { .. } => {
                f.write_str("world I/O node references an undeclared or non-VM owner node")
            }
            Self::WorldLinkLatencyBelowFloor { .. } => {
                f.write_str("world link latency is below the minimum floor")
            }
            Self::WorldLinkJitterBelowLatencyFloor { .. } => {
                f.write_str("world link jitter can drive latency below the minimum floor")
            }
            Self::LinkLossProbabilityOutOfRange { .. } => {
                f.write_str("world link loss probability is outside the legal range")
            }
            Self::WhiteBoxReadyPointWithoutOptIn { .. } => {
                f.write_str("agent-signal ready point requires white-box opt-in")
            }
            Self::ReadyPointNetworkIdleWindowZero { .. } => {
                f.write_str("network-idle ready point requires a nonzero idle window")
            }
            Self::ReadyPointNetworkIdleWithoutLinks { .. } => {
                f.write_str("network-idle ready point requires at least one world link")
            }
            Self::ReadyPointConsoleMarkerEmpty { .. } => {
                f.write_str("console-marker ready point requires a nonempty marker")
            }
            Self::WorldNodeSmpVcpuCountZero { .. } => {
                f.write_str("world node fixed vCPU count must be at least one")
            }
            Self::WorldNodeMemoryMibZero { .. } => {
                f.write_str("world node memory size must be at least one MiB")
            }
            Self::WorldNodeUnsupportedWorkload { value, .. } => {
                write!(f, "world node workload value {value} is unsupported")
            }
            Self::WorldNodeDuplicateWorkload { .. } => {
                f.write_str("world node selects more than one workload")
            }
            Self::WorldNodeInvalidWorkloadSeed { value, .. } => {
                write!(f, "world node workload seed value {value} is invalid")
            }
            Self::WorldNodeDuplicateWorkloadSeed { .. } => {
                f.write_str("world node selects more than one workload seed")
            }
            Self::WorkloadParameterInvalidValue {
                parameter, value, ..
            } => {
                write!(
                    f,
                    "workload parameter {parameter} value {value} is invalid"
                )
            }
            Self::WorldNodeDuplicateWorkloadParameter { parameter, .. } => {
                write!(
                    f,
                    "world node selects more than one value for workload parameter {parameter}"
                )
            }
            Self::WorldNodeInvalidWorkloadParameterValue {
                parameter, value, ..
            } => {
                write!(
                    f,
                    "world node workload parameter {parameter} value {value} is invalid"
                )
            }
            Self::WorkloadConfigTreeInvalidMount { mount } => {
                write!(f, "workload config tree mount path {mount} is invalid")
            }
            Self::WorldNodeUnsupportedWorkloadConfigTree { value, .. } => {
                write!(
                    f,
                    "world node workload config tree value {value} is unsupported"
                )
            }
            Self::WorldNodeDuplicateWorkloadConfigTree { .. } => {
                f.write_str("world node selects more than one workload config tree")
            }
            Self::WorldNodeWorkloadConfigTreeRootfsMissingRootImage { export, .. } => {
                write!(
                    f,
                    "world node rootfs workload config tree {} has no matching root image",
                    export.to_uri()
                )
            }
            Self::WorldNodeWorkloadConfigTreeRootfsMismatchedRootImage {
                export,
                root_image,
                ..
            } => {
                write!(
                    f,
                    "world node rootfs workload config tree {} does not match root image {}",
                    export.to_uri(),
                    root_image.to_uri()
                )
            }
            Self::WorldNodeUnsupportedWorkloadPattern { value, .. } => {
                write!(
                    f,
                    "world node workload pattern value {value} is unsupported"
                )
            }
            Self::WorldNodeDuplicateWorkloadPattern { .. } => {
                f.write_str("world node selects more than one workload pattern")
            }
            Self::WorldNodeUnsupportedWorkloadSpikeMode { value, .. } => {
                write!(
                    f,
                    "world node workload spike mode value {value} is unsupported"
                )
            }
            Self::WorldNodeDuplicateWorkloadSpikeMode { .. } => {
                f.write_str("world node selects more than one workload spike mode")
            }
            Self::WorldNodeWorkloadSpikePatternMissingMode { .. } => {
                f.write_str("world node selects a spike workload pattern without a spike mode")
            }
            Self::WorldNodeWorkloadSpikeModeWithoutSpikePattern { .. } => {
                f.write_str("world node selects a workload spike mode without a spike pattern")
            }
            Self::WorldNodeUnsupportedWorkloadTimeSource { value, .. } => {
                write!(
                    f,
                    "world node workload time source value {value} is unsupported"
                )
            }
            Self::WorldNodeDuplicateWorkloadTimeSource { .. } => {
                f.write_str("world node selects more than one workload time source")
            }
            Self::WorldNodeWorkloadTimeVaryingPatternMissingVirtualTimeSource { .. } => f.write_str(
                "world node selects a time-varying workload pattern without virtual-time source",
            ),
            Self::WorldNodeWorkloadTimeSourceWithoutTimeVaryingPattern { .. } => {
                f.write_str(
                    "world node selects a workload time source without a time-varying pattern",
                )
            }
            Self::PropertyDuplicateAssertionId { .. } => {
                f.write_str("properties bundle contains a duplicate assertion id")
            }
            Self::PropertyPredicateUnknownNode { .. } => {
                f.write_str("property predicate references an undeclared node")
            }
            Self::PropertyPredicateUnknownAssertion { .. } => {
                f.write_str("property predicate references an undeclared assertion")
            }
            Self::PropertyPredicateGuestMarkerRequiresWhiteBoxOptIn { .. } => {
                f.write_str("property predicate guest marker requires white-box opt-in")
            }
            Self::PropertyPredicateEmptyCompound { kind } => {
                write!(f, "property predicate compound {kind} has no children")
            }
            Self::PropertyPredicateTriggerOnly { kind } => {
                write!(f, "property predicate {kind} is trigger-only")
            }
            Self::PropertyPredicateInvalidRegex { reason, .. } => {
                write!(f, "property predicate regex is invalid: {reason}")
            }
            Self::ScenarioBuilderUnknownNodeTemplate { .. } => {
                f.write_str("scenario builder node template is unknown")
            }
            Self::ScenarioSerialization { reason } => {
                write!(f, "scenario serialized form is invalid: {reason}")
            }
            Self::ScenarioImageReferenceNotContentAddressed { field, .. } => {
                write!(
                    f,
                    "scenario serialized {field} reference is not content-addressed"
                )
            }
            Self::ScenarioSerializedIdMismatch {
                component,
                expected,
                actual,
            } => {
                write!(
                    f,
                    "scenario serialized {component} id {} does not match recomputed {}",
                    format_content_hash_ref(*expected),
                    format_content_hash_ref(*actual)
                )
            }
            Self::ReproductionScenarioMismatch { .. } => {
                f.write_str("reproduction scenario form does not match configuration")
            }
            Self::AppRandomDrawCapExceeded { cap, actual, .. } => {
                write!(
                    f,
                    "app-random draw count {actual} exceeds scenario cap {cap}"
                )
            }
            Self::DebugGdbEndpointInvalid { field, .. } => {
                write!(f, "debug gdb endpoint {field} is invalid")
            }
            Self::DebugAttachUnknownNode { .. } => {
                f.write_str("debug attach requested an unknown runtime node")
            }
            Self::DebugBreakpointRequiresAllowMutate { .. } => f.write_str(
                "canonical debug breakpoint requires guest-memory mutation; rerun with --allow-mutate to fork a non-canonical debug branch",
            ),
            Self::DebugNonCanonicalBranchMissingTriggerEvidence { .. } => f.write_str(
                "non-canonical debug branch trigger is missing matching first operator action evidence",
            ),
            Self::DebugTargetResolverFailureNotFound { .. } => {
                f.write_str("debug target resolver found no assertion violation for --at-failure")
            }
            Self::DebugGotoAttachMismatch { .. } => {
                f.write_str("debug goto current coordinate does not match attached configuration")
            }
            Self::DebugGotoScenarioMismatch { .. } => {
                f.write_str("debug goto target belongs to a different scenario")
            }
            Self::DebugGotoReplayOracleMismatch { .. } => f.write_str(
                "debug goto replay oracle mismatch localized by bisection",
            ),
            Self::DebugTimeTravelNoEarlierCoordinate { .. } => {
                f.write_str("debug reverse operation found no earlier coordinate")
            }
            Self::DebugTimeTravelMissingEventCoordinate { sequence } => {
                write!(
                    f,
                    "debug reverse operation has no temporal coordinate for event-log sequence {sequence}"
                )
            }
            Self::DebugTimeTravelCoordinateNotFound { .. } => {
                f.write_str("debug coordinate did not resolve to a temporal graph checkpoint")
            }
            Self::DebugTimeTravelUnknownNode { .. } => {
                f.write_str("debug time-travel node is absent from runtime material")
            }
            Self::DebugReverseContinueInvalidPrefix { reason, .. } => {
                write!(f, "debug reverse-continue condition prefix is invalid: {reason}")
            }
            Self::ScenarioFamilyInvalidSpace { reason } => {
                write!(f, "scenario family parameter space is invalid: {reason}")
            }
            Self::ScenarioFamilyParameterOutOfSpace { parameter } => {
                write!(
                    f,
                    "scenario family parameter {parameter} is outside the space"
                )
            }
            Self::RuntimeConfigurationMismatch { .. } => {
                f.write_str("runtime configuration does not match replay start configuration")
            }
            Self::ReplayTargetMismatch { .. } => {
                f.write_str("replayed suffix did not produce requested configuration")
            }
            Self::UnifiedOperationEvidenceMismatch { operation, reason } => {
                write!(
                    f,
                    "unified {operation} operation evidence is inconsistent: {reason}"
                )
            }
            Self::EventLogReplayUnsupported { events, .. } => {
                write!(
                    f,
                    "pure replay cannot advance retained event-log offset with {events} events"
                )
            }
            Self::ReplayOracleMismatch { .. } => {
                f.write_str("replay oracle mismatch between fat checkpoint and thin derivation")
            }
            Self::SearchReplayOracleMismatch { .. } => {
                f.write_str("sampled search checkpoint does not match thin replay derivation")
            }
            Self::ReproductionArtifactReplayMismatch { .. } => {
                f.write_str("reproduction artifact did not replay to its recorded state")
            }
            Self::InvalidSearchReplayOracleSamplingConfig { reason } => {
                write!(f, "invalid search replay-oracle sampling config: {reason}")
            }
            Self::SchedulePrefix(error) => write!(f, "schedule prefix failed: {error}"),
        }
    }
}

impl Error for EngineError {}
