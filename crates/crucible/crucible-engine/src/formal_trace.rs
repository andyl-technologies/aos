//! Pure formal-trace vocabulary, channel masks, capability negotiation, and
//! zero-perturbation observer sinks for external formal oracles.
//!
//! This module sits inside `crucible-engine` as an I/O-free observer boundary
//! matching [`crate::tracing_bridge`]: emitting formal trace events never
//! mutates simulation state, never consults host wall clocks or OS entropy, and
//! never feeds back into execution decisions.
//!
//! # Wire Format (`crucible.formal-oracle.v1`)
//!
//! [`FormalTraceEvent`] serializes as internally tagged JSON objects keyed by
//! `"kind"` in `snake_case`, suitable for newline-delimited JSON (`ndjson`)
//! streams consumed by external formal checkers:
//!
//! ```json
//! {"kind":"barrier_node_registered","world_id":"world/0","barrier_epoch":1,"node_id":"node-a","is_exact":true}
//! {"kind":"barrier_activation_started","world_id":"world/0","barrier_epoch":1,"time_ps":0,"node_order":["node-a"]}
//! {"kind":"barrier_node_activated","node_id":"node-a","time_ps":0}
//! {"kind":"barrier_activated","world_id":"world/0","barrier_epoch":1,"node_count":1}
//! ```

pub mod stream_tap;

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufWriter, Write};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::Path;
use std::str::FromStr;
use std::sync::{Arc, Mutex, PoisonError};

pub use crucible_campaign::{
    AbstractDedupMode, AdversarialSeed, ChannelRequirement, ChoiceCandidate, ForkInterest,
    FormalOracleLineagePin, OracleGuidance, ParseTraceNameError, SuggestedChoice, TraceChannel,
    TraceChannelMask,
};
use serde::{Deserialize, Serialize};
pub use stream_tap::{
    DEFAULT_STREAM_TAP_MAX_DETAIL_BYTES, DEFAULT_STREAM_TAP_MAX_FLOWS,
    DEFAULT_STREAM_TAP_MAX_OOO_SEGMENTS, DEFAULT_STREAM_TAP_MAX_REASSEMBLY_BYTES, FlowKey,
    LengthPrefixConfig, LengthPrefixEndianness, PassiveStreamTap, StreamTapCheckpoint,
    StreamTapConfig, StreamTapStats,
};

/// Stable legacy v1 schema identifier for JSON-encoded formal oracle traces.
pub const FORMAL_ORACLE_SCHEMA_VERSION: &str = "crucible.formal-oracle.v1";

/// Legacy v1 formal-oracle wire protocol identifier.
pub const FORMAL_ORACLE_PROTOCOL_V1: &str = "crucible.formal-oracle.v1";

/// Current v2 formal-oracle wire protocol identifier adding `checkpoint`,
/// `restore`, `drop_checkpoint`, and `score_choices`.
pub const FORMAL_ORACLE_PROTOCOL_V2: &str = "crucible.formal-oracle.v2";

/// Negotiated formal-oracle wire protocol version.
#[derive(
    Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum OracleProtocolVersion {
    /// Legacy `crucible.formal-oracle.v1` protocol (`hello`, `reset`, `step`,
    /// `step_batch`, `query`).
    V1,
    /// Current `crucible.formal-oracle.v2` protocol adding O(1) persistent
    /// checkpoints and pure action-conditioned choice scoring.
    #[default]
    V2,
}

impl OracleProtocolVersion {
    /// Returns the canonical wire protocol identifier string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::V1 => FORMAL_ORACLE_PROTOCOL_V1,
            Self::V2 => FORMAL_ORACLE_PROTOCOL_V2,
        }
    }

    /// Parses a wire protocol identifier string (`v1` or `v2`).
    #[must_use]
    pub fn parse_wire(raw: &str) -> Option<Self> {
        match raw {
            FORMAL_ORACLE_PROTOCOL_V1 => Some(Self::V1),
            FORMAL_ORACLE_PROTOCOL_V2 => Some(Self::V2),
            _ => None,
        }
    }
}

impl fmt::Display for OracleProtocolVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Default network frame payload prefix capture length for workload profiles.
pub const DEFAULT_NET_PAYLOAD_PREFIX_BYTES: u32 = 256;

/// Default disk I/O payload prefix capture length for workload profiles.
pub const DEFAULT_DISK_PAYLOAD_PREFIX_BYTES: u32 = 512;

/// Default payload prefix capture length for [`TraceProfile::FullDebug`].
pub const FULL_DEBUG_PAYLOAD_PREFIX_BYTES: u32 = 4096;

/// Default bounded payload-prefix byte cap for live [`FormalTraceEvent::DiskOpObserved`]
/// `payload_prefix_hex` fields (64 bytes = 128 lowercase hex characters).
pub const DEFAULT_DISK_OP_PAYLOAD_PREFIX_BYTES: usize = 64;

/// Default bounded payload-prefix byte cap for live [`FormalTraceEvent::NetFrameObserved`]
/// `payload_prefix_hex` fields (64 bytes = 128 lowercase hex characters).
pub const DEFAULT_NET_FRAME_PAYLOAD_PREFIX_BYTES: usize = 64;

/// Encodes up to `max_bytes` leading bytes of `bytes` as lowercase hexadecimal.
///
/// Returns an empty string when `bytes` is empty or `max_bytes == 0`.
#[must_use]
pub fn encode_bounded_hex_prefix(bytes: &[u8], max_bytes: usize) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let count = bytes.len().min(max_bytes);
    if count == 0 {
        return String::new();
    }
    let mut out = String::with_capacity(count * 2);
    for &byte in &bytes[..count] {
        out.push(char::from(HEX[usize::from(byte >> 4)]));
        out.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    out
}

const fn default_true() -> bool {
    true
}

/// Named preset selecting a standard [`TraceChannelMask`] and payload budget.
#[derive(
    Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum TraceProfile {
    /// Dynamically compute the minimal mask from attached oracles via
    /// [`TraceConfig::for_auto_oracles`].
    #[default]
    Auto,
    /// Disable all formal trace channels.
    Off,
    /// Enable world and control-plane lifecycle channels (`barrier`,
    /// `lifecycle`, `hot_fork_ckpt`, `ram_paging`, `storage_gc`, `campaign`).
    Lifecycle,
    /// Enable network workload observation channels (`lifecycle`, `net_frames`,
    /// `fault_signal`, `guest_markers`).
    WorkloadNet,
    /// Enable storage workload observation channels (`lifecycle`, `disk_io`,
    /// `fault_signal`, `guest_markers`).
    WorkloadStorage,
    /// Enable combined network and storage workload observation channels
    /// (`workload_net` plus `disk_io` and `triggers`).
    WorkloadFull,
    /// Enable all engine-verification channels (`lifecycle`, `shmem_rr`,
    /// `scheduler`, metadata-only `net_frames`/`disk_io`, `fault_signal`,
    /// `triggers`, `guest_markers`; excludes `search_graph`).
    EngineVerify,
    /// Enable every formal trace channel with generous payload prefixes.
    FullDebug,
}

impl TraceProfile {
    /// Every defined [`TraceProfile`] in declaration order.
    pub const ALL: [Self; 8] = [
        Self::Auto,
        Self::Off,
        Self::Lifecycle,
        Self::WorkloadNet,
        Self::WorkloadStorage,
        Self::WorkloadFull,
        Self::EngineVerify,
        Self::FullDebug,
    ];

    /// Parses a profile name in canonical `snake_case` or `kebab-case`.
    #[must_use]
    pub fn parse_name(name: &str) -> Option<Self> {
        match name {
            "auto" => Some(Self::Auto),
            "off" => Some(Self::Off),
            "lifecycle" => Some(Self::Lifecycle),
            "workload_net" | "workload-net" => Some(Self::WorkloadNet),
            "workload_storage" | "workload-storage" => Some(Self::WorkloadStorage),
            "workload_full" | "workload-full" => Some(Self::WorkloadFull),
            "engine_verify" | "engine-verify" => Some(Self::EngineVerify),
            "full_debug" | "full-debug" => Some(Self::FullDebug),
            _ => None,
        }
    }

    /// Returns the canonical `snake_case` name of this profile.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Off => "off",
            Self::Lifecycle => "lifecycle",
            Self::WorkloadNet => "workload_net",
            Self::WorkloadStorage => "workload_storage",
            Self::WorkloadFull => "workload_full",
            Self::EngineVerify => "engine_verify",
            Self::FullDebug => "full_debug",
        }
    }

    /// Returns the default [`TraceChannelMask`] for this profile.
    ///
    /// [`Self::Auto`] returns [`TraceChannelMask::EMPTY`] until resolved
    /// against concrete attached oracles with [`TraceConfig::for_auto_oracles`].
    #[must_use]
    pub const fn default_mask(self) -> TraceChannelMask {
        let lifecycle = TraceChannelMask::EMPTY
            .with(TraceChannel::BARRIER)
            .with(TraceChannel::LIFECYCLE)
            .with(TraceChannel::HOT_FORK_CKPT)
            .with(TraceChannel::RAM_PAGING)
            .with(TraceChannel::STORAGE_GC)
            .with(TraceChannel::CAMPAIGN);

        let workload_common = TraceChannelMask::EMPTY
            .with(TraceChannel::LIFECYCLE)
            .with(TraceChannel::FAULT_SIGNAL)
            .with(TraceChannel::GUEST_MARKERS);

        match self {
            Self::Auto | Self::Off => TraceChannelMask::EMPTY,
            Self::Lifecycle => lifecycle,
            Self::WorkloadNet => workload_common.with(TraceChannel::NET_FRAMES),
            Self::WorkloadStorage => workload_common.with(TraceChannel::DISK_IO),
            Self::WorkloadFull => workload_common
                .with(TraceChannel::NET_FRAMES)
                .with(TraceChannel::DISK_IO)
                .with(TraceChannel::TRIGGERS),
            Self::EngineVerify => lifecycle
                .with(TraceChannel::SHMEM_RR)
                .with(TraceChannel::SCHEDULER)
                .with(TraceChannel::NET_FRAMES)
                .with(TraceChannel::DISK_IO)
                .with(TraceChannel::FAULT_SIGNAL)
                .with(TraceChannel::TRIGGERS)
                .with(TraceChannel::GUEST_MARKERS),
            Self::FullDebug => TraceChannelMask::ALL,
        }
    }
}

impl fmt::Display for TraceProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for TraceProfile {
    type Err = ParseTraceNameError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse_name(s).ok_or_else(|| ParseTraceNameError {
            kind: "profile",
            input: s.to_owned(),
        })
    }
}

/// Wire encoding negotiated with an external formal oracle.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OracleEncoding {
    /// Newline-delimited JSON matching [`FORMAL_ORACLE_SCHEMA_VERSION`].
    #[default]
    Ndjson,
    /// Compact binary framing version 1 (`u32be len | json-utf8`).
    BinaryV1,
}

impl OracleEncoding {
    /// Parses a wire encoding name in canonical `snake_case` or `kebab-case`.
    #[must_use]
    pub fn parse_name(name: &str) -> Option<Self> {
        match name {
            "ndjson" => Some(Self::Ndjson),
            "binary_v1" | "binary-v1" | "length_prefixed" | "length-prefixed" => {
                Some(Self::BinaryV1)
            }
            _ => None,
        }
    }

    /// Returns the canonical `snake_case` wire name for this encoding.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ndjson => "ndjson",
            Self::BinaryV1 => "binary_v1",
        }
    }
}

impl fmt::Display for OracleEncoding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for OracleEncoding {
    type Err = ParseTraceNameError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse_name(s).ok_or_else(|| ParseTraceNameError {
            kind: "encoding",
            input: s.to_owned(),
        })
    }
}

/// Capability advertisement sent by a formal oracle at session handshake.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct OracleHelloCapabilities {
    /// Stable identifier for the oracle or checker instance.
    pub oracle_id: String,
    /// Content digest identifying the oracle binary or specification revision.
    pub oracle_digest: String,
    /// Preferred wire encoding for trace events.
    pub encoding: OracleEncoding,
    /// Channels that must be enabled for the oracle to check soundly.
    #[serde(default)]
    pub required_channels: Vec<ChannelRequirement>,
    /// Channels the oracle can opportunistically consume when enabled.
    #[serde(default)]
    pub optional_channels: Vec<ChannelRequirement>,
    /// Whether the oracle produces search-guidance scores for the host.
    #[serde(default)]
    pub supports_guidance: bool,
}

/// Fail-closed validation failure when a [`TraceConfig`] cannot satisfy an
/// oracle's declared [`OracleHelloCapabilities`].
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum FormalTraceCapabilityError {
    /// The oracle requires a channel that is disabled in the active config.
    #[error("oracle `{oracle_id}` requires disabled trace channel `{channel}`")]
    MissingRequiredChannel {
        /// Identifier of the oracle whose requirement failed.
        oracle_id: String,
        /// Missing required channel.
        channel: TraceChannel,
    },

    /// A payload-bearing channel is enabled, but its prefix cap is smaller than
    /// the oracle requires.
    #[error(
        "oracle `{oracle_id}` requires at least {required_bytes} payload bytes on `{channel}`, \
         but trace config only captures {configured_bytes} bytes"
    )]
    InsufficientPayloadPrefix {
        /// Identifier of the oracle whose requirement failed.
        oracle_id: String,
        /// Payload-bearing channel with an insufficient prefix cap.
        channel: TraceChannel,
        /// Minimum payload bytes demanded by the oracle.
        required_bytes: u32,
        /// Payload bytes configured by the host.
        configured_bytes: u32,
    },

    /// The oracle requested non-zero payload bytes on a channel that does not
    /// carry variable-length payload prefixes.
    #[error(
        "oracle `{oracle_id}` requested {required_bytes} payload bytes on non-payload channel `{channel}`"
    )]
    UnsupportedPayloadRequirement {
        /// Identifier of the oracle whose requirement failed.
        oracle_id: String,
        /// Non-payload channel for which payload bytes were requested.
        channel: TraceChannel,
        /// Non-zero payload bytes requested by the oracle.
        required_bytes: u32,
    },
}

/// Active formal-trace channel mask and payload-prefix capture configuration.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct TraceConfig {
    /// Enabled formal trace channels.
    pub mask: TraceChannelMask,
    /// Maximum leading payload bytes captured for [`TraceChannel::NET_FRAMES`].
    pub net_payload_prefix_bytes: u32,
    /// Maximum leading payload bytes captured for [`TraceChannel::DISK_IO`].
    pub disk_payload_prefix_bytes: u32,
}

impl TraceConfig {
    /// Constructs a [`TraceConfig`] initialized from a named [`TraceProfile`].
    #[must_use]
    pub const fn from_profile(profile: TraceProfile) -> Self {
        let mask = profile.default_mask();
        let (net_payload_prefix_bytes, disk_payload_prefix_bytes) = match profile {
            TraceProfile::Auto
            | TraceProfile::Off
            | TraceProfile::Lifecycle
            | TraceProfile::EngineVerify => (0, 0),
            TraceProfile::WorkloadNet => (DEFAULT_NET_PAYLOAD_PREFIX_BYTES, 0),
            TraceProfile::WorkloadStorage => (0, DEFAULT_DISK_PAYLOAD_PREFIX_BYTES),
            TraceProfile::WorkloadFull => (
                DEFAULT_NET_PAYLOAD_PREFIX_BYTES,
                DEFAULT_DISK_PAYLOAD_PREFIX_BYTES,
            ),
            TraceProfile::FullDebug => (
                FULL_DEBUG_PAYLOAD_PREFIX_BYTES,
                FULL_DEBUG_PAYLOAD_PREFIX_BYTES,
            ),
        };
        Self {
            mask,
            net_payload_prefix_bytes,
            disk_payload_prefix_bytes,
        }
    }

    /// Computes the minimal [`TraceConfig`] required to satisfy every oracle in
    /// `oracles` under [`TraceProfile::Auto`].
    ///
    /// Only `required_channels` are enabled; `optional_channels` are ignored so
    /// auto mode incurs zero unnecessary capture overhead. For payload-bearing
    /// channels, the maximum `min_payload_bytes` across all oracles is chosen.
    #[must_use]
    pub fn for_auto_oracles(oracles: &[OracleHelloCapabilities]) -> Self {
        let mut config = Self::from_profile(TraceProfile::Off);
        for oracle in oracles {
            for req in &oracle.required_channels {
                config.mask.insert(req.channel);
                match req.channel {
                    TraceChannel::NetFrames => {
                        config.net_payload_prefix_bytes =
                            config.net_payload_prefix_bytes.max(req.min_payload_bytes);
                    }
                    TraceChannel::DiskIo => {
                        config.disk_payload_prefix_bytes =
                            config.disk_payload_prefix_bytes.max(req.min_payload_bytes);
                    }
                    _ => {}
                }
            }
        }
        config
    }

    /// Enables `channel` and optionally sets its payload prefix cap in bytes.
    ///
    /// Passing `Some(bytes)` updates `net_payload_prefix_bytes` for
    /// [`TraceChannel::NET_FRAMES`] or `disk_payload_prefix_bytes` for
    /// [`TraceChannel::DISK_IO`]; it has no effect on non-payload channels.
    pub fn enable(&mut self, channel: TraceChannel, payload_cap: Option<u32>) -> &mut Self {
        self.mask.insert(channel);
        if let Some(bytes) = payload_cap {
            match channel {
                TraceChannel::NetFrames => self.net_payload_prefix_bytes = bytes,
                TraceChannel::DiskIo => self.disk_payload_prefix_bytes = bytes,
                _ => {}
            }
        }
        self
    }

    /// Disables `channel` and clears its payload prefix cap when applicable.
    pub fn disable(&mut self, channel: TraceChannel) -> &mut Self {
        self.mask.remove(channel);
        match channel {
            TraceChannel::NetFrames => self.net_payload_prefix_bytes = 0,
            TraceChannel::DiskIo => self.disk_payload_prefix_bytes = 0,
            _ => {}
        }
        self
    }

    /// Reports whether `channel` is enabled in this configuration.
    #[must_use]
    pub const fn is_enabled(&self, channel: TraceChannel) -> bool {
        self.mask.contains(channel)
    }

    /// Returns the configured payload prefix cap in bytes for `channel`.
    #[must_use]
    pub const fn payload_prefix_bytes(&self, channel: TraceChannel) -> u32 {
        match channel {
            TraceChannel::NetFrames => self.net_payload_prefix_bytes,
            TraceChannel::DiskIo => self.disk_payload_prefix_bytes,
            _ => 0,
        }
    }

    /// Validates that this configuration satisfies every required channel and
    /// payload-prefix minimum declared in `caps`, failing closed on any gap.
    ///
    /// # Errors
    ///
    /// Returns:
    /// - [`FormalTraceCapabilityError::MissingRequiredChannel`] if a required
    ///   channel is disabled.
    /// - [`FormalTraceCapabilityError::InsufficientPayloadPrefix`] if a
    ///   required payload-bearing channel captures fewer bytes than required.
    /// - [`FormalTraceCapabilityError::UnsupportedPayloadRequirement`] if the
    ///   oracle demands non-zero payload bytes on a non-payload channel.
    pub fn validate_against_oracle(
        &self,
        caps: &OracleHelloCapabilities,
    ) -> Result<(), FormalTraceCapabilityError> {
        for req in &caps.required_channels {
            if !self.is_enabled(req.channel) {
                return Err(FormalTraceCapabilityError::MissingRequiredChannel {
                    oracle_id: caps.oracle_id.clone(),
                    channel: req.channel,
                });
            }

            if req.min_payload_bytes > 0 {
                if !req.channel.is_payload_bearing() {
                    return Err(FormalTraceCapabilityError::UnsupportedPayloadRequirement {
                        oracle_id: caps.oracle_id.clone(),
                        channel: req.channel,
                        required_bytes: req.min_payload_bytes,
                    });
                }

                let configured_bytes = self.payload_prefix_bytes(req.channel);
                if configured_bytes < req.min_payload_bytes {
                    return Err(FormalTraceCapabilityError::InsufficientPayloadPrefix {
                        oracle_id: caps.oracle_id.clone(),
                        channel: req.channel,
                        required_bytes: req.min_payload_bytes,
                        configured_bytes,
                    });
                }
            }
        }
        Ok(())
    }
}

/// Pure data event emitted to a [`FormalEventSink`].
///
/// Serializes as internally tagged JSON (`"kind"` in `snake_case`) matching
/// [`FORMAL_ORACLE_SCHEMA_VERSION`]. Marked `#[non_exhaustive]` so subsequent
/// milestones can add scheduler, shared-memory, fault-signal, trigger, and
/// workload events without breaking downstream match arms.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
#[non_exhaustive]
pub enum FormalTraceEvent {
    /// One simulation node was registered with a pending activation barrier.
    BarrierNodeRegistered {
        /// World identifier bound to the barrier.
        world_id: String,
        /// Barrier epoch number.
        barrier_epoch: u64,
        /// Logical identifier of the registered node.
        node_id: String,
        /// `true` when the node uses exact virtual-time timing; `false` when quantized.
        is_exact: bool,
    },

    /// Whole-world activation began across registered nodes in ascending order.
    BarrierActivationStarted {
        /// World identifier bound to the barrier.
        world_id: String,
        /// Barrier epoch number.
        barrier_epoch: u64,
        /// Requested initial virtual time in picoseconds.
        time_ps: u64,
        /// Deterministic ascending `NodeId` activation order.
        node_order: Vec<String>,
    },

    /// One node crossed activation cleanly and reported its starting time.
    BarrierNodeActivated {
        /// Logical identifier of the activated node.
        node_id: String,
        /// Starting virtual time reported by the node in picoseconds.
        time_ps: u64,
    },

    /// One node refused activation, triggering fail-closed rollback.
    BarrierNodeActivationFailed {
        /// Logical identifier of the node whose activation failed.
        node_id: String,
        /// Human-readable error message describing the refusal.
        reason: String,
    },

    /// Fail-closed rollback completed after an activation failure.
    BarrierRollbackCompleted {
        /// Previously activated nodes shut down in reverse activation order.
        rolled_back_nodes: Vec<String>,
        /// Number of teardown errors encountered while rolling back.
        error_count: usize,
    },

    /// Every registered node activated and the barrier entered `Active`.
    BarrierActivated {
        /// World identifier bound to the barrier.
        world_id: String,
        /// Barrier epoch number.
        barrier_epoch: u64,
        /// Total number of nodes activated in this barrier.
        node_count: usize,
    },

    /// One node in an active barrier stepped toward a virtual-time ceiling.
    BarrierNodeStepped {
        /// Logical identifier of the stepped node.
        node_id: String,
        /// Target virtual-time ceiling requested in picoseconds.
        ceiling_ps: u64,
        /// Actual virtual time reached by the node in picoseconds.
        reached_ps: u64,
    },

    /// One node in an active barrier paused at a coherent boundary.
    BarrierNodePaused {
        /// Logical identifier of the paused node.
        node_id: String,
    },

    /// One node in an active barrier captured a content-addressed checkpoint.
    BarrierNodeCheckpointCaptured {
        /// Logical identifier of the checkpointed node.
        node_id: String,
    },

    /// One node in an active barrier restored a previously captured checkpoint.
    BarrierNodeCheckpointRestored {
        /// Logical identifier of the restored node.
        node_id: String,
    },

    /// Whole-world barrier teardown completed in reverse ascending `NodeId` order.
    BarrierShutDown {
        /// Nodes shut down in reverse deterministic `NodeId` order.
        shutdown_order: Vec<String>,
        /// `true` if at least one node reported a teardown error.
        had_error: bool,
    },

    /// Snapshot of one node's shared-memory advance-ceiling slot state.
    ShmemSlotSnapshot {
        /// Logical identifier of the node owning the slot.
        node_id: String,
        /// Published virtual-time advance ceiling in ticks.
        ceiling_ticks: u64,
        /// Virtual time reached by the node in ticks.
        reached_ticks: u64,
        /// Current shared-memory wake signal sequence.
        wake_signal: u32,
        /// Current host-publication signal sequence.
        host_publication_signal: u32,
        /// Canonical wire label for the slot status word.
        status: String,
    },

    /// One QEMU record/replay control-boundary state transition.
    RrBoundaryTransition {
        /// Logical identifier of the QEMU node emitting the boundary transition.
        node_id: String,
        /// Prior RR control-boundary state name.
        from_state: String,
        /// Resulting RR control-boundary state name.
        to_state: String,
        /// Transition reason or protocol phase label.
        reason: String,
        /// Virtual time coordinate associated with the transition in ticks.
        virtual_time_ticks: u64,
    },

    /// One host-to-QEMU control-channel lifecycle state transition.
    ControlLifecycleTransition {
        /// Logical identifier of the supervised node.
        node_id: String,
        /// Prior control-plane lifecycle state name.
        from_state: String,
        /// Resulting control-plane lifecycle state name.
        to_state: String,
        /// Control frame kind driving the transition.
        frame_kind: String,
    },

    /// Authoritative scheduler PICK selected a quantum advance window.
    SchedulerPick {
        /// Zero-based scheduler quantum index being picked.
        quantum_index: u64,
        /// Conservative shared frontier floor before advancing in ticks.
        floor_ticks: u64,
        /// Target advance horizon selected for this quantum in ticks.
        horizon_ticks: u64,
        /// Number of scheduler nodes selected for execution in this quantum.
        node_count: usize,
    },

    /// Authoritative scheduler commit finalized one quantum boundary.
    SchedulerCommit {
        /// Zero-based scheduler quantum index that committed.
        quantum_index: u64,
        /// Committed shared virtual-time frontier after the quantum in ticks.
        committed_ticks: u64,
        /// Number of node workers committed by this boundary.
        worker_count: usize,
        /// Number of resolved events and log entries emitted at this boundary.
        event_count: usize,
    },

    /// Scheduler replanned an active physical admission window at an input boundary.
    SchedulerAdmissionReplan {
        /// Zero-based scheduler quantum index at which replanning occurred.
        quantum_index: u64,
        /// Publication epoch or sequence associated with the replanned admission.
        epoch: u64,
        /// Canonical reason for replanning the physical admission window.
        reason: String,
    },

    /// Scheduler retained or poisoned a held host stop awaiting settlement.
    SchedulerHeldStop {
        /// Logical identifier of the node associated with the held stop.
        node_id: String,
        /// Canonical reason describing the held stop or poison transition.
        reason: String,
        /// `true` when the held host continuation is poisoned fail-closed.
        poisoned: bool,
    },

    /// Unified Run Journal sealed a content-addressed segment.
    SchedulerRunJournalSealed {
        /// Zero-based index of the newly sealed journal segment.
        segment_index: u64,
        /// Encoded byte length of the sealed segment.
        byte_len: u64,
        /// Canonical reason triggering the seal (`"size_threshold"` or `"modeled_stop"`).
        stop_reason: String,
    },

    /// One workload network frame was emitted, delivered, or dropped on a link.
    NetFrameObserved {
        /// Virtual time at which the frame transition occurred in ticks.
        virtual_time_ticks: u64,
        /// Logical source node identifier.
        src_node: String,
        /// Logical destination node identifier.
        dst_node: String,
        /// Logical link or segment identifier.
        link_id: String,
        /// Application or QoS traffic priority class (`0` = highest).
        priority: u32,
        /// Sequence number assigned to the observed frame.
        seq: u64,
        /// Total wire length of the frame in bytes.
        bytes: u32,
        /// Canonical action label (`"tx"`, `"rx"`, `"drop"`, `"enqueue"`, etc.).
        action: String,
        /// Hex-encoded leading payload prefix bounded by `net_payload_prefix_bytes`.
        #[serde(default)]
        payload_prefix_hex: String,
    },

    /// One workload network link changed operational state or impairment parameters.
    LinkStateChanged {
        /// Virtual time at which the link state transition took effect in ticks.
        virtual_time_ticks: u64,
        /// Logical link or segment identifier.
        link_id: String,
        /// Whether the link is operationally up.
        up: bool,
        /// Effective link bandwidth in bits per second.
        bandwidth_bps: u64,
        /// Effective round-trip propagation delay in microseconds.
        rtt_us: u64,
        /// Effective packet loss rate in parts per million (`0..=1_000_000`).
        loss_ppm: u32,
        /// Active beam, corridor, or spatial topology slice identifier.
        #[serde(default)]
        beam_id: String,
    },

    /// One workload block or storage I/O operation was observed on a node.
    DiskOpObserved {
        /// Virtual time at which the disk operation occurred in ticks.
        virtual_time_ticks: u64,
        /// Logical node identifier owning the block device.
        node_id: String,
        /// Canonical operation kind (`"read"`, `"write"`, `"flush"`, `"discard"`, `"power_loss"`, etc.).
        op_kind: String,
        /// Logical block address targeted by the operation.
        lba: u64,
        /// Byte length of the operation.
        len_bytes: u32,
        /// Authoritative persisted durability epoch (`actual_durable_frontier()`).
        epoch: u64,
        /// `true` when the storage operation completed with an OK status; `false` on error.
        #[serde(default = "default_true")]
        status_ok: bool,
        /// Wire-level completion status code (`0` = OK, non-zero on error/reset).
        #[serde(default)]
        status_code: u32,
        /// Signed POSIX errno (`0` on success, e.g. `5` for `EIO`).
        #[serde(default)]
        errno: i32,
        /// Authoritative persisted durability frontier (`actual_durable_frontier()`),
        /// never the transport/controller generation (`transport_epoch()`).
        #[serde(default)]
        durable_frontier_epoch: u64,
        /// `true` when a write bypassed volatile buffering via FUA or durable completion.
        #[serde(default)]
        fua: bool,
        /// Bounded lowercase hex prefix of the transferred payload.
        #[serde(default)]
        payload_prefix_hex: String,
    },

    /// One workload node transitioned between lifecycle phases.
    NodeLifecycleObserved {
        /// Virtual time at which the lifecycle transition occurred in ticks.
        virtual_time_ticks: u64,
        /// Logical node identifier.
        node_id: String,
        /// Canonical lifecycle phase label (`"booting"`, `"ready"`, `"crashed"`, `"restarted"`, etc.).
        phase: String,
    },

    /// One scheduled or spatial fault signal became active or cleared.
    AppliedFaultObserved {
        /// Virtual time at which the fault transition took effect in ticks.
        virtual_time_ticks: u64,
        /// Stable identifier of the fault binding or rule.
        fault_id: String,
        /// Target object identifier (node, link, queue, or disk).
        target: String,
        /// Canonical fault mechanism label; serialized as `"fault_kind"` on the
        /// wire so it does not collide with the `"kind"` envelope tag.
        #[serde(rename = "fault_kind")]
        kind: String,
        /// `true` when the fault effect is active; `false` when cleared.
        active: bool,
    },

    /// One guest-emitted semantic or assertion marker was observed.
    GuestMarkerObserved {
        /// Virtual time at which the guest marker was emitted in ticks.
        virtual_time_ticks: u64,
        /// Logical node identifier whose guest emitted the marker.
        node_id: String,
        /// Symbolic marker tag name.
        tag: String,
        /// Numeric payload associated with the marker.
        value: u64,
    },

    /// One paused-boundary host RAM paging pass (eviction or restore) completed.
    RamPagingPass {
        /// Logical identifier of the VM node undergoing paging.
        node_id: String,
        /// `true` when the VM was at a paused checkpoint boundary during the pass.
        paused: bool,
        /// `true` when resident pages were durably persisted to backing storage before eviction.
        backing_written: bool,
        /// Number of 4 KiB pages evicted during the pass.
        evicted_pages: u64,
        /// Number of 4 KiB pages remaining resident after the pass.
        resident_pages: u64,
    },

    /// Shared host `MemoryBudget` permit usage changed for one VM node.
    MemoryBudgetDelta {
        /// Logical identifier of the VM node whose permit changed.
        node_id: String,
        /// Total reserved host RAM permits after the update.
        used_permits: u64,
        /// Configured host RAM permit ceiling of the shared budget.
        max_permits: u64,
    },

    /// One transactional hot-fork adoption phase transition or unwind completed.
    HotForkPhaseTransition {
        /// Logical identifier of the forked world.
        world_id: String,
        /// Canonical hot-fork phase name.
        phase: String,
        /// `true` when the phase succeeded; `false` when it triggered rollback.
        succeeded: bool,
        /// Number of prior phases unwound in reverse order during rollback.
        unwound_phases: u32,
    },

    /// One node checkpoint epoch transition was checked against VM lifecycle state.
    CheckpointEpochTransition {
        /// Logical identifier of the checkpointed node.
        node_id: String,
        /// Monotonic checkpoint epoch number.
        epoch: u64,
        /// Canonical VM lifecycle state name at the transition boundary.
        vm_state: String,
        /// `true` when epoch monotonicity and VM lifecycle state invariants held.
        valid: bool,
    },

    /// One CNP/1 control-plane envelope was authorized and dispatched on a session.
    CnpEnvelopeDispatched {
        /// Stable identifier of the CNP/1 transport session.
        session_id: String,
        /// Canonical CNP/1 request method name (e.g. `"handshake"`, `"step"`, `"shutdown"`).
        method: String,
        /// `true` when `SO_PEERCRED` peer authorization succeeded for the session.
        peer_authorized: bool,
        /// `true` when the envelope succeeded without returning a CNP/1 `ErrorFrame`.
        accepted: bool,
    },

    /// Effective scheduler network topology advanced to a new monotonic epoch.
    TopologyEpochChanged {
        /// Monotonic topology epoch installed at the scheduler boundary.
        epoch: u64,
        /// Total number of effective directed lookahead links in the new topology.
        link_count: usize,
        /// Number of distinct active directed routes between distinct nodes.
        active_routes: usize,
    },

    /// One fault-signal binding batch crossed a two-phase commit boundary.
    #[serde(rename = "fault_binding_2pc_transition")]
    FaultBinding2pcTransition {
        /// Stable identifier of the fault binding participating in the transaction.
        binding_id: String,
        /// Canonical 2PC phase label (`"prepare"`, `"commit"`, `"rollback"`, or `"poison"`).
        phase: String,
        /// Number of resolved adapter effects in this binding's batch slice.
        effect_count: usize,
        /// `true` when the binding runtime is terminally poisoned after this transition.
        poisoned: bool,
    },

    /// One mirrored fault action sink synchronized or rolled back an adapter batch.
    FaultMirrorActionSynced {
        /// Stable identifier of the mirrored fault action sink.
        sink_id: String,
        /// Monotonic mirrored action batch sequence number for this sink.
        action_seq: u64,
        /// `true` when canonical adapter state and live backend committed in lockstep.
        mirrored: bool,
    },

    /// One trigger or host assertion transitioned between deterministic lifecycle states.
    TriggerAssertionTransition {
        /// Stable identifier of the assertion or trigger event.
        assertion_id: String,
        /// Canonical quantifier or trigger policy label (`"always"`, `"eventually"`, `"trigger_once"`, etc.).
        quantifier: String,
        /// Prior lifecycle state label before this evaluation step.
        from_state: String,
        /// Resulting lifecycle state label after this evaluation step.
        to_state: String,
        /// Deterministic virtual-time evaluation boundary in ticks.
        evaluation_boundary: u64,
    },

    /// One deadline-bounded `Eventually` obligation was armed, satisfied, or expired.
    EventuallyObligationTransition {
        /// Deterministic identifier for the armed obligation (`"<assertion_id>@<triggered_ticks>"`).
        obligation_id: String,
        /// Canonical obligation action label (`"armed"`, `"satisfied"`, or `"expired"`).
        action: String,
        /// Absolute virtual-time deadline in ticks for discharging the obligation.
        deadline_ticks: u64,
        /// Current virtual-time evaluation boundary in ticks.
        current_ticks: u64,
    },

    /// One temporal search graph frontier node was admitted, expanded, or pruned.
    SearchGraphFrontierEvent {
        /// Deterministic 64-bit node identifier derived from the configuration content hash.
        node_id: u64,
        /// Deterministic 64-bit parent node identifier, or `None` for the search root.
        parent_id: Option<u64>,
        /// Canonical reduction mechanism label (`"none"`, `"partial_order"`, or `"symmetry"`).
        reduction_kind: String,
        /// `true` when the candidate was pruned/covered rather than expanded.
        pruned: bool,
    },

    /// One packed-store or B-tree compaction phase transition completed.
    StoreCompactionTransition {
        /// Stable identifier of the content store or packed backend instance.
        store_id: String,
        /// Canonical compaction phase label (`"staging"`, `"pages_synced"`, `"swapped"`, `"crash"`).
        phase: String,
        /// Monotonic store index or compaction epoch number.
        epoch: u64,
        /// `true` when crash-safety invariants (durable publish before cleanup) held.
        crash_safe: bool,
    },

    /// One generation-bound campaign garbage-collection tier transition completed.
    CampaignGcTierTransition {
        /// Stable identifier of the campaign or GC plan namespace.
        campaign_id: String,
        /// GC tier ordinal (`0` = journal/logical plan, `1..=7` = ascending lock/sweep tiers).
        tier: u8,
        /// Canonical GC phase label (`"planned"`, `"lock_tier"`, `"applying"`, `"complete"`, `"cancelled"`).
        phase: String,
        /// Cumulative number of objects swept at this transition boundary.
        swept_objects: u64,
    },

    /// One operational attempt-state compare-and-swap was evaluated by the assignment ledger.
    AuthorityAttemptCas {
        /// Stable identifier of the campaign lineage or run owning the attempt.
        run_id: String,
        /// Stable identifier of the scoped attempt execution.
        attempt_id: String,
        /// Canonical expected prior state label (`"absent"`, `"running"`, `"paused_raw"`, etc.).
        expected_state: String,
        /// Canonical target state label (`"running"`, `"paused_promoted"`, `"completed"`, etc.).
        next_state: String,
        /// `true` when the compare-and-swap advanced state; `false` on conflict or rejection.
        accepted: bool,
    },

    /// One control-plane session lifecycle state transition was observed.
    SessionLifecycleTransition {
        /// Stable identifier of the control session.
        session_id: String,
        /// Prior session lifecycle state label (`"loaded"`, `"running"`, `"paused"`, `"stopped"`).
        from_state: String,
        /// Resulting session lifecycle state label after applying the transition.
        to_state: String,
        /// `true` when the session was constrained to read-only inspection at this boundary.
        read_only: bool,
    },

    /// One GPL-side debug-gateway backend replacement phase transition occurred.
    DebugGatewaySwap {
        /// Stable identifier of the debug gateway instance.
        gateway_id: String,
        /// Canonical swap phase label (`"prepare"`, `"verify"`, `"commit"`, `"abort"`, `"release_old"`).
        phase: String,
        /// Monotonic backend replacement generation number.
        generation: u64,
        /// `true` when the replacement boundary preserved atomic GDB transport continuity.
        atomic: bool,
    },

    /// One immutable campaign fact was durably committed with updated budget accounting.
    CampaignFactCommitted {
        /// Stable identifier of the campaign lineage or name.
        campaign_id: String,
        /// Canonical fact kind label (`"control_requested"`, `"attempt_admitted"`, etc.).
        fact_kind: String,
        /// Monotonic fact or snapshot sequence number for this campaign.
        sequence: u64,
        /// Cumulative budget units spent after committing this fact.
        budget_spent: u64,
        /// Configured budget ceiling in the same units.
        budget_limit: u64,
    },

    /// One QEMU fault-engine command crossed a preparation, application, or acknowledgement state boundary.
    FaultEngineCommandTransition {
        /// Logical identifier of the target QEMU node.
        node: String,
        /// Monotonic per-node fault command sequence number.
        sequence: u64,
        /// Numeric `FaultCommandKind` tag carried by the command header.
        command_kind: u16,
        /// Numeric `FaultBoundaryPhase` tag carried by the command header.
        phase: u16,
        /// `true` for non-mutating `PREPARE_ONLY` commands; `false` for mutating `APPLY` commands.
        prepare_only: bool,
        /// Prior command lifecycle state label before this transition.
        from_state: String,
        /// Resulting command lifecycle state label after this transition.
        to_state: String,
        /// Canonical `FaultResultStatus` label once QEMU acknowledges the command, if any.
        status: Option<String>,
        /// Target retired-instruction boundary coordinate stamped on the command.
        target_icount: u64,
        /// Authorization ceiling retired-instruction coordinate stamped on the command.
        ceiling_icount: u64,
    },

    /// One QEMU fault-engine boundary batch committed or rolled back in canonical sequence order.
    FaultEngineBoundaryBatch {
        /// Logical identifier of the target QEMU node.
        node: String,
        /// Exact retired-instruction boundary coordinate for the dispatched batch.
        boundary_icount: u64,
        /// Number of commands included in this boundary batch.
        command_count: usize,
        /// Strictly ascending canonical QEMU command sequences in the batch.
        canonical_sequences: Vec<u64>,
        /// `true` when the boundary batch committed cleanly; `false` when rolled back or aborted.
        committed: bool,
    },

    /// One QEMU fault-engine VMState snapshot or restore boundary was observed.
    #[serde(rename = "fault_engine_vmstate_event")]
    FaultEngineVmStateEvent {
        /// Logical identifier of the target QEMU node.
        node: String,
        /// Canonical VMState operation label (`"save"`, `"prepare"`, `"commit"`, `"restore"`, etc.).
        op: String,
        /// Number of fault commands currently in the `applying` state at this boundary.
        active_applying_count: usize,
        /// Number of installed persistent fault rules captured or restored by VMState.
        rule_count: usize,
    },

    /// One multi-vCPU deterministic RR execution, preemption mailbox, IPI, or service-cap transition occurred.
    RrMachineTransition {
        /// Logical identifier of the target QEMU node.
        node: String,
        /// Canonical RR machine operation label (e.g. `"retire"`, `"switch_vcpu"`, `"publish_preemption"`, `"ack_preemption"`, `"deliver_ipi"`).
        op: String,
        /// Active vCPU index owning the deterministic RR execution cursor.
        current_vcpu: u32,
        /// Retired instructions within the current RR switch quantum (`0..switch_quantum`).
        cursor_position: u64,
        /// Configured deterministic RR switch quantum in retired instructions.
        switch_quantum: u64,
        /// Cumulative raw retired instruction count across all vCPUs on this node.
        raw_retired: u64,
        /// Cumulative idle-advance bias ticks added while all vCPUs were halted.
        idle_bias: u64,
        /// Optional monotonic preemption mailbox or IPI sequence number associated with the transition.
        sequence: Option<u64>,
    },

    /// One guest virtual clock transform or clock source-state transition was observed.
    ClockModelTransition {
        /// Logical identifier of the target QEMU node.
        node: String,
        /// Stable identifier of the guest clock source (e.g. `"x86-tsc-vcpu-0"`).
        source: String,
        /// Canonical clock model operation label (e.g. `"read"`, `"transform"`, `"source_state"`, `"timer_rearm"`).
        op: String,
        /// Unmodified base virtual-clock ticks at the observation boundary.
        base_ticks: u64,
        /// Effective guest-observed clock reading in nanoseconds after active transforms.
        observed_nanos: u64,
        /// Active clock monotonicity policy label (`"allow_backward"`, `"clamp_monotonic"`, `"fault_on_backward"`).
        monotonicity: String,
        /// Active clock source health state label (`"healthy"`, `"degraded"`, `"failed_stop"`, `"failed_read_error"`, `"fallback"`).
        source_state: String,
    },

    /// One fault-interacting CPU or memory slice transition was observed (`memory`, `register`, `interrupt`, or `instruction`).
    CpuFaultSliceTransition {
        /// Logical identifier of the target QEMU node.
        node: String,
        /// Target CPU/memory fault slice (`"memory"`, `"register"`, `"interrupt"`, or `"instruction"`).
        slice: String,
        /// Canonical operation label within `slice`.
        op: String,
        /// Target vCPU index associated with the transition.
        vcpu: u32,
        /// Monotonic retired-instruction coordinate at the transition boundary.
        icount: u64,
        /// Structured JSON object payload or detail string describing the slice parameters.
        detail: String,
    },

    /// One co-simulated accelerator transport or fault-adapter transition was observed.
    AcceleratorTransition {
        /// Logical identifier of the target QEMU node.
        node: String,
        /// Stable identifier of the target accelerator device (e.g. `"accelerator-0"`).
        device: String,
        /// Canonical accelerator operation label (e.g. `"submit"`, `"complete"`, `"cancel"`, `"lifecycle"`, `"memory_event"`, `"service"`).
        op: String,
        /// Monotonic accelerator transport or fault command sequence number.
        sequence: u64,
        /// Class-specific accelerator job kind tag (`0` when not bound to a specific job).
        job_kind: u16,
        /// Accelerator completion or fault status code (`0` = OK).
        status: u16,
        /// Structured JSON object payload or detail string describing the accelerator transition.
        detail: String,
    },

    /// One storage fault opportunity phase was evaluated by the production block coordinator.
    StorageOpportunityEvaluated {
        /// Exact virtual-time coordinate of the evaluated storage opportunity in ticks.
        virtual_ticks: u64,
        /// Raw guest retired-instruction snapshot observed before clamping.
        guest_icount_snapshot: u64,
        /// In-band submission icount stamped on the block request frame.
        request_icount: u64,
        /// Effective settlement icount used by the coordinator (`>= request_icount`).
        effective_icount: u64,
        /// Monotonic same-coordinate evaluation sequence assigned by the fault cursor.
        same_coordinate_sequence: u64,
        /// Adapter-owned monotonic block request sequence number.
        request_sequence: u64,
        /// Canonical storage fault phase label (`"admit"`, `"queue"`, `"resolve"`, `"persist"`, `"deliver"`).
        phase: String,
        /// Lowercase hex content-hash identifier of the evaluated [`FaultOpportunity`](crate::model::FaultOpportunity).
        opportunity_id: String,
    },

    /// One structured guest syscall invocation and return summary (`guest_syscalls`).
    GuestSyscallObserved {
        /// Simulation virtual time coordinate in ticks.
        virtual_time_ticks: u64,
        /// Logical node identifier where the syscall executed.
        node_id: String,
        /// Guest process identifier (PID).
        #[serde(default)]
        pid: u32,
        /// Guest thread identifier (TID).
        #[serde(default)]
        tid: u32,
        /// Architecture syscall number.
        #[serde(default)]
        syscall_nr: u32,
        /// Canonical syscall name (for example `"write"`, `"fsync"`, `"connect"`).
        syscall_name: String,
        /// Signed return code (negative errno on failure).
        #[serde(default)]
        ret_code: i64,
        /// Compact deterministic summary of key syscall arguments.
        #[serde(default)]
        arg_summary: String,
    },

    /// One guest or kernel memory-safety detector alert (`memory_safety`).
    MemorySafetyObserved {
        /// Simulation virtual time coordinate in ticks.
        virtual_time_ticks: u64,
        /// Logical node identifier reporting the alert.
        node_id: String,
        /// Detector subsystem (`"kasan"`, `"ubsan"`, `"lockdep"`, `"kcsan"`, `"page_fault"`, `"oom"`).
        detector: String,
        /// Violation category (`"use_after_free"`, `"slab_out_of_bounds"`, `"null_deref"`, etc.).
        violation_kind: String,
        /// Lowercase hex faulting address when available.
        #[serde(default)]
        address_hex: String,
        /// Faulting memory access size in bytes (`0` if unavailable).
        #[serde(default)]
        access_size: u32,
        /// `true` for a write access; `false` for read or unspecified.
        #[serde(default)]
        is_write: bool,
        /// Short deterministic diagnostic summary.
        #[serde(default)]
        summary: String,
    },

    /// One host-side passive L4/L7 network stream-tap observation (`net_stream`).
    NetStreamEventObserved {
        /// Simulation virtual time coordinate in ticks.
        virtual_time_ticks: u64,
        /// Logical link identifier tapped by the host stream observer.
        link_id: String,
        /// Canonical source IP address string (IPv4 or IPv6).
        src_ip: String,
        /// Source TCP port number.
        src_port: u16,
        /// Canonical destination IP address string (IPv4 or IPv6).
        dst_ip: String,
        /// Destination TCP port number.
        dst_port: u16,
        /// Protocol layer label (`"tcp"`, `"http2"`, `"http1"`, `"pgwire"`, `"length_prefixed"`).
        protocol: String,
        /// Structured L4/L7 event label (`"syn"`, `"h2_frame"`, `"http1_request"`, `"pgwire_message"`, etc.).
        event_kind: String,
        /// Protocol stream identifier (for example HTTP/2 stream ID; `0` when unused).
        #[serde(default)]
        stream_id: u32,
        /// TCP sequence number or monotonic L7 frame sequence.
        #[serde(default)]
        seq_num: u64,
        /// Payload or frame length in bytes.
        #[serde(default)]
        length_bytes: u32,
        /// Protocol flags bitfield (for example TCP flags or HTTP/2 frame flags).
        #[serde(default)]
        flags: u32,
        /// Protocol status/error/frame-type code (HTTP status, HTTP/2 frame type/error, pgwire tag).
        #[serde(default)]
        status_or_code: u32,
        /// Bounded deterministic summary detail string.
        #[serde(default)]
        detail: String,
    },
}

impl FormalTraceEvent {
    /// Constructs a [`FormalTraceEvent::DiskOpObserved`] record representing
    /// volatile-cache discard during sudden power loss or coupled power-cycle reset.
    #[must_use]
    pub fn disk_power_loss(
        virtual_time_ticks: u64,
        node_id: impl Into<String>,
        durable_frontier_epoch: u64,
    ) -> Self {
        Self::DiskOpObserved {
            virtual_time_ticks,
            node_id: node_id.into(),
            op_kind: String::from("power_loss"),
            lba: 0,
            len_bytes: 0,
            epoch: durable_frontier_epoch,
            status_ok: true,
            status_code: 0,
            errno: 0,
            durable_frontier_epoch,
            fua: false,
            payload_prefix_hex: String::new(),
        }
    }

    /// Returns the [`TraceChannel`] that owns this event variant.
    #[must_use]
    pub const fn channel(&self) -> TraceChannel {
        match self {
            Self::BarrierNodeRegistered { .. }
            | Self::BarrierActivationStarted { .. }
            | Self::BarrierNodeActivated { .. }
            | Self::BarrierNodeActivationFailed { .. }
            | Self::BarrierRollbackCompleted { .. }
            | Self::BarrierActivated { .. }
            | Self::BarrierNodeStepped { .. }
            | Self::BarrierNodePaused { .. }
            | Self::BarrierNodeCheckpointCaptured { .. }
            | Self::BarrierNodeCheckpointRestored { .. }
            | Self::BarrierShutDown { .. }
            | Self::CnpEnvelopeDispatched { .. } => TraceChannel::BARRIER,
            Self::ShmemSlotSnapshot { .. }
            | Self::RrBoundaryTransition { .. }
            | Self::RrMachineTransition { .. }
            | Self::ControlLifecycleTransition { .. } => TraceChannel::SHMEM_RR,
            Self::SchedulerPick { .. }
            | Self::SchedulerCommit { .. }
            | Self::SchedulerAdmissionReplan { .. }
            | Self::SchedulerHeldStop { .. }
            | Self::SchedulerRunJournalSealed { .. } => TraceChannel::SCHEDULER,
            Self::NetFrameObserved { .. }
            | Self::LinkStateChanged { .. }
            | Self::TopologyEpochChanged { .. } => TraceChannel::NET_FRAMES,
            Self::DiskOpObserved { .. } => TraceChannel::DISK_IO,
            Self::NodeLifecycleObserved { .. }
            | Self::AuthorityAttemptCas { .. }
            | Self::SessionLifecycleTransition { .. }
            | Self::DebugGatewaySwap { .. } => TraceChannel::LIFECYCLE,
            Self::AppliedFaultObserved { .. }
            | Self::FaultBinding2pcTransition { .. }
            | Self::FaultMirrorActionSynced { .. }
            | Self::FaultEngineCommandTransition { .. }
            | Self::FaultEngineBoundaryBatch { .. }
            | Self::FaultEngineVmStateEvent { .. }
            | Self::ClockModelTransition { .. }
            | Self::CpuFaultSliceTransition { .. }
            | Self::AcceleratorTransition { .. }
            | Self::StorageOpportunityEvaluated { .. } => TraceChannel::FAULT_SIGNAL,
            Self::TriggerAssertionTransition { .. }
            | Self::EventuallyObligationTransition { .. } => TraceChannel::TRIGGERS,
            Self::SearchGraphFrontierEvent { .. } => TraceChannel::SEARCH_GRAPH,
            Self::GuestMarkerObserved { .. } => TraceChannel::GUEST_MARKERS,
            Self::RamPagingPass { .. } | Self::MemoryBudgetDelta { .. } => TraceChannel::RAM_PAGING,
            Self::HotForkPhaseTransition { .. } | Self::CheckpointEpochTransition { .. } => {
                TraceChannel::HOT_FORK_CKPT
            }
            Self::StoreCompactionTransition { .. } | Self::CampaignGcTierTransition { .. } => {
                TraceChannel::STORAGE_GC
            }
            Self::CampaignFactCommitted { .. } => TraceChannel::CAMPAIGN,
            Self::GuestSyscallObserved { .. } => TraceChannel::GUEST_SYSCALLS,
            Self::MemorySafetyObserved { .. } => TraceChannel::MEMORY_SAFETY,
            Self::NetStreamEventObserved { .. } => TraceChannel::NET_STREAM,
        }
    }

    /// Returns the canonical `snake_case` `"kind"` tag emitted on the wire.
    #[must_use]
    pub const fn kind_name(&self) -> &'static str {
        match self {
            Self::BarrierNodeRegistered { .. } => "barrier_node_registered",
            Self::BarrierActivationStarted { .. } => "barrier_activation_started",
            Self::BarrierNodeActivated { .. } => "barrier_node_activated",
            Self::BarrierNodeActivationFailed { .. } => "barrier_node_activation_failed",
            Self::BarrierRollbackCompleted { .. } => "barrier_rollback_completed",
            Self::BarrierActivated { .. } => "barrier_activated",
            Self::BarrierNodeStepped { .. } => "barrier_node_stepped",
            Self::BarrierNodePaused { .. } => "barrier_node_paused",
            Self::BarrierNodeCheckpointCaptured { .. } => "barrier_node_checkpoint_captured",
            Self::BarrierNodeCheckpointRestored { .. } => "barrier_node_checkpoint_restored",
            Self::BarrierShutDown { .. } => "barrier_shut_down",
            Self::ShmemSlotSnapshot { .. } => "shmem_slot_snapshot",
            Self::RrBoundaryTransition { .. } => "rr_boundary_transition",
            Self::ControlLifecycleTransition { .. } => "control_lifecycle_transition",
            Self::SchedulerPick { .. } => "scheduler_pick",
            Self::SchedulerCommit { .. } => "scheduler_commit",
            Self::SchedulerAdmissionReplan { .. } => "scheduler_admission_replan",
            Self::SchedulerHeldStop { .. } => "scheduler_held_stop",
            Self::SchedulerRunJournalSealed { .. } => "scheduler_run_journal_sealed",
            Self::NetFrameObserved { .. } => "net_frame_observed",
            Self::LinkStateChanged { .. } => "link_state_changed",
            Self::DiskOpObserved { .. } => "disk_op_observed",
            Self::NodeLifecycleObserved { .. } => "node_lifecycle_observed",
            Self::AppliedFaultObserved { .. } => "applied_fault_observed",
            Self::GuestMarkerObserved { .. } => "guest_marker_observed",
            Self::RamPagingPass { .. } => "ram_paging_pass",
            Self::MemoryBudgetDelta { .. } => "memory_budget_delta",
            Self::HotForkPhaseTransition { .. } => "hot_fork_phase_transition",
            Self::CheckpointEpochTransition { .. } => "checkpoint_epoch_transition",
            Self::CnpEnvelopeDispatched { .. } => "cnp_envelope_dispatched",
            Self::TopologyEpochChanged { .. } => "topology_epoch_changed",
            Self::FaultBinding2pcTransition { .. } => "fault_binding_2pc_transition",
            Self::FaultMirrorActionSynced { .. } => "fault_mirror_action_synced",
            Self::TriggerAssertionTransition { .. } => "trigger_assertion_transition",
            Self::EventuallyObligationTransition { .. } => "eventually_obligation_transition",
            Self::SearchGraphFrontierEvent { .. } => "search_graph_frontier_event",
            Self::StoreCompactionTransition { .. } => "store_compaction_transition",
            Self::CampaignGcTierTransition { .. } => "campaign_gc_tier_transition",
            Self::AuthorityAttemptCas { .. } => "authority_attempt_cas",
            Self::SessionLifecycleTransition { .. } => "session_lifecycle_transition",
            Self::DebugGatewaySwap { .. } => "debug_gateway_swap",
            Self::CampaignFactCommitted { .. } => "campaign_fact_committed",
            Self::FaultEngineCommandTransition { .. } => "fault_engine_command_transition",
            Self::FaultEngineBoundaryBatch { .. } => "fault_engine_boundary_batch",
            Self::FaultEngineVmStateEvent { .. } => "fault_engine_vmstate_event",
            Self::RrMachineTransition { .. } => "rr_machine_transition",
            Self::ClockModelTransition { .. } => "clock_model_transition",
            Self::CpuFaultSliceTransition { .. } => "cpu_fault_slice_transition",
            Self::AcceleratorTransition { .. } => "accelerator_transition",
            Self::StorageOpportunityEvaluated { .. } => "storage_opportunity_evaluated",
            Self::GuestSyscallObserved { .. } => "guest_syscall_observed",
            Self::MemorySafetyObserved { .. } => "memory_safety_observed",
            Self::NetStreamEventObserved { .. } => "net_stream_event_observed",
        }
    }
}

/// Cloneable, `Debug`-compatible slot holding an optional [`FormalEventSink`].
///
/// Centralizes channel-mask gating and panic isolation (`catch_unwind`) so
/// engine and control-plane components incur zero allocation and zero
/// perturbation when no sink is attached or when the target channel is
/// disabled.
#[derive(Clone, Default)]
pub struct FormalSinkSlot {
    sink: Option<Arc<dyn FormalEventSink>>,
}

impl fmt::Debug for FormalSinkSlot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.sink {
            Some(sink) => match catch_unwind(AssertUnwindSafe(|| sink.channel_mask())) {
                Ok(mask) => f
                    .debug_struct("FormalSinkSlot")
                    .field("mask", &mask)
                    .finish(),
                Err(_) => f
                    .debug_struct("FormalSinkSlot")
                    .field("mask", &"<panicked>")
                    .finish(),
            },
            None => f.write_str("FormalSinkSlot(None)"),
        }
    }
}

impl FormalSinkSlot {
    /// Creates an empty slot with no attached sink.
    #[must_use]
    pub const fn none() -> Self {
        Self { sink: None }
    }

    /// Replaces or clears the attached sink.
    pub fn set(&mut self, sink: Option<Arc<dyn FormalEventSink>>) {
        self.sink = sink;
    }

    /// Returns a cloned handle to the currently attached sink, if any.
    #[must_use]
    pub fn cloned_sink(&self) -> Option<Arc<dyn FormalEventSink>> {
        self.sink.as_ref().map(Arc::clone)
    }

    /// Reports whether a sink is attached and enables `channel`.
    ///
    /// Isolates any panic raised by the sink's `channel_mask` implementation
    /// and returns `false` so observer failures never perturb simulation state.
    #[inline]
    #[must_use]
    pub fn is_enabled(&self, channel: TraceChannel) -> bool {
        self.sink.as_ref().is_some_and(|sink| {
            catch_unwind(AssertUnwindSafe(|| sink.channel_mask().contains(channel)))
                .unwrap_or(false)
        })
    }

    /// Emits a lazily constructed [`FormalTraceEvent`] if a sink is attached
    /// and enables `channel`, isolating any panic in `channel_mask`, `make`,
    /// or `record` via `catch_unwind`.
    #[inline]
    pub fn emit(&self, channel: TraceChannel, make: impl FnOnce() -> FormalTraceEvent) {
        let Some(sink) = &self.sink else {
            return;
        };
        let _ = catch_unwind(AssertUnwindSafe(|| {
            if !sink.channel_mask().contains(channel) {
                return;
            }
            let event = make();
            sink.record(event);
        }));
    }
}

/// Infallible observer sink receiving [`FormalTraceEvent`] values.
///
/// Sinks sit strictly at the observation edge: [`Self::record`] returns `()` so
/// trace delivery can never influence simulation control flow or state.
pub trait FormalEventSink: Send + Sync {
    /// Returns the active [`TraceChannelMask`] accepted by this sink.
    ///
    /// Emitters check this mask before allocating or formatting events.
    fn channel_mask(&self) -> TraceChannelMask;

    /// Records one formal trace event.
    fn record(&self, event: FormalTraceEvent);
}

/// Zero-cost no-op [`FormalEventSink`] with an empty [`TraceChannelMask`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct NoopFormalEventSink;

impl FormalEventSink for NoopFormalEventSink {
    fn channel_mask(&self) -> TraceChannelMask {
        TraceChannelMask::EMPTY
    }

    fn record(&self, _event: FormalTraceEvent) {}
}

/// In-memory [`FormalEventSink`] collecting filtered events in emission order.
///
/// Useful for unit tests, offline NDJSON trace export, and zero-perturbation
/// differential checks.
#[derive(Debug)]
pub struct VecFormalEventSink {
    mask: TraceChannelMask,
    events: Mutex<Vec<FormalTraceEvent>>,
}

impl VecFormalEventSink {
    /// Creates an empty in-memory sink accepting channels enabled in `mask`.
    #[must_use]
    pub fn new(mask: TraceChannelMask) -> Self {
        Self {
            mask,
            events: Mutex::new(Vec::new()),
        }
    }

    /// Creates an empty in-memory sink configured from a [`TraceProfile`].
    #[must_use]
    pub fn from_profile(profile: TraceProfile) -> Self {
        Self::new(profile.default_mask())
    }

    /// Creates an empty in-memory sink configured from a [`TraceConfig`].
    #[must_use]
    pub fn from_config(config: &TraceConfig) -> Self {
        Self::new(config.mask)
    }

    /// Creates an empty in-memory sink accepting all defined channels.
    #[must_use]
    pub fn all() -> Self {
        Self::new(TraceChannelMask::ALL)
    }

    /// Returns a cloned snapshot of all recorded events in emission order.
    #[must_use]
    pub fn snapshot(&self) -> Vec<FormalTraceEvent> {
        let guard = self.events.lock().unwrap_or_else(PoisonError::into_inner);
        guard.clone()
    }

    /// Drains and returns all recorded events in emission order.
    #[must_use]
    pub fn drain(&self) -> Vec<FormalTraceEvent> {
        let mut guard = self.events.lock().unwrap_or_else(PoisonError::into_inner);
        std::mem::take(&mut *guard)
    }

    /// Returns the number of recorded events currently buffered.
    #[must_use]
    pub fn len(&self) -> usize {
        let guard = self.events.lock().unwrap_or_else(PoisonError::into_inner);
        guard.len()
    }

    /// Reports whether no events are currently buffered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Clears all buffered events.
    pub fn clear(&self) {
        let mut guard = self.events.lock().unwrap_or_else(PoisonError::into_inner);
        guard.clear();
    }

    /// Encodes all currently buffered events as newline-delimited JSON
    /// matching [`FORMAL_ORACLE_SCHEMA_VERSION`].
    ///
    /// # Errors
    ///
    /// Returns [`serde_json::Error`] if JSON serialization fails.
    pub fn to_ndjson(&self) -> Result<String, serde_json::Error> {
        let events = self.snapshot();
        let mut out = String::new();
        for event in &events {
            let line = serde_json::to_string(event)?;
            out.push_str(&line);
            out.push('\n');
        }
        Ok(out)
    }
}

impl FormalEventSink for VecFormalEventSink {
    fn channel_mask(&self) -> TraceChannelMask {
        self.mask
    }

    fn record(&self, event: FormalTraceEvent) {
        if !self.mask.contains(event.channel()) {
            return;
        }
        let mut guard = self.events.lock().unwrap_or_else(PoisonError::into_inner);
        guard.push(event);
    }
}

/// Append-only NDJSON file [`FormalEventSink`] for zero-perturbation live
/// trace capture across processes and daemon restarts.
///
/// Observer I/O failures are ignored silently after construction so filesystem
/// errors can never alter simulation determinism or control-plane behavior.
#[derive(Debug)]
pub struct FileFormalEventSink {
    mask: TraceChannelMask,
    writer: Mutex<BufWriter<File>>,
}

impl FileFormalEventSink {
    /// Opens or creates `path` in append mode and returns a channel-filtered
    /// NDJSON sink.
    ///
    /// Creates any missing non-empty parent directories before opening the
    /// target file.
    ///
    /// # Errors
    ///
    /// Returns [`io::Error`] if parent directory creation or opening `path` in
    /// append mode fails.
    pub fn open_append(path: impl AsRef<Path>, mask: TraceChannelMask) -> io::Result<Self> {
        let path = path.as_ref();
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let file = OpenOptions::new().create(true).append(true).open(path)?;
        Ok(Self {
            mask,
            writer: Mutex::new(BufWriter::new(file)),
        })
    }

    /// Constructs a [`FileFormalEventSink`] when environment variable `var` is
    /// set to a non-empty path and can be opened for append.
    ///
    /// Returns `None` if `var` is unset, empty, or cannot be opened, ensuring
    /// observer configuration never fails or perturbs caller execution.
    #[must_use]
    pub fn from_env_path(var: &str, mask: TraceChannelMask) -> Option<Arc<Self>> {
        let path = std::env::var_os(var).filter(|value| !value.is_empty())?;
        Self::open_append(path, mask).ok().map(Arc::new)
    }
}

impl FormalEventSink for FileFormalEventSink {
    fn channel_mask(&self) -> TraceChannelMask {
        self.mask
    }

    fn record(&self, event: FormalTraceEvent) {
        if !self.mask.contains(event.channel()) {
            return;
        }
        let Ok(line) = serde_json::to_string(&event) else {
            return;
        };
        let mut guard = self.writer.lock().unwrap_or_else(PoisonError::into_inner);
        let _ = guard.write_all(line.as_bytes());
        let _ = guard.write_all(b"\n");
        let _ = guard.flush();
    }
}

#[cfg(test)]
mod tests {
    use std::error::Error;

    use super::*;

    type TestResult = Result<(), Box<dyn Error>>;

    #[test]
    fn all_17_channels_have_distinct_bits_and_parse_snake_and_kebab_names() -> TestResult {
        assert_eq!(TraceChannel::ALL.len(), 17);
        assert_eq!(TraceChannel::GUEST_SYSCALLS.bit(), 1_u64 << 14);
        assert_eq!(TraceChannel::MEMORY_SAFETY.bit(), 1_u64 << 15);
        assert_eq!(TraceChannel::NET_STREAM.bit(), 1_u64 << 16);

        let mut union_bits = 0_u64;
        for (expected_bit, channel) in TraceChannel::ALL.into_iter().enumerate() {
            assert_eq!(usize::from(channel.bit_index()), expected_bit);
            assert_eq!(channel.bit(), 1_u64 << expected_bit);
            assert_eq!(union_bits & channel.bit(), 0);
            union_bits |= channel.bit();

            let snake = channel.as_str();
            let kebab = snake.replace('_', "-");
            assert_eq!(TraceChannel::parse_name(snake), Some(channel));
            assert_eq!(TraceChannel::parse_name(&kebab), Some(channel));
            assert_eq!(snake.parse::<TraceChannel>()?, channel);
            assert_eq!(kebab.parse::<TraceChannel>()?, channel);

            let serialized = serde_json::to_string(&channel)?;
            assert_eq!(serialized, format!("\"{snake}\""));
            let deserialized: TraceChannel = serde_json::from_str(&serialized)?;
            assert_eq!(deserialized, channel);
        }

        assert_eq!(union_bits, TraceChannelMask::ALL.bits());
        assert_eq!(TraceChannel::parse_name("unknown_channel"), None);
        assert!("unknown_channel".parse::<TraceChannel>().is_err());
        Ok(())
    }

    #[test]
    fn channel_mask_operations_are_exact_and_ordered() {
        let empty = TraceChannelMask::EMPTY;
        assert!(empty.is_empty());
        assert_eq!(empty.bits(), 0);
        assert_eq!(TraceChannelMask::from_bits(1_u64 << 17), None);
        assert_eq!(
            TraceChannelMask::from_bits_truncate(u64::MAX),
            TraceChannelMask::ALL
        );

        let mut mask = TraceChannel::BARRIER.mask() | TraceChannel::NET_FRAMES;
        mask |= TraceChannel::SCHEDULER;
        assert!(mask.contains(TraceChannel::BARRIER));
        assert!(mask.contains(TraceChannel::SCHEDULER));
        assert!(mask.contains(TraceChannel::NET_FRAMES));
        assert!(!mask.contains(TraceChannel::DISK_IO));

        let listed: Vec<TraceChannel> = mask.channels().collect();
        assert_eq!(
            listed,
            vec![
                TraceChannel::BARRIER,
                TraceChannel::SCHEDULER,
                TraceChannel::NET_FRAMES,
            ]
        );

        mask.remove(TraceChannel::SCHEDULER);
        assert!(!mask.contains(TraceChannel::SCHEDULER));
        assert_eq!(
            mask.difference(TraceChannel::BARRIER.mask()),
            TraceChannel::NET_FRAMES.mask()
        );
    }

    #[test]
    fn all_8_profiles_parse_roundtrip_and_produce_expected_masks() -> TestResult {
        assert_eq!(TraceProfile::ALL.len(), 8);

        for profile in TraceProfile::ALL {
            let snake = profile.as_str();
            let kebab = snake.replace('_', "-");
            assert_eq!(TraceProfile::parse_name(snake), Some(profile));
            assert_eq!(TraceProfile::parse_name(&kebab), Some(profile));
            assert_eq!(snake.parse::<TraceProfile>()?, profile);
            assert_eq!(kebab.parse::<TraceProfile>()?, profile);

            let serialized = serde_json::to_string(&profile)?;
            assert_eq!(serialized, format!("\"{snake}\""));
            let deserialized: TraceProfile = serde_json::from_str(&serialized)?;
            assert_eq!(deserialized, profile);
        }

        assert!(TraceProfile::Off.default_mask().is_empty());
        assert!(TraceProfile::Auto.default_mask().is_empty());
        assert!(
            TraceProfile::Lifecycle
                .default_mask()
                .contains(TraceChannel::BARRIER)
        );
        assert!(
            !TraceProfile::Lifecycle
                .default_mask()
                .contains(TraceChannel::NET_FRAMES)
        );
        assert!(
            TraceProfile::WorkloadNet
                .default_mask()
                .contains(TraceChannel::NET_FRAMES)
        );
        assert!(
            TraceProfile::WorkloadStorage
                .default_mask()
                .contains(TraceChannel::DISK_IO)
        );
        assert!(
            TraceProfile::WorkloadFull
                .default_mask()
                .contains_all(TraceProfile::WorkloadNet.default_mask())
        );
        assert!(
            TraceProfile::WorkloadFull
                .default_mask()
                .contains_all(TraceProfile::WorkloadStorage.default_mask())
        );
        assert!(
            TraceProfile::EngineVerify
                .default_mask()
                .contains(TraceChannel::SHMEM_RR)
        );
        assert!(
            TraceProfile::EngineVerify
                .default_mask()
                .contains(TraceChannel::NET_FRAMES)
        );
        assert!(
            !TraceProfile::EngineVerify
                .default_mask()
                .contains(TraceChannel::SEARCH_GRAPH)
        );
        assert_eq!(
            TraceProfile::FullDebug.default_mask(),
            TraceChannelMask::ALL
        );
        assert_eq!(TraceProfile::parse_name("nope"), None);
        Ok(())
    }

    #[test]
    fn trace_config_validates_oracles_fail_closed() -> TestResult {
        let net_oracle = OracleHelloCapabilities {
            oracle_id: "oracle/raft-net".to_owned(),
            oracle_digest: "blake3:0123456789abcdef".to_owned(),
            encoding: OracleEncoding::Ndjson,
            required_channels: vec![
                ChannelRequirement::channel_only(TraceChannel::BARRIER),
                ChannelRequirement::with_min_payload_bytes(TraceChannel::NET_FRAMES, 128),
            ],
            optional_channels: vec![ChannelRequirement::channel_only(
                TraceChannel::GUEST_MARKERS,
            )],
            supports_guidance: false,
        };

        // Missing required channel fails closed.
        let mut cfg = TraceConfig::from_profile(TraceProfile::Off);
        assert_eq!(
            cfg.validate_against_oracle(&net_oracle),
            Err(FormalTraceCapabilityError::MissingRequiredChannel {
                oracle_id: "oracle/raft-net".to_owned(),
                channel: TraceChannel::BARRIER,
            })
        );

        // Enabling barrier still fails on missing NET_FRAMES.
        cfg.enable(TraceChannel::BARRIER, None);
        assert_eq!(
            cfg.validate_against_oracle(&net_oracle),
            Err(FormalTraceCapabilityError::MissingRequiredChannel {
                oracle_id: "oracle/raft-net".to_owned(),
                channel: TraceChannel::NET_FRAMES,
            })
        );

        // Enabling NET_FRAMES with insufficient payload cap fails closed.
        cfg.enable(TraceChannel::NET_FRAMES, Some(64));
        assert_eq!(
            cfg.validate_against_oracle(&net_oracle),
            Err(FormalTraceCapabilityError::InsufficientPayloadPrefix {
                oracle_id: "oracle/raft-net".to_owned(),
                channel: TraceChannel::NET_FRAMES,
                required_bytes: 128,
                configured_bytes: 64,
            })
        );

        // Raising the payload cap to >= 128 succeeds even without optional channels.
        cfg.enable(TraceChannel::NET_FRAMES, Some(128));
        cfg.validate_against_oracle(&net_oracle)?;

        // Disabling NET_FRAMES resets its payload cap and fails validation again.
        cfg.disable(TraceChannel::NET_FRAMES);
        assert!(!cfg.is_enabled(TraceChannel::NET_FRAMES));
        assert_eq!(cfg.net_payload_prefix_bytes, 0);
        assert!(cfg.validate_against_oracle(&net_oracle).is_err());

        // Non-zero payload requirement on a non-payload channel fails closed.
        let bogus_oracle = OracleHelloCapabilities {
            oracle_id: "oracle/bogus".to_owned(),
            oracle_digest: "blake3:deadbeef".to_owned(),
            encoding: OracleEncoding::BinaryV1,
            required_channels: vec![ChannelRequirement::with_min_payload_bytes(
                TraceChannel::BARRIER,
                16,
            )],
            optional_channels: Vec::new(),
            supports_guidance: true,
        };
        assert_eq!(
            cfg.validate_against_oracle(&bogus_oracle),
            Err(FormalTraceCapabilityError::UnsupportedPayloadRequirement {
                oracle_id: "oracle/bogus".to_owned(),
                channel: TraceChannel::BARRIER,
                required_bytes: 16,
            })
        );
        Ok(())
    }

    #[test]
    fn for_auto_oracles_computes_exact_minimal_union() -> TestResult {
        let oracle_a = OracleHelloCapabilities {
            oracle_id: "oracle/barrier".to_owned(),
            oracle_digest: "blake3:aaa".to_owned(),
            encoding: OracleEncoding::Ndjson,
            required_channels: vec![
                ChannelRequirement::channel_only(TraceChannel::BARRIER),
                ChannelRequirement::with_min_payload_bytes(TraceChannel::NET_FRAMES, 64),
            ],
            optional_channels: vec![ChannelRequirement::channel_only(TraceChannel::SEARCH_GRAPH)],
            supports_guidance: false,
        };
        let oracle_b = OracleHelloCapabilities {
            oracle_id: "oracle/storage-net".to_owned(),
            oracle_digest: "blake3:bbb".to_owned(),
            encoding: OracleEncoding::Ndjson,
            required_channels: vec![
                ChannelRequirement::with_min_payload_bytes(TraceChannel::NET_FRAMES, 192),
                ChannelRequirement::with_min_payload_bytes(TraceChannel::DISK_IO, 512),
                ChannelRequirement::channel_only(TraceChannel::FAULT_SIGNAL),
            ],
            optional_channels: vec![ChannelRequirement::channel_only(TraceChannel::TRIGGERS)],
            supports_guidance: true,
        };

        let oracles = [oracle_a, oracle_b];
        let auto = TraceConfig::for_auto_oracles(&oracles);

        let expected_mask = TraceChannel::BARRIER.mask()
            | TraceChannel::NET_FRAMES
            | TraceChannel::DISK_IO
            | TraceChannel::FAULT_SIGNAL;
        assert_eq!(auto.mask, expected_mask);
        assert_eq!(auto.net_payload_prefix_bytes, 192);
        assert_eq!(auto.disk_payload_prefix_bytes, 512);
        assert!(!auto.is_enabled(TraceChannel::SEARCH_GRAPH));
        assert!(!auto.is_enabled(TraceChannel::TRIGGERS));

        for oracle in &oracles {
            auto.validate_against_oracle(oracle)?;
        }
        Ok(())
    }

    #[test]
    fn formal_trace_events_roundtrip_json_and_vec_sink_respects_mask() -> TestResult {
        let events = vec![
            FormalTraceEvent::BarrierNodeRegistered {
                world_id: "world/test".to_owned(),
                barrier_epoch: 1,
                node_id: "node-a".to_owned(),
                is_exact: true,
            },
            FormalTraceEvent::BarrierActivationStarted {
                world_id: "world/test".to_owned(),
                barrier_epoch: 1,
                time_ps: 0,
                node_order: vec!["node-a".to_owned()],
            },
            FormalTraceEvent::BarrierNodeActivated {
                node_id: "node-a".to_owned(),
                time_ps: 0,
            },
            FormalTraceEvent::BarrierNodeActivationFailed {
                node_id: "node-b".to_owned(),
                reason: "boom".to_owned(),
            },
            FormalTraceEvent::BarrierRollbackCompleted {
                rolled_back_nodes: vec!["node-a".to_owned()],
                error_count: 0,
            },
            FormalTraceEvent::BarrierActivated {
                world_id: "world/test".to_owned(),
                barrier_epoch: 1,
                node_count: 1,
            },
            FormalTraceEvent::BarrierNodeStepped {
                node_id: "node-a".to_owned(),
                ceiling_ps: 1_000,
                reached_ps: 1_000,
            },
            FormalTraceEvent::BarrierNodePaused {
                node_id: "node-a".to_owned(),
            },
            FormalTraceEvent::BarrierNodeCheckpointCaptured {
                node_id: "node-a".to_owned(),
            },
            FormalTraceEvent::BarrierNodeCheckpointRestored {
                node_id: "node-a".to_owned(),
            },
            FormalTraceEvent::BarrierShutDown {
                shutdown_order: vec!["node-a".to_owned()],
                had_error: false,
            },
        ];

        let sink = VecFormalEventSink::new(TraceChannel::BARRIER.mask());
        let off_sink = VecFormalEventSink::from_profile(TraceProfile::Off);
        let noop = NoopFormalEventSink;
        assert!(noop.channel_mask().is_empty());

        for event in &events {
            assert_eq!(event.channel(), TraceChannel::BARRIER);
            let value = serde_json::to_value(event)?;
            assert_eq!(
                value.get("kind").and_then(serde_json::Value::as_str),
                Some(event.kind_name())
            );
            let decoded: FormalTraceEvent = serde_json::from_value(value)?;
            assert_eq!(&decoded, event);

            sink.record(event.clone());
            off_sink.record(event.clone());
            noop.record(event.clone());
        }

        assert_eq!(sink.len(), events.len());
        assert!(off_sink.is_empty());

        let ndjson = sink.to_ndjson()?;
        let lines: Vec<&str> = ndjson.lines().collect();
        assert_eq!(lines.len(), events.len());
        for (line, expected) in lines.iter().zip(&events) {
            let decoded: FormalTraceEvent = serde_json::from_str(line)?;
            assert_eq!(&decoded, expected);
        }

        let drained = sink.drain();
        assert_eq!(drained, events);
        assert!(sink.is_empty());
        Ok(())
    }

    #[test]
    fn shmem_rr_and_scheduler_events_roundtrip_and_respect_channel_masks() -> TestResult {
        let shmem_events = vec![
            FormalTraceEvent::ShmemSlotSnapshot {
                node_id: "node-0".to_owned(),
                ceiling_ticks: 5_000,
                reached_ticks: 4_950,
                wake_signal: 3,
                host_publication_signal: 2,
                status: "idle".to_owned(),
            },
            FormalTraceEvent::RrBoundaryTransition {
                node_id: "node-0".to_owned(),
                from_state: "idle".to_owned(),
                to_state: "idle_wake_pending".to_owned(),
                reason: "ack".to_owned(),
                virtual_time_ticks: 5_000,
            },
            FormalTraceEvent::ControlLifecycleTransition {
                node_id: "node-0".to_owned(),
                from_state: "ready".to_owned(),
                to_state: "running".to_owned(),
                frame_kind: "step".to_owned(),
            },
        ];

        let scheduler_events = vec![
            FormalTraceEvent::SchedulerPick {
                quantum_index: 0,
                floor_ticks: 0,
                horizon_ticks: 1_000,
                node_count: 2,
            },
            FormalTraceEvent::SchedulerCommit {
                quantum_index: 0,
                committed_ticks: 1_000,
                worker_count: 2,
                event_count: 3,
            },
            FormalTraceEvent::SchedulerAdmissionReplan {
                quantum_index: 1,
                epoch: 7,
                reason: "physical_input_boundary".to_owned(),
            },
            FormalTraceEvent::SchedulerHeldStop {
                node_id: "node-0".to_owned(),
                reason: "guest_selectable".to_owned(),
                poisoned: false,
            },
            FormalTraceEvent::SchedulerRunJournalSealed {
                segment_index: 0,
                byte_len: 1024,
                stop_reason: "modeled_stop".to_owned(),
            },
        ];

        let shmem_sink = VecFormalEventSink::new(TraceChannel::SHMEM_RR.mask());
        let sched_sink = VecFormalEventSink::new(TraceChannel::SCHEDULER.mask());

        for event in &shmem_events {
            assert_eq!(event.channel(), TraceChannel::SHMEM_RR);
            let value = serde_json::to_value(event)?;
            assert_eq!(
                value.get("kind").and_then(serde_json::Value::as_str),
                Some(event.kind_name())
            );
            let decoded: FormalTraceEvent = serde_json::from_value(value)?;
            assert_eq!(&decoded, event);

            shmem_sink.record(event.clone());
            sched_sink.record(event.clone());
        }

        for event in &scheduler_events {
            assert_eq!(event.channel(), TraceChannel::SCHEDULER);
            let value = serde_json::to_value(event)?;
            assert_eq!(
                value.get("kind").and_then(serde_json::Value::as_str),
                Some(event.kind_name())
            );
            let decoded: FormalTraceEvent = serde_json::from_value(value)?;
            assert_eq!(&decoded, event);

            shmem_sink.record(event.clone());
            sched_sink.record(event.clone());
        }

        assert_eq!(shmem_sink.snapshot(), shmem_events);
        assert_eq!(sched_sink.snapshot(), scheduler_events);

        let ndjson = sched_sink.to_ndjson()?;
        let lines: Vec<&str> = ndjson.lines().collect();
        assert_eq!(lines.len(), scheduler_events.len());
        for (line, expected) in lines.iter().zip(&scheduler_events) {
            let decoded: FormalTraceEvent = serde_json::from_str(line)?;
            assert_eq!(&decoded, expected);
        }
        Ok(())
    }

    #[test]
    fn formal_sink_slot_gates_channel_and_isolates_panics() {
        struct PanickingSink;
        impl FormalEventSink for PanickingSink {
            fn channel_mask(&self) -> TraceChannelMask {
                TraceChannel::SCHEDULER.mask()
            }
            fn record(&self, _event: FormalTraceEvent) {
                panic!("observer panic must never escape into simulation");
            }
        }

        let mut slot = FormalSinkSlot::none();
        let mut called = false;
        slot.emit(TraceChannel::SCHEDULER, || {
            called = true;
            FormalTraceEvent::SchedulerHeldStop {
                node_id: "node-a".to_owned(),
                reason: "noop".to_owned(),
                poisoned: false,
            }
        });
        assert!(!called);

        slot.set(Some(Arc::new(PanickingSink)));
        slot.emit(TraceChannel::BARRIER, || {
            called = true;
            FormalTraceEvent::BarrierNodePaused {
                node_id: "node-a".to_owned(),
            }
        });
        assert!(!called);

        slot.emit(TraceChannel::SCHEDULER, || {
            called = true;
            FormalTraceEvent::SchedulerHeldStop {
                node_id: "node-a".to_owned(),
                reason: "panic_test".to_owned(),
                poisoned: true,
            }
        });
        assert!(called);
    }

    #[test]
    fn workload_events_roundtrip_json_and_map_to_expected_channels() -> TestResult {
        let cases: Vec<(FormalTraceEvent, TraceChannel, &str)> = vec![
            (
                FormalTraceEvent::NetFrameObserved {
                    virtual_time_ticks: 50_000,
                    src_node: "sat-tx".to_owned(),
                    dst_node: "ground-rx".to_owned(),
                    link_id: "sat-ground-segment".to_owned(),
                    priority: 0,
                    seq: 7,
                    bytes: 256,
                    action: "tx".to_owned(),
                    payload_prefix_hex: "deadbeef".to_owned(),
                },
                TraceChannel::NET_FRAMES,
                "net_frame_observed",
            ),
            (
                FormalTraceEvent::LinkStateChanged {
                    virtual_time_ticks: 100_000,
                    link_id: "sat-ground-segment".to_owned(),
                    up: true,
                    bandwidth_bps: 128_000,
                    rtt_us: 45_000,
                    loss_ppm: 240_000,
                    beam_id: "storm-anvil-1".to_owned(),
                },
                TraceChannel::NET_FRAMES,
                "link_state_changed",
            ),
            (
                FormalTraceEvent::DiskOpObserved {
                    virtual_time_ticks: 150_000,
                    node_id: "storage-0".to_owned(),
                    op_kind: "write".to_owned(),
                    lba: 4096,
                    len_bytes: 512,
                    epoch: 3,
                    status_ok: true,
                    status_code: 0,
                    errno: 0,
                    durable_frontier_epoch: 3,
                    fua: false,
                    payload_prefix_hex: "deadbeef".to_owned(),
                },
                TraceChannel::DISK_IO,
                "disk_op_observed",
            ),
            (
                FormalTraceEvent::NodeLifecycleObserved {
                    virtual_time_ticks: 200_000,
                    node_id: "sat-tx".to_owned(),
                    phase: "ready".to_owned(),
                },
                TraceChannel::LIFECYCLE,
                "node_lifecycle_observed",
            ),
            (
                FormalTraceEvent::AppliedFaultObserved {
                    virtual_time_ticks: 250_000,
                    fault_id: "spatial-fade-token-bucket".to_owned(),
                    target: "sat-tx-egress".to_owned(),
                    kind: "token_bucket".to_owned(),
                    active: true,
                },
                TraceChannel::FAULT_SIGNAL,
                "applied_fault_observed",
            ),
            (
                FormalTraceEvent::GuestMarkerObserved {
                    virtual_time_ticks: 300_000,
                    node_id: "ground-rx".to_owned(),
                    tag: "pacing_summary".to_owned(),
                    value: 26,
                },
                TraceChannel::GUEST_MARKERS,
                "guest_marker_observed",
            ),
        ];

        let net_sink = VecFormalEventSink::from_profile(TraceProfile::WorkloadNet);
        let full_sink = VecFormalEventSink::from_profile(TraceProfile::WorkloadFull);

        for (event, expected_channel, expected_kind) in &cases {
            assert_eq!(event.channel(), *expected_channel);
            assert_eq!(event.kind_name(), *expected_kind);

            let value = serde_json::to_value(event)?;
            assert_eq!(
                value.get("kind").and_then(serde_json::Value::as_str),
                Some(*expected_kind)
            );
            let line = serde_json::to_string(event)?;
            let decoded: FormalTraceEvent = serde_json::from_str(&line)?;
            assert_eq!(&decoded, event);

            net_sink.record(event.clone());
            full_sink.record(event.clone());
        }

        // WorkloadNet excludes DISK_IO while WorkloadFull captures all 6 events.
        assert_eq!(net_sink.len(), 5);
        assert_eq!(full_sink.len(), 6);

        assert_eq!(
            OracleEncoding::parse_name("ndjson"),
            Some(OracleEncoding::Ndjson)
        );
        assert_eq!(
            OracleEncoding::parse_name("binary-v1"),
            Some(OracleEncoding::BinaryV1)
        );
        assert_eq!(
            OracleEncoding::parse_name("binary_v1"),
            Some(OracleEncoding::BinaryV1)
        );
        assert_eq!(
            "binary-v1".parse::<OracleEncoding>()?,
            OracleEncoding::BinaryV1
        );
        assert!("bogus".parse::<OracleEncoding>().is_err());
        Ok(())
    }

    #[test]
    fn guidance_wire_types_roundtrip_and_parse_dedup_modes() -> TestResult {
        assert_eq!(AbstractDedupMode::default(), AbstractDedupMode::Soft);
        assert_eq!(
            "soft".parse::<AbstractDedupMode>()?,
            AbstractDedupMode::Soft
        );
        assert_eq!(
            "hard".parse::<AbstractDedupMode>()?,
            AbstractDedupMode::Hard
        );
        assert_eq!(AbstractDedupMode::Soft.as_str(), "soft");
        assert_eq!(AbstractDedupMode::Hard.to_string(), "hard");
        assert!("bogus".parse::<AbstractDedupMode>().is_err());

        let guidance = OracleGuidance {
            abstract_state_key: String::from(
                "beam=beam-b|link=up|inflight=critical|hq=1|lq=1|fault=clean",
            ),
            transition_kind: String::from("emit_high"),
            margins: std::collections::BTreeMap::from([
                (String::from("bdp_headroom"), 12),
                (String::from("queue_headroom"), 4),
            ]),
            fork_interest: ForkInterest {
                priority: 950,
                tags: vec![String::from("near_bdp_cliff"), String::from("beam_handoff")],
                recommended_anchor: true,
            },
            causally_relevant_seqs: vec![0, 2, 5],
            suggested_choices: vec![SuggestedChoice {
                decision_kind: String::from("fault_injection"),
                binding_or_node: String::from("sat-ground-0"),
                candidate_value: String::from("drop_50pct"),
                prior_micros: 950_000,
                reason: String::from("near_bdp_cliff_fault_leverage"),
            }],
        };
        let encoded = serde_json::to_string(&guidance)?;
        let decoded: OracleGuidance = serde_json::from_str(&encoded)?;
        assert_eq!(decoded, guidance);

        let seed = AdversarialSeed {
            seed_id: String::from("bdp-fade-burst"),
            target_invariant: String::from("bdp_inflight_ceiling"),
            tags: vec![String::from("near_bdp_cliff")],
            events: vec![serde_json::json!({
                "kind": "link_state_changed",
                "bandwidth_bps": 500_000
            })],
        };
        let decoded_seed: AdversarialSeed = serde_json::from_str(&serde_json::to_string(&seed)?)?;
        assert_eq!(decoded_seed, seed);

        let pin = FormalOracleLineagePin::new(
            "crucible-workload:v1:spatial-pacing",
            vec![ChannelRequirement::with_min_payload_bytes(
                TraceChannel::NET_FRAMES,
                128,
            )],
            AbstractDedupMode::Soft,
        )?;
        let decoded_pin: FormalOracleLineagePin =
            serde_json::from_str(&serde_json::to_string(&pin)?)?;
        assert_eq!(decoded_pin, pin);
        Ok(())
    }

    #[test]
    fn m4_ram_paging_hot_fork_ckpt_and_cnp_events_roundtrip_and_respect_masks() -> TestResult {
        let cases: Vec<(FormalTraceEvent, TraceChannel, &str)> = vec![
            (
                FormalTraceEvent::RamPagingPass {
                    node_id: "node-a".to_owned(),
                    paused: true,
                    backing_written: true,
                    evicted_pages: 16,
                    resident_pages: 0,
                },
                TraceChannel::RAM_PAGING,
                "ram_paging_pass",
            ),
            (
                FormalTraceEvent::MemoryBudgetDelta {
                    node_id: "node-a".to_owned(),
                    used_permits: 65_536,
                    max_permits: 131_072,
                },
                TraceChannel::RAM_PAGING,
                "memory_budget_delta",
            ),
            (
                FormalTraceEvent::HotForkPhaseTransition {
                    world_id: "world/hot-fork-1".to_owned(),
                    phase: "adopt".to_owned(),
                    succeeded: true,
                    unwound_phases: 0,
                },
                TraceChannel::HOT_FORK_CKPT,
                "hot_fork_phase_transition",
            ),
            (
                FormalTraceEvent::CheckpointEpochTransition {
                    node_id: "node-a".to_owned(),
                    epoch: 3,
                    vm_state: "paused".to_owned(),
                    valid: true,
                },
                TraceChannel::HOT_FORK_CKPT,
                "checkpoint_epoch_transition",
            ),
            (
                FormalTraceEvent::CnpEnvelopeDispatched {
                    session_id: "cnp-session-1".to_owned(),
                    method: "step".to_owned(),
                    peer_authorized: true,
                    accepted: true,
                },
                TraceChannel::BARRIER,
                "cnp_envelope_dispatched",
            ),
        ];

        let ram_sink = VecFormalEventSink::new(TraceChannel::RAM_PAGING.mask());
        let hf_sink = VecFormalEventSink::new(TraceChannel::HOT_FORK_CKPT.mask());
        let barrier_sink = VecFormalEventSink::new(TraceChannel::BARRIER.mask());
        let lifecycle_sink = VecFormalEventSink::from_profile(TraceProfile::Lifecycle);

        for (event, expected_channel, expected_kind) in &cases {
            assert_eq!(event.channel(), *expected_channel);
            assert_eq!(event.kind_name(), *expected_kind);

            let value = serde_json::to_value(event)?;
            assert_eq!(
                value.get("kind").and_then(serde_json::Value::as_str),
                Some(*expected_kind)
            );
            let line = serde_json::to_string(event)?;
            let decoded: FormalTraceEvent = serde_json::from_str(&line)?;
            assert_eq!(&decoded, event);

            ram_sink.record(event.clone());
            hf_sink.record(event.clone());
            barrier_sink.record(event.clone());
            lifecycle_sink.record(event.clone());
        }

        assert_eq!(ram_sink.len(), 2);
        assert_eq!(hf_sink.len(), 2);
        assert_eq!(barrier_sink.len(), 1);
        assert_eq!(lifecycle_sink.len(), 5);

        let ndjson = lifecycle_sink.to_ndjson()?;
        let lines: Vec<&str> = ndjson.lines().collect();
        assert_eq!(lines.len(), cases.len());
        for (line, (expected, _, _)) in lines.iter().zip(&cases) {
            let decoded: FormalTraceEvent = serde_json::from_str(line)?;
            assert_eq!(&decoded, expected);
        }
        Ok(())
    }

    #[test]
    fn m5_topology_fault_signal_triggers_and_search_graph_events_roundtrip_and_respect_masks()
    -> TestResult {
        let cases: Vec<(FormalTraceEvent, TraceChannel, &str)> = vec![
            (
                FormalTraceEvent::TopologyEpochChanged {
                    epoch: 2,
                    link_count: 4,
                    active_routes: 4,
                },
                TraceChannel::NET_FRAMES,
                "topology_epoch_changed",
            ),
            (
                FormalTraceEvent::FaultBinding2pcTransition {
                    binding_id: "net-drop-binding".to_owned(),
                    phase: "prepare".to_owned(),
                    effect_count: 2,
                    poisoned: false,
                },
                TraceChannel::FAULT_SIGNAL,
                "fault_binding_2pc_transition",
            ),
            (
                FormalTraceEvent::FaultMirrorActionSynced {
                    sink_id: "mirrored_fault_action_sink".to_owned(),
                    action_seq: 1,
                    mirrored: true,
                },
                TraceChannel::FAULT_SIGNAL,
                "fault_mirror_action_synced",
            ),
            (
                FormalTraceEvent::TriggerAssertionTransition {
                    assertion_id: "quorum_converges".to_owned(),
                    quantifier: "eventually".to_owned(),
                    from_state: "passing".to_owned(),
                    to_state: "failing".to_owned(),
                    evaluation_boundary: 500,
                },
                TraceChannel::TRIGGERS,
                "trigger_assertion_transition",
            ),
            (
                FormalTraceEvent::EventuallyObligationTransition {
                    obligation_id: "quorum_converges@500".to_owned(),
                    action: "armed".to_owned(),
                    deadline_ticks: 1_500,
                    current_ticks: 500,
                },
                TraceChannel::TRIGGERS,
                "eventually_obligation_transition",
            ),
            (
                FormalTraceEvent::SearchGraphFrontierEvent {
                    node_id: 42,
                    parent_id: Some(7),
                    reduction_kind: "partial_order".to_owned(),
                    pruned: true,
                },
                TraceChannel::SEARCH_GRAPH,
                "search_graph_frontier_event",
            ),
        ];

        let net_sink = VecFormalEventSink::new(TraceChannel::NET_FRAMES.mask());
        let fault_sink = VecFormalEventSink::new(TraceChannel::FAULT_SIGNAL.mask());
        let trigger_sink = VecFormalEventSink::new(TraceChannel::TRIGGERS.mask());
        let search_sink = VecFormalEventSink::new(TraceChannel::SEARCH_GRAPH.mask());
        let engine_verify_sink = VecFormalEventSink::from_profile(TraceProfile::EngineVerify);
        let full_debug_sink = VecFormalEventSink::from_profile(TraceProfile::FullDebug);

        for (event, expected_channel, expected_kind) in &cases {
            assert_eq!(event.channel(), *expected_channel);
            assert_eq!(event.kind_name(), *expected_kind);

            let value = serde_json::to_value(event)?;
            assert_eq!(
                value.get("kind").and_then(serde_json::Value::as_str),
                Some(*expected_kind)
            );
            let line = serde_json::to_string(event)?;
            let decoded: FormalTraceEvent = serde_json::from_str(&line)?;
            assert_eq!(&decoded, event);

            net_sink.record(event.clone());
            fault_sink.record(event.clone());
            trigger_sink.record(event.clone());
            search_sink.record(event.clone());
            engine_verify_sink.record(event.clone());
            full_debug_sink.record(event.clone());
        }

        assert_eq!(net_sink.len(), 1);
        assert_eq!(fault_sink.len(), 2);
        assert_eq!(trigger_sink.len(), 2);
        assert_eq!(search_sink.len(), 1);
        // EngineVerify includes NET_FRAMES, FAULT_SIGNAL, TRIGGERS, and excludes SEARCH_GRAPH.
        assert_eq!(engine_verify_sink.len(), 5);
        assert_eq!(full_debug_sink.len(), 6);

        let ndjson = full_debug_sink.to_ndjson()?;
        let lines: Vec<&str> = ndjson.lines().collect();
        assert_eq!(lines.len(), cases.len());
        for (line, (expected, _, _)) in lines.iter().zip(&cases) {
            let decoded: FormalTraceEvent = serde_json::from_str(line)?;
            assert_eq!(&decoded, expected);
        }
        Ok(())
    }

    #[test]
    fn m6_store_authority_campaign_and_control_events_roundtrip_and_respect_masks() -> TestResult {
        let cases: Vec<(FormalTraceEvent, TraceChannel, &str)> = vec![
            (
                FormalTraceEvent::StoreCompactionTransition {
                    store_id: "packed-store-0".to_owned(),
                    phase: "swapped".to_owned(),
                    epoch: 4,
                    crash_safe: true,
                },
                TraceChannel::STORAGE_GC,
                "store_compaction_transition",
            ),
            (
                FormalTraceEvent::CampaignGcTierTransition {
                    campaign_id: "campaign/alpha".to_owned(),
                    tier: 1,
                    phase: "complete".to_owned(),
                    swept_objects: 12,
                },
                TraceChannel::STORAGE_GC,
                "campaign_gc_tier_transition",
            ),
            (
                FormalTraceEvent::AuthorityAttemptCas {
                    run_id: "lineage/1".to_owned(),
                    attempt_id: "attempt/7".to_owned(),
                    expected_state: "paused_raw".to_owned(),
                    next_state: "checkpoint_promoting".to_owned(),
                    accepted: true,
                },
                TraceChannel::LIFECYCLE,
                "authority_attempt_cas",
            ),
            (
                FormalTraceEvent::SessionLifecycleTransition {
                    session_id: "session/42".to_owned(),
                    from_state: "loaded".to_owned(),
                    to_state: "paused".to_owned(),
                    read_only: false,
                },
                TraceChannel::LIFECYCLE,
                "session_lifecycle_transition",
            ),
            (
                FormalTraceEvent::DebugGatewaySwap {
                    gateway_id: "debug-gateway-0".to_owned(),
                    phase: "commit".to_owned(),
                    generation: 2,
                    atomic: true,
                },
                TraceChannel::LIFECYCLE,
                "debug_gateway_swap",
            ),
            (
                FormalTraceEvent::CampaignFactCommitted {
                    campaign_id: "campaign/alpha".to_owned(),
                    fact_kind: "attempt_admitted".to_owned(),
                    sequence: 9,
                    budget_spent: 3,
                    budget_limit: 16,
                },
                TraceChannel::CAMPAIGN,
                "campaign_fact_committed",
            ),
        ];

        let storage_sink = VecFormalEventSink::new(TraceChannel::STORAGE_GC.mask());
        let lifecycle_only_sink = VecFormalEventSink::new(TraceChannel::LIFECYCLE.mask());
        let campaign_sink = VecFormalEventSink::new(TraceChannel::CAMPAIGN.mask());
        let lifecycle_profile_sink = VecFormalEventSink::from_profile(TraceProfile::Lifecycle);

        for (event, expected_channel, expected_kind) in &cases {
            assert_eq!(event.channel(), *expected_channel);
            assert_eq!(event.kind_name(), *expected_kind);

            let value = serde_json::to_value(event)?;
            assert_eq!(
                value.get("kind").and_then(serde_json::Value::as_str),
                Some(*expected_kind)
            );
            let line = serde_json::to_string(event)?;
            let decoded: FormalTraceEvent = serde_json::from_str(&line)?;
            assert_eq!(&decoded, event);

            storage_sink.record(event.clone());
            lifecycle_only_sink.record(event.clone());
            campaign_sink.record(event.clone());
            lifecycle_profile_sink.record(event.clone());
        }

        assert_eq!(storage_sink.len(), 2);
        assert_eq!(lifecycle_only_sink.len(), 3);
        assert_eq!(campaign_sink.len(), 1);
        // TraceProfile::Lifecycle enables BARRIER, LIFECYCLE, HOT_FORK_CKPT,
        // RAM_PAGING, STORAGE_GC, and CAMPAIGN.
        assert_eq!(lifecycle_profile_sink.len(), 6);

        let ndjson = lifecycle_profile_sink.to_ndjson()?;
        let lines: Vec<&str> = ndjson.lines().collect();
        assert_eq!(lines.len(), cases.len());
        for (line, (expected, _, _)) in lines.iter().zip(&cases) {
            let decoded: FormalTraceEvent = serde_json::from_str(line)?;
            assert_eq!(&decoded, expected);
        }

        // Cross-check crate-local wire encoders against FormalTraceEvent deserialization.
        let store_obs = crucible_store::content_store::PackedCompactionObservation {
            store_id: "packed-store-0".to_owned(),
            phase: "swapped",
            epoch: 4,
            crash_safe: true,
        };
        let decoded_store: FormalTraceEvent =
            serde_json::from_str(&store_obs.to_formal_trace_json())?;
        assert_eq!(decoded_store, cases[0].0);

        let campaign_obs = crucible_campaign::CampaignFactCommitObservation {
            campaign_id: "campaign/alpha".to_owned(),
            fact_kind: "attempt_admitted".to_owned(),
            sequence: 9,
            budget_spent: 3,
            budget_limit: 16,
        };
        let decoded_campaign: FormalTraceEvent =
            serde_json::from_str(&campaign_obs.to_formal_trace_json()?)?;
        assert_eq!(decoded_campaign, cases[5].0);
        Ok(())
    }

    #[test]
    fn formal_sink_slot_isolates_panics_in_mask_constructor_and_record() {
        struct PanicMaskSink;
        impl FormalEventSink for PanicMaskSink {
            fn channel_mask(&self) -> TraceChannelMask {
                panic!("channel_mask boom")
            }

            fn record(&self, _event: FormalTraceEvent) {}
        }

        struct PanicRecordSink;
        impl FormalEventSink for PanicRecordSink {
            fn channel_mask(&self) -> TraceChannelMask {
                TraceChannelMask::ALL
            }

            fn record(&self, _event: FormalTraceEvent) {
                panic!("record boom")
            }
        }

        let mut mask_slot = FormalSinkSlot::none();
        mask_slot.set(Some(Arc::new(PanicMaskSink)));
        assert!(!mask_slot.is_enabled(TraceChannel::LIFECYCLE));
        assert!(format!("{mask_slot:?}").contains("<panicked>"));
        mask_slot.emit(TraceChannel::LIFECYCLE, || {
            panic!("make must not run after panicking channel_mask")
        });

        let mut make_slot = FormalSinkSlot::none();
        make_slot.set(Some(Arc::new(VecFormalEventSink::all())));
        make_slot.emit(TraceChannel::LIFECYCLE, || panic!("make boom"));

        let mut record_slot = FormalSinkSlot::none();
        record_slot.set(Some(Arc::new(PanicRecordSink)));
        record_slot.emit(TraceChannel::LIFECYCLE, || {
            FormalTraceEvent::SessionLifecycleTransition {
                session_id: String::from("session/panic"),
                from_state: String::from("loaded"),
                to_state: String::from("paused"),
                read_only: false,
            }
        });
    }

    #[test]
    fn file_formal_event_sink_appends_filtered_ndjson_and_handles_missing_env() -> TestResult {
        let dir = std::env::temp_dir().join(format!(
            "crucible-formal-trace-file-sink-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let path = dir.join("nested/live-trace.ndjson");

        let sink_a = FileFormalEventSink::open_append(&path, TraceChannel::LIFECYCLE.mask())?;
        sink_a.record(FormalTraceEvent::SessionLifecycleTransition {
            session_id: String::from("s-1"),
            from_state: String::from("loaded"),
            to_state: String::from("paused"),
            read_only: false,
        });
        // Channel outside mask must be ignored.
        sink_a.record(FormalTraceEvent::RamPagingPass {
            node_id: String::from("node-a"),
            paused: true,
            backing_written: true,
            evicted_pages: 4,
            resident_pages: 0,
        });
        drop(sink_a);

        // Reopening appends without truncating earlier lines.
        let sink_b = FileFormalEventSink::open_append(&path, TraceChannel::LIFECYCLE.mask())?;
        sink_b.record(FormalTraceEvent::SessionLifecycleTransition {
            session_id: String::from("s-1"),
            from_state: String::from("paused"),
            to_state: String::from("stopped"),
            read_only: false,
        });
        drop(sink_b);

        let lines: Vec<FormalTraceEvent> = fs::read_to_string(&path)?
            .lines()
            .map(serde_json::from_str)
            .collect::<Result<_, _>>()?;
        let _ = fs::remove_dir_all(&dir);
        assert_eq!(lines.len(), 2);
        assert!(matches!(
            &lines[0],
            FormalTraceEvent::SessionLifecycleTransition { to_state, .. } if to_state == "paused"
        ));
        assert!(matches!(
            &lines[1],
            FormalTraceEvent::SessionLifecycleTransition { to_state, .. } if to_state == "stopped"
        ));

        assert!(
            FileFormalEventSink::from_env_path(
                "CRUCIBLE_TEST_DEFINITELY_UNSET_FORMAL_TRACE_PATH",
                TraceChannel::LIFECYCLE.mask(),
            )
            .is_none()
        );
        Ok(())
    }

    #[test]
    fn fault_engine_events_roundtrip_json_and_map_to_fault_signal_channel() -> TestResult {
        assert_eq!(TraceChannel::ALL.len(), 17);

        let cases: Vec<(FormalTraceEvent, &str)> = vec![
            (
                FormalTraceEvent::FaultEngineCommandTransition {
                    node: String::from("node-0"),
                    sequence: 7,
                    command_kind: 20,
                    phase: 1,
                    prepare_only: true,
                    from_state: String::from("pending"),
                    to_state: String::from("acknowledged"),
                    status: Some(String::from("prepared")),
                    target_icount: 500,
                    ceiling_icount: 500,
                },
                "fault_engine_command_transition",
            ),
            (
                FormalTraceEvent::FaultEngineBoundaryBatch {
                    node: String::from("node-0"),
                    boundary_icount: 500,
                    command_count: 2,
                    canonical_sequences: vec![8, 9],
                    committed: true,
                },
                "fault_engine_boundary_batch",
            ),
            (
                FormalTraceEvent::FaultEngineVmStateEvent {
                    node: String::from("node-0"),
                    op: String::from("save"),
                    active_applying_count: 0,
                    rule_count: 3,
                },
                "fault_engine_vmstate_event",
            ),
        ];

        let fault_sink = VecFormalEventSink::new(TraceChannel::FAULT_SIGNAL.mask());
        let lifecycle_sink = VecFormalEventSink::new(TraceChannel::LIFECYCLE.mask());
        let engine_verify_sink = VecFormalEventSink::from_profile(TraceProfile::EngineVerify);

        for (event, expected_kind) in &cases {
            assert_eq!(event.channel(), TraceChannel::FAULT_SIGNAL);
            assert_eq!(event.kind_name(), *expected_kind);

            let value = serde_json::to_value(event)?;
            assert_eq!(
                value.get("kind").and_then(serde_json::Value::as_str),
                Some(*expected_kind)
            );
            let line = serde_json::to_string(event)?;
            let decoded: FormalTraceEvent = serde_json::from_str(&line)?;
            assert_eq!(&decoded, event);

            fault_sink.record(event.clone());
            lifecycle_sink.record(event.clone());
            engine_verify_sink.record(event.clone());
        }

        assert_eq!(fault_sink.len(), 3);
        assert!(lifecycle_sink.is_empty());
        assert_eq!(engine_verify_sink.len(), 3);

        let ndjson = fault_sink.to_ndjson()?;
        let lines: Vec<&str> = ndjson.lines().collect();
        assert_eq!(lines.len(), cases.len());
        for (line, (expected, _)) in lines.iter().zip(&cases) {
            let decoded: FormalTraceEvent = serde_json::from_str(line)?;
            assert_eq!(&decoded, expected);
        }
        Ok(())
    }

    #[test]
    fn rr_machine_and_clock_model_events_roundtrip_json_and_respect_masks() -> TestResult {
        assert_eq!(TraceChannel::ALL.len(), 17);

        let cases: Vec<(FormalTraceEvent, TraceChannel, &str)> = vec![
            (
                FormalTraceEvent::RrMachineTransition {
                    node: String::from("node-0"),
                    op: String::from("retire"),
                    current_vcpu: 0,
                    cursor_position: 64,
                    switch_quantum: 256,
                    raw_retired: 64,
                    idle_bias: 0,
                    sequence: None,
                },
                TraceChannel::SHMEM_RR,
                "rr_machine_transition",
            ),
            (
                FormalTraceEvent::RrMachineTransition {
                    node: String::from("node-0"),
                    op: String::from("publish_preemption"),
                    current_vcpu: 1,
                    cursor_position: 0,
                    switch_quantum: 256,
                    raw_retired: 256,
                    idle_bias: 128,
                    sequence: Some(1),
                },
                TraceChannel::SHMEM_RR,
                "rr_machine_transition",
            ),
            (
                FormalTraceEvent::ClockModelTransition {
                    node: String::from("node-0"),
                    source: String::from("x86-tsc-vcpu-0"),
                    op: String::from("read"),
                    base_ticks: 10_000,
                    observed_nanos: 1_000_010,
                    monotonicity: String::from("clamp_monotonic"),
                    source_state: String::from("healthy"),
                },
                TraceChannel::FAULT_SIGNAL,
                "clock_model_transition",
            ),
        ];

        let rr_sink = VecFormalEventSink::new(TraceChannel::SHMEM_RR.mask());
        let fault_sink = VecFormalEventSink::new(TraceChannel::FAULT_SIGNAL.mask());
        let lifecycle_sink = VecFormalEventSink::new(TraceChannel::LIFECYCLE.mask());
        let engine_verify_sink = VecFormalEventSink::from_profile(TraceProfile::EngineVerify);

        for (event, expected_channel, expected_kind) in &cases {
            assert_eq!(event.channel(), *expected_channel);
            assert_eq!(event.kind_name(), *expected_kind);

            let value = serde_json::to_value(event)?;
            assert_eq!(
                value.get("kind").and_then(serde_json::Value::as_str),
                Some(*expected_kind)
            );
            let line = serde_json::to_string(event)?;
            let decoded: FormalTraceEvent = serde_json::from_str(&line)?;
            assert_eq!(&decoded, event);

            rr_sink.record(event.clone());
            fault_sink.record(event.clone());
            lifecycle_sink.record(event.clone());
            engine_verify_sink.record(event.clone());
        }

        assert_eq!(rr_sink.len(), 2);
        assert_eq!(fault_sink.len(), 1);
        assert!(lifecycle_sink.is_empty());
        assert_eq!(engine_verify_sink.len(), 3);

        let ndjson = engine_verify_sink.to_ndjson()?;
        let lines: Vec<&str> = ndjson.lines().collect();
        assert_eq!(lines.len(), cases.len());
        for (line, (expected, _, _)) in lines.iter().zip(&cases) {
            let decoded: FormalTraceEvent = serde_json::from_str(line)?;
            assert_eq!(&decoded, expected);
        }
        Ok(())
    }

    #[test]
    fn cpu_fault_slice_transition_roundtrips_json_and_maps_to_fault_signal() -> TestResult {
        assert_eq!(TraceChannel::ALL.len(), 17);
        assert_eq!(TraceChannel::COUNT, 17);

        let cases: Vec<FormalTraceEvent> = vec![
            FormalTraceEvent::CpuFaultSliceTransition {
                node: String::from("node-0"),
                slice: String::from("memory"),
                op: String::from("sync_merkle"),
                vcpu: 0,
                icount: 100,
                detail: String::from("{}"),
            },
            FormalTraceEvent::CpuFaultSliceTransition {
                node: String::from("node-0"),
                slice: String::from("register"),
                op: String::from("reapply_stuck_rules"),
                vcpu: 1,
                icount: 120,
                detail: String::from("{}"),
            },
            FormalTraceEvent::CpuFaultSliceTransition {
                node: String::from("node-0"),
                slice: String::from("interrupt"),
                op: String::from("raise_irq"),
                vcpu: 0,
                icount: 140,
                detail: String::from("{\"line_id\":1}"),
            },
            FormalTraceEvent::CpuFaultSliceTransition {
                node: String::from("node-0"),
                slice: String::from("instruction"),
                op: String::from("translate_tb"),
                vcpu: 0,
                icount: 160,
                detail: String::from(
                    "{\"start_pc\":4096,\"end_pc\":4112,\"enable_goto_tb\":false}",
                ),
            },
        ];

        let fault_sink = VecFormalEventSink::new(TraceChannel::FAULT_SIGNAL.mask());
        let lifecycle_sink = VecFormalEventSink::new(TraceChannel::LIFECYCLE.mask());
        let engine_verify_sink = VecFormalEventSink::from_profile(TraceProfile::EngineVerify);

        for event in &cases {
            assert_eq!(event.channel(), TraceChannel::FAULT_SIGNAL);
            assert_eq!(event.kind_name(), "cpu_fault_slice_transition");

            let value = serde_json::to_value(event)?;
            assert_eq!(
                value.get("kind").and_then(serde_json::Value::as_str),
                Some("cpu_fault_slice_transition")
            );
            let line = serde_json::to_string(event)?;
            let decoded: FormalTraceEvent = serde_json::from_str(&line)?;
            assert_eq!(&decoded, event);

            fault_sink.record(event.clone());
            lifecycle_sink.record(event.clone());
            engine_verify_sink.record(event.clone());
        }

        assert_eq!(fault_sink.len(), 4);
        assert!(lifecycle_sink.is_empty());
        assert_eq!(engine_verify_sink.len(), 4);

        let ndjson = fault_sink.to_ndjson()?;
        let lines: Vec<&str> = ndjson.lines().collect();
        assert_eq!(lines.len(), cases.len());
        for (line, expected) in lines.iter().zip(&cases) {
            let decoded: FormalTraceEvent = serde_json::from_str(line)?;
            assert_eq!(&decoded, expected);
        }
        Ok(())
    }

    #[test]
    fn accelerator_transition_roundtrips_json_and_maps_to_fault_signal() -> TestResult {
        assert_eq!(TraceChannel::ALL.len(), 17);
        assert_eq!(TraceChannel::COUNT, 17);

        let cases: Vec<FormalTraceEvent> = vec![
            FormalTraceEvent::AcceleratorTransition {
                node: String::from("node-0"),
                device: String::from("accelerator-0"),
                op: String::from("submit"),
                sequence: 1,
                job_kind: 1,
                status: 0,
                detail: String::from("{\"class\":\"gpu\",\"service_units\":16}"),
            },
            FormalTraceEvent::AcceleratorTransition {
                node: String::from("node-0"),
                device: String::from("accelerator-0"),
                op: String::from("complete"),
                sequence: 1,
                job_kind: 1,
                status: 0,
                detail: String::from("{\"output_len\":4}"),
            },
            FormalTraceEvent::AcceleratorTransition {
                node: String::from("node-0"),
                device: String::from("accelerator-0"),
                op: String::from("cancel"),
                sequence: 2,
                job_kind: 1,
                status: 6,
                detail: String::from("{}"),
            },
        ];

        let fault_sink = VecFormalEventSink::new(TraceChannel::FAULT_SIGNAL.mask());
        let lifecycle_sink = VecFormalEventSink::new(TraceChannel::LIFECYCLE.mask());
        let engine_verify_sink = VecFormalEventSink::from_profile(TraceProfile::EngineVerify);

        for event in &cases {
            assert_eq!(event.channel(), TraceChannel::FAULT_SIGNAL);
            assert_eq!(event.kind_name(), "accelerator_transition");

            let value = serde_json::to_value(event)?;
            assert_eq!(
                value.get("kind").and_then(serde_json::Value::as_str),
                Some("accelerator_transition")
            );
            let line = serde_json::to_string(event)?;
            let decoded: FormalTraceEvent = serde_json::from_str(&line)?;
            assert_eq!(&decoded, event);

            fault_sink.record(event.clone());
            lifecycle_sink.record(event.clone());
            engine_verify_sink.record(event.clone());
        }

        assert_eq!(fault_sink.len(), 3);
        assert!(lifecycle_sink.is_empty());
        assert_eq!(engine_verify_sink.len(), 3);

        let ndjson = fault_sink.to_ndjson()?;
        let lines: Vec<&str> = ndjson.lines().collect();
        assert_eq!(lines.len(), cases.len());
        for (line, expected) in lines.iter().zip(&cases) {
            let decoded: FormalTraceEvent = serde_json::from_str(line)?;
            assert_eq!(&decoded, expected);
        }
        Ok(())
    }

    #[test]
    fn storage_opportunity_evaluated_event_roundtrips_and_respects_masks() -> TestResult {
        let cases = [
            FormalTraceEvent::StorageOpportunityEvaluated {
                virtual_ticks: 100,
                guest_icount_snapshot: 80,
                request_icount: 100,
                effective_icount: 100,
                same_coordinate_sequence: 0,
                request_sequence: 0,
                phase: String::from("admit"),
                opportunity_id: String::from("0123456789abcdef"),
            },
            FormalTraceEvent::StorageOpportunityEvaluated {
                virtual_ticks: 100,
                guest_icount_snapshot: 80,
                request_icount: 100,
                effective_icount: 100,
                same_coordinate_sequence: 3,
                request_sequence: 0,
                phase: String::from("deliver"),
                opportunity_id: String::from("fedcba9876543210"),
            },
        ];

        let fault_sink = VecFormalEventSink::new(TraceChannel::FAULT_SIGNAL.mask());
        let disk_sink = VecFormalEventSink::new(TraceChannel::DISK_IO.mask());
        let workload_storage_sink = VecFormalEventSink::from_profile(TraceProfile::WorkloadStorage);

        for event in &cases {
            assert_eq!(event.channel(), TraceChannel::FAULT_SIGNAL);
            assert_eq!(event.kind_name(), "storage_opportunity_evaluated");

            let value = serde_json::to_value(event)?;
            assert_eq!(
                value.get("kind").and_then(serde_json::Value::as_str),
                Some("storage_opportunity_evaluated")
            );
            let line = serde_json::to_string(event)?;
            let decoded: FormalTraceEvent = serde_json::from_str(&line)?;
            assert_eq!(&decoded, event);

            fault_sink.record(event.clone());
            disk_sink.record(event.clone());
            workload_storage_sink.record(event.clone());
        }

        assert_eq!(fault_sink.len(), 2);
        assert!(disk_sink.is_empty());
        assert_eq!(workload_storage_sink.len(), 2);
        Ok(())
    }

    #[test]
    fn v2_trace_events_roundtrip_and_route_to_bits_14_through_16() -> TestResult {
        let events = vec![
            (
                FormalTraceEvent::GuestSyscallObserved {
                    virtual_time_ticks: 400,
                    node_id: String::from("node-0"),
                    pid: 123,
                    tid: 123,
                    syscall_nr: 1,
                    syscall_name: String::from("write"),
                    ret_code: 64,
                    arg_summary: String::from("fd=3,len=64"),
                },
                TraceChannel::GUEST_SYSCALLS,
                "guest_syscall_observed",
            ),
            (
                FormalTraceEvent::MemorySafetyObserved {
                    virtual_time_ticks: 450,
                    node_id: String::from("node-0"),
                    detector: String::from("kasan"),
                    violation_kind: String::from("use_after_free"),
                    address_hex: String::from("0xffff888001234000"),
                    access_size: 8,
                    is_write: true,
                    summary: String::from("slab-use-after-free"),
                },
                TraceChannel::MEMORY_SAFETY,
                "memory_safety_observed",
            ),
            (
                FormalTraceEvent::NetStreamEventObserved {
                    virtual_time_ticks: 500,
                    link_id: String::from("lan-0"),
                    src_ip: String::from("10.0.0.1"),
                    src_port: 49152,
                    dst_ip: String::from("10.0.0.2"),
                    dst_port: 8080,
                    protocol: String::from("http2"),
                    event_kind: String::from("h2_frame"),
                    stream_id: 1,
                    seq_num: 100,
                    length_bytes: 32,
                    flags: 4,
                    status_or_code: 1,
                    detail: String::from("HEADERS"),
                },
                TraceChannel::NET_STREAM,
                "net_stream_event_observed",
            ),
        ];

        for (event, expected_channel, expected_kind) in events {
            assert_eq!(event.channel(), expected_channel);
            assert_eq!(event.kind_name(), expected_kind);

            let value = serde_json::to_value(&event)?;
            assert_eq!(
                value.get("kind").and_then(serde_json::Value::as_str),
                Some(expected_kind)
            );
            let encoded = serde_json::to_string(&event)?;
            let decoded: FormalTraceEvent = serde_json::from_str(&encoded)?;
            assert_eq!(decoded, event);
        }

        // Backward-compatibility check: v1 OracleGuidance JSON without
        // `suggested_choices` deserializes cleanly with an empty list.
        let v1_guidance_json = serde_json::json!({
            "abstract_state_key": "beam=beam-0|link=up",
            "transition_kind": "idle",
            "margins": {"bdp_headroom": 4000},
            "fork_interest": {"priority": 100, "tags": ["idle"], "recommended_anchor": false},
            "causally_relevant_seqs": []
        });
        let parsed_v1: OracleGuidance = serde_json::from_value(v1_guidance_json)?;
        assert!(parsed_v1.suggested_choices.is_empty());
        let reencoded = serde_json::to_value(&parsed_v1)?;
        assert!(reencoded.get("suggested_choices").is_none());

        Ok(())
    }

    #[test]
    fn disk_op_observed_extended_fields_power_loss_and_legacy_compat() -> Result<(), Box<dyn Error>>
    {
        let failed_flush = FormalTraceEvent::DiskOpObserved {
            virtual_time_ticks: 250,
            node_id: String::from("node-0"),
            op_kind: String::from("flush"),
            lba: 0,
            len_bytes: 0,
            epoch: 3,
            status_ok: false,
            status_code: 1,
            errno: 5,
            durable_frontier_epoch: 3,
            fua: false,
            payload_prefix_hex: String::new(),
        };
        let fua_write = FormalTraceEvent::DiskOpObserved {
            virtual_time_ticks: 260,
            node_id: String::from("node-0"),
            op_kind: String::from("write"),
            lba: 64,
            len_bytes: 4096,
            epoch: 4,
            status_ok: true,
            status_code: 0,
            errno: 0,
            durable_frontier_epoch: 4,
            fua: true,
            payload_prefix_hex: encode_bounded_hex_prefix(
                &[0xab; 128],
                DEFAULT_DISK_OP_PAYLOAD_PREFIX_BYTES,
            ),
        };
        let power_loss = FormalTraceEvent::disk_power_loss(300, "node-0", 4);

        for event in [&failed_flush, &fua_write, &power_loss] {
            assert_eq!(event.channel(), TraceChannel::DISK_IO);
            assert_eq!(event.kind_name(), "disk_op_observed");
            let json = serde_json::to_string(event)?;
            let decoded: FormalTraceEvent = serde_json::from_str(&json)?;
            assert_eq!(&decoded, event);
        }

        if let FormalTraceEvent::DiskOpObserved {
            payload_prefix_hex, ..
        } = &fua_write
        {
            assert_eq!(
                payload_prefix_hex.len(),
                DEFAULT_DISK_OP_PAYLOAD_PREFIX_BYTES * 2
            );
        }

        // Backward-compatibility: minimal legacy JSON without the 6 extended fields.
        let legacy_json = serde_json::json!({
            "kind": "disk_op_observed",
            "virtual_time_ticks": 200,
            "node_id": "sat-tx",
            "op_kind": "write",
            "lba": 64,
            "len_bytes": 4096,
            "epoch": 1
        });
        let legacy: FormalTraceEvent = serde_json::from_value(legacy_json)?;
        assert_eq!(
            legacy,
            FormalTraceEvent::DiskOpObserved {
                virtual_time_ticks: 200,
                node_id: String::from("sat-tx"),
                op_kind: String::from("write"),
                lba: 64,
                len_bytes: 4096,
                epoch: 1,
                status_ok: true,
                status_code: 0,
                errno: 0,
                durable_frontier_epoch: 0,
                fua: false,
                payload_prefix_hex: String::new(),
            }
        );

        Ok(())
    }
}
