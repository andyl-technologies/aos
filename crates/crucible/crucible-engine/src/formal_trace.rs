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

use std::fmt;
use std::ops::{BitAnd, BitAndAssign, BitOr, BitOrAssign};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::str::FromStr;
use std::sync::{Arc, Mutex, PoisonError};

use serde::{Deserialize, Serialize};

/// Stable schema identifier for JSON-encoded formal oracle traces.
pub const FORMAL_ORACLE_SCHEMA_VERSION: &str = "crucible.formal-oracle.v1";

/// Default network frame payload prefix capture length for workload profiles.
pub const DEFAULT_NET_PAYLOAD_PREFIX_BYTES: u32 = 256;

/// Default disk I/O payload prefix capture length for workload profiles.
pub const DEFAULT_DISK_PAYLOAD_PREFIX_BYTES: u32 = 512;

/// Default payload prefix capture length for [`TraceProfile::FullDebug`].
pub const FULL_DEBUG_PAYLOAD_PREFIX_BYTES: u32 = 4096;

/// Independent observation channel in the formal trace bus.
///
/// Each channel maps to a stable bit index (`0..=13`) in [`TraceChannelMask`]
/// so hot paths can test enablement with a single bitmask check before
/// constructing any [`FormalTraceEvent`].
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum TraceChannel {
    /// Whole-world multi-node activation barrier transitions (bit 0).
    Barrier = 0,
    /// World and node lifecycle orchestration transitions (bit 1).
    Lifecycle = 1,
    /// Hot-fork and checkpoint capture/restore transitions (bit 2).
    HotForkCkpt = 2,
    /// Deterministic RAM paging and fault transitions (bit 3).
    RamPaging = 3,
    /// Storage garbage collection and blob retention transitions (bit 4).
    StorageGc = 4,
    /// Campaign selection and exploration branch transitions (bit 5).
    Campaign = 5,
    /// Shared-memory record/replay ring transitions (bit 6).
    ShmemRr = 6,
    /// Deterministic scheduler horizon and quantum transitions (bit 7).
    Scheduler = 7,
    /// Network frame emission, delivery, and drop transitions (bit 8).
    NetFrames = 8,
    /// Block and storage disk I/O transitions (bit 9).
    DiskIo = 9,
    /// Fault injection and signal delivery transitions (bit 10).
    FaultSignal = 10,
    /// Event-graph trigger condition and action transitions (bit 11).
    Triggers = 11,
    /// Guest-emitted semantic and assertion markers (bit 12).
    GuestMarkers = 12,
    /// Temporal search-graph frontier and expansion transitions (bit 13).
    SearchGraph = 13,
}

impl TraceChannel {
    /// Whole-world activation barrier channel (bit 0).
    pub const BARRIER: Self = Self::Barrier;
    /// World and node lifecycle channel (bit 1).
    pub const LIFECYCLE: Self = Self::Lifecycle;
    /// Hot-fork and checkpoint channel (bit 2).
    pub const HOT_FORK_CKPT: Self = Self::HotForkCkpt;
    /// RAM paging channel (bit 3).
    pub const RAM_PAGING: Self = Self::RamPaging;
    /// Storage GC channel (bit 4).
    pub const STORAGE_GC: Self = Self::StorageGc;
    /// Campaign channel (bit 5).
    pub const CAMPAIGN: Self = Self::Campaign;
    /// Shared-memory record/replay channel (bit 6).
    pub const SHMEM_RR: Self = Self::ShmemRr;
    /// Scheduler channel (bit 7).
    pub const SCHEDULER: Self = Self::Scheduler;
    /// Network frames channel (bit 8).
    pub const NET_FRAMES: Self = Self::NetFrames;
    /// Disk I/O channel (bit 9).
    pub const DISK_IO: Self = Self::DiskIo;
    /// Fault signal channel (bit 10).
    pub const FAULT_SIGNAL: Self = Self::FaultSignal;
    /// Triggers channel (bit 11).
    pub const TRIGGERS: Self = Self::Triggers;
    /// Guest markers channel (bit 12).
    pub const GUEST_MARKERS: Self = Self::GuestMarkers;
    /// Search graph channel (bit 13).
    pub const SEARCH_GRAPH: Self = Self::SearchGraph;

    /// Total number of defined trace channels.
    pub const COUNT: usize = 14;

    /// Every defined [`TraceChannel`] in ascending bit-index order.
    pub const ALL: [Self; Self::COUNT] = [
        Self::Barrier,
        Self::Lifecycle,
        Self::HotForkCkpt,
        Self::RamPaging,
        Self::StorageGc,
        Self::Campaign,
        Self::ShmemRr,
        Self::Scheduler,
        Self::NetFrames,
        Self::DiskIo,
        Self::FaultSignal,
        Self::Triggers,
        Self::GuestMarkers,
        Self::SearchGraph,
    ];

    /// Parses a channel name in canonical `snake_case` or `kebab-case`.
    #[must_use]
    pub fn parse_name(name: &str) -> Option<Self> {
        match name {
            "barrier" => Some(Self::Barrier),
            "lifecycle" => Some(Self::Lifecycle),
            "hot_fork_ckpt" | "hot-fork-ckpt" => Some(Self::HotForkCkpt),
            "ram_paging" | "ram-paging" => Some(Self::RamPaging),
            "storage_gc" | "storage-gc" => Some(Self::StorageGc),
            "campaign" => Some(Self::Campaign),
            "shmem_rr" | "shmem-rr" => Some(Self::ShmemRr),
            "scheduler" => Some(Self::Scheduler),
            "net_frames" | "net-frames" => Some(Self::NetFrames),
            "disk_io" | "disk-io" => Some(Self::DiskIo),
            "fault_signal" | "fault-signal" => Some(Self::FaultSignal),
            "triggers" => Some(Self::Triggers),
            "guest_markers" | "guest-markers" => Some(Self::GuestMarkers),
            "search_graph" | "search-graph" => Some(Self::SearchGraph),
            _ => None,
        }
    }

    /// Returns the canonical `snake_case` wire name for this channel.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Barrier => "barrier",
            Self::Lifecycle => "lifecycle",
            Self::HotForkCkpt => "hot_fork_ckpt",
            Self::RamPaging => "ram_paging",
            Self::StorageGc => "storage_gc",
            Self::Campaign => "campaign",
            Self::ShmemRr => "shmem_rr",
            Self::Scheduler => "scheduler",
            Self::NetFrames => "net_frames",
            Self::DiskIo => "disk_io",
            Self::FaultSignal => "fault_signal",
            Self::Triggers => "triggers",
            Self::GuestMarkers => "guest_markers",
            Self::SearchGraph => "search_graph",
        }
    }

    /// Returns the stable bit index (`0..=13`) for this channel.
    #[must_use]
    pub const fn bit_index(self) -> u8 {
        self as u8
    }

    /// Returns the single-bit mask representation (`1_u64 << bit_index`).
    #[must_use]
    pub const fn bit(self) -> u64 {
        1_u64 << (self as u8)
    }

    /// Converts this channel into a singleton [`TraceChannelMask`].
    #[must_use]
    pub const fn mask(self) -> TraceChannelMask {
        TraceChannelMask::from_channel(self)
    }

    /// Reports whether this channel carries variable-length payload prefixes.
    #[must_use]
    pub const fn is_payload_bearing(self) -> bool {
        matches!(self, Self::NetFrames | Self::DiskIo)
    }
}

impl fmt::Display for TraceChannel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Error returned when parsing an unknown [`TraceChannel`] or [`TraceProfile`] name.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
#[error("unknown formal trace {kind} `{input}`")]
pub struct ParseTraceNameError {
    /// Kind of name that failed to parse (`"channel"` or `"profile"`).
    pub kind: &'static str,
    /// Unrecognized input string.
    pub input: String,
}

impl FromStr for TraceChannel {
    type Err = ParseTraceNameError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse_name(s).ok_or_else(|| ParseTraceNameError {
            kind: "channel",
            input: s.to_owned(),
        })
    }
}

/// Bitmask of enabled [`TraceChannel`] values backed by a `u64`.
#[derive(
    Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize,
)]
#[serde(transparent)]
pub struct TraceChannelMask(u64);

impl TraceChannelMask {
    /// Empty mask with all channels disabled.
    pub const EMPTY: Self = Self(0);

    /// Mask with every defined [`TraceChannel`] enabled (bits `0..=13`).
    pub const ALL: Self = Self((1_u64 << TraceChannel::COUNT) - 1);

    /// Constructs a mask from raw bits, clearing any bits beyond defined channels.
    #[must_use]
    pub const fn from_bits_truncate(bits: u64) -> Self {
        Self(bits & Self::ALL.0)
    }

    /// Constructs a mask from raw bits only when no undefined bits are set.
    #[must_use]
    pub const fn from_bits(bits: u64) -> Option<Self> {
        if (bits & !Self::ALL.0) == 0 {
            Some(Self(bits))
        } else {
            None
        }
    }

    /// Constructs a mask enabling exactly one channel.
    #[must_use]
    pub const fn from_channel(channel: TraceChannel) -> Self {
        Self(channel.bit())
    }

    /// Returns the raw `u64` bit representation.
    #[must_use]
    pub const fn bits(self) -> u64 {
        self.0
    }

    /// Reports whether no channels are enabled.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Reports whether `channel` is enabled in this mask.
    #[must_use]
    pub const fn contains(self, channel: TraceChannel) -> bool {
        (self.0 & channel.bit()) != 0
    }

    /// Reports whether every channel enabled in `other` is also enabled in `self`.
    #[must_use]
    pub const fn contains_all(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    /// Returns a copy of `self` with `channel` enabled.
    #[must_use]
    pub const fn with(self, channel: TraceChannel) -> Self {
        Self(self.0 | channel.bit())
    }

    /// Returns a copy of `self` with `channel` disabled.
    #[must_use]
    pub const fn without(self, channel: TraceChannel) -> Self {
        Self(self.0 & !channel.bit())
    }

    /// Returns the bitwise union of `self` and `other`.
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Returns the bitwise intersection of `self` and `other`.
    #[must_use]
    pub const fn intersection(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }

    /// Returns channels present in `self` and absent in `other`.
    #[must_use]
    pub const fn difference(self, other: Self) -> Self {
        Self(self.0 & !other.0)
    }

    /// Enables `channel` in place.
    pub fn insert(&mut self, channel: TraceChannel) {
        self.0 |= channel.bit();
    }

    /// Disables `channel` in place.
    pub fn remove(&mut self, channel: TraceChannel) {
        self.0 &= !channel.bit();
    }

    /// Iterates over enabled channels in deterministic ascending bit order.
    pub fn channels(self) -> impl Iterator<Item = TraceChannel> {
        TraceChannel::ALL
            .into_iter()
            .filter(move |channel| self.contains(*channel))
    }
}

impl BitOr for TraceChannelMask {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self::Output {
        self.union(rhs)
    }
}

impl BitOr<TraceChannel> for TraceChannelMask {
    type Output = Self;

    fn bitor(self, rhs: TraceChannel) -> Self::Output {
        self.with(rhs)
    }
}

impl BitOrAssign for TraceChannelMask {
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

impl BitOrAssign<TraceChannel> for TraceChannelMask {
    fn bitor_assign(&mut self, rhs: TraceChannel) {
        self.insert(rhs);
    }
}

impl BitAnd for TraceChannelMask {
    type Output = Self;

    fn bitand(self, rhs: Self) -> Self::Output {
        self.intersection(rhs)
    }
}

impl BitAndAssign for TraceChannelMask {
    fn bitand_assign(&mut self, rhs: Self) {
        self.0 &= rhs.0;
    }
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

/// One channel requirement declared by an oracle during capability handshake.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ChannelRequirement {
    /// Formal trace channel required or optionally consumed by the oracle.
    pub channel: TraceChannel,
    /// Minimum leading payload bytes required on payload-bearing channels
    /// (`net_frames`, `disk_io`); `0` when no payload prefix is needed.
    #[serde(default)]
    pub min_payload_bytes: u32,
}

impl ChannelRequirement {
    /// Builds a channel requirement with zero payload prefix bytes.
    #[must_use]
    pub const fn channel_only(channel: TraceChannel) -> Self {
        Self {
            channel,
            min_payload_bytes: 0,
        }
    }

    /// Builds a channel requirement with an explicit minimum payload prefix.
    #[must_use]
    pub const fn with_min_payload_bytes(channel: TraceChannel, min_payload_bytes: u32) -> Self {
        Self {
            channel,
            min_payload_bytes,
        }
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
        /// Canonical operation kind (`"read"`, `"write"`, `"flush"`, `"discard"`, etc.).
        op_kind: String,
        /// Logical block address targeted by the operation.
        lba: u64,
        /// Byte length of the operation.
        len_bytes: u32,
        /// Monotonic storage or crash-consistency epoch.
        epoch: u64,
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
}

impl FormalTraceEvent {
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
            | Self::BarrierShutDown { .. } => TraceChannel::BARRIER,
            Self::ShmemSlotSnapshot { .. }
            | Self::RrBoundaryTransition { .. }
            | Self::ControlLifecycleTransition { .. } => TraceChannel::SHMEM_RR,
            Self::SchedulerPick { .. }
            | Self::SchedulerCommit { .. }
            | Self::SchedulerAdmissionReplan { .. }
            | Self::SchedulerHeldStop { .. }
            | Self::SchedulerRunJournalSealed { .. } => TraceChannel::SCHEDULER,
            Self::NetFrameObserved { .. } | Self::LinkStateChanged { .. } => {
                TraceChannel::NET_FRAMES
            }
            Self::DiskOpObserved { .. } => TraceChannel::DISK_IO,
            Self::NodeLifecycleObserved { .. } => TraceChannel::LIFECYCLE,
            Self::AppliedFaultObserved { .. } => TraceChannel::FAULT_SIGNAL,
            Self::GuestMarkerObserved { .. } => TraceChannel::GUEST_MARKERS,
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
        }
    }
}

/// Cloneable, `Debug`-compatible slot holding an optional [`FormalEventSink`].
///
/// Centralizes channel-mask gating and panic isolation (`catch_unwind`) so
/// engine components incur zero allocation and zero perturbation when no sink
/// is attached or when the target channel is disabled.
#[derive(Clone, Default)]
pub(crate) struct FormalSinkSlot {
    sink: Option<Arc<dyn FormalEventSink>>,
}

impl fmt::Debug for FormalSinkSlot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.sink {
            Some(sink) => f
                .debug_struct("FormalSinkSlot")
                .field("mask", &sink.channel_mask())
                .finish(),
            None => f.write_str("FormalSinkSlot(None)"),
        }
    }
}

impl FormalSinkSlot {
    /// Creates an empty slot with no attached sink.
    pub(crate) const fn none() -> Self {
        Self { sink: None }
    }

    /// Replaces or clears the attached sink.
    pub(crate) fn set(&mut self, sink: Option<Arc<dyn FormalEventSink>>) {
        self.sink = sink;
    }

    /// Returns a cloned handle to the currently attached sink, if any.
    pub(crate) fn cloned_sink(&self) -> Option<Arc<dyn FormalEventSink>> {
        self.sink.as_ref().map(Arc::clone)
    }

    /// Emits a lazily constructed [`FormalTraceEvent`] if a sink is attached
    /// and enables `channel`, isolating any sink panic via `catch_unwind`.
    #[inline]
    pub(crate) fn emit(&self, channel: TraceChannel, make: impl FnOnce() -> FormalTraceEvent) {
        let Some(sink) = &self.sink else {
            return;
        };
        if !sink.channel_mask().contains(channel) {
            return;
        }
        let event = make();
        let _ = catch_unwind(AssertUnwindSafe(|| sink.record(event)));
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

#[cfg(test)]
mod tests {
    use std::error::Error;

    use super::*;

    type TestResult = Result<(), Box<dyn Error>>;

    #[test]
    fn all_14_channels_have_distinct_bits_and_parse_snake_and_kebab_names() -> TestResult {
        assert_eq!(TraceChannel::ALL.len(), 14);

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
        assert_eq!(TraceChannelMask::from_bits(1_u64 << 14), None);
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
}
