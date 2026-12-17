//! Pure `crucible.formal-oracle.v1` channel, deduplication, guidance, and
//! lineage-pin wire types shared across campaign planning and engine tracing.
//!
//! All types in this module are strictly I/O-free, deterministic, and portable.
//! `crucible-engine::formal_trace` re-exports these exact types so session
//! clients, campaign planners, and CLI argument parsers operate on a single
//! shared vocabulary without conversion layers.
//!
//! # Wire Format (`crucible.formal-oracle.v1`)
//!
//! ```json
//! {
//!   "abstract_state_key": "beam=beam-b|link=up|inflight=critical|hq=1|lq=1|fault=clean",
//!   "transition_kind": "emit_high",
//!   "margins": {"bdp_headroom": 12, "queue_headroom": 4},
//!   "fork_interest": {"priority": 950, "tags": ["near_bdp_cliff", "beam_handoff"], "recommended_anchor": true},
//!   "causally_relevant_seqs": [0, 2, 5]
//! }
//! ```

use std::collections::BTreeMap;
use std::fmt;
use std::ops::{BitAnd, BitAndAssign, BitOr, BitOrAssign};
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::CampaignCodecError;
use crate::codec::{Canonical, Decoder, Encoder};
use crate::policy::{MAX_IDENTIFIER_BYTES, validate_identifier};

/// Maximum number of required channels admitted inside one [`FormalOracleLineagePin`].
const MAX_LINEAGE_REQUIRED_CHANNELS: usize = 64;

/// Independent observation channel in the formal trace bus.
///
/// Each channel maps to a stable bit index (`0..=16`) in [`TraceChannelMask`]
/// so hot paths can test enablement with a single bitmask check before
/// constructing any formal trace event.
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
    /// Structured guest syscall observation events (bit 14).
    GuestSyscalls = 14,
    /// Guest and kernel memory-safety detector alerts (bit 15).
    MemorySafety = 15,
    /// Host-side passive L4/L7 network stream-tap observations (bit 16).
    NetStream = 16,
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
    /// Guest syscalls channel (bit 14).
    pub const GUEST_SYSCALLS: Self = Self::GuestSyscalls;
    /// Memory safety detector channel (bit 15).
    pub const MEMORY_SAFETY: Self = Self::MemorySafety;
    /// Host-side passive L4/L7 network stream-tap channel (bit 16).
    pub const NET_STREAM: Self = Self::NetStream;

    /// Total number of defined trace channels.
    pub const COUNT: usize = 17;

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
        Self::GuestSyscalls,
        Self::MemorySafety,
        Self::NetStream,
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
            "guest_syscalls" | "guest-syscalls" => Some(Self::GuestSyscalls),
            "memory_safety" | "memory-safety" => Some(Self::MemorySafety),
            "net_stream" | "net-stream" => Some(Self::NetStream),
            _ => None,
        }
    }

    /// Decodes a channel from its stable bit index (`0..=16`).
    #[must_use]
    pub const fn from_bit_index(index: u8) -> Option<Self> {
        match index {
            0 => Some(Self::Barrier),
            1 => Some(Self::Lifecycle),
            2 => Some(Self::HotForkCkpt),
            3 => Some(Self::RamPaging),
            4 => Some(Self::StorageGc),
            5 => Some(Self::Campaign),
            6 => Some(Self::ShmemRr),
            7 => Some(Self::Scheduler),
            8 => Some(Self::NetFrames),
            9 => Some(Self::DiskIo),
            10 => Some(Self::FaultSignal),
            11 => Some(Self::Triggers),
            12 => Some(Self::GuestMarkers),
            13 => Some(Self::SearchGraph),
            14 => Some(Self::GuestSyscalls),
            15 => Some(Self::MemorySafety),
            16 => Some(Self::NetStream),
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
            Self::GuestSyscalls => "guest_syscalls",
            Self::MemorySafety => "memory_safety",
            Self::NetStream => "net_stream",
        }
    }

    /// Returns the stable bit index (`0..=16`) for this channel.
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

/// Error returned when parsing an unknown formal trace or guidance wire name.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
#[error("unknown formal trace {kind} `{input}`")]
pub struct ParseTraceNameError {
    /// Kind of name that failed to parse (`"channel"`, `"profile"`, `"encoding"`, or `"dedup_mode"`).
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

impl Canonical for TraceChannel {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.u8(self.bit_index());
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, CampaignCodecError> {
        let tag = decoder.u8()?;
        Self::from_bit_index(tag).ok_or(CampaignCodecError::UnknownTag {
            kind: "formal-trace-channel",
            tag,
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

    /// Mask with every defined [`TraceChannel`] enabled (bits `0..=16`).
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

/// One channel requirement declared by an oracle during capability handshake.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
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

impl Canonical for ChannelRequirement {
    fn encode(&self, encoder: &mut Encoder) {
        self.channel.encode(encoder);
        self.min_payload_bytes.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, CampaignCodecError> {
        let channel = TraceChannel::decode(decoder)?;
        let min_payload_bytes = u32::decode(decoder)?;
        if min_payload_bytes > 0 && !channel.is_payload_bearing() {
            return Err(CampaignCodecError::InvalidValue {
                reason: "non-payload trace channel has nonzero min_payload_bytes",
            });
        }
        Ok(Self {
            channel,
            min_payload_bytes,
        })
    }
}

/// Semantic abstract-state deduplication mode for Lean-guided exploration.
///
/// Defaults to [`Self::Soft`]: revisited abstract state keys are deprioritized
/// via a deterministic fixed-point PUCT penalty without ever pruning concrete
/// branches, preserving completeness for implementation-level bugs that share
/// one abstract state key.
#[derive(
    Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum AbstractDedupMode {
    /// Penalizes revisited abstract state keys without pruning concrete branches.
    #[default]
    Soft,
    /// Prunes candidate branches whose abstract state key has already been visited.
    Hard,
}

impl AbstractDedupMode {
    /// Parses a deduplication mode name in canonical `snake_case`.
    #[must_use]
    pub fn parse_name(name: &str) -> Option<Self> {
        match name {
            "soft" => Some(Self::Soft),
            "hard" => Some(Self::Hard),
            _ => None,
        }
    }

    /// Returns the canonical `snake_case` wire name for this mode.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Soft => "soft",
            Self::Hard => "hard",
        }
    }
}

impl fmt::Display for AbstractDedupMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for AbstractDedupMode {
    type Err = ParseTraceNameError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse_name(s).ok_or_else(|| ParseTraceNameError {
            kind: "dedup_mode",
            input: s.to_owned(),
        })
    }
}

impl Canonical for AbstractDedupMode {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.u8(match self {
            Self::Soft => 0,
            Self::Hard => 1,
        });
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, CampaignCodecError> {
        match decoder.u8()? {
            0 => Ok(Self::Soft),
            1 => Ok(Self::Hard),
            tag => Err(CampaignCodecError::UnknownTag {
                kind: "abstract-dedup-mode",
                tag,
            }),
        }
    }
}

/// Fork-anchor priority and semantic classification emitted by a formal oracle.
#[derive(Clone, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub struct ForkInterest {
    /// Deterministic priority score (higher indicates a more valuable fork anchor).
    #[serde(default)]
    pub priority: u32,
    /// Semantic tags classifying why this state is high leverage (for example
    /// `"beam_handoff"` or `"near_bdp_cliff"`).
    #[serde(default)]
    pub tags: Vec<String>,
    /// Whether the oracle recommends retaining this state as a hot-fork anchor.
    #[serde(default)]
    pub recommended_anchor: bool,
}

/// One candidate controllable decision submitted to `score_choices` over
/// `crucible.formal-oracle.v2`.
#[derive(Clone, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub struct ChoiceCandidate {
    /// Decision family (for example `"fault_injection"` or `"packet_duplicate"`).
    pub decision_kind: String,
    /// Target fault binding, link, or node identifier.
    #[serde(default)]
    pub binding_or_node: String,
    /// Serialized candidate value or action label.
    pub candidate_value: String,
}

/// One action-conditioned suggested choice with a deterministic fixed-point
/// prior in millionths (`0..=1_000_000`), emitted either inside
/// [`OracleGuidance::suggested_choices`] or by `score_choices` over
/// `crucible.formal-oracle.v2`.
#[derive(Clone, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub struct SuggestedChoice {
    /// Decision family matching [`ChoiceCandidate::decision_kind`].
    pub decision_kind: String,
    /// Target fault binding, link, or node identifier.
    #[serde(default)]
    pub binding_or_node: String,
    /// Serialized candidate value or action label.
    pub candidate_value: String,
    /// Deterministic fixed-point prior score in millionths (`1_000_000` == 1.0).
    #[serde(default)]
    pub prior_micros: u64,
    /// Short machine-readable rationale explaining the assigned prior.
    #[serde(default)]
    pub reason: String,
}

/// Per-step search guidance emitted by a Lean formal oracle over
/// `crucible.formal-oracle.v2` (and backward-compatible `v1`).
#[derive(Clone, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub struct OracleGuidance {
    /// Canonical abstract-state equivalence key used for semantic coverage and
    /// soft/hard deduplication.
    #[serde(default)]
    pub abstract_state_key: String,
    /// Canonical name of the protocol transition that produced this state.
    #[serde(default)]
    pub transition_kind: String,
    /// Signed integer safety-invariant headroom margins keyed by invariant name.
    /// Smaller values indicate closer proximity to an invariant cliff.
    #[serde(default)]
    pub margins: BTreeMap<String, i64>,
    /// Fork-anchor priority, tags, and recommendation for hot-fork pools.
    #[serde(default)]
    pub fork_interest: ForkInterest,
    /// Sequence indices of causally relevant predecessor events for minimization.
    #[serde(default)]
    pub causally_relevant_seqs: Vec<u64>,
    /// Optional action-conditioned suggested choices (`v2`; omitted when empty).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub suggested_choices: Vec<SuggestedChoice>,
}

/// Deterministic adversarial seed prefix exported by a formal oracle via
/// `{"op": "query", "field": "adversarial_seeds"}`.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct AdversarialSeed {
    /// Stable identifier for this adversarial seed.
    pub seed_id: String,
    /// Name of the safety invariant stressed by this seed.
    pub target_invariant: String,
    /// Semantic search tags associated with this seed.
    #[serde(default)]
    pub tags: Vec<String>,
    /// Canonical JSON trace event prefix steering the workload toward the target cliff.
    #[serde(default)]
    pub events: Vec<Value>,
}

/// Immutable formal-oracle compatibility pin committed inside [`crate::CampaignLineage`].
///
/// Pinning the oracle digest, required trace channels, and semantic deduplication
/// mode ensures two guided campaigns or resumed workers never mix incompatible
/// oracle specifications or deduplication semantics under one lineage identity.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub struct FormalOracleLineagePin {
    /// Content digest advertised by the formal oracle during `hello`.
    pub oracle_digest: String,
    /// Required trace channels and minimum payload prefix bytes declared by the oracle.
    #[serde(default)]
    pub required_channels: Vec<ChannelRequirement>,
    /// Active semantic abstract-state deduplication mode (`soft` by default).
    #[serde(default)]
    pub dedup_mode: AbstractDedupMode,
}

impl FormalOracleLineagePin {
    /// Builds a validated, canonically ordered formal-oracle lineage pin.
    ///
    /// Duplicate channel requirements are collapsed by taking the maximum
    /// `min_payload_bytes` per channel, then sorted in ascending
    /// [`TraceChannel`] order so canonical bytes are independent of input order.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError::InvalidValue`] if `oracle_digest` is empty
    /// or oversized, if `required_channels` exceeds the static bound, or if a
    /// non-payload channel demands nonzero payload bytes.
    pub fn new(
        oracle_digest: impl Into<String>,
        required_channels: Vec<ChannelRequirement>,
        dedup_mode: AbstractDedupMode,
    ) -> Result<Self, CampaignCodecError> {
        let oracle_digest = oracle_digest.into();
        validate_identifier(&oracle_digest, "formal oracle digest is invalid")?;
        if required_channels.len() > MAX_LINEAGE_REQUIRED_CHANNELS {
            return Err(CampaignCodecError::LimitExceeded {
                limit: "formal-oracle-required-channel-count",
            });
        }

        let mut canonical_map: BTreeMap<TraceChannel, u32> = BTreeMap::new();
        for req in required_channels {
            if req.min_payload_bytes > 0 && !req.channel.is_payload_bearing() {
                return Err(CampaignCodecError::InvalidValue {
                    reason: "non-payload trace channel has nonzero min_payload_bytes",
                });
            }
            canonical_map
                .entry(req.channel)
                .and_modify(|existing| *existing = (*existing).max(req.min_payload_bytes))
                .or_insert(req.min_payload_bytes);
        }

        let canonical_channels = canonical_map
            .into_iter()
            .map(|(channel, min_payload_bytes)| ChannelRequirement {
                channel,
                min_payload_bytes,
            })
            .collect();

        Ok(Self {
            oracle_digest,
            required_channels: canonical_channels,
            dedup_mode,
        })
    }

    /// Validates this pin and returns a canonically normalized copy.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] if any field violates lineage invariants.
    pub fn validated(&self) -> Result<Self, CampaignCodecError> {
        Self::new(
            self.oracle_digest.clone(),
            self.required_channels.clone(),
            self.dedup_mode,
        )
    }
}

impl Canonical for FormalOracleLineagePin {
    fn encode(&self, encoder: &mut Encoder) {
        self.oracle_digest.encode(encoder);
        let mut canonical_map: BTreeMap<TraceChannel, u32> = BTreeMap::new();
        for req in &self.required_channels {
            canonical_map
                .entry(req.channel)
                .and_modify(|existing| *existing = (*existing).max(req.min_payload_bytes))
                .or_insert(req.min_payload_bytes);
        }
        let canonical_channels: Vec<ChannelRequirement> = canonical_map
            .into_iter()
            .map(|(channel, min_payload_bytes)| ChannelRequirement {
                channel,
                min_payload_bytes,
            })
            .collect();
        canonical_channels.encode(encoder);
        self.dedup_mode.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, CampaignCodecError> {
        let oracle_digest =
            decoder.string_bounded(MAX_IDENTIFIER_BYTES, "formal-oracle-digest-bytes")?;
        let required_channels = decoder.sequence_bounded(
            MAX_LINEAGE_REQUIRED_CHANNELS,
            "formal-oracle-required-channel-count",
            ChannelRequirement::decode,
        )?;
        let dedup_mode = AbstractDedupMode::decode(decoder)?;
        Self::new(oracle_digest, required_channels, dedup_mode)
    }
}

/// Fail-closed mismatch returned when comparing a [`crate::CampaignLineage`]'s
/// pinned formal oracle against an active runtime oracle configuration.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum FormalOracleLineageMismatch {
    /// The campaign lineage is unguided (`formal_oracle = None`) but an oracle pin was supplied.
    #[error("unguided campaign lineage cannot accept formal oracle pin `{actual_digest}`")]
    UnexpectedOraclePin {
        /// Digest of the unexpected active oracle.
        actual_digest: String,
    },
    /// The campaign lineage requires a formal oracle pin, but none is active.
    #[error("campaign lineage requires formal oracle `{expected_digest}`, but none is attached")]
    MissingOraclePin {
        /// Digest pinned by the campaign lineage.
        expected_digest: String,
    },
    /// The active oracle's content digest differs from the lineage pin.
    #[error(
        "formal oracle digest mismatch: lineage pins `{expected}`, active oracle advertised `{actual}`"
    )]
    OracleDigestMismatch {
        /// Digest pinned by the campaign lineage.
        expected: String,
        /// Digest advertised by the active oracle.
        actual: String,
    },
    /// The active oracle's required trace channels differ from the lineage pin.
    #[error("formal oracle required trace channels do not match the pinned campaign lineage")]
    RequiredChannelsMismatch {
        /// Channels pinned by the campaign lineage.
        expected: Vec<ChannelRequirement>,
        /// Channels declared by the active oracle.
        actual: Vec<ChannelRequirement>,
    },
    /// The active deduplication mode differs from the lineage pin.
    #[error(
        "formal oracle abstract dedup mode mismatch: lineage pins `{expected}`, active mode is `{actual}`"
    )]
    DedupModeMismatch {
        /// Mode pinned by the campaign lineage.
        expected: AbstractDedupMode,
        /// Active runtime deduplication mode.
        actual: AbstractDedupMode,
    },
}
