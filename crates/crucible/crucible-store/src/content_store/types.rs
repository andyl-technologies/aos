//! Core content-identity, range, capability, placement, and mutable-ref types.

use std::fmt;

use super::blob::{BlobSource, digest_source};
use super::error::StoreError;

const CONTENT_ID_DOMAIN: &[u8] = b"crucible.content-object.v1";

/// Maximum authoritative references returned by one ordinary namespace scan.
pub const MAX_REF_SCAN_PAGE_ITEMS: usize = 256;

/// Maximum authoritative namespace entries inspected by one scan operation.
pub const MAX_REF_SCAN_VISITS: u64 = 65_536;

/// Identifies the semantic kind of one logical content object.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ObjectKind {
    /// Canonical campaign fact or command record.
    CampaignFact,
    /// Immutable campaign snapshot.
    CampaignSnapshot,
    /// Persistent Merkle collection node.
    MerkleNode,
    /// Scenario definition or referenced immutable scenario artifact.
    Scenario,
    /// Canonical scenario configuration and schedule artifact.
    Configuration,
    /// Campaign policy, planner artifact, or planner state.
    Policy,
    /// Exact checkpoint manifest.
    ExactManifest,
    /// Logical guest RAM page or extent.
    RamExtent,
    /// Logical disk page or extent.
    DiskExtent,
    /// Opaque device or QEMU VMState artifact.
    DeviceState,
    /// Canonical observation or measurement object.
    Observation,
    /// Finding or self-contained reproduction artifact.
    Finding,
    /// Rebuildable projection such as frontier, coverage, or statistics.
    Projection,
    /// Log or trace artifact.
    Trace,
}

impl ObjectKind {
    /// Returns the stable wire and path tag for this object kind.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CampaignFact => "campaign-fact",
            Self::CampaignSnapshot => "campaign-snapshot",
            Self::MerkleNode => "merkle-node",
            Self::Scenario => "scenario",
            Self::Configuration => "configuration",
            Self::Policy => "policy",
            Self::ExactManifest => "exact-manifest",
            Self::RamExtent => "ram-extent",
            Self::DiskExtent => "disk-extent",
            Self::DeviceState => "device-state",
            Self::Observation => "observation",
            Self::Finding => "finding",
            Self::Projection => "projection",
            Self::Trace => "trace",
        }
    }

    fn parse(value: &str) -> Option<Self> {
        match value {
            "campaign-fact" => Some(Self::CampaignFact),
            "campaign-snapshot" => Some(Self::CampaignSnapshot),
            "merkle-node" => Some(Self::MerkleNode),
            "scenario" => Some(Self::Scenario),
            "configuration" => Some(Self::Configuration),
            "policy" => Some(Self::Policy),
            "exact-manifest" => Some(Self::ExactManifest),
            "ram-extent" => Some(Self::RamExtent),
            "disk-extent" => Some(Self::DiskExtent),
            "device-state" => Some(Self::DeviceState),
            "observation" => Some(Self::Observation),
            "finding" => Some(Self::Finding),
            "projection" => Some(Self::Projection),
            "trace" => Some(Self::Trace),
            _ => None,
        }
    }

    pub(crate) const fn to_tag(self) -> u8 {
        match self {
            Self::CampaignFact => 0,
            Self::CampaignSnapshot => 1,
            Self::MerkleNode => 2,
            Self::Scenario => 3,
            Self::Configuration => 4,
            Self::Policy => 5,
            Self::ExactManifest => 6,
            Self::RamExtent => 7,
            Self::DiskExtent => 8,
            Self::DeviceState => 9,
            Self::Observation => 10,
            Self::Finding => 11,
            Self::Projection => 12,
            Self::Trace => 13,
        }
    }

    pub(crate) const fn from_tag(tag: u8) -> Option<Self> {
        match tag {
            0 => Some(Self::CampaignFact),
            1 => Some(Self::CampaignSnapshot),
            2 => Some(Self::MerkleNode),
            3 => Some(Self::Scenario),
            4 => Some(Self::Configuration),
            5 => Some(Self::Policy),
            6 => Some(Self::ExactManifest),
            7 => Some(Self::RamExtent),
            8 => Some(Self::DiskExtent),
            9 => Some(Self::DeviceState),
            10 => Some(Self::Observation),
            11 => Some(Self::Finding),
            12 => Some(Self::Projection),
            13 => Some(Self::Trace),
            _ => None,
        }
    }
}

/// Domain-separated identity of canonical plaintext object bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ContentId {
    kind: ObjectKind,
    schema_version: u32,
    digest: [u8; 32],
}

impl ContentId {
    /// Computes an identity for canonical bytes of `kind` and `schema_version`.
    #[must_use]
    pub fn for_bytes(kind: ObjectKind, schema_version: u32, bytes: &[u8]) -> Self {
        let logical_length = bytes.len() as u64;
        let mut hasher = content_hasher(kind, schema_version, logical_length);
        hasher.update(bytes);
        Self {
            kind,
            schema_version,
            digest: *hasher.finalize().as_bytes(),
        }
    }

    /// Computes an identity by reading a reopenable bounded source.
    ///
    /// # Errors
    ///
    /// Returns a source I/O error or [`StoreError::InvalidSourceLength`] when
    /// an opened stream does not contain exactly its declared logical length.
    pub fn for_source(
        kind: ObjectKind,
        schema_version: u32,
        source: &dyn BlobSource,
    ) -> Result<Self, StoreError> {
        let digest = digest_source(kind, schema_version, source)?;
        Ok(Self {
            kind,
            schema_version,
            digest,
        })
    }

    /// Returns the semantic object kind.
    #[must_use]
    pub const fn kind(self) -> ObjectKind {
        self.kind
    }

    /// Returns the canonical object schema version.
    #[must_use]
    pub const fn schema_version(self) -> u32 {
        self.schema_version
    }

    /// Returns the raw 32-byte content digest.
    #[must_use]
    pub const fn digest(self) -> [u8; 32] {
        self.digest
    }

    /// Encodes this identity into its canonical 37-byte order-preserving key.
    #[must_use]
    pub(crate) fn to_fixed_bytes(self) -> [u8; 37] {
        let mut out = [0_u8; 37];
        out[0] = self.kind.to_tag();
        out[1..5].copy_from_slice(&self.schema_version.to_be_bytes());
        out[5..37].copy_from_slice(&self.digest);
        out
    }

    /// Decodes a canonical 37-byte order-preserving key.
    pub(crate) fn from_fixed_bytes(bytes: &[u8; 37]) -> Option<Self> {
        let kind = ObjectKind::from_tag(bytes[0])?;
        let schema_version = u32::from_be_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]);
        let mut digest = [0_u8; 32];
        digest.copy_from_slice(&bytes[5..37]);
        Some(Self {
            kind,
            schema_version,
            digest,
        })
    }

    /// Returns whether `bytes` authenticate as this logical object.
    #[must_use]
    pub fn authenticates(self, bytes: &[u8]) -> bool {
        Self::for_bytes(self.kind, self.schema_version, bytes) == self
    }

    /// Renders the stable `kind.schema.digest` representation.
    #[must_use]
    pub fn encode(self) -> String {
        format!(
            "{}.{}.{}",
            self.kind.as_str(),
            self.schema_version,
            encode_hex(&self.digest)
        )
    }

    /// Parses the stable `kind.schema.digest` representation.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::InvalidId`] when the kind, version, separators, or
    /// digest are malformed.
    pub fn parse(value: &str) -> Result<Self, StoreError> {
        let mut fields = value.split('.');
        let kind = fields
            .next()
            .and_then(ObjectKind::parse)
            .ok_or(StoreError::InvalidId)?;
        let schema_version = fields
            .next()
            .and_then(|field| field.parse::<u32>().ok())
            .ok_or(StoreError::InvalidId)?;
        let digest = fields
            .next()
            .and_then(decode_digest)
            .ok_or(StoreError::InvalidId)?;
        if fields.next().is_some() {
            return Err(StoreError::InvalidId);
        }
        let parsed = Self {
            kind,
            schema_version,
            digest,
        };
        if parsed.encode() != value {
            return Err(StoreError::InvalidId);
        }
        Ok(parsed)
    }
}

impl fmt::Display for ContentId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.encode())
    }
}

/// Bounded byte range within a logical object.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ByteRange {
    /// First requested logical byte.
    pub offset: u64,
    /// Number of requested bytes.
    pub length: u64,
}

impl ByteRange {
    /// Validates and builds a non-overflowing range.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::InvalidRange`] when `offset + length` overflows.
    pub fn new(offset: u64, length: u64) -> Result<Self, StoreError> {
        offset
            .checked_add(length)
            .ok_or(StoreError::InvalidRange { offset, length })?;
        Ok(Self { offset, length })
    }
}

/// Capabilities advertised by one leaf or composed immutable store.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BackendCapabilities {
    /// The store persists data across process restart.
    pub durable: bool,
    /// A successful put may still require a journaled downstream transfer.
    pub deferred_write: bool,
    /// The store admits bounded logical range reads.
    pub range_read: bool,
    /// The store returns bounded readers without full-size buffering.
    pub streaming_read: bool,
    /// The store atomically avoids overwriting an existing logical object.
    pub conditional_create: bool,
    /// The store supports bounded streaming writes without full-size buffering.
    pub streaming_put: bool,
    /// The store can enumerate physical inventory for repair and GC planning.
    pub repair_inventory: bool,
    /// The store can delete objects only through an administrative plan.
    pub planned_delete: bool,
}

/// Capabilities advertised by one authoritative mutable-ref backend.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RefBackendCapabilities {
    /// The ref namespace and successful comparisons survive process restart.
    pub durable: bool,
}

/// Physical placement evidence returned after a logical put.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlacementReceipt {
    /// Stable operational backend instance name.
    pub backend: String,
    /// Whether this placement satisfies durable-storage requirements.
    pub durable: bool,
    /// Logical bytes authenticated by this placement.
    pub logical_length: u64,
}

/// Aggregate result of an immutable logical put.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PutReceipt {
    /// Logical object placed by the operation.
    pub id: ContentId,
    /// Successful leaf placements.
    pub placements: Vec<PlacementReceipt>,
}

impl PutReceipt {
    /// Returns whether at least one placement is durable.
    #[must_use]
    pub fn is_durable(&self) -> bool {
        self.placements.iter().any(|placement| placement.durable)
    }

    /// Returns the number of distinct durable backend placements.
    ///
    /// A composed store may accidentally repeat one child's receipt. Counting
    /// stable backend names rather than raw entries prevents such duplication
    /// from satisfying a multi-placement durability policy.
    #[must_use]
    pub fn durable_placements(&self) -> usize {
        self.placements
            .iter()
            .filter(|placement| placement.durable)
            .map(|placement| placement.backend.as_str())
            .collect::<std::collections::BTreeSet<_>>()
            .len()
    }

    pub(crate) fn one(id: ContentId, placement: PlacementReceipt) -> Self {
        Self {
            id,
            placements: vec![placement],
        }
    }
}

/// Operational durability required after one immutable object placement.
///
/// The requirement is graph configuration, not canonical campaign state. A
/// policy can require multiple independently named durable placements and can
/// reject a child whose successful put still leaves a deferred downstream
/// transfer. Logical object identity never includes this value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DurabilityRequirement {
    minimum_durable_placements: u16,
    allow_deferred_write: bool,
}

impl DurabilityRequirement {
    /// Builds a bounded nonzero durability requirement.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::InvalidComposition`] when the minimum is zero or
    /// exceeds the closed store graph's maximum physical node count.
    pub fn new(
        minimum_durable_placements: u16,
        allow_deferred_write: bool,
    ) -> Result<Self, StoreError> {
        if minimum_durable_placements == 0 || usize::from(minimum_durable_placements) > 256 {
            return Err(StoreError::InvalidComposition {
                reason: "durability requirement has an invalid placement count",
            });
        }
        Ok(Self {
            minimum_durable_placements,
            allow_deferred_write,
        })
    }

    /// Returns the required number of distinctly named durable placements.
    #[must_use]
    pub const fn minimum_durable_placements(self) -> u16 {
        self.minimum_durable_placements
    }

    /// Returns whether an acknowledged downstream transfer may remain pending.
    #[must_use]
    pub const fn allows_deferred_write(self) -> bool {
        self.allow_deferred_write
    }
}

/// Stable name of one mutable reference within an authoritative namespace.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RefName(String);

impl RefName {
    /// Validates a slash-separated reference name.
    ///
    /// Segments may contain ASCII letters, digits, `.`, `_`, and `-`. Empty,
    /// dot, dot-dot, absolute, and non-ASCII segments are rejected.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::InvalidRefName`] when the name is unsafe.
    pub fn new(value: impl Into<String>) -> Result<Self, StoreError> {
        let value = value.into();
        const MAX_REF_BYTES: usize = 1_024;
        const MAX_SEGMENT_BYTES: usize = 255;

        let valid = !value.is_empty()
            && value.len() <= MAX_REF_BYTES
            && !value.starts_with('/')
            && value.split('/').all(|segment| {
                !segment.is_empty()
                    && segment.len() <= MAX_SEGMENT_BYTES
                    && segment != "."
                    && segment != ".."
                    && segment.bytes().all(|byte| {
                        byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-')
                    })
            });
        if !valid {
            return Err(StoreError::InvalidRefName { value });
        }
        Ok(Self(value))
    }

    /// Returns the validated reference spelling.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// One exact authoritative binding returned by a bounded namespace scan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RefScanEntry {
    name: RefName,
    target: ContentId,
}

impl RefScanEntry {
    pub(crate) const fn new(name: RefName, target: ContentId) -> Self {
        Self { name, target }
    }

    /// Returns the canonical authoritative name.
    #[must_use]
    pub const fn name(&self) -> &RefName {
        &self.name
    }

    /// Returns the exact content identity named by the reference.
    #[must_use]
    pub const fn target(&self) -> ContentId {
        self.target
    }
}

/// One lexicographically ordered bounded page below an authoritative namespace.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RefScanPage {
    entries: Vec<RefScanEntry>,
    next_after: Option<RefName>,
    visited: u64,
}

impl RefScanPage {
    pub(crate) const fn new(
        entries: Vec<RefScanEntry>,
        next_after: Option<RefName>,
        visited: u64,
    ) -> Self {
        Self {
            entries,
            next_after,
            visited,
        }
    }

    /// Returns bindings in strict canonical name order.
    #[must_use]
    pub fn entries(&self) -> &[RefScanEntry] {
        &self.entries
    }

    /// Returns the exclusive cursor for another page, or `None` at EOF.
    #[must_use]
    pub const fn next_after(&self) -> Option<&RefName> {
        self.next_after.as_ref()
    }

    /// Returns the number of namespace entries inspected for this page.
    #[must_use]
    pub const fn visited(&self) -> u64 {
        self.visited
    }
}

/// Result of one authoritative mutable-ref compare-and-swap.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RefCasOutcome {
    /// The ref now names `next`.
    Advanced {
        /// Newly published content ID.
        next: ContentId,
    },
    /// The expected value was stale and no ref change occurred.
    Conflict {
        /// Value supplied by the caller.
        expected: Option<ContentId>,
        /// Current authoritative value.
        current: Option<ContentId>,
    },
}

pub(crate) fn validate_ref_scan_basis(
    namespace: &RefName,
    after: Option<&RefName>,
    limit: usize,
) -> Result<(), StoreError> {
    if limit == 0 || limit > MAX_REF_SCAN_PAGE_ITEMS {
        return Err(StoreError::Quota);
    }
    if let Some(after) = after
        && !ref_name_is_descendant(namespace, after)
    {
        return Err(StoreError::InvalidComposition {
            reason: "authoritative ref scan cursor is outside its namespace",
        });
    }
    Ok(())
}

pub(crate) fn ref_name_is_descendant(namespace: &RefName, name: &RefName) -> bool {
    name.as_str()
        .strip_prefix(namespace.as_str())
        .is_some_and(|suffix| suffix.starts_with('/') && suffix.len() > 1)
}

pub(crate) fn content_hasher(
    kind: ObjectKind,
    schema_version: u32,
    logical_length: u64,
) -> blake3::Hasher {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&(CONTENT_ID_DOMAIN.len() as u64).to_be_bytes());
    hasher.update(CONTENT_ID_DOMAIN);
    hasher.update(&(kind.as_str().len() as u64).to_be_bytes());
    hasher.update(kind.as_str().as_bytes());
    hasher.update(&schema_version.to_be_bytes());
    hasher.update(&logical_length.to_be_bytes());
    hasher
}

pub(crate) fn encode_hex(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut encoded = String::with_capacity(64);
    for byte in bytes {
        encoded.push(HEX[(byte >> 4) as usize] as char);
        encoded.push(HEX[(byte & 0x0f) as usize] as char);
    }
    encoded
}

pub(crate) fn decode_digest(value: &str) -> Option<[u8; 32]> {
    if value.len() != 64 {
        return None;
    }
    let mut digest = [0_u8; 32];
    for (index, pair) in value.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let high = hex_nibble(pair[0])?;
        let low = hex_nibble(pair[1])?;
        digest[index] = (high << 4) | low;
    }
    Some(digest)
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}
