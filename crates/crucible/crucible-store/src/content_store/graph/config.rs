//! Declarative store-graph configuration, node identifiers, and metrics types.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::PathBuf;

use super::format::canonical_graph_configuration;
use crate::content_store::encrypted_directory::StoreEncryptionKeyId;
use crate::content_store::namespace::StoreNamespaceId;
use crate::content_store::physical_quota::StorePhysicalQuotaPolicyId;
use crate::content_store::profile::StoreObjectProfilePolicyId;
use crate::content_store::s3::StoreS3EndpointId;
use crate::content_store::{
    BackendCapabilities, DurabilityRequirement, GraphViolation, ObjectKind, StoreError,
};

pub(super) const MAX_GRAPH_NODES: usize = 256;
pub(super) const MAX_GRAPH_DEPTH: usize = 64;
const MAX_NODE_ID_BYTES: usize = 64;
pub(super) const MAX_ADMINISTRATIVE_PATH_BYTES: usize = 4_096;
const GRAPH_CONFIGURATION_ID_DOMAIN: &[u8] = b"crucible.content-store.graph-configuration-id.v1";

/// Content-derived identity of one exact admitted store-graph configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StoreGraphConfigurationId(pub(super) [u8; 32]);

impl StoreGraphConfigurationId {
    /// Returns the exact 32-byte configuration identity.
    #[must_use]
    pub const fn as_bytes(self) -> [u8; 32] {
        self.0
    }

    pub(super) fn for_config(config: &StoreGraphConfig) -> Result<Self, StoreError> {
        let canonical = canonical_graph_configuration(config)?;
        let mut hasher = blake3::Hasher::new();
        hasher.update(&(GRAPH_CONFIGURATION_ID_DOMAIN.len() as u64).to_be_bytes());
        hasher.update(GRAPH_CONFIGURATION_ID_DOMAIN);
        hasher.update(&(canonical.len() as u64).to_be_bytes());
        hasher.update(&canonical);
        Ok(Self(*hasher.finalize().as_bytes()))
    }
}

/// Validated operational identifier of one configured store node.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StoreNodeId(String);

impl StoreNodeId {
    /// Validates a bounded ASCII node identifier.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::InvalidGraph`] when the identifier is empty, too
    /// long, or contains characters outside letters, digits, `.`, `_`, and `-`.
    pub fn new(value: impl Into<String>) -> Result<Self, StoreError> {
        let value = value.into();
        let valid = !value.is_empty()
            && value.len() <= MAX_NODE_ID_BYTES
            && value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'));
        if !valid {
            return Err(invalid_graph(&value, GraphViolation::InvalidNodeId));
        }
        Ok(Self(value))
    }

    /// Returns the validated spelling.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for StoreNodeId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Operational read, write, and promotion policy for one ordered storage tier.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoreTierPolicy {
    /// Child node occupying this position in read order.
    pub child: StoreNodeId,
    /// Whether ordinary reads may consult this child.
    pub readable: bool,
    /// Whether ordinary writes must complete through this child.
    pub writable: bool,
    /// Whether a lower-tier read should populate this child opportunistically.
    pub promote_reads: bool,
}

/// Closed set of immutable-store leaves and composition layers.
#[derive(Clone, Debug)]
pub enum StoreNodeSpec {
    /// Bounded process-local memory leaf.
    Memory {
        /// Hard cap on retained authenticated logical bytes.
        max_logical_bytes: u64,
    },
    /// Crash-safe loose-object directory leaf.
    Directory {
        /// Trusted operator-owned filesystem root.
        root: PathBuf,
    },
    /// Durable SQLite immutable-object leaf.
    Sqlite {
        /// Trusted operator-owned database directory.
        root: PathBuf,
    },
    /// Crash-safe compressed loose-object directory leaf.
    CompressedDirectory {
        /// Trusted operator-owned filesystem root.
        root: PathBuf,
        /// Hard cap on one object's authenticated plaintext bytes.
        maximum_logical_object_bytes: u64,
    },
    /// Crash-safe authenticated encrypted loose-object directory leaf.
    EncryptedDirectory {
        /// Trusted operator-owned filesystem root.
        root: PathBuf,
        /// Hard cap on one object's authenticated plaintext bytes.
        maximum_logical_object_bytes: u64,
        /// Non-secret identifier resolved through an external key capability.
        key_id: StoreEncryptionKeyId,
    },
    /// Crash-safe compressed-then-encrypted loose-object directory leaf.
    CompressedEncryptedDirectory {
        /// Trusted operator-owned filesystem root.
        root: PathBuf,
        /// Hard cap on one object's authenticated plaintext bytes.
        maximum_logical_object_bytes: u64,
        /// Non-secret identifier resolved through an external key capability.
        key_id: StoreEncryptionKeyId,
    },
    /// Immutable physical packs with one crash-safe logical index.
    Packed {
        /// Trusted operator-owned pack and index root.
        root: PathBuf,
        /// Target physical bytes per deterministic replacement pack.
        target_pack_bytes: u64,
    },
    /// Durable S3-compatible immutable-object leaf.
    S3 {
        /// Non-secret endpoint and credential policy identifier.
        endpoint: StoreS3EndpointId,
        /// Exact remote bucket.
        bucket: String,
        /// Canonical key prefix, excluding the generated `objects/` suffix.
        prefix: String,
        /// Hard cap on one authenticated logical object's bytes.
        maximum_logical_object_bytes: u64,
        /// Fixed bounded multipart part size.
        multipart_part_bytes: u64,
    },
    /// Logical verification facade.
    Verified {
        /// Child node.
        child: StoreNodeId,
    },
    /// Routes authenticated logical object kinds.
    Routed {
        /// Exact kind-to-child map.
        routes: BTreeMap<ObjectKind, StoreNodeId>,
    },
    /// Ordered storage tiers with explicit per-tier policy.
    Tiered {
        /// Children and their exact operational roles in read order.
        tiers: Vec<StoreTierPolicy>,
    },
    /// Reads through a cache and writes only to the authoritative source.
    ReadThrough {
        /// Faster optional cache receiving verified source reads.
        cache: StoreNodeId,
        /// Authoritative child receiving logical writes.
        source: StoreNodeId,
    },
    /// Requires every child placement before a write succeeds.
    WriteThrough {
        /// Mirrored children.
        children: Vec<StoreNodeId>,
    },
    /// Durably stages writes and journals deferred transfer to one destination.
    WriteBack {
        /// Durable child receiving acknowledged writes immediately.
        staging: StoreNodeId,
        /// Durable child receiving journaled transfers.
        destination: StoreNodeId,
        /// Trusted operator-owned journal directory.
        journal_root: PathBuf,
        /// Hard count bound for pending transfer roots.
        maximum_pending_objects: u64,
        /// Hard aggregate logical-byte bound for pending transfer roots.
        maximum_pending_bytes: u64,
    },
    /// Enforces per-kind durable-placement requirements after child puts.
    DurabilityPolicy {
        /// Child that performs the physical placements.
        child: StoreNodeId,
        /// Exact requirement for every object kind demanded at this node.
        requirements: BTreeMap<ObjectKind, DurabilityRequirement>,
    },
    /// Enforces a restart-safe aggregate logical quota around one owned leaf.
    LogicalQuota {
        /// Exclusively owned physical child leaf.
        child: StoreNodeId,
        /// Trusted operator-owned quota state directory.
        state_root: PathBuf,
        /// Hard aggregate logical-object count.
        maximum_objects: u64,
        /// Hard aggregate authenticated logical bytes.
        maximum_logical_bytes: u64,
    },
    /// Requires an exact kernel-enforced physical quota on one owned leaf.
    PhysicalQuota {
        /// Exclusively owned physical child leaf.
        child: StoreNodeId,
        /// Non-secret quota policy resolved through an external capability.
        policy: StorePhysicalQuotaPolicyId,
        /// Exact nonzero filesystem project identifier.
        project_id: u32,
        /// Hard aggregate physical byte ceiling.
        maximum_physical_bytes: u64,
        /// Hard aggregate physical inode ceiling.
        maximum_inodes: u64,
    },
    /// Emits bounded operational counters around one child.
    Metrics {
        /// Child node whose synchronous operations are observed.
        child: StoreNodeId,
    },
    /// Enforces operational authorization for one deployment namespace.
    Namespaced {
        /// Child node hidden behind the authorization boundary.
        child: StoreNodeId,
        /// Non-secret namespace resolved through an external capability.
        namespace: StoreNamespaceId,
    },
    /// Derives and validates one canonical operational object profile.
    ProfileValidated {
        /// Child node hidden behind the profile-validation boundary.
        child: StoreNodeId,
        /// Non-secret policy identifier resolved through an external capability.
        policy: StoreObjectProfilePolicyId,
    },
}

impl StoreNodeSpec {
    pub(super) fn child_ids(&self) -> Vec<&StoreNodeId> {
        match self {
            Self::Memory { .. }
            | Self::Directory { .. }
            | Self::Sqlite { .. }
            | Self::CompressedDirectory { .. }
            | Self::EncryptedDirectory { .. }
            | Self::CompressedEncryptedDirectory { .. }
            | Self::Packed { .. }
            | Self::S3 { .. } => Vec::new(),
            Self::Verified { child } => vec![child],
            Self::Routed { routes } => routes.values().collect(),
            Self::Tiered { tiers } => tiers.iter().map(|tier| &tier.child).collect(),
            Self::ReadThrough { cache, source } => vec![cache, source],
            Self::WriteThrough { children } => children.iter().collect(),
            Self::WriteBack {
                staging,
                destination,
                ..
            } => vec![staging, destination],
            Self::DurabilityPolicy { child, .. } => vec![child],
            Self::LogicalQuota { child, .. } => vec![child],
            Self::PhysicalQuota { child, .. } => vec![child],
            Self::Metrics { child } => vec![child],
            Self::Namespaced { child, .. } => vec![child],
            Self::ProfileValidated { child, .. } => vec![child],
        }
    }

    pub(super) fn kind(&self) -> StoreNodeKind {
        match self {
            Self::Memory { .. } => StoreNodeKind::Memory,
            Self::Directory { .. } => StoreNodeKind::Directory,
            Self::Sqlite { .. } => StoreNodeKind::Sqlite,
            Self::CompressedDirectory { .. } => StoreNodeKind::CompressedDirectory,
            Self::EncryptedDirectory { .. } => StoreNodeKind::EncryptedDirectory,
            Self::CompressedEncryptedDirectory { .. } => {
                StoreNodeKind::CompressedEncryptedDirectory
            }
            Self::Packed { .. } => StoreNodeKind::Packed,
            Self::S3 { .. } => StoreNodeKind::S3,
            Self::Verified { .. } => StoreNodeKind::Verified,
            Self::Routed { .. } => StoreNodeKind::Routed,
            Self::Tiered { .. } => StoreNodeKind::Tiered,
            Self::ReadThrough { .. } => StoreNodeKind::ReadThrough,
            Self::WriteThrough { .. } => StoreNodeKind::WriteThrough,
            Self::WriteBack { .. } => StoreNodeKind::WriteBack,
            Self::DurabilityPolicy { .. } => StoreNodeKind::DurabilityPolicy,
            Self::LogicalQuota { .. } => StoreNodeKind::LogicalQuota,
            Self::PhysicalQuota { .. } => StoreNodeKind::PhysicalQuota,
            Self::Metrics { .. } => StoreNodeKind::Metrics,
            Self::Namespaced { .. } => StoreNodeKind::Namespaced,
            Self::ProfileValidated { .. } => StoreNodeKind::ProfileValidated,
        }
    }
}

/// Declarative closed store graph.
#[derive(Clone, Debug)]
pub struct StoreGraphConfig {
    /// Root node serving the logical immutable-store contract.
    pub root: StoreNodeId,
    /// Exact logical kinds admitted through the root.
    pub admitted_kinds: BTreeSet<ObjectKind>,
    /// Node definitions keyed by their validated operational IDs.
    pub nodes: BTreeMap<StoreNodeId, StoreNodeSpec>,
}

/// Stable layer kind returned by graph introspection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StoreNodeKind {
    /// Bounded memory leaf.
    Memory,
    /// Durable directory leaf.
    Directory,
    /// Durable SQLite immutable-object leaf.
    Sqlite,
    /// Durable compressed directory leaf.
    CompressedDirectory,
    /// Durable authenticated encrypted directory leaf.
    EncryptedDirectory,
    /// Durable compressed-then-encrypted directory leaf.
    CompressedEncryptedDirectory,
    /// Durable immutable-pack leaf.
    Packed,
    /// Durable S3-compatible object leaf.
    S3,
    /// Verification facade.
    Verified,
    /// Kind router.
    Routed,
    /// Ordered tiers.
    Tiered,
    /// Two-child read-through cache.
    ReadThrough,
    /// Write-through mirror.
    WriteThrough,
    /// Durable deferred write-back transfer.
    WriteBack,
    /// Exact per-kind durable-placement enforcement.
    DurabilityPolicy,
    /// Restart-safe aggregate logical quota.
    LogicalQuota,
    /// Kernel-enforced aggregate physical quota.
    PhysicalQuota,
    /// Operational metrics facade.
    Metrics,
    /// Deployment-namespace authorization facade.
    Namespaced,
    /// Authenticated object-profile validation facade.
    ProfileValidated,
}

/// Non-sensitive operational description of one admitted graph node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoreNodeDescription {
    /// Validated operational node ID.
    pub id: StoreNodeId,
    /// Closed layer kind.
    pub kind: StoreNodeKind,
    /// Capabilities available through this node.
    pub capabilities: BackendCapabilities,
}

/// Saturating operational counters for one metrics node.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StoreNodeMetrics {
    /// `contains` operations attempted.
    pub contains_calls: u64,
    /// `contains` operations that found the requested object.
    pub contains_hits: u64,
    /// Host monotonic time spent in child `contains` operations.
    pub contains_elapsed_nanoseconds: u64,
    /// Logical read handles requested.
    pub read_calls: u64,
    /// Declared logical bytes made available by successful read calls.
    pub read_logical_bytes: u64,
    /// Host monotonic time spent acquiring child read handles.
    pub read_elapsed_nanoseconds: u64,
    /// Attempts to open streams from returned read handles.
    pub read_stream_opens: u64,
    /// Host monotonic time spent opening returned read streams.
    pub read_stream_open_elapsed_nanoseconds: u64,
    /// Streams drained through authenticated end-of-file.
    pub read_stream_completions: u64,
    /// Streams dropped before their authenticated end-of-file.
    pub read_stream_abandons: u64,
    /// Stream-open, read, length, or deferred-authentication failures.
    pub read_stream_failures: u64,
    /// Logical bytes actually delivered through opened read streams.
    pub read_stream_bytes: u64,
    /// Host monotonic time spent in underlying stream-read calls.
    pub read_stream_read_elapsed_nanoseconds: u64,
    /// Logical immutable puts attempted.
    pub put_calls: u64,
    /// Declared logical bytes accepted by successful put calls.
    pub put_logical_bytes: u64,
    /// Host monotonic time spent in child immutable puts.
    pub put_elapsed_nanoseconds: u64,
    /// Synchronous child operations that returned an error.
    pub failures: u64,
}

/// Metrics snapshot associated with one admitted graph node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoreNodeMetricsDescription {
    /// Metrics node ID.
    pub id: StoreNodeId,
    /// Current saturating operational counters.
    pub metrics: StoreNodeMetrics,
}

/// Terminal result of one bounded write-back flush pass.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StoreWriteBackFlushSummary {
    completed: u32,
    pending: u64,
}

impl StoreWriteBackFlushSummary {
    pub(super) const fn new(completed: u32, pending: u64) -> Self {
        Self { completed, pending }
    }

    /// Returns the number of transfers completed by this pass.
    #[must_use]
    pub const fn completed(self) -> u32 {
        self.completed
    }

    /// Returns the pending roots observed after the pass.
    #[must_use]
    pub const fn pending(self) -> u64 {
        self.pending
    }
}

pub(super) fn invalid_graph(node: &str, violation: GraphViolation) -> StoreError {
    StoreError::InvalidGraph {
        node: node.to_owned(),
        violation,
    }
}
