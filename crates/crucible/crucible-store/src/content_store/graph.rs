//! Closed, bounded, introspectable store-graph admission and construction.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use super::composition::MetricsState;
use super::encrypted_directory::StoreGraphKeyring;
use super::namespace::{
    StoreGraphNamespaceAuthorizers, StoreNamespaceAuthorizer, StoreNamespaceOperation,
};
use super::physical_quota::StoreGraphPhysicalQuotaBinders;
use super::profile::StoreGraphObjectProfilers;
use super::s3::StoreGraphS3Clients;
use super::write_back::{
    StoreGraphWriteBackFence, WriteBackRetentionAdmin, WriteBackRetentionFence, WriteBackStore,
};
use super::*;

mod admin;
mod config;
mod format;
mod instantiate;
mod validation;
mod verification;

#[cfg(test)]
mod verification_tests;

pub use admin::{
    StoreGraphAdmin, StoreGraphPackedRepackAdmin, StoreGraphPhysicalAdmin,
    StoreGraphPhysicalRepairDisposition, StoreGraphPhysicalRetention,
    StoreGraphS3MultipartCleanupAdmin, StorePhysicalRepairDisposition, StorePhysicalRepairReceipt,
};
use admin::{StoreGraphAuthorityIdentity, StoreGraphPhysicalAuthority};
use config::invalid_graph;
pub use config::{
    StoreGraphConfig, StoreGraphConfigurationId, StoreNodeDescription, StoreNodeId, StoreNodeKind,
    StoreNodeMetrics, StoreNodeMetricsDescription, StoreNodeSpec, StoreTierPolicy,
    StoreWriteBackFlushSummary,
};
use instantiate::{
    GraphBuildCapabilities, GraphBuildState, instantiate, validate_capability_edges,
};
use validation::{derive_physical_retention, validate_demands, validate_structure};
pub use verification::{
    MAX_STORE_GRAPH_VERIFY_LOGICAL_BYTES, MAX_STORE_GRAPH_VERIFY_PLACEMENTS,
    StoreGraphPhysicalVerification, StoreGraphVerificationError, StoreGraphVerificationLimit,
    StoreGraphVerificationLimits, StoreGraphVerificationLimitsError, StoreGraphVerificationReport,
};

/// Admitted immutable-store graph with one root service.
pub struct StoreGraph {
    configuration: StoreGraphConfigurationId,
    authority_identity: Arc<StoreGraphAuthorityIdentity>,
    root_id: StoreNodeId,
    admitted_kinds: BTreeSet<ObjectKind>,
    root: Arc<dyn ImmutableBlobBackend>,
    description: Vec<StoreNodeDescription>,
    metrics: BTreeMap<StoreNodeId, Arc<MetricsState>>,
    write_back: BTreeMap<StoreNodeId, Arc<WriteBackStore>>,
    namespace_authorizer: Option<Arc<dyn StoreNamespaceAuthorizer>>,
    profile_validation: bool,
}

impl StoreGraph {
    /// Validates and constructs a closed graph.
    ///
    /// Admission rejects missing nodes, cycles, unreachable nodes, excessive
    /// size/depth, incomplete kind routing, invalid tiers, and unmet child
    /// capabilities before any campaign object is accessed.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::InvalidGraph`] or [`StoreError::InvalidComposition`]
    /// when the declarative graph cannot safely implement the logical store.
    pub fn build(config: StoreGraphConfig) -> Result<Self, StoreError> {
        let keys = StoreGraphKeyring::new();
        let authorizers = StoreGraphNamespaceAuthorizers::new();
        let profilers = StoreGraphObjectProfilers::new();
        let physical_quotas = StoreGraphPhysicalQuotaBinders::new();
        let s3_clients = StoreGraphS3Clients::new();
        let (graph, _admin) = Self::build_with_admin_and_all_capabilities(
            config,
            &keys,
            &authorizers,
            &profilers,
            &physical_quotas,
            &s3_clients,
        )?;
        Ok(graph)
    }

    /// Validates and constructs a graph with external encryption keys.
    ///
    /// The key capability is consulted only for encrypted leaves. Its secret
    /// bytes do not enter graph identity or introspection.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Unauthorized`] when an encrypted leaf's key ID is
    /// unavailable, or a graph/composition error when admission fails.
    pub fn build_with_keys(
        config: StoreGraphConfig,
        keys: &StoreGraphKeyring,
    ) -> Result<Self, StoreError> {
        let authorizers = StoreGraphNamespaceAuthorizers::new();
        let profilers = StoreGraphObjectProfilers::new();
        let physical_quotas = StoreGraphPhysicalQuotaBinders::new();
        let s3_clients = StoreGraphS3Clients::new();
        let (graph, _admin) = Self::build_with_admin_and_all_capabilities(
            config,
            keys,
            &authorizers,
            &profilers,
            &physical_quotas,
            &s3_clients,
        )?;
        Ok(graph)
    }

    /// Validates and constructs a graph with external namespace capabilities.
    ///
    /// Each namespaced node resolves its exact non-secret identifier through
    /// `authorizers`. Policy state and credentials remain outside graph
    /// identity and introspection.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Unauthorized`] when a namespaced node has no
    /// matching capability, or a graph/composition error when admission fails.
    pub fn build_with_authorizers(
        config: StoreGraphConfig,
        authorizers: &StoreGraphNamespaceAuthorizers,
    ) -> Result<Self, StoreError> {
        let keys = StoreGraphKeyring::new();
        let profilers = StoreGraphObjectProfilers::new();
        let physical_quotas = StoreGraphPhysicalQuotaBinders::new();
        let s3_clients = StoreGraphS3Clients::new();
        let (graph, _admin) = Self::build_with_admin_and_all_capabilities(
            config,
            &keys,
            authorizers,
            &profilers,
            &physical_quotas,
            &s3_clients,
        )?;
        Ok(graph)
    }

    /// Validates and constructs a graph with every external capability class.
    ///
    /// Object profilers derive classes from authenticated canonical bytes;
    /// physical-quota binders authenticate kernel-enforced leaf allocation;
    /// S3 clients bind separately configured transport and credentials to one
    /// non-secret endpoint-policy identity; namespace policy and encryption key
    /// material remain operational.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Unauthorized`] when a required capability is
    /// unavailable, or a graph/composition error when admission fails.
    pub fn build_with_all_capabilities(
        config: StoreGraphConfig,
        keys: &StoreGraphKeyring,
        authorizers: &StoreGraphNamespaceAuthorizers,
        profilers: &StoreGraphObjectProfilers,
        physical_quotas: &StoreGraphPhysicalQuotaBinders,
        s3_clients: &StoreGraphS3Clients,
    ) -> Result<Self, StoreError> {
        let (graph, _admin) = Self::build_with_admin_and_all_capabilities(
            config,
            keys,
            authorizers,
            profilers,
            physical_quotas,
            s3_clients,
        )?;
        Ok(graph)
    }

    /// Validates a graph and separately returns physical maintenance authority.
    ///
    /// The graph value carries only ordinary immutable-object operations. The
    /// second return value owns every physical inventory/delete boundary in
    /// canonical node-ID order and should be retained only by the daemon
    /// maintenance owner. A logical or physical quota replaces its exclusively
    /// owned child's direct boundary.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::InvalidGraph`] or [`StoreError::InvalidComposition`]
    /// when the declarative graph cannot safely implement the logical store.
    pub fn build_with_admin(
        config: StoreGraphConfig,
    ) -> Result<(Self, StoreGraphAdmin), StoreError> {
        let keys = StoreGraphKeyring::new();
        let authorizers = StoreGraphNamespaceAuthorizers::new();
        let profilers = StoreGraphObjectProfilers::new();
        let physical_quotas = StoreGraphPhysicalQuotaBinders::new();
        let s3_clients = StoreGraphS3Clients::new();
        Self::build_with_admin_and_all_capabilities(
            config,
            &keys,
            &authorizers,
            &profilers,
            &physical_quotas,
            &s3_clients,
        )
    }

    /// Validates a keyed graph and returns physical maintenance authority.
    ///
    /// Secret key bytes remain owned by the supplied capability and are never
    /// included in the returned graph description or maintenance boundary.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Unauthorized`] when an encrypted leaf's key ID is
    /// unavailable, or a graph/composition error when admission fails.
    pub fn build_with_admin_and_keys(
        config: StoreGraphConfig,
        keys: &StoreGraphKeyring,
    ) -> Result<(Self, StoreGraphAdmin), StoreError> {
        let authorizers = StoreGraphNamespaceAuthorizers::new();
        let profilers = StoreGraphObjectProfilers::new();
        let physical_quotas = StoreGraphPhysicalQuotaBinders::new();
        let s3_clients = StoreGraphS3Clients::new();
        Self::build_with_admin_and_all_capabilities(
            config,
            keys,
            &authorizers,
            &profilers,
            &physical_quotas,
            &s3_clients,
        )
    }

    /// Validates a graph with all external capabilities and returns maintenance
    /// authority separately.
    ///
    /// Physical-quota binders return guards rather than quota mutation
    /// authority. The latter remains solely operator-owned. Ordinary S3 client
    /// capabilities provide immutable transport plus separately held
    /// unfinished-upload cleanup. A separately supplied strong S3
    /// administration capability additionally contributes committed-object
    /// inventory/delete authority to the returned administration value.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Unauthorized`] when a required capability is
    /// unavailable, or a graph/composition error when admission fails.
    pub fn build_with_admin_and_all_capabilities(
        config: StoreGraphConfig,
        keys: &StoreGraphKeyring,
        authorizers: &StoreGraphNamespaceAuthorizers,
        profilers: &StoreGraphObjectProfilers,
        physical_quotas: &StoreGraphPhysicalQuotaBinders,
        s3_clients: &StoreGraphS3Clients,
    ) -> Result<(Self, StoreGraphAdmin), StoreError> {
        validate_structure(&config)?;
        validate_demands(&config)?;
        let physical_retention = derive_physical_retention(&config)?;
        let configuration = StoreGraphConfigurationId::for_config(&config)?;
        let namespace_authorizer = config
            .nodes
            .values()
            .find_map(|node| match node {
                StoreNodeSpec::Namespaced { namespace, .. } => Some(namespace),
                _ => None,
            })
            .map(|namespace| authorizers.resolve(namespace))
            .transpose()?;
        let profile_validation = config
            .nodes
            .values()
            .any(|node| matches!(node, StoreNodeSpec::ProfileValidated { .. }));

        let mut state = GraphBuildState::default();
        let capabilities = GraphBuildCapabilities {
            keys,
            authorizers,
            profilers,
            physical_quotas,
            s3_clients,
        };
        let root = instantiate(
            configuration,
            &config.root,
            &config.nodes,
            &capabilities,
            &mut state,
        )?;
        validate_capability_edges(&config.nodes, &state.built)?;
        let mut description = Vec::with_capacity(config.nodes.len());
        for (id, spec) in &config.nodes {
            let backend = state
                .built
                .get(id)
                .ok_or_else(|| invalid_graph(id.as_str(), GraphViolation::MissingNode))?;
            description.push(StoreNodeDescription {
                id: id.clone(),
                kind: spec.kind(),
                capabilities: backend.capabilities(),
            });
        }
        let physical = state
            .physical
            .iter()
            .map(|(id, admin)| {
                let backend = state
                    .built
                    .get(id)
                    .cloned()
                    .ok_or_else(|| invalid_graph(id.as_str(), GraphViolation::MissingNode))?;
                Ok((
                    id.clone(),
                    StoreGraphPhysicalAuthority {
                        backend,
                        admin: Arc::clone(admin),
                        retention: physical_retention.get(id).cloned().unwrap_or_default(),
                    },
                ))
            })
            .collect::<Result<BTreeMap<_, _>, StoreError>>()?;
        let authority_identity = Arc::new(StoreGraphAuthorityIdentity);
        Ok((
            Self {
                configuration,
                authority_identity: Arc::clone(&authority_identity),
                root_id: config.root,
                admitted_kinds: config.admitted_kinds,
                root,
                description,
                metrics: state.metrics,
                write_back: state.write_back,
                namespace_authorizer,
                profile_validation,
            },
            StoreGraphAdmin {
                configuration,
                authority_identity,
                physical,
                packed_repack: state.packed_repack,
                s3_multipart_cleanup: state.s3_multipart_cleanup,
            },
        ))
    }

    /// Returns the exact canonical configuration identity admitted at build.
    #[must_use]
    pub const fn configuration_id(&self) -> StoreGraphConfigurationId {
        self.configuration
    }

    /// Returns the admitted root node ID.
    #[must_use]
    pub fn root_id(&self) -> &StoreNodeId {
        &self.root_id
    }

    /// Returns the exact object kinds admitted through the root.
    #[must_use]
    pub fn admitted_kinds(&self) -> &BTreeSet<ObjectKind> {
        &self.admitted_kinds
    }

    /// Returns a deterministic, path-free graph description.
    #[must_use]
    pub fn describe(&self) -> &[StoreNodeDescription] {
        &self.description
    }

    /// Returns a deterministic snapshot of every admitted metrics node.
    ///
    /// Counters distinguish synchronous store-method outcomes from consumption
    /// of returned streams, including authenticated completion, partial-reader
    /// abandonment, and deferred failures.
    #[must_use]
    pub fn metrics(&self) -> Vec<StoreNodeMetricsDescription> {
        self.metrics
            .iter()
            .map(|(id, state)| {
                let snapshot = state.snapshot();
                StoreNodeMetricsDescription {
                    id: id.clone(),
                    metrics: StoreNodeMetrics {
                        contains_calls: snapshot.contains_calls,
                        contains_hits: snapshot.contains_hits,
                        contains_elapsed_nanoseconds: snapshot.contains_elapsed_nanoseconds,
                        read_calls: snapshot.read_calls,
                        read_logical_bytes: snapshot.read_logical_bytes,
                        read_elapsed_nanoseconds: snapshot.read_elapsed_nanoseconds,
                        read_stream_opens: snapshot.read_stream_opens,
                        read_stream_open_elapsed_nanoseconds: snapshot
                            .read_stream_open_elapsed_nanoseconds,
                        read_stream_completions: snapshot.read_stream_completions,
                        read_stream_abandons: snapshot.read_stream_abandons,
                        read_stream_failures: snapshot.read_stream_failures,
                        read_stream_bytes: snapshot.read_stream_bytes,
                        read_stream_read_elapsed_nanoseconds: snapshot
                            .read_stream_read_elapsed_nanoseconds,
                        put_calls: snapshot.put_calls,
                        put_logical_bytes: snapshot.put_logical_bytes,
                        put_elapsed_nanoseconds: snapshot.put_elapsed_nanoseconds,
                        failures: snapshot.failures,
                    },
                }
            })
            .collect()
    }

    /// Flushes at most `maximum_transfers` pending write-back objects.
    ///
    /// Nodes and their pending IDs are visited in canonical order. A transfer
    /// is complete only after the destination returns a durable placement and
    /// the journal durably removes its retention root.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::InvalidComposition`] for a zero limit,
    /// [`StoreError::Unauthorized`] when namespace policy denies a pending
    /// transfer or root inventory, or a child, journal, authentication, or
    /// durability error during transfer.
    pub fn flush_write_back(
        &self,
        maximum_transfers: u32,
    ) -> Result<StoreWriteBackFlushSummary, StoreError> {
        if maximum_transfers == 0 {
            return Err(StoreError::InvalidComposition {
                reason: "write-back flush limit is zero",
            });
        }
        let mut completed = 0_u32;
        'nodes: for store in self.write_back.values() {
            while completed < maximum_transfers {
                if !store.flush_one(&mut |id| {
                    if self.profile_validation {
                        self.root.read(id, None)?;
                    }
                    self.authorize_namespace(StoreNamespaceOperation::Read, id)?;
                    self.authorize_namespace(StoreNamespaceOperation::Put, id)
                })? {
                    continue 'nodes;
                }
                completed += 1;
            }
            break;
        }

        let mut fence = self.acquire_write_back_retention_fence()?;
        let summary = fence.visit_roots(&mut |_root| Ok(()))?;
        Ok(StoreWriteBackFlushSummary::new(completed, summary.roots()))
    }
}

impl WriteBackRetentionAdmin for StoreGraph {
    fn acquire_write_back_retention_fence(
        &self,
    ) -> Result<Box<dyn WriteBackRetentionFence + '_>, StoreError> {
        let journals = self
            .write_back
            .iter()
            .map(|(id, store)| (id.as_str().to_owned(), store.journal()))
            .collect();
        Ok(Box::new(StoreGraphWriteBackFence::acquire(
            &journals,
            self.namespace_authorizer.clone(),
            self.profile_validation.then(|| self.root.clone()),
        )?))
    }
}

impl ImmutableBlobBackend for StoreGraph {
    fn name(&self) -> &str {
        self.root_id.as_str()
    }

    fn capabilities(&self) -> BackendCapabilities {
        self.root.capabilities()
    }

    fn contains(&self, id: ContentId) -> Result<bool, StoreError> {
        self.require_admitted(id)?;
        self.root.contains(id)
    }

    fn read(&self, id: ContentId, range: Option<ByteRange>) -> Result<BlobHandle, StoreError> {
        self.require_admitted(id)?;
        self.root.read(id, range)
    }

    fn put_if_absent(&self, id: ContentId, source: &BlobHandle) -> Result<PutReceipt, StoreError> {
        self.require_admitted(id)?;
        self.root.put_if_absent(id, source)
    }

    fn put_many_if_absent(
        &self,
        objects: &[(ContentId, BlobHandle)],
    ) -> Result<Vec<PutReceipt>, StoreError> {
        for (id, _) in objects {
            self.require_admitted(*id)?;
        }
        self.root.put_many_if_absent(objects)
    }
}

impl StoreGraph {
    fn authorize_namespace(
        &self,
        operation: StoreNamespaceOperation,
        id: ContentId,
    ) -> Result<(), StoreError> {
        self.namespace_authorizer
            .as_ref()
            .map_or(Ok(()), |authorizer| authorizer.authorize(operation, id))
    }

    fn require_admitted(&self, id: ContentId) -> Result<(), StoreError> {
        if self.admitted_kinds.contains(&id.kind()) {
            Ok(())
        } else {
            Err(invalid_graph(
                self.root_id.as_str(),
                GraphViolation::RouteCoverage,
            ))
        }
    }
}
