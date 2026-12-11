//! Store-graph backend instantiation and post-build capability-edge validation.

use std::collections::BTreeMap;
use std::sync::Arc;

use super::admin::StoreGraphPackedRepackAuthority;
use super::config::{StoreGraphConfigurationId, StoreNodeId, StoreNodeSpec, invalid_graph};
use super::validation::physical_leaf_root;
use crate::content_store::admin::BlobStoreAdmin;
use crate::content_store::composition::{
    DurabilityPolicyStore, MetricsState, MetricsStore, ReadThroughStore, RoutedStore, TieredStore,
    TieredStoreChild, VerifiedStore, WriteThroughStore,
};
use crate::content_store::compressed_directory::CompressedDirectoryBlobBackend;
use crate::content_store::directory::DirectoryBlobBackend;
use crate::content_store::encrypted_directory::{EncryptedDirectoryBlobBackend, StoreGraphKeyring};
use crate::content_store::memory::MemoryBlobBackend;
use crate::content_store::namespace::{NamespacedStore, StoreGraphNamespaceAuthorizers};
use crate::content_store::packed::PackedBlobBackend;
use crate::content_store::physical_quota::{PhysicalQuotaStore, StoreGraphPhysicalQuotaBinders};
use crate::content_store::profile::{ProfileValidatedStore, StoreGraphObjectProfilers};
use crate::content_store::quota::LogicalQuotaStore;
use crate::content_store::s3::{
    S3BlobBackend, S3BlobBackendConfig, S3MultipartCleanupAdmin, StoreGraphS3Clients,
};
use crate::content_store::sqlite::SqliteBlobBackend;
use crate::content_store::write_back::WriteBackStore;
use crate::content_store::{GraphViolation, ImmutableBlobBackend, ObjectKind, StoreError};

#[derive(Default)]
pub(super) struct GraphBuildState {
    pub(super) built: BTreeMap<StoreNodeId, Arc<dyn ImmutableBlobBackend>>,
    pub(super) physical: BTreeMap<StoreNodeId, Arc<dyn BlobStoreAdmin>>,
    pub(super) packed_repack: BTreeMap<StoreNodeId, StoreGraphPackedRepackAuthority>,
    pub(super) s3_multipart_cleanup: BTreeMap<StoreNodeId, Arc<S3MultipartCleanupAdmin>>,
    pub(super) metrics: BTreeMap<StoreNodeId, Arc<MetricsState>>,
    pub(super) write_back: BTreeMap<StoreNodeId, Arc<WriteBackStore>>,
}

pub(super) struct GraphBuildCapabilities<'a> {
    pub(super) keys: &'a StoreGraphKeyring,
    pub(super) authorizers: &'a StoreGraphNamespaceAuthorizers,
    pub(super) profilers: &'a StoreGraphObjectProfilers,
    pub(super) physical_quotas: &'a StoreGraphPhysicalQuotaBinders,
    pub(super) s3_clients: &'a StoreGraphS3Clients,
}

pub(super) fn instantiate(
    configuration: StoreGraphConfigurationId,
    id: &StoreNodeId,
    nodes: &BTreeMap<StoreNodeId, StoreNodeSpec>,
    capabilities: &GraphBuildCapabilities<'_>,
    state: &mut GraphBuildState,
) -> Result<Arc<dyn ImmutableBlobBackend>, StoreError> {
    if let Some(backend) = state.built.get(id) {
        return Ok(backend.clone());
    }
    let node = nodes
        .get(id)
        .ok_or_else(|| invalid_graph(id.as_str(), GraphViolation::MissingNode))?;
    let backend: Arc<dyn ImmutableBlobBackend> = match node {
        StoreNodeSpec::Memory { max_logical_bytes } => {
            let leaf = Arc::new(MemoryBlobBackend::new(id.as_str(), *max_logical_bytes));
            state.physical.insert(id.clone(), leaf.clone());
            leaf
        }
        StoreNodeSpec::Directory { root } => {
            let leaf = Arc::new(DirectoryBlobBackend::new(id.as_str(), root.clone()));
            state.physical.insert(id.clone(), leaf.clone());
            leaf
        }
        StoreNodeSpec::Sqlite { root } => {
            let leaf = Arc::new(SqliteBlobBackend::open(id.as_str(), root.clone())?);
            state.physical.insert(id.clone(), leaf.clone());
            leaf
        }
        StoreNodeSpec::CompressedDirectory {
            root,
            maximum_logical_object_bytes,
        } => {
            let leaf = Arc::new(CompressedDirectoryBlobBackend::new(
                id.as_str(),
                root.clone(),
                *maximum_logical_object_bytes,
            )?);
            state.physical.insert(id.clone(), leaf.clone());
            leaf
        }
        StoreNodeSpec::EncryptedDirectory {
            root,
            maximum_logical_object_bytes,
            key_id,
        } => {
            let key = capabilities.keys.resolve(key_id)?;
            let leaf = Arc::new(EncryptedDirectoryBlobBackend::open(
                id.as_str(),
                root.clone(),
                *maximum_logical_object_bytes,
                key_id.clone(),
                key,
            )?);
            state.physical.insert(id.clone(), leaf.clone());
            leaf
        }
        StoreNodeSpec::CompressedEncryptedDirectory {
            root,
            maximum_logical_object_bytes,
            key_id,
        } => {
            let key = capabilities.keys.resolve(key_id)?;
            let leaf = Arc::new(EncryptedDirectoryBlobBackend::open_compressed(
                id.as_str(),
                root.clone(),
                *maximum_logical_object_bytes,
                key_id.clone(),
                key,
            )?);
            state.physical.insert(id.clone(), leaf.clone());
            leaf
        }
        StoreNodeSpec::Packed {
            root,
            target_pack_bytes,
        } => {
            let leaf = Arc::new(PackedBlobBackend::open(
                id.as_str(),
                root.clone(),
                *target_pack_bytes,
            )?);
            state.physical.insert(id.clone(), leaf.clone());
            state.packed_repack.insert(
                id.clone(),
                StoreGraphPackedRepackAuthority {
                    backend: Arc::clone(&leaf),
                    physical_quota: None,
                },
            );
            leaf
        }
        StoreNodeSpec::S3 {
            endpoint,
            bucket,
            prefix,
            maximum_logical_object_bytes,
            multipart_part_bytes,
        } => {
            let client = capabilities.s3_clients.resolve(endpoint)?;
            let backend_config = S3BlobBackendConfig::new(
                id.as_str(),
                endpoint.clone(),
                bucket.clone(),
                prefix.clone(),
                *maximum_logical_object_bytes,
                *multipart_part_bytes,
            );
            let leaf = Arc::new(
                match capabilities.s3_clients.resolve_administration(endpoint) {
                    Some(administration) => {
                        S3BlobBackend::new_with_admin(backend_config, client, administration)
                    }
                    None => S3BlobBackend::new(backend_config, client),
                }?,
            );
            if leaf.capabilities().planned_delete {
                state.physical.insert(id.clone(), leaf.clone());
            }
            state
                .s3_multipart_cleanup
                .insert(id.clone(), Arc::new(leaf.multipart_cleanup_admin()));
            leaf
        }
        StoreNodeSpec::Verified { child } => Arc::new(VerifiedStore::new(
            id.as_str(),
            instantiate(configuration, child, nodes, capabilities, state)?,
        )),
        StoreNodeSpec::Routed { routes } => {
            let routes = routes
                .iter()
                .map(|(kind, child)| {
                    Ok((
                        *kind,
                        instantiate(configuration, child, nodes, capabilities, state)?,
                    ))
                })
                .collect::<Result<BTreeMap<_, _>, StoreError>>()?;
            Arc::new(RoutedStore::new(id.as_str(), routes)?)
        }
        StoreNodeSpec::Tiered { tiers } => {
            let tiers = tiers
                .iter()
                .map(|tier| {
                    Ok(TieredStoreChild {
                        backend: instantiate(
                            configuration,
                            &tier.child,
                            nodes,
                            capabilities,
                            state,
                        )?,
                        readable: tier.readable,
                        writable: tier.writable,
                        promote_reads: tier.promote_reads,
                    })
                })
                .collect::<Result<Vec<_>, _>>()?;
            Arc::new(TieredStore::new(id.as_str(), tiers)?)
        }
        StoreNodeSpec::ReadThrough { cache, source } => Arc::new(ReadThroughStore::new(
            id.as_str(),
            instantiate(configuration, cache, nodes, capabilities, state)?,
            instantiate(configuration, source, nodes, capabilities, state)?,
        )),
        StoreNodeSpec::WriteThrough { children } => {
            let children = children
                .iter()
                .map(|child| instantiate(configuration, child, nodes, capabilities, state))
                .collect::<Result<Vec<_>, _>>()?;
            Arc::new(WriteThroughStore::new(id.as_str(), children)?)
        }
        StoreNodeSpec::WriteBack {
            staging,
            destination,
            journal_root,
            maximum_pending_objects,
            maximum_pending_bytes,
        } => {
            let store = Arc::new(WriteBackStore::new(
                id.as_str(),
                instantiate(configuration, staging, nodes, capabilities, state)?,
                instantiate(configuration, destination, nodes, capabilities, state)?,
                journal_root.clone(),
                *maximum_pending_objects,
                *maximum_pending_bytes,
            )?);
            state.write_back.insert(id.clone(), Arc::clone(&store));
            store
        }
        StoreNodeSpec::DurabilityPolicy {
            child,
            requirements,
        } => Arc::new(DurabilityPolicyStore::new(
            id.as_str(),
            instantiate(configuration, child, nodes, capabilities, state)?,
            requirements.clone(),
        )),
        StoreNodeSpec::Metrics { child } => {
            let child = instantiate(configuration, child, nodes, capabilities, state)?;
            let (backend, metrics_state) = MetricsStore::new(id.as_str(), child);
            state.metrics.insert(id.clone(), metrics_state);
            Arc::new(backend)
        }
        StoreNodeSpec::LogicalQuota {
            child,
            state_root,
            maximum_objects,
            maximum_logical_bytes,
        } => {
            let child_backend = instantiate(configuration, child, nodes, capabilities, state)?;
            let child_admin = state.physical.remove(child).ok_or_else(|| {
                invalid_graph(id.as_str(), GraphViolation::InvalidLogicalQuotaChild)
            })?;
            let store = Arc::new(LogicalQuotaStore::open(
                id.as_str(),
                state_root.clone(),
                *maximum_objects,
                *maximum_logical_bytes,
                configuration,
                child_backend,
                child_admin,
            )?);
            state.physical.insert(id.clone(), store.clone());
            store
        }
        StoreNodeSpec::PhysicalQuota {
            child,
            policy,
            project_id,
            maximum_physical_bytes,
            maximum_inodes,
        } => {
            let root = physical_leaf_root(nodes, child).ok_or_else(|| {
                invalid_graph(id.as_str(), GraphViolation::InvalidPhysicalQuotaChild)
            })?;
            // Bind the kernel allocation boundary before constructing a leaf:
            // encrypted and packed leaf open paths may durably allocate
            // metadata during construction.
            let guard = capabilities.physical_quotas.resolve(policy)?.bind(
                root,
                *project_id,
                *maximum_physical_bytes,
                *maximum_inodes,
            )?;
            let child_backend = instantiate(configuration, child, nodes, capabilities, state)?;
            let child_admin = state.physical.remove(child).ok_or_else(|| {
                invalid_graph(id.as_str(), GraphViolation::InvalidPhysicalQuotaChild)
            })?;
            if let Some(repack) = state.packed_repack.get_mut(child) {
                repack.physical_quota = Some(Arc::clone(&guard));
            }
            let store = Arc::new(PhysicalQuotaStore::new(
                id.as_str(),
                child_backend,
                child_admin,
                guard,
            )?);
            state.physical.insert(id.clone(), store.clone());
            store
        }
        StoreNodeSpec::Namespaced { child, namespace } => Arc::new(NamespacedStore::new(
            id.as_str(),
            instantiate(configuration, child, nodes, capabilities, state)?,
            capabilities.authorizers.resolve(namespace)?,
        )),
        StoreNodeSpec::ProfileValidated { child, policy } => Arc::new(ProfileValidatedStore::new(
            id.as_str(),
            instantiate(configuration, child, nodes, capabilities, state)?,
            capabilities.profilers.resolve(policy)?,
        )),
    };
    state.built.insert(id.clone(), backend.clone());
    Ok(backend)
}

pub(super) fn validate_capability_edges(
    nodes: &BTreeMap<StoreNodeId, StoreNodeSpec>,
    built: &BTreeMap<StoreNodeId, Arc<dyn ImmutableBlobBackend>>,
) -> Result<(), StoreError> {
    let mut deferred_by_kind = BTreeMap::new();
    for (id, node) in nodes {
        let children: Vec<&StoreNodeId> = match node {
            StoreNodeSpec::Tiered { tiers } => tiers
                .iter()
                .filter(|tier| tier.writable || tier.promote_reads)
                .map(|tier| &tier.child)
                .collect(),
            StoreNodeSpec::ReadThrough { cache, .. } => vec![cache],
            StoreNodeSpec::WriteThrough { children } => children.iter().collect(),
            StoreNodeSpec::WriteBack {
                staging,
                destination,
                ..
            } => vec![staging, destination],
            StoreNodeSpec::DurabilityPolicy { child, .. } => vec![child],
            _ => continue,
        };
        for child in children {
            let backend = built
                .get(child)
                .ok_or_else(|| invalid_graph(child.as_str(), GraphViolation::MissingNode))?;
            if !backend.capabilities().conditional_create {
                return Err(invalid_graph(id.as_str(), GraphViolation::UnsupportedChild));
            }
        }
        if let StoreNodeSpec::DurabilityPolicy {
            child,
            requirements,
        } = node
        {
            let backend = built
                .get(child)
                .ok_or_else(|| invalid_graph(child.as_str(), GraphViolation::MissingNode))?;
            let capabilities = backend.capabilities();
            if !capabilities.durable {
                return Err(invalid_graph(id.as_str(), GraphViolation::UnsupportedChild));
            }

            // A route may defer one kind while acknowledging another kind
            // immediately. Validate each requirement against its write path.
            for (kind, requirement) in requirements {
                if !requirement.allows_deferred_write()
                    && can_defer_put(child, *kind, nodes, built, &mut deferred_by_kind)?
                {
                    return Err(invalid_graph(id.as_str(), GraphViolation::UnsupportedChild));
                }
            }
        }
    }
    Ok(())
}

fn can_defer_put(
    id: &StoreNodeId,
    kind: ObjectKind,
    nodes: &BTreeMap<StoreNodeId, StoreNodeSpec>,
    built: &BTreeMap<StoreNodeId, Arc<dyn ImmutableBlobBackend>>,
    deferred_by_kind: &mut BTreeMap<(StoreNodeId, ObjectKind), bool>,
) -> Result<bool, StoreError> {
    let key = (id.clone(), kind);
    if let Some(&deferred) = deferred_by_kind.get(&key) {
        return Ok(deferred);
    }

    let capabilities = built
        .get(id)
        .ok_or_else(|| invalid_graph(id.as_str(), GraphViolation::MissingNode))?
        .capabilities();
    if !capabilities.deferred_write {
        deferred_by_kind.insert(key, false);
        return Ok(false);
    }

    let node = nodes
        .get(id)
        .ok_or_else(|| invalid_graph(id.as_str(), GraphViolation::MissingNode))?;
    let children: Vec<&StoreNodeId> = match node {
        StoreNodeSpec::WriteBack { .. } => {
            deferred_by_kind.insert(key, true);
            return Ok(true);
        }
        StoreNodeSpec::Routed { routes } => vec![
            routes
                .get(&kind)
                .ok_or_else(|| invalid_graph(id.as_str(), GraphViolation::RouteCoverage))?,
        ],
        StoreNodeSpec::Tiered { tiers } => tiers
            .iter()
            .filter(|tier| tier.writable)
            .map(|tier| &tier.child)
            .collect(),
        StoreNodeSpec::WriteThrough { children } => children.iter().collect(),
        StoreNodeSpec::ReadThrough { source, .. } => vec![source],
        StoreNodeSpec::Verified { child }
        | StoreNodeSpec::DurabilityPolicy { child, .. }
        | StoreNodeSpec::LogicalQuota { child, .. }
        | StoreNodeSpec::PhysicalQuota { child, .. }
        | StoreNodeSpec::Metrics { child }
        | StoreNodeSpec::Namespaced { child, .. }
        | StoreNodeSpec::ProfileValidated { child, .. } => vec![child],
        StoreNodeSpec::Memory { .. }
        | StoreNodeSpec::Directory { .. }
        | StoreNodeSpec::Sqlite { .. }
        | StoreNodeSpec::CompressedDirectory { .. }
        | StoreNodeSpec::EncryptedDirectory { .. }
        | StoreNodeSpec::CompressedEncryptedDirectory { .. }
        | StoreNodeSpec::Packed { .. }
        | StoreNodeSpec::S3 { .. } => {
            deferred_by_kind.insert(key, true);
            return Ok(true);
        }
    };

    for child in children {
        if can_defer_put(child, kind, nodes, built, deferred_by_kind)? {
            deferred_by_kind.insert(key, true);
            return Ok(true);
        }
    }
    deferred_by_kind.insert(key, false);
    Ok(false)
}
