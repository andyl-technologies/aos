//! Strict deployment-file adapter for a composed local campaign store.
//!
//! The authored TOML carries non-secret graph configuration and paths to
//! separately protected key material. Unknown fields, unsupported versions,
//! duplicate identifiers, volatile roots, and insecure files or directories
//! fail before the campaign repository or endpoint is opened.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{Read, Take};
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use crucible_campaign::{CAMPAIGN_OBJECT_PROFILE_POLICY_V1, CampaignObjectProfiler};
use crucible_daemon::LinuxProjectQuotaBinder;
use crucible_daemon::campaign_store_composition::{
    ContentId, DirectoryRefBackend, DurabilityRequirement, ImmutableBlobBackend,
    MAX_STORE_GRAPH_VERIFY_LOGICAL_BYTES, MAX_STORE_GRAPH_VERIFY_PLACEMENTS, ObjectKind,
    RefInventorySummary, RefStoreAdmin, S3RefBackend, StoreEncryptionKey, StoreEncryptionKeyId,
    StoreError, StoreGraph, StoreGraphAdmin, StoreGraphConfig, StoreGraphKeyring,
    StoreGraphNamespaceAuthorizers, StoreGraphObjectProfilers, StoreGraphPhysicalQuotaBinders,
    StoreGraphVerificationLimits, StoreNamespaceAuthorizer, StoreNamespaceId,
    StoreNamespaceOperation, StoreNodeId, StoreNodeSpec, StoreObjectProfilePolicyId,
    StorePhysicalQuotaPolicyId, StoreS3EndpointId, StoreTierPolicy,
};
use rustix::fs::{Mode, OFlags};
use serde::Deserialize;

use super::*;

#[path = "campaign_store/s3.rs"]
mod s3;

use s3::{
    AuthoredS3Endpoint, AuthoredS3RefBackend, ResolvedS3RefBackend, index_s3_endpoints,
    load_s3_capabilities, s3_endpoint_ids, validate_s3_namespace_separation,
    validate_s3_storage_configuration,
};

const CAMPAIGN_STORE_SCHEMA: &str = "crucible.campaign-repository-store";
const CAMPAIGN_STORE_VERSION_2: u32 = 2;
const MAX_CAMPAIGN_STORE_DEPLOYMENT_BYTES: usize = 256 * 1024;
const MAX_CAMPAIGN_STORE_KEY_BYTES: usize = 32;
pub(super) const MAX_STORE_VERIFY_PLACEMENTS: u64 = MAX_STORE_GRAPH_VERIFY_PLACEMENTS;
pub(super) const MAX_STORE_VERIFY_LOGICAL_BYTES: u64 = MAX_STORE_GRAPH_VERIFY_LOGICAL_BYTES;
const CAMPAIGN_STORE_OBJECT_KINDS: [ObjectKind; 14] = [
    ObjectKind::CampaignFact,
    ObjectKind::CampaignSnapshot,
    ObjectKind::MerkleNode,
    ObjectKind::Scenario,
    ObjectKind::Configuration,
    ObjectKind::Policy,
    ObjectKind::ExactManifest,
    ObjectKind::RamExtent,
    ObjectKind::DiskExtent,
    ObjectKind::DeviceState,
    ObjectKind::Observation,
    ObjectKind::Finding,
    ObjectKind::Projection,
    ObjectKind::Trace,
];

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CampaignStoreDeployment {
    schema: String,
    version: u32,
    root: String,
    admitted_kinds: Vec<String>,
    #[serde(default)]
    ref_directory: Option<PathBuf>,
    #[serde(default)]
    s3_ref: Option<AuthoredS3RefBackend>,
    #[serde(default)]
    s3_endpoints: Vec<AuthoredS3Endpoint>,
    #[serde(default)]
    keys: Vec<AuthoredEncryptionKey>,
    #[serde(default)]
    namespaces: Vec<AuthoredNamespacePolicy>,
    #[serde(default)]
    physical_quota_policies: Vec<String>,
    nodes: Vec<AuthoredStoreNode>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AuthoredEncryptionKey {
    id: String,
    path: PathBuf,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AuthoredNamespacePolicy {
    id: String,
    operations: Vec<AuthoredNamespaceOperation>,
    object_kinds: Vec<String>,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "kebab-case")]
enum AuthoredNamespaceOperation {
    Contains,
    Read,
    Put,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AuthoredStoreNode {
    id: String,
    spec: AuthoredStoreNodeSpec,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
enum AuthoredStoreNodeSpec {
    Directory {
        root: PathBuf,
    },
    Sqlite {
        root: PathBuf,
    },
    CompressedDirectory {
        root: PathBuf,
        maximum_logical_object_bytes: u64,
    },
    EncryptedDirectory {
        root: PathBuf,
        maximum_logical_object_bytes: u64,
        key_id: String,
    },
    CompressedEncryptedDirectory {
        root: PathBuf,
        maximum_logical_object_bytes: u64,
        key_id: String,
    },
    Packed {
        root: PathBuf,
        target_pack_bytes: u64,
    },
    S3 {
        endpoint: String,
        bucket: String,
        prefix: String,
        maximum_logical_object_bytes: u64,
        multipart_part_bytes: u64,
    },
    Verified {
        child: String,
    },
    Routed {
        routes: BTreeMap<String, String>,
    },
    Tiered {
        tiers: Vec<AuthoredStoreTierPolicy>,
    },
    ReadThrough {
        cache: String,
        source: String,
    },
    WriteThrough {
        children: Vec<String>,
    },
    WriteBack {
        staging: String,
        destination: String,
        journal_root: PathBuf,
        maximum_pending_objects: u64,
        maximum_pending_bytes: u64,
    },
    DurabilityPolicy {
        child: String,
        requirements: BTreeMap<String, AuthoredDurabilityRequirement>,
    },
    Metrics {
        child: String,
    },
    LogicalQuota {
        child: String,
        state_root: PathBuf,
        maximum_objects: u64,
        maximum_logical_bytes: u64,
    },
    PhysicalQuota {
        child: String,
        policy: String,
        project_id: u32,
        maximum_physical_bytes: u64,
        maximum_inodes: u64,
    },
    Namespaced {
        child: String,
        namespace: String,
    },
    ProfileValidated {
        child: String,
        policy: String,
    },
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AuthoredStoreTierPolicy {
    child: String,
    readable: bool,
    writable: bool,
    promote_reads: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AuthoredDurabilityRequirement {
    minimum_durable_placements: u16,
    allow_deferred_write: bool,
}

#[derive(Debug)]
struct StaticNamespaceAuthorizer {
    operations: BTreeSet<AuthoredNamespaceOperation>,
    object_kinds: BTreeSet<ObjectKind>,
}

impl StoreNamespaceAuthorizer for StaticNamespaceAuthorizer {
    fn authorize(
        &self,
        operation: StoreNamespaceOperation,
        id: ContentId,
    ) -> Result<(), StoreError> {
        let operation = match operation {
            StoreNamespaceOperation::Contains => AuthoredNamespaceOperation::Contains,
            StoreNamespaceOperation::Read => AuthoredNamespaceOperation::Read,
            StoreNamespaceOperation::Put => AuthoredNamespaceOperation::Put,
        };
        if self.operations.contains(&operation) && self.object_kinds.contains(&id.kind()) {
            Ok(())
        } else {
            Err(StoreError::Unauthorized)
        }
    }
}

enum LoadedRefBackend {
    Directory(Arc<DirectoryRefBackend>),
    S3(Arc<S3RefBackend>),
}

enum ResolvedRefBackend {
    Directory(PathBuf),
    S3(ResolvedS3RefBackend),
}

struct LoadedCampaignRepositoryStore {
    graph: Arc<StoreGraph>,
    refs: LoadedRefBackend,
    maintenance: StoreGraphAdmin,
    capabilities: Vec<String>,
}

pub(super) struct AuthenticatedCampaignStoreCapabilities {
    pub(super) configuration: [u8; 32],
    pub(super) capabilities: Vec<String>,
    pub(super) physical_placements: u64,
    pub(super) reference_generation: String,
    pub(super) references: u64,
}

pub(super) struct VerifiedCampaignStoreInventory {
    pub(super) configuration: [u8; 32],
    pub(super) placements: u64,
    pub(super) logical_bytes: u64,
    pub(super) physical: Vec<VerifiedCampaignStorePhysicalInventory>,
}

pub(super) struct VerifiedCampaignStorePhysicalInventory {
    pub(super) backend: String,
    pub(super) generation: String,
    pub(super) placements: u64,
    pub(super) logical_bytes: u64,
}

impl LoadedCampaignRepositoryStore {
    fn into_store(self) -> Result<crucible_daemon::CampaignLocalRepositoryStore, CliError> {
        let result = match self.refs {
            LoadedRefBackend::Directory(refs) => {
                crucible_daemon::CampaignLocalRepositoryStore::new_with_maintenance(
                    self.graph,
                    refs,
                    self.maintenance,
                )
            }
            LoadedRefBackend::S3(refs) => {
                crucible_daemon::CampaignLocalRepositoryStore::new_with_maintenance(
                    self.graph,
                    refs,
                    self.maintenance,
                )
            }
        };
        result.map_err(|error| {
            campaign_store_error(format!("repository-store admission failed: {error}"))
        })
    }

    fn authenticate_ref_inventory(&self) -> Result<RefInventorySummary, StoreError> {
        let admin: &dyn RefStoreAdmin = match &self.refs {
            LoadedRefBackend::Directory(refs) => refs.as_ref(),
            LoadedRefBackend::S3(refs) => refs.as_ref(),
        };
        let mut fence = admin.acquire_ref_inventory_fence()?;
        fence.visit_refs(&mut |record| {
            if self.graph.contains(record.target())? {
                Ok(())
            } else {
                Err(StoreError::NotFound {
                    id: record.target(),
                })
            }
        })
    }
}

pub(super) fn directory_campaign_repository_store(
    objects: PathBuf,
    refs: PathBuf,
) -> Result<crucible_daemon::CampaignLocalRepositoryStore, CliError> {
    let root = StoreNodeId::new("campaign-primary")
        .map_err(|error| campaign_store_error(format!("invalid root node ID: {error}")))?;
    let (graph, maintenance) = StoreGraph::build_with_admin(StoreGraphConfig {
        root: root.clone(),
        admitted_kinds: BTreeSet::from(CAMPAIGN_STORE_OBJECT_KINDS),
        nodes: BTreeMap::from([(root, StoreNodeSpec::Directory { root: objects })]),
    })
    .map_err(|error| campaign_store_error(format!("graph admission failed: {error}")))?;
    crucible_daemon::CampaignLocalRepositoryStore::new_with_maintenance(
        Arc::new(graph),
        Arc::new(DirectoryRefBackend::new(refs)),
        maintenance,
    )
    .map_err(|error| campaign_store_error(format!("repository-store admission failed: {error}")))
}

pub(super) fn load_campaign_repository_store(
    deployment_path: &Path,
) -> Result<crucible_daemon::CampaignLocalRepositoryStore, CliError> {
    load_campaign_repository_graph(deployment_path)?.into_store()
}

pub(super) fn load_campaign_store_graph(
    deployment_path: &Path,
) -> Result<Arc<StoreGraph>, CliError> {
    Ok(load_campaign_repository_graph(deployment_path)?.graph)
}

pub(super) fn load_campaign_store_graph_with_admin(
    deployment_path: &Path,
) -> Result<(Arc<StoreGraph>, StoreGraphAdmin), CliError> {
    let loaded = load_campaign_repository_graph(deployment_path)?;
    Ok((loaded.graph, loaded.maintenance))
}

pub(super) fn verify_campaign_store_inventory(
    deployment_path: &Path,
) -> Result<VerifiedCampaignStoreInventory, CliError> {
    let loaded = load_campaign_repository_graph(deployment_path)?;
    verify_loaded_campaign_store_inventory(loaded, StoreGraphVerificationLimits::PRODUCTION)
}

pub(super) fn authenticate_campaign_store_capabilities(
    deployment_path: &Path,
) -> Result<AuthenticatedCampaignStoreCapabilities, CliError> {
    let loaded = load_campaign_repository_graph(deployment_path)?;
    let physical = loaded
        .maintenance
        .verify_physical_inventory(StoreGraphVerificationLimits::PRODUCTION)
        .map_err(|error| {
            campaign_store_error(format!("physical store authentication failed: {error}"))
        })?;
    let refs = loaded.authenticate_ref_inventory().map_err(|error| {
        campaign_store_error(format!("reference store authentication failed: {error}"))
    })?;

    Ok(AuthenticatedCampaignStoreCapabilities {
        configuration: physical.configuration().as_bytes(),
        capabilities: loaded.capabilities,
        physical_placements: physical.placements(),
        reference_generation: refs.generation().to_hex(),
        references: refs.refs(),
    })
}

fn verify_loaded_campaign_store_inventory(
    loaded: LoadedCampaignRepositoryStore,
    limits: StoreGraphVerificationLimits,
) -> Result<VerifiedCampaignStoreInventory, CliError> {
    let verified = loaded
        .maintenance
        .verify_physical_inventory(limits)
        .map_err(|error| {
            campaign_store_error(format!("physical store verification failed: {error}"))
        })?;
    let physical = verified
        .physical()
        .iter()
        .map(|entry| VerifiedCampaignStorePhysicalInventory {
            backend: entry.backend().to_owned(),
            generation: entry.generation().to_hex(),
            placements: entry.placements(),
            logical_bytes: entry.logical_bytes(),
        })
        .collect();

    Ok(VerifiedCampaignStoreInventory {
        configuration: verified.configuration().as_bytes(),
        placements: verified.placements(),
        logical_bytes: verified.logical_bytes(),
        physical,
    })
}

fn load_campaign_repository_graph(
    deployment_path: &Path,
) -> Result<LoadedCampaignRepositoryStore, CliError> {
    let bytes = read_secure_file(
        deployment_path,
        MAX_CAMPAIGN_STORE_DEPLOYMENT_BYTES,
        "campaign store deployment",
    )?;
    let text = std::str::from_utf8(&bytes)
        .map_err(|error| campaign_store_error(format!("deployment is not UTF-8: {error}")))?;
    let mut deployment: CampaignStoreDeployment = toml::from_str(text)
        .map_err(|error| campaign_store_error(format!("invalid deployment: {error}")))?;
    if deployment.schema != CAMPAIGN_STORE_SCHEMA || deployment.version != CAMPAIGN_STORE_VERSION_2
    {
        return Err(campaign_store_error("unsupported schema or version"));
    }
    let ref_backend =
        resolve_ref_backend(deployment.ref_directory.take(), deployment.s3_ref.take())?;

    let user_id = rustix::process::geteuid().as_raw();
    let group_id = rustix::process::getegid().as_raw();
    if let ResolvedRefBackend::Directory(path) = &ref_backend {
        validate_secure_directory(path, user_id, group_id, "ref directory")?;
    }

    let admitted_kinds = parse_object_kind_set(&deployment.admitted_kinds, "admitted kind")?;
    if admitted_kinds != BTreeSet::from(CAMPAIGN_STORE_OBJECT_KINDS) {
        return Err(campaign_store_error(
            "admitted kinds do not exactly cover the campaign repository profile",
        ));
    }
    let mut nodes = BTreeMap::new();
    for authored in deployment.nodes {
        let id = StoreNodeId::new(authored.id)
            .map_err(|error| campaign_store_error(format!("invalid node ID: {error}")))?;
        let spec = authored.spec.into_store(user_id, group_id)?;
        if nodes.insert(id, spec).is_some() {
            return Err(campaign_store_error("duplicate node ID"));
        }
    }

    let mut required_s3_endpoints = nodes
        .values()
        .filter_map(|node| match node {
            StoreNodeSpec::S3 { endpoint, .. } => Some(endpoint.clone()),
            _ => None,
        })
        .collect::<BTreeSet<_>>();
    if let ResolvedRefBackend::S3(refs) = &ref_backend {
        required_s3_endpoints.insert(refs.endpoint().clone());
    }
    validate_s3_namespace_separation(
        &nodes,
        match &ref_backend {
            ResolvedRefBackend::S3(refs) => Some(refs),
            ResolvedRefBackend::Directory(_) => None,
        },
    )?;
    let authored_s3_endpoints = index_s3_endpoints(deployment.s3_endpoints)?;
    if s3_endpoint_ids(&authored_s3_endpoints) != required_s3_endpoints {
        return Err(campaign_store_error(
            "S3 endpoint capabilities do not exactly match graph and ref requirements",
        ));
    }

    let required_keys = nodes
        .values()
        .filter_map(|node| match node {
            StoreNodeSpec::EncryptedDirectory { key_id, .. }
            | StoreNodeSpec::CompressedEncryptedDirectory { key_id, .. } => Some(key_id.clone()),
            _ => None,
        })
        .collect::<BTreeSet<_>>();
    let mut authored_keys = BTreeMap::new();
    for authored in deployment.keys {
        let id = StoreEncryptionKeyId::new(authored.id)
            .map_err(|error| campaign_store_error(format!("invalid key ID: {error}")))?;
        if authored_keys.insert(id, authored.path).is_some() {
            return Err(campaign_store_error("duplicate encryption key ID"));
        }
    }
    if authored_keys.keys().cloned().collect::<BTreeSet<_>>() != required_keys {
        return Err(campaign_store_error(
            "encryption-key capabilities do not exactly match encrypted graph leaves",
        ));
    }
    let mut keys = StoreGraphKeyring::new();
    for (id, path) in authored_keys {
        let bytes = read_secure_file(
            &path,
            MAX_CAMPAIGN_STORE_KEY_BYTES,
            "campaign store encryption key",
        )?;
        let bytes: [u8; 32] = bytes.try_into().map_err(|_| {
            campaign_store_error("campaign store encryption key is not exactly 32 bytes")
        })?;
        let key = StoreEncryptionKey::new(bytes)
            .map_err(|error| campaign_store_error(format!("invalid encryption key: {error}")))?;
        keys.insert(id, key)
            .map_err(|error| campaign_store_error(format!("duplicate encryption key: {error}")))?;
    }

    let required_namespaces = nodes
        .values()
        .filter_map(|node| match node {
            StoreNodeSpec::Namespaced { namespace, .. } => Some(namespace.clone()),
            _ => None,
        })
        .collect::<BTreeSet<_>>();
    let mut authored_namespaces = BTreeMap::new();
    for authored in deployment.namespaces {
        let namespace = StoreNamespaceId::new(authored.id).map_err(|error| {
            campaign_store_error(format!("invalid namespace policy ID: {error}"))
        })?;
        if authored_namespaces
            .insert(namespace, (authored.operations, authored.object_kinds))
            .is_some()
        {
            return Err(campaign_store_error("duplicate namespace policy ID"));
        }
    }
    if authored_namespaces.keys().cloned().collect::<BTreeSet<_>>() != required_namespaces {
        return Err(campaign_store_error(
            "namespace capabilities do not exactly match namespaced graph nodes",
        ));
    }
    let mut authorizers = StoreGraphNamespaceAuthorizers::new();
    for (namespace, (authored_operations, authored_object_kinds)) in authored_namespaces {
        let operation_count = authored_operations.len();
        let operations = authored_operations.into_iter().collect::<BTreeSet<_>>();
        let object_kinds = parse_object_kind_set(&authored_object_kinds, "namespace object kind")?;
        if operations.len() != operation_count
            || operations
                != BTreeSet::from([
                    AuthoredNamespaceOperation::Contains,
                    AuthoredNamespaceOperation::Read,
                    AuthoredNamespaceOperation::Put,
                ])
            || object_kinds != BTreeSet::from(CAMPAIGN_STORE_OBJECT_KINDS)
        {
            return Err(campaign_store_error(
                "namespace policy must grant each repository operation and campaign object kind exactly once",
            ));
        }
        authorizers
            .insert(
                namespace,
                Arc::new(StaticNamespaceAuthorizer {
                    operations,
                    object_kinds,
                }),
            )
            .map_err(|error| {
                campaign_store_error(format!("duplicate namespace policy: {error}"))
            })?;
    }

    let mut profilers = StoreGraphObjectProfilers::new();
    let campaign_profile = StoreObjectProfilePolicyId::new(CAMPAIGN_OBJECT_PROFILE_POLICY_V1)
        .map_err(|error| {
            campaign_store_error(format!("campaign profile ID is invalid: {error}"))
        })?;
    if nodes.values().any(|node| {
        matches!(
            node,
            StoreNodeSpec::ProfileValidated { policy, .. } if *policy != campaign_profile
        )
    }) {
        return Err(campaign_store_error(
            "profile-validated graph node does not name the canonical campaign policy",
        ));
    }
    profilers
        .insert(campaign_profile, Arc::new(CampaignObjectProfiler))
        .map_err(|error| campaign_store_error(format!("campaign profiler is invalid: {error}")))?;

    let required_physical_quotas = nodes
        .values()
        .filter_map(|node| match node {
            StoreNodeSpec::PhysicalQuota { policy, .. } => Some(policy.clone()),
            _ => None,
        })
        .collect::<BTreeSet<_>>();
    let mut configured_physical_quotas = BTreeSet::new();
    for policy in deployment.physical_quota_policies {
        let policy = StorePhysicalQuotaPolicyId::new(policy).map_err(|error| {
            campaign_store_error(format!("invalid physical-quota policy ID: {error}"))
        })?;
        if !configured_physical_quotas.insert(policy) {
            return Err(campaign_store_error("duplicate physical-quota policy ID"));
        }
    }
    if configured_physical_quotas != required_physical_quotas {
        return Err(campaign_store_error(
            "physical-quota capabilities do not exactly match graph nodes",
        ));
    }
    let mut physical_quotas = StoreGraphPhysicalQuotaBinders::new();
    for policy in configured_physical_quotas {
        physical_quotas
            .insert(policy, Arc::new(LinuxProjectQuotaBinder::new()))
            .map_err(|error| {
                campaign_store_error(format!("duplicate physical-quota policy: {error}"))
            })?;
    }

    let uses_campaign_profile = nodes
        .values()
        .any(|node| matches!(node, StoreNodeSpec::ProfileValidated { .. }));
    let mut capabilities = BTreeSet::new();
    capabilities.extend(
        required_keys
            .iter()
            .map(|id| format!("encryption-key:{}", id.as_str())),
    );
    capabilities.extend(
        required_namespaces
            .iter()
            .map(|id| format!("namespace:{}", id.as_str())),
    );
    capabilities.extend(
        required_physical_quotas
            .iter()
            .map(|id| format!("physical-quota:{}", id.as_str())),
    );
    capabilities.extend(
        required_s3_endpoints
            .iter()
            .map(|id| format!("s3-endpoint:{}", id.as_str())),
    );
    if uses_campaign_profile {
        capabilities.insert(format!(
            "object-profile:{CAMPAIGN_OBJECT_PROFILE_POLICY_V1}"
        ));
    }
    capabilities.insert(match &ref_backend {
        ResolvedRefBackend::Directory(_) => "refs:directory".to_owned(),
        ResolvedRefBackend::S3(refs) => format!("refs:s3:{}", refs.endpoint().as_str()),
    });

    let s3_capabilities = load_s3_capabilities(authored_s3_endpoints)?;

    let root = StoreNodeId::new(deployment.root)
        .map_err(|error| campaign_store_error(format!("invalid root node ID: {error}")))?;
    let (graph, maintenance) = StoreGraph::build_with_admin_and_all_capabilities(
        StoreGraphConfig {
            root,
            admitted_kinds,
            nodes,
        },
        &keys,
        &authorizers,
        &profilers,
        &physical_quotas,
        &s3_capabilities.graph,
    )
    .map_err(|error| campaign_store_error(format!("graph admission failed: {error}")))?;
    let refs = match ref_backend {
        ResolvedRefBackend::Directory(path) => {
            LoadedRefBackend::Directory(Arc::new(DirectoryRefBackend::new(path)))
        }
        ResolvedRefBackend::S3(refs) => LoadedRefBackend::S3(refs.build(&s3_capabilities)?),
    };
    Ok(LoadedCampaignRepositoryStore {
        graph: Arc::new(graph),
        refs,
        maintenance,
        capabilities: capabilities.into_iter().collect(),
    })
}

#[path = "campaign_store/parse.rs"]
mod parse;
use parse::*;

#[cfg(test)]
#[path = "campaign_store/tests.rs"]
mod tests;
