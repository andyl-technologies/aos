//! Bounded in-memory LRU caches for verified immutable native documentation
//! artifacts, release ability graphs, and release documentation search indexes.
//!
//! Every entry is keyed by cryptographic digests verified before insertion:
//!
//! - Verified documentation documents are keyed by their immutable
//!   `(registry_id, store_path, nar_hash, document_sha256)` identity, so an
//!   admitted entry can never go stale.
//! - Computed release ability graphs and release search projections are keyed
//!   by `(registry_id, release, ..., NativeReleaseCatalogIdentity)` and
//!   validated against the live database catalog identity on every lookup.
//!
//! Locks are held strictly for in-memory map manipulation and never across an
//! `.await` point.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::hash::Hash;
use std::sync::{Arc, Mutex};

use aos_hub_db::db::{NativeDocumentationIndex, NativeReleaseCatalogIdentity};
use aos_module_docs::runtime::deployment::{NativeReleaseGraph, ReleasedReference};
use aos_module_docs::runtime::{DefinitionSource, RuntimeDocument};

/// Maximum verified immutable documentation artifacts retained in RAM.
const MAX_DOCUMENT_CACHE_ENTRIES: usize = 512;
/// Maximum estimated byte footprint of cached verified documentation artifacts.
const MAX_DOCUMENT_CACHE_BYTES: usize = 32 * 1024 * 1024;

/// Maximum release ability graph bundles retained in RAM.
const MAX_RELEASE_GRAPH_CACHE_ENTRIES: usize = 32;
/// Maximum estimated byte footprint of cached release ability graph bundles.
const MAX_RELEASE_GRAPH_CACHE_BYTES: usize = 32 * 1024 * 1024;

/// Maximum release documentation search indexes retained in RAM.
const MAX_RELEASE_INDEX_CACHE_ENTRIES: usize = 16;
/// Maximum estimated byte footprint of cached release search indexes.
const MAX_RELEASE_INDEX_CACHE_BYTES: usize = 32 * 1024 * 1024;

/// One verified immutable native package documentation payload.
#[derive(Debug)]
pub(crate) struct CachedNativeDocumentation {
    /// Exact verified UTF-8 `options.json` bytes matching `document_sha256`.
    pub(crate) bytes: Vec<u8>,
    /// Parsed shared runtime document derived from `bytes`.
    pub(crate) document: RuntimeDocument,
}

/// Coarse OS subsystem bucket for grouping native ability families on
/// `/-/abilities`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum AbilitySubsystem {
    /// Bootloader, initrd, init system, image rollout, and provisioning.
    Boot,
    /// Service supervision, packaged units, timers, and declarative configuration.
    Services,
    /// Network interfaces, routing, firewalling, and eBPF network policy.
    Networking,
    /// Filesystems, mounts, ZFS, block formatting, encryption, and content stores.
    Storage,
    /// Principals, credentials, sandboxing, eBPF LSM, and provenance.
    Identity,
    /// Cluster orchestration, Kubernetes/k3s, and host metadata.
    Orchestration,
    /// Kernel modules, sysctl tunables, and device policy.
    Kernel,
    /// Abilities that do not match a core OS subsystem bucket.
    Other,
}

impl AbilitySubsystem {
    /// All subsystem buckets in canonical OS architecture order.
    pub(crate) const ALL: [Self; 8] = [
        Self::Boot,
        Self::Services,
        Self::Networking,
        Self::Storage,
        Self::Identity,
        Self::Orchestration,
        Self::Kernel,
        Self::Other,
    ];

    /// Stable lowercase query token for `?subsystem=<slug>`.
    #[must_use]
    pub(crate) const fn slug(self) -> &'static str {
        match self {
            Self::Boot => "boot",
            Self::Services => "services",
            Self::Networking => "networking",
            Self::Storage => "storage",
            Self::Identity => "identity",
            Self::Orchestration => "orchestration",
            Self::Kernel => "kernel",
            Self::Other => "other",
        }
    }

    /// Human-readable navigation label.
    #[must_use]
    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::Boot => "Boot & Init",
            Self::Services => "Services & Runtime",
            Self::Networking => "Networking & Policy",
            Self::Storage => "Storage & Filesystems",
            Self::Identity => "Identity & Isolation",
            Self::Orchestration => "Orchestration",
            Self::Kernel => "Kernel",
            Self::Other => "Other",
        }
    }

    /// Parses a `?subsystem=` token case-insensitively.
    #[must_use]
    pub(crate) fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "boot" => Some(Self::Boot),
            "services" => Some(Self::Services),
            "networking" => Some(Self::Networking),
            "storage" => Some(Self::Storage),
            "identity" => Some(Self::Identity),
            "orchestration" => Some(Self::Orchestration),
            "kernel" => Some(Self::Kernel),
            "other" => Some(Self::Other),
            _ => None,
        }
    }

    /// Classifies an ability family name into its coarse OS subsystem bucket.
    #[must_use]
    pub(crate) fn classify(ability: &str) -> Self {
        let lower = ability.to_ascii_lowercase();
        match lower.as_str() {
            "bootpreparation"
            | "boottransactionstorage"
            | "initsystem"
            | "systemdbootstrap"
            | "imagerollout"
            | "imageselection"
            | "imageretirement"
            | "installation"
            | "provisioningevaluation"
            | "provisioningmarker"
            | "nixstoredatabase" => return Self::Boot,
            "service"
            | "servicemanagement"
            | "packagedunit"
            | "scheduledactivation"
            | "managerwatchdog"
            | "configuration"
            | "configurationlower"
            | "listener"
            | "packagesmoke"
            | "runtime"
            | "activation" => return Self::Services,
            "network" | "networkpolicy" | "ebpfnetworkpolicy" | "dns" | "firewall" | "routing"
            | "tls" | "ingress" => return Self::Networking,
            "filesystem"
            | "mount"
            | "storageformat"
            | "storageprovisioning"
            | "zfsdataset"
            | "zfspool"
            | "encryptedmapping"
            | "contentaddressedobject"
            | "storage"
            | "volume"
            | "disk" => return Self::Storage,
            "identity" | "credential" | "sandbox" | "ebpflsm" | "provenance" | "security"
            | "secret" | "auth" | "user" | "group" => return Self::Identity,
            "kubernetes" | "k3sconfiguration" | "metadata" | "cluster" | "fleet" | "container"
            | "orchestration" => return Self::Orchestration,
            "kernelmodules" | "kerneltunables" | "device" | "kernel" | "sysctl" | "udev"
            | "hardware" => return Self::Kernel,
            _ => {}
        }

        if lower.starts_with("boot")
            || lower.starts_with("init")
            || lower.starts_with("image")
            || lower.starts_with("install")
            || lower.starts_with("provisioning")
            || lower.starts_with("systemd")
        {
            Self::Boot
        } else if lower.starts_with("kuber")
            || lower.starts_with("k3s")
            || lower.starts_with("cluster")
            || lower.starts_with("fleet")
            || lower.starts_with("container")
            || lower.starts_with("orch")
        {
            Self::Orchestration
        } else if lower.starts_with("service")
            || lower.starts_with("config")
            || lower.starts_with("packaged")
            || lower.starts_with("scheduled")
            || lower.starts_with("watchdog")
            || lower.starts_with("listener")
        {
            Self::Services
        } else if lower.starts_with("network")
            || lower.starts_with("ebpfnetwork")
            || lower.starts_with("firewall")
            || lower.starts_with("dns")
        {
            Self::Networking
        } else if lower.starts_with("storage")
            || lower.starts_with("filesystem")
            || lower.starts_with("mount")
            || lower.starts_with("zfs")
            || lower.starts_with("encrypted")
            || lower.starts_with("volume")
            || lower.starts_with("disk")
        {
            Self::Storage
        } else if lower.starts_with("identity")
            || lower.starts_with("cred")
            || lower.starts_with("sandbox")
            || lower.starts_with("ebpflsm")
            || lower.starts_with("lsm")
            || lower.starts_with("provenance")
            || lower.starts_with("auth")
        {
            Self::Identity
        } else if lower.starts_with("kernel")
            || lower.starts_with("device")
            || lower.starts_with("sysctl")
        {
            Self::Kernel
        } else {
            Self::Other
        }
    }
}

/// Participation roles observed on one merged ability operation record.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct AbilityRoles {
    /// Input or result contract declarations are present.
    pub(crate) declares: bool,
    /// One or more handler selection definitions are present.
    pub(crate) handles: bool,
    /// One or more configured effect definitions are present.
    pub(crate) consumes: bool,
}

impl AbilityRoles {
    /// Returns whether this record matches a bounded `?role=` filter value.
    #[must_use]
    pub(crate) fn matches(self, role: &str) -> bool {
        match role {
            "declares" => self.declares,
            "handles" => self.handles,
            "consumes" => self.consumes,
            _ => false,
        }
    }
}

/// One pre-projected cross-package ability operation entry within a release.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AbilityOperationRecord {
    /// Index of the owning package in [`NativeReleaseGraph::references`].
    pub(crate) reference_index: usize,
    /// Ability family name (for example `"service"` or `"storageProvisioning"`).
    pub(crate) ability: String,
    /// Operation name within `ability` (for example `"ensure"`).
    pub(crate) operation: String,
    /// Coarse OS subsystem bucket derived from `ability`.
    pub(crate) subsystem: AbilitySubsystem,
    /// Owning package name.
    pub(crate) package: String,
    /// Owning package version.
    pub(crate) version: String,
    /// Target platform triple.
    pub(crate) platform: String,
    /// Verified `sha256:<hex>` digest of the owning package's `options.json`.
    pub(crate) document_sha256: String,
    /// Observed declaration, handler, and effect-consumer roles.
    pub(crate) roles: AbilityRoles,
    /// Whether a handler was selected for this operation.
    pub(crate) handler_available: bool,
    /// Whether multiple distinct handler providers exist for this operation
    /// either within this reference or across the release.
    pub(crate) multi_provider: bool,
    /// Deduplicated, sorted handler owners (`sources.handler`).
    pub(crate) handler_owners: Vec<String>,
    /// Deduplicated, sorted contract-declaring owners (`sources.input` ∪ `sources.result`).
    pub(crate) declaring_owners: Vec<String>,
    /// Deduplicated, sorted effect-configuring owners (`sources.effects`).
    pub(crate) consumer_owners: Vec<String>,
    /// Number of configured effect instances.
    pub(crate) configured_effect_count: usize,
    /// Number of documented input fields.
    pub(crate) input_count: usize,
    /// Number of documented result fields.
    pub(crate) result_count: usize,
    /// Documented input and result field names for fast `?q=` matching.
    pub(crate) field_names: Vec<String>,
    /// Configured effect instance names for fast `?q=` matching.
    pub(crate) configured_effects: Vec<String>,
}

/// Aggregate capability health counts for one release platform's ability graph.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct AbilityReleaseHealth {
    /// Distinct ability families declared in this release platform.
    pub(crate) total_abilities: usize,
    /// Total cross-package operation records across all documented packages.
    pub(crate) total_operations: usize,
    /// Operations with a selected handler (`handler_available == true`).
    pub(crate) selected_count: usize,
    /// Operations without a selected handler (`handler_available == false`).
    pub(crate) unselected_count: usize,
    /// Operations with more than one distinct handler provider.
    pub(crate) multi_provider_count: usize,
    /// Sum of configured effect instances across all operation records.
    pub(crate) total_configured_effects: usize,
    /// Number of documented packages in the release ability graph.
    pub(crate) total_packages: usize,
}

/// Pre-projected cross-package index of all ability operations in one release
/// platform, cached inside [`CachedNativeReleaseGraph`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct AbilityIndexSummary {
    /// Cross-package operation records sorted by `(ability, operation, package, version)`.
    pub(crate) operations: Vec<AbilityOperationRecord>,
    /// Operation count per distinct ability family, in lexical order.
    pub(crate) ability_counts: BTreeMap<String, usize>,
    /// Operation count per coarse OS subsystem bucket, in architecture order.
    pub(crate) subsystem_counts: BTreeMap<AbilitySubsystem, usize>,
    /// Aggregate release health statistics.
    pub(crate) health: AbilityReleaseHealth,
}

impl AbilityIndexSummary {
    /// Projects an [`AbilityIndexSummary`] from already-verified
    /// `(reference_index, reference, document)` triples without re-parsing JSON.
    ///
    /// Every operation is attributed strictly to packages that directly declare,
    /// handle, or consume it (`OperationReference::participation_for`), so
    /// inherited `@base` and transitive dependency operations are never
    /// duplicated across non-participating packages.
    #[must_use]
    pub(crate) fn from_checked_refs<'a>(
        items: impl IntoIterator<Item = (usize, &'a ReleasedReference, &'a RuntimeDocument)>,
        _total_packages: usize,
    ) -> Self {
        let mut operations = Vec::new();
        let mut providers_by_operation: BTreeMap<(String, String), BTreeSet<String>> =
            BTreeMap::new();
        let mut participating_packages: BTreeSet<usize> = BTreeSet::new();

        for (reference_index, reference, document) in items {
            let Some(module_ref) = document.reference() else {
                continue;
            };
            let identity = &reference.identity;
            let document_sha256 = identity.document_sha256.to_string();

            for (ability, op_map) in &module_ref.abilities {
                if op_map.is_empty() {
                    continue;
                }
                let subsystem = AbilitySubsystem::classify(ability);
                for (op_name, operation) in op_map {
                    let handler_owners = unique_owners(operation.sources.handler.iter());
                    if !handler_owners.is_empty() {
                        let providers = providers_by_operation
                            .entry((ability.clone(), op_name.clone()))
                            .or_default();
                        for owner in &handler_owners {
                            providers.insert(owner.clone());
                        }
                    }

                    let participation = operation.participation_for(&identity.package);
                    if !participation.participates() {
                        continue;
                    }
                    participating_packages.insert(reference_index);

                    let declaring_owners = unique_owners(
                        operation
                            .sources
                            .input
                            .iter()
                            .chain(&operation.sources.result),
                    );
                    let consumer_owners = unique_owners(operation.sources.effects.iter());

                    let field_names: Vec<String> = operation
                        .input
                        .keys()
                        .chain(operation.result.keys())
                        .cloned()
                        .collect::<BTreeSet<_>>()
                        .into_iter()
                        .collect();
                    let configured_effects = if participation.consumes {
                        operation.configured_effects.clone()
                    } else {
                        Vec::new()
                    };

                    operations.push(AbilityOperationRecord {
                        reference_index,
                        ability: ability.clone(),
                        operation: op_name.clone(),
                        subsystem,
                        package: identity.package.clone(),
                        version: identity.version.clone(),
                        platform: identity.platform.clone(),
                        document_sha256: document_sha256.clone(),
                        roles: AbilityRoles {
                            declares: participation.declares,
                            handles: participation.handles,
                            consumes: participation.consumes,
                        },
                        handler_available: operation.handler_available,
                        multi_provider: false,
                        handler_owners,
                        declaring_owners,
                        consumer_owners,
                        configured_effect_count: configured_effects.len(),
                        input_count: operation.input.len(),
                        result_count: operation.result.len(),
                        field_names,
                        configured_effects,
                    });
                }
            }
        }

        operations.sort_by(|left, right| {
            (
                &left.ability,
                &left.operation,
                &left.package,
                &left.version,
                left.reference_index,
            )
                .cmp(&(
                    &right.ability,
                    &right.operation,
                    &right.package,
                    &right.version,
                    right.reference_index,
                ))
        });

        let mut ability_counts: BTreeMap<String, usize> = BTreeMap::new();
        let mut subsystem_counts: BTreeMap<AbilitySubsystem, usize> = BTreeMap::new();
        let mut health = AbilityReleaseHealth {
            total_packages: participating_packages.len(),
            ..AbilityReleaseHealth::default()
        };

        for record in &mut operations {
            let release_provider_count = providers_by_operation
                .get(&(record.ability.clone(), record.operation.clone()))
                .map_or(0, BTreeSet::len);
            record.multi_provider = record.handler_owners.len() > 1 || release_provider_count > 1;

            *ability_counts.entry(record.ability.clone()).or_default() += 1;
            *subsystem_counts.entry(record.subsystem).or_default() += 1;

            health.total_operations += 1;
            if record.handler_available {
                health.selected_count += 1;
            } else {
                health.unselected_count += 1;
            }
            if record.multi_provider {
                health.multi_provider_count += 1;
            }
            health.total_configured_effects = health
                .total_configured_effects
                .saturating_add(record.configured_effect_count);
        }
        health.total_abilities = ability_counts.len();

        Self {
            operations,
            ability_counts,
            subsystem_counts,
            health,
        }
    }

    /// Verifies every reference in `graph` fail-closed and projects its
    /// [`AbilityIndexSummary`].
    ///
    /// # Errors
    ///
    /// Returns an error if any retained reference fails its checked identity or
    /// SHA-256 digest.
    #[cfg(test)]
    pub(crate) fn from_graph(graph: &NativeReleaseGraph) -> anyhow::Result<Self> {
        let mut checked = Vec::with_capacity(graph.references.len());
        for reference in &graph.references {
            checked.push(reference.check()?);
        }
        let items = graph
            .references
            .iter()
            .zip(checked.iter())
            .enumerate()
            .map(|(index, (reference, document))| (index, reference, document));
        Ok(Self::from_checked_refs(items, graph.references.len()))
    }

    /// Estimates the heap footprint of this pre-projected summary for cache
    /// byte-budget accounting.
    #[must_use]
    pub(crate) fn estimated_bytes(&self) -> usize {
        let mut total = std::mem::size_of::<Self>()
            .saturating_add(std::mem::size_of_val(self.operations.as_slice()));
        for record in &self.operations {
            total = total
                .saturating_add(record.ability.len())
                .saturating_add(record.operation.len())
                .saturating_add(record.package.len())
                .saturating_add(record.version.len())
                .saturating_add(record.platform.len())
                .saturating_add(record.document_sha256.len())
                .saturating_add(vec_string_bytes(&record.handler_owners))
                .saturating_add(vec_string_bytes(&record.declaring_owners))
                .saturating_add(vec_string_bytes(&record.consumer_owners))
                .saturating_add(vec_string_bytes(&record.field_names))
                .saturating_add(vec_string_bytes(&record.configured_effects));
        }
        for ability in self.ability_counts.keys() {
            total = total
                .saturating_add(ability.len())
                .saturating_add(std::mem::size_of::<usize>());
        }
        total.max(1)
    }
}

fn unique_owners<'a>(sources: impl Iterator<Item = &'a DefinitionSource>) -> Vec<String> {
    sources
        .map(|source| source.owner.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

fn vec_string_bytes(items: &[String]) -> usize {
    items.iter().fold(std::mem::size_of_val(items), |acc, s| {
        acc.saturating_add(s.len())
    })
}

/// One computed release ability graph together with its pre-projected ability
/// index summary, platform list, canonical JSON, and SHA-256 ETag.
#[derive(Debug)]
pub(crate) struct CachedNativeReleaseGraph {
    /// Exact checked native release graph for the selected platform.
    pub(crate) graph: NativeReleaseGraph,
    /// Pre-projected cross-package ability operations, subsystem counts, and health stats.
    pub(crate) summary: Arc<AbilityIndexSummary>,
    /// Distinct documented platforms for the release, in lexical order.
    pub(crate) platforms: Vec<String>,
    /// Canonical JSON encoding of `graph`, validated once on creation.
    pub(crate) canonical_json: Vec<u8>,
    /// `sha256:<hex>` digest of `canonical_json`.
    pub(crate) etag: String,
}

/// Immutable cache key for one verified documentation artifact.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct NativeDocCacheKey {
    pub(crate) registry_id: i64,
    pub(crate) store_path: String,
    pub(crate) nar_hash: String,
    pub(crate) document_sha256: String,
}

/// Cache key for one release's computed ability graph bundle.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct ReleaseGraphCacheKey {
    pub(crate) registry_id: i64,
    pub(crate) release: String,
    pub(crate) platform: String,
    pub(crate) catalog_identity: NativeReleaseCatalogIdentity,
}

/// Cache key for one release's verified documentation search index.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct ReleaseDocIndexCacheKey {
    pub(crate) registry_id: i64,
    pub(crate) release: String,
    pub(crate) catalog_identity: NativeReleaseCatalogIdentity,
}

/// Shared bounded caches attached to [`crate::service::RpcService`].
#[derive(Debug)]
pub(crate) struct NativeDocumentationCaches {
    /// Verified immutable `options.json` artifacts by content digest.
    pub(crate) documents: BoundedLruCache<NativeDocCacheKey, Arc<CachedNativeDocumentation>>,
    /// Computed release ability graphs by release, platform, and catalog identity.
    pub(crate) release_graphs: BoundedLruCache<ReleaseGraphCacheKey, Arc<CachedNativeReleaseGraph>>,
    /// Verified release search projections by release and catalog identity.
    pub(crate) release_doc_indexes:
        BoundedLruCache<ReleaseDocIndexCacheKey, Arc<Vec<NativeDocumentationIndex>>>,
}

impl Default for NativeDocumentationCaches {
    fn default() -> Self {
        Self::new()
    }
}

impl NativeDocumentationCaches {
    /// Constructs empty bounded caches with production entry and byte caps.
    #[must_use]
    pub(crate) fn new() -> Self {
        Self {
            documents: BoundedLruCache::new(MAX_DOCUMENT_CACHE_ENTRIES, MAX_DOCUMENT_CACHE_BYTES),
            release_graphs: BoundedLruCache::new(
                MAX_RELEASE_GRAPH_CACHE_ENTRIES,
                MAX_RELEASE_GRAPH_CACHE_BYTES,
            ),
            release_doc_indexes: BoundedLruCache::new(
                MAX_RELEASE_INDEX_CACHE_ENTRIES,
                MAX_RELEASE_INDEX_CACHE_BYTES,
            ),
        }
    }
}

/// Estimates the heap footprint of one release documentation search index for
/// cache byte-budget accounting.
#[must_use]
pub(crate) fn estimate_doc_index_bytes(documents: &[NativeDocumentationIndex]) -> usize {
    let mut total = std::mem::size_of_val(documents);
    for doc in documents {
        total = total
            .saturating_add(doc.package.len())
            .saturating_add(doc.version.len())
            .saturating_add(doc.platform.len())
            .saturating_add(doc.document_sha256.len())
            .saturating_add(doc.store_path.len())
            .saturating_add(doc.search.len().saturating_mul(128));
        for entry in &doc.search {
            total = total
                .saturating_add(entry.key.len())
                .saturating_add(entry.title.len())
                .saturating_add(entry.kind.len())
                .saturating_add(entry.summary.len())
                .saturating_add(entry.owner.as_ref().map_or(0, String::len))
                .saturating_add(
                    entry
                        .path
                        .as_ref()
                        .map_or(0, |segs| segs.iter().map(String::len).sum()),
                )
                .saturating_add(entry.terms.len().saturating_mul(24));
        }
    }
    total.max(1)
}

#[derive(Debug)]
struct CacheEntry<V> {
    tick: u64,
    bytes: usize,
    value: V,
}

#[derive(Debug)]
struct LruInner<K, V> {
    next_tick: u64,
    total_bytes: usize,
    entries: HashMap<K, CacheEntry<V>>,
    order: BTreeMap<u64, K>,
}

/// Thread-safe, entry- and byte-bounded LRU cache without external dependencies.
#[derive(Debug)]
pub(crate) struct BoundedLruCache<K, V> {
    max_entries: usize,
    max_bytes: usize,
    inner: Mutex<LruInner<K, V>>,
}

impl<K, V> BoundedLruCache<K, V>
where
    K: Eq + Hash + Clone,
    V: Clone,
{
    /// Constructs a cache bounded by at most `max_entries` items and `max_bytes`
    /// estimated payload bytes.
    #[must_use]
    pub(crate) fn new(max_entries: usize, max_bytes: usize) -> Self {
        Self {
            max_entries,
            max_bytes,
            inner: Mutex::new(LruInner {
                next_tick: 0,
                total_bytes: 0,
                entries: HashMap::new(),
                order: BTreeMap::new(),
            }),
        }
    }

    /// Returns a cloned value for `key` and marks it most recently used.
    #[must_use]
    pub(crate) fn get(&self, key: &K) -> Option<V> {
        let mut guard = match self.inner.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        let next_tick = guard.next_tick.wrapping_add(1);
        let (old_tick, value) = {
            let entry = guard.entries.get_mut(key)?;
            let previous = entry.tick;
            entry.tick = next_tick;
            (previous, entry.value.clone())
        };
        guard.next_tick = next_tick;
        guard.order.remove(&old_tick);
        guard.order.insert(next_tick, key.clone());
        Some(value)
    }

    /// Inserts or updates `key` with estimated byte size `bytes`, evicting
    /// least recently used entries as needed to stay within bounds.
    ///
    /// Entries larger than `max_bytes` or when `max_entries == 0` are ignored
    /// rather than evicting all smaller cached items.
    pub(crate) fn insert(&self, key: K, value: V, bytes: usize) {
        if self.max_entries == 0 || bytes > self.max_bytes {
            return;
        }
        let mut guard = match self.inner.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        if let Some(previous) = guard.entries.remove(&key) {
            guard.order.remove(&previous.tick);
            guard.total_bytes = guard.total_bytes.saturating_sub(previous.bytes);
        }
        while guard.entries.len() >= self.max_entries
            || guard.total_bytes.saturating_add(bytes) > self.max_bytes
        {
            let Some((_, oldest_key)) = guard.order.pop_first() else {
                break;
            };
            if let Some(evicted) = guard.entries.remove(&oldest_key) {
                guard.total_bytes = guard.total_bytes.saturating_sub(evicted.bytes);
            }
        }
        let tick = guard.next_tick.wrapping_add(1);
        guard.next_tick = tick;
        guard.total_bytes = guard.total_bytes.saturating_add(bytes);
        guard.order.insert(tick, key.clone());
        guard.entries.insert(key, CacheEntry { tick, bytes, value });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_lru_evicts_least_recently_used_by_entry_count() {
        let cache = BoundedLruCache::new(2, 1024);
        cache.insert("a", 1, 10);
        cache.insert("b", 2, 10);
        // Touch "a" so "b" becomes least recently used.
        assert_eq!(cache.get(&"a"), Some(1));
        cache.insert("c", 3, 10);

        assert_eq!(cache.get(&"a"), Some(1));
        assert_eq!(cache.get(&"b"), None);
        assert_eq!(cache.get(&"c"), Some(3));
    }

    #[test]
    fn bounded_lru_evicts_by_byte_budget_and_skips_oversized_entries() {
        let cache = BoundedLruCache::new(10, 100);
        cache.insert("a", 1, 60);
        cache.insert("b", 2, 40);
        assert_eq!(cache.get(&"a"), Some(1));
        assert_eq!(cache.get(&"b"), Some(2));

        // Oversized entry is skipped without clearing existing entries.
        cache.insert("huge", 99, 101);
        assert_eq!(cache.get(&"huge"), None);
        assert_eq!(cache.get(&"a"), Some(1));
        assert_eq!(cache.get(&"b"), Some(2));

        // Touching "b" already happened last, so inserting 50 bytes evicts "a".
        cache.insert("c", 3, 50);
        assert_eq!(cache.get(&"a"), None);
        assert_eq!(cache.get(&"b"), Some(2));
        assert_eq!(cache.get(&"c"), Some(3));

        // Updating an existing key adjusts byte accounting cleanly.
        cache.insert("b", 20, 45);
        assert_eq!(cache.get(&"b"), Some(20));
        assert_eq!(cache.get(&"c"), Some(3));
    }

    #[test]
    fn ability_subsystem_classifies_real_aos_abilities_and_parses_slugs() {
        assert_eq!(
            AbilitySubsystem::classify("bootPreparation"),
            AbilitySubsystem::Boot
        );
        assert_eq!(
            AbilitySubsystem::classify("bootTransactionStorage"),
            AbilitySubsystem::Boot
        );
        assert_eq!(
            AbilitySubsystem::classify("serviceManagement"),
            AbilitySubsystem::Services
        );
        assert_eq!(
            AbilitySubsystem::classify("configuration"),
            AbilitySubsystem::Services
        );
        assert_eq!(
            AbilitySubsystem::classify("ebpfNetworkPolicy"),
            AbilitySubsystem::Networking
        );
        assert_eq!(
            AbilitySubsystem::classify("storageProvisioning"),
            AbilitySubsystem::Storage
        );
        assert_eq!(
            AbilitySubsystem::classify("zfsDataset"),
            AbilitySubsystem::Storage
        );
        assert_eq!(
            AbilitySubsystem::classify("ebpfLsm"),
            AbilitySubsystem::Identity
        );
        assert_eq!(
            AbilitySubsystem::classify("sandbox"),
            AbilitySubsystem::Identity
        );
        assert_eq!(
            AbilitySubsystem::classify("k3sConfiguration"),
            AbilitySubsystem::Orchestration
        );
        assert_eq!(
            AbilitySubsystem::classify("kernelTunables"),
            AbilitySubsystem::Kernel
        );
        assert_eq!(AbilitySubsystem::classify("json"), AbilitySubsystem::Other);

        for subsystem in AbilitySubsystem::ALL {
            assert_eq!(AbilitySubsystem::parse(subsystem.slug()), Some(subsystem));
            assert_eq!(
                AbilitySubsystem::parse(&subsystem.slug().to_ascii_uppercase()),
                Some(subsystem)
            );
        }
        assert_eq!(AbilitySubsystem::parse("unknown"), None);
    }

    #[test]
    fn ability_index_summary_projects_health_subsystems_and_multi_provider_counts() {
        use aos_core::Sha256Digest;
        use aos_module_docs::runtime::deployment::NativePackageIdentity;

        let make_ref = |pkg: &str,
                        ability: &str,
                        op: &str,
                        handler_available: bool,
                        handlers: &[&str],
                        effects: &[&str]| {
            let handler_sources: Vec<_> = handlers
                .iter()
                .map(|owner| {
                    serde_json::json!({
                        "file": "/module.nix",
                        "owner": owner,
                        "priority": 100,
                        "provenance": "package"
                    })
                })
                .collect();
            let effect_sources: Vec<_> = effects
                .iter()
                .map(|owner| {
                    serde_json::json!({
                        "file": "/module.nix",
                        "owner": owner,
                        "priority": 100,
                        "provenance": "package"
                    })
                })
                .collect();
            let reference_json = serde_json::to_string(&serde_json::json!({
                "schema": "aos.module.documentation",
                "scope": ["package", pkg],
                "system": "x86_64-linux",
                "packages": [{"name": pkg, "version": "1.0.0"}],
                "options": [],
                "abilities": {
                    ability: {
                        op: {
                            "input": {
                                "target": {"description": "Target", "type": {"kind": "string"}}
                            },
                            "result": {
                                "ok": {"description": "Done", "type": {"kind": "bool"}}
                            },
                            "inputType": {"kind": "record", "fields": {"target": {"kind": "string"}}, "optional_fields": []},
                            "resultType": {"kind": "record", "fields": {"ok": {"kind": "bool"}}, "optional_fields": []},
                            "handlerAvailable": handler_available,
                            "configuredEffects": ["main", "backup"],
                            "sources": {
                                "input": [{"file": "/module.nix", "owner": "@base", "priority": 100, "provenance": "base"}],
                                "result": [{"file": "/module.nix", "owner": "@base", "priority": 100, "provenance": "base"}],
                                "handler": handler_sources,
                                "effects": effect_sources
                            }
                        }
                    }
                }
            }))
            .unwrap();
            let document_sha256 = Sha256Digest::of_bytes(reference_json.as_bytes());
            ReleasedReference {
                identity: NativePackageIdentity {
                    registry_commit: "a".repeat(40),
                    package: pkg.into(),
                    version: "1.0.0".into(),
                    platform: "x86_64-linux".into(),
                    document_sha256,
                },
                reference_json,
            }
        };

        let graph = NativeReleaseGraph {
            schema: "aos.module.release-graph".into(),
            release: "2026.9.0".into(),
            registry_commit: "a".repeat(40),
            platform: "x86_64-linux".into(),
            references: vec![
                make_ref("nginx", "service", "ensure", true, &["systemd"], &["nginx"]),
                make_ref("caddy", "service", "ensure", true, &["openrc"], &["caddy"]),
                make_ref("systemd", "service", "ensure", true, &["systemd"], &[]),
                // Inherited @base / transitive operation with zero participation
                // from `zlib` must be omitted instead of misattributed.
                make_ref("zlib", "service", "ensure", true, &["systemd"], &[]),
                make_ref("app", "network", "route", false, &[], &["app"]),
            ],
        };

        let summary = AbilityIndexSummary::from_graph(&graph).unwrap();
        assert_eq!(summary.health.total_packages, 4);
        assert_eq!(summary.health.total_abilities, 2);
        assert_eq!(summary.health.total_operations, 4);
        assert_eq!(summary.health.selected_count, 3);
        assert_eq!(summary.health.unselected_count, 1);
        assert_eq!(summary.health.multi_provider_count, 3);
        assert_eq!(summary.health.total_configured_effects, 6);
        assert_eq!(summary.ability_counts.get("service"), Some(&3));
        assert_eq!(summary.ability_counts.get("network"), Some(&1));
        assert_eq!(
            summary.subsystem_counts.get(&AbilitySubsystem::Services),
            Some(&3)
        );
        assert_eq!(
            summary.subsystem_counts.get(&AbilitySubsystem::Networking),
            Some(&1)
        );

        // Non-participating `zlib` is excluded completely, and only `systemd`
        // matches `role=handles`.
        assert!(summary.operations.iter().all(|rec| rec.package != "zlib"));
        let handlers: Vec<&str> = summary
            .operations
            .iter()
            .filter(|rec| rec.roles.matches("handles"))
            .map(|rec| rec.package.as_str())
            .collect();
        assert_eq!(handlers, vec!["systemd"]);
        let consumers: Vec<&str> = summary
            .operations
            .iter()
            .filter(|rec| rec.roles.matches("consumes"))
            .map(|rec| rec.package.as_str())
            .collect();
        assert_eq!(consumers, vec!["app", "caddy", "nginx"]);
        assert!(summary.estimated_bytes() > 0);
    }
}
