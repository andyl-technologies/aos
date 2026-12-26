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

use std::collections::{BTreeMap, HashMap};
use std::hash::Hash;
use std::sync::{Arc, Mutex};

use aos_hub_db::db::{NativeDocumentationIndex, NativeReleaseCatalogIdentity};
use aos_module_docs::runtime::RuntimeDocument;
use aos_module_docs::runtime::deployment::NativeReleaseGraph;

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

/// One computed release ability graph together with its platform list and
/// precomputed canonical JSON and SHA-256 ETag.
#[derive(Debug)]
pub(crate) struct CachedNativeReleaseGraph {
    /// Exact checked native release graph for the selected platform.
    pub(crate) graph: NativeReleaseGraph,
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
}
