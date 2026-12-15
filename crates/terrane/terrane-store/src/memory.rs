//! Deterministic in-memory object store backends (`Terrane.Store.Bucket`).
//!
//! Provides:
//! - [`MemoryBucket`]: faithful implementation of `Bucket.apply` with
//!   strictly monotonic tags, `Entry.created` preserved across `swap`, and
//!   lag-aware `Listing` (`e.created + list_lag <= now`).
//! - [`UnconditionalBucket`]: faulty store implementing `Bucket.applyUnconditional`
//!   (ignoring conditional write headers) for proving that [`crate::probe::probe_store`]
//!   rejects unconditional backends to [`crate::model::OpenMode::ReadOnly`].

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use bytes::Bytes;

use crate::backend::ObjectStore;
use crate::error::StoreError;
use crate::model::{CreateOutcome, GetResult, HeadResult, ListEntry, SwapOutcome};

#[derive(Debug, Clone)]
struct MemoryEntry {
    value: Bytes,
    tag: u64,
    created: u64,
    modified: u64,
}

#[derive(Debug)]
struct BucketState {
    entries: BTreeMap<String, MemoryEntry>,
    next_tag: u64,
    now: u64,
    list_lag: u64,
}

impl BucketState {
    fn new(now: u64, list_lag: u64) -> Self {
        Self {
            entries: BTreeMap::new(),
            next_tag: 0,
            now,
            list_lag,
        }
    }

    fn write_entry(&mut self, key: &str, value: Bytes) -> (String, u64) {
        let created = self
            .entries
            .get(key)
            .map_or(self.now, |existing| existing.created);
        let tag = self.next_tag;
        self.next_tag = self.next_tag.saturating_add(1);
        let now = self.now;
        self.entries.insert(
            key.to_owned(),
            MemoryEntry {
                value,
                tag,
                created,
                modified: now,
            },
        );
        (tag.to_string(), now)
    }
}

/// Deterministic, thread-safe in-memory [`ObjectStore`] matching
/// `Terrane.Store.Bucket.apply` and `Terrane.Store.Listing`.
#[derive(Debug, Clone)]
pub struct MemoryBucket {
    inner: Arc<Mutex<BucketState>>,
}

impl MemoryBucket {
    /// Creates an empty [`MemoryBucket`] at `now = 0` with `list_lag = 0`.
    #[must_use]
    pub fn new() -> Self {
        Self::with_clock(0, 0)
    }

    /// Creates an empty [`MemoryBucket`] initialized to store clock `now` and
    /// listing visibility lag `list_lag` (in seconds).
    #[must_use]
    pub fn with_clock(now: u64, list_lag: u64) -> Self {
        Self {
            inner: Arc::new(Mutex::new(BucketState::new(now, list_lag))),
        }
    }

    /// Returns the bucket's current clock in seconds.
    #[must_use]
    pub fn now(&self) -> u64 {
        self.lock_state().now
    }

    /// Sets the bucket's clock directly to `now`.
    pub fn set_now(&self, now: u64) {
        self.lock_state().now = now;
    }

    /// Advances the bucket's clock by `elapsed` seconds.
    pub fn advance(&self, elapsed: u64) {
        let mut state = self.lock_state();
        state.now = state.now.saturating_add(elapsed);
    }

    /// Configures the simulated `LIST` visibility lag in seconds.
    ///
    /// Keys with `entry.created + list_lag > now` are omitted by `list_prefix`,
    /// modeling `Terrane.Store.Listing`.
    pub fn set_list_lag(&self, list_lag: u64) {
        self.lock_state().list_lag = list_lag;
    }

    /// Returns the total number of keys currently stored (ignoring `list_lag`).
    #[must_use]
    pub fn len(&self) -> usize {
        self.lock_state().entries.len()
    }

    /// Returns whether the bucket holds no keys.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Returns all currently stored keys in sorted order (ignoring `list_lag`).
    #[must_use]
    pub fn all_keys(&self) -> Vec<String> {
        self.lock_state().entries.keys().cloned().collect()
    }

    fn lock_state(&self) -> std::sync::MutexGuard<'_, BucketState> {
        match self.inner.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }
}

impl Default for MemoryBucket {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl ObjectStore for MemoryBucket {
    async fn get(&self, key: &str) -> Result<Option<GetResult>, StoreError> {
        let state = self.lock_state();
        let now = state.now;
        Ok(state.entries.get(key).map(|entry| GetResult {
            value: entry.value.clone(),
            etag: entry.tag.to_string(),
            created: entry.created,
            modified: entry.modified,
            store_now: now,
        }))
    }

    async fn get_range(
        &self,
        key: &str,
        offset: u64,
        len: u64,
    ) -> Result<Option<Bytes>, StoreError> {
        let state = self.lock_state();
        let Some(entry) = state.entries.get(key) else {
            return Ok(None);
        };
        if len == 0 {
            return Ok(Some(Bytes::new()));
        }
        let total = entry.value.len() as u64;
        if offset >= total {
            return Ok(None);
        }
        let start = usize::try_from(offset).unwrap_or(entry.value.len());
        let take = usize::try_from(len).unwrap_or(entry.value.len());
        let end = start.saturating_add(take).min(entry.value.len());
        Ok(Some(entry.value.slice(start..end)))
    }

    async fn head(&self, key: &str) -> Result<Option<HeadResult>, StoreError> {
        let state = self.lock_state();
        let now = state.now;
        Ok(state.entries.get(key).map(|entry| HeadResult {
            size: u64::try_from(entry.value.len()).unwrap_or(u64::MAX),
            etag: entry.tag.to_string(),
            created: entry.created,
            modified: entry.modified,
            store_now: now,
        }))
    }

    async fn create(&self, key: &str, value: Bytes) -> Result<CreateOutcome, StoreError> {
        let mut state = self.lock_state();
        if state.entries.contains_key(key) {
            return Ok(CreateOutcome::Taken);
        }
        let (etag, store_now) = state.write_entry(key, value);
        Ok(CreateOutcome::Created { etag, store_now })
    }

    async fn swap(
        &self,
        key: &str,
        expected_etag: &str,
        value: Bytes,
    ) -> Result<SwapOutcome, StoreError> {
        let mut state = self.lock_state();
        let matches = state
            .entries
            .get(key)
            .is_some_and(|entry| entry.tag.to_string() == expected_etag);
        if !matches {
            return Ok(SwapOutcome::Mismatch);
        }
        let (etag, store_now) = state.write_entry(key, value);
        Ok(SwapOutcome::Swapped { etag, store_now })
    }

    async fn delete(&self, key: &str) -> Result<u64, StoreError> {
        let mut state = self.lock_state();
        state.entries.remove(key);
        Ok(state.now)
    }

    async fn list_prefix(&self, prefix: &str) -> Result<Vec<ListEntry>, StoreError> {
        let state = self.lock_state();
        let now = state.now;
        let lag = state.list_lag;
        let mut out = Vec::new();
        for (key, entry) in &state.entries {
            if key.starts_with(prefix) && entry.created.saturating_add(lag) <= now {
                out.push(ListEntry {
                    key: key.clone(),
                    size: u64::try_from(entry.value.len()).unwrap_or(u64::MAX),
                    modified: entry.modified,
                });
            }
        }
        Ok(out)
    }
}

/// Faulty in-memory [`ObjectStore`] that accepts conditional writes while
/// ignoring their preconditions (`Terrane.Store.Bucket.applyUnconditional`).
///
/// Used in tests to verify that [`crate::probe::probe_store`] detects and
/// rejects unconditional stores to [`crate::model::OpenMode::ReadOnly`].
#[derive(Debug, Clone)]
pub struct UnconditionalBucket {
    inner: Arc<Mutex<BucketState>>,
}

impl UnconditionalBucket {
    /// Creates an empty [`UnconditionalBucket`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(BucketState::new(0, 0))),
        }
    }

    fn lock_state(&self) -> std::sync::MutexGuard<'_, BucketState> {
        match self.inner.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }
}

impl Default for UnconditionalBucket {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl ObjectStore for UnconditionalBucket {
    async fn get(&self, key: &str) -> Result<Option<GetResult>, StoreError> {
        let state = self.lock_state();
        let now = state.now;
        Ok(state.entries.get(key).map(|entry| GetResult {
            value: entry.value.clone(),
            etag: entry.tag.to_string(),
            created: entry.created,
            modified: entry.modified,
            store_now: now,
        }))
    }

    async fn get_range(
        &self,
        key: &str,
        offset: u64,
        len: u64,
    ) -> Result<Option<Bytes>, StoreError> {
        let state = self.lock_state();
        let Some(entry) = state.entries.get(key) else {
            return Ok(None);
        };
        if len == 0 {
            return Ok(Some(Bytes::new()));
        }
        let total = entry.value.len() as u64;
        if offset >= total {
            return Ok(None);
        }
        let start = usize::try_from(offset).unwrap_or(entry.value.len());
        let take = usize::try_from(len).unwrap_or(entry.value.len());
        let end = start.saturating_add(take).min(entry.value.len());
        Ok(Some(entry.value.slice(start..end)))
    }

    async fn head(&self, key: &str) -> Result<Option<HeadResult>, StoreError> {
        let state = self.lock_state();
        let now = state.now;
        Ok(state.entries.get(key).map(|entry| HeadResult {
            size: u64::try_from(entry.value.len()).unwrap_or(u64::MAX),
            etag: entry.tag.to_string(),
            created: entry.created,
            modified: entry.modified,
            store_now: now,
        }))
    }

    async fn create(&self, key: &str, value: Bytes) -> Result<CreateOutcome, StoreError> {
        let mut state = self.lock_state();
        let (etag, store_now) = state.write_entry(key, value);
        Ok(CreateOutcome::Created { etag, store_now })
    }

    async fn swap(
        &self,
        key: &str,
        _expected_etag: &str,
        value: Bytes,
    ) -> Result<SwapOutcome, StoreError> {
        let mut state = self.lock_state();
        let (etag, store_now) = state.write_entry(key, value);
        Ok(SwapOutcome::Swapped { etag, store_now })
    }

    async fn delete(&self, key: &str) -> Result<u64, StoreError> {
        let mut state = self.lock_state();
        state.entries.remove(key);
        Ok(state.now)
    }

    async fn list_prefix(&self, prefix: &str) -> Result<Vec<ListEntry>, StoreError> {
        let state = self.lock_state();
        let mut out = Vec::new();
        for (key, entry) in &state.entries {
            if key.starts_with(prefix) {
                out.push(ListEntry {
                    key: key.clone(),
                    size: u64::try_from(entry.value.len()).unwrap_or(u64::MAX),
                    modified: entry.modified,
                });
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use terrane_format::keys::StoreKey;

    use super::*;
    use crate::backend::TypedStore;
    use crate::clock::CounterNonceSource;
    use crate::model::OpenMode;
    use crate::probe::{PROBE_PAYLOAD_A, probe_store, probe_store_with_payloads};

    #[tokio::test]
    async fn memory_bucket_probe_and_swap_preserve_created() {
        let bucket = MemoryBucket::with_clock(100, 10);
        let nonce = [7u8; 16];

        let Ok(mode) = probe_store(&bucket, nonce).await else {
            panic!("probe");
        };
        assert_eq!(mode, OpenMode::ReadWrite);
        assert!(bucket.is_empty());

        let Ok(CreateOutcome::Created { etag: tag1, .. }) = bucket
            .create("public/refs/heads/main", Bytes::from_static(b"v1"))
            .await
        else {
            panic!("create");
        };
        // Too young for LIST under lag=10.
        let Ok(listed_early) = bucket.list_prefix("public/refs/").await else {
            panic!("list early");
        };
        assert!(listed_early.is_empty());

        bucket.advance(15);
        let Ok(SwapOutcome::Swapped { etag: tag2, .. }) = bucket
            .swap("public/refs/heads/main", &tag1, Bytes::from_static(b"v2"))
            .await
        else {
            panic!("swap");
        };
        assert_ne!(tag1, tag2);

        // Stale tag must be excluded.
        let Ok(stale) = bucket
            .swap("public/refs/heads/main", &tag1, Bytes::from_static(b"v3"))
            .await
        else {
            panic!("stale swap");
        };
        assert_eq!(stale, SwapOutcome::Mismatch);

        // Created timestamp must be preserved across swap so LIST still shows the key.
        let Ok(Some(got)) = bucket.get("public/refs/heads/main").await else {
            panic!("get");
        };
        assert_eq!(got.created, 100);
        assert_eq!(got.modified, 115);

        let Ok(listed) = bucket.list_prefix("public/refs/").await else {
            panic!("list");
        };
        assert_eq!(listed.len(), 1);
    }

    #[tokio::test]
    async fn probe_rejects_unconditional_and_preserves_taken_key() {
        let bad = UnconditionalBucket::new();
        let Ok(mode) = probe_store(&bad, [1u8; 16]).await else {
            panic!("probe unconditional");
        };
        assert_eq!(mode, OpenMode::ReadOnly);

        // Identical payloads fail without touching store.
        let good = MemoryBucket::new();
        let Ok(same_mode) = probe_store_with_payloads(
            &good,
            [2u8; 16],
            Bytes::from_static(PROBE_PAYLOAD_A),
            Bytes::from_static(PROBE_PAYLOAD_A),
        )
        .await
        else {
            panic!("probe same");
        };
        assert_eq!(same_mode, OpenMode::ReadOnly);
        assert!(good.is_empty());

        // Pre-existing probe key is preserved (never deleted on Taken).
        let nonce = [3u8; 16];
        let Ok(probe_key) = StoreKey::Probe(nonce).render() else {
            panic!("render");
        };
        let _ = good
            .create(&probe_key, Bytes::from_static(b"foreign"))
            .await;
        let Ok(taken_mode) = probe_store(&good, nonce).await else {
            panic!("probe taken");
        };
        assert_eq!(taken_mode, OpenMode::ReadOnly);
        let Ok(Some(preserved)) = good.get(&probe_key).await else {
            panic!("probe key must survive");
        };
        assert_eq!(preserved.value, Bytes::from_static(b"foreign"));
    }

    #[tokio::test]
    async fn typed_store_enforces_key_class_and_readonly() {
        let nonces = CounterNonceSource::default();
        let Ok(ro) = TypedStore::open(UnconditionalBucket::new(), &nonces).await else {
            panic!("open ro");
        };
        assert_eq!(ro.mode(), OpenMode::ReadOnly);
        assert!(matches!(
            ro.create(&StoreKey::Store, Bytes::from_static(b"x")).await,
            Err(StoreError::ReadOnly)
        ));

        let Ok(rw) = TypedStore::open(MemoryBucket::new(), &nonces).await else {
            panic!("open rw");
        };
        assert_eq!(rw.mode(), OpenMode::ReadWrite);

        // Immutable key forbids swap.
        assert!(matches!(
            rw.swap(&StoreKey::Store, "0", Bytes::from_static(b"x"))
                .await,
            Err(StoreError::KeyClassViolation { .. })
        ));
        // Swap key forbids delete.
        assert!(matches!(
            rw.delete(&StoreKey::Lease).await,
            Err(StoreError::KeyClassViolation { .. })
        ));
        // Probe key is forbidden through TypedStore.
        assert!(matches!(
            rw.get(&StoreKey::Probe([9u8; 16])).await,
            Err(StoreError::ProbeKeyForbidden)
        ));
    }
}
