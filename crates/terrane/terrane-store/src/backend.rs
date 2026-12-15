//! Asynchronous [`ObjectStore`] trait and key-class/mode-enforcing [`TypedStore`].

use async_trait::async_trait;
use bytes::Bytes;
use terrane_format::keys::StoreKey;

use crate::clock::NonceSource;
use crate::error::StoreError;
use crate::model::{
    CreateOutcome, GetResult, HeadResult, ListEntry, OpenMode, StoreOp, SwapOutcome,
    key_class_permits,
};
use crate::probe::{probe_create_only, probe_create_swap, probe_store};

/// Low-level object store interface providing read-after-write single-key
/// primitives and eventually-consistent prefix listing (`Terrane.Store`).
#[async_trait]
pub trait ObjectStore: Send + Sync {
    /// Reads the value and metadata stored under `key`, or `None` if absent.
    async fn get(&self, key: &str) -> Result<Option<GetResult>, StoreError>;

    /// Reads up to `len` bytes starting at byte `offset` of `key`, or `None`
    /// if `key` is absent or `offset` lies at or past EOF.
    ///
    /// Backends that support positional reads (`FsStore`, `MemoryBucket`,
    /// `S3Store`) override this method to transfer only `[offset, offset + len)`.
    async fn get_range(
        &self,
        key: &str,
        offset: u64,
        len: u64,
    ) -> Result<Option<Bytes>, StoreError> {
        let Some(res) = self.get(key).await? else {
            return Ok(None);
        };
        if len == 0 {
            return Ok(Some(Bytes::new()));
        }
        let total = res.value.len() as u64;
        if offset >= total {
            return Ok(None);
        }
        let start = usize::try_from(offset).unwrap_or(res.value.len());
        let take = usize::try_from(len).unwrap_or(res.value.len());
        let end = start.saturating_add(take).min(res.value.len());
        Ok(Some(res.value.slice(start..end)))
    }

    /// Reads metadata for `key` without transferring its body, or `None` if absent.
    async fn head(&self, key: &str) -> Result<Option<HeadResult>, StoreError>;

    /// Atomically creates `key` with `value` only if `key` does not already exist.
    async fn create(&self, key: &str, value: Bytes) -> Result<CreateOutcome, StoreError>;

    /// Atomically replaces `key` with `value` only if `key` currently carries `expected_etag`.
    async fn swap(
        &self,
        key: &str,
        expected_etag: &str,
        value: Bytes,
    ) -> Result<SwapOutcome, StoreError>;

    /// Deletes `key` (idempotent if already absent) and returns the store's observed clock.
    async fn delete(&self, key: &str) -> Result<u64, StoreError>;

    /// Lists keys beginning with `prefix`, sorted lexicographically by key.
    async fn list_prefix(&self, prefix: &str) -> Result<Vec<ListEntry>, StoreError>;
}

/// Wrapper around an [`ObjectStore`] that enforces both:
///
/// 1. [`terrane_format::keys::KeyClass`] request discipline (`Terrane.Store.KeyClass.permits`),
///    forbidding `swap` on `immutable`/`tombstone` keys, `delete` on `swap` keys, and
///    any non-probe access to `PROBE/<nonce>` keys.
/// 2. [`OpenMode::ReadOnly`] fail-closed gating (`Terrane.Store.Mode.allows`), refusing
///    all mutations if the startup capability probe failed.
#[derive(Debug, Clone)]
pub struct TypedStore<B> {
    backend: B,
    mode: OpenMode,
}

impl<B: ObjectStore> TypedStore<B> {
    /// Probes `backend` using a fresh per-invocation `PROBE/<nonce>` key and opens
    /// it in [`OpenMode::ReadWrite`] only if all eleven conditional-write checks pass.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if acquiring a probe nonce or executing probe I/O fails.
    pub async fn open(backend: B, nonces: &dyn NonceSource) -> Result<Self, StoreError> {
        let nonce = nonces.next_nonce()?;
        let mode = probe_store(&backend, nonce).await?;
        Ok(Self { backend, mode })
    }

    /// Probes `backend` on `<prefix>PROBE/<nonce>` with the 9-step `createSwap`
    /// probe (never issuing `DELETE`) and opens in [`OpenMode::CreateSwap`] only
    /// if all nine checks pass, failing closed to [`OpenMode::ReadOnly`].
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if acquiring a probe nonce or executing probe I/O fails.
    pub async fn open_create_swap(
        backend: B,
        prefix: &str,
        nonces: &dyn NonceSource,
    ) -> Result<Self, StoreError> {
        let nonce = nonces.next_nonce()?;
        let mode = probe_create_swap(&backend, prefix, nonce).await?;
        Ok(Self { backend, mode })
    }

    /// Probes `backend` on `<prefix>PROBE/<nonce>` with the 3-step `createOnly`
    /// probe (never issuing `SWAP` or `DELETE`) and opens in
    /// [`OpenMode::CreateOnly`] only if all three checks pass, failing closed to
    /// [`OpenMode::ReadOnly`].
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if acquiring a probe nonce or executing probe I/O fails.
    pub async fn open_create_only(
        backend: B,
        prefix: &str,
        nonces: &dyn NonceSource,
    ) -> Result<Self, StoreError> {
        let nonce = nonces.next_nonce()?;
        let mode = probe_create_only(&backend, prefix, nonce).await?;
        Ok(Self { backend, mode })
    }

    /// Constructs a [`TypedStore`] directly from an already-probed backend and mode.
    #[must_use]
    pub const fn from_parts(backend: B, mode: OpenMode) -> Self {
        Self { backend, mode }
    }

    /// Returns the active [`OpenMode`] (`ReadWrite` or `ReadOnly`).
    #[must_use]
    pub const fn mode(&self) -> OpenMode {
        self.mode
    }

    /// Returns a shared reference to the underlying backend.
    #[must_use]
    pub const fn backend(&self) -> &B {
        &self.backend
    }

    /// Consumes the wrapper and returns the underlying backend.
    #[must_use]
    pub fn into_inner(self) -> B {
        self.backend
    }

    fn authorize(&self, key: &StoreKey, op: StoreOp) -> Result<String, StoreError> {
        let class = key.key_class().ok_or(StoreError::ProbeKeyForbidden)?;
        let rendered = key.render()?;
        if !key_class_permits(class, op) {
            return Err(StoreError::KeyClassViolation {
                key: rendered,
                class,
                operation: op.as_str(),
            });
        }
        if !self.mode.allows(op) {
            return Err(StoreError::ReadOnly);
        }
        Ok(rendered)
    }

    /// Reads `key`, enforcing key-class rules (permitted on all non-probe keys).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::ProbeKeyForbidden`] for `StoreKey::Probe`,
    /// [`StoreError::Format`] for invalid keys, or any backend I/O error.
    pub async fn get(&self, key: &StoreKey) -> Result<Option<GetResult>, StoreError> {
        let rendered = self.authorize(key, StoreOp::Get)?;
        self.backend.get(&rendered).await
    }

    /// Reads up to `len` bytes starting at byte `offset` of `key`, enforcing
    /// key-class rules without transferring the entire object when supported.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::ProbeKeyForbidden`] for `StoreKey::Probe`,
    /// [`StoreError::Format`] for invalid keys, or any backend I/O error.
    pub async fn get_range(
        &self,
        key: &StoreKey,
        offset: u64,
        len: u64,
    ) -> Result<Option<Bytes>, StoreError> {
        let rendered = self.authorize(key, StoreOp::Get)?;
        self.backend.get_range(&rendered, offset, len).await
    }

    /// Reads metadata for `key` without transferring its body.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::ProbeKeyForbidden`] for `StoreKey::Probe`,
    /// [`StoreError::Format`] for invalid keys, or any backend I/O error.
    pub async fn head(&self, key: &StoreKey) -> Result<Option<HeadResult>, StoreError> {
        let rendered = self.authorize(key, StoreOp::Get)?;
        self.backend.head(&rendered).await
    }

    /// Atomically creates `key` if absent, enforcing both key-class and read-write mode.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::ReadOnly`], [`StoreError::KeyClassViolation`],
    /// [`StoreError::ProbeKeyForbidden`], or any backend error.
    pub async fn create(&self, key: &StoreKey, value: Bytes) -> Result<CreateOutcome, StoreError> {
        let rendered = self.authorize(key, StoreOp::Create)?;
        self.backend.create(&rendered, value).await
    }

    /// Atomically compares and swaps `key` against `expected_etag`.
    ///
    /// Only permitted on [`terrane_format::keys::KeyClass::Swap`] keys (`refs` and `gc/lease`).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::ReadOnly`], [`StoreError::KeyClassViolation`],
    /// [`StoreError::ProbeKeyForbidden`], or any backend error.
    pub async fn swap(
        &self,
        key: &StoreKey,
        expected_etag: &str,
        value: Bytes,
    ) -> Result<SwapOutcome, StoreError> {
        let rendered = self.authorize(key, StoreOp::Swap)?;
        self.backend.swap(&rendered, expected_etag, value).await
    }

    /// Deletes `key`, refusing `Swap`-class keys (`refs` and `gc/lease`) and read-only stores.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::ReadOnly`], [`StoreError::KeyClassViolation`],
    /// [`StoreError::ProbeKeyForbidden`], or any backend error.
    pub async fn delete(&self, key: &StoreKey) -> Result<u64, StoreError> {
        let rendered = self.authorize(key, StoreOp::Delete)?;
        self.backend.delete(&rendered).await
    }

    /// Lists keys matching `prefix`.
    ///
    /// # Errors
    ///
    /// Returns any backend listing error.
    pub async fn list_prefix(&self, prefix: &str) -> Result<Vec<ListEntry>, StoreError> {
        self.backend.list_prefix(prefix).await
    }
}
