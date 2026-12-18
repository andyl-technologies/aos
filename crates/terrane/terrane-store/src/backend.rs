//! Asynchronous [`ObjectStore`] trait and key-class/mode-enforcing [`TypedStore`].

use std::pin::Pin;
use std::sync::Arc;

use async_trait::async_trait;
use bytes::{Bytes, BytesMut};
use futures_util::{Stream, StreamExt as _, stream};
use terrane_format::keys::StoreKey;

use crate::clock::NonceSource;
use crate::error::StoreError;
use crate::model::{
    CreateOutcome, GetResult, HeadResult, ListEntry, ListPage, OpenMode, StoreOp, SwapOutcome,
    key_class_permits,
};
use crate::probe::{probe_create_only, probe_create_swap, probe_store};

/// Boxed asynchronous byte stream yielded by streaming [`ObjectStore`] reads
/// and accepted by [`ObjectStore::create_stream`].
pub type ByteStream = Pin<Box<dyn Stream<Item = Result<Bytes, StoreError>> + Send>>;

/// Low-level object store interface providing read-after-write single-key
/// primitives, streaming object I/O, and paginated prefix listing (`Terrane.Store`).
#[async_trait]
pub trait ObjectStore: Send + Sync {
    /// Reads the value and metadata stored under `key`, or `None` if absent.
    async fn get(&self, key: &str) -> Result<Option<GetResult>, StoreError>;

    /// Opens a streaming read of `key`, returning object metadata alongside a
    /// [`ByteStream`] without buffering the full object in memory when
    /// supported by the backend.
    async fn get_stream(&self, key: &str) -> Result<Option<(HeadResult, ByteStream)>, StoreError> {
        let Some(res) = self.get(key).await? else {
            return Ok(None);
        };
        let head = HeadResult {
            size: res.value.len() as u64,
            etag: res.etag,
            created: res.created,
            modified: res.modified,
            store_now: res.store_now,
        };
        let body: ByteStream = Box::pin(stream::once(async move { Ok(res.value) }));
        Ok(Some((head, body)))
    }

    /// Reads up to `len` bytes starting at byte `offset` of `key`, or `None`
    /// if `key` is absent or `offset` lies at or past EOF.
    ///
    /// Backends that support positional reads (`FsStore`, `MemoryBucket`,
    /// `S3Store`, `GcsJsonStore`) override this method to transfer only
    /// `[offset, offset + len)`.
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

    /// Opens a streaming ranged read of up to `len` bytes starting at byte
    /// `offset` of `key`, or `None` if `key` is absent or `offset` lies at or
    /// past EOF.
    async fn get_range_stream(
        &self,
        key: &str,
        offset: u64,
        len: u64,
    ) -> Result<Option<ByteStream>, StoreError> {
        let Some(bytes) = self.get_range(key, offset, len).await? else {
            return Ok(None);
        };
        Ok(Some(Box::pin(stream::once(async move { Ok(bytes) }))))
    }

    /// Reads metadata for `key` without transferring its body, or `None` if absent.
    async fn head(&self, key: &str) -> Result<Option<HeadResult>, StoreError>;

    /// Atomically creates `key` with `value` only if `key` does not already exist.
    async fn create(&self, key: &str, value: Bytes) -> Result<CreateOutcome, StoreError>;

    /// Atomically creates `key` by streaming `content_len` bytes from `body`
    /// only if `key` does not already exist.
    ///
    /// Backends that support native streaming uploads (`FsStore`, `S3Store`
    /// multipart upload, `GcsJsonStore` resumable upload) override this method
    /// to avoid buffering large objects in RAM.
    async fn create_stream(
        &self,
        key: &str,
        content_len: u64,
        mut body: ByteStream,
    ) -> Result<CreateOutcome, StoreError> {
        let cap = usize::try_from(content_len).map_err(|_| StoreError::InvalidResponse {
            message: "create_stream content_len exceeds platform usize".to_owned(),
        })?;
        let mut buf = BytesMut::with_capacity(cap.min(4 * 1024 * 1024));
        let mut received = 0u64;
        while let Some(chunk) = body.next().await {
            let chunk = chunk?;
            received = received.checked_add(chunk.len() as u64).ok_or_else(|| {
                StoreError::InvalidResponse {
                    message: "create_stream byte count overflow".to_owned(),
                }
            })?;
            if received > content_len {
                return Err(StoreError::InvalidResponse {
                    message: format!(
                        "create_stream body exceeded declared content_len ({content_len})"
                    ),
                });
            }
            buf.extend_from_slice(&chunk);
        }
        if received != content_len {
            return Err(StoreError::InvalidResponse {
                message: format!(
                    "create_stream body length {received} did not match declared content_len {content_len}"
                ),
            });
        }
        self.create(key, buf.freeze()).await
    }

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

    /// Lists at most `max_keys` keys beginning with `prefix`, optionally
    /// resuming after `cursor`.
    ///
    /// Backends that support native server-side pagination (`S3Store`,
    /// `GcsJsonStore`, `FsStore`) override this method to avoid allocating an
    /// unbounded `Vec<ListEntry>`.
    async fn list_prefix_page(
        &self,
        prefix: &str,
        cursor: Option<&str>,
        max_keys: usize,
    ) -> Result<ListPage, StoreError> {
        let limit = max_keys.max(1);
        let mut all = self.list_prefix(prefix).await?;
        all.sort();
        let filtered: Vec<ListEntry> = match cursor {
            Some(after) => all
                .into_iter()
                .filter(|entry| entry.key.as_str() > after)
                .collect(),
            None => all,
        };
        if filtered.len() > limit {
            let entries: Vec<ListEntry> = filtered.into_iter().take(limit).collect();
            let next_cursor = entries.last().map(|e| e.key.clone());
            Ok(ListPage {
                entries,
                next_cursor,
            })
        } else {
            Ok(ListPage {
                entries: filtered,
                next_cursor: None,
            })
        }
    }
}

#[async_trait]
impl<B: ObjectStore + ?Sized> ObjectStore for Arc<B> {
    async fn get(&self, key: &str) -> Result<Option<GetResult>, StoreError> {
        (**self).get(key).await
    }

    async fn get_stream(&self, key: &str) -> Result<Option<(HeadResult, ByteStream)>, StoreError> {
        (**self).get_stream(key).await
    }

    async fn get_range(
        &self,
        key: &str,
        offset: u64,
        len: u64,
    ) -> Result<Option<Bytes>, StoreError> {
        (**self).get_range(key, offset, len).await
    }

    async fn get_range_stream(
        &self,
        key: &str,
        offset: u64,
        len: u64,
    ) -> Result<Option<ByteStream>, StoreError> {
        (**self).get_range_stream(key, offset, len).await
    }

    async fn head(&self, key: &str) -> Result<Option<HeadResult>, StoreError> {
        (**self).head(key).await
    }

    async fn create(&self, key: &str, value: Bytes) -> Result<CreateOutcome, StoreError> {
        (**self).create(key, value).await
    }

    async fn create_stream(
        &self,
        key: &str,
        content_len: u64,
        body: ByteStream,
    ) -> Result<CreateOutcome, StoreError> {
        (**self).create_stream(key, content_len, body).await
    }

    async fn swap(
        &self,
        key: &str,
        expected_etag: &str,
        value: Bytes,
    ) -> Result<SwapOutcome, StoreError> {
        (**self).swap(key, expected_etag, value).await
    }

    async fn delete(&self, key: &str) -> Result<u64, StoreError> {
        (**self).delete(key).await
    }

    async fn list_prefix(&self, prefix: &str) -> Result<Vec<ListEntry>, StoreError> {
        (**self).list_prefix(prefix).await
    }

    async fn list_prefix_page(
        &self,
        prefix: &str,
        cursor: Option<&str>,
        max_keys: usize,
    ) -> Result<ListPage, StoreError> {
        (**self).list_prefix_page(prefix, cursor, max_keys).await
    }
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

    /// Opens `backend` strictly in [`OpenMode::ReadOnly`] without issuing any
    /// write probe (`probe_create_only`) or requiring write credentials.
    #[must_use]
    pub const fn open_read_only(backend: B) -> Self {
        Self {
            backend,
            mode: OpenMode::ReadOnly,
        }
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

    /// Opens a streaming read of `key`, enforcing key-class rules.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::ProbeKeyForbidden`], [`StoreError::Format`], or any backend error.
    pub async fn get_stream(
        &self,
        key: &StoreKey,
    ) -> Result<Option<(HeadResult, ByteStream)>, StoreError> {
        let rendered = self.authorize(key, StoreOp::Get)?;
        self.backend.get_stream(&rendered).await
    }

    /// Opens a streaming ranged read of `key`, enforcing key-class rules.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::ProbeKeyForbidden`], [`StoreError::Format`], or any backend error.
    pub async fn get_range_stream(
        &self,
        key: &StoreKey,
        offset: u64,
        len: u64,
    ) -> Result<Option<ByteStream>, StoreError> {
        let rendered = self.authorize(key, StoreOp::Get)?;
        self.backend.get_range_stream(&rendered, offset, len).await
    }

    /// Atomically creates `key` by streaming `content_len` bytes from `body`,
    /// enforcing both key-class and open-mode rules.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::ReadOnly`], [`StoreError::KeyClassViolation`],
    /// [`StoreError::ProbeKeyForbidden`], or any backend error.
    pub async fn create_stream(
        &self,
        key: &StoreKey,
        content_len: u64,
        body: ByteStream,
    ) -> Result<CreateOutcome, StoreError> {
        let rendered = self.authorize(key, StoreOp::Create)?;
        self.backend
            .create_stream(&rendered, content_len, body)
            .await
    }

    /// Lists at most `max_keys` keys matching `prefix` starting after `cursor`.
    ///
    /// # Errors
    ///
    /// Returns any backend listing error.
    pub async fn list_prefix_page(
        &self,
        prefix: &str,
        cursor: Option<&str>,
        max_keys: usize,
    ) -> Result<ListPage, StoreError> {
        self.backend
            .list_prefix_page(prefix, cursor, max_keys)
            .await
    }

    /// Returns a shared `Arc<dyn ObjectStore>` view backed by `self` that
    /// enforces this store's [`OpenMode`], probe-key prohibition, and
    /// [`terrane_format::keys::KeyClass`] discipline.
    ///
    /// Lets callers holding `Arc<TypedStore<B>>` construct
    /// [`crate::client::CatalogClient`], [`crate::client::DemandPackReader`],
    /// [`crate::writer::StreamingPackWriter`], and
    /// [`crate::writer::WalPublisher`] directly over `dyn ObjectStore` without
    /// introducing a bespoke adapter wrapper or colliding with `TypedStore`'s
    /// typed `&StoreKey` methods.
    #[must_use]
    pub fn as_object_store(self: &Arc<Self>) -> Arc<dyn ObjectStore>
    where
        B: 'static,
    {
        Arc::new(TypedObjectStoreView(Arc::clone(self)))
    }

    fn authorize_raw(&self, key: &str, op: StoreOp) -> Result<(), StoreError> {
        if key.starts_with("PROBE/") || key.contains("/PROBE/") {
            return Err(StoreError::ProbeKeyForbidden);
        }
        if let Ok(parsed) = StoreKey::parse(key) {
            let class = parsed.key_class().ok_or(StoreError::ProbeKeyForbidden)?;
            if !key_class_permits(class, op) {
                return Err(StoreError::KeyClassViolation {
                    key: key.to_owned(),
                    class,
                    operation: op.as_str(),
                });
            }
        }
        if !self.mode.allows(op) {
            return Err(StoreError::ReadOnly);
        }
        Ok(())
    }
}

struct TypedObjectStoreView<B>(Arc<TypedStore<B>>);

#[async_trait]
impl<B: ObjectStore> ObjectStore for TypedObjectStoreView<B> {
    async fn get(&self, key: &str) -> Result<Option<GetResult>, StoreError> {
        self.0.authorize_raw(key, StoreOp::Get)?;
        self.0.backend.get(key).await
    }

    async fn get_stream(&self, key: &str) -> Result<Option<(HeadResult, ByteStream)>, StoreError> {
        self.0.authorize_raw(key, StoreOp::Get)?;
        self.0.backend.get_stream(key).await
    }

    async fn get_range(
        &self,
        key: &str,
        offset: u64,
        len: u64,
    ) -> Result<Option<Bytes>, StoreError> {
        self.0.authorize_raw(key, StoreOp::Get)?;
        self.0.backend.get_range(key, offset, len).await
    }

    async fn get_range_stream(
        &self,
        key: &str,
        offset: u64,
        len: u64,
    ) -> Result<Option<ByteStream>, StoreError> {
        self.0.authorize_raw(key, StoreOp::Get)?;
        self.0.backend.get_range_stream(key, offset, len).await
    }

    async fn head(&self, key: &str) -> Result<Option<HeadResult>, StoreError> {
        self.0.authorize_raw(key, StoreOp::Get)?;
        self.0.backend.head(key).await
    }

    async fn create(&self, key: &str, value: Bytes) -> Result<CreateOutcome, StoreError> {
        self.0.authorize_raw(key, StoreOp::Create)?;
        self.0.backend.create(key, value).await
    }

    async fn create_stream(
        &self,
        key: &str,
        content_len: u64,
        body: ByteStream,
    ) -> Result<CreateOutcome, StoreError> {
        self.0.authorize_raw(key, StoreOp::Create)?;
        self.0.backend.create_stream(key, content_len, body).await
    }

    async fn swap(
        &self,
        key: &str,
        expected_etag: &str,
        value: Bytes,
    ) -> Result<SwapOutcome, StoreError> {
        self.0.authorize_raw(key, StoreOp::Swap)?;
        self.0.backend.swap(key, expected_etag, value).await
    }

    async fn delete(&self, key: &str) -> Result<u64, StoreError> {
        self.0.authorize_raw(key, StoreOp::Delete)?;
        self.0.backend.delete(key).await
    }

    async fn list_prefix(&self, prefix: &str) -> Result<Vec<ListEntry>, StoreError> {
        self.0.backend.list_prefix(prefix).await
    }

    async fn list_prefix_page(
        &self,
        prefix: &str,
        cursor: Option<&str>,
        max_keys: usize,
    ) -> Result<ListPage, StoreError> {
        self.0
            .backend
            .list_prefix_page(prefix, cursor, max_keys)
            .await
    }
}
