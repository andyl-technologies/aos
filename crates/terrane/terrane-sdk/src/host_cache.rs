//! Network-less, Tokio-less Unix-domain-socket client for `terrane-cached`
//! host-cache leases, sealed-file `SCM_RIGHTS` handover, verified range reads,
//! and fs-verity measurement.
//!
//! This module intentionally avoids `tokio`, `reqwest`, `ed25519-dalek`,
//! `terrane-store`, and `terrane-authz` so network-isolated daemons such as
//! `terrane-fuse` (`fuse_isolated`) can depend on `terrane-sdk` with
//! `--no-default-features --features "host-cache,index"`.
//!
//! # Key guarantees
//!
//! - **8-slot persistent connection pool** with per-handle slot affinity
//!   (`handle_slots`) so slow cold-cache `OpenSealed` fetches never head-of-line
//!   block concurrent `CloseHandle` / `RenewLease` calls while preserving
//!   `terrane-cached`'s per-connection handle ownership.
//! - **Transparent lease pagination and partitioning**: key sets larger than
//!   [`LEASE_BATCH_KEYS`] (`16_384`) paginate automatically via `ExtendLease`,
//!   and closures exceeding [`DEFAULT_MAX_KEYS_PER_LEASE`] (`1_048_576`)
//!   partition cleanly across multiple leases with rollback on partial failure.
//! - **RAII lifecycle guards**: [`SealedHandle`] closes handles on drop (with
//!   optional fail-closed `require_verity` enforcement on open); [`LeaseGuard`]
//!   stops any background lease-renewal thread *before* releasing leases on
//!   drop, and supports [`LeaseGuard::disarm`] for cross-process handoff.

use std::collections::BTreeMap;
use std::fmt;
use std::io;
use std::os::fd::{AsFd as _, BorrowedFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use aos_linux_fsverity::is_verity_enabled;
use terrane_core::base::Digest;
use terrane_host_ipc::{
    CacheRequest, CacheResponse, IpcError, IpcErrorCode, recv_cache_response, send_cache_request,
};

use crate::error::{Error, ErrorKind};
#[cfg(feature = "index")]
use crate::index::LoadedIndex;
use crate::types::ids::{BlobId, FileId, ObjectDigest};
use crate::types::naming::Domain;

/// Default per-RPC socket read timeout (`SO_RCVTIMEO = 60s`).
pub const DEFAULT_SOCKET_READ_TIMEOUT: Duration = Duration::from_secs(60);

/// Default per-RPC socket write timeout (`SO_SNDTIMEO = 15s`).
pub const DEFAULT_SOCKET_WRITE_TIMEOUT: Duration = Duration::from_secs(15);

/// Maximum content digests sent in one `AcquireLease`, `ExtendLease`, or
/// `RenewLease` frame (`16_384` keys, safely under the 1 MiB IPC frame limit).
pub const LEASE_BATCH_KEYS: usize = 16_384;

/// Default per-lease key budget matching `terrane-cached`'s single-lease cap
/// (`1_048_576` keys). Larger trees are partitioned automatically across
/// multiple leases.
pub const DEFAULT_MAX_KEYS_PER_LEASE: usize = 1_048_576;

/// Persistent Unix-domain connection pool size.
const HOST_CACHE_POOL_SIZE: usize = 8;

/// Canonical wire error code returned by `terrane-cached`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "snake_case"))]
#[non_exhaustive]
pub enum HostCacheErrorCode {
    /// Request parameters or frame layout were invalid.
    InvalidRequest,
    /// Caller lacked authorization or a valid live lease covering the key.
    PermissionDenied,
    /// Requested object, lease, or handle does not exist.
    NotFound,
    /// Cache disk quota or concurrency limit prevented completing the request.
    QuotaExceeded,
    /// Content digest verification or kernel fs-verity check failed.
    IntegrityFailed,
    /// Internal daemon or I/O error.
    Internal,
}

impl HostCacheErrorCode {
    const fn from_ipc(code: IpcErrorCode) -> Self {
        match code {
            IpcErrorCode::InvalidRequest => Self::InvalidRequest,
            IpcErrorCode::PermissionDenied => Self::PermissionDenied,
            IpcErrorCode::NotFound => Self::NotFound,
            IpcErrorCode::QuotaExceeded => Self::QuotaExceeded,
            IpcErrorCode::IntegrityFailed => Self::IntegrityFailed,
            IpcErrorCode::Internal => Self::Internal,
        }
    }

    #[cfg(feature = "test-support")]
    pub(crate) const fn to_ipc(self) -> IpcErrorCode {
        match self {
            Self::InvalidRequest => IpcErrorCode::InvalidRequest,
            Self::PermissionDenied => IpcErrorCode::PermissionDenied,
            Self::NotFound => IpcErrorCode::NotFound,
            Self::QuotaExceeded => IpcErrorCode::QuotaExceeded,
            Self::IntegrityFailed => IpcErrorCode::IntegrityFailed,
            Self::Internal => IpcErrorCode::Internal,
        }
    }
}

/// Structured error returned by host-cache IPC operations, preserving typed
/// remote [`HostCacheErrorCode`] values without leaking internal IPC crate types.
pub struct HostCacheError {
    operation: &'static str,
    code: Option<HostCacheErrorCode>,
    message: String,
    source: Option<Box<dyn std::error::Error + Send + Sync + 'static>>,
}

impl HostCacheError {
    /// Creates a structured error carrying a remote [`HostCacheErrorCode`].
    #[must_use]
    pub fn remote(
        operation: &'static str,
        code: HostCacheErrorCode,
        message: impl Into<String>,
    ) -> Self {
        Self {
            operation,
            code: Some(code),
            message: message.into(),
            source: None,
        }
    }

    /// Creates a structured error wrapping an underlying OS [`io::Error`].
    #[must_use]
    pub fn io(operation: &'static str, err: io::Error) -> Self {
        let message = err.to_string();
        Self {
            operation,
            code: None,
            message,
            source: Some(Box::new(err)),
        }
    }

    pub(crate) fn ipc(operation: &'static str, err: IpcError) -> Self {
        if let IpcError::Remote { code, message } = err {
            return Self::remote(operation, HostCacheErrorCode::from_ipc(code), message);
        }
        let message = err.to_string();
        Self {
            operation,
            code: None,
            message,
            source: Some(Box::new(err)),
        }
    }

    pub(crate) fn protocol(operation: &'static str, message: impl Into<String>) -> Self {
        Self {
            operation,
            code: Some(HostCacheErrorCode::Internal),
            message: message.into(),
            source: None,
        }
    }

    /// Returns the logical host-cache operation that failed.
    #[must_use]
    pub const fn operation(&self) -> &'static str {
        self.operation
    }

    /// Returns the typed remote [`HostCacheErrorCode`] when the daemon returned
    /// an error response or a fail-closed integrity check rejected the reply.
    #[must_use]
    pub const fn code(&self) -> Option<HostCacheErrorCode> {
        self.code
    }

    /// Returns the human-readable diagnostic message.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }

    /// Returns `true` when `terrane-cached` rejected a lease operation because
    /// the lease expired (`PermissionDenied`) or no longer exists (`NotFound`).
    ///
    /// Callers supervising following-mode FUSE mounts use this predicate to
    /// fall back cleanly from in-place reload to cold-start lease acquisition.
    #[must_use]
    pub const fn is_lease_expired_or_missing(&self) -> bool {
        matches!(
            self.code,
            Some(HostCacheErrorCode::PermissionDenied | HostCacheErrorCode::NotFound)
        )
    }

    /// Returns `true` when the error code is [`HostCacheErrorCode::NotFound`].
    #[must_use]
    pub const fn is_not_found(&self) -> bool {
        matches!(self.code, Some(HostCacheErrorCode::NotFound))
    }

    /// Returns `true` when the error code is [`HostCacheErrorCode::PermissionDenied`].
    #[must_use]
    pub const fn is_permission_denied(&self) -> bool {
        matches!(self.code, Some(HostCacheErrorCode::PermissionDenied))
    }
}

impl fmt::Display for HostCacheError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "host cache `{}` failed", self.operation)?;
        if let Some(code) = self.code {
            write!(f, " ({code:?})")?;
        }
        write!(f, ": {}", self.message)
    }
}

impl fmt::Debug for HostCacheError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HostCacheError")
            .field("operation", &self.operation)
            .field("code", &self.code)
            .field("message", &self.message)
            .finish()
    }
}

impl std::error::Error for HostCacheError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.source
            .as_deref()
            .map(|e| e as &(dyn std::error::Error + 'static))
    }
}

impl From<HostCacheError> for Error {
    fn from(err: HostCacheError) -> Self {
        let kind = match err.code {
            Some(HostCacheErrorCode::InvalidRequest) => ErrorKind::InvalidInput,
            Some(HostCacheErrorCode::PermissionDenied) => ErrorKind::Unauthorized,
            Some(HostCacheErrorCode::NotFound) => ErrorKind::NotFound,
            Some(HostCacheErrorCode::QuotaExceeded) => ErrorKind::QuotaExceeded,
            Some(HostCacheErrorCode::IntegrityFailed) => ErrorKind::IntegrityViolation,
            Some(HostCacheErrorCode::Internal) => ErrorKind::Internal,
            None => ErrorKind::Unavailable,
        };
        let op = err.operation;
        let msg = err.to_string();
        Self::new(kind, msg).with_operation(op).with_source(err)
    }
}

/// Resolves the isolated per-domain `terrane-cached` IPC directory for `domain`.
///
/// - [`Domain::public()`] prefers `<base_ipc_dir>/domains/public` when its
///   `cache.sock` exists and falls back to `<base_ipc_dir>` for single-domain
///   hosts.
/// - `private/<name>` maps deterministically via a prefix-free injective slug
///   (`-` -> `--`, `.` -> `-d`) to `<base_ipc_dir>/domains/private-<slug>` and
///   **never** falls back to the public socket.
#[must_use]
pub fn domain_cache_ipc_dir(base_ipc_dir: &Path, domain: &Domain) -> PathBuf {
    let Some(raw_name) = domain.private_name() else {
        let dedicated = base_ipc_dir.join("domains").join("public");
        if dedicated.join("cache.sock").exists() {
            return dedicated;
        }
        return base_ipc_dir.to_path_buf();
    };

    let mut encoded = String::with_capacity("private-".len() + raw_name.len());
    encoded.push_str("private-");
    for ch in raw_name.chars() {
        match ch {
            '-' => encoded.push_str("--"),
            '.' => encoded.push_str("-d"),
            other => encoded.push(other),
        }
    }
    base_ipc_dir.join("domains").join(encoded)
}

/// Resolves the isolated per-domain `terrane-cached` Unix socket path
/// (`<domain_cache_ipc_dir>/cache.sock`).
#[must_use]
pub fn domain_cache_socket(base_ipc_dir: &Path, domain: &Domain) -> PathBuf {
    domain_cache_ipc_dir(base_ipc_dir, domain).join("cache.sock")
}

/// Receipt returned by a single `AcquireLease` RPC.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct LeaseAcquired {
    /// Assigned lease identifier.
    pub lease_id: u64,
    /// Lease expiry timestamp in daemon Unix seconds.
    pub expiry: u64,
}

impl LeaseAcquired {
    /// Constructs a [`LeaseAcquired`] receipt.
    #[must_use]
    pub const fn new(lease_id: u64, expiry: u64) -> Self {
        Self { lease_id, expiry }
    }
}

/// Receipt returned by a `RenewLease` RPC.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct LeaseRenewal {
    /// Total deduplicated key count pinned by the lease after renewal.
    pub key_count: u64,
    /// Updated lease expiry timestamp in daemon Unix seconds.
    pub expiry: u64,
}

impl LeaseRenewal {
    /// Constructs a [`LeaseRenewal`] receipt.
    #[must_use]
    pub const fn new(key_count: u64, expiry: u64) -> Self {
        Self { key_count, expiry }
    }
}

/// Raw sealed-file descriptor and daemon handle ID returned by `OpenSealed`.
#[derive(Debug)]
#[non_exhaustive]
pub struct OpenedSealed {
    /// Handle identifier tracked by `terrane-cached` (passed back to `CloseHandle`).
    pub handle_id: u64,
    /// Read-only `SCM_RIGHTS` file descriptor of the sealed file.
    pub fd: OwnedFd,
}

impl OpenedSealed {
    /// Constructs an [`OpenedSealed`] descriptor pair.
    #[must_use]
    pub const fn new(handle_id: u64, fd: OwnedFd) -> Self {
        Self { handle_id, fd }
    }
}

/// Mockable host-cache IPC interface covering all 8 `terrane-cached` verbs.
///
/// Implemented by [`HostCacheClient`] for production Unix-socket IPC and
/// mockable in tests (for example, by `terrane-fuse`'s `FuseServer<C: HostCacheOps>`).
pub trait HostCacheOps: Send + Sync {
    /// Acquires a single lease pinning `keys` for `ttl_secs`, with optional
    /// root-only `delegate_uid` ownership delegation.
    ///
    /// # Errors
    ///
    /// Returns [`HostCacheError`] on transport, protocol, or daemon error.
    fn acquire_lease_raw(
        &self,
        keys: &[ObjectDigest],
        ttl_secs: u64,
        delegate_uid: Option<u32>,
    ) -> Result<LeaseAcquired, HostCacheError>;

    /// Appends `keys` to an existing live lease, returning the total
    /// deduplicated pinned key count.
    ///
    /// # Errors
    ///
    /// Returns [`HostCacheError`] on transport, protocol, or daemon error.
    fn extend_lease(&self, lease_id: u64, keys: &[ObjectDigest]) -> Result<u64, HostCacheError>;

    /// Renews an existing live lease, optionally updating its TTL and replacing
    /// (`replace_keys = true`) or appending (`replace_keys = false`) its key set.
    ///
    /// # Errors
    ///
    /// Returns [`HostCacheError`] on transport, protocol, or daemon error.
    fn renew_lease(
        &self,
        lease_id: u64,
        keys: &[ObjectDigest],
        ttl_secs: Option<u64>,
        replace_keys: bool,
    ) -> Result<LeaseRenewal, HostCacheError>;

    /// Releases a live lease into its configured grace period.
    ///
    /// # Errors
    ///
    /// Returns [`HostCacheError`] on transport, protocol, or daemon error.
    fn release_lease(&self, lease_id: u64) -> Result<(), HostCacheError>;

    /// Opens a read-only descriptor for sealed `file_id` under `lease_id`,
    /// supplying optional `(blob_id, expected_size)` for on-miss sealing.
    ///
    /// # Errors
    ///
    /// Returns [`HostCacheError`] on transport, protocol, or daemon error.
    fn open_sealed_raw(
        &self,
        lease_id: u64,
        file_id: FileId,
        content_ref: Option<(BlobId, u64)>,
    ) -> Result<OpenedSealed, HostCacheError>;

    /// Releases a previously opened sealed-file `handle_id`.
    ///
    /// # Errors
    ///
    /// Returns [`HostCacheError`] on transport, protocol, or daemon error.
    fn close_handle(&self, handle_id: u64) -> Result<(), HostCacheError>;

    /// Reads a verified byte range `[offset, offset + len)` from `blob_id`
    /// under `lease_id`.
    ///
    /// # Errors
    ///
    /// Returns [`HostCacheError`] on transport, protocol, or daemon error.
    fn read_range(
        &self,
        lease_id: u64,
        blob_id: BlobId,
        offset: u64,
        len: u64,
    ) -> Result<Vec<u8>, HostCacheError>;

    /// Measures the kernel SHA-256 fs-verity digest of sealed `file_id` under
    /// `lease_id`.
    ///
    /// # Errors
    ///
    /// Returns [`HostCacheError`] on transport, protocol, or daemon error.
    fn measure_verity(&self, lease_id: u64, file_id: FileId) -> Result<[u8; 32], HostCacheError>;

    /// Probes host-cache daemon connectivity.
    ///
    /// # Errors
    ///
    /// Returns [`HostCacheError`] if the cache daemon is unreachable.
    fn probe(&self) -> Result<(), HostCacheError>;
}

impl<C: HostCacheOps + ?Sized> HostCacheOps for Arc<C> {
    fn acquire_lease_raw(
        &self,
        keys: &[ObjectDigest],
        ttl_secs: u64,
        delegate_uid: Option<u32>,
    ) -> Result<LeaseAcquired, HostCacheError> {
        (**self).acquire_lease_raw(keys, ttl_secs, delegate_uid)
    }

    fn extend_lease(&self, lease_id: u64, keys: &[ObjectDigest]) -> Result<u64, HostCacheError> {
        (**self).extend_lease(lease_id, keys)
    }

    fn renew_lease(
        &self,
        lease_id: u64,
        keys: &[ObjectDigest],
        ttl_secs: Option<u64>,
        replace_keys: bool,
    ) -> Result<LeaseRenewal, HostCacheError> {
        (**self).renew_lease(lease_id, keys, ttl_secs, replace_keys)
    }

    fn release_lease(&self, lease_id: u64) -> Result<(), HostCacheError> {
        (**self).release_lease(lease_id)
    }

    fn open_sealed_raw(
        &self,
        lease_id: u64,
        file_id: FileId,
        content_ref: Option<(BlobId, u64)>,
    ) -> Result<OpenedSealed, HostCacheError> {
        (**self).open_sealed_raw(lease_id, file_id, content_ref)
    }

    fn close_handle(&self, handle_id: u64) -> Result<(), HostCacheError> {
        (**self).close_handle(handle_id)
    }

    fn read_range(
        &self,
        lease_id: u64,
        blob_id: BlobId,
        offset: u64,
        len: u64,
    ) -> Result<Vec<u8>, HostCacheError> {
        (**self).read_range(lease_id, blob_id, offset, len)
    }

    fn measure_verity(&self, lease_id: u64, file_id: FileId) -> Result<[u8; 32], HostCacheError> {
        (**self).measure_verity(lease_id, file_id)
    }

    fn probe(&self) -> Result<(), HostCacheError> {
        (**self).probe()
    }
}

/// RAII guard for a sealed file opened via `OpenSealed`.
///
/// Automatically sends `CloseHandle` on drop unless disarmed via
/// [`Self::into_raw_parts`].
pub struct SealedHandle<C: HostCacheOps> {
    client: C,
    handle_id: u64,
    fd: Option<OwnedFd>,
    armed: bool,
}

impl<C: HostCacheOps> SealedHandle<C> {
    pub(crate) const fn new(client: C, handle_id: u64, fd: OwnedFd) -> Self {
        Self {
            client,
            handle_id,
            fd: Some(fd),
            armed: true,
        }
    }

    /// Borrows the underlying read-only file descriptor.
    #[must_use]
    pub fn as_fd(&self) -> BorrowedFd<'_> {
        match self.fd.as_ref() {
            Some(fd) => fd.as_fd(),
            None => unreachable!("SealedHandle fd is only taken in into_raw_parts or Drop"),
        }
    }

    /// Returns the daemon-assigned handle identifier.
    #[must_use]
    pub const fn handle_id(&self) -> u64 {
        self.handle_id
    }

    /// Disarms automatic `CloseHandle` on drop and returns `(handle_id, fd)`.
    ///
    /// The caller becomes responsible for calling `close_handle(handle_id)` once
    /// the descriptor is no longer needed.
    #[must_use]
    pub fn into_raw_parts(mut self) -> (u64, OwnedFd) {
        self.armed = false;
        let handle_id = self.handle_id;
        let fd = match self.fd.take() {
            Some(fd) => fd,
            None => unreachable!("SealedHandle fd is always present before into_raw_parts"),
        };
        (handle_id, fd)
    }
}

impl<C: HostCacheOps> fmt::Debug for SealedHandle<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SealedHandle")
            .field("handle_id", &self.handle_id)
            .field("armed", &self.armed)
            .finish()
    }
}

impl<C: HostCacheOps> Drop for SealedHandle<C> {
    fn drop(&mut self) {
        if self.armed {
            let _ = self.client.close_handle(self.handle_id);
        }
        let _ = self.fd.take();
    }
}

/// Configuration for background lease renewal attached to a [`LeaseGuard`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct LeaseRenewerConfig {
    /// Requested TTL in seconds passed to each periodic `RenewLease` call.
    pub ttl_secs: u64,
    /// Interval between renewal ticks.
    pub interval: Duration,
}

impl LeaseRenewerConfig {
    /// Creates a new [`LeaseRenewerConfig`].
    #[must_use]
    pub const fn new(ttl_secs: u64, interval: Duration) -> Self {
        Self { ttl_secs, interval }
    }
}

struct LeaseRenewer {
    stop: Arc<(Mutex<bool>, Condvar)>,
    join: Option<JoinHandle<()>>,
}

impl LeaseRenewer {
    fn spawn<C>(
        client: C,
        lease_ids: Vec<u64>,
        config: LeaseRenewerConfig,
    ) -> Result<Self, HostCacheError>
    where
        C: HostCacheOps + Send + 'static,
    {
        let stop = Arc::new((Mutex::new(false), Condvar::new()));
        let stop_bg = Arc::clone(&stop);
        let interval = config.interval.max(Duration::from_millis(1));
        let ttl_secs = config.ttl_secs;

        let handle = thread::Builder::new()
            .name("terrane-lease-renew".to_owned())
            .spawn(move || {
                let (lock, cvar) = &*stop_bg;
                loop {
                    let guard = match lock.lock() {
                        Ok(g) => g,
                        Err(poisoned) => poisoned.into_inner(),
                    };
                    if *guard {
                        break;
                    }
                    let (guard, _) = match cvar.wait_timeout(guard, interval) {
                        Ok(res) => res,
                        Err(poisoned) => poisoned.into_inner(),
                    };
                    if *guard {
                        break;
                    }
                    drop(guard);

                    for &lease_id in &lease_ids {
                        let _ = client.renew_lease(lease_id, &[], Some(ttl_secs), false);
                    }
                }
            })
            .map_err(|err| HostCacheError::io("spawn(lease renewer)", err))?;

        Ok(Self {
            stop,
            join: Some(handle),
        })
    }

    fn stop_and_join(&mut self) {
        let (lock, cvar) = &*self.stop;
        let mut stopped = match lock.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        *stopped = true;
        cvar.notify_all();
        drop(stopped);

        if let Some(handle) = self.join.take() {
            let _ = handle.join();
        }
    }
}

/// RAII lease guard managing one or more host-cache leases and an optional
/// background lease-renewal thread.
///
/// On [`Drop`], any active renewer thread is stopped and joined **before**
/// releasing owned leases so a background renewal can never race with teardown.
/// Call [`Self::disarm`] to hand leases off to another process (such as
/// `terrane-fuse --lease`) without releasing them.
pub struct LeaseGuard<C: HostCacheOps> {
    client: C,
    lease_ids: Vec<u64>,
    key_leases: BTreeMap<ObjectDigest, u64>,
    armed: bool,
    renewer: Option<LeaseRenewer>,
}

impl<C: HostCacheOps> LeaseGuard<C> {
    /// Creates an armed [`LeaseGuard`] owning `lease_ids` and optional
    /// per-key partition mapping `key_leases`.
    #[must_use]
    pub const fn from_parts(
        client: C,
        lease_ids: Vec<u64>,
        key_leases: BTreeMap<ObjectDigest, u64>,
        armed: bool,
    ) -> Self {
        Self {
            client,
            lease_ids,
            key_leases,
            armed,
            renewer: None,
        }
    }

    /// Returns the primary lease identifier (the first partition lease).
    #[must_use]
    pub fn primary_id(&self) -> u64 {
        self.lease_ids.first().copied().unwrap_or(0)
    }

    /// Returns all lease identifiers managed by this guard.
    #[must_use]
    pub fn lease_ids(&self) -> &[u64] {
        &self.lease_ids
    }

    /// Returns the specific lease ID pinning `key`.
    ///
    /// For single-lease guards, returns [`Self::primary_id`]; for partitioned
    /// multi-lease guards, looks up `key` in the partition map.
    #[must_use]
    pub fn lease_for_key(&self, key: &ObjectDigest) -> Option<u64> {
        if self.key_leases.is_empty() {
            return self.lease_ids.first().copied();
        }
        self.key_leases.get(key).copied()
    }

    /// Extends the primary lease with additional `keys`.
    ///
    /// # Errors
    ///
    /// Returns [`HostCacheError`] if no lease is held or the RPC fails.
    pub fn extend(&self, keys: &[ObjectDigest]) -> Result<u64, HostCacheError> {
        let primary = self.lease_ids.first().copied().ok_or_else(|| {
            HostCacheError::remote(
                "ExtendLease",
                HostCacheErrorCode::InvalidRequest,
                "LeaseGuard holds no active lease IDs",
            )
        })?;
        self.client.extend_lease(primary, keys)
    }

    /// Renews the primary lease, optionally updating its TTL and key set.
    ///
    /// # Errors
    ///
    /// Returns [`HostCacheError`] if no lease is held or the RPC fails.
    pub fn renew(
        &self,
        keys: &[ObjectDigest],
        ttl_secs: Option<u64>,
        replace_keys: bool,
    ) -> Result<LeaseRenewal, HostCacheError> {
        let primary = self.lease_ids.first().copied().ok_or_else(|| {
            HostCacheError::remote(
                "RenewLease",
                HostCacheErrorCode::InvalidRequest,
                "LeaseGuard holds no active lease IDs",
            )
        })?;
        self.client
            .renew_lease(primary, keys, ttl_secs, replace_keys)
    }

    /// Returns `true` when this guard owns its leases and will release them on drop.
    #[must_use]
    pub const fn is_armed(&self) -> bool {
        self.armed
    }

    /// Stops any background renewer thread and releases every owned lease at most once.
    pub fn release(&mut self) {
        // Always stop and join the background renewer BEFORE releasing leases.
        if let Some(mut renewer) = self.renewer.take() {
            renewer.stop_and_join();
        }
        if self.armed {
            self.armed = false;
            for &lease_id in &self.lease_ids {
                let _ = self.client.release_lease(lease_id);
            }
        }
    }

    /// Stops any background renewer thread and disarms release-on-drop,
    /// returning the managed lease IDs for cross-process handoff.
    #[must_use]
    pub fn disarm(mut self) -> Vec<u64> {
        if let Some(mut renewer) = self.renewer.take() {
            renewer.stop_and_join();
        }
        self.armed = false;
        std::mem::take(&mut self.lease_ids)
    }
}

impl<C: HostCacheOps + Clone + 'static> LeaseGuard<C> {
    /// Starts a background thread that periodically renews every lease held by
    /// this guard according to `config`.
    ///
    /// Any previously attached renewer is stopped cleanly first.
    ///
    /// # Errors
    ///
    /// Returns [`HostCacheError`] if spawning the renewal thread fails.
    pub fn with_auto_renewal(mut self, config: LeaseRenewerConfig) -> Result<Self, HostCacheError> {
        if let Some(mut old) = self.renewer.take() {
            old.stop_and_join();
        }
        let renewer = LeaseRenewer::spawn(self.client.clone(), self.lease_ids.clone(), config)?;
        self.renewer = Some(renewer);
        Ok(self)
    }
}

impl<C: HostCacheOps> fmt::Debug for LeaseGuard<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LeaseGuard")
            .field("lease_ids", &self.lease_ids)
            .field("partitioned_keys", &self.key_leases.len())
            .field("armed", &self.armed)
            .field("auto_renewal", &self.renewer.is_some())
            .finish()
    }
}

impl<C: HostCacheOps> Drop for LeaseGuard<C> {
    fn drop(&mut self) {
        self.release();
    }
}

/// Hardened synchronous Unix-domain-socket client for `terrane-cached`.
///
/// Maintains an 8-slot persistent `UnixStream` pool with per-handle slot
/// affinity, bounded socket timeouts (`SO_RCVTIMEO = 60s`, `SO_SNDTIMEO = 15s`),
/// `EINTR` retries, and broken-pipe reconnect retries (disabled for
/// `CloseHandle`).
#[derive(Debug, Clone)]
pub struct HostCacheClient {
    socket_path: PathBuf,
    read_timeout: Option<Duration>,
    write_timeout: Option<Duration>,
    slots: Arc<Vec<Mutex<Option<UnixStream>>>>,
    handle_slots: Arc<Mutex<BTreeMap<u64, usize>>>,
    next_slot: Arc<AtomicUsize>,
}

impl HostCacheClient {
    /// Creates a new pooled persistent client targeting `socket_path` with
    /// default socket timeouts ([`DEFAULT_SOCKET_READ_TIMEOUT`] and
    /// [`DEFAULT_SOCKET_WRITE_TIMEOUT`]).
    #[must_use]
    pub fn new(socket_path: PathBuf) -> Self {
        Self::with_timeouts(
            socket_path,
            Some(DEFAULT_SOCKET_READ_TIMEOUT),
            Some(DEFAULT_SOCKET_WRITE_TIMEOUT),
        )
    }

    /// Creates a client targeting the collision-free per-domain `cache.sock`
    /// under `base_ipc_dir`.
    #[must_use]
    pub fn for_domain(base_ipc_dir: &Path, domain: &Domain) -> Self {
        Self::new(domain_cache_socket(base_ipc_dir, domain))
    }

    /// Creates a pooled client with explicit socket read and write timeouts.
    #[must_use]
    pub fn with_timeouts(
        socket_path: PathBuf,
        read_timeout: Option<Duration>,
        write_timeout: Option<Duration>,
    ) -> Self {
        let mut slots = Vec::with_capacity(HOST_CACHE_POOL_SIZE);
        for _ in 0..HOST_CACHE_POOL_SIZE {
            slots.push(Mutex::new(None));
        }
        Self {
            socket_path,
            read_timeout,
            write_timeout,
            slots: Arc::new(slots),
            handle_slots: Arc::new(Mutex::new(BTreeMap::new())),
            next_slot: Arc::new(AtomicUsize::new(0)),
        }
    }

    /// Returns the Unix-domain socket path targeted by this client.
    #[must_use]
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Acquires one or more leases covering all `keys` for `ttl_secs`,
    /// transparently paginating batches of [`LEASE_BATCH_KEYS`] and partitioning
    /// across multiple leases above [`DEFAULT_MAX_KEYS_PER_LEASE`].
    ///
    /// # Errors
    ///
    /// Returns [`HostCacheError`] if any lease acquisition or extension fails
    /// (releasing any already-acquired partitions before returning).
    pub fn acquire_lease(
        &self,
        keys: &[ObjectDigest],
        ttl_secs: u64,
    ) -> Result<LeaseGuard<Self>, HostCacheError> {
        self.acquire_lease_partitioned(keys, ttl_secs, None, DEFAULT_MAX_KEYS_PER_LEASE)
    }

    /// Like [`Self::acquire_lease`], optionally passing root-only `delegate_uid`.
    ///
    /// # Errors
    ///
    /// Returns [`HostCacheError`] on delegation, pagination, or transport failure.
    pub fn acquire_lease_delegated(
        &self,
        keys: &[ObjectDigest],
        ttl_secs: u64,
        delegate_uid: Option<u32>,
    ) -> Result<LeaseGuard<Self>, HostCacheError> {
        self.acquire_lease_partitioned(keys, ttl_secs, delegate_uid, DEFAULT_MAX_KEYS_PER_LEASE)
    }

    /// Acquires one or more leases covering `keys` with an explicit per-lease
    /// key budget `max_keys_per_lease`, rolling back any acquired leases on
    /// partial failure.
    ///
    /// # Errors
    ///
    /// Returns [`HostCacheError`] if acquiring or extending any partition fails.
    pub fn acquire_lease_partitioned(
        &self,
        keys: &[ObjectDigest],
        ttl_secs: u64,
        delegate_uid: Option<u32>,
        max_keys_per_lease: usize,
    ) -> Result<LeaseGuard<Self>, HostCacheError> {
        let cap = max_keys_per_lease.max(1);
        if keys.len() <= cap {
            let acquired = self.acquire_lease_paginated(keys, ttl_secs, delegate_uid)?;
            return Ok(LeaseGuard::from_parts(
                self.clone(),
                vec![acquired.lease_id],
                BTreeMap::new(),
                true,
            ));
        }

        let mut lease_ids = Vec::with_capacity(keys.len().div_ceil(cap));
        let mut key_leases = BTreeMap::new();
        for partition in keys.chunks(cap) {
            match self.acquire_lease_paginated(partition, ttl_secs, delegate_uid) {
                Ok(acquired) => {
                    lease_ids.push(acquired.lease_id);
                    for &digest in partition {
                        key_leases.insert(digest, acquired.lease_id);
                    }
                }
                Err(err) => {
                    for id in lease_ids {
                        let _ = self.release_lease(id);
                    }
                    return Err(err);
                }
            }
        }

        Ok(LeaseGuard::from_parts(
            self.clone(),
            lease_ids,
            key_leases,
            true,
        ))
    }

    /// Collects all lease keys from `index` and acquires a covering [`LeaseGuard`].
    ///
    /// # Errors
    ///
    /// Returns [`HostCacheError`] if acquiring or extending any lease fails.
    #[cfg(feature = "index")]
    pub fn acquire_lease_for_index(
        &self,
        index: &LoadedIndex,
        ttl_secs: u64,
        delegate_uid: Option<u32>,
    ) -> Result<LeaseGuard<Self>, HostCacheError> {
        let keys = index.collect_lease_keys();
        self.acquire_lease_delegated(&keys, ttl_secs, delegate_uid)
    }

    /// Wraps an already-acquired `lease_id` in an unarmed [`LeaseGuard`] that
    /// will **not** release the lease when dropped.
    #[must_use]
    pub fn borrow_lease(&self, lease_id: u64) -> LeaseGuard<Self> {
        LeaseGuard::from_parts(self.clone(), vec![lease_id], BTreeMap::new(), false)
    }

    /// Opens a read-only [`SealedHandle`] for `file_id` under `lease_id`,
    /// enforcing kernel fs-verity fail-closed when `require_verity` is `true`.
    ///
    /// If `require_verity` is enabled and the received file descriptor does not
    /// have kernel fs-verity enabled, the daemon handle is immediately closed
    /// before returning [`HostCacheErrorCode::IntegrityFailed`].
    ///
    /// # Errors
    ///
    /// Returns [`HostCacheError`] on IPC failure, daemon rejection, or failed
    /// kernel fs-verity verification.
    pub fn open_sealed(
        &self,
        lease_id: u64,
        file_id: FileId,
        content_ref: Option<(BlobId, u64)>,
        require_verity: bool,
    ) -> Result<SealedHandle<Self>, HostCacheError> {
        let opened = self.open_sealed_raw(lease_id, file_id, content_ref)?;
        if require_verity {
            match is_verity_enabled(opened.fd.as_fd()) {
                Ok(true) => {}
                Ok(false) => {
                    let _ = self.close_handle(opened.handle_id);
                    return Err(HostCacheError::remote(
                        "OpenSealed",
                        HostCacheErrorCode::IntegrityFailed,
                        "sealed file descriptor does not have kernel fs-verity enabled",
                    ));
                }
                Err(err) => {
                    let _ = self.close_handle(opened.handle_id);
                    return Err(HostCacheError::remote(
                        "OpenSealed",
                        HostCacheErrorCode::IntegrityFailed,
                        format!("fs-verity check failed on sealed descriptor: {err}"),
                    ));
                }
            }
        }
        Ok(SealedHandle::new(self.clone(), opened.handle_id, opened.fd))
    }

    /// Ensures `file_id` is assembled and sealed on-miss in `terrane-cached`
    /// by invoking `OpenSealed` with `content_ref` and immediately closing the
    /// returned handle.
    ///
    /// # Errors
    ///
    /// Returns [`HostCacheError`] if on-miss sealing, verity verification, or
    /// handle cleanup fails.
    pub fn ensure_sealed(
        &self,
        lease_id: u64,
        file_id: FileId,
        content_ref: (BlobId, u64),
        require_verity: bool,
    ) -> Result<(), HostCacheError> {
        let handle = self.open_sealed(lease_id, file_id, Some(content_ref), require_verity)?;
        let (handle_id, fd) = handle.into_raw_parts();
        let res = self.close_handle(handle_id);
        drop(fd);
        res
    }

    fn acquire_lease_paginated(
        &self,
        keys: &[ObjectDigest],
        ttl_secs: u64,
        delegate_uid: Option<u32>,
    ) -> Result<LeaseAcquired, HostCacheError> {
        let mut chunks = keys.chunks(LEASE_BATCH_KEYS);
        let first_batch = chunks.next().unwrap_or(&[]);
        let acquired = self.acquire_lease_raw(first_batch, ttl_secs, delegate_uid)?;
        for batch in chunks {
            if let Err(err) = self.extend_lease(acquired.lease_id, batch) {
                let _ = self.release_lease(acquired.lease_id);
                return Err(err);
            }
        }
        Ok(acquired)
    }

    fn connect_fresh(&self) -> Result<UnixStream, HostCacheError> {
        let stream = loop {
            match UnixStream::connect(&self.socket_path) {
                Ok(stream) => break stream,
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => return Err(HostCacheError::io("connect(terrane-cached)", err)),
            }
        };
        stream
            .set_read_timeout(self.read_timeout)
            .map_err(|err| HostCacheError::io("setsockopt(SO_RCVTIMEO)", err))?;
        stream
            .set_write_timeout(self.write_timeout)
            .map_err(|err| HostCacheError::io("setsockopt(SO_SNDTIMEO)", err))?;
        Ok(stream)
    }

    fn is_interrupted(err: &IpcError) -> bool {
        matches!(err, IpcError::Io(io_err) if io_err.kind() == io::ErrorKind::Interrupted)
    }

    fn is_transport_error(err: &IpcError) -> bool {
        matches!(
            err,
            IpcError::Io(_) | IpcError::Eof | IpcError::UnexpectedEof
        )
    }

    fn send_and_recv_retrying_eintr(
        fd: BorrowedFd<'_>,
        req: &CacheRequest,
    ) -> Result<(CacheResponse, Option<OwnedFd>), IpcError> {
        loop {
            match send_cache_request(fd, req) {
                Ok(()) => break,
                Err(err) if Self::is_interrupted(&err) => continue,
                Err(err) => return Err(err),
            }
        }
        loop {
            match recv_cache_response(fd) {
                Ok(pair) => return Ok(pair),
                Err(err) if Self::is_interrupted(&err) => continue,
                Err(err) => return Err(err),
            }
        }
    }

    fn round_trip_on_slot(
        &self,
        op: &'static str,
        slot_idx: usize,
        mut guard: MutexGuard<'_, Option<UnixStream>>,
        req: &CacheRequest,
        retry_on_broken_pipe: bool,
    ) -> Result<(usize, CacheResponse, Option<OwnedFd>), HostCacheError> {
        let attempts = if retry_on_broken_pipe { 2 } else { 1 };
        let mut last_err: Option<HostCacheError> = None;

        for attempt in 0..attempts {
            if guard.is_none() {
                *guard = Some(self.connect_fresh()?);
            }
            let Some(stream) = guard.as_ref() else {
                return Err(HostCacheError::protocol(
                    op,
                    "missing pooled HostCacheClient stream",
                ));
            };
            match Self::send_and_recv_retrying_eintr(stream.as_fd(), req) {
                Ok((resp, fd)) => return Ok((slot_idx, resp, fd)),
                Err(err) if Self::is_transport_error(&err) => {
                    *guard = None;
                    last_err = Some(HostCacheError::ipc(op, err));
                    if attempt + 1 < attempts {
                        continue;
                    }
                }
                Err(err) => {
                    *guard = None;
                    return Err(HostCacheError::ipc(op, err));
                }
            }
        }

        Err(last_err.unwrap_or_else(|| {
            HostCacheError::protocol(op, "terrane-cached IPC round-trip failed")
        }))
    }

    fn round_trip(
        &self,
        op: &'static str,
        req: &CacheRequest,
        retry_on_broken_pipe: bool,
        preferred_slot: Option<usize>,
    ) -> Result<(usize, CacheResponse, Option<OwnedFd>), HostCacheError> {
        if let Some(idx) = preferred_slot
            && let Some(slot) = self.slots.get(idx)
        {
            let guard = slot.lock().map_err(|_| {
                HostCacheError::protocol(op, "HostCacheClient connection mutex poisoned")
            })?;
            return self.round_trip_on_slot(op, idx, guard, req, retry_on_broken_pipe);
        }

        let len = self.slots.len();
        let start = self.next_slot.fetch_add(1, Ordering::Relaxed) % len;

        for offset in 0..len {
            let idx = (start + offset) % len;
            match self.slots[idx].try_lock() {
                Ok(guard) => {
                    return self.round_trip_on_slot(op, idx, guard, req, retry_on_broken_pipe);
                }
                Err(std::sync::TryLockError::WouldBlock) => continue,
                Err(std::sync::TryLockError::Poisoned(_)) => {
                    return Err(HostCacheError::protocol(
                        op,
                        "HostCacheClient connection mutex poisoned",
                    ));
                }
            }
        }

        let guard = self.slots[start].lock().map_err(|_| {
            HostCacheError::protocol(op, "HostCacheClient connection mutex poisoned")
        })?;
        self.round_trip_on_slot(op, start, guard, req, retry_on_broken_pipe)
    }
}

impl HostCacheOps for HostCacheClient {
    fn acquire_lease_raw(
        &self,
        keys: &[ObjectDigest],
        ttl_secs: u64,
        delegate_uid: Option<u32>,
    ) -> Result<LeaseAcquired, HostCacheError> {
        let raw_keys: Vec<Digest> = keys.iter().map(|d| d.to_core()).collect();
        let req = CacheRequest::AcquireLease {
            keys: raw_keys,
            ttl_secs,
            delegate_uid,
        };
        let (_, resp, _) = self.round_trip("AcquireLease", &req, true, None)?;
        match resp {
            CacheResponse::LeaseAcquired { lease_id, expiry } => {
                Ok(LeaseAcquired { lease_id, expiry })
            }
            CacheResponse::Error { code, message } => Err(HostCacheError::remote(
                "AcquireLease",
                HostCacheErrorCode::from_ipc(code),
                message,
            )),
            _ => Err(HostCacheError::protocol(
                "AcquireLease",
                "unexpected CacheResponse for AcquireLease",
            )),
        }
    }

    fn extend_lease(&self, lease_id: u64, keys: &[ObjectDigest]) -> Result<u64, HostCacheError> {
        if keys.is_empty() {
            let req = CacheRequest::ExtendLease {
                lease_id,
                keys: Vec::new(),
            };
            let (_, resp, _) = self.round_trip("ExtendLease", &req, true, None)?;
            return match resp {
                CacheResponse::LeaseExtended { key_count, .. } => Ok(key_count),
                CacheResponse::Error { code, message } => Err(HostCacheError::remote(
                    "ExtendLease",
                    HostCacheErrorCode::from_ipc(code),
                    message,
                )),
                _ => Err(HostCacheError::protocol(
                    "ExtendLease",
                    "unexpected CacheResponse for ExtendLease",
                )),
            };
        }

        let mut last_count = 0u64;
        for batch in keys.chunks(LEASE_BATCH_KEYS) {
            let req = CacheRequest::ExtendLease {
                lease_id,
                keys: batch.iter().map(|d| d.to_core()).collect(),
            };
            let (_, resp, _) = self.round_trip("ExtendLease", &req, true, None)?;
            match resp {
                CacheResponse::LeaseExtended { key_count, .. } => last_count = key_count,
                CacheResponse::Error { code, message } => {
                    return Err(HostCacheError::remote(
                        "ExtendLease",
                        HostCacheErrorCode::from_ipc(code),
                        message,
                    ));
                }
                _ => {
                    return Err(HostCacheError::protocol(
                        "ExtendLease",
                        "unexpected CacheResponse for ExtendLease",
                    ));
                }
            }
        }
        Ok(last_count)
    }

    fn renew_lease(
        &self,
        lease_id: u64,
        keys: &[ObjectDigest],
        ttl_secs: Option<u64>,
        replace_keys: bool,
    ) -> Result<LeaseRenewal, HostCacheError> {
        let mut chunks = keys.chunks(LEASE_BATCH_KEYS);
        let first_batch = chunks.next().unwrap_or(&[]);

        let send_one = |batch: &[ObjectDigest],
                        batch_ttl: Option<u64>,
                        batch_replace: bool|
         -> Result<LeaseRenewal, HostCacheError> {
            let req = CacheRequest::RenewLease {
                lease_id,
                keys: batch.iter().map(|d| d.to_core()).collect(),
                ttl_secs: batch_ttl,
                replace_keys: batch_replace,
            };
            let (_, resp, _) = self.round_trip("RenewLease", &req, true, None)?;
            match resp {
                CacheResponse::LeaseRenewed {
                    key_count, expiry, ..
                } => Ok(LeaseRenewal { key_count, expiry }),
                CacheResponse::Error { code, message } => Err(HostCacheError::remote(
                    "RenewLease",
                    HostCacheErrorCode::from_ipc(code),
                    message,
                )),
                _ => Err(HostCacheError::protocol(
                    "RenewLease",
                    "unexpected CacheResponse for RenewLease",
                )),
            }
        };

        let mut renewal = send_one(first_batch, ttl_secs, replace_keys)?;
        for batch in chunks {
            renewal = send_one(batch, None, false)?;
        }
        Ok(renewal)
    }

    fn release_lease(&self, lease_id: u64) -> Result<(), HostCacheError> {
        let req = CacheRequest::ReleaseLease { lease_id };
        let (_, resp, _) = self.round_trip("ReleaseLease", &req, true, None)?;
        match resp {
            CacheResponse::LeaseReleased => Ok(()),
            CacheResponse::Error { code, message } => Err(HostCacheError::remote(
                "ReleaseLease",
                HostCacheErrorCode::from_ipc(code),
                message,
            )),
            _ => Err(HostCacheError::protocol(
                "ReleaseLease",
                "unexpected CacheResponse for ReleaseLease",
            )),
        }
    }

    fn open_sealed_raw(
        &self,
        lease_id: u64,
        file_id: FileId,
        content_ref: Option<(BlobId, u64)>,
    ) -> Result<OpenedSealed, HostCacheError> {
        let req = CacheRequest::OpenSealed {
            lease_id,
            file_id: file_id.to_core(),
            content_ref: content_ref.map(|(blob, size)| (blob.to_core(), size)),
        };
        let (slot_idx, resp, opt_fd) = self.round_trip("OpenSealed", &req, true, None)?;
        match (resp, opt_fd) {
            (CacheResponse::SealedOpened { handle_id }, Some(fd)) => {
                if let Ok(mut map) = self.handle_slots.lock() {
                    map.insert(handle_id, slot_idx);
                }
                Ok(OpenedSealed { handle_id, fd })
            }
            (CacheResponse::Error { code, message }, _) => Err(HostCacheError::remote(
                "OpenSealed",
                HostCacheErrorCode::from_ipc(code),
                message,
            )),
            _ => Err(HostCacheError::protocol(
                "OpenSealed",
                "unexpected CacheResponse or missing SCM_RIGHTS fd for OpenSealed",
            )),
        }
    }

    fn close_handle(&self, handle_id: u64) -> Result<(), HostCacheError> {
        let slot_idx = self
            .handle_slots
            .lock()
            .ok()
            .and_then(|mut map| map.remove(&handle_id));
        let req = CacheRequest::CloseHandle { handle_id };
        // Never reconnect-retry CloseHandle: handles are connection-scoped on terrane-cached.
        let (_, resp, _) = self.round_trip("CloseHandle", &req, false, slot_idx)?;
        match resp {
            CacheResponse::HandleClosed => Ok(()),
            CacheResponse::Error { code, message } => Err(HostCacheError::remote(
                "CloseHandle",
                HostCacheErrorCode::from_ipc(code),
                message,
            )),
            _ => Err(HostCacheError::protocol(
                "CloseHandle",
                "unexpected CacheResponse for CloseHandle",
            )),
        }
    }

    fn read_range(
        &self,
        lease_id: u64,
        blob_id: BlobId,
        offset: u64,
        len: u64,
    ) -> Result<Vec<u8>, HostCacheError> {
        let req = CacheRequest::ReadRange {
            lease_id,
            content_ref: blob_id.to_core(),
            offset,
            len,
        };
        let (_, resp, _) = self.round_trip("ReadRange", &req, true, None)?;
        match resp {
            CacheResponse::RangeData { bytes } => Ok(bytes),
            CacheResponse::Error { code, message } => Err(HostCacheError::remote(
                "ReadRange",
                HostCacheErrorCode::from_ipc(code),
                message,
            )),
            _ => Err(HostCacheError::protocol(
                "ReadRange",
                "unexpected CacheResponse for ReadRange",
            )),
        }
    }

    fn measure_verity(&self, lease_id: u64, file_id: FileId) -> Result<[u8; 32], HostCacheError> {
        let req = CacheRequest::MeasureVerity {
            lease_id: Some(lease_id),
            file_id: file_id.to_core(),
        };
        let (_, resp, _) = self.round_trip("MeasureVerity", &req, true, None)?;
        match resp {
            CacheResponse::VerityMeasured { verity_sha256 } => Ok(verity_sha256),
            CacheResponse::Error { code, message } => Err(HostCacheError::remote(
                "MeasureVerity",
                HostCacheErrorCode::from_ipc(code),
                message,
            )),
            _ => Err(HostCacheError::protocol(
                "MeasureVerity",
                "unexpected CacheResponse for MeasureVerity",
            )),
        }
    }

    fn probe(&self) -> Result<(), HostCacheError> {
        let _stream = self.connect_fresh()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    #[test]
    fn domain_cache_ipc_dir_is_collision_free_and_isolates_private_domains() {
        let base = Path::new("/run/terrane");
        assert_eq!(
            domain_cache_ipc_dir(base, &Domain::public()),
            PathBuf::from("/run/terrane")
        );
        assert_eq!(
            domain_cache_socket(base, &Domain::public()),
            PathBuf::from("/run/terrane/cache.sock")
        );

        let names = ["a.b", "a-b", "a-db", "a-.b", "a--db"];
        let mut unique = BTreeSet::new();
        for name in names {
            let dom = Domain::private(name).unwrap_or_else(|e| panic!("{e}"));
            let dir = domain_cache_ipc_dir(base, &dom);
            assert!(dir.starts_with("/run/terrane/domains"));
            assert!(
                dir.to_string_lossy()
                    .starts_with("/run/terrane/domains/private-")
            );
            unique.insert(dir);
        }
        assert_eq!(unique.len(), names.len());
    }

    #[test]
    fn host_cache_error_classifies_expired_or_missing_leases() {
        let expired = HostCacheError::remote(
            "RenewLease",
            HostCacheErrorCode::PermissionDenied,
            "lease expired",
        );
        assert!(expired.is_lease_expired_or_missing());
        assert!(expired.is_permission_denied());

        let missing =
            HostCacheError::remote("RenewLease", HostCacheErrorCode::NotFound, "unknown lease");
        assert!(missing.is_lease_expired_or_missing());
        assert!(missing.is_not_found());

        let quota = HostCacheError::remote("OpenSealed", HostCacheErrorCode::QuotaExceeded, "full");
        assert!(!quota.is_lease_expired_or_missing());
    }
}
