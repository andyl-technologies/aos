//! Multi-threaded `/dev/fuse` worker server backed by a validated structural
//! index and `terrane-host-ipc` sealed-file handover.
//!
//! # Concurrency and safety invariants
//!
//! - **Safe index loading**: [`LoadedIndex::load_file`] verifies kernel
//!   fs-verity (`aos_linux_fsverity::is_verity_enabled`) when `require_verity`
//!   is enabled, copies the index into a private owned byte buffer (eliminating
//!   `SIGBUS` and TOCTOU corruption), and validates it with
//!   [`IndexView::validate_mount`] (rejecting non-directory roots).
//! - **Lock release around blocking IPC**: `OPEN`, `READ`, `RELEASE`, and
//!   `DESTROY` release the `Mutex<LiveState>` before calling `terrane-cached`
//!   (`OpenSealed`, `CloseHandle`, `ReleaseLease`) or performing `pread` so
//!   concurrent metadata requests (`LOOKUP`, `GETATTR`, `READDIR`) never stall
//!   behind network fetches.
//! - **Per-inode refcounted passthrough**: `FUSE_DEV_IOC_BACKING_OPEN` is
//!   called only on `0 -> 1` concurrent opens per inode, reused on `n -> n + 1`
//!   (preventing Linux `-EBUSY`), and closed via `FUSE_DEV_IOC_BACKING_CLOSE`
//!   on `1 -> 0` and on `FUSE_DESTROY`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{File, Metadata};
use std::io::{self, Read};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::os::unix::fs::MetadataExt as _;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::Duration;

use aos_linux_fsverity::is_verity_enabled;
use rustix::fs::{OFlags, fcntl_getfl, fcntl_setfl};
use rustix::io::{pread, read as fd_read, write as fd_write};
use terrane_core::base::{ContentRef, Digest};
use terrane_host_ipc::{
    CacheRequest, CacheResponse, IpcError, LeaseRenewal, recv_cache_response, send_cache_request,
};
use terrane_index::IndexView;
use terrane_mount::mount::FileKind;
use terrane_mount::surface::ReaderMode;
use terrane_wire::Errno;

use crate::error::FuseError;
use crate::passthrough::{backing_close, backing_open};
use crate::protocol::{
    FUSE_READ_BUFFER_SIZE, FrameBody, InitOut, MAX_FUSE_READ_SIZE, encode_errno, encode_init_out,
    encode_reply, parse_frame,
};
use crate::state::{FuseConfig, FuseEnv, FuseState, Handle, Reply, Request, step};

/// Metadata stamp captured via `fstat` on an opened structural index file,
/// eliminating stat-to-open TOCTOU races when watching for index replacements.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IndexStamp {
    /// Backing filesystem device id (`st_dev`).
    pub dev: u64,
    /// Inode number (`st_ino`).
    pub ino: u64,
    /// File size in bytes (`st_size`).
    pub len: u64,
    /// Modification timestamp seconds (`st_mtime`).
    pub mtime_secs: i64,
    /// Modification timestamp nanoseconds (`st_mtime_nsec`).
    pub mtime_nsec: i64,
    /// Status-change timestamp seconds (`st_ctime`).
    pub ctime_secs: i64,
    /// Status-change timestamp nanoseconds (`st_ctime_nsec`).
    pub ctime_nsec: i64,
}

impl IndexStamp {
    /// Extracts an [`IndexStamp`] from [`std::fs::Metadata`].
    #[must_use]
    pub fn from_metadata(meta: &Metadata) -> Self {
        Self {
            dev: meta.dev(),
            ino: meta.ino(),
            len: meta.len(),
            mtime_secs: meta.mtime(),
            mtime_nsec: meta.mtime_nsec(),
            ctime_secs: meta.ctime(),
            ctime_nsec: meta.ctime_nsec(),
        }
    }
}

/// Owned, validated structural index buffer safe from external truncation and
/// TOCTOU races.
///
/// Validation runs once at load time in [`LoadedIndex::from_bytes`] /
/// [`LoadedIndex::load_file`]; subsequent calls to [`LoadedIndex::view`]
/// reconstruct [`IndexView`] in O(1) time from cached header metadata.
#[derive(Debug, Clone)]
pub struct LoadedIndex {
    bytes: Vec<u8>,
    entry_count: usize,
    arena_offset: usize,
    arena_len: usize,
}

impl LoadedIndex {
    /// Validates an owned byte buffer with [`IndexView::validate_mount`]
    /// (requiring entry 0 to be a directory).
    ///
    /// # Errors
    ///
    /// Returns [`FuseError::Index`] if validation fails or the root is not a
    /// directory.
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self, FuseError> {
        let view = IndexView::validate_mount(&bytes)?;
        let entry_count = view.len();
        let arena_offset = view.arena_offset();
        let arena_len = view.arena_len();
        Ok(Self {
            bytes,
            entry_count,
            arena_offset,
            arena_len,
        })
    }

    /// Opens `path`, captures its [`IndexStamp`] via `fstat` on the opened
    /// descriptor, optionally verifies that kernel fs-verity is enabled
    /// (`require_verity`), reads the bytes into an owned buffer, and validates
    /// the buffer with [`IndexView::validate_mount`].
    ///
    /// # Errors
    ///
    /// Returns [`FuseError::Io`], [`FuseError::FsVerity`],
    /// [`FuseError::IndexNotVerityProtected`], or [`FuseError::Index`].
    pub fn load_file_with_stamp(
        path: &Path,
        require_verity: bool,
    ) -> Result<(Self, IndexStamp), FuseError> {
        let mut file = File::open(path).map_err(|source| FuseError::Io {
            op: "open(index)",
            source,
        })?;
        let meta = file.metadata().map_err(|source| FuseError::Io {
            op: "fstat(index)",
            source,
        })?;
        let stamp = IndexStamp::from_metadata(&meta);

        if require_verity && !is_verity_enabled(file.as_fd())? {
            return Err(FuseError::IndexNotVerityProtected);
        }

        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)
            .map_err(|source| FuseError::Io {
                op: "read(index)",
                source,
            })?;

        let index = Self::from_bytes(bytes)?;
        Ok((index, stamp))
    }

    /// Opens `path`, optionally verifies that kernel fs-verity is enabled on
    /// the descriptor (`require_verity`), reads the bytes into an owned buffer,
    /// and validates the buffer with [`IndexView::validate_mount`].
    ///
    /// # Errors
    ///
    /// Returns [`FuseError::Io`], [`FuseError::FsVerity`],
    /// [`FuseError::IndexNotVerityProtected`], or [`FuseError::Index`].
    pub fn load_file(path: &Path, require_verity: bool) -> Result<Self, FuseError> {
        Self::load_file_with_stamp(path, require_verity).map(|(index, _)| index)
    }

    /// Returns a zero-copy validated [`IndexView`] over the owned buffer in
    /// O(1) time without re-validating the entry table.
    #[must_use]
    pub fn view(&self) -> IndexView<'_> {
        // Buffer was already validated in `from_bytes` / `load_file`.
        IndexView::from_validated_header(
            &self.bytes,
            self.entry_count,
            self.arena_offset,
            self.arena_len,
        )
        .unwrap_or_else(|_| unreachable!("LoadedIndex invariant violated"))
    }

    /// Collects every distinct sealed file digest and content reference digest
    /// (`chunk_id` or `recipe_id`) referenced by regular files in this index,
    /// sorted deterministically for [`UnixCacheClient::acquire_lease`].
    #[must_use]
    pub fn collect_lease_keys(&self) -> Vec<Digest> {
        let view = self.view();
        let mut keys = BTreeSet::new();
        for idx in 0..view.len() {
            if let Some(sealed_id) = view.sealed_of(idx) {
                keys.insert(sealed_id);
            }
            if let Some(cref) = view.content_of(idx) {
                match cref {
                    ContentRef::Inline(d) | ContentRef::Chunked(d) => {
                        keys.insert(d);
                    }
                }
            }
        }
        keys.into_iter().collect()
    }
}

/// Sealed-file descriptor returned by `terrane-cached` via `OpenSealed`.
#[derive(Debug)]
pub struct OpenedSealed {
    /// Handle id tracked by `terrane-cached` (passed back to `CloseHandle`).
    pub cache_handle_id: u64,
    /// Read-only `SCM_RIGHTS` file descriptor of the verity-sealed file.
    pub fd: OwnedFd,
}

/// Host cache RPC client interface used by [`FuseServer`].
pub trait CacheClient: Send + Sync {
    /// Requests a read-only descriptor for `sealed_id` under `lease_id`.
    ///
    /// # Errors
    ///
    /// Returns [`FuseError`] if the RPC or cache lookup fails.
    fn open_sealed(&self, lease_id: u64, sealed_id: &Digest) -> Result<OpenedSealed, FuseError>;

    /// Requests a read-only descriptor for `sealed_id` under `lease_id`,
    /// supplying an optional `(content_ref, expected_size)` so `terrane-cached`
    /// can assemble and seal the file on a cache miss.
    ///
    /// # Errors
    ///
    /// Returns [`FuseError`] if the RPC, on-miss sealing, or cache lookup fails.
    fn open_sealed_with_ref(
        &self,
        lease_id: u64,
        sealed_id: &Digest,
        _content_ref: Option<(ContentRef, u64)>,
    ) -> Result<OpenedSealed, FuseError> {
        self.open_sealed(lease_id, sealed_id)
    }

    /// Releases a previously opened `cache_handle_id`.
    ///
    /// # Errors
    ///
    /// Returns [`FuseError`] if the RPC fails.
    fn close_handle(&self, cache_handle_id: u64) -> Result<(), FuseError>;

    /// Releases the mount's `lease_id` on `FUSE_DESTROY`.
    ///
    /// # Errors
    ///
    /// Returns [`FuseError`] if the RPC fails.
    fn release_lease(&self, lease_id: u64) -> Result<(), FuseError>;

    /// Renews an active `lease_id` for `ttl_secs` seconds without modifying its
    /// pinned key set.
    ///
    /// # Errors
    ///
    /// Returns [`FuseError`] if the RPC fails or renewal is unsupported.
    fn renew_lease(&self, _lease_id: u64, _ttl_secs: u64) -> Result<LeaseRenewal, FuseError> {
        Err(FuseError::Protocol {
            detail: "renew_lease not supported by this CacheClient",
        })
    }
}

/// Default per-RPC socket read timeout on [`UnixCacheClient`] connections
/// (`60` seconds) so a stalled `terrane-cached` cannot hang FUSE workers
/// indefinitely.
pub const DEFAULT_SOCKET_READ_TIMEOUT: Duration = Duration::from_secs(60);

/// Default per-RPC socket write timeout on [`UnixCacheClient`] connections
/// (`15` seconds).
pub const DEFAULT_SOCKET_WRITE_TIMEOUT: Duration = Duration::from_secs(15);

/// Maximum number of persistent `terrane-cached` Unix-domain connections kept
/// open concurrently by [`UnixCacheClient`] so cold S3 `OpenSealed` RPCs never
/// head-of-line block concurrent FUSE `OPEN`/`RELEASE` calls.
const UNIX_CACHE_POOL_SIZE: usize = 8;

/// Result of [`UnixCacheClient::acquire_leases_partitioned`]: one or more
/// host-cache lease identifiers covering an arbitrarily large structural index.
#[derive(Debug, Clone)]
pub struct PartitionedLeases {
    /// Non-empty list of acquired host-cache lease identifiers.
    pub lease_ids: Vec<u64>,
    /// Mapping from each content digest to the specific lease id that pins it.
    /// Empty when all keys fit inside a single lease (`lease_ids.len() == 1`).
    pub key_leases: BTreeMap<Digest, u64>,
}

/// Production Unix-domain-socket [`CacheClient`] speaking `terrane-host-ipc`
/// CBOR + `SCM_RIGHTS` to `terrane-cached` over a bounded pool of persistent
/// connections.
///
/// Each pool slot keeps its connection alive for the lifetime of the client and
/// tracks which slot opened each `cache_handle_id`, preserving
/// `terrane-cached`'s per-connection handle ownership and `draining` quota
/// accounting while allowing up to 8 concurrent RPCs to execute in
/// parallel without head-of-line blocking.
#[derive(Debug, Clone)]
pub struct UnixCacheClient {
    socket_path: PathBuf,
    read_timeout: Option<Duration>,
    write_timeout: Option<Duration>,
    slots: Arc<Vec<Mutex<Option<UnixStream>>>>,
    handle_slots: Arc<Mutex<BTreeMap<u64, usize>>>,
    next_slot: Arc<AtomicUsize>,
}

impl UnixCacheClient {
    /// Creates a new pooled persistent client targeting the `terrane-cached`
    /// socket at `socket_path` with default socket timeouts
    /// ([`DEFAULT_SOCKET_READ_TIMEOUT`] / [`DEFAULT_SOCKET_WRITE_TIMEOUT`]).
    #[must_use]
    pub fn new(socket_path: PathBuf) -> Self {
        Self::with_timeouts(
            socket_path,
            Some(DEFAULT_SOCKET_READ_TIMEOUT),
            Some(DEFAULT_SOCKET_WRITE_TIMEOUT),
        )
    }

    /// Creates a new pooled persistent client targeting `socket_path` with
    /// explicit socket read and write timeouts.
    #[must_use]
    pub fn with_timeouts(
        socket_path: PathBuf,
        read_timeout: Option<Duration>,
        write_timeout: Option<Duration>,
    ) -> Self {
        let mut slots = Vec::with_capacity(UNIX_CACHE_POOL_SIZE);
        for _ in 0..UNIX_CACHE_POOL_SIZE {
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

    fn connect_fresh(&self) -> Result<UnixStream, FuseError> {
        let stream = loop {
            match UnixStream::connect(&self.socket_path) {
                Ok(stream) => break stream,
                Err(source) if source.kind() == io::ErrorKind::Interrupted => continue,
                Err(source) => {
                    return Err(FuseError::Io {
                        op: "connect(terrane-cached)",
                        source,
                    });
                }
            }
        };
        stream
            .set_read_timeout(self.read_timeout)
            .map_err(|source| FuseError::Io {
                op: "setsockopt(SO_RCVTIMEO terrane-cached)",
                source,
            })?;
        stream
            .set_write_timeout(self.write_timeout)
            .map_err(|source| FuseError::Io {
                op: "setsockopt(SO_SNDTIMEO terrane-cached)",
                source,
            })?;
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
        slot_idx: usize,
        mut guard: std::sync::MutexGuard<'_, Option<UnixStream>>,
        req: &CacheRequest,
        retry_on_broken_pipe: bool,
    ) -> Result<(usize, CacheResponse, Option<OwnedFd>), FuseError> {
        let attempts = if retry_on_broken_pipe { 2 } else { 1 };
        let mut last_err: Option<FuseError> = None;

        for attempt in 0..attempts {
            if guard.is_none() {
                *guard = Some(self.connect_fresh()?);
            }
            let Some(stream) = guard.as_ref() else {
                return Err(FuseError::Io {
                    op: "connect(terrane-cached)",
                    source: io::Error::other("missing UnixCacheClient stream"),
                });
            };
            match Self::send_and_recv_retrying_eintr(stream.as_fd(), req) {
                Ok((resp, fd)) => return Ok((slot_idx, resp, fd)),
                Err(err) if Self::is_transport_error(&err) => {
                    *guard = None;
                    last_err = Some(FuseError::Ipc(err));
                    if attempt + 1 < attempts {
                        continue;
                    }
                }
                Err(err) => {
                    *guard = None;
                    return Err(FuseError::Ipc(err));
                }
            }
        }

        Err(last_err.unwrap_or_else(|| FuseError::Io {
            op: "round_trip(terrane-cached)",
            source: io::Error::other("terrane-cached IPC failed"),
        }))
    }
    fn round_trip(
        &self,
        req: &CacheRequest,
        retry_on_broken_pipe: bool,
        preferred_slot: Option<usize>,
    ) -> Result<(usize, CacheResponse, Option<OwnedFd>), FuseError> {
        if let Some(idx) = preferred_slot
            && let Some(slot) = self.slots.get(idx)
        {
            let guard = slot.lock().map_err(|_| FuseError::Io {
                op: "lock(terrane-cached conn)",
                source: io::Error::other("UnixCacheClient connection mutex poisoned"),
            })?;
            return self.round_trip_on_slot(idx, guard, req, retry_on_broken_pipe);
        }

        let len = self.slots.len();
        let start = self.next_slot.fetch_add(1, Ordering::Relaxed) % len;

        // First pass: prefer any idle slot that already has an open stream, or
        // any free slot, without blocking behind slow concurrent RPCs.
        for offset in 0..len {
            let idx = (start + offset) % len;
            match self.slots[idx].try_lock() {
                Ok(guard) => {
                    return self.round_trip_on_slot(idx, guard, req, retry_on_broken_pipe);
                }
                Err(std::sync::TryLockError::WouldBlock) => continue,
                Err(std::sync::TryLockError::Poisoned(_)) => {
                    return Err(FuseError::Io {
                        op: "lock(terrane-cached conn)",
                        source: io::Error::other("UnixCacheClient connection mutex poisoned"),
                    });
                }
            }
        }

        // All slots busy: wait on the round-robin target slot.
        let guard = self.slots[start].lock().map_err(|_| FuseError::Io {
            op: "lock(terrane-cached conn)",
            source: io::Error::other("UnixCacheClient connection mutex poisoned"),
        })?;
        self.round_trip_on_slot(start, guard, req, retry_on_broken_pipe)
    }

    /// Maximum number of content digests sent in one `AcquireLease` or
    /// `ExtendLease` frame (~573 KiB CBOR, safely under `MAX_IPC_FRAME = 1 MiB`).
    pub const LEASE_BATCH_KEYS: usize = 16_384;

    /// Default per-lease key budget matching `terrane-cached`'s single-lease
    /// limit (`1_048_576` keys, i.e. 524,288 regular files with both sealed and
    /// content-ref digests). Larger trees are partitioned automatically across
    /// multiple leases via [`Self::acquire_leases_partitioned`].
    pub const DEFAULT_MAX_KEYS_PER_LEASE: usize = 1_048_576;

    /// Acquires one or more host-cache leases covering all `keys` for
    /// `ttl_secs`, partitioning across multiple leases whenever `keys.len()`
    /// exceeds `max_keys_per_lease`.
    ///
    /// If acquiring any partition fails, every lease already acquired in this
    /// call is released before returning the error.
    ///
    /// # Errors
    ///
    /// Returns [`FuseError`] if any lease acquisition or extension RPC fails.
    pub fn acquire_leases_partitioned(
        &self,
        keys: &[Digest],
        ttl_secs: u64,
        max_keys_per_lease: usize,
    ) -> Result<PartitionedLeases, FuseError> {
        let cap = max_keys_per_lease.max(1);
        if keys.len() <= cap {
            let lease_id = self.acquire_lease(keys, ttl_secs)?;
            return Ok(PartitionedLeases {
                lease_ids: vec![lease_id],
                key_leases: BTreeMap::new(),
            });
        }

        let mut lease_ids = Vec::with_capacity(keys.len().div_ceil(cap));
        let mut key_leases = BTreeMap::new();
        for partition in keys.chunks(cap) {
            match self.acquire_lease(partition, ttl_secs) {
                Ok(lease_id) => {
                    lease_ids.push(lease_id);
                    for &digest in partition {
                        key_leases.insert(digest, lease_id);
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
        Ok(PartitionedLeases {
            lease_ids,
            key_leases,
        })
    }

    /// Acquires a host-cache lease pinning `keys` for `ttl_secs` seconds,
    /// automatically paginating key sets larger than [`Self::LEASE_BATCH_KEYS`]
    /// via `ExtendLease`.
    ///
    /// # Errors
    ///
    /// Returns [`FuseError`] if the RPC or lease acquisition fails.
    pub fn acquire_lease(&self, keys: &[Digest], ttl_secs: u64) -> Result<u64, FuseError> {
        self.acquire_lease_delegated(keys, ttl_secs, None)
    }

    /// Acquires a host-cache lease pinning `keys` for `ttl_secs` seconds with
    /// an optional root-only `delegate_uid`, automatically paginating via
    /// `ExtendLease` for large closures.
    ///
    /// # Errors
    ///
    /// Returns [`FuseError`] if the RPC, delegation, or extension fails.
    pub fn acquire_lease_delegated(
        &self,
        keys: &[Digest],
        ttl_secs: u64,
        delegate_uid: Option<u32>,
    ) -> Result<u64, FuseError> {
        let mut chunks = keys.chunks(Self::LEASE_BATCH_KEYS);
        let first_batch = chunks.next().unwrap_or(&[]);
        let req = CacheRequest::AcquireLease {
            keys: first_batch.to_vec(),
            ttl_secs,
            delegate_uid,
        };
        let (_, resp, _) = self.round_trip(&req, true, None)?;
        let lease_id = match resp {
            CacheResponse::LeaseAcquired { lease_id, .. } => lease_id,
            CacheResponse::Error { message, .. } => {
                return Err(FuseError::Io {
                    op: "AcquireLease",
                    source: io::Error::other(message),
                });
            }
            _ => {
                return Err(FuseError::Protocol {
                    detail: "unexpected CacheResponse for AcquireLease",
                });
            }
        };

        for batch in chunks {
            if let Err(err) = self.extend_lease(lease_id, batch) {
                let _ = self.release_lease(lease_id);
                return Err(err);
            }
        }
        Ok(lease_id)
    }

    /// Extends an existing host-cache lease `lease_id` with additional content
    /// `keys`, automatically paginating batches of [`Self::LEASE_BATCH_KEYS`]
    /// and returning the total deduplicated key count pinned by the lease.
    ///
    /// # Errors
    ///
    /// Returns [`FuseError`] if the RPC or lease extension fails.
    pub fn extend_lease(&self, lease_id: u64, keys: &[Digest]) -> Result<u64, FuseError> {
        if keys.is_empty() {
            let ext_req = CacheRequest::ExtendLease {
                lease_id,
                keys: Vec::new(),
            };
            let (_, resp, _) = self.round_trip(&ext_req, true, None)?;
            return match resp {
                CacheResponse::LeaseExtended { key_count, .. } => Ok(key_count),
                CacheResponse::Error { message, .. } => Err(FuseError::Io {
                    op: "ExtendLease",
                    source: io::Error::other(message),
                }),
                _ => Err(FuseError::Protocol {
                    detail: "unexpected CacheResponse for ExtendLease",
                }),
            };
        }

        let mut last_count = 0u64;
        for batch in keys.chunks(Self::LEASE_BATCH_KEYS) {
            let ext_req = CacheRequest::ExtendLease {
                lease_id,
                keys: batch.to_vec(),
            };
            let (_, resp, _) = self.round_trip(&ext_req, true, None)?;
            match resp {
                CacheResponse::LeaseExtended { key_count, .. } => {
                    last_count = key_count;
                }
                CacheResponse::Error { message, .. } => {
                    return Err(FuseError::Io {
                        op: "ExtendLease",
                        source: io::Error::other(message),
                    });
                }
                _ => {
                    return Err(FuseError::Protocol {
                        detail: "unexpected CacheResponse for ExtendLease",
                    });
                }
            }
        }
        Ok(last_count)
    }

    /// Renews an existing live host-cache lease, optionally updating its TTL
    /// (`ttl_secs`, clamped by `terrane-cached` to `MAX_LEASE_TTL_SECS`) and
    /// either replacing (`replace_keys = true`) or appending
    /// (`replace_keys = false`) its pinned key set.
    ///
    /// Automatically paginates key sets larger than [`Self::LEASE_BATCH_KEYS`]:
    /// the first frame applies `replace_keys` and `ttl_secs`, and subsequent
    /// frames append remaining keys with `replace_keys = false` and
    /// `ttl_secs = None`.
    ///
    /// # Errors
    ///
    /// Returns [`FuseError`] if the RPC fails or `terrane-cached` rejects the
    /// renewal.
    pub fn renew_lease(
        &self,
        lease_id: u64,
        keys: &[Digest],
        ttl_secs: Option<u64>,
        replace_keys: bool,
    ) -> Result<LeaseRenewal, FuseError> {
        let mut chunks = keys.chunks(Self::LEASE_BATCH_KEYS);
        let first_batch = chunks.next().unwrap_or(&[]);

        let send_one = |batch: &[Digest],
                        batch_ttl: Option<u64>,
                        batch_replace: bool|
         -> Result<LeaseRenewal, FuseError> {
            let req = CacheRequest::RenewLease {
                lease_id,
                keys: batch.to_vec(),
                ttl_secs: batch_ttl,
                replace_keys: batch_replace,
            };
            let (_, resp, _) = self.round_trip(&req, true, None)?;
            match resp {
                CacheResponse::LeaseRenewed {
                    key_count, expiry, ..
                } => Ok(LeaseRenewal { key_count, expiry }),
                CacheResponse::Error { message, .. } => Err(FuseError::Io {
                    op: "RenewLease",
                    source: io::Error::other(message),
                }),
                _ => Err(FuseError::Protocol {
                    detail: "unexpected CacheResponse for RenewLease",
                }),
            }
        };

        let mut renewal = send_one(first_batch, ttl_secs, replace_keys)?;
        for batch in chunks {
            renewal = send_one(batch, None, false)?;
        }
        Ok(renewal)
    }
}

impl CacheClient for UnixCacheClient {
    fn open_sealed(&self, lease_id: u64, sealed_id: &Digest) -> Result<OpenedSealed, FuseError> {
        self.open_sealed_with_ref(lease_id, sealed_id, None)
    }

    fn open_sealed_with_ref(
        &self,
        lease_id: u64,
        sealed_id: &Digest,
        content_ref: Option<(ContentRef, u64)>,
    ) -> Result<OpenedSealed, FuseError> {
        let req = CacheRequest::OpenSealed {
            lease_id,
            file_id: *sealed_id,
            content_ref,
        };
        let (slot_idx, resp, opt_fd) = self.round_trip(&req, true, None)?;
        match (resp, opt_fd) {
            (CacheResponse::SealedOpened { handle_id }, Some(fd)) => {
                if let Ok(mut map) = self.handle_slots.lock() {
                    map.insert(handle_id, slot_idx);
                }
                Ok(OpenedSealed {
                    cache_handle_id: handle_id,
                    fd,
                })
            }
            (CacheResponse::Error { message, .. }, _) => Err(FuseError::Io {
                op: "OpenSealed",
                source: io::Error::other(message),
            }),
            _ => Err(FuseError::Protocol {
                detail: "unexpected CacheResponse for OpenSealed",
            }),
        }
    }

    fn close_handle(&self, cache_handle_id: u64) -> Result<(), FuseError> {
        let slot_idx = self
            .handle_slots
            .lock()
            .ok()
            .and_then(|mut map| map.remove(&cache_handle_id));
        let req = CacheRequest::CloseHandle {
            handle_id: cache_handle_id,
        };
        let (_, resp, _) = self.round_trip(&req, false, slot_idx)?;
        match resp {
            CacheResponse::HandleClosed => Ok(()),
            CacheResponse::Error { message, .. } => Err(FuseError::Io {
                op: "CloseHandle",
                source: io::Error::other(message),
            }),
            _ => Err(FuseError::Protocol {
                detail: "unexpected CacheResponse for CloseHandle",
            }),
        }
    }

    fn release_lease(&self, lease_id: u64) -> Result<(), FuseError> {
        let req = CacheRequest::ReleaseLease { lease_id };
        let (_, resp, _) = self.round_trip(&req, true, None)?;
        match resp {
            CacheResponse::LeaseReleased => Ok(()),
            CacheResponse::Error { message, .. } => Err(FuseError::Io {
                op: "ReleaseLease",
                source: io::Error::other(message),
            }),
            _ => Err(FuseError::Protocol {
                detail: "unexpected CacheResponse for ReleaseLease",
            }),
        }
    }

    fn renew_lease(&self, lease_id: u64, ttl_secs: u64) -> Result<LeaseRenewal, FuseError> {
        UnixCacheClient::renew_lease(self, lease_id, &[], Some(ttl_secs), false)
    }
}

/// Runtime options for [`FuseServer`].
#[derive(Debug, Clone, Copy)]
pub struct ServerConfig {
    /// Reader mode (`Pinned` or `Following`).
    pub mode: ReaderMode,
    /// Host-cache lease id pinning sealed files opened by this mount.
    pub lease_id: u64,
    /// Whether this server owns `lease_id` and must release it once all
    /// in-flight RPCs and worker threads exit.
    pub owns_lease: bool,
    /// Whether to request FUSE 7.40 passthrough (`max_stack_depth = 1`) at `FUSE_INIT`.
    pub passthrough: bool,
    /// Number of worker threads reading `/dev/fuse`.
    pub workers: usize,
    /// Owner UID reported on every FUSE inode attribute (default `0`).
    pub uid: u32,
    /// Owner GID reported on every FUSE inode attribute (default `0`).
    pub gid: u32,
    /// Whether this FUSE mount serves as the read-only lower layer beneath a
    /// writable overlayfs mount (`Terrane.Fuse.Config.forWritableLower`).
    pub for_writable_lower: bool,
}

/// RAII guard tracking ownership and at-most-once release of one or more
/// host-cache leases.
///
/// Shared via `Arc<LeaseGuard<C>>` across a [`FuseServer`] and its in-flight
/// `OpenSealed` RPCs. An externally supplied lease (`owns_lease == false`) is
/// never released; owned leases (including multi-lease partitions for indexes
/// exceeding `terrane-cached`'s single-lease key cap) are released via
/// [`CacheClient::release_lease`] at most once when the last reference drops
/// (or on explicit [`Self::release`]).
pub struct LeaseGuard<C: CacheClient> {
    cache: Arc<C>,
    lease_ids: Vec<u64>,
    key_leases: BTreeMap<Digest, u64>,
    owns_lease: bool,
    released: AtomicBool,
}

impl<C: CacheClient> LeaseGuard<C> {
    /// Creates a single-lease guard with explicit ownership flag.
    #[must_use]
    pub fn new(cache: Arc<C>, lease_id: u64, owns_lease: bool) -> Self {
        Self {
            cache,
            lease_ids: vec![lease_id],
            key_leases: BTreeMap::new(),
            owns_lease,
            released: AtomicBool::new(false),
        }
    }

    /// Creates a guard owning a single `lease_id` (released once when dropped).
    #[must_use]
    pub fn owned(cache: Arc<C>, lease_id: u64) -> Self {
        Self::new(cache, lease_id, true)
    }

    /// Creates a guard owning a partitioned set of leases covering a large
    /// structural index (all released once when dropped).
    #[must_use]
    pub fn owned_partitioned(cache: Arc<C>, partitioned: PartitionedLeases) -> Self {
        let lease_ids = if partitioned.lease_ids.is_empty() {
            vec![0]
        } else {
            partitioned.lease_ids
        };
        Self {
            cache,
            lease_ids,
            key_leases: partitioned.key_leases,
            owns_lease: true,
            released: AtomicBool::new(false),
        }
    }

    /// Creates a guard borrowing an externally managed `lease_id` (never released).
    #[must_use]
    pub fn borrowed(cache: Arc<C>, lease_id: u64) -> Self {
        Self::new(cache, lease_id, false)
    }

    /// Returns the primary guarded host-cache lease id.
    #[must_use]
    pub fn lease_id(&self) -> u64 {
        self.lease_ids[0]
    }

    /// Returns every host-cache lease id managed by this guard.
    #[must_use]
    pub fn lease_ids(&self) -> &[u64] {
        &self.lease_ids
    }

    /// Returns the specific host-cache lease id that pins `key`, falling back
    /// to [`Self::lease_id`] for single-lease mounts.
    #[must_use]
    pub fn lease_for_key(&self, key: &Digest) -> u64 {
        self.key_leases
            .get(key)
            .copied()
            .unwrap_or(self.lease_ids[0])
    }

    /// Returns whether this guard owns and will release its leases.
    #[must_use]
    pub const fn owns_lease(&self) -> bool {
        self.owns_lease
    }

    /// Releases every guarded lease at most once if owned.
    pub fn release(&self) {
        if !self.owns_lease {
            return;
        }
        if !self.released.swap(true, Ordering::AcqRel) {
            for &lease_id in &self.lease_ids {
                if let Err(err) = self.cache.release_lease(lease_id) {
                    tracing::warn!(
                        error = %err,
                        lease_id,
                        "ReleaseLease RPC failed"
                    );
                }
            }
        }
    }
}

impl<C: CacheClient> Drop for LeaseGuard<C> {
    fn drop(&mut self) {
        self.release();
    }
}

/// Background renewal loop that periodically calls [`CacheClient::renew_lease`]
/// on every owned lease before expiry and exits cleanly on [`Self::stop`] or
/// drop.
pub struct LeaseRenewer {
    stop: Arc<(Mutex<bool>, Condvar)>,
    join: Option<thread::JoinHandle<()>>,
}

impl LeaseRenewer {
    /// Spawns a background renewal thread renewing every lease in `lease_ids`
    /// for `ttl_secs` every `(ttl_secs / 3).max(1)` seconds.
    ///
    /// # Errors
    ///
    /// Returns [`FuseError::Io`] if spawning the renewal thread fails.
    pub fn start<C: CacheClient + 'static>(
        cache: Arc<C>,
        lease_ids: Vec<u64>,
        ttl_secs: u64,
    ) -> Result<Self, FuseError> {
        let interval = Duration::from_secs((ttl_secs / 3).max(1));
        Self::start_with_interval(cache, lease_ids, ttl_secs, interval)
    }

    /// Spawns a background renewal thread using an explicit `interval`.
    ///
    /// # Errors
    ///
    /// Returns [`FuseError::Io`] if spawning the renewal thread fails.
    pub fn start_with_interval<C: CacheClient + 'static>(
        cache: Arc<C>,
        lease_ids: Vec<u64>,
        ttl_secs: u64,
        interval: Duration,
    ) -> Result<Self, FuseError> {
        let stop = Arc::new((Mutex::new(false), Condvar::new()));
        let stop_bg = Arc::clone(&stop);
        let join = thread::Builder::new()
            .name("terrane-fuse-lease-renew".to_owned())
            .spawn(move || {
                let (lock, cvar) = &*stop_bg;
                loop {
                    let Ok(guard) = lock.lock() else {
                        break;
                    };
                    if *guard {
                        break;
                    }
                    let Ok((guard, _)) = cvar.wait_timeout(guard, interval) else {
                        break;
                    };
                    if *guard {
                        break;
                    }
                    drop(guard);

                    for &lease_id in &lease_ids {
                        if let Err(err) = cache.renew_lease(lease_id, ttl_secs) {
                            tracing::warn!(
                                error = %err,
                                lease_id,
                                ttl_secs,
                                "background RenewLease RPC failed"
                            );
                        }
                    }
                }
            })
            .map_err(|source| FuseError::Io {
                op: "spawn(lease renewer)",
                source,
            })?;
        Ok(Self {
            stop,
            join: Some(join),
        })
    }

    /// Signals the background renewal thread to exit and waits for it to join.
    pub fn stop(&mut self) {
        let (lock, cvar) = &*self.stop;
        if let Ok(mut stopped) = lock.lock() {
            *stopped = true;
            cvar.notify_all();
        }
        if let Some(handle) = self.join.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for LeaseRenewer {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Cloneable wakeup handle that signals a running [`FuseServer`] to exit
/// promptly without retaining a reference to the server or its [`LeaseGuard`].
#[derive(Clone)]
pub struct ShutdownHandle {
    shutdown: Arc<AtomicBool>,
    wakeup_fd: Arc<OwnedFd>,
}

impl ShutdownHandle {
    /// Marks the server for shutdown and wakes every worker blocked in `poll`.
    pub fn request_shutdown(&self) {
        self.shutdown.store(true, Ordering::Release);
        let bytes = 1u64.to_ne_bytes();
        // Best-effort write to the level-triggered eventfd; EAGAIN means the
        // counter is already non-zero and POLLIN is already asserted.
        let _ = fd_write(self.wakeup_fd.as_fd(), &bytes);
    }
}

fn create_wakeup_fd() -> Result<OwnedFd, FuseError> {
    // SAFETY: `eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC)` is a standard Linux
    // syscall taking only integer flags and returning a new fd or -1.
    let raw = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
    if raw < 0 {
        return Err(FuseError::Io {
            op: "eventfd",
            source: io::Error::last_os_error(),
        });
    }
    // SAFETY: `raw` is a freshly created, valid, exclusively owned fd.
    Ok(unsafe { OwnedFd::from_raw_fd(raw) })
}

struct LiveState {
    fuse: FuseState,
    open_fds: BTreeMap<u64, Arc<OwnedFd>>,
    negotiated_passthrough: bool,
}

/// Per-inode gate serializing `FUSE_DEV_IOC_BACKING_OPEN` and
/// `FUSE_DEV_IOC_BACKING_CLOSE` transitions for a single inode without holding
/// the global [`FuseServer::live`] mutex.
///
/// Lock ordering invariant: whenever both are needed, acquire an
/// [`InodeBackingGuard`] **before** locking `FuseServer::live`, and release
/// `FuseServer::live` around the kernel ioctl while continuing to hold the
/// per-inode guard. Concurrent metadata operations (`LOOKUP`, `GETATTR`,
/// `READDIR`) and opens on other inodes never stall behind passthrough ioctls.
struct InodeBackingLocks {
    busy: Mutex<BTreeSet<u64>>,
    ready: Condvar,
}

impl InodeBackingLocks {
    fn new() -> Self {
        Self {
            busy: Mutex::new(BTreeSet::new()),
            ready: Condvar::new(),
        }
    }

    fn lock_inode(&self, ino: u64) -> Option<InodeBackingGuard<'_>> {
        let mut busy = self.busy.lock().ok()?;
        while busy.contains(&ino) {
            busy = self.ready.wait(busy).ok()?;
        }
        busy.insert(ino);
        Some(InodeBackingGuard { locks: self, ino })
    }
}

struct InodeBackingGuard<'a> {
    locks: &'a InodeBackingLocks,
    ino: u64,
}

impl Drop for InodeBackingGuard<'_> {
    fn drop(&mut self) {
        if let Ok(mut busy) = self.locks.busy.lock() {
            busy.remove(&self.ino);
            self.locks.ready.notify_all();
        }
    }
}

/// Cleanup items detached under `self.live` and finalized after dropping
/// `self.live`.
struct HandleReleaseCleanup {
    backing_id_to_close: Option<u32>,
    cache_handle_id: u64,
    fd: Option<Arc<OwnedFd>>,
}

/// Dummy `FuseEnv` used only for metadata requests that never touch files.
struct NoFileEnv;

impl FuseEnv for NoFileEnv {
    fn obtain(&mut self, _lease: u64, _sealed_id: &Digest) -> Option<u64> {
        None
    }

    fn read(&mut self, _descriptor: u64, _offset: u64, _size: usize) -> Vec<u8> {
        Vec::new()
    }
}

/// Multi-threaded FUSE 7.40 server over one `/dev/fuse` descriptor serving a
/// single immutable validated [`LoadedIndex`].
///
/// Following-mode ref advances never mutate an active mount in place; instead
/// the supervisor mounts a fresh [`FuseServer`] generation beneath the live
/// mountpoint via `MOVE_MOUNT_BENEATH` and detaches the old generation cleanly.
pub struct FuseServer<C: CacheClient> {
    index: LoadedIndex,
    config: ServerConfig,
    cache: Arc<C>,
    lease: Arc<LeaseGuard<C>>,
    backing_locks: InodeBackingLocks,
    live: Mutex<LiveState>,
    shutdown: Arc<AtomicBool>,
    wakeup_fd: Arc<OwnedFd>,
}

/// Rollback action executed when `write(/dev/fuse)` fails (for example `ENOENT`
/// when the kernel aborts an in-flight request before receiving the reply).
enum ReplyRollback {
    None,
    ForgetInos(Vec<u64>),
    CloseDirHandle(u64),
    CloseFileHandle { ino: u64, handle: u64 },
}

impl<C: CacheClient + 'static> FuseServer<C> {
    /// Constructs a new [`FuseServer`] over an immutable validated
    /// [`LoadedIndex`], wrapping `config.lease_id` in a [`LeaseGuard`] governed
    /// by `config.owns_lease`.
    ///
    /// # Errors
    ///
    /// Returns [`FuseError::Io`] if creating the internal shutdown `eventfd`
    /// fails.
    pub fn new(index: LoadedIndex, config: ServerConfig, cache: C) -> Result<Self, FuseError> {
        let cache = Arc::new(cache);
        let lease = Arc::new(LeaseGuard::new(
            Arc::clone(&cache),
            config.lease_id,
            config.owns_lease,
        ));
        Self::with_lease(index, config, cache, lease)
    }

    /// Constructs a new [`FuseServer`] sharing an already-acquired
    /// [`LeaseGuard`].
    ///
    /// # Errors
    ///
    /// Returns [`FuseError::Io`] if creating the internal shutdown `eventfd`
    /// fails.
    pub fn with_lease(
        index: LoadedIndex,
        config: ServerConfig,
        cache: Arc<C>,
        lease: Arc<LeaseGuard<C>>,
    ) -> Result<Self, FuseError> {
        let wakeup_fd = Arc::new(create_wakeup_fd()?);
        Ok(Self {
            index,
            config,
            cache,
            lease,
            backing_locks: InodeBackingLocks::new(),
            live: Mutex::new(LiveState {
                fuse: FuseState::start(),
                open_fds: BTreeMap::new(),
                negotiated_passthrough: false,
            }),
            shutdown: Arc::new(AtomicBool::new(false)),
            wakeup_fd,
        })
    }

    /// Returns the host-cache lease identifier guarding this mount.
    #[must_use]
    pub fn lease_id(&self) -> u64 {
        self.lease.lease_id()
    }

    /// Returns a lightweight [`ShutdownHandle`] that can wake and stop this
    /// server without holding an `Arc<FuseServer>` or [`LeaseGuard`].
    #[must_use]
    pub fn shutdown_handle(&self) -> ShutdownHandle {
        ShutdownHandle {
            shutdown: Arc::clone(&self.shutdown),
            wakeup_fd: Arc::clone(&self.wakeup_fd),
        }
    }

    /// Signals all worker threads to wake from `poll` and exit cleanly.
    pub fn request_shutdown(&self) {
        self.shutdown_handle().request_shutdown();
    }

    /// Runs the multi-threaded worker pool serving `fuse_fd` until
    /// `FUSE_DESTROY`, `/dev/fuse` returns `ENODEV` (unmounted), or
    /// [`Self::request_shutdown`] is signaled.
    ///
    /// # Errors
    ///
    /// Returns [`FuseError`] if configuring `fuse_fd`, spawning workers, or a
    /// worker's `/dev/fuse` I/O encounters a fatal error.
    pub fn serve(self: Arc<Self>, fuse_fd: OwnedFd) -> Result<(), FuseError> {
        // Enable `O_NONBLOCK` so multiple workers woken from `poll` never block
        // indefinitely in `read(/dev/fuse)` when a peer claims the request.
        let current_flags = fcntl_getfl(fuse_fd.as_fd()).map_err(|err| FuseError::Io {
            op: "fcntl(F_GETFL /dev/fuse)",
            source: io::Error::from(err),
        })?;
        if !current_flags.contains(OFlags::NONBLOCK) {
            fcntl_setfl(fuse_fd.as_fd(), current_flags | OFlags::NONBLOCK).map_err(|err| {
                FuseError::Io {
                    op: "fcntl(F_SETFL O_NONBLOCK /dev/fuse)",
                    source: io::Error::from(err),
                }
            })?;
        }

        let worker_count = self.config.workers.max(1);
        let fd = Arc::new(fuse_fd);

        let mut handles = Vec::with_capacity(worker_count);
        for worker_idx in 0..worker_count {
            let server = Arc::clone(&self);
            let dev_fd = Arc::clone(&fd);
            match thread::Builder::new()
                .name(format!("terrane-fuse-{worker_idx}"))
                .spawn(move || server.worker_loop(dev_fd.as_fd()))
            {
                Ok(handle) => handles.push(handle),
                Err(source) => {
                    self.request_shutdown();
                    for handle in handles {
                        let _ = handle.join();
                    }
                    return Err(FuseError::Io {
                        op: "spawn(fuse worker)",
                        source,
                    });
                }
            }
        }

        let mut first_err: Option<FuseError> = None;
        for handle in handles {
            match handle.join() {
                Ok(Ok(())) => {}
                Ok(Err(err)) => {
                    if first_err.is_none() {
                        first_err = Some(err);
                    }
                }
                Err(_) => {
                    if first_err.is_none() {
                        first_err = Some(FuseError::Io {
                            op: "join(fuse worker)",
                            source: io::Error::other("fuse worker thread panicked"),
                        });
                    }
                }
            }
        }

        // Drain any remaining open handles and passthrough backings if the
        // server exited via `ENODEV` or `request_shutdown()` without receiving
        // `FUSE_DESTROY`, so `terrane-cached` draining quota is always freed.
        self.drain_open_handles(fd.as_fd());

        match first_err {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }

    fn worker_loop(&self, fuse_fd: BorrowedFd<'_>) -> Result<(), FuseError> {
        let mut buf = vec![0u8; FUSE_READ_BUFFER_SIZE];

        while !self.shutdown.load(Ordering::Acquire) {
            let mut poll_fds = [
                libc::pollfd {
                    fd: fuse_fd.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                },
                libc::pollfd {
                    fd: self.wakeup_fd.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                },
            ];

            // SAFETY: `poll_fds` is a valid 2-element array of `libc::pollfd`
            // pointing to open descriptors for the duration of this call.
            let rc = unsafe { libc::poll(poll_fds.as_mut_ptr(), 2, -1) };
            if rc < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                self.request_shutdown();
                return Err(FuseError::Io {
                    op: "poll(/dev/fuse)",
                    source: err,
                });
            }

            if (poll_fds[1].revents & libc::POLLIN) != 0 || self.shutdown.load(Ordering::Acquire) {
                break;
            }

            if (poll_fds[0].revents & libc::POLLNVAL) != 0 {
                self.request_shutdown();
                return Err(FuseError::Io {
                    op: "poll(/dev/fuse)",
                    source: io::Error::from_raw_os_error(libc::EBADF),
                });
            }

            if (poll_fds[0].revents & (libc::POLLIN | libc::POLLERR | libc::POLLHUP)) == 0 {
                continue;
            }

            let n = match fd_read(fuse_fd, &mut buf) {
                Ok(n) => n,
                Err(rustix::io::Errno::INTR | rustix::io::Errno::AGAIN) => continue,
                Err(rustix::io::Errno::NODEV) => {
                    // Filesystem was unmounted.
                    self.request_shutdown();
                    break;
                }
                Err(err) => {
                    // Wake peer workers so `serve()` never hangs in `join()`.
                    self.request_shutdown();
                    return Err(FuseError::Io {
                        op: "read(/dev/fuse)",
                        source: io::Error::from(err),
                    });
                }
            };

            if n == 0 {
                self.request_shutdown();
                break;
            }

            let (reply_bytes, rollback) = self.handle_raw_frame_with_rollback(fuse_fd, &buf[..n]);
            if let Some(frame) = reply_bytes {
                loop {
                    match fd_write(fuse_fd, &frame) {
                        Ok(_) => break,
                        Err(rustix::io::Errno::INTR) => continue,
                        Err(rustix::io::Errno::NOENT) => {
                            // Kernel aborted this request before receiving our
                            // reply: roll back any nlookup/handle/backing state.
                            self.apply_rollback(fuse_fd, rollback);
                            break;
                        }
                        Err(rustix::io::Errno::NODEV) => {
                            self.apply_rollback(fuse_fd, rollback);
                            self.request_shutdown();
                            return Ok(());
                        }
                        Err(err) => {
                            self.apply_rollback(fuse_fd, rollback);
                            tracing::warn!(error = %err, "write(/dev/fuse) failed");
                            break;
                        }
                    }
                }
            }
        }

        Ok(())
    }

    fn apply_rollback(&self, fuse_fd: BorrowedFd<'_>, rollback: ReplyRollback) {
        match rollback {
            ReplyRollback::None => {}
            ReplyRollback::ForgetInos(inos) => {
                if let Ok(mut guard) = self.live.lock() {
                    for ino in inos {
                        guard.fuse.forget(ino, 1);
                    }
                }
            }
            ReplyRollback::CloseDirHandle(handle) => {
                if let Ok(mut guard) = self.live.lock() {
                    guard.fuse.close(handle);
                }
            }
            ReplyRollback::CloseFileHandle { ino, handle } => {
                let Some(_ino_guard) = self.backing_locks.lock_inode(ino) else {
                    return;
                };
                let cleanup = {
                    let Ok(mut guard) = self.live.lock() else {
                        return;
                    };
                    self.release_handle_locked(&mut guard, ino, handle)
                };
                if let Some(cleanup) = cleanup {
                    if let Some(id_u32) = cleanup.backing_id_to_close
                        && let Err(err) = backing_close(fuse_fd, id_u32)
                    {
                        tracing::warn!(
                            error = %err,
                            backing_id = id_u32,
                            "FUSE_DEV_IOC_BACKING_CLOSE failed during ENOENT rollback"
                        );
                    }
                    drop(_ino_guard);
                    drop(cleanup.fd);
                    if let Err(err) = self.cache.close_handle(cleanup.cache_handle_id) {
                        tracing::warn!(
                            error = %err,
                            cache_handle_id = cleanup.cache_handle_id,
                            "CloseHandle RPC failed during ENOENT rollback"
                        );
                    }
                }
            }
        }
    }

    /// Dispatches one raw `/dev/fuse` request frame and returns the encoded
    /// wire reply (if any).
    pub fn handle_raw_frame(&self, fuse_fd: BorrowedFd<'_>, raw: &[u8]) -> Option<Vec<u8>> {
        self.handle_raw_frame_with_rollback(fuse_fd, raw).0
    }

    fn handle_raw_frame_with_rollback(
        &self,
        fuse_fd: BorrowedFd<'_>,
        raw: &[u8],
    ) -> (Option<Vec<u8>>, ReplyRollback) {
        let parsed = match parse_frame(raw) {
            Ok(frame) => frame,
            Err(err) => {
                tracing::warn!(error = %err, "discarding malformed FUSE frame");
                return (None, ReplyRollback::None);
            }
        };

        let unique = parsed.header.unique;
        match parsed.body {
            FrameBody::Init(init_in) => {
                match InitOut::negotiate(init_in, self.config.passthrough) {
                    Ok((init_out, pt)) => {
                        if let Ok(mut guard) = self.live.lock() {
                            guard.negotiated_passthrough = pt;
                        }
                        tracing::info!(
                            major = init_out.major,
                            minor = init_out.minor,
                            passthrough = pt,
                            max_stack_depth = init_out.max_stack_depth,
                            "FUSE_INIT negotiated"
                        );
                        (
                            Some(encode_init_out(unique, &init_out)),
                            ReplyRollback::None,
                        )
                    }
                    Err(err) => {
                        tracing::warn!(
                            error = %err,
                            major = init_in.major,
                            minor = init_in.minor,
                            "rejecting unsupported FUSE_INIT version"
                        );
                        (
                            Some(encode_errno(unique, Errno::NotSupported)),
                            ReplyRollback::None,
                        )
                    }
                }
            }
            FrameBody::Interrupt { .. } => {
                // `FUSE_INTERRUPT` expects no reply frame on its own unique id.
                (None, ReplyRollback::None)
            }
            FrameBody::BatchForget(items) => {
                if let Ok(mut guard) = self.live.lock() {
                    for (ino, count) in items {
                        guard.fuse.forget(ino, count);
                    }
                }
                (None, ReplyRollback::None)
            }
            FrameBody::Request(req) => self.dispatch_request(fuse_fd, unique, req),
        }
    }

    fn dispatch_request(
        &self,
        fuse_fd: BorrowedFd<'_>,
        unique: u64,
        request: Request,
    ) -> (Option<Vec<u8>>, ReplyRollback) {
        match request {
            Request::OpenFile { ino, writing } => {
                let (frame, rb) = self.handle_open(fuse_fd, unique, ino, writing);
                (Some(frame), rb)
            }
            Request::Read {
                ino,
                handle,
                offset,
                size,
            } => (
                Some(self.handle_read(unique, ino, handle, offset, size)),
                ReplyRollback::None,
            ),
            Request::Release { ino, handle } => (
                Some(self.handle_release(fuse_fd, unique, ino, handle)),
                ReplyRollback::None,
            ),
            Request::Destroy => (
                Some(self.handle_destroy(fuse_fd, unique)),
                ReplyRollback::None,
            ),
            other => {
                let is_dir_open = matches!(other, Request::Opendir { .. });
                let view = self.index.view();
                let mut guard = match self.live.lock() {
                    Ok(g) => g,
                    Err(_) => {
                        return (Some(encode_errno(unique, Errno::Io)), ReplyRollback::None);
                    }
                };
                let fuse_cfg = FuseConfig {
                    mode: self.config.mode,
                    lease: self.lease.lease_id(),
                    passthrough: guard.negotiated_passthrough,
                    uid: self.config.uid,
                    gid: self.config.gid,
                    for_writable_lower: self.config.for_writable_lower,
                };
                let mut no_env = NoFileEnv;
                let reply = step(&view, &fuse_cfg, &mut no_env, &mut guard.fuse, other);
                drop(guard);

                let rollback = match &reply {
                    Reply::Entry { ino, .. } => ReplyRollback::ForgetInos(vec![*ino]),
                    Reply::EntriesPlus { entries, .. } => {
                        let inos = entries
                            .iter()
                            .filter_map(|(d, opt_attr)| opt_attr.as_ref().map(|_| d.ino))
                            .collect();
                        ReplyRollback::ForgetInos(inos)
                    }
                    Reply::Opened { handle, .. } if is_dir_open => {
                        ReplyRollback::CloseDirHandle(*handle)
                    }
                    _ => ReplyRollback::None,
                };
                let mut reply = reply;
                if !self.config.for_writable_lower {
                    apply_owner_override(&mut reply, self.config.uid, self.config.gid);
                }
                (encode_reply(unique, &reply, is_dir_open), rollback)
            }
        }
    }

    /// Handles `FUSE_OPEN`, releasing the state mutex before calling
    /// `terrane-cached` (`OpenSealed`).
    fn handle_open(
        &self,
        fuse_fd: BorrowedFd<'_>,
        unique: u64,
        ino: u64,
        writing: bool,
    ) -> (Vec<u8>, ReplyRollback) {
        let view = self.index.view();

        enum OpenPlan {
            Immediate(Reply, ReplyRollback),
            FetchSealed {
                sealed_id: Digest,
                content_ref: Option<(ContentRef, u64)>,
            },
        }

        let plan = {
            let mut guard = match self.live.lock() {
                Ok(g) => g,
                Err(_) => return (encode_errno(unique, Errno::Io), ReplyRollback::None),
            };
            if guard.fuse.is_destroyed() {
                return (encode_errno(unique, Errno::Io), ReplyRollback::None);
            }
            let Some(entry) = guard.fuse.entry(ino) else {
                return (encode_errno(unique, Errno::Stale), ReplyRollback::None);
            };
            if writing {
                return (encode_errno(unique, Errno::ReadOnly), ReplyRollback::None);
            }
            match (view.attr_of(entry), view.sealed_of(entry)) {
                (Some(attr), Some(sealed_id)) => {
                    if attr.size == 0 {
                        let handle = guard.fuse.allocate(Handle::EmptyFile { ino });
                        OpenPlan::Immediate(
                            Reply::Opened {
                                handle,
                                backing: None,
                            },
                            ReplyRollback::CloseFileHandle { ino, handle },
                        )
                    } else if guard.negotiated_passthrough
                        && !guard.fuse.has_cached_opens(ino)
                        && let Some(existing) = guard.fuse.backing(ino)
                    {
                        let backing_id = guard.fuse.acquire_backing(ino, existing.descriptor);
                        let handle = guard.fuse.allocate(Handle::File {
                            ino,
                            descriptor: existing.descriptor,
                            passthrough: true,
                        });
                        OpenPlan::Immediate(
                            Reply::Opened {
                                handle,
                                backing: Some(backing_id),
                            },
                            ReplyRollback::CloseFileHandle { ino, handle },
                        )
                    } else {
                        let content_ref = view.content_of(entry).map(|c| (c, attr.size));
                        OpenPlan::FetchSealed {
                            sealed_id,
                            content_ref,
                        }
                    }
                }
                _ => {
                    if view
                        .attr_of(entry)
                        .is_some_and(|attr| attr.kind == FileKind::Directory)
                    {
                        OpenPlan::Immediate(Reply::Error(Errno::IsDirectory), ReplyRollback::None)
                    } else {
                        OpenPlan::Immediate(Reply::Error(Errno::Loop), ReplyRollback::None)
                    }
                }
            }
        };

        let (sealed_id, content_ref) = match plan {
            OpenPlan::Immediate(reply, rb) => {
                return (
                    encode_reply(unique, &reply, false)
                        .unwrap_or_else(|| encode_errno(unique, Errno::Io)),
                    rb,
                );
            }
            OpenPlan::FetchSealed {
                sealed_id,
                content_ref,
            } => (sealed_id, content_ref),
        };

        // Pin the RAII `LeaseGuard` across the blocking `OpenSealed` RPC so an
        // owned lease cannot be released while this request is still in flight.
        let lease_pin = Arc::clone(&self.lease);
        let lease_id = lease_pin.lease_for_key(&sealed_id);
        let opened = match self
            .cache
            .open_sealed_with_ref(lease_id, &sealed_id, content_ref)
        {
            Ok(opened) => opened,
            Err(err) => {
                eprintln!("terrane-fuse: OpenSealed RPC failed for {sealed_id}: {err}");
                tracing::warn!(error = %err, %sealed_id, "OpenSealed RPC failed");
                return (encode_errno(unique, Errno::Io), ReplyRollback::None);
            }
        };

        let OpenedSealed {
            cache_handle_id,
            fd,
        } = opened;

        // Serialize per-inode passthrough transitions without holding `self.live`
        // across `FUSE_DEV_IOC_BACKING_OPEN`, so concurrent metadata lookups
        // and opens on other inodes never stall behind the ioctl.
        let Some(_ino_guard) = self.backing_locks.lock_inode(ino) else {
            drop(fd);
            let _ = self.cache.close_handle(cache_handle_id);
            return (encode_errno(unique, Errno::Io), ReplyRollback::None);
        };

        enum PassthroughDecision {
            ReusedExisting(Reply, ReplyRollback),
            NeedBackingOpen,
            DirectCached,
        }

        let decision = {
            let mut guard = match self.live.lock() {
                Ok(g) => g,
                Err(_) => {
                    drop(_ino_guard);
                    drop(fd);
                    let _ = self.cache.close_handle(cache_handle_id);
                    return (encode_errno(unique, Errno::Io), ReplyRollback::None);
                }
            };

            if guard.fuse.is_destroyed() {
                drop(guard);
                drop(_ino_guard);
                drop(fd);
                let _ = self.cache.close_handle(cache_handle_id);
                return (encode_errno(unique, Errno::Io), ReplyRollback::None);
            }

            if guard.negotiated_passthrough
                && !guard.fuse.has_cached_opens(ino)
                && let Some(existing) = guard.fuse.backing(ino)
            {
                // A peer worker registered a passthrough backing while our
                // `OpenSealed` RPC was in flight; reuse its descriptor and
                // close our duplicate handle outside the lock.
                let backing_id = guard.fuse.acquire_backing(ino, existing.descriptor);
                let handle = guard.fuse.allocate(Handle::File {
                    ino,
                    descriptor: existing.descriptor,
                    passthrough: true,
                });
                PassthroughDecision::ReusedExisting(
                    Reply::Opened {
                        handle,
                        backing: Some(backing_id),
                    },
                    ReplyRollback::CloseFileHandle { ino, handle },
                )
            } else if guard.negotiated_passthrough && !guard.fuse.has_cached_opens(ino) {
                PassthroughDecision::NeedBackingOpen
            } else {
                PassthroughDecision::DirectCached
            }
        };

        let (reply, rollback, redundant_open) = match decision {
            PassthroughDecision::ReusedExisting(reply, rb) => {
                (reply, rb, Some((cache_handle_id, fd)))
            }
            PassthroughDecision::DirectCached => {
                let mut guard = match self.live.lock() {
                    Ok(g) => g,
                    Err(_) => {
                        drop(_ino_guard);
                        drop(fd);
                        let _ = self.cache.close_handle(cache_handle_id);
                        return (encode_errno(unique, Errno::Io), ReplyRollback::None);
                    }
                };
                if guard.fuse.is_destroyed() {
                    drop(guard);
                    drop(_ino_guard);
                    drop(fd);
                    let _ = self.cache.close_handle(cache_handle_id);
                    return (encode_errno(unique, Errno::Io), ReplyRollback::None);
                }
                guard.open_fds.insert(cache_handle_id, Arc::new(fd));
                let handle = guard.fuse.allocate(Handle::File {
                    ino,
                    descriptor: cache_handle_id,
                    passthrough: false,
                });
                (
                    Reply::Opened {
                        handle,
                        backing: None,
                    },
                    ReplyRollback::CloseFileHandle { ino, handle },
                    None,
                )
            }
            PassthroughDecision::NeedBackingOpen => {
                // `self.live` is NOT held during `FUSE_DEV_IOC_BACKING_OPEN`.
                let opened_kernel_id = match backing_open(fuse_fd, fd.as_fd()) {
                    Ok(kernel_id) => Some(kernel_id),
                    Err(err) => {
                        tracing::debug!(
                            error = %err,
                            ino,
                            "FUSE_DEV_IOC_BACKING_OPEN declined; serving via READ fallback"
                        );
                        None
                    }
                };

                let mut guard = match self.live.lock() {
                    Ok(g) => g,
                    Err(_) => {
                        if let Some(id_u32) = opened_kernel_id {
                            let _ = backing_close(fuse_fd, id_u32);
                        }
                        drop(_ino_guard);
                        drop(fd);
                        let _ = self.cache.close_handle(cache_handle_id);
                        return (encode_errno(unique, Errno::Io), ReplyRollback::None);
                    }
                };

                if guard.fuse.is_destroyed() {
                    drop(guard);
                    if let Some(id_u32) = opened_kernel_id {
                        let _ = backing_close(fuse_fd, id_u32);
                    }
                    drop(_ino_guard);
                    drop(fd);
                    let _ = self.cache.close_handle(cache_handle_id);
                    return (encode_errno(unique, Errno::Io), ReplyRollback::None);
                }

                let (use_passthrough, backing_id, orphan_kernel_id) =
                    if let Some(kernel_id) = opened_kernel_id {
                        if !guard.fuse.has_cached_opens(ino) && guard.fuse.backing(ino).is_none() {
                            let id_u64 = u64::from(kernel_id);
                            guard.fuse.register_backing(ino, cache_handle_id, id_u64);
                            (true, Some(id_u64), None)
                        } else {
                            (false, None, Some(kernel_id))
                        }
                    } else {
                        (false, None, None)
                    };

                guard.open_fds.insert(cache_handle_id, Arc::new(fd));
                let handle = guard.fuse.allocate(Handle::File {
                    ino,
                    descriptor: cache_handle_id,
                    passthrough: use_passthrough,
                });
                drop(guard);
                if let Some(id_u32) = orphan_kernel_id {
                    let _ = backing_close(fuse_fd, id_u32);
                }
                (
                    Reply::Opened {
                        handle,
                        backing: backing_id,
                    },
                    ReplyRollback::CloseFileHandle { ino, handle },
                    None,
                )
            }
        };
        drop(_ino_guard);
        if let Some((redundant_id, redundant_fd)) = redundant_open {
            drop(redundant_fd);
            let _ = self.cache.close_handle(redundant_id);
        }
        drop(lease_pin);

        (
            encode_reply(unique, &reply, false).unwrap_or_else(|| encode_errno(unique, Errno::Io)),
            rollback,
        )
    }

    /// Handles `FUSE_READ`, releasing the state mutex before calling `pread`.
    fn handle_read(&self, unique: u64, ino: u64, handle: u64, offset: u64, size: usize) -> Vec<u8> {
        let fd_arc = {
            let guard = match self.live.lock() {
                Ok(g) => g,
                Err(_) => return encode_errno(unique, Errno::Io),
            };
            if guard.fuse.is_destroyed() {
                return encode_errno(unique, Errno::Io);
            }
            if guard.fuse.entry(ino).is_none() {
                return encode_errno(unique, Errno::Stale);
            }
            match guard.fuse.handle(handle) {
                Some(Handle::EmptyFile { ino: owner }) if owner == ino => {
                    return encode_reply(unique, &Reply::Data(Vec::new()), false)
                        .unwrap_or_else(|| encode_errno(unique, Errno::Io));
                }
                Some(Handle::File {
                    ino: owner,
                    descriptor,
                    ..
                }) if owner == ino => match guard.open_fds.get(&descriptor) {
                    Some(fd) => Arc::clone(fd),
                    None => return encode_errno(unique, Errno::Io),
                },
                _ => return encode_errno(unique, Errno::BadHandle),
            }
        };

        // Cap allocation size to prevent memory exhaustion on hostile frames.
        let capped_size = size.min(MAX_FUSE_READ_SIZE);

        // Mutex is NOT held during `pread`.
        let mut buf = vec![0u8; capped_size];
        let mut filled = 0usize;
        while filled < capped_size {
            let cur_off = offset.saturating_add(filled as u64);
            match pread(fd_arc.as_fd(), &mut buf[filled..], cur_off) {
                Ok(0) => break,
                Ok(n) => filled += n,
                Err(rustix::io::Errno::INTR) => continue,
                Err(_) => return encode_errno(unique, Errno::Io),
            }
        }
        buf.truncate(filled);
        encode_reply(unique, &Reply::Data(buf), false)
            .unwrap_or_else(|| encode_errno(unique, Errno::Io))
    }

    /// Releases a file handle under `self.live` and returns any passthrough
    /// backing id + cache handle to finalize **after** dropping `self.live`.
    ///
    /// Callers MUST hold `self.backing_locks.lock_inode(ino)` across both this
    /// helper and the subsequent `backing_close` ioctl so concurrent `FUSE_OPEN`
    /// on the same inode serializes cleanly without stalling `self.live`.
    fn release_handle_locked(
        &self,
        guard: &mut LiveState,
        ino: u64,
        handle: u64,
    ) -> Option<HandleReleaseCleanup> {
        match guard.fuse.handle(handle) {
            Some(Handle::File {
                ino: owner,
                descriptor,
                passthrough,
            }) if owner == ino => {
                guard.fuse.close(handle);
                if passthrough {
                    if let Some(backing) = guard.fuse.release_backing(ino) {
                        let fd = guard.open_fds.remove(&descriptor);
                        Some(HandleReleaseCleanup {
                            backing_id_to_close: u32::try_from(backing.backing_id).ok(),
                            cache_handle_id: descriptor,
                            fd,
                        })
                    } else {
                        // Backing still referenced by another open passthrough handle.
                        None
                    }
                } else {
                    let fd = guard.open_fds.remove(&descriptor);
                    Some(HandleReleaseCleanup {
                        backing_id_to_close: None,
                        cache_handle_id: descriptor,
                        fd,
                    })
                }
            }
            Some(Handle::EmptyFile { ino: owner }) if owner == ino => {
                guard.fuse.close(handle);
                None
            }
            _ => None,
        }
    }

    /// Handles `FUSE_RELEASE`, executing both `FUSE_DEV_IOC_BACKING_CLOSE` and
    /// `CloseHandle` RPC outside `self.live` while serializing per-inode
    /// passthrough transitions via `self.backing_locks`.
    fn handle_release(
        &self,
        fuse_fd: BorrowedFd<'_>,
        unique: u64,
        ino: u64,
        handle: u64,
    ) -> Vec<u8> {
        let Some(_ino_guard) = self.backing_locks.lock_inode(ino) else {
            return encode_errno(unique, Errno::Io);
        };
        let cleanup = {
            let mut guard = match self.live.lock() {
                Ok(g) => g,
                Err(_) => return encode_errno(unique, Errno::Io),
            };
            if guard.fuse.is_destroyed() {
                return encode_errno(unique, Errno::Io);
            }
            match guard.fuse.handle(handle) {
                Some(Handle::File { ino: owner, .. } | Handle::EmptyFile { ino: owner })
                    if owner == ino =>
                {
                    self.release_handle_locked(&mut guard, ino, handle)
                }
                _ => return encode_errno(unique, Errno::BadHandle),
            }
        };

        // `self.live` is NOT held during `FUSE_DEV_IOC_BACKING_CLOSE` or `CloseHandle`.
        if let Some(cleanup) = cleanup {
            if let Some(id_u32) = cleanup.backing_id_to_close
                && let Err(err) = backing_close(fuse_fd, id_u32)
            {
                tracing::warn!(
                    error = %err,
                    backing_id = id_u32,
                    "FUSE_DEV_IOC_BACKING_CLOSE failed"
                );
            }
            drop(_ino_guard);
            drop(cleanup.fd);
            if let Err(err) = self.cache.close_handle(cleanup.cache_handle_id) {
                tracing::warn!(
                    error = %err,
                    cache_handle_id = cleanup.cache_handle_id,
                    "CloseHandle RPC failed"
                );
            }
        }

        encode_reply(unique, &Reply::Ok, false).unwrap_or_else(|| encode_errno(unique, Errno::Io))
    }

    /// Drains all remaining open handles and passthrough backings, executing
    /// `FUSE_DEV_IOC_BACKING_CLOSE` and `CloseHandle` RPCs outside `self.live`.
    fn drain_open_handles(&self, fuse_fd: BorrowedFd<'_>) -> bool {
        let (drained, fds) = {
            let Ok(mut guard) = self.live.lock() else {
                return false;
            };
            let drained = guard.fuse.destroy();
            let fds = std::mem::take(&mut guard.open_fds);
            (drained, fds)
        };

        for (_, backing) in drained.backings {
            if let Ok(id_u32) = u32::try_from(backing.backing_id) {
                let _ = backing_close(fuse_fd, id_u32);
            }
        }
        drop(fds);

        let mut closed_descriptors = BTreeSet::new();
        for (_, handle) in drained.handles {
            if let Handle::File { descriptor, .. } = handle
                && closed_descriptors.insert(descriptor)
            {
                let _ = self.cache.close_handle(descriptor);
            }
        }
        true
    }

    /// Handles `FUSE_DESTROY`, draining all remaining open handles, closing
    /// all active backing registrations, and waking peer workers.
    ///
    /// Host-cache lease release is owned exclusively by [`LeaseGuard`] so an
    /// externally managed `--lease` is never released and an owned lease is
    /// released at most once only after all in-flight RPCs and worker threads
    /// drop.
    fn handle_destroy(&self, fuse_fd: BorrowedFd<'_>, unique: u64) -> Vec<u8> {
        if !self.drain_open_handles(fuse_fd) {
            return encode_errno(unique, Errno::Io);
        }

        self.request_shutdown();
        encode_reply(unique, &Reply::Ok, false).unwrap_or_else(|| encode_errno(unique, Errno::Io))
    }
}

fn apply_owner_override(reply: &mut Reply, uid: u32, gid: u32) {
    if uid == 0 && gid == 0 {
        return;
    }
    match reply {
        Reply::Entry { attr, .. } | Reply::Attr { attr, .. } => {
            attr.uid = uid;
            attr.gid = gid;
        }
        Reply::EntriesPlus { entries, .. } => {
            for (_, opt_attr) in entries {
                if let Some(attr) = opt_attr {
                    attr.uid = uid;
                    attr.gid = gid;
                }
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::sync::atomic::AtomicUsize;

    use terrane_core::base::ContentRef;
    use terrane_core::tree::Node;
    use terrane_index::{IndexBuilder, file_id};

    use super::*;

    struct MockCache {
        file_path: PathBuf,
        next_handle: AtomicUsize,
        opened_calls: Mutex<Vec<(u64, Digest)>>,
        closed_handles: Mutex<Vec<u64>>,
        released_leases: Mutex<Vec<u64>>,
        renewed_leases: Mutex<Vec<(u64, u64)>>,
    }

    impl CacheClient for MockCache {
        fn open_sealed(
            &self,
            lease_id: u64,
            sealed_id: &Digest,
        ) -> Result<OpenedSealed, FuseError> {
            if let Ok(mut g) = self.opened_calls.lock() {
                g.push((lease_id, *sealed_id));
            }
            let f = File::open(&self.file_path).map_err(|source| FuseError::Io {
                op: "open(mock)",
                source,
            })?;
            let id = self.next_handle.fetch_add(1, Ordering::Relaxed) as u64 + 100;
            Ok(OpenedSealed {
                cache_handle_id: id,
                fd: OwnedFd::from(f),
            })
        }

        fn close_handle(&self, cache_handle_id: u64) -> Result<(), FuseError> {
            if let Ok(mut g) = self.closed_handles.lock() {
                g.push(cache_handle_id);
            }
            Ok(())
        }

        fn release_lease(&self, lease_id: u64) -> Result<(), FuseError> {
            if let Ok(mut g) = self.released_leases.lock() {
                g.push(lease_id);
            }
            Ok(())
        }

        fn renew_lease(&self, lease_id: u64, ttl_secs: u64) -> Result<LeaseRenewal, FuseError> {
            if let Ok(mut g) = self.renewed_leases.lock() {
                g.push((lease_id, ttl_secs));
            }
            Ok(LeaseRenewal {
                key_count: 1,
                expiry: ttl_secs,
            })
        }
    }

    fn make_in_frame(opcode: u32, unique: u64, nodeid: u64, payload: &[u8]) -> Vec<u8> {
        let len = (40 + payload.len()) as u32;
        let mut out = Vec::with_capacity(len as usize);
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&opcode.to_le_bytes());
        out.extend_from_slice(&unique.to_le_bytes());
        out.extend_from_slice(&nodeid.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes()); // uid
        out.extend_from_slice(&0u32.to_le_bytes()); // gid
        out.extend_from_slice(&1u32.to_le_bytes()); // pid
        out.extend_from_slice(&0u16.to_le_bytes()); // total_extlen
        out.extend_from_slice(&0u16.to_le_bytes()); // padding
        out.extend_from_slice(payload);
        out
    }

    #[test]
    fn server_handles_lookup_open_read_release_and_destroy_frames()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let sealed_path = tmp.path().join("hello.sealed");
        fs::write(&sealed_path, b"hello")?;
        let dummy_dev = File::open(&sealed_path)?;

        let hello_id = file_id(b"hello");
        let tree = Node::Dir(vec![(
            b"hello".to_vec(),
            Node::File {
                executable: false,
                size: 5,
                content: ContentRef::Inline(Digest::new([7; 32])),
            },
        )]);
        let idx_bytes = IndexBuilder::compile(&tree, |_| hello_id)?;
        let loaded = LoadedIndex::from_bytes(idx_bytes)?;

        let cache = Arc::new(MockCache {
            file_path: sealed_path,
            next_handle: AtomicUsize::new(0),
            opened_calls: Mutex::new(Vec::new()),
            closed_handles: Mutex::new(Vec::new()),
            released_leases: Mutex::new(Vec::new()),
            renewed_leases: Mutex::new(Vec::new()),
        });
        let lease = Arc::new(LeaseGuard::owned(Arc::clone(&cache), 77));
        let server = FuseServer::with_lease(
            loaded,
            ServerConfig {
                mode: ReaderMode::Pinned,
                lease_id: 77,
                owns_lease: true,
                passthrough: false,
                workers: 1,
                uid: 0,
                gid: 0,
                for_writable_lower: false,
            },
            Arc::clone(&cache),
            lease,
        )?;

        // LOOKUP "hello" in root (nodeid=1)
        let lookup_frame = make_in_frame(1, 1, 1, b"hello\0");
        let Some(lookup_reply) = server.handle_raw_frame(dummy_dev.as_fd(), &lookup_frame) else {
            panic!("missing lookup reply");
        };
        assert_eq!(&lookup_reply[4..8], &0i32.to_le_bytes());
        let ino = u64::from_le_bytes(lookup_reply[16..24].try_into()?);
        assert_eq!(ino, 16);

        // OPEN read-only
        let open_frame = make_in_frame(14, 2, ino, &[0u8; 8]);
        let Some(open_reply) = server.handle_raw_frame(dummy_dev.as_fd(), &open_frame) else {
            panic!("missing open reply");
        };
        assert_eq!(&open_reply[4..8], &0i32.to_le_bytes());
        let fh = u64::from_le_bytes(open_reply[16..24].try_into()?);

        // READ offset=1, size=3 -> "ell"
        let mut read_payload = Vec::new();
        read_payload.extend_from_slice(&fh.to_le_bytes());
        read_payload.extend_from_slice(&1u64.to_le_bytes());
        read_payload.extend_from_slice(&3u32.to_le_bytes());
        read_payload.extend_from_slice(&[0u8; 20]);
        let read_frame = make_in_frame(15, 3, ino, &read_payload);
        let Some(read_reply) = server.handle_raw_frame(dummy_dev.as_fd(), &read_frame) else {
            panic!("missing read reply");
        };
        assert_eq!(&read_reply[4..8], &0i32.to_le_bytes());
        assert_eq!(&read_reply[16..], b"ell");

        // RELEASE
        let mut rel_payload = Vec::new();
        rel_payload.extend_from_slice(&fh.to_le_bytes());
        rel_payload.extend_from_slice(&[0u8; 16]);
        let rel_frame = make_in_frame(18, 4, ino, &rel_payload);
        let Some(rel_reply) = server.handle_raw_frame(dummy_dev.as_fd(), &rel_frame) else {
            panic!("missing release reply");
        };
        assert_eq!(&rel_reply[4..8], &0i32.to_le_bytes());

        // DESTROY drains handles without prematurely releasing the lease while server is alive.
        let destroy_frame = make_in_frame(38, 5, 0, &[]);
        let Some(destroy_reply) = server.handle_raw_frame(dummy_dev.as_fd(), &destroy_frame) else {
            panic!("missing destroy reply");
        };
        assert_eq!(&destroy_reply[4..8], &0i32.to_le_bytes());
        {
            let Ok(released) = cache.released_leases.lock() else {
                panic!("released_leases lock poisoned");
            };
            assert!(released.is_empty());
        }

        // Dropping the server releases the owned lease exactly once.
        drop(server);

        let Ok(closed) = cache.closed_handles.lock() else {
            panic!("closed_handles lock poisoned");
        };
        assert_eq!(*closed, vec![100]);
        let Ok(released) = cache.released_leases.lock() else {
            panic!("released_leases lock poisoned");
        };
        assert_eq!(*released, vec![77]);
        Ok(())
    }

    #[test]
    fn external_lease_is_never_released_and_owned_lease_releases_at_most_once()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let sealed_path = tmp.path().join("dummy.sealed");
        fs::write(&sealed_path, b"x")?;
        let dummy_dev = File::open(&sealed_path)?;

        let tree = Node::Dir(vec![(
            b"a".to_vec(),
            Node::File {
                executable: false,
                size: 1,
                content: ContentRef::Inline(Digest::new([1; 32])),
            },
        )]);
        let loaded = LoadedIndex::from_bytes(IndexBuilder::compile(&tree, |_| file_id(b"x"))?)?;

        let cache = Arc::new(MockCache {
            file_path: sealed_path,
            next_handle: AtomicUsize::new(0),
            opened_calls: Mutex::new(Vec::new()),
            closed_handles: Mutex::new(Vec::new()),
            released_leases: Mutex::new(Vec::new()),
            renewed_leases: Mutex::new(Vec::new()),
        });

        let borrowed = Arc::new(LeaseGuard::borrowed(Arc::clone(&cache), 99));
        let server = FuseServer::with_lease(
            loaded,
            ServerConfig {
                mode: ReaderMode::Pinned,
                lease_id: 99,
                owns_lease: false,
                passthrough: false,
                workers: 1,
                uid: 0,
                gid: 0,
                for_writable_lower: false,
            },
            Arc::clone(&cache),
            borrowed,
        )?;
        let destroy_frame = make_in_frame(38, 1, 0, &[]);
        let _ = server.handle_raw_frame(dummy_dev.as_fd(), &destroy_frame);
        drop(server);
        {
            let Ok(released) = cache.released_leases.lock() else {
                panic!("released_leases lock poisoned");
            };
            assert!(released.is_empty());
        }

        // Owned LeaseGuard::release() is idempotent across explicit calls + Drop.
        {
            let owned = LeaseGuard::owned(Arc::clone(&cache), 101);
            owned.release();
            owned.release();
        }
        let Ok(released) = cache.released_leases.lock() else {
            panic!("released_leases lock poisoned");
        };
        assert_eq!(*released, vec![101]);
        Ok(())
    }

    #[test]
    fn serve_wakes_all_workers_immediately_on_request_shutdown()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let sealed_path = tmp.path().join("wake.sealed");
        fs::write(&sealed_path, b"x")?;

        let tree = Node::Dir(Vec::new());
        let loaded = LoadedIndex::from_bytes(IndexBuilder::compile(&tree, |_| Digest::ZERO)?)?;
        let cache = MockCache {
            file_path: sealed_path,
            next_handle: AtomicUsize::new(0),
            opened_calls: Mutex::new(Vec::new()),
            closed_handles: Mutex::new(Vec::new()),
            released_leases: Mutex::new(Vec::new()),
            renewed_leases: Mutex::new(Vec::new()),
        };
        let server = Arc::new(FuseServer::new(
            loaded,
            ServerConfig {
                mode: ReaderMode::Pinned,
                lease_id: 1,
                owns_lease: false,
                passthrough: false,
                workers: 4,
                uid: 1_048_576,
                gid: 1_048_576,
                for_writable_lower: false,
            },
            cache,
        )?);

        // Use a quiet Unix socketpair so workers block in `poll` until signaled.
        let (dev_end, _peer_end) = UnixStream::pair()?;
        let shutdown = server.shutdown_handle();
        let stopper = thread::spawn(move || {
            thread::sleep(std::time::Duration::from_millis(25));
            shutdown.request_shutdown();
        });

        let res = server.serve(OwnedFd::from(dev_end));
        assert!(res.is_ok(), "serve failed: {res:?}");
        assert!(stopper.join().is_ok());
        Ok(())
    }

    #[test]
    fn load_file_with_stamp_captures_fstat_metadata() -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let idx_path = tmp.path().join("root.index");
        let tree = Node::Dir(Vec::new());
        let bytes = IndexBuilder::compile(&tree, |_| Digest::ZERO)?;
        fs::write(&idx_path, &bytes)?;

        let (loaded, stamp) = LoadedIndex::load_file_with_stamp(&idx_path, false)?;
        assert_eq!(loaded.view().len(), 1);
        assert_eq!(stamp.len, bytes.len() as u64);
        assert_ne!(stamp.ino, 0);
        Ok(())
    }

    #[test]
    fn unix_cache_client_times_out_against_stalled_server() -> Result<(), Box<dyn std::error::Error>>
    {
        let tmp = tempfile::tempdir()?;
        let sock_path = tmp.path().join("stalled.sock");
        let listener = std::os::unix::net::UnixListener::bind(&sock_path)?;

        let server_thread = thread::spawn(move || {
            let Ok((_stream, _)) = listener.accept() else {
                return;
            };
            // Hold the connection open silently without replying.
            thread::sleep(Duration::from_millis(400));
        });

        let client = UnixCacheClient::with_timeouts(
            sock_path,
            Some(Duration::from_millis(80)),
            Some(Duration::from_millis(80)),
        );
        let err = client.acquire_lease(&[Digest::new([1; 32])], 60);
        assert!(
            matches!(
                err,
                Err(FuseError::Ipc(IpcError::Io(ref io_err)))
                    if matches!(
                        io_err.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    )
            ),
            "stalled server must trigger socket timeout, got {err:?}"
        );
        let _ = server_thread.join();
        Ok(())
    }

    #[test]
    fn partitioned_lease_guard_routes_keys_and_releases_all_leases()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let sealed_path = tmp.path().join("part.sealed");
        fs::write(&sealed_path, b"ab")?;
        let dummy_dev = File::open(&sealed_path)?;

        let id_a = file_id(b"a-content");
        let id_b = file_id(b"b-content");
        let tree = Node::Dir(vec![
            (
                b"a".to_vec(),
                Node::File {
                    executable: false,
                    size: 2,
                    content: ContentRef::Inline(Digest::new([0x10; 32])),
                },
            ),
            (
                b"b".to_vec(),
                Node::File {
                    executable: false,
                    size: 2,
                    content: ContentRef::Inline(Digest::new([0x20; 32])),
                },
            ),
        ]);
        let idx = IndexBuilder::compile(&tree, |cref| match cref {
            ContentRef::Inline(d) if *d == Digest::new([0x10; 32]) => id_a,
            _ => id_b,
        })?;
        let loaded = LoadedIndex::from_bytes(idx)?;

        let cache = Arc::new(MockCache {
            file_path: sealed_path,
            next_handle: AtomicUsize::new(0),
            opened_calls: Mutex::new(Vec::new()),
            closed_handles: Mutex::new(Vec::new()),
            released_leases: Mutex::new(Vec::new()),
            renewed_leases: Mutex::new(Vec::new()),
        });

        let mut key_leases = BTreeMap::new();
        key_leases.insert(id_a, 11);
        key_leases.insert(id_b, 22);
        let lease = Arc::new(LeaseGuard::owned_partitioned(
            Arc::clone(&cache),
            PartitionedLeases {
                lease_ids: vec![11, 22],
                key_leases,
            },
        ));
        assert_eq!(lease.lease_for_key(&id_a), 11);
        assert_eq!(lease.lease_for_key(&id_b), 22);

        let server = FuseServer::with_lease(
            loaded,
            ServerConfig {
                mode: ReaderMode::Pinned,
                lease_id: 11,
                owns_lease: true,
                passthrough: false,
                workers: 1,
                uid: 0,
                gid: 0,
                for_writable_lower: false,
            },
            Arc::clone(&cache),
            lease,
        )?;

        for (unique_base, name) in [(10u64, b"a\0".as_slice()), (20u64, b"b\0".as_slice())] {
            let lookup = make_in_frame(1, unique_base, 1, name);
            let Some(reply) = server.handle_raw_frame(dummy_dev.as_fd(), &lookup) else {
                panic!("missing lookup reply");
            };
            let ino = u64::from_le_bytes(reply[16..24].try_into()?);
            let open = make_in_frame(14, unique_base + 1, ino, &[0u8; 8]);
            let _ = server.handle_raw_frame(dummy_dev.as_fd(), &open);
        }
        drop(server);

        let opened = cache
            .opened_calls
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        assert_eq!(opened, vec![(11, id_a), (22, id_b)]);

        let released = cache
            .released_leases
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        assert_eq!(released, vec![11, 22]);
        Ok(())
    }

    #[test]
    fn lease_renewer_renews_all_leases_and_stops_cleanly() -> Result<(), Box<dyn std::error::Error>>
    {
        let tmp = tempfile::tempdir()?;
        let sealed_path = tmp.path().join("renew.sealed");
        fs::write(&sealed_path, b"x")?;

        let cache = Arc::new(MockCache {
            file_path: sealed_path,
            next_handle: AtomicUsize::new(0),
            opened_calls: Mutex::new(Vec::new()),
            closed_handles: Mutex::new(Vec::new()),
            released_leases: Mutex::new(Vec::new()),
            renewed_leases: Mutex::new(Vec::new()),
        });

        let mut renewer = LeaseRenewer::start_with_interval(
            Arc::clone(&cache),
            vec![41, 42],
            300,
            Duration::from_millis(20),
        )?;
        thread::sleep(Duration::from_millis(90));
        renewer.stop();

        let renewals = cache
            .renewed_leases
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        assert!(
            renewals.contains(&(41, 300)) && renewals.contains(&(42, 300)),
            "expected both leases renewed, got {renewals:?}"
        );
        Ok(())
    }
}
