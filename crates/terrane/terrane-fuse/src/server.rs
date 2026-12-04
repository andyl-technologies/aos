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

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, Read};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

use aos_linux_fsverity::is_verity_enabled;
use rustix::io::{pread, read as fd_read, write as fd_write};
use terrane_core::base::{ContentRef, Digest};
use terrane_host_ipc::{
    CacheRequest, CacheResponse, IpcError, recv_cache_response, send_cache_request,
};
use terrane_index::IndexView;
use terrane_mount::surface::ReaderMode;
use terrane_wire::Errno;

use crate::error::FuseError;
use crate::passthrough::{backing_close, backing_open};
use crate::protocol::{
    FUSE_READ_BUFFER_SIZE, FrameBody, InitOut, encode_errno, encode_init_out, encode_reply,
    parse_frame,
};
use crate::state::{FuseConfig, FuseEnv, FuseState, Handle, Reply, Request, step};

/// Maximum single `FUSE_READ` buffer allocation size (1 MiB).
const MAX_FUSE_READ_SIZE: usize = 1024 * 1024;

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

    /// Opens `path`, optionally verifies that kernel fs-verity is enabled on
    /// the descriptor (`require_verity`), reads the bytes into an owned buffer,
    /// and validates the buffer with [`IndexView::validate_mount`].
    ///
    /// # Errors
    ///
    /// Returns [`FuseError::Io`], [`FuseError::FsVerity`],
    /// [`FuseError::IndexNotVerityProtected`], or [`FuseError::Index`].
    pub fn load_file(path: &Path, require_verity: bool) -> Result<Self, FuseError> {
        let mut file = File::open(path).map_err(|source| FuseError::Io {
            op: "open(index)",
            source,
        })?;

        if require_verity && !is_verity_enabled(file.as_fd())? {
            return Err(FuseError::IndexNotVerityProtected);
        }

        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)
            .map_err(|source| FuseError::Io {
                op: "read(index)",
                source,
            })?;

        Self::from_bytes(bytes)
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
}

/// Production Unix-domain-socket [`CacheClient`] speaking `terrane-host-ipc`
/// CBOR + `SCM_RIGHTS` to `terrane-cached` over a persistent connection.
///
/// Maintaining a single persistent connection across `OpenSealed` and
/// `CloseHandle` preserves `terrane-cached`'s per-connection handle tracking
/// and `draining` quota accounting for the full lifetime of open FUSE files.
#[derive(Debug, Clone)]
pub struct UnixCacheClient {
    socket_path: PathBuf,
    conn: Arc<Mutex<Option<UnixStream>>>,
}

impl UnixCacheClient {
    /// Creates a new persistent client targeting the `terrane-cached` socket at
    /// `socket_path`.
    #[must_use]
    pub fn new(socket_path: PathBuf) -> Self {
        Self {
            socket_path,
            conn: Arc::new(Mutex::new(None)),
        }
    }

    fn connect_fresh(&self) -> Result<UnixStream, FuseError> {
        UnixStream::connect(&self.socket_path).map_err(|source| FuseError::Io {
            op: "connect(terrane-cached)",
            source,
        })
    }

    fn is_transport_error(err: &IpcError) -> bool {
        matches!(
            err,
            IpcError::Io(_) | IpcError::Eof | IpcError::UnexpectedEof
        )
    }

    fn round_trip(
        &self,
        req: &CacheRequest,
        retry_on_broken_pipe: bool,
    ) -> Result<(CacheResponse, Option<OwnedFd>), FuseError> {
        let mut guard = self.conn.lock().map_err(|_| FuseError::Io {
            op: "lock(terrane-cached conn)",
            source: io::Error::other("UnixCacheClient connection mutex poisoned"),
        })?;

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
            match send_cache_request(stream.as_fd(), req)
                .and_then(|()| recv_cache_response(stream.as_fd()))
            {
                Ok(pair) => return Ok(pair),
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
        let (resp, opt_fd) = self.round_trip(&req, true)?;
        match (resp, opt_fd) {
            (CacheResponse::SealedOpened { handle_id }, Some(fd)) => Ok(OpenedSealed {
                cache_handle_id: handle_id,
                fd,
            }),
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
        let req = CacheRequest::CloseHandle {
            handle_id: cache_handle_id,
        };
        let (resp, _) = self.round_trip(&req, false)?;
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
        let (resp, _) = self.round_trip(&req, true)?;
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
}

/// Runtime options for [`FuseServer`].
#[derive(Debug, Clone, Copy)]
pub struct ServerConfig {
    /// Reader mode (`Pinned` or `Following`).
    pub mode: ReaderMode,
    /// Host-cache lease id owned by this mount.
    pub lease_id: u64,
    /// Whether to request FUSE 7.40 passthrough (`max_stack_depth = 1`) at `FUSE_INIT`.
    pub passthrough: bool,
    /// Number of worker threads reading `/dev/fuse`.
    pub workers: usize,
}

struct LiveState {
    fuse: FuseState,
    open_fds: BTreeMap<u64, Arc<OwnedFd>>,
    negotiated_passthrough: bool,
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

/// Multi-threaded FUSE 7.40 server over one `/dev/fuse` descriptor.
pub struct FuseServer<C: CacheClient> {
    index: LoadedIndex,
    config: ServerConfig,
    cache: C,
    live: Mutex<LiveState>,
    shutdown: AtomicBool,
}

/// Rollback action executed when `write(/dev/fuse)` returns `ENOENT`
/// (indicating the kernel aborted an in-flight request before receiving the
/// reply).
enum ReplyRollback {
    None,
    ForgetInos(Vec<u64>),
    CloseDirHandle(u64),
    CloseFileHandle { ino: u64, handle: u64 },
}

impl<C: CacheClient + 'static> FuseServer<C> {
    /// Constructs a new [`FuseServer`] over a validated [`LoadedIndex`].
    #[must_use]
    pub fn new(index: LoadedIndex, config: ServerConfig, cache: C) -> Self {
        Self {
            index,
            config,
            cache,
            live: Mutex::new(LiveState {
                fuse: FuseState::start(),
                open_fds: BTreeMap::new(),
                negotiated_passthrough: false,
            }),
            shutdown: AtomicBool::new(false),
        }
    }

    /// Runs the multi-threaded worker pool serving `fuse_fd` until
    /// `FUSE_DESTROY` or `/dev/fuse` returns `ENODEV` (unmounted).
    ///
    /// # Errors
    ///
    /// Returns [`FuseError`] if a worker encounters a fatal I/O error.
    pub fn serve(self: Arc<Self>, fuse_fd: OwnedFd) -> Result<(), FuseError> {
        let worker_count = self.config.workers.max(1);
        let fd = Arc::new(fuse_fd);

        let mut handles = Vec::with_capacity(worker_count);
        for worker_idx in 0..worker_count {
            let server = Arc::clone(&self);
            let dev_fd = Arc::clone(&fd);
            let handle = thread::Builder::new()
                .name(format!("terrane-fuse-{worker_idx}"))
                .spawn(move || server.worker_loop(dev_fd.as_fd()))
                .map_err(|source| FuseError::Io {
                    op: "spawn(fuse worker)",
                    source,
                })?;
            handles.push(handle);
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

        match first_err {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }

    fn worker_loop(&self, fuse_fd: BorrowedFd<'_>) -> Result<(), FuseError> {
        let mut buf = vec![0u8; FUSE_READ_BUFFER_SIZE];

        while !self.shutdown.load(Ordering::Acquire) {
            let n = match fd_read(fuse_fd, &mut buf) {
                Ok(n) => n,
                Err(rustix::io::Errno::INTR | rustix::io::Errno::AGAIN) => continue,
                Err(rustix::io::Errno::NODEV) => {
                    // Filesystem was unmounted.
                    self.shutdown.store(true, Ordering::Release);
                    break;
                }
                Err(err) => {
                    // Signal peer workers to exit cleanly rather than hanging in join().
                    self.shutdown.store(true, Ordering::Release);
                    return Err(FuseError::Io {
                        op: "read(/dev/fuse)",
                        source: io::Error::from(err),
                    });
                }
            };

            if n == 0 {
                self.shutdown.store(true, Ordering::Release);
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
                            self.shutdown.store(true, Ordering::Release);
                            return Ok(());
                        }
                        Err(err) => {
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
                let cleanup = {
                    let Ok(mut guard) = self.live.lock() else {
                        return;
                    };
                    self.release_handle_locked(fuse_fd, &mut guard, ino, handle)
                };
                if let Some((cache_handle_id, fd)) = cleanup {
                    drop(fd);
                    if let Err(err) = self.cache.close_handle(cache_handle_id) {
                        tracing::warn!(
                            error = %err,
                            cache_handle_id,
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
                    lease: self.config.lease_id,
                    passthrough: guard.negotiated_passthrough,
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
                return (encode_errno(unique, Errno::Absent), ReplyRollback::None);
            }
            let Some(path) = guard.fuse.path(ino) else {
                return (encode_errno(unique, Errno::Stale), ReplyRollback::None);
            };
            if writing {
                return (encode_errno(unique, Errno::ReadOnly), ReplyRollback::None);
            }
            let Some(entry) = view.locate(&path) else {
                return (encode_errno(unique, Errno::Io), ReplyRollback::None);
            };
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
                    } else {
                        let content_ref = view.content_of(entry).map(|c| (c, attr.size));
                        OpenPlan::FetchSealed {
                            sealed_id,
                            content_ref,
                        }
                    }
                }
                _ => {
                    if view.readdir(entry).is_some() {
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

        // Mutex is NOT held during blocking `terrane-host-ipc` RPC.
        let opened =
            match self
                .cache
                .open_sealed_with_ref(self.config.lease_id, &sealed_id, content_ref)
            {
                Ok(opened) => opened,
                Err(err) => {
                    tracing::warn!(error = %err, %sealed_id, "OpenSealed RPC failed");
                    return (encode_errno(unique, Errno::Io), ReplyRollback::None);
                }
            };

        let OpenedSealed {
            cache_handle_id,
            fd,
        } = opened;

        let (reply, rollback) = {
            let mut guard = match self.live.lock() {
                Ok(g) => g,
                Err(_) => {
                    drop(fd);
                    let _ = self.cache.close_handle(cache_handle_id);
                    return (encode_errno(unique, Errno::Io), ReplyRollback::None);
                }
            };

            // Re-check destroyed state after blocking OpenSealed RPC so we
            // never leak handles or passthrough backings into a torn-down mount.
            if guard.fuse.is_destroyed() {
                drop(guard);
                drop(fd);
                let _ = self.cache.close_handle(cache_handle_id);
                return (encode_errno(unique, Errno::Absent), ReplyRollback::None);
            }

            let (use_passthrough, backing_id) = if guard.negotiated_passthrough {
                if let Some(existing_id) = guard.fuse.reuse_backing(ino) {
                    (true, Some(existing_id))
                } else {
                    match backing_open(fuse_fd, fd.as_fd()) {
                        Ok(kernel_id) => {
                            let id_u64 = u64::from(kernel_id);
                            guard.fuse.register_backing(ino, cache_handle_id, id_u64);
                            (true, Some(id_u64))
                        }
                        Err(err) => {
                            tracing::debug!(
                                error = %err,
                                ino,
                                "FUSE_DEV_IOC_BACKING_OPEN declined; serving via READ fallback"
                            );
                            (false, None)
                        }
                    }
                }
            } else {
                (false, None)
            };

            guard.open_fds.insert(cache_handle_id, Arc::new(fd));
            let handle = guard.fuse.allocate(Handle::File {
                ino,
                descriptor: cache_handle_id,
                passthrough: use_passthrough,
            });
            (
                Reply::Opened {
                    handle,
                    backing: backing_id,
                },
                ReplyRollback::CloseFileHandle { ino, handle },
            )
        };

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
            if guard.fuse.path(ino).is_none() {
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

    /// Releases a file handle under `self.live`, performing
    /// `FUSE_DEV_IOC_BACKING_CLOSE` while the lock is held on `1 -> 0` so a
    /// concurrent `FUSE_OPEN` on the same inode serializes behind it and never
    /// hits kernel `-EBUSY`.
    fn release_handle_locked(
        &self,
        fuse_fd: BorrowedFd<'_>,
        guard: &mut LiveState,
        ino: u64,
        handle: u64,
    ) -> Option<(u64, Option<Arc<OwnedFd>>)> {
        match guard.fuse.handle(handle) {
            Some(Handle::File {
                ino: owner,
                descriptor,
                passthrough,
            }) if owner == ino => {
                guard.fuse.close(handle);
                if passthrough
                    && let Some(backing) = guard.fuse.release_backing(ino)
                    && let Ok(id_u32) = u32::try_from(backing.backing_id)
                    && let Err(err) = backing_close(fuse_fd, id_u32)
                {
                    tracing::warn!(
                        error = %err,
                        backing_id = id_u32,
                        "FUSE_DEV_IOC_BACKING_CLOSE failed"
                    );
                }
                let fd = guard.open_fds.remove(&descriptor);
                Some((descriptor, fd))
            }
            Some(Handle::EmptyFile { ino: owner }) if owner == ino => {
                guard.fuse.close(handle);
                None
            }
            _ => None,
        }
    }

    /// Handles `FUSE_RELEASE`, serializing `FUSE_DEV_IOC_BACKING_CLOSE` under
    /// the state lock (eliminating `-EBUSY` races with concurrent `OPEN`) and
    /// releasing the lock before calling `CloseHandle` RPC.
    fn handle_release(
        &self,
        fuse_fd: BorrowedFd<'_>,
        unique: u64,
        ino: u64,
        handle: u64,
    ) -> Vec<u8> {
        let cleanup = {
            let mut guard = match self.live.lock() {
                Ok(g) => g,
                Err(_) => return encode_errno(unique, Errno::Io),
            };
            match guard.fuse.handle(handle) {
                Some(Handle::File { ino: owner, .. } | Handle::EmptyFile { ino: owner })
                    if owner == ino =>
                {
                    self.release_handle_locked(fuse_fd, &mut guard, ino, handle)
                }
                _ => return encode_errno(unique, Errno::BadHandle),
            }
        };

        // Mutex is NOT held during `CloseHandle` RPC.
        if let Some((cache_handle_id, fd)) = cleanup {
            drop(fd);
            if let Err(err) = self.cache.close_handle(cache_handle_id) {
                tracing::warn!(error = %err, cache_handle_id, "CloseHandle RPC failed");
            }
        }

        encode_reply(unique, &Reply::Ok, false).unwrap_or_else(|| encode_errno(unique, Errno::Io))
    }

    /// Handles `FUSE_DESTROY`, draining all remaining open handles, closing
    /// all active backing registrations, and releasing the host-cache lease.
    fn handle_destroy(&self, fuse_fd: BorrowedFd<'_>, unique: u64) -> Vec<u8> {
        let (handles, fds) = {
            let mut guard = match self.live.lock() {
                Ok(g) => g,
                Err(_) => return encode_errno(unique, Errno::Io),
            };
            let drained = guard.fuse.destroy();
            for (_, backing) in drained.backings {
                if let Ok(id_u32) = u32::try_from(backing.backing_id) {
                    let _ = backing_close(fuse_fd, id_u32);
                }
            }
            let fds = std::mem::take(&mut guard.open_fds);
            (drained.handles, fds)
        };

        drop(fds);

        for (_, handle) in handles {
            if let Handle::File { descriptor, .. } = handle {
                let _ = self.cache.close_handle(descriptor);
            }
        }

        if let Err(err) = self.cache.release_lease(self.config.lease_id) {
            tracing::warn!(
                error = %err,
                lease_id = self.config.lease_id,
                "ReleaseLease RPC failed during FUSE_DESTROY"
            );
        }

        self.shutdown.store(true, Ordering::Release);
        encode_reply(unique, &Reply::Ok, false).unwrap_or_else(|| encode_errno(unique, Errno::Io))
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
        closed_handles: Mutex<Vec<u64>>,
        released_leases: Mutex<Vec<u64>>,
    }

    impl CacheClient for MockCache {
        fn open_sealed(
            &self,
            _lease_id: u64,
            _sealed_id: &Digest,
        ) -> Result<OpenedSealed, FuseError> {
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

        let cache = MockCache {
            file_path: sealed_path,
            next_handle: AtomicUsize::new(0),
            closed_handles: Mutex::new(Vec::new()),
            released_leases: Mutex::new(Vec::new()),
        };
        let server = FuseServer::new(
            loaded,
            ServerConfig {
                mode: ReaderMode::Pinned,
                lease_id: 77,
                passthrough: false,
                workers: 1,
            },
            cache,
        );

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

        // DESTROY releases lease 77
        let destroy_frame = make_in_frame(38, 5, 0, &[]);
        let Some(destroy_reply) = server.handle_raw_frame(dummy_dev.as_fd(), &destroy_frame) else {
            panic!("missing destroy reply");
        };
        assert_eq!(&destroy_reply[4..8], &0i32.to_le_bytes());
        let Ok(closed) = server.cache.closed_handles.lock() else {
            panic!("closed_handles lock poisoned");
        };
        assert_eq!(*closed, vec![100]);
        let Ok(released) = server.cache.released_leases.lock() else {
            panic!("released_leases lock poisoned");
        };
        assert_eq!(*released, vec![77]);
        Ok(())
    }
}
