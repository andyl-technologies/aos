//! Multi-threaded `/dev/fuse` worker server backed by a validated structural
//! index ([`LoadedIndex`]) and `terrane-sdk`'s network-less [`HostCacheOps`]
//! sealed-file handover.
//!
//! # Concurrency and safety invariants
//!
//! - **Safe index loading**: [`LoadedIndex::load_file`] verifies kernel
//!   fs-verity when `require_verity` is enabled, copies the index into a
//!   private owned byte buffer (eliminating `SIGBUS` and TOCTOU corruption),
//!   and validates it as a mountable directory-rooted index.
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
use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;

use rustix::fs::{OFlags, fcntl_getfl, fcntl_setfl};
use rustix::io::{pread, read as fd_read, write as fd_write};
use terrane_core::base::Digest;
use terrane_index::IndexView;
use terrane_mount::surface::ReaderMode;
pub use terrane_sdk::host_cache::{
    DEFAULT_MAX_KEYS_PER_LEASE, DEFAULT_SOCKET_READ_TIMEOUT, DEFAULT_SOCKET_WRITE_TIMEOUT,
    HostCacheClient, HostCacheError, HostCacheOps, LeaseAcquired, LeaseGuard, LeaseRenewal,
    LeaseRenewerConfig, OpenedSealed,
};
use terrane_sdk::index::FileKind as SdkFileKind;
pub use terrane_sdk::index::{IndexStamp, LoadedIndex};
use terrane_sdk::types::ids::{BlobId, FileId, ObjectDigest};
use terrane_wire::Errno;

use crate::error::FuseError;
use crate::passthrough::{backing_close, backing_open};
use crate::protocol::{
    FUSE_READ_BUFFER_SIZE, FrameBody, InitOut, MAX_FUSE_READ_SIZE, encode_errno, encode_init_out,
    encode_reply, parse_frame,
};
use crate::state::{FuseConfig, FuseEnv, FuseState, Handle, Reply, Request, step};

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
pub struct FuseServer<C: HostCacheOps> {
    index: LoadedIndex,
    raw_entry_count: usize,
    raw_arena_offset: usize,
    raw_arena_len: usize,
    config: ServerConfig,
    cache: C,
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

impl<C: HostCacheOps + Clone + 'static> FuseServer<C> {
    /// Constructs a new [`FuseServer`] over an immutable validated
    /// [`LoadedIndex`], wrapping `config.lease_id` in a [`LeaseGuard`] governed
    /// by `config.owns_lease`.
    ///
    /// # Errors
    ///
    /// Returns [`FuseError`] if the index header fails validation or creating
    /// the internal shutdown `eventfd` fails.
    pub fn new(index: LoadedIndex, config: ServerConfig, cache: C) -> Result<Self, FuseError> {
        let lease = Arc::new(LeaseGuard::from_parts(
            cache.clone(),
            vec![config.lease_id],
            BTreeMap::new(),
            config.owns_lease,
        ));
        Self::with_lease(index, config, cache, lease)
    }
}

impl<C: HostCacheOps + 'static> FuseServer<C> {
    /// Constructs a new [`FuseServer`] sharing an already-acquired
    /// [`LeaseGuard`].
    ///
    /// # Errors
    ///
    /// Returns [`FuseError`] if the index header fails validation or creating
    /// the internal shutdown `eventfd` fails.
    pub fn with_lease(
        index: LoadedIndex,
        config: ServerConfig,
        cache: C,
        lease: Arc<LeaseGuard<C>>,
    ) -> Result<Self, FuseError> {
        let raw_view = IndexView::validate_mount(index.as_bytes())?;
        let raw_entry_count = raw_view.len();
        let raw_arena_offset = raw_view.arena_offset();
        let raw_arena_len = raw_view.arena_len();
        let wakeup_fd = Arc::new(create_wakeup_fd()?);
        Ok(Self {
            index,
            raw_entry_count,
            raw_arena_offset,
            raw_arena_len,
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

    fn raw_index_view(&self) -> IndexView<'_> {
        IndexView::from_validated_header(
            self.index.as_bytes(),
            self.raw_entry_count,
            self.raw_arena_offset,
            self.raw_arena_len,
        )
        .unwrap_or_else(|_| unreachable!("FuseServer index header was validated in with_lease"))
    }

    /// Returns the host-cache lease identifier guarding this mount.
    #[must_use]
    pub fn lease_id(&self) -> u64 {
        self.lease.primary_id()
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
                let view = self.raw_index_view();
                let mut guard = match self.live.lock() {
                    Ok(g) => g,
                    Err(_) => {
                        return (Some(encode_errno(unique, Errno::Io)), ReplyRollback::None);
                    }
                };
                let fuse_cfg = FuseConfig {
                    mode: self.config.mode,
                    lease: self.lease.primary_id(),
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
                sealed_id: FileId,
                content_ref: Option<(BlobId, u64)>,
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
                        .is_some_and(|attr| attr.kind == SdkFileKind::Directory)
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
        let lease_key = ObjectDigest::from_bytes(sealed_id.into_bytes());
        let lease_id = lease_pin
            .lease_for_key(&lease_key)
            .unwrap_or_else(|| lease_pin.primary_id());
        let opened = match self.cache.open_sealed_raw(lease_id, sealed_id, content_ref) {
            Ok(opened) => opened,
            Err(err) => {
                eprintln!("terrane-fuse: OpenSealed RPC failed for {sealed_id}: {err}");
                tracing::warn!(error = %err, %sealed_id, "OpenSealed RPC failed");
                return (encode_errno(unique, Errno::Io), ReplyRollback::None);
            }
        };

        let OpenedSealed {
            handle_id: cache_handle_id,
            fd,
            ..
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
    use std::fs::{self, File};
    use std::os::unix::net::UnixStream;
    use std::path::PathBuf;
    use std::sync::atomic::AtomicUsize;
    use std::time::Duration;

    use terrane_sdk::host_cache::HostCacheErrorCode;
    use terrane_sdk::index::{IndexBuilder, compute_file_id};
    use terrane_sdk::types::tree::{TreeEntry, TreeNode};

    use super::*;

    struct MockCache {
        file_path: PathBuf,
        next_handle: AtomicUsize,
        opened_calls: Mutex<Vec<(u64, FileId)>>,
        closed_handles: Mutex<Vec<u64>>,
        released_leases: Mutex<Vec<u64>>,
        renewed_leases: Mutex<Vec<(u64, u64)>>,
    }

    impl HostCacheOps for MockCache {
        fn acquire_lease_raw(
            &self,
            _keys: &[ObjectDigest],
            ttl_secs: u64,
            _delegate_uid: Option<u32>,
        ) -> Result<LeaseAcquired, HostCacheError> {
            Ok(LeaseAcquired::new(1, ttl_secs))
        }

        fn extend_lease(
            &self,
            _lease_id: u64,
            keys: &[ObjectDigest],
        ) -> Result<u64, HostCacheError> {
            Ok(keys.len() as u64)
        }

        fn renew_lease(
            &self,
            lease_id: u64,
            _keys: &[ObjectDigest],
            ttl_secs: Option<u64>,
            _replace_keys: bool,
        ) -> Result<LeaseRenewal, HostCacheError> {
            let ttl = ttl_secs.unwrap_or(0);
            if let Ok(mut g) = self.renewed_leases.lock() {
                g.push((lease_id, ttl));
            }
            Ok(LeaseRenewal::new(1, ttl))
        }

        fn release_lease(&self, lease_id: u64) -> Result<(), HostCacheError> {
            if let Ok(mut g) = self.released_leases.lock() {
                g.push(lease_id);
            }
            Ok(())
        }

        fn open_sealed_raw(
            &self,
            lease_id: u64,
            file_id: FileId,
            _content_ref: Option<(BlobId, u64)>,
        ) -> Result<OpenedSealed, HostCacheError> {
            if let Ok(mut g) = self.opened_calls.lock() {
                g.push((lease_id, file_id));
            }
            let f =
                File::open(&self.file_path).map_err(|err| HostCacheError::io("open(mock)", err))?;
            let id = self.next_handle.fetch_add(1, Ordering::Relaxed) as u64 + 100;
            Ok(OpenedSealed::new(id, OwnedFd::from(f)))
        }

        fn close_handle(&self, handle_id: u64) -> Result<(), HostCacheError> {
            if let Ok(mut g) = self.closed_handles.lock() {
                g.push(handle_id);
            }
            Ok(())
        }

        fn read_range(
            &self,
            _lease_id: u64,
            _blob_id: BlobId,
            _offset: u64,
            _len: u64,
        ) -> Result<Vec<u8>, HostCacheError> {
            Err(HostCacheError::remote(
                "ReadRange",
                HostCacheErrorCode::InvalidRequest,
                "ReadRange not used by FuseServer mock",
            ))
        }

        fn measure_verity(
            &self,
            _lease_id: u64,
            _file_id: FileId,
        ) -> Result<[u8; 32], HostCacheError> {
            Ok([0u8; 32])
        }

        fn probe(&self) -> Result<(), HostCacheError> {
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

        let hello_id = compute_file_id(b"hello");
        let tree = TreeNode::dir(vec![TreeEntry::new(
            b"hello",
            TreeNode::file(false, 5, BlobId::inline(ObjectDigest::from_bytes([7; 32]))),
        )?])?;
        let loaded = IndexBuilder::compile(&tree, |_| hello_id)?;

        let cache = Arc::new(MockCache {
            file_path: sealed_path,
            next_handle: AtomicUsize::new(0),
            opened_calls: Mutex::new(Vec::new()),
            closed_handles: Mutex::new(Vec::new()),
            released_leases: Mutex::new(Vec::new()),
            renewed_leases: Mutex::new(Vec::new()),
        });
        let lease = Arc::new(LeaseGuard::from_parts(
            Arc::clone(&cache),
            vec![77],
            BTreeMap::new(),
            true,
        ));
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

        let tree = TreeNode::dir(vec![TreeEntry::new(
            b"a",
            TreeNode::file(false, 1, BlobId::inline(ObjectDigest::from_bytes([1; 32]))),
        )?])?;
        let loaded = IndexBuilder::compile(&tree, |_| compute_file_id(b"x"))?;

        let cache = Arc::new(MockCache {
            file_path: sealed_path,
            next_handle: AtomicUsize::new(0),
            opened_calls: Mutex::new(Vec::new()),
            closed_handles: Mutex::new(Vec::new()),
            released_leases: Mutex::new(Vec::new()),
            renewed_leases: Mutex::new(Vec::new()),
        });

        let borrowed = Arc::new(LeaseGuard::from_parts(
            Arc::clone(&cache),
            vec![99],
            BTreeMap::new(),
            false,
        ));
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
            let mut owned =
                LeaseGuard::from_parts(Arc::clone(&cache), vec![101], BTreeMap::new(), true);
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

        let tree = TreeNode::dir(Vec::new())?;
        let loaded = IndexBuilder::compile(&tree, |_| FileId::ZERO)?;
        let cache = Arc::new(MockCache {
            file_path: sealed_path,
            next_handle: AtomicUsize::new(0),
            opened_calls: Mutex::new(Vec::new()),
            closed_handles: Mutex::new(Vec::new()),
            released_leases: Mutex::new(Vec::new()),
            renewed_leases: Mutex::new(Vec::new()),
        });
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
        let tree = TreeNode::dir(Vec::new())?;
        let bytes = IndexBuilder::compile_bytes(&tree, |_| FileId::ZERO)?;
        fs::write(&idx_path, &bytes)?;

        let (loaded, stamp) = LoadedIndex::load_file_with_stamp(&idx_path, false)?;
        assert_eq!(loaded.view().len(), 1);
        assert_eq!(stamp.len, bytes.len() as u64);
        assert_ne!(stamp.ino, 0);
        Ok(())
    }

    #[test]
    fn host_cache_client_times_out_against_stalled_server() -> Result<(), Box<dyn std::error::Error>>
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

        let client = HostCacheClient::with_timeouts(
            sock_path,
            Some(Duration::from_millis(80)),
            Some(Duration::from_millis(80)),
        );
        let err = client.acquire_lease(&[ObjectDigest::from_bytes([1; 32])], 60);
        assert!(
            err.is_err(),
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

        let id_a = compute_file_id(b"a-content");
        let id_b = compute_file_id(b"b-content");
        let digest_a = ObjectDigest::from_bytes([0x10; 32]);
        let digest_b = ObjectDigest::from_bytes([0x20; 32]);
        let tree = TreeNode::dir(vec![
            TreeEntry::new(b"a", TreeNode::file(false, 2, BlobId::inline(digest_a)))?,
            TreeEntry::new(b"b", TreeNode::file(false, 2, BlobId::inline(digest_b)))?,
        ])?;
        let loaded = IndexBuilder::compile(&tree, |blob| {
            if blob.digest() == digest_a {
                id_a
            } else {
                id_b
            }
        })?;

        let cache = Arc::new(MockCache {
            file_path: sealed_path,
            next_handle: AtomicUsize::new(0),
            opened_calls: Mutex::new(Vec::new()),
            closed_handles: Mutex::new(Vec::new()),
            released_leases: Mutex::new(Vec::new()),
            renewed_leases: Mutex::new(Vec::new()),
        });

        let key_a = ObjectDigest::from_bytes(id_a.into_bytes());
        let key_b = ObjectDigest::from_bytes(id_b.into_bytes());
        let mut key_leases = BTreeMap::new();
        key_leases.insert(key_a, 11);
        key_leases.insert(key_b, 22);
        let lease = Arc::new(LeaseGuard::from_parts(
            Arc::clone(&cache),
            vec![11, 22],
            key_leases,
            true,
        ));
        assert_eq!(lease.lease_for_key(&key_a), Some(11));
        assert_eq!(lease.lease_for_key(&key_b), Some(22));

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
    fn lease_guard_auto_renewal_renews_all_leases_and_stops_cleanly()
    -> Result<(), Box<dyn std::error::Error>> {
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

        let lease = LeaseGuard::from_parts(Arc::clone(&cache), vec![41, 42], BTreeMap::new(), true)
            .with_auto_renewal(LeaseRenewerConfig::new(300, Duration::from_millis(20)))?;
        thread::sleep(Duration::from_millis(90));
        drop(lease);

        let renewals = cache
            .renewed_leases
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        assert!(
            renewals.contains(&(41, 300)) && renewals.contains(&(42, 300)),
            "expected both leases renewed, got {renewals:?}"
        );
        let released = cache
            .released_leases
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        assert_eq!(released, vec![41, 42]);
        Ok(())
    }
}
