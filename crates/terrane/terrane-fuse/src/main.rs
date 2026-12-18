//! Command-line entrypoint for the `terrane-fuse` read-only FUSE 7.40 server.
//!
//! Privilege-isolated by construction: holds no network stack, authorization
//! tokens, or object store writers. Serves metadata from a validated structural
//! index and obtains verity-sealed file descriptors exclusively through
//! `terrane-sdk`'s network-less `host-cache` IPC client from `terrane-cached`.

#![deny(unsafe_op_in_unsafe_fn)]
#![deny(missing_docs)]
#![deny(rustdoc::broken_intra_doc_links)]

use std::fs::OpenOptions;
use std::io;
use std::os::fd::{AsFd, BorrowedFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

use aos_linux_seccomp::terrane_fuse_profile;
use clap::{Parser, ValueEnum};
use rustix::fs::{FileType, fstat};
use terrane_config::daemon_rt::{init_tracing, sd_notify};
use terrane_fuse::FuseError;
use terrane_fuse::server::{
    DEFAULT_MAX_KEYS_PER_LEASE, FuseServer, HostCacheClient, IndexStamp, LeaseGuard,
    LeaseRenewerConfig, LoadedIndex, ServerConfig, ShutdownHandle,
};
use terrane_mount::MountError;
use terrane_mount::linux::{
    MountLock, attach_detached_mount, detach_mount_fd, detach_top_mount, mount_fuse_detached,
    mount_fuse_dev,
};
use terrane_mount::surface::ReaderMode;
use terrane_sdk::index::compute_file_id;

static SHUTDOWN: AtomicBool = AtomicBool::new(false);
static RELOAD: AtomicBool = AtomicBool::new(false);

const LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;
const PR_CAP_AMBIENT: libc::c_int = 47;
const PR_CAP_AMBIENT_CLEAR_ALL: libc::c_ulong = 4;

#[repr(C)]
struct CapUserHeader {
    version: u32,
    pid: i32,
}

#[repr(C)]
struct CapUserData {
    effective: u32,
    permitted: u32,
    inheritable: u32,
}

extern "C" fn handle_shutdown_signal(_sig: libc::c_int) {
    SHUTDOWN.store(true, Ordering::SeqCst);
}

extern "C" fn handle_reload_signal(_sig: libc::c_int) {
    RELOAD.store(true, Ordering::SeqCst);
}

fn install_signal_handler(
    sig: libc::c_int,
    handler: extern "C" fn(libc::c_int),
    flags: libc::c_int,
) -> Result<(), String> {
    // SAFETY: `libc::sigaction` is a plain C struct safe to zero-initialize;
    // `sigemptyset` initializes `sa_mask`; `handler` is strictly
    // async-signal-safe (a single atomic store).
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        if libc::sigemptyset(&mut sa.sa_mask) != 0 {
            return Err(format!(
                "sigemptyset(sig={sig}): {}",
                io::Error::last_os_error()
            ));
        }
        sa.sa_sigaction = handler as *const () as usize;
        sa.sa_flags = flags;
        if libc::sigaction(sig, &sa, std::ptr::null_mut()) != 0 {
            return Err(format!(
                "sigaction(sig={sig}): {}",
                io::Error::last_os_error()
            ));
        }
    }
    Ok(())
}

fn install_signal_handlers() -> Result<(), String> {
    install_signal_handler(libc::SIGINT, handle_shutdown_signal, 0)?;
    install_signal_handler(libc::SIGTERM, handle_shutdown_signal, 0)?;
    install_signal_handler(libc::SIGHUP, handle_reload_signal, libc::SA_RESTART)?;
    Ok(())
}

/// Preserves discretionary group access to `cache_socket` and its parent
/// directory when `terrane-fuse` starts as `euid == 0` before dropping
/// capabilities.
///
/// Without `CAP_DAC_OVERRIDE`, a `uid=0, gid=0` server cannot traverse a
/// `3770 terrane-cache:terrane-cache` IPC directory or reconnect to a
/// `0660 terrane-cache:terrane-cache` `cache.sock` unless the socket's owning
/// group is present in its supplementary group list. Unprivileged invocations
/// (such as systemd's `User=terrane-fuse` with `SupplementaryGroups=terrane-cache`)
/// return immediately.
fn preserve_cache_socket_group_access(cache_socket: &Path) -> Result<(), String> {
    // SAFETY: `geteuid` takes no arguments and has no preconditions.
    if unsafe { libc::geteuid() } != 0 {
        return Ok(());
    }

    let mut needed_gids = Vec::with_capacity(2);
    if let Ok(meta) = std::fs::metadata(cache_socket) {
        needed_gids.push(meta.gid());
    }
    if let Some(parent) = cache_socket.parent()
        && !parent.as_os_str().is_empty()
        && let Ok(meta) = std::fs::metadata(parent)
    {
        needed_gids.push(meta.gid());
    }

    // SAFETY: `getegid` takes no arguments and has no preconditions.
    let egid = unsafe { libc::getegid() };
    // SAFETY: Passing `(0, null)` queries the current supplementary group count.
    let count = unsafe { libc::getgroups(0, std::ptr::null_mut()) };
    if count < 0 {
        return Err(format!("getgroups(count): {}", io::Error::last_os_error()));
    }
    let mut groups = vec![0 as libc::gid_t; usize::try_from(count).unwrap_or(0)];
    if !groups.is_empty() {
        // SAFETY: `groups` has capacity for `count` `gid_t` elements.
        let read = unsafe { libc::getgroups(count, groups.as_mut_ptr()) };
        if read < 0 {
            return Err(format!("getgroups: {}", io::Error::last_os_error()));
        }
        groups.truncate(usize::try_from(read).unwrap_or(0));
    }

    let initial_len = groups.len();
    for gid in needed_gids {
        if gid != egid && !groups.contains(&gid) {
            groups.push(gid);
        }
    }
    if groups.len() == initial_len {
        return Ok(());
    }

    // SAFETY: `groups` is a valid slice of `libc::gid_t` values and this runs
    // on the main thread before spawning worker threads or dropping caps.
    if unsafe { libc::setgroups(groups.len(), groups.as_ptr()) } != 0 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EPERM) {
            tracing::warn!(
                error = %err,
                "setgroups skipped before capability drop (unprivileged user namespace?)"
            );
            return Ok(());
        }
        return Err(format!("setgroups(cache socket gid): {err}"));
    }

    Ok(())
}

/// Drops all ambient, effective, permitted, and inheritable Linux capabilities
/// (including `CAP_SYS_ADMIN`) on the calling thread.
fn drop_all_capabilities() -> Result<(), String> {
    // SAFETY: `prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0)` takes
    // scalar arguments only and clears the calling thread's ambient set.
    let rc = unsafe { libc::prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0) };
    if rc != 0 {
        let err = io::Error::last_os_error();
        if !matches!(err.raw_os_error(), Some(libc::EINVAL | libc::ENOSYS)) {
            return Err(format!("prctl(PR_CAP_AMBIENT_CLEAR_ALL): {err}"));
        }
    }

    let hdr = CapUserHeader {
        version: LINUX_CAPABILITY_VERSION_3,
        pid: 0,
    };
    let data = [
        CapUserData {
            effective: 0,
            permitted: 0,
            inheritable: 0,
        },
        CapUserData {
            effective: 0,
            permitted: 0,
            inheritable: 0,
        },
    ];
    // SAFETY: `hdr` and `data` match Linux UAPI `__user_cap_header_struct` and
    // two `__user_cap_data_struct` entries required for `_LINUX_CAPABILITY_VERSION_3`.
    let cap_rc = unsafe { libc::syscall(libc::SYS_capset, &hdr, data.as_ptr()) };
    if cap_rc != 0 {
        return Err(format!("capset(drop all): {}", io::Error::last_os_error()));
    }
    Ok(())
}

/// Installs the hardened seccomp-bpf allowlist for `terrane-fuse`.
fn install_fuse_seccomp(allow_mount: bool) -> Result<(), String> {
    terrane_fuse_profile(allow_mount)
        .install()
        .map_err(|err| format!("install terrane-fuse seccomp profile: {err}"))
}

fn resolve_mount_lock_path(cli: &Cli, cache_socket: &Path, mountpoint: &Path) -> PathBuf {
    if let Some(ref explicit) = cli.mount_lock {
        return explicit.clone();
    }
    let dir = cache_socket
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("/run/terrane"));
    let digest = compute_file_id(mountpoint.as_os_str().as_bytes());
    let hex = digest.to_string();
    let short = hex.strip_prefix("blake3:").unwrap_or(&hex);
    dir.join(format!("mount-{}.lock", &short[..16]))
}

fn stat_index_file(path: &Path) -> Option<IndexStamp> {
    let meta = std::fs::metadata(path).ok()?;
    Some(IndexStamp::from_metadata(&meta))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReloadDecision {
    /// Loaded index stamp matches the currently mounted generation; skip swap even on `SIGHUP`.
    SkipUnchanged,
    /// Loaded index stamp differs from the currently mounted generation; perform `MOVE_MOUNT_BENEATH`.
    SwapGeneration,
}

/// Decides whether a loaded structural index with `loaded_stamp` should replace
/// the currently active generation (`last_stamp`).
///
/// Deduplicates identical stamps even when triggered by `SIGHUP`, so a 50 ms
/// poll firing immediately before `SIGHUP` cannot trigger a redundant second
/// `MOVE_MOUNT_BENEATH` generation swap.
fn decide_following_reload(loaded_stamp: IndexStamp, last_stamp: IndexStamp) -> ReloadDecision {
    if loaded_stamp == last_stamp {
        ReloadDecision::SkipUnchanged
    } else {
        ReloadDecision::SwapGeneration
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliReaderMode {
    Pinned,
    Following,
}

impl From<CliReaderMode> for ReaderMode {
    fn from(value: CliReaderMode) -> Self {
        match value {
            CliReaderMode::Pinned => Self::Pinned,
            CliReaderMode::Following => Self::Following,
        }
    }
}

#[derive(Debug, Parser)]
#[command(
    name = "terrane-fuse",
    about = "Read-only Linux FUSE 7.40 server over validated Terrane structural indexes"
)]
struct Cli {
    /// Path to the validated binary structural index file.
    #[arg(long, required_unless_present = "detach_mount")]
    index: Option<PathBuf>,

    /// Path to the terrane-cached Unix-domain IPC socket.
    #[arg(long, required_unless_present = "detach_mount")]
    cache_socket: Option<PathBuf>,

    /// Detach the top FUSE mount at this mountpoint (`umount2(MNT_DETACH)`) and exit.
    #[arg(
        long,
        conflicts_with_all = ["index", "cache_socket", "fuse_fd", "mountpoint"]
    )]
    detach_mount: Option<PathBuf>,

    /// Host-cache lease id pinning sealed files opened by this mount.
    ///
    /// When omitted, `terrane-fuse` automatically acquires a lease covering
    /// every file in `--index` from `terrane-cached` and releases it on exit.
    #[arg(long)]
    lease: Option<u64>,

    /// Lease TTL in seconds used when auto-acquiring a lease (omitted `--lease`).
    #[arg(long, default_value_t = 3600)]
    lease_ttl: u64,

    /// Maximum content keys pinned per host-cache lease before partitioning
    /// automatically across multiple leases.
    #[arg(long, default_value_t = DEFAULT_MAX_KEYS_PER_LEASE)]
    max_keys_per_lease: usize,

    /// Path to the advisory `flock` lock file serializing mount installations
    /// and `MOVE_MOUNT_BENEATH` replacements (defaults next to `--cache-socket`).
    #[arg(long)]
    mount_lock: Option<PathBuf>,

    /// Inherited /dev/fuse file descriptor number (mutually exclusive with --dev-fuse).
    #[arg(long)]
    fuse_fd: Option<i32>,

    /// Path to /dev/fuse to open directly when --fuse-fd is not supplied.
    #[arg(long, default_value = "/dev/fuse")]
    dev_fuse: PathBuf,

    /// Mountpoint directory to attach /dev/fuse onto when --fuse-fd is not supplied.
    #[arg(long)]
    mountpoint: Option<PathBuf>,

    /// Exposure reader mode (both modes use unlimited kernel timeouts).
    #[arg(long, value_enum, default_value_t = CliReaderMode::Pinned)]
    mode: CliReaderMode,

    /// Negotiate FUSE 7.40 passthrough with max_stack_depth = 1.
    #[arg(long, default_value_t = false)]
    passthrough: bool,

    /// Require kernel fs-verity protection on the structural index file before serving.
    #[arg(long, default_value_t = false)]
    require_verity: bool,

    /// Number of worker threads serving /dev/fuse requests.
    #[arg(long, default_value_t = 4)]
    workers: usize,

    /// Owner UID reported on FUSE inodes and mount options (e.g. sandbox slot uid_first).
    #[arg(long)]
    uid: Option<u32>,

    /// Owner GID reported on FUSE inodes and mount options (e.g. sandbox slot gid_first).
    #[arg(long)]
    gid: Option<u32>,

    /// Present owner-write permission bits (0644/0755) for writable overlayfs lower mounts.
    #[arg(long, default_value_t = false)]
    for_writable_lower: bool,
}

fn validate_inherited_fuse_fd(raw_fd: i32) -> Result<OwnedFd, String> {
    if raw_fd <= 2 {
        return Err(format!(
            "invalid --fuse-fd {raw_fd}: descriptor must be > 2 (not stdin/stdout/stderr)"
        ));
    }

    // SAFETY: `BorrowedFd::borrow_raw` is used only to inspect `raw_fd` with
    // `fstat` before taking ownership; if `raw_fd` is not open, `fstat` fails
    // with `EBADF` without closing or modifying anything.
    let borrowed = unsafe { BorrowedFd::borrow_raw(raw_fd) };
    let st = fstat(borrowed)
        .map_err(|err| format!("fstat(--fuse-fd {raw_fd}): {}", io::Error::from(err)))?;
    if FileType::from_raw_mode(st.st_mode) != FileType::CharacterDevice {
        return Err(format!(
            "invalid --fuse-fd {raw_fd}: expected open character device (/dev/fuse)"
        ));
    }

    // SAFETY: `raw_fd` was verified open and a character device via `fstat`,
    // and the operator transferred exclusive ownership via `--fuse-fd`.
    Ok(unsafe { OwnedFd::from_raw_fd(raw_fd) })
}

fn acquire_or_borrow_lease(
    cli: &Cli,
    index: &LoadedIndex,
    cache: &HostCacheClient,
) -> Result<LeaseGuard<HostCacheClient>, String> {
    match cli.lease {
        Some(id) => Ok(cache.borrow_lease(id)),
        None => {
            let keys = index.collect_lease_keys();
            cache
                .acquire_lease_partitioned(&keys, cli.lease_ttl, None, cli.max_keys_per_lease)
                .map_err(|err| format!("acquire host-cache lease: {err}"))
        }
    }
}

fn attach_auto_renewal(
    cli: &Cli,
    lease: LeaseGuard<HostCacheClient>,
) -> Result<LeaseGuard<HostCacheClient>, String> {
    if !lease.is_armed() {
        return Ok(lease);
    }
    let ttl = cli.lease_ttl.max(1);
    let interval = Duration::from_secs((ttl / 3).max(1));
    lease
        .with_auto_renewal(LeaseRenewerConfig::new(ttl, interval))
        .map_err(|err| format!("start background lease renewer: {err}"))
}

struct Generation {
    lease_id: u64,
    shutdown: ShutdownHandle,
    join: thread::JoinHandle<Result<(), FuseError>>,
}

fn detach_mount_retrying_eintr(mountpoint: &Path) -> Result<(), MountError> {
    let mut last_err = None;
    for _ in 0..3 {
        match detach_top_mount(mountpoint) {
            Ok(()) => return Ok(()),
            Err(MountError::Io { ref source, .. })
                if source.kind() == io::ErrorKind::Interrupted =>
            {
                continue;
            }
            Err(err) => {
                last_err = Some(err);
                break;
            }
        }
    }
    Err(last_err.unwrap_or_else(|| MountError::Io {
        op: "umount2(MNT_DETACH)",
        source: io::Error::from(io::ErrorKind::Interrupted),
    }))
}

fn start_mounted_generation(
    index: LoadedIndex,
    cache: &HostCacheClient,
    cli: &Cli,
    cache_socket: &Path,
    mode: ReaderMode,
    mountpoint: &Path,
    lock_path: &Path,
    beneath: bool,
) -> Result<Generation, String> {
    let lease = acquire_or_borrow_lease(cli, &index, cache)?;
    let lease_id = lease.primary_id();
    let owns_lease = lease.is_armed();

    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&cli.dev_fuse)
        .map_err(|err| format!("open {}: {err}", cli.dev_fuse.display()))?;
    let fuse_fd = OwnedFd::from(file);

    let config = ServerConfig {
        mode,
        lease_id,
        owns_lease,
        passthrough: cli.passthrough,
        workers: cli.workers.max(1),
        uid: cli.uid.unwrap_or(0),
        gid: cli.gid.unwrap_or(0),
        for_writable_lower: cli.for_writable_lower,
    };

    // SAFETY: `getuid` and `getgid` are thread-safe, infallible POSIX queries.
    let (default_uid, default_gid) = unsafe { (libc::getuid(), libc::getgid()) };
    let uid = cli.uid.unwrap_or(default_uid);
    let gid = cli.gid.unwrap_or(default_gid);

    let mut mount_lock = MountLock::acquire(lock_path)
        .map_err(|err| format!("acquire mount lock {}: {err}", lock_path.display()))?;
    let next_seq = mount_lock
        .read_seq()
        .map_err(|err| format!("read mount lock {}: {err}", lock_path.display()))?
        .saturating_add(1);

    let (shutdown, join) = match mount_fuse_detached(fuse_fd.as_fd(), 0o040_555, uid, gid) {
        Ok(detached) => {
            if beneath {
                // Seccomp is already active in following mode; start lease
                // renewal and spawn the replacement generation's worker threads
                // BEFORE `move_mount(MOVE_MOUNT_BENEATH)` so `FUSE_INIT` is
                // answered immediately once the mount becomes visible.
                let lease = Arc::new(attach_auto_renewal(cli, lease)?);
                let server = Arc::new(
                    FuseServer::with_lease(index, config, cache.clone(), lease)
                        .map_err(|err| format!("initialize FUSE server: {err}"))?,
                );
                let shutdown = server.shutdown_handle();

                let join = thread::Builder::new()
                    .name("terrane-fuse-gen".to_owned())
                    .spawn(move || server.serve(fuse_fd))
                    .map_err(|err| format!("spawn FUSE generation thread: {err}"))?;

                if let Err(err) = attach_detached_mount(detached.as_fd(), mountpoint, true) {
                    shutdown.request_shutdown();
                    drop(detached);
                    let _ = join.join();
                    return Err(format!(
                        "attach FUSE mount beneath {}: {err}",
                        mountpoint.display()
                    ));
                }

                if let Err(err) = detach_mount_retrying_eintr(mountpoint) {
                    // Detach the newly installed beneath-mount on rollback so it
                    // does not remain orphaned in the mount stack.
                    if let Err(rb_err) = detach_mount_fd(detached.as_fd()) {
                        tracing::error!(
                            mountpoint = %mountpoint.display(),
                            error = %rb_err,
                            "failed to detach beneath-mount during MOVE_MOUNT_BENEATH rollback"
                        );
                    }
                    shutdown.request_shutdown();
                    let _ = join.join();
                    return Err(format!(
                        "detach superseded mount at {} after MOVE_MOUNT_BENEATH: {err}",
                        mountpoint.display()
                    ));
                }

                if let Err(err) = mount_lock.write_seq(next_seq) {
                    tracing::warn!(error = %err, "failed to persist mount lock sequence");
                }
                drop(mount_lock);
                (shutdown, join)
            } else {
                // Initial mount: attach first, drop capabilities (in pinned mode)
                // and install seccomp BEFORE spawning the renewer and worker
                // threads so every background thread inherits the hardened sandbox.
                attach_detached_mount(detached.as_fd(), mountpoint, false).map_err(|err| {
                    format!("attach FUSE mount onto {}: {err}", mountpoint.display())
                })?;
                if let Err(err) = mount_lock.write_seq(next_seq) {
                    tracing::warn!(error = %err, "failed to persist mount lock sequence");
                }
                drop(mount_lock);

                if mode == ReaderMode::Pinned {
                    preserve_cache_socket_group_access(cache_socket)?;
                    drop_all_capabilities()?;
                }
                install_fuse_seccomp(mode == ReaderMode::Following)?;

                let lease = Arc::new(attach_auto_renewal(cli, lease)?);
                let server = Arc::new(
                    FuseServer::with_lease(index, config, cache.clone(), lease)
                        .map_err(|err| format!("initialize FUSE server: {err}"))?,
                );
                let shutdown = server.shutdown_handle();

                let join = thread::Builder::new()
                    .name("terrane-fuse-gen".to_owned())
                    .spawn(move || server.serve(fuse_fd))
                    .map_err(|err| format!("spawn FUSE generation thread: {err}"))?;
                (shutdown, join)
            }
        }
        Err(MountError::Io { source, .. })
            if !beneath
                && matches!(
                    source.raw_os_error(),
                    Some(libc::ENOSYS | libc::EINVAL | libc::EOPNOTSUPP)
                ) =>
        {
            mount_fuse_dev(fuse_fd.as_fd(), mountpoint, 0o040_555, uid, gid)
                .map_err(|err| format!("mount /dev/fuse onto {}: {err}", mountpoint.display()))?;
            if let Err(err) = mount_lock.write_seq(next_seq) {
                tracing::warn!(error = %err, "failed to persist mount lock sequence");
            }
            drop(mount_lock);

            if mode == ReaderMode::Pinned {
                preserve_cache_socket_group_access(cache_socket)?;
                drop_all_capabilities()?;
            }
            install_fuse_seccomp(mode == ReaderMode::Following)?;

            let lease = Arc::new(attach_auto_renewal(cli, lease)?);
            let server = Arc::new(
                FuseServer::with_lease(index, config, cache.clone(), lease)
                    .map_err(|err| format!("initialize FUSE server: {err}"))?,
            );
            let shutdown = server.shutdown_handle();

            let join = thread::Builder::new()
                .name("terrane-fuse-gen".to_owned())
                .spawn(move || server.serve(fuse_fd))
                .map_err(|err| format!("spawn FUSE generation thread: {err}"))?;
            (shutdown, join)
        }
        Err(err) => {
            return Err(format!(
                "create detached FUSE mount for {}: {err}",
                mountpoint.display()
            ));
        }
    };

    Ok(Generation {
        lease_id,
        shutdown,
        join,
    })
}

fn join_generation(generation: Generation) -> Result<(), String> {
    match generation.join.join() {
        Ok(Ok(())) => Ok(()),
        Ok(Err(err)) => Err(format!("FUSE serve loop failed: {err}")),
        Err(_) => Err("FUSE generation supervisor thread panicked".to_owned()),
    }
}

fn run_inherited_fd(
    cli: &Cli,
    cache_socket: &Path,
    raw_fd: i32,
    index: LoadedIndex,
    cache: HostCacheClient,
    mode: ReaderMode,
) -> Result<(), String> {
    let fuse_fd = validate_inherited_fuse_fd(raw_fd)?;
    let lease = acquire_or_borrow_lease(cli, &index, &cache)?;
    let config = ServerConfig {
        mode,
        lease_id: lease.primary_id(),
        owns_lease: lease.is_armed(),
        passthrough: cli.passthrough,
        workers: cli.workers.max(1),
        uid: cli.uid.unwrap_or(0),
        gid: cli.gid.unwrap_or(0),
        for_writable_lower: cli.for_writable_lower,
    };
    if mode == ReaderMode::Pinned {
        preserve_cache_socket_group_access(cache_socket)?;
        drop_all_capabilities()?;
    }
    install_fuse_seccomp(false)?;
    let lease = Arc::new(attach_auto_renewal(cli, lease)?);
    let server = Arc::new(
        FuseServer::with_lease(index, config, cache, lease)
            .map_err(|err| format!("initialize FUSE server: {err}"))?,
    );

    let shutdown = server.shutdown_handle();
    let done = Arc::new(AtomicBool::new(false));
    let done_flag = Arc::clone(&done);
    let signal_watcher = thread::spawn(move || {
        while !done_flag.load(Ordering::Acquire) {
            if SHUTDOWN.load(Ordering::Acquire) {
                let _ = sd_notify("STOPPING=1");
                shutdown.request_shutdown();
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }
    });

    let _ = sd_notify("READY=1");
    let serve_res = server
        .serve(fuse_fd)
        .map_err(|err| format!("FUSE serve loop failed: {err}"));
    let _ = sd_notify("STOPPING=1");
    done.store(true, Ordering::Release);
    let _ = signal_watcher.join();
    serve_res
}

fn run_mounted(
    cli: &Cli,
    index_path: &Path,
    cache_socket: &Path,
    mountpoint: &Path,
    initial_index: LoadedIndex,
    initial_stamp: IndexStamp,
    cache: HostCacheClient,
    mode: ReaderMode,
) -> Result<(), String> {
    let lock_path = resolve_mount_lock_path(cli, cache_socket, mountpoint);
    let mut active = start_mounted_generation(
        initial_index,
        &cache,
        cli,
        cache_socket,
        mode,
        mountpoint,
        &lock_path,
        false,
    )?;
    let _ = sd_notify("READY=1");

    let mut draining: Vec<Generation> = Vec::new();
    let mut last_stamp = initial_stamp;
    let mut last_failed_probe: Option<IndexStamp> = None;

    loop {
        // Reap any superseded generations whose open FDs drained and exited.
        let mut still_draining = Vec::with_capacity(draining.len());
        for generation in draining {
            if generation.join.is_finished() {
                if let Err(err) = join_generation(generation) {
                    tracing::warn!(error = %err, "draining FUSE generation exited with error");
                }
            } else {
                still_draining.push(generation);
            }
        }
        draining = still_draining;

        if SHUTDOWN.load(Ordering::Acquire) {
            let _ = sd_notify("STOPPING=1");
            let _ = detach_top_mount(mountpoint);
            break;
        }

        if active.join.is_finished() {
            let _ = sd_notify("STOPPING=1");
            let active_res = join_generation(active);
            // Best-effort cleanup if the active generation exited before an external unmount.
            let _ = detach_top_mount(mountpoint);
            for generation in draining {
                generation.shutdown.request_shutdown();
                let _ = join_generation(generation);
            }
            return active_res;
        }

        if mode == ReaderMode::Following {
            let sighup = RELOAD.swap(false, Ordering::AcqRel);
            let probed_stamp = stat_index_file(index_path);
            let changed = probed_stamp.is_some() && probed_stamp != Some(last_stamp);

            if sighup || changed {
                match LoadedIndex::load_file_with_stamp(index_path, cli.require_verity) {
                    Ok((next_index, loaded_stamp)) => {
                        match decide_following_reload(loaded_stamp, last_stamp) {
                            ReloadDecision::SkipUnchanged => {
                                last_failed_probe = None;
                            }
                            ReloadDecision::SwapGeneration => {
                                match start_mounted_generation(
                                    next_index,
                                    &cache,
                                    cli,
                                    cache_socket,
                                    mode,
                                    mountpoint,
                                    &lock_path,
                                    true,
                                ) {
                                    Ok(next_gen) => {
                                        let new_lease_id = next_gen.lease_id;
                                        let old_gen = std::mem::replace(&mut active, next_gen);
                                        draining.push(old_gen);
                                        last_stamp = loaded_stamp;
                                        last_failed_probe = None;
                                        tracing::info!(
                                            index = %index_path.display(),
                                            lease_id = new_lease_id,
                                            draining_generations = draining.len(),
                                            "replaced following FUSE mount via MOVE_MOUNT_BENEATH"
                                        );
                                    }
                                    Err(msg) => {
                                        if sighup || last_failed_probe != Some(loaded_stamp) {
                                            eprintln!(
                                                "terrane-fuse: following reload failed: {msg}"
                                            );
                                            tracing::warn!(
                                                error = %msg,
                                                "following mount replacement failed"
                                            );
                                            last_failed_probe = Some(loaded_stamp);
                                        }
                                    }
                                }
                            }
                        }
                    }
                    Err(err) => {
                        // Never advance `last_stamp` on transient load errors so
                        // recovery succeeds automatically without another SIGHUP.
                        if sighup || last_failed_probe != probed_stamp {
                            eprintln!(
                                "terrane-fuse: failed to load updated index {}: {err}",
                                index_path.display()
                            );
                            tracing::warn!(
                                error = %err,
                                index = %index_path.display(),
                                "failed to load updated structural index"
                            );
                            last_failed_probe = probed_stamp;
                        }
                    }
                }
            }
        }

        thread::sleep(Duration::from_millis(50));
    }

    // Wake and join the active generation and every draining generation so all
    // worker threads exit and every owned `LeaseGuard` releases cleanly.
    active.shutdown.request_shutdown();
    let res = join_generation(active);
    for generation in draining {
        generation.shutdown.request_shutdown();
        let _ = join_generation(generation);
    }
    res
}

fn run(cli: Cli) -> Result<(), String> {
    if let Some(mountpoint) = cli.detach_mount.as_deref() {
        return detach_mount_retrying_eintr(mountpoint)
            .map_err(|err| format!("detach mountpoint {}: {err}", mountpoint.display()));
    }

    let index_path = cli
        .index
        .as_deref()
        .ok_or_else(|| "--index is required unless --detach-mount is set".to_owned())?;
    let cache_socket = cli
        .cache_socket
        .as_deref()
        .ok_or_else(|| "--cache-socket is required unless --detach-mount is set".to_owned())?;

    install_signal_handlers()?;

    let (index, initial_stamp) = LoadedIndex::load_file_with_stamp(index_path, cli.require_verity)
        .map_err(|err| format!("load structural index {}: {err}", index_path.display()))?;

    let cache = HostCacheClient::new(cache_socket.to_path_buf());
    let mode: ReaderMode = cli.mode.into();

    if let Some(raw_fd) = cli.fuse_fd {
        run_inherited_fd(&cli, cache_socket, raw_fd, index, cache, mode)
    } else if let Some(mountpoint) = cli.mountpoint.as_ref() {
        run_mounted(
            &cli,
            index_path,
            cache_socket,
            mountpoint,
            index,
            initial_stamp,
            cache,
            mode,
        )
    } else {
        Err("either --fuse-fd or --mountpoint must be supplied when opening --dev-fuse".to_owned())
    }
}

fn main() -> ExitCode {
    init_tracing(tracing::Level::INFO);
    let cli = Cli::parse();
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("terrane-fuse: {msg}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use std::os::fd::AsRawFd as _;

    use super::*;

    #[test]
    fn validate_inherited_fuse_fd_rejects_stdio_negative_and_regular_files()
    -> Result<(), Box<dyn std::error::Error>> {
        for bad in [-1, 0, 1, 2] {
            assert!(validate_inherited_fuse_fd(bad).is_err());
        }

        let tmp = tempfile::tempdir()?;
        let regular_path = tmp.path().join("not-a-chardev");
        std::fs::write(&regular_path, b"hello")?;
        let file = std::fs::File::open(&regular_path)?;
        let err = validate_inherited_fuse_fd(file.as_raw_fd());
        assert!(err.is_err());
        // `file` must remain valid and owned by us (not closed by validation failure).
        drop(file);
        Ok(())
    }

    #[test]
    fn following_reload_deduplicates_identical_stamps_even_on_sighup()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let p1 = tmp.path().join("v1.index");
        std::fs::write(&p1, b"v1")?;
        let Some(stamp_v1) = stat_index_file(&p1) else {
            panic!("failed to stat temp index file");
        };
        let mut stamp_v2 = stamp_v1;
        stamp_v2.ino = stamp_v1.ino.wrapping_add(1);
        let mut stamp_v3 = stamp_v1;
        stamp_v3.ino = stamp_v1.ino.wrapping_add(2);

        // Initial active generation has stamp_v1.
        let mut last_stamp = stamp_v1;
        let mut swaps = 0usize;

        // 1. 50ms poll observes atomic replacement to stamp_v2 -> swaps once.
        assert_eq!(
            decide_following_reload(stamp_v2, last_stamp),
            ReloadDecision::SwapGeneration
        );
        last_stamp = stamp_v2;
        swaps += 1;

        // 2. SIGHUP arrives right after the 50ms poll for the same stamp_v2 ->
        //    must be deduplicated with no redundant MOVE_MOUNT_BENEATH swap.
        assert_eq!(
            decide_following_reload(stamp_v2, last_stamp),
            ReloadDecision::SkipUnchanged
        );
        assert_eq!(swaps, 1);

        // 3. Subsequent atomic replacement to stamp_v3 triggers a swap.
        assert_eq!(
            decide_following_reload(stamp_v3, last_stamp),
            ReloadDecision::SwapGeneration
        );
        Ok(())
    }
}
