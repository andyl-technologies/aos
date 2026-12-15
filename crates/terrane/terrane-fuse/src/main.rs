//! Command-line entrypoint for the `terrane-fuse` read-only FUSE 7.40 server.
//!
//! Privilege-isolated by construction: holds no network stack, authorization
//! tokens, or object store writers. Serves metadata from a validated structural
//! index and obtains verity-sealed file descriptors exclusively through
//! `terrane-host-ipc` from `terrane-cached`.

#![deny(unsafe_op_in_unsafe_fn)]
#![deny(missing_docs)]
#![deny(rustdoc::broken_intra_doc_links)]

use std::fs::OpenOptions;
use std::io;
use std::os::fd::{AsFd, BorrowedFd, FromRawFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

use clap::{Parser, ValueEnum};
use rustix::fs::{FileType, fstat};
use terrane_fuse::FuseError;
use terrane_fuse::server::{
    FuseServer, IndexStamp, LeaseGuard, LoadedIndex, ServerConfig, ShutdownHandle, UnixCacheClient,
};
use terrane_mount::MountError;
use terrane_mount::linux::{
    attach_detached_mount, detach_top_mount, mount_fuse_detached, mount_fuse_dev,
};
use terrane_mount::surface::ReaderMode;

static SHUTDOWN: AtomicBool = AtomicBool::new(false);
static RELOAD: AtomicBool = AtomicBool::new(false);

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
) {
    // SAFETY: `libc::sigaction` is a plain C struct safe to zero-initialize;
    // `sigemptyset` initializes `sa_mask`; `handler` is strictly
    // async-signal-safe (a single atomic store).
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        libc::sigemptyset(&mut sa.sa_mask);
        sa.sa_sigaction = handler as *const () as usize;
        sa.sa_flags = flags;
        let _ = libc::sigaction(sig, &sa, std::ptr::null_mut());
    }
}

fn install_signal_handlers() {
    install_signal_handler(libc::SIGINT, handle_shutdown_signal, 0);
    install_signal_handler(libc::SIGTERM, handle_shutdown_signal, 0);
    install_signal_handler(libc::SIGHUP, handle_reload_signal, libc::SA_RESTART);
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
    #[arg(long)]
    index: PathBuf,

    /// Path to the terrane-cached Unix-domain IPC socket.
    #[arg(long)]
    cache_socket: PathBuf,

    /// Host-cache lease id pinning sealed files opened by this mount.
    ///
    /// When omitted, `terrane-fuse` automatically acquires a lease covering
    /// every file in `--index` from `terrane-cached` and releases it on exit.
    #[arg(long)]
    lease: Option<u64>,

    /// Lease TTL in seconds used when auto-acquiring a lease (omitted `--lease`).
    #[arg(long, default_value_t = 3600)]
    lease_ttl: u64,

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
    cache: &Arc<UnixCacheClient>,
) -> Result<Arc<LeaseGuard<UnixCacheClient>>, String> {
    match cli.lease {
        Some(id) => Ok(Arc::new(LeaseGuard::borrowed(Arc::clone(cache), id))),
        None => {
            let keys = index.collect_lease_keys();
            let id = cache
                .acquire_lease(&keys, cli.lease_ttl)
                .map_err(|err| format!("acquire host-cache lease: {err}"))?;
            Ok(Arc::new(LeaseGuard::owned(Arc::clone(cache), id)))
        }
    }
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
    cache: &Arc<UnixCacheClient>,
    cli: &Cli,
    mode: ReaderMode,
    mountpoint: &Path,
    beneath: bool,
) -> Result<Generation, String> {
    let lease = acquire_or_borrow_lease(cli, &index, cache)?;
    let lease_id = lease.lease_id();

    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&cli.dev_fuse)
        .map_err(|err| format!("open {}: {err}", cli.dev_fuse.display()))?;
    let fuse_fd = OwnedFd::from(file);

    let config = ServerConfig {
        mode,
        lease_id,
        owns_lease: lease.owns_lease(),
        passthrough: cli.passthrough,
        workers: cli.workers.max(1),
        uid: cli.uid.unwrap_or(0),
        gid: cli.gid.unwrap_or(0),
        for_writable_lower: cli.for_writable_lower,
    };
    let server = Arc::new(
        FuseServer::with_lease(index, config, Arc::clone(cache), lease)
            .map_err(|err| format!("initialize FUSE server: {err}"))?,
    );
    let shutdown = server.shutdown_handle();

    // SAFETY: `getuid` and `getgid` are thread-safe, infallible POSIX queries.
    let (default_uid, default_gid) = unsafe { (libc::getuid(), libc::getgid()) };
    let uid = cli.uid.unwrap_or(default_uid);
    let gid = cli.gid.unwrap_or(default_gid);

    match mount_fuse_detached(fuse_fd.as_fd(), 0o040_555, uid, gid) {
        Ok(detached) => {
            // Spawn the generation's worker threads BEFORE `move_mount` so
            // `FUSE_INIT` is answered immediately once the mount is attached.
            let join = thread::Builder::new()
                .name("terrane-fuse-gen".to_owned())
                .spawn(move || server.serve(fuse_fd))
                .map_err(|err| format!("spawn FUSE generation thread: {err}"))?;

            if let Err(err) = attach_detached_mount(detached.as_fd(), mountpoint, beneath) {
                shutdown.request_shutdown();
                drop(detached);
                let _ = join.join();
                return Err(format!(
                    "attach FUSE mount onto {} (beneath={beneath}): {err}",
                    mountpoint.display()
                ));
            }

            if beneath && let Err(err) = detach_mount_retrying_eintr(mountpoint) {
                shutdown.request_shutdown();
                let _ = join.join();
                return Err(format!(
                    "detach superseded mount at {} after MOVE_MOUNT_BENEATH: {err}",
                    mountpoint.display()
                ));
            }

            Ok(Generation {
                lease_id,
                shutdown,
                join,
            })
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
            let join = thread::Builder::new()
                .name("terrane-fuse-gen".to_owned())
                .spawn(move || server.serve(fuse_fd))
                .map_err(|err| format!("spawn FUSE generation thread: {err}"))?;
            Ok(Generation {
                lease_id,
                shutdown,
                join,
            })
        }
        Err(err) => Err(format!(
            "create detached FUSE mount for {}: {err}",
            mountpoint.display()
        )),
    }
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
    raw_fd: i32,
    index: LoadedIndex,
    cache: Arc<UnixCacheClient>,
    mode: ReaderMode,
) -> Result<(), String> {
    let fuse_fd = validate_inherited_fuse_fd(raw_fd)?;
    let lease = acquire_or_borrow_lease(cli, &index, &cache)?;
    let config = ServerConfig {
        mode,
        lease_id: lease.lease_id(),
        owns_lease: lease.owns_lease(),
        passthrough: cli.passthrough,
        workers: cli.workers.max(1),
        uid: cli.uid.unwrap_or(0),
        gid: cli.gid.unwrap_or(0),
        for_writable_lower: cli.for_writable_lower,
    };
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
                shutdown.request_shutdown();
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }
    });

    let serve_res = server
        .serve(fuse_fd)
        .map_err(|err| format!("FUSE serve loop failed: {err}"));
    done.store(true, Ordering::Release);
    let _ = signal_watcher.join();
    serve_res
}

fn run_mounted(
    cli: &Cli,
    mountpoint: &Path,
    initial_index: LoadedIndex,
    initial_stamp: IndexStamp,
    cache: Arc<UnixCacheClient>,
    mode: ReaderMode,
) -> Result<(), String> {
    let mut active = start_mounted_generation(initial_index, &cache, cli, mode, mountpoint, false)?;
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
            let _ = detach_top_mount(mountpoint);
            break;
        }

        if active.join.is_finished() {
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
            let probed_stamp = stat_index_file(&cli.index);
            let changed = probed_stamp.is_some() && probed_stamp != Some(last_stamp);

            if sighup || changed {
                match LoadedIndex::load_file_with_stamp(&cli.index, cli.require_verity) {
                    Ok((next_index, loaded_stamp)) => {
                        match decide_following_reload(loaded_stamp, last_stamp) {
                            ReloadDecision::SkipUnchanged => {
                                last_failed_probe = None;
                            }
                            ReloadDecision::SwapGeneration => {
                                match start_mounted_generation(
                                    next_index, &cache, cli, mode, mountpoint, true,
                                ) {
                                    Ok(next_gen) => {
                                        let new_lease_id = next_gen.lease_id;
                                        let old_gen = std::mem::replace(&mut active, next_gen);
                                        draining.push(old_gen);
                                        last_stamp = loaded_stamp;
                                        last_failed_probe = None;
                                        tracing::info!(
                                            index = %cli.index.display(),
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
                                cli.index.display()
                            );
                            tracing::warn!(
                                error = %err,
                                index = %cli.index.display(),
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
    install_signal_handlers();

    let (index, initial_stamp) = LoadedIndex::load_file_with_stamp(&cli.index, cli.require_verity)
        .map_err(|err| format!("load structural index {}: {err}", cli.index.display()))?;

    let cache = Arc::new(UnixCacheClient::new(cli.cache_socket.clone()));
    let mode: ReaderMode = cli.mode.into();

    if let Some(raw_fd) = cli.fuse_fd {
        run_inherited_fd(&cli, raw_fd, index, cache, mode)
    } else if let Some(mountpoint) = cli.mountpoint.as_ref() {
        run_mounted(&cli, mountpoint, index, initial_stamp, cache, mode)
    } else {
        Err("either --fuse-fd or --mountpoint must be supplied when opening --dev-fuse".to_owned())
    }
}

fn main() -> ExitCode {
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
    fn following_reload_deduplicates_identical_stamps_even_on_sighup() {
        let stamp_v1 = IndexStamp {
            dev: 1,
            ino: 100,
            len: 4096,
            mtime_secs: 1_700_000_000,
            mtime_nsec: 123,
            ctime_secs: 1_700_000_000,
            ctime_nsec: 123,
        };
        let stamp_v2 = IndexStamp {
            ino: 101,
            ..stamp_v1
        };
        let stamp_v3 = IndexStamp {
            ino: 102,
            ..stamp_v1
        };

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
    }
}
