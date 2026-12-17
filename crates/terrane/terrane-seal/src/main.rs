//! Command-line entrypoint for the `terrane-seal` daemon.
//!
//! Opens the domain cache directories with mandatory kernel fs-verity
//! enforcement, runs startup recovery, pre-connects the systemd `NOTIFY_SOCKET`
//! handle, binds the Unix-domain socket, installs the default-deny
//! `terrane_seal_profile` seccomp allowlist, notifies systemd `READY=1`, and
//! serves `terrane-cached` requests until `SIGTERM`/`SIGINT`.

#![deny(unsafe_op_in_unsafe_fn)]
#![deny(missing_docs)]
#![deny(rustdoc::broken_intra_doc_links)]

use std::fs;
use std::io;
use std::os::unix::fs::{FileTypeExt as _, PermissionsExt as _};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};

use aos_linux_seccomp::terrane_seal_profile;
use clap::Parser;
use terrane_config::daemon_rt::{SdNotifier, init_tracing};
use terrane_seal::{Sealer, serve_listener_until};

static SHUTDOWN: AtomicBool = AtomicBool::new(false);

const SOCKET_MODE: u32 = 0o660;

extern "C" fn handle_shutdown_signal(_sig: libc::c_int) {
    SHUTDOWN.store(true, Ordering::SeqCst);
}

fn install_signal_handlers() -> Result<(), String> {
    // SAFETY: `sigaction` with a zeroed `sigset_t` and async-signal-safe
    // `handle_shutdown_signal` (single atomic store) without `SA_RESTART` so
    // blocking `poll(2)` / `accept4(2)` wake promptly with `EINTR`.
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = handle_shutdown_signal as *const () as usize;
        sa.sa_flags = 0;
        if libc::sigemptyset(&mut sa.sa_mask) != 0 {
            return Err(format!(
                "sigemptyset failed: {}",
                io::Error::last_os_error()
            ));
        }
        for (name, sig) in [("SIGINT", libc::SIGINT), ("SIGTERM", libc::SIGTERM)] {
            if libc::sigaction(sig, &sa, std::ptr::null_mut()) != 0 {
                return Err(format!(
                    "sigaction({name}) failed: {}",
                    io::Error::last_os_error()
                ));
            }
        }
    }
    Ok(())
}

fn remove_stale_socket_if_socket(path: &Path) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if !meta.file_type().is_socket() {
                return Err(format!(
                    "refusing to remove non-socket path {}",
                    path.display()
                ));
            }
            fs::remove_file(path)
                .map_err(|err| format!("remove stale socket {}: {err}", path.display()))
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(format!("lstat socket path {}: {err}", path.display())),
    }
}

#[derive(Debug, Parser)]
#[command(
    name = "terrane-seal",
    about = "Unprivileged network-less fs-verity file sealer daemon for Terrane host caches"
)]
struct Cli {
    /// Domain host-cache root directory (contains staging/, sealed/, pending/).
    #[arg(long)]
    root: PathBuf,

    /// Unix-domain socket path to listen on for terrane-cached connections.
    #[arg(long)]
    socket: PathBuf,

    /// Required peer UID of terrane-cached verified via SO_PEERCRED.
    #[arg(long)]
    cache_uid: u32,

    /// Re-hash every sealed file on startup instead of fast O(N) metadata verification.
    #[arg(long, default_value_t = false)]
    verify_full: bool,
}

fn run(cli: Cli) -> Result<(), String> {
    install_signal_handlers()?;

    // Pre-connect `NOTIFY_SOCKET` before installing `terrane_seal_profile`
    // because the seccomp allowlist intentionally forbids `socket(2)` and
    // `connect(2)` after startup while allowing `write(2)` on pre-opened FDs.
    let notifier =
        SdNotifier::from_env().map_err(|err| format!("connect systemd NOTIFY_SOCKET: {err}"))?;

    let sealer = Sealer::open(&cli.root).map_err(|err| format!("open sealer root: {err}"))?;
    let report = sealer
        .recover_on_startup(cli.verify_full)
        .map_err(|err| format!("startup recovery failed: {err}"))?;
    tracing::info!(
        surviving = report.entries.len(),
        removed = report.removed.len(),
        verify_full = cli.verify_full,
        "terrane-seal startup recovery complete"
    );

    remove_stale_socket_if_socket(&cli.socket)?;
    let listener = UnixListener::bind(&cli.socket)
        .map_err(|err| format!("bind Unix socket {}: {err}", cli.socket.display()))?;
    fs::set_permissions(&cli.socket, fs::Permissions::from_mode(SOCKET_MODE))
        .map_err(|err| format!("chmod Unix socket {} to 0o660: {err}", cli.socket.display()))?;

    // Install default-deny seccomp allowlist BEFORE accepting any IPC traffic.
    let filter = terrane_seal_profile()
        .compile()
        .map_err(|err| format!("compile terrane-seal seccomp profile: {err}"))?;
    filter
        .install()
        .map_err(|err| format!("install terrane-seal seccomp profile: {err}"))?;

    if let Err(err) = notifier.notify("READY=1") {
        tracing::warn!(error = %err, "failed to emit systemd READY=1 notification");
    }
    tracing::info!(
        socket = %cli.socket.display(),
        cache_uid = cli.cache_uid,
        "terrane-seal listening"
    );

    let res = serve_listener_until(&listener, Some(cli.cache_uid), &sealer, &SHUTDOWN)
        .map_err(|err| format!("sealer accept loop failed: {err}"));

    if let Err(err) = notifier.notify("STOPPING=1") {
        tracing::warn!(error = %err, "failed to emit systemd STOPPING=1 notification");
    }
    if let Err(err) = remove_stale_socket_if_socket(&cli.socket) {
        tracing::warn!(socket = %cli.socket.display(), error = %err, "failed to remove socket on shutdown");
    }
    tracing::info!("terrane-seal shutdown complete");
    res
}

fn main() -> ExitCode {
    init_tracing(tracing::Level::INFO);
    let cli = Cli::parse();
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("terrane-seal: {msg}");
            ExitCode::FAILURE
        }
    }
}
