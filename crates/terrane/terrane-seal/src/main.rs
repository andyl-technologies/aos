//! Command-line entrypoint for the `terrane-seal` daemon.
//!
//! Opens the domain cache directories with mandatory kernel fs-verity
//! enforcement, runs startup recovery, binds the Unix-domain socket, installs
//! the default-deny `terrane_seal_profile` seccomp allowlist, and serves
//! `terrane-cached` requests synchronously.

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
use terrane_seal::{Sealer, serve_listener_until};

static SHUTDOWN: AtomicBool = AtomicBool::new(false);

const SIGINT: i32 = 2;
const SIGTERM: i32 = 15;
const SOCKET_MODE: u32 = 0o660;

unsafe extern "C" {
    fn signal(sig: i32, handler: extern "C" fn(i32)) -> usize;
    fn siginterrupt(sig: i32, flag: i32) -> i32;
}

extern "C" fn handle_shutdown_signal(_sig: i32) {
    SHUTDOWN.store(true, Ordering::SeqCst);
}

fn install_signal_handlers() {
    // SAFETY: `handle_shutdown_signal` is strictly async-signal-safe (performs
    // a single atomic store). `siginterrupt(..., 1)` clears `SA_RESTART` so
    // blocking `accept(2)` wakes with `EINTR` on SIGINT/SIGTERM.
    unsafe {
        let _ = signal(SIGINT, handle_shutdown_signal);
        let _ = siginterrupt(SIGINT, 1);
        let _ = signal(SIGTERM, handle_shutdown_signal);
        let _ = siginterrupt(SIGTERM, 1);
    }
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
    install_signal_handlers();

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

    tracing::info!(
        socket = %cli.socket.display(),
        cache_uid = cli.cache_uid,
        "terrane-seal listening"
    );

    let res = serve_listener_until(&listener, Some(cli.cache_uid), &sealer, &SHUTDOWN)
        .map_err(|err| format!("sealer accept loop failed: {err}"));

    if let Err(err) = remove_stale_socket_if_socket(&cli.socket) {
        tracing::warn!(socket = %cli.socket.display(), error = %err, "failed to remove socket on shutdown");
    }
    tracing::info!("terrane-seal shutdown complete");
    res
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("terrane-seal: {msg}");
            ExitCode::FAILURE
        }
    }
}
