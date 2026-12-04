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
use std::os::fd::{AsFd, FromRawFd, OwnedFd};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use clap::{Parser, ValueEnum};
use terrane_fuse::server::{FuseServer, LoadedIndex, ServerConfig, UnixCacheClient};
use terrane_mount::linux::{detach_top_mount, mount_fuse_dev};
use terrane_mount::surface::ReaderMode;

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
    #[arg(long)]
    lease: u64,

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
}

fn open_and_mount_fuse_fd(cli: &Cli) -> Result<(OwnedFd, Option<PathBuf>), String> {
    if let Some(raw_fd) = cli.fuse_fd {
        if raw_fd < 0 {
            return Err(format!("invalid negative --fuse-fd {raw_fd}"));
        }
        // SAFETY: The operator explicitly passed an inherited open `/dev/fuse`
        // file descriptor via `--fuse-fd` for exclusive ownership by this server.
        Ok((unsafe { OwnedFd::from_raw_fd(raw_fd) }, None))
    } else {
        let Some(mountpoint) = cli.mountpoint.as_ref() else {
            return Err(
                "either --fuse-fd or --mountpoint must be supplied when opening --dev-fuse"
                    .to_owned(),
            );
        };
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&cli.dev_fuse)
            .map_err(|err| format!("open {}: {err}", cli.dev_fuse.display()))?;
        let fuse_fd = OwnedFd::from(file);

        // SAFETY: `getuid` and `getgid` are thread-safe, infallible POSIX queries.
        let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
        mount_fuse_dev(fuse_fd.as_fd(), mountpoint, 0o040_555, uid, gid)
            .map_err(|err| format!("mount /dev/fuse onto {}: {err}", mountpoint.display()))?;
        Ok((fuse_fd, Some(mountpoint.clone())))
    }
}

fn run(cli: Cli) -> Result<(), String> {
    let index = LoadedIndex::load_file(&cli.index, cli.require_verity)
        .map_err(|err| format!("load structural index {}: {err}", cli.index.display()))?;
    let (fuse_fd, mounted_at) = open_and_mount_fuse_fd(&cli)?;

    let cache = UnixCacheClient::new(cli.cache_socket);
    let config = ServerConfig {
        mode: cli.mode.into(),
        lease_id: cli.lease,
        passthrough: cli.passthrough,
        workers: cli.workers.max(1),
    };

    let server = Arc::new(FuseServer::new(index, config, cache));
    let serve_res = server
        .serve(fuse_fd)
        .map_err(|err| format!("FUSE serve loop failed: {err}"));

    if let Some(mountpoint) = mounted_at {
        // Best-effort cleanup if the server exited before an external unmount.
        let _ = detach_top_mount(&mountpoint);
    }

    serve_res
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
