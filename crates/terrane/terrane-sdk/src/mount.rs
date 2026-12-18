//! Read-only FUSE mount supervision (`spawn_fuse_detached`), `/proc/self/mountinfo`
//! detection with proper octal unescaping, and advisory per-mountpoint [`MountLock`].
//!
//! Consolidates host FUSE lifecycle management without exposing internal
//! `terrane-mount` or Linux syscall types.

use std::fs;
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use terrane_mount::MountError;
use terrane_mount::linux::{MountLock as InnerMountLock, detach_top_mount, spawn_in_new_session};

use crate::error::{Error, ErrorKind, Result};

/// Default startup readiness deadline when waiting for `terrane-fuse` to appear
/// in `/proc/self/mountinfo` (`3` seconds).
pub const DEFAULT_MOUNT_READINESS_TIMEOUT: Duration = Duration::from_secs(3);

/// Default polling interval while waiting for `/proc/self/mountinfo` readiness.
pub const DEFAULT_MOUNT_POLL_INTERVAL: Duration = Duration::from_millis(20);

/// Operational lifecycle mode of a spawned `terrane-fuse` process.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "snake_case"))]
#[non_exhaustive]
pub enum ReaderMode {
    /// Serves one immutable structural index pinned at startup.
    #[default]
    Pinned,
    /// Watches for `SIGHUP` reloads and swaps indexes atomically via `MOVE_MOUNT_BENEATH`.
    Following,
}

impl ReaderMode {
    /// Returns the CLI flag value expected by `terrane-fuse --mode`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pinned => "pinned",
            Self::Following => "following",
        }
    }
}

/// Parameters for launching a detached `terrane-fuse` mount daemon via
/// [`spawn_fuse_detached`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct FuseMountSpec {
    /// Optional explicit path to the `terrane-fuse` executable (defaults to a
    /// sibling `terrane-fuse` binary next to the current executable, falling
    /// back to `"terrane-fuse"` in `PATH`).
    pub fuse_binary: Option<PathBuf>,
    /// Path to the validated `.trnindex` structural index file.
    pub index_path: PathBuf,
    /// Target directory mountpoint.
    pub mountpoint: PathBuf,
    /// Path to the domain-scoped `terrane-cached` Unix-domain socket.
    pub cache_socket: PathBuf,
    /// Mount lifecycle mode (`Pinned` or `Following`).
    pub mode: ReaderMode,
    /// Enable Linux FUSE 7.40 `FOPEN_PASSTHROUGH` backing descriptors (default `true`).
    pub passthrough: bool,
    /// Require kernel fs-verity on the structural index and sealed files (default `false`).
    pub require_verity: bool,
    /// Optional owner UID reported for mounted entries (`--uid`).
    pub uid: Option<u32>,
    /// Optional owner GID reported for mounted entries (`--gid`).
    pub gid: Option<u32>,
    /// Optional pre-acquired `terrane-cached` lease ID handed off via `--lease`.
    pub lease_id: Option<u64>,
    /// Optional FUSE worker thread count passed via `--workers`.
    pub workers: Option<usize>,
    /// Maximum duration to wait for `/proc/self/mountinfo` readiness before
    /// killing the child and rolling back.
    pub readiness_timeout: Duration,
    /// Interval between `/proc/self/mountinfo` readiness polls.
    pub poll_interval: Duration,
}

impl FuseMountSpec {
    /// Constructs a [`FuseMountSpec`] with safe defaults (`ReaderMode::Pinned`,
    /// passthrough enabled, 3-second readiness timeout).
    #[must_use]
    pub fn new(
        index_path: impl Into<PathBuf>,
        mountpoint: impl Into<PathBuf>,
        cache_socket: impl Into<PathBuf>,
    ) -> Self {
        Self {
            fuse_binary: None,
            index_path: index_path.into(),
            mountpoint: mountpoint.into(),
            cache_socket: cache_socket.into(),
            mode: ReaderMode::Pinned,
            passthrough: true,
            require_verity: false,
            uid: None,
            gid: None,
            lease_id: None,
            workers: None,
            readiness_timeout: DEFAULT_MOUNT_READINESS_TIMEOUT,
            poll_interval: DEFAULT_MOUNT_POLL_INTERVAL,
        }
    }

    /// Overrides the `terrane-fuse` executable path.
    #[must_use]
    pub fn with_fuse_binary(mut self, path: impl Into<PathBuf>) -> Self {
        self.fuse_binary = Some(path.into());
        self
    }

    /// Sets the [`ReaderMode`] (`Pinned` or `Following`).
    #[must_use]
    pub const fn with_mode(mut self, mode: ReaderMode) -> Self {
        self.mode = mode;
        self
    }

    /// Enables or disables `FOPEN_PASSTHROUGH`.
    #[must_use]
    pub const fn with_passthrough(mut self, enabled: bool) -> Self {
        self.passthrough = enabled;
        self
    }

    /// Enables or disables kernel fs-verity enforcement (`--require-verity`).
    #[must_use]
    pub const fn with_require_verity(mut self, enabled: bool) -> Self {
        self.require_verity = enabled;
        self
    }

    /// Sets the UID/GID owner mapping passed to `terrane-fuse`.
    #[must_use]
    pub const fn with_owner(mut self, uid: u32, gid: u32) -> Self {
        self.uid = Some(uid);
        self.gid = Some(gid);
        self
    }

    /// Hands off a pre-acquired host-cache lease ID to `terrane-fuse --lease`.
    #[must_use]
    pub const fn with_lease_id(mut self, lease_id: u64) -> Self {
        self.lease_id = Some(lease_id);
        self
    }

    /// Configures the FUSE worker thread count passed to `terrane-fuse --workers`.
    #[must_use]
    pub const fn with_workers(mut self, workers: usize) -> Self {
        self.workers = Some(workers);
        self
    }

    /// Overrides the readiness timeout and polling interval.
    #[must_use]
    pub const fn with_readiness(mut self, timeout: Duration, poll_interval: Duration) -> Self {
        self.readiness_timeout = timeout;
        self.poll_interval = poll_interval;
        self
    }
}

/// Handle describing a running detached `terrane-fuse` mount daemon.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SpawnedFuseMount {
    /// OS process ID of the running `terrane-fuse` daemon.
    pub pid: u32,
    /// `/proc/<pid>/stat` field 22 (`starttime`) captured immediately after mount
    /// readiness for PID-reuse-safe signaling (`pidfd_open` + `starttime`).
    pub proc_starttime: Option<u64>,
    /// Canonical mounted target directory path.
    pub mountpoint: PathBuf,
}

impl SpawnedFuseMount {
    /// Returns the OS process ID of the spawned `terrane-fuse` daemon.
    #[must_use]
    pub const fn pid(&self) -> u32 {
        self.pid
    }

    /// Returns `/proc/<pid>/stat` field 22 (`starttime`), if captured.
    #[must_use]
    pub const fn proc_starttime(&self) -> Option<u64> {
        self.proc_starttime
    }

    /// Returns the canonical target mountpoint path.
    #[must_use]
    pub fn mountpoint(&self) -> &Path {
        &self.mountpoint
    }

    /// Lazily detaches the FUSE mountpoint via `umount2(MNT_DETACH)`.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::Io`] if detaching the mount fails.
    pub fn detach(&self) -> Result<()> {
        detach_top_mount(&self.mountpoint).map_err(map_mount_error)
    }
}

/// Spawns `terrane-fuse` detached into its own Unix session (`setsid`), waits
/// for [`is_mountpoint`] readiness via `/proc/self/mountinfo` (with proper octal
/// unescaping), and rolls back (kills/reaps child and detaches any partial
/// mount) on premature exit or timeout.
///
/// Once ready, a lightweight background reaper thread waits on the child so
/// long-lived supervising daemons never accumulate zombie processes.
///
/// # Errors
///
/// Returns [`ErrorKind::Io`] if mountpoint creation or process spawn fails,
/// [`ErrorKind::Unavailable`] if `terrane-fuse` exits before mounting, or
/// [`ErrorKind::Timeout`] if the mountpoint does not appear before
/// `spec.readiness_timeout`.
pub fn spawn_fuse_detached(spec: &FuseMountSpec) -> Result<SpawnedFuseMount> {
    fs::create_dir_all(&spec.mountpoint).map_err(|err| {
        Error::from_io(
            "spawn_fuse_detached",
            Some(spec.mountpoint.display().to_string()),
            err,
        )
    })?;
    let canonical_target =
        fs::canonicalize(&spec.mountpoint).unwrap_or_else(|_| spec.mountpoint.clone());

    let fuse_bin = spec
        .fuse_binary
        .clone()
        .unwrap_or_else(|| find_sibling_or_path_binary("terrane-fuse"));

    let mut cmd = Command::new(&fuse_bin);
    cmd.arg("--index")
        .arg(&spec.index_path)
        .arg("--mountpoint")
        .arg(&canonical_target)
        .arg("--cache-socket")
        .arg(&spec.cache_socket)
        .arg("--mode")
        .arg(spec.mode.as_str())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    if spec.passthrough {
        cmd.arg("--passthrough");
    }
    if spec.require_verity {
        cmd.arg("--require-verity");
    }
    if let Some(uid) = spec.uid {
        cmd.arg("--uid").arg(uid.to_string());
    }
    if let Some(gid) = spec.gid {
        cmd.arg("--gid").arg(gid.to_string());
    }
    if let Some(lease_id) = spec.lease_id {
        cmd.arg("--lease").arg(lease_id.to_string());
    }
    if let Some(workers) = spec.workers {
        cmd.arg("--workers").arg(workers.to_string());
    }

    let mut child = spawn_in_new_session(&mut cmd).map_err(|err| {
        Error::from_io(
            "spawn_fuse_detached",
            Some(fuse_bin.display().to_string()),
            err,
        )
    })?;

    let deadline = monotonic_now() + spec.readiness_timeout;
    let poll = spec.poll_interval.max(Duration::from_millis(5));

    while monotonic_now() < deadline {
        if is_mountpoint(&canonical_target) {
            let pid = child.id();
            let proc_starttime = read_proc_starttime(pid);
            let _ = thread::Builder::new()
                .name(format!("terrane-fuse-reap-{pid}"))
                .spawn(move || {
                    let _ = child.wait();
                });
            return Ok(SpawnedFuseMount {
                pid,
                proc_starttime,
                mountpoint: canonical_target,
            });
        }

        match child.try_wait() {
            Ok(Some(status)) => {
                if is_mountpoint(&canonical_target) {
                    let _ = detach_top_mount(&canonical_target);
                }
                return Err(Error::new(
                    ErrorKind::Unavailable,
                    format!(
                        "terrane-fuse exited prematurely with status {status} before mounting {}",
                        canonical_target.display()
                    ),
                )
                .with_operation("spawn_fuse_detached")
                .with_subject(canonical_target.display().to_string()));
            }
            Ok(None) => {}
            Err(err) => {
                let _ = child.kill();
                let _ = child.wait();
                if is_mountpoint(&canonical_target) {
                    let _ = detach_top_mount(&canonical_target);
                }
                return Err(Error::from_io(
                    "spawn_fuse_detached",
                    Some(canonical_target.display().to_string()),
                    err,
                ));
            }
        }

        thread::sleep(poll);
    }

    // Timeout rollback: terminate and reap the child, and detach any late mount.
    let _ = child.kill();
    let _ = child.wait();
    if is_mountpoint(&canonical_target) {
        let _ = detach_top_mount(&canonical_target);
    }

    Err(Error::new(
        ErrorKind::Timeout,
        format!(
            "timed out waiting for terrane-fuse to mount {}",
            canonical_target.display()
        ),
    )
    .with_operation("spawn_fuse_detached")
    .with_subject(canonical_target.display().to_string()))
}

// Host-side FUSE readiness polling runs outside Crucible deterministic simulation
// paths and needs wall-clock monotonic deadlines.
#[allow(clippy::disallowed_methods)]
fn monotonic_now() -> Instant {
    Instant::now()
}

/// Returns `true` if `target` currently appears as a mount point in Linux
/// `/proc/self/mountinfo` (field 5, with proper kernel octal unescaping).
#[must_use]
pub fn is_mountpoint(target: &Path) -> bool {
    fs::read_to_string("/proc/self/mountinfo")
        .ok()
        .is_some_and(|info| is_mounted_in_mountinfo(&info, target))
}

/// Checks whether `target` matches any mount point (field 5) in raw Linux
/// `/proc/self/mountinfo` content, unescaping kernel `\OOO` octal sequences.
pub(crate) fn is_mounted_in_mountinfo(mountinfo: &str, target: &Path) -> bool {
    let target_bytes = target.as_os_str().as_bytes();
    let trimmed = if target_bytes.len() > 1 {
        let mut end = target_bytes.len();
        while end > 1 && target_bytes[end - 1] == b'/' {
            end -= 1;
        }
        &target_bytes[..end]
    } else {
        target_bytes
    };

    for line in mountinfo.lines() {
        // `/proc/self/mountinfo` field 5 (0-indexed 4) is the mount point.
        if let Some(mount_point) = line.split(' ').nth(4)
            && unescape_mountinfo_field(mount_point).as_slice() == trimmed
        {
            return true;
        }
    }
    false
}

fn unescape_mountinfo_field(field: &str) -> Vec<u8> {
    let bytes = field.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\'
            && i + 3 < bytes.len()
            && (b'0'..=b'3').contains(&bytes[i + 1])
            && (b'0'..=b'7').contains(&bytes[i + 2])
            && (b'0'..=b'7').contains(&bytes[i + 3])
        {
            let val =
                ((bytes[i + 1] - b'0') << 6) | ((bytes[i + 2] - b'0') << 3) | (bytes[i + 3] - b'0');
            out.push(val);
            i += 4;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    out
}

fn find_sibling_or_path_binary(name: &str) -> PathBuf {
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let sibling = dir.join(name);
        if sibling.is_file() {
            return sibling;
        }
    }
    PathBuf::from(name)
}

fn read_proc_starttime(pid: u32) -> Option<u64> {
    let raw = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    parse_proc_stat_starttime(&raw)
}

fn parse_proc_stat_starttime(raw: &str) -> Option<u64> {
    // Field 2 (`comm`) is enclosed in `(...)` and may itself contain spaces or
    // parentheses; find the last `)` and take field 22 (index 19 after `) `).
    let close = raw.rfind(')')?;
    let after = raw.get(close + 1..)?;
    after.split_whitespace().nth(19)?.parse::<u64>().ok()
}

/// Exclusive per-mountpoint advisory `flock` guard serializing atomic mount
/// replacements and persisting a monotonic mount generation sequence number.
///
/// The lock is released automatically on [`Drop`].
#[derive(Debug)]
pub struct MountLock {
    inner: InnerMountLock,
}

impl MountLock {
    /// Opens or creates `lock_path` with `O_NOFOLLOW` and acquires an exclusive
    /// `flock(LOCK_EX)` (retrying `EINTR`).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::Io`] if opening or locking `lock_path` fails.
    pub fn acquire(lock_path: &Path) -> Result<Self> {
        let inner = InnerMountLock::acquire(lock_path).map_err(map_mount_error)?;
        Ok(Self { inner })
    }

    /// Reads the monotonic mount replacement sequence number stored in this
    /// lock file (`0` when newly created or empty).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::Io`] or [`ErrorKind::IntegrityViolation`] if the
    /// lock file cannot be read or contains malformed sequence data.
    pub fn read_seq(&mut self) -> Result<u64> {
        self.inner.read_seq().map_err(map_mount_error)
    }

    /// Persists a new monotonic mount sequence number via fixed-width overwrite
    /// and `fdatasync`.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::Io`] if seeking, writing, or syncing fails.
    pub fn write_seq(&mut self, seq: u64) -> Result<()> {
        self.inner.write_seq(seq).map_err(map_mount_error)
    }
}

fn map_mount_error(err: MountError) -> Error {
    let kind = match &err {
        MountError::InvalidParameter { .. }
        | MountError::UnexpectedOverlayXattr { .. }
        | MountError::UnsupportedNodes { .. } => ErrorKind::InvalidInput,
        MountError::Io { .. } | MountError::XattrUnreadable { .. } => ErrorKind::Io,
        _ => ErrorKind::Unavailable,
    };
    Error::new(kind, err.to_string())
        .with_operation("mount")
        .with_source(err)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mountinfo_parser_handles_octal_escapes_and_trailing_slashes() {
        let sample = "\
36 35 98:0 / /mnt/my\\040dir/sub\\011tab rw,relatime shared:1 - fuse.terrane none rw\n\
37 35 98:1 / /run/terrane/mount rw,nosuid,nodev - fuse.terrane none ro\n";

        assert!(is_mounted_in_mountinfo(
            sample,
            Path::new("/mnt/my dir/sub\ttab")
        ));
        assert!(is_mounted_in_mountinfo(
            sample,
            Path::new("/run/terrane/mount/")
        ));
        assert!(!is_mounted_in_mountinfo(
            sample,
            Path::new("/run/terrane/other")
        ));
    }

    #[test]
    fn proc_stat_starttime_handles_spaces_and_parens_in_comm() {
        let fake_stat = "1234 (terrane (fuse) worker) S 1 1234 1234 0 -1 4194304 10 0 0 0 1 2 0 0 20 0 4 0 987654321 100 50";
        assert_eq!(parse_proc_stat_starttime(fake_stat), Some(987_654_321));
    }

    #[test]
    fn mount_lock_persists_monotonic_sequence() {
        let tmp = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let lock_path = tmp.path().join("mount.lock");

        let mut lock = MountLock::acquire(&lock_path).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(lock.read_seq().unwrap_or_else(|e| panic!("{e}")), 0);
        lock.write_seq(42).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(lock.read_seq().unwrap_or_else(|e| panic!("{e}")), 42);
    }

    #[test]
    fn spawn_fuse_detached_reports_premature_exit_cleanly() {
        let tmp = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let mp = tmp.path().join("mp");
        let spec = FuseMountSpec::new(tmp.path().join("idx"), &mp, tmp.path().join("cache.sock"))
            .with_fuse_binary("/bin/false")
            .with_readiness(Duration::from_millis(500), Duration::from_millis(10));

        // `/bin/false` may not exist in minimal Nix sandboxes; either Io or Unavailable is valid.
        let res = spawn_fuse_detached(&spec);
        assert!(res.is_err());
    }
}
