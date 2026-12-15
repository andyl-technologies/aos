//! Pure-Rust Linux Landlock LSM ruleset construction and pre-exec confinement.
//!
//! This module confines spawned QEMU and helper children using direct Linux
//! `landlock_create_ruleset`, `landlock_add_rule`, and `landlock_restrict_self`
//! syscalls with zero external crate dependencies.
//!
//! Architecture:
//! - Kernel ABI availability is probed once via [`OnceLock`]. Kernels without
//!   Landlock (`ENOSYS`, `EOPNOTSUPP`) or environments disallowing ruleset
//!   creation (`EPERM`, `EACCES`) skip confinement cleanly.
//! - Rulesets are built completely in the parent process before `fork()`, so
//!   `pre_exec` performs only two async-signal-safe syscalls:
//!   `landlock_restrict_self(ruleset_fd, 0)` and `close(ruleset_fd)`.
//! - Filesystem handling is capped at Landlock ABI v3 (`FS_ACCESS_V1 | REFER |
//!   TRUNCATE`), deliberately avoiding ABI v5 `IOCTL_DEV` restrictions on
//!   `/dev/null` and character devices.
//! - On ABI >= 4, `handled_access_net` enables `BIND_TCP | CONNECT_TCP` with
//!   zero network rules, blocking all TCP bind/connect from QEMU while
//!   continuing to permit `AF_UNIX` QMP, console, and plugin sockets.

use std::ffi::{OsStr, c_void};
use std::io;
use std::os::fd::{AsRawFd, BorrowedFd, OwnedFd, RawFd};
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::OnceLock;

use rustix::fs::{FileType, Mode, OFlags, fstat, open};

use super::{QemuSpawnError, close_child_source_fd, last_io_error, owned_fd_from_raw};

const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1 << 0;
const LANDLOCK_RULE_PATH_BENEATH: u32 = 1;

const LANDLOCK_ACCESS_FS_EXECUTE: u64 = 1 << 0;
const LANDLOCK_ACCESS_FS_WRITE_FILE: u64 = 1 << 1;
const LANDLOCK_ACCESS_FS_READ_FILE: u64 = 1 << 2;
const LANDLOCK_ACCESS_FS_READ_DIR: u64 = 1 << 3;
const LANDLOCK_ACCESS_FS_REMOVE_DIR: u64 = 1 << 4;
const LANDLOCK_ACCESS_FS_REMOVE_FILE: u64 = 1 << 5;
const LANDLOCK_ACCESS_FS_MAKE_CHAR: u64 = 1 << 6;
const LANDLOCK_ACCESS_FS_MAKE_DIR: u64 = 1 << 7;
const LANDLOCK_ACCESS_FS_MAKE_REG: u64 = 1 << 8;
const LANDLOCK_ACCESS_FS_MAKE_SOCK: u64 = 1 << 9;
const LANDLOCK_ACCESS_FS_MAKE_FIFO: u64 = 1 << 10;
const LANDLOCK_ACCESS_FS_MAKE_BLOCK: u64 = 1 << 11;
const LANDLOCK_ACCESS_FS_MAKE_SYM: u64 = 1 << 12;
const LANDLOCK_ACCESS_FS_REFER: u64 = 1 << 13;
const LANDLOCK_ACCESS_FS_TRUNCATE: u64 = 1 << 14;

const LANDLOCK_ACCESS_NET_BIND_TCP: u64 = 1 << 0;
const LANDLOCK_ACCESS_NET_CONNECT_TCP: u64 = 1 << 1;

const FS_ACCESS_V1: u64 = LANDLOCK_ACCESS_FS_EXECUTE
    | LANDLOCK_ACCESS_FS_WRITE_FILE
    | LANDLOCK_ACCESS_FS_READ_FILE
    | LANDLOCK_ACCESS_FS_READ_DIR
    | LANDLOCK_ACCESS_FS_REMOVE_DIR
    | LANDLOCK_ACCESS_FS_REMOVE_FILE
    | LANDLOCK_ACCESS_FS_MAKE_CHAR
    | LANDLOCK_ACCESS_FS_MAKE_DIR
    | LANDLOCK_ACCESS_FS_MAKE_REG
    | LANDLOCK_ACCESS_FS_MAKE_SOCK
    | LANDLOCK_ACCESS_FS_MAKE_FIFO
    | LANDLOCK_ACCESS_FS_MAKE_BLOCK
    | LANDLOCK_ACCESS_FS_MAKE_SYM;

const FS_ACCESS_V2: u64 = FS_ACCESS_V1 | LANDLOCK_ACCESS_FS_REFER;
const FS_ACCESS_V3: u64 = FS_ACCESS_V2 | LANDLOCK_ACCESS_FS_TRUNCATE;

/// Access flags valid for non-directory inodes (regular files and char devices).
const FS_FILE_MASK: u64 = LANDLOCK_ACCESS_FS_EXECUTE
    | LANDLOCK_ACCESS_FS_WRITE_FILE
    | LANDLOCK_ACCESS_FS_READ_FILE
    | LANDLOCK_ACCESS_FS_TRUNCATE;

const FS_READ_ONLY: u64 = LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR;
const FS_READ_EXEC: u64 =
    LANDLOCK_ACCESS_FS_EXECUTE | LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR;
const FS_RUN_SCOPE_RW: u64 = LANDLOCK_ACCESS_FS_READ_FILE
    | LANDLOCK_ACCESS_FS_READ_DIR
    | LANDLOCK_ACCESS_FS_WRITE_FILE
    | LANDLOCK_ACCESS_FS_REMOVE_DIR
    | LANDLOCK_ACCESS_FS_REMOVE_FILE
    | LANDLOCK_ACCESS_FS_MAKE_DIR
    | LANDLOCK_ACCESS_FS_MAKE_REG
    | LANDLOCK_ACCESS_FS_MAKE_SOCK
    | LANDLOCK_ACCESS_FS_MAKE_FIFO
    | LANDLOCK_ACCESS_FS_MAKE_SYM
    | LANDLOCK_ACCESS_FS_REFER
    | LANDLOCK_ACCESS_FS_TRUNCATE;

const NET_ACCESS_V4: u64 = LANDLOCK_ACCESS_NET_BIND_TCP | LANDLOCK_ACCESS_NET_CONNECT_TCP;

#[repr(C)]
struct LandlockRulesetAttr {
    handled_access_fs: u64,
    handled_access_net: u64,
}

/// Kernel UAPI `struct landlock_path_beneath_attr` (`__attribute__((packed))`).
#[repr(C, packed)]
struct LandlockPathBeneathAttr {
    allowed_access: u64,
    parent_fd: i32,
}

const _: () = assert!(std::mem::size_of::<LandlockPathBeneathAttr>() == 12);

/// Cached kernel Landlock ABI probe result.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum LandlockAvailability {
    /// Landlock is enabled and reports the highest supported ABI version.
    Available { abi_version: u32 },
    /// Landlock is disabled, unsupported, or denied in this environment.
    Unavailable,
}

static LANDLOCK_ABI: OnceLock<LandlockAvailability> = OnceLock::new();

/// Probes the running Linux kernel for Landlock LSM availability (cached).
pub(super) fn probe_landlock_abi() -> LandlockAvailability {
    *LANDLOCK_ABI.get_or_init(probe_landlock_abi_uncached)
}

fn probe_landlock_abi_uncached() -> LandlockAvailability {
    let version = unsafe {
        // SAFETY: passing a null attr pointer, zero size, and
        // `LANDLOCK_CREATE_RULESET_VERSION` queries the supported ABI version
        // without creating a descriptor or dereferencing pointers.
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            ptr::null::<c_void>(),
            0_usize,
            LANDLOCK_CREATE_RULESET_VERSION,
        )
    };
    if version >= 1 {
        let abi_version = u32::try_from(version).unwrap_or(u32::MAX);
        return LandlockAvailability::Available { abi_version };
    }
    let errno = io::Error::last_os_error().raw_os_error();
    match errno {
        Some(libc::ENOSYS | libc::EOPNOTSUPP | libc::EPERM | libc::EACCES) => {
            LandlockAvailability::Unavailable
        }
        _ => LandlockAvailability::Unavailable,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ArtifactAccess {
    ReadOnly,
    ReadExec,
}

/// Builds a Landlock ruleset descriptor in the parent before `fork()`.
///
/// Returns `Ok(None)` when the kernel does not support Landlock.
///
/// # Errors
///
/// Returns [`QemuSpawnError::Io`] when Landlock is available but creating the
/// ruleset or adding a mandatory rule fails.
pub(super) fn build_child_ruleset<A, S>(
    executable: &Path,
    args: A,
    writable_scope: BorrowedFd<'_>,
) -> Result<Option<OwnedFd>, QemuSpawnError>
where
    A: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let LandlockAvailability::Available { abi_version } = probe_landlock_abi() else {
        return Ok(None);
    };

    let handled_access_fs = handled_fs_mask_for_abi(abi_version);
    let handled_access_net = if abi_version >= 4 { NET_ACCESS_V4 } else { 0 };
    let ruleset = create_ruleset(abi_version, handled_access_fs, handled_access_net)?;

    // Writable run scope (attempt root or generation directory) pinned by fd.
    add_path_beneath_rule_fd(
        &ruleset,
        writable_scope.as_raw_fd(),
        FS_RUN_SCOPE_RW & handled_access_fs,
    )?;

    // Immutable Nix store closure for QEMU, plugins, dynamic loader, and libs.
    add_optional_path_rule(
        &ruleset,
        Path::new("/nix/store"),
        FS_READ_EXEC,
        handled_access_fs,
    )?;

    // `/proc` (not `/proc/self`, whose magic symlink target changes post-fork).
    add_optional_path_rule(
        &ruleset,
        Path::new("/proc"),
        FS_READ_ONLY,
        handled_access_fs,
    )?;

    // CPU topology inspection used by QEMU TCG initialization.
    add_optional_path_rule(
        &ruleset,
        Path::new("/sys/devices/system/cpu"),
        FS_READ_ONLY,
        handled_access_fs,
    )?;

    // Minimal device and loader cache files.
    add_optional_path_rule(
        &ruleset,
        Path::new("/dev/null"),
        LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_WRITE_FILE,
        handled_access_fs,
    )?;
    add_optional_path_rule(
        &ruleset,
        Path::new("/dev/urandom"),
        LANDLOCK_ACCESS_FS_READ_FILE,
        handled_access_fs,
    )?;
    add_optional_path_rule(
        &ruleset,
        Path::new("/etc/ld.so.cache"),
        LANDLOCK_ACCESS_FS_READ_FILE,
        handled_access_fs,
    )?;

    // Declared non-`/nix/store` executable and guest artifacts by exact inode.
    for (path, access) in collect_non_store_artifacts(executable, args) {
        let mask = match access {
            ArtifactAccess::ReadOnly => FS_READ_ONLY & FS_FILE_MASK,
            ArtifactAccess::ReadExec => FS_READ_EXEC & FS_FILE_MASK,
        };
        add_optional_path_rule(&ruleset, &path, mask, handled_access_fs)?;
    }

    Ok(Some(ruleset))
}

/// Applies `landlock_restrict_self(ruleset_fd, 0)` and closes `ruleset_fd` in `pre_exec`.
///
/// Async-signal-safe: invokes only raw `landlock_restrict_self` and `close`.
pub(super) fn restrict_self_in_pre_exec(ruleset_fd: RawFd) -> io::Result<()> {
    let restricted = unsafe {
        // SAFETY: `ruleset_fd` is a valid Landlock ruleset descriptor created
        // by the parent before fork; flags is 0 as required by the kernel ABI.
        libc::syscall(libc::SYS_landlock_restrict_self, ruleset_fd, 0_u32)
    };
    let restrict_error = (restricted != 0).then(io::Error::last_os_error);
    let close_result = close_child_source_fd(ruleset_fd);
    if let Some(error) = restrict_error {
        return Err(error);
    }
    close_result
}

const fn handled_fs_mask_for_abi(abi_version: u32) -> u64 {
    match abi_version {
        0..=1 => FS_ACCESS_V1,
        2 => FS_ACCESS_V2,
        _ => FS_ACCESS_V3,
    }
}

fn create_ruleset(
    abi_version: u32,
    handled_access_fs: u64,
    handled_access_net: u64,
) -> Result<OwnedFd, QemuSpawnError> {
    let attr = LandlockRulesetAttr {
        handled_access_fs,
        handled_access_net,
    };
    let attr_size = if abi_version >= 4 {
        std::mem::size_of::<LandlockRulesetAttr>()
    } else {
        std::mem::size_of::<u64>()
    };
    let raw_fd = unsafe {
        // SAFETY: `attr` is initialized and `attr_size` matches the exact
        // prefix understood by `abi_version` (8 bytes for v1..v3, 16 for v4+).
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            ptr::addr_of!(attr).cast::<c_void>(),
            attr_size,
            0_u32,
        )
    };
    if raw_fd < 0 {
        return Err(last_io_error("create Landlock ruleset"));
    }
    let Ok(fd) = RawFd::try_from(raw_fd) else {
        return Err(QemuSpawnError::Io {
            operation: "create Landlock ruleset",
            source: io::Error::new(io::ErrorKind::InvalidData, "invalid Landlock ruleset fd"),
        });
    };
    // Immediately mark `FD_CLOEXEC` so the ruleset descriptor can never leak
    // across `exec` in either the parent or a child.
    let cloexec_status = unsafe {
        // SAFETY: `fd` is a newly created live descriptor owned by this function.
        libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC)
    };
    let ruleset = owned_fd_from_raw(fd);
    if cloexec_status != 0 {
        return Err(last_io_error("set FD_CLOEXEC on Landlock ruleset"));
    }
    Ok(ruleset)
}

fn add_path_beneath_rule_fd(
    ruleset: &OwnedFd,
    parent_fd: RawFd,
    allowed_access: u64,
) -> Result<(), QemuSpawnError> {
    if allowed_access == 0 {
        return Ok(());
    }
    let attr = LandlockPathBeneathAttr {
        allowed_access,
        parent_fd,
    };
    let status = unsafe {
        // SAFETY: `ruleset` and `parent_fd` are live descriptors, and `attr`
        // is a packed 12-byte `landlock_path_beneath_attr`.
        libc::syscall(
            libc::SYS_landlock_add_rule,
            ruleset.as_raw_fd(),
            LANDLOCK_RULE_PATH_BENEATH,
            ptr::addr_of!(attr).cast::<c_void>(),
            0_u32,
        )
    };
    if status != 0 {
        return Err(last_io_error("add Landlock path-beneath rule"));
    }
    Ok(())
}

fn add_optional_path_rule(
    ruleset: &OwnedFd,
    path: &Path,
    requested_access: u64,
    handled_access_fs: u64,
) -> Result<(), QemuSpawnError> {
    let target = match open(path, OFlags::PATH | OFlags::CLOEXEC, Mode::empty()) {
        Ok(fd) => fd,
        Err(rustix::io::Errno::NOENT | rustix::io::Errno::NOTDIR) => return Ok(()),
        Err(source) => {
            return Err(QemuSpawnError::Io {
                operation: "open Landlock allowlist target",
                source: source.into(),
            });
        }
    };
    let metadata = fstat(&target).map_err(|source| QemuSpawnError::Io {
        operation: "inspect Landlock allowlist target",
        source: source.into(),
    })?;
    let mut allowed = requested_access & handled_access_fs;
    if FileType::from_raw_mode(metadata.st_mode) != FileType::Directory {
        allowed &= FS_FILE_MASK;
    }
    add_path_beneath_rule_fd(ruleset, target.as_raw_fd(), allowed)
}

fn collect_non_store_artifacts<A, S>(executable: &Path, args: A) -> Vec<(PathBuf, ArtifactAccess)>
where
    A: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let mut artifacts = Vec::new();
    push_non_store_artifact(&mut artifacts, executable, ArtifactAccess::ReadExec);

    let mut iter = args.into_iter();
    while let Some(arg) = iter.next() {
        let Some(flag) = arg.as_ref().to_str() else {
            continue;
        };
        match flag {
            "-kernel" | "-initrd" | "-bios" | "-b" => {
                if let Some(value) = iter.next() {
                    push_non_store_artifact(
                        &mut artifacts,
                        Path::new(value.as_ref()),
                        ArtifactAccess::ReadOnly,
                    );
                }
            }
            "-plugin" => {
                if let Some(value) = iter.next()
                    && let Some(text) = value.as_ref().to_str()
                {
                    let plugin_path = text.split(',').next().unwrap_or(text);
                    push_non_store_artifact(
                        &mut artifacts,
                        Path::new(plugin_path),
                        ArtifactAccess::ReadExec,
                    );
                }
            }
            "-drive" | "-blockdev" => {
                if let Some(value) = iter.next()
                    && let Some(text) = value.as_ref().to_str()
                {
                    for field in text.split(',') {
                        let candidate = field
                            .strip_prefix("file=")
                            .or_else(|| field.strip_prefix("filename="))
                            .or_else(|| field.strip_prefix("file.filename="));
                        if let Some(path) = candidate
                            && !path.starts_with("/dev/fdset/")
                        {
                            push_non_store_artifact(
                                &mut artifacts,
                                Path::new(path),
                                ArtifactAccess::ReadOnly,
                            );
                        }
                    }
                }
            }
            _ => {}
        }
    }

    artifacts
}

fn push_non_store_artifact(
    artifacts: &mut Vec<(PathBuf, ArtifactAccess)>,
    path: &Path,
    access: ArtifactAccess,
) {
    if !path.is_absolute() || path.starts_with("/nix/store") {
        return;
    }
    if let Some((_, existing)) = artifacts.iter_mut().find(|(p, _)| p == path) {
        if access == ArtifactAccess::ReadExec {
            *existing = ArtifactAccess::ReadExec;
        }
        return;
    }
    artifacts.push((path.to_path_buf(), access));
}

#[cfg(test)]
mod tests {
    use std::env;
    use std::error::Error;
    use std::fs;
    use std::net::TcpListener;
    use std::os::fd::AsFd;
    use std::os::unix::net::UnixListener;
    use std::os::unix::process::CommandExt as _;
    use std::process::{Command, Stdio};

    use super::*;

    const LANDLOCK_CHILD_PROBE_ENV: &str = "CRUCIBLE_LANDLOCK_CHILD_PROBE";
    const LANDLOCK_RUN_DIR_ENV: &str = "CRUCIBLE_LANDLOCK_RUN_DIR";
    const LANDLOCK_SECRET_FILE_ENV: &str = "CRUCIBLE_LANDLOCK_SECRET_FILE";
    const LANDLOCK_ABI_ENV: &str = "CRUCIBLE_LANDLOCK_ABI";

    #[test]
    fn landlock_probe_never_panics_and_attr_is_packed_12_bytes() {
        assert_eq!(std::mem::size_of::<LandlockPathBeneathAttr>(), 12);
        let _availability = probe_landlock_abi();
    }

    #[test]
    fn landlock_confines_spawned_child_filesystem_and_tcp() -> Result<(), Box<dyn Error>> {
        if env::var_os(LANDLOCK_CHILD_PROBE_ENV).is_some() {
            return run_confined_child_assertions();
        }

        let LandlockAvailability::Available { abi_version } = probe_landlock_abi() else {
            // Host kernel does not expose Landlock; probe gracefully skips.
            return Ok(());
        };

        let outer = tempfile::tempdir()?;
        let run_dir = outer.path().join("run");
        fs::create_dir(&run_dir)?;
        let secret_file = outer.path().join("secret.txt");
        fs::write(&secret_file, b"classified-host-secret")?;

        let run_dir_fd = open(
            &run_dir,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
        )?;
        let current_exe = env::current_exe()?;
        let ruleset = build_child_ruleset(&current_exe, Vec::<String>::new(), run_dir_fd.as_fd())?
            .ok_or("Landlock reported Available but build_child_ruleset returned None")?;
        let ruleset_fd = ruleset.as_raw_fd();

        let mut command = Command::new(&current_exe);
        command
            .arg("--exact")
            .arg("spawn::landlock::tests::landlock_confines_spawned_child_filesystem_and_tcp")
            .arg("--nocapture")
            .env(LANDLOCK_CHILD_PROBE_ENV, "1")
            .env(LANDLOCK_RUN_DIR_ENV, &run_dir)
            .env(LANDLOCK_SECRET_FILE_ENV, &secret_file)
            .env(LANDLOCK_ABI_ENV, abi_version.to_string())
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        // SAFETY: closure invokes only async-signal-safe `prctl`,
        // `landlock_restrict_self`, and `close` on scalar/fd values.
        unsafe {
            command.pre_exec(move || {
                if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                    return Err(io::Error::last_os_error());
                }
                restrict_self_in_pre_exec(ruleset_fd)
            });
        }

        let output = command.output()?;
        drop(ruleset);

        assert!(
            output.status.success(),
            "Landlock child probe failed: status={:?}\nstdout={}\nstderr={}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
        assert_eq!(fs::read(&secret_file)?, b"classified-host-secret");
        assert_eq!(fs::read(run_dir.join("allowed.txt"))?, b"inside-run-dir");
        Ok(())
    }

    fn run_confined_child_assertions() -> Result<(), Box<dyn Error>> {
        let run_dir = PathBuf::from(env::var_os(LANDLOCK_RUN_DIR_ENV).ok_or("missing run dir")?);
        let secret_file =
            PathBuf::from(env::var_os(LANDLOCK_SECRET_FILE_ENV).ok_or("missing secret file")?);
        let abi_version: u32 = env::var(LANDLOCK_ABI_ENV)?.parse()?;

        // 1. Allowed: read and write inside `run_dir`.
        let allowed_path = run_dir.join("allowed.txt");
        fs::write(&allowed_path, b"inside-run-dir")?;
        assert_eq!(fs::read(&allowed_path)?, b"inside-run-dir");

        // 2. Allowed: inspect `/proc/self/fd`.
        let proc_fds: Vec<_> = fs::read_dir("/proc/self/fd")?.collect();
        assert!(!proc_fds.is_empty());

        // 3. Denied (EACCES): reading a secret file outside `run_dir`.
        let read_err =
            fs::read(&secret_file).expect_err("Landlock must block reading files outside run_dir");
        assert_eq!(read_err.raw_os_error(), Some(libc::EACCES));

        // 4. Denied (EACCES): writing a secret file outside `run_dir`.
        let write_err = fs::write(&secret_file, b"tampered")
            .expect_err("Landlock must block writing files outside run_dir");
        assert_eq!(write_err.raw_os_error(), Some(libc::EACCES));

        // 5. Allowed: binding an AF_UNIX socket inside `run_dir`.
        let unix_socket = run_dir.join("qmp.sock");
        let _listener = UnixListener::bind(&unix_socket)?;

        // 6. On ABI >= 4, TCP bind must fail with EACCES.
        if abi_version >= 4 {
            let tcp_err = TcpListener::bind("127.0.0.1:0")
                .expect_err("Landlock ABI >= 4 must block TCP bind");
            assert_eq!(tcp_err.raw_os_error(), Some(libc::EACCES));
        }

        Ok(())
    }
}
