//! Root pre-start helper for domain cache project-quota binding and directory
//! layout initialization (`Terrane.Host.System.QuotaSetup`).

use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::{Path, PathBuf};

use aos_linux_project_quota::{LinuxProjectQuotaBinding, LinuxProjectQuotaLimits};
use rustix::fs::{CWD, Gid, Mode, OFlags, Uid, fchmod, fchown, fstat, fsync, mkdirat, openat};
use rustix::io::Errno;
use terrane_host_model::seal::{Dir, SEALED_DIR_MODE, STAGING_DIR_MODE};
use terrane_host_model::system::DEFAULT_BLOCK_SIZE;

use crate::error::CacheDaemonError;

/// POSIX UID/GID ownership applied by root pre-start setup so `terrane-seal`
/// and `terrane-cached` maintain strict directory write separation while
/// allowing `terrane-cached` read-only access to `sealed/` via group
/// `terrane-cache`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CacheDirOwnership {
    /// User ID of the `terrane-seal` daemon (owns `staging/`, `sealed/`, `pending/`).
    pub seal_uid: u32,
    /// User ID of the `terrane-cached` daemon (owns `chunks/`, `quarantine/`, `state/`).
    pub cache_uid: u32,
    /// Shared group ID (`terrane-cache`) applied to setgid `staging/` (`0o2700`)
    /// and `sealed/` (`0o2750`) so files created in `staging/` already carry
    /// group `terrane-cache` before `linkat` into `sealed/<aa>/<hex>`.
    pub cache_gid: u32,
}

/// Configuration for [`setup_domain_cache_root`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainCacheSetupConfig {
    /// Root directory of this disclosure domain's host cache.
    pub root: PathBuf,
    /// Nonzero ext4 project ID dedicated to this domain.
    pub project_id: u32,
    /// Configured cache capacity ceiling in bytes.
    pub size_bytes: u64,
    /// Hard inode limit (`dqb_ihardlimit`) for this domain.
    pub max_inodes: u64,
    /// Filesystem block size in bytes (typically [`DEFAULT_BLOCK_SIZE`], 4096).
    pub block_size: u64,
    /// Optional UID/GID ownership applied to subdirectories (required in root
    /// production setup; omit in unprivileged tests).
    pub ownership: Option<CacheDirOwnership>,
}

impl DomainCacheSetupConfig {
    /// Computes the block-aligned byte ceiling enforced by the cache ledger and
    /// passed to `Q_SETQUOTA` (`(size_bytes / block_size) * block_size`).
    #[must_use]
    pub const fn aligned_cache_limit(&self) -> u64 {
        let block = if self.block_size == 0 {
            DEFAULT_BLOCK_SIZE
        } else {
            self.block_size
        };
        (self.size_bytes / block).saturating_mul(block)
    }
}

/// Creates the full host cache directory hierarchy under `root`:
///
/// - `chunks/00`..`chunks/ff` (mode `0o700`)
/// - `sealed/` and `sealed/00`..`sealed/ff` (mode `0o2750`, setgid)
/// - `staging/` (mode `0o2700`, setgid so staged files inherit group
///   `terrane-cache` before `linkat` into `sealed/<aa>/<hex>`)
/// - `pending/` (mode `0o700`)
/// - `quarantine/` (mode `0o700`)
/// - `state/` (mode `0o700`)
///
/// Explicitly invokes `fchmod` after `fchown` (when `ownership` is supplied) so
/// neither process umask nor Linux's `chown` setgid-clearing rule can strip the
/// setgid bits on `staging/` and `sealed/`.
///
/// # Errors
///
/// Returns [`CacheDaemonError::Io`] if any directory cannot be created,
/// opened, chowned, chmodded, or fsynced.
pub fn prepare_cache_directory_layout_with_ownership(
    root: &Path,
    ownership: Option<CacheDirOwnership>,
) -> Result<(), CacheDaemonError> {
    std::fs::create_dir_all(root).map_err(|source| CacheDaemonError::Io {
        operation: "create cache root directory",
        source,
    })?;

    let dir_flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let root_fd =
        openat(CWD, root, dir_flags, Mode::empty()).map_err(|errno| CacheDaemonError::Io {
            operation: "open cache root directory",
            source: errno.into(),
        })?;
    if let Some(own) = ownership {
        apply_owner_and_mode(root_fd.as_fd(), Some((own.cache_uid, own.cache_gid)), 0o750)?;
    }

    let cache_owner = ownership.map(|o| (o.cache_uid, o.cache_gid));
    let seal_owner = ownership.map(|o| (o.seal_uid, o.cache_gid));

    let chunks_fd = ensure_dir(root_fd.as_fd(), Dir::Chunks.name(), 0o700, cache_owner)?;
    let sealed_fd = ensure_dir(
        root_fd.as_fd(),
        Dir::Sealed.name(),
        SEALED_DIR_MODE,
        seal_owner,
    )?;
    let _staging_fd = ensure_dir(
        root_fd.as_fd(),
        Dir::Staging.name(),
        STAGING_DIR_MODE,
        seal_owner,
    )?;
    let _pending_fd = ensure_dir(root_fd.as_fd(), Dir::Pending.name(), 0o700, seal_owner)?;
    let _quarantine_fd = ensure_dir(root_fd.as_fd(), Dir::Quarantine.name(), 0o700, cache_owner)?;
    let _state_fd = ensure_dir(root_fd.as_fd(), Dir::State.name(), 0o700, cache_owner)?;

    for byte in 0u8..=255 {
        let bucket = format!("{byte:02x}");
        let _chunk_bucket = ensure_dir(chunks_fd.as_fd(), &bucket, 0o700, cache_owner)?;
        let _sealed_bucket = ensure_dir(sealed_fd.as_fd(), &bucket, SEALED_DIR_MODE, seal_owner)?;
    }

    fsync(&chunks_fd).map_err(|errno| CacheDaemonError::Io {
        operation: "fsync chunks directory",
        source: errno.into(),
    })?;
    fsync(&sealed_fd).map_err(|errno| CacheDaemonError::Io {
        operation: "fsync sealed directory",
        source: errno.into(),
    })?;
    fsync(&root_fd).map_err(|errno| CacheDaemonError::Io {
        operation: "fsync cache root directory",
        source: errno.into(),
    })?;

    Ok(())
}

/// Creates the full host cache directory hierarchy under `root` without altering
/// UID/GID ownership (suitable for unprivileged tests or pre-chowned roots).
///
/// # Errors
///
/// Returns [`CacheDaemonError::Io`] if any directory cannot be created,
/// opened, chmodded, or fsynced.
pub fn prepare_cache_directory_layout(root: &Path) -> Result<(), CacheDaemonError> {
    prepare_cache_directory_layout_with_ownership(root, None)
}

/// Root pre-start helper that binds a persistent ext4 project quota on
/// `config.root` via [`LinuxProjectQuotaBinding::install_or_bind`] and then
/// creates the full domain cache directory tree so every subdirectory inherits
/// `project_id` and `FS_XFLAG_PROJINHERIT`.
///
/// # Errors
///
/// Returns [`CacheDaemonError::Quota`] if quota limits or kernel binding fail,
/// or [`CacheDaemonError::Io`] if directory creation, chown, chmod, or fsync
/// fails.
pub fn setup_domain_cache_root(
    filesystem_fd: OwnedFd,
    config: &DomainCacheSetupConfig,
) -> Result<LinuxProjectQuotaBinding, CacheDaemonError> {
    let aligned_limit = config.aligned_cache_limit();
    let limits = LinuxProjectQuotaLimits::new_persistent(aligned_limit, config.max_inodes)?;

    std::fs::create_dir_all(&config.root).map_err(|source| CacheDaemonError::Io {
        operation: "create domain cache root",
        source,
    })?;
    let dir_flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let dir_fd = openat(CWD, &config.root, dir_flags, Mode::empty()).map_err(|errno| {
        CacheDaemonError::Io {
            operation: "open domain cache root",
            source: errno.into(),
        }
    })?;

    let binding = LinuxProjectQuotaBinding::install_or_bind(
        filesystem_fd,
        dir_fd,
        config.root.clone(),
        config.project_id,
        limits,
    )?;

    prepare_cache_directory_layout_with_ownership(&config.root, config.ownership)?;
    Ok(binding)
}

fn apply_owner_and_mode(
    fd: BorrowedFd<'_>,
    owner: Option<(u32, u32)>,
    mode: u32,
) -> Result<(), CacheDaemonError> {
    if let Some((uid, gid)) = owner {
        // Must run fchown BEFORE fchmod because Linux clears setgid on chown.
        fchown(fd, Some(Uid::from_raw(uid)), Some(Gid::from_raw(gid))).map_err(|errno| {
            CacheDaemonError::Io {
                operation: "fchown cache directory",
                source: errno.into(),
            }
        })?;
    }
    // Explicitly enforce mode bits (including setgid 0o2700 on staging/ and
    // 0o2750 on sealed/) regardless of umask. When `owner` is `None`
    // (unprivileged test layouts inside single-UID user namespaces that forbid
    // S_ISGID), fall back to the non-setgid permission bits on `EPERM`; root
    // production setup (`owner.is_some()`) always fails closed.
    let st = fstat(fd).map_err(|errno| CacheDaemonError::Io {
        operation: "fstat cache directory",
        source: errno.into(),
    })?;
    if (st.st_mode & 0o7777) != mode {
        match fchmod(fd, Mode::from_raw_mode(mode)) {
            Ok(()) => {}
            Err(Errno::PERM) if owner.is_none() && (mode & 0o2000) != 0 => {
                let fallback = mode & !0o2000;
                if (st.st_mode & 0o7777) != fallback {
                    fchmod(fd, Mode::from_raw_mode(fallback)).map_err(|errno| {
                        CacheDaemonError::Io {
                            operation: "fchmod cache directory",
                            source: errno.into(),
                        }
                    })?;
                }
            }
            Err(errno) => {
                return Err(CacheDaemonError::Io {
                    operation: "fchmod cache directory",
                    source: errno.into(),
                });
            }
        }
    }
    Ok(())
}

fn ensure_dir(
    parent: BorrowedFd<'_>,
    name: &str,
    mode: u32,
    owner: Option<(u32, u32)>,
) -> Result<OwnedFd, CacheDaemonError> {
    match mkdirat(parent, name, Mode::from_raw_mode(mode)) {
        Ok(()) | Err(Errno::EXIST) => {}
        Err(errno) => {
            return Err(CacheDaemonError::Io {
                operation: "mkdirat cache directory",
                source: errno.into(),
            });
        }
    }
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let fd = openat(parent, name, flags, Mode::empty()).map_err(|errno| CacheDaemonError::Io {
        operation: "openat cache directory",
        source: errno.into(),
    })?;
    apply_owner_and_mode(fd.as_fd(), owner, mode)?;
    Ok(fd)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::PermissionsExt as _;

    use super::*;

    #[test]
    fn prepare_layout_creates_all_256_buckets_and_setgid_sealed_mode() {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("tempdir: {e}"));
        prepare_cache_directory_layout(dir.path()).unwrap_or_else(|e| panic!("prepare: {e}"));

        let sealed_meta =
            fs::metadata(dir.path().join("sealed")).unwrap_or_else(|e| panic!("stat sealed: {e}"));
        let sealed_mode = sealed_meta.permissions().mode() & 0o7777;
        assert!(
            sealed_mode == SEALED_DIR_MODE || sealed_mode == (SEALED_DIR_MODE & !0o2000),
            "unexpected sealed mode: {sealed_mode:04o}"
        );

        for byte in [0x00u8, 0x7f, 0xff] {
            let sub = format!("{byte:02x}");
            assert!(dir.path().join("chunks").join(&sub).is_dir());
            let bucket_meta = fs::metadata(dir.path().join("sealed").join(&sub))
                .unwrap_or_else(|e| panic!("stat sealed bucket: {e}"));
            let bucket_mode = bucket_meta.permissions().mode() & 0o7777;
            assert!(
                bucket_mode == SEALED_DIR_MODE || bucket_mode == (SEALED_DIR_MODE & !0o2000),
                "unexpected sealed bucket mode: {bucket_mode:04o}"
            );
        }

        for top in ["staging", "pending", "quarantine", "state"] {
            assert!(dir.path().join(top).is_dir());
        }
    }
}
