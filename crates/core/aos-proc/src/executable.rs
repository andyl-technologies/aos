//! Trusted executable path validation for host and `/nix/store` binaries.
//!
//! These helpers validate that configured executables are normalized absolute
//! paths pointing to regular executable files without escaping their expected
//! package or trust boundaries.

use std::fs;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Component, Path, PathBuf};

use crate::error::ProcError;

const DEFAULT_NIX_STORE_ROOT: &str = "/nix/store";

/// Policy flags governing [`validate_executable_with_policy`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExecutablePolicy {
    /// Require the executable to reside inside a single package root under
    /// `/nix/store`.
    pub require_nix_store: bool,
    /// Reject paths whose final component is itself a symbolic link.
    pub disallow_top_level_symlink: bool,
    /// Require at least one execute permission bit (`0o111`).
    pub require_executable_bit: bool,
    /// Reject group- or world-writable files (`mode & 0o022 != 0`).
    pub disallow_group_or_world_writable: bool,
    /// Require ownership by root (UID 0) or the current effective UID.
    pub require_trusted_owner: bool,
    /// Require `nlink == 1`, except for read-only (`mode & 0o222 == 0`) files
    /// resolving inside `/nix/store` (which may be hard-linked by Nix store
    /// deduplication).
    pub require_single_link_unless_immutable_store: bool,
}

impl ExecutablePolicy {
    /// Default policy for arbitrary host executables: absolute normalized path,
    /// regular executable file, not group/world writable, owned by root or the
    /// current effective UID.
    #[must_use]
    pub const fn host() -> Self {
        Self {
            require_nix_store: false,
            disallow_top_level_symlink: false,
            require_executable_bit: true,
            disallow_group_or_world_writable: true,
            require_trusted_owner: true,
            require_single_link_unless_immutable_store: false,
        }
    }

    /// Strict policy for immutable `/nix/store` executables.
    #[must_use]
    pub const fn nix_store() -> Self {
        Self {
            require_nix_store: true,
            disallow_top_level_symlink: false,
            require_executable_bit: true,
            disallow_group_or_world_writable: true,
            require_trusted_owner: false,
            require_single_link_unless_immutable_store: false,
        }
    }

    /// Policy matching external release signers and qualification executors:
    /// non-symlink regular file, single hard link (unless read-only in
    /// `/nix/store`), not group- or world-writable.
    #[must_use]
    pub const fn external_signer() -> Self {
        Self {
            require_nix_store: false,
            disallow_top_level_symlink: true,
            require_executable_bit: false,
            disallow_group_or_world_writable: true,
            require_trusted_owner: false,
            require_single_link_unless_immutable_store: true,
        }
    }
}

/// Validates that `path` is a trusted regular executable file.
///
/// When `require_nix_store` is `true`, delegates to
/// [`validate_store_executable`] and also enforces that the file is not group-
/// or world-writable. Otherwise verifies an absolute normalized path, regular
/// executable file, non-group/world-writable permissions, and ownership by root
/// or the current effective UID.
///
/// # Errors
///
/// Returns [`ProcError::InvalidExecutable`] when any path, containment,
/// permission, or ownership invariant fails.
pub fn validate_executable(path: &Path, require_nix_store: bool) -> Result<PathBuf, ProcError> {
    let policy = if require_nix_store {
        ExecutablePolicy::nix_store()
    } else {
        ExecutablePolicy::host()
    };
    validate_executable_with_policy(path, &policy)
}

/// Validates that `path` is a normalized executable regular file contained
/// within a single package root under `/nix/store`.
///
/// # Errors
///
/// Returns [`ProcError::InvalidExecutable`] when `path` is relative,
/// non-normalized, outside `/nix/store`, escapes its store package via
/// symlinks, or is not an executable regular file.
pub fn validate_store_executable(path: &Path) -> Result<PathBuf, ProcError> {
    validate_store_executable_in(path, Path::new(DEFAULT_NIX_STORE_ROOT))
}

/// Validates that `path` is a normalized executable regular file contained
/// within a single package root beneath `store_root`.
///
/// # Errors
///
/// Returns [`ProcError::InvalidExecutable`] when `path` is relative,
/// non-normalized, outside `store_root`, escapes its package directory via
/// symlinks, or is not an executable regular file.
pub fn validate_store_executable_in(path: &Path, store_root: &Path) -> Result<PathBuf, ProcError> {
    if !path.is_absolute() {
        return Err(invalid(path, "path is not absolute"));
    }
    if !is_normalized(path) {
        return Err(invalid(path, "path is not normalized"));
    }
    if !path.starts_with(store_root) {
        return Err(invalid(path, "executable is outside the immutable store"));
    }

    let relative = path
        .strip_prefix(store_root)
        .map_err(|_| invalid(path, "executable is outside the immutable store"))?;
    let mut components = relative.components();
    let Some(Component::Normal(package)) = components.next() else {
        return Err(invalid(path, "store path has no package identity"));
    };
    if components.next().is_none() {
        return Err(invalid(
            path,
            "executable does not name a file inside its store package",
        ));
    }

    let canonical_store = fs::canonicalize(store_root)
        .map_err(|error| invalid(path, format!("resolving store root: {error}")))?;
    let package_root = store_root.join(package);
    let canonical_package = fs::canonicalize(&package_root)
        .map_err(|error| invalid(path, format!("resolving store package root: {error}")))?;
    if !canonical_package.starts_with(&canonical_store) {
        return Err(invalid(path, "store package escapes the immutable store"));
    }

    let canonical = fs::canonicalize(path)
        .map_err(|error| invalid(path, format!("resolving executable: {error}")))?;
    if !canonical.starts_with(&canonical_package) {
        return Err(invalid(path, "executable escapes its selected package"));
    }

    let metadata = fs::metadata(&canonical)
        .map_err(|error| invalid(path, format!("inspecting executable: {error}")))?;
    if !metadata.is_file() {
        return Err(invalid(path, "executable is not a regular file"));
    }
    if metadata.permissions().mode() & 0o111 == 0 {
        return Err(invalid(path, "file is not executable"));
    }

    Ok(canonical)
}

/// Validates `path` against a custom [`ExecutablePolicy`].
///
/// # Errors
///
/// Returns [`ProcError::InvalidExecutable`] when any enabled check in `policy`
/// fails.
pub fn validate_executable_with_policy(
    path: &Path,
    policy: &ExecutablePolicy,
) -> Result<PathBuf, ProcError> {
    if policy.disallow_top_level_symlink {
        let link_meta = fs::symlink_metadata(path)
            .map_err(|error| invalid(path, format!("inspecting executable: {error}")))?;
        if !link_meta.file_type().is_file() {
            return Err(invalid(
                path,
                "executable must be a regular file (not a symbolic link)",
            ));
        }
        if policy.require_single_link_unless_immutable_store
            && link_meta.nlink() != 1
            && !is_immutable_store_file(path, link_meta.mode())
        {
            return Err(invalid(
                path,
                "executable must be a single-link regular file",
            ));
        }
        if policy.disallow_group_or_world_writable && link_meta.mode() & 0o022 != 0 {
            return Err(invalid(path, "executable cannot be group- or world-writable"));
        }
        if policy.require_executable_bit && link_meta.permissions().mode() & 0o111 == 0 {
            return Err(invalid(path, "file is not executable"));
        }
    }

    let canonical = if policy.require_nix_store {
        validate_store_executable(path)?
    } else {
        if !policy.disallow_top_level_symlink {
            if !path.is_absolute() {
                return Err(invalid(path, "path is not absolute"));
            }
            if !is_normalized(path) {
                return Err(invalid(path, "path is not normalized"));
            }
        }
        fs::canonicalize(path)
            .map_err(|error| invalid(path, format!("resolving executable: {error}")))?
    };

    let metadata = fs::metadata(&canonical)
        .map_err(|error| invalid(path, format!("inspecting executable: {error}")))?;
    if !metadata.is_file() {
        return Err(invalid(path, "executable is not a regular file"));
    }
    if policy.require_executable_bit && metadata.permissions().mode() & 0o111 == 0 {
        return Err(invalid(path, "file is not executable"));
    }
    if policy.disallow_group_or_world_writable && metadata.mode() & 0o022 != 0 {
        return Err(invalid(path, "executable cannot be group- or world-writable"));
    }
    if policy.require_trusted_owner {
        let uid = metadata.uid();
        let euid = rustix::process::geteuid().as_raw();
        if uid != 0 && uid != euid {
            return Err(invalid(
                path,
                format!("executable is owned by untrusted uid {uid}"),
            ));
        }
    }

    Ok(canonical)
}

fn is_normalized(path: &Path) -> bool {
    path.components()
        .all(|component| matches!(component, Component::RootDir | Component::Normal(_)))
}

fn is_immutable_store_file(path: &Path, mode: u32) -> bool {
    if mode & 0o222 != 0 {
        return false;
    }
    let Ok(canonical_store) = fs::canonicalize(DEFAULT_NIX_STORE_ROOT) else {
        return false;
    };
    let Ok(canonical_path) = fs::canonicalize(path) else {
        return false;
    };
    canonical_path.starts_with(&canonical_store)
}

fn invalid(path: &Path, reason: impl Into<String>) -> ProcError {
    ProcError::InvalidExecutable {
        path: path.to_path_buf(),
        reason: reason.into(),
    }
}
