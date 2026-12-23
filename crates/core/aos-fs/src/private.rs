//! Component-wise private directory traversal and file-custody verification.
//!
//! Walking a path component-by-component with `O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`
//! prevents symlink traversal in intermediate directories and validates ancestor
//! ownership and writability before descending into or creating a private leaf
//! directory.

use std::ffi::OsStr;
use std::fs::{File, Metadata};
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::fs::MetadataExt as _;
use std::path::{Component, Path};

use rustix::fs::{CWD, FileType, Mode, OFlags, fchmod, fstat, fsync, mkdirat, openat};
use rustix::io::Errno;

use crate::atomic::{FsError, io_err};

const NOBODY_UID: u32 = 65534;

/// Ownership and permission policy enforced while walking and opening a
/// private directory hierarchy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CustodyPolicy {
    /// Require the path to be absolute (start with `/`) and reject `.` as well
    /// as `..` traversal components.
    pub require_absolute: bool,
    /// Permit UID `0` (root) as an owner of the leaf directory in addition to
    /// the current effective UID. Ancestor directories always allow UID `0` or
    /// the current effective UID so standard paths under `/`, `/tmp`, and
    /// `/var` succeed for non-root callers.
    pub allow_root_owner: bool,
    /// Permit root-owned sticky directories (mode bit `0o1000`, such as
    /// `/tmp`) as non-leaf ancestors (and as the leaf when `leaf_mode` permits
    /// non-private group/other access).
    pub allow_sticky_root_ancestors: bool,
    /// Refuse execution when the current effective UID is `nobody` (`65534`).
    pub reject_nobody_uid: bool,
    /// Maximum permission bits accepted on the leaf directory (typically
    /// `0o700`), and the mode applied by `mkdirat` or `fchmod` when creating
    /// or enforcing leaf permissions.
    pub leaf_mode: u32,
    /// Create missing path components with `mkdirat(leaf_mode)` and `fsync`
    /// the parent directory after each creation.
    pub create_missing: bool,
    /// Apply `fchmod(leaf_mode)` to the leaf directory after verifying its
    /// ownership rather than failing if an existing leaf has broader bits.
    pub enforce_leaf_mode: bool,
}

impl CustodyPolicy {
    /// Strict caller-private policy: absolute normalized paths only, leaf
    /// owned by the current effective UID with mode `0o700`, `nobody` UID
    /// rejected, root sticky ancestors allowed, no implicit creation or chmod.
    #[must_use]
    pub const fn user_private() -> Self {
        Self {
            require_absolute: true,
            allow_root_owner: false,
            allow_sticky_root_ancestors: true,
            reject_nobody_uid: true,
            leaf_mode: 0o700,
            create_missing: false,
            enforce_leaf_mode: false,
        }
    }

    /// System-or-user private policy: allows relative or absolute paths, leaf
    /// owned by root or the current effective UID with mode `0o700`, root
    /// sticky ancestors allowed, no implicit creation or chmod.
    #[must_use]
    pub const fn system_or_user_private() -> Self {
        Self {
            require_absolute: false,
            allow_root_owner: true,
            allow_sticky_root_ancestors: true,
            reject_nobody_uid: false,
            leaf_mode: 0o700,
            create_missing: false,
            enforce_leaf_mode: false,
        }
    }

    /// Sets [`Self::require_absolute`].
    #[must_use]
    pub const fn require_absolute(mut self, value: bool) -> Self {
        self.require_absolute = value;
        self
    }

    /// Sets [`Self::allow_root_owner`].
    #[must_use]
    pub const fn allow_root_owner(mut self, value: bool) -> Self {
        self.allow_root_owner = value;
        self
    }

    /// Sets [`Self::allow_sticky_root_ancestors`].
    #[must_use]
    pub const fn allow_sticky_root_ancestors(mut self, value: bool) -> Self {
        self.allow_sticky_root_ancestors = value;
        self
    }

    /// Sets [`Self::reject_nobody_uid`].
    #[must_use]
    pub const fn reject_nobody_uid(mut self, value: bool) -> Self {
        self.reject_nobody_uid = value;
        self
    }

    /// Sets [`Self::leaf_mode`].
    #[must_use]
    pub const fn leaf_mode(mut self, mode: u32) -> Self {
        self.leaf_mode = mode;
        self
    }

    /// Sets [`Self::create_missing`].
    #[must_use]
    pub const fn create_missing(mut self, value: bool) -> Self {
        self.create_missing = value;
        self
    }

    /// Sets [`Self::enforce_leaf_mode`].
    #[must_use]
    pub const fn enforce_leaf_mode(mut self, value: bool) -> Self {
        self.enforce_leaf_mode = value;
        self
    }
}

/// Walks `path` component-by-component with `O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`,
/// validating ancestor and leaf custody according to `policy`.
///
/// When [`CustodyPolicy::create_missing`] is `true`, missing components are
/// created via `mkdirat(policy.leaf_mode)`, opened without following symlinks,
/// and their parent directory is durably synced with `fsync`.
///
/// # Errors
///
/// Returns [`FsError::UnsafeCustody`] if the path traverses `..`, violates
/// absolute-path requirements, fails ancestor or leaf ownership/mode checks,
/// or runs as UID `65534` when [`CustodyPolicy::reject_nobody_uid`] is set.
/// Returns [`FsError::Io`] on underlying open, `mkdirat`, `fchmod`, or `fsync`
/// failures (including `ELOOP` when encountering a symlink).
pub fn open_private_dir(path: &Path, policy: CustodyPolicy) -> Result<OwnedFd, FsError> {
    let euid = rustix::process::geteuid().as_raw();
    if policy.reject_nobody_uid && euid == NOBODY_UID {
        return Err(unsafe_custody(
            path,
            "effective UID 65534 (nobody) is not permitted",
        ));
    }

    if path.as_os_str().is_empty() {
        return Err(unsafe_custody(path, "directory path is empty"));
    }
    if policy.require_absolute && !path.is_absolute() {
        return Err(unsafe_custody(path, "directory path must be absolute"));
    }

    let mut segments = Vec::new();
    for component in path.components() {
        match component {
            Component::RootDir => {}
            Component::CurDir if !policy.require_absolute => {}
            Component::Normal(segment) => segments.push(segment),
            Component::CurDir => {
                return Err(unsafe_custody(
                    path,
                    "absolute directory path must not contain '.' components",
                ));
            }
            Component::ParentDir => {
                return Err(unsafe_custody(
                    path,
                    "directory path must not contain '..' traversal",
                ));
            }
            Component::Prefix(_) => {
                return Err(unsafe_custody(path, "unsupported path prefix"));
            }
        }
    }

    if path.is_absolute()
        && segments.is_empty()
        && (policy.enforce_leaf_mode || policy.create_missing)
    {
        return Err(unsafe_custody(
            path,
            "filesystem root cannot be modified as a private directory",
        ));
    }

    let dir_flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let base = if path.is_absolute() {
        Path::new("/")
    } else {
        Path::new(".")
    };
    let mut current = openat(CWD, base, dir_flags, Mode::empty())
        .map_err(|error| io_err("opening base directory for private custody walk", error))?;

    let unmapped_host_root = unmapped_host_root_in_user_namespace(euid);
    let mut created_leaf = false;
    for (index, segment) in segments.iter().enumerate() {
        let is_root = index == 0 && path.is_absolute();
        inspect_ancestor(&current, path, euid, is_root, unmapped_host_root, policy)?;
        let is_leaf = index + 1 == segments.len();

        let next = match openat(&current, *segment, dir_flags, Mode::empty()) {
            Ok(fd) => fd,
            Err(Errno::NOENT) if policy.create_missing => {
                match mkdirat(&current, *segment, crate::mode_from_u32(policy.leaf_mode)) {
                    Ok(()) => {
                        if is_leaf {
                            created_leaf = true;
                        }
                    }
                    Err(Errno::EXIST) => {}
                    Err(error) => {
                        return Err(io_err("creating private directory component", error));
                    }
                }
                let fd = openat(&current, *segment, dir_flags, Mode::empty()).map_err(|error| {
                    io_err("opening created private directory component", error)
                })?;
                fsync(&current)
                    .map_err(|error| io_err("syncing parent directory after creation", error))?;
                fd
            }
            Err(error) => {
                return Err(io_err(
                    "opening directory component without following symlinks",
                    error,
                ));
            }
        };
        current = next;
    }

    inspect_or_enforce_leaf(&current, path, euid, policy)?;
    if created_leaf {
        fsync(&current)
            .map_err(|error| io_err("syncing newly created private directory", error))?;
    }

    Ok(current)
}

/// Opens the parent directory of `path` using [`open_private_dir`] and returns
/// the open parent descriptor alongside the validated final file name.
///
/// # Errors
///
/// Returns [`FsError::MissingFileName`], [`FsError::NoParent`],
/// [`FsError::UnsafeCustody`], or [`FsError::Io`] on failure.
pub fn open_private_parent(
    path: &Path,
    policy: CustodyPolicy,
) -> Result<(OwnedFd, &OsStr), FsError> {
    if policy.require_absolute && !path.is_absolute() {
        return Err(unsafe_custody(path, "path must be absolute"));
    }

    let name = path.file_name().ok_or_else(|| FsError::MissingFileName {
        path: path.display().to_string(),
    })?;
    if name == OsStr::new(".") || name == OsStr::new("..") {
        return Err(unsafe_custody(path, "final filename cannot be '.' or '..'"));
    }

    let parent = path.parent().ok_or_else(|| FsError::NoParent {
        path: path.display().to_string(),
    })?;
    let parent = if parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        parent
    };

    let parent_fd = open_private_dir(parent, policy)?;
    Ok((parent_fd, name))
}

/// Verifies that an already-open descriptor refers to an owner-private regular
/// file and returns its [`Metadata`].
///
/// Checks that the file is a regular file, is owned by the current effective
/// UID or UID `0` (root), has no group, other, or special mode bits
/// (`mode & 0o7077 == 0`), and optionally has `st_nlink == 1`.
///
/// # Errors
///
/// Returns [`FsError::NotRegularFile`], [`FsError::MultipleHardLinks`],
/// [`FsError::UnsafeCustody`], or [`FsError::Io`] on failure.
pub fn verify_private_regular(
    fd: &impl AsFd,
    require_single_link: bool,
) -> Result<Metadata, FsError> {
    let cloned = fd
        .as_fd()
        .try_clone_to_owned()
        .map_err(|source| FsError::Io {
            operation: "duplicating file descriptor for metadata inspection",
            source,
        })?;
    let metadata = File::from(cloned)
        .metadata()
        .map_err(|source| FsError::Io {
            operation: "statting opened file descriptor",
            source,
        })?;
    verify_private_regular_metadata(&metadata, "<fd>", require_single_link)?;
    Ok(metadata)
}

pub(crate) fn verify_private_regular_metadata(
    metadata: &Metadata,
    label: &str,
    require_single_link: bool,
) -> Result<(), FsError> {
    if !metadata.is_file() {
        return Err(FsError::NotRegularFile);
    }
    if require_single_link && metadata.nlink() != 1 {
        return Err(FsError::MultipleHardLinks {
            links: metadata.nlink(),
        });
    }

    let euid = rustix::process::geteuid().as_raw();
    let uid = metadata.uid();
    if uid != euid && uid != 0 {
        return Err(FsError::UnsafeCustody {
            path: label.to_owned(),
            reason: format!("regular file owned by untrusted uid {uid} (expected {euid} or 0)"),
        });
    }

    let mode = metadata.mode() & 0o7777;
    if mode & 0o7077 != 0 {
        return Err(FsError::UnsafeCustody {
            path: label.to_owned(),
            reason: format!("regular file mode {mode:04o} exposes group, other, or special bits"),
        });
    }

    Ok(())
}

fn inspect_ancestor(
    fd: &OwnedFd,
    path: &Path,
    euid: u32,
    is_root: bool,
    unmapped_host_root: bool,
    policy: CustodyPolicy,
) -> Result<(), FsError> {
    let stat = fstat(fd).map_err(|error| io_err("statting ancestor directory", error))?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::Directory {
        return Err(unsafe_custody(path, "ancestor is not a directory"));
    }

    let mode = u32::from(stat.st_mode) & 0o7777;
    let is_root_owner =
        is_trusted_root_ancestor_owner(stat.st_uid, mode, euid, is_root, unmapped_host_root);
    if stat.st_uid != euid && !is_root_owner {
        return Err(unsafe_custody(
            path,
            format!(
                "ancestor owned by untrusted uid {} (expected {euid} or 0)",
                stat.st_uid
            ),
        ));
    }

    let sticky_root = policy.allow_sticky_root_ancestors && is_root_owner && (mode & 0o1000 != 0);
    if (mode & 0o022 != 0) && !sticky_root {
        return Err(unsafe_custody(
            path,
            format!("ancestor directory mode {mode:04o} is group- or world-writable"),
        ));
    }

    Ok(())
}

/// Returns whether the current process trusts `/` as an ancestor directory
/// under [`open_private_dir`].
///
/// Outside an unprivileged user namespace, `/` must be owned by UID `0` or the
/// effective UID and must not be group- or world-writable. Inside a Linux user
/// namespace where both UID `0` and `65534` are unmapped, host-root
/// directories project as `65534` and remain trusted when not group- or
/// world-writable.
#[must_use]
pub fn is_root_ancestor_trusted() -> bool {
    let euid = rustix::process::geteuid().as_raw();
    let Ok(fd) = openat(
        CWD,
        "/",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    ) else {
        return false;
    };
    let Ok(stat) = fstat(&fd) else {
        return false;
    };
    let mode = u32::from(stat.st_mode) & 0o7777;
    if mode & 0o022 != 0 {
        return false;
    }
    if stat.st_uid == euid {
        return true;
    }
    let unmapped_host_root = unmapped_host_root_in_user_namespace(euid);
    is_trusted_root_ancestor_owner(stat.st_uid, mode, euid, true, unmapped_host_root)
}

/// Checks whether an ancestor directory's UID represents root (UID `0`) or an
/// unmapped host-root projection inside an unprivileged Linux user namespace.
///
/// Outside a user namespace where both UID `0` and `65534` are unmapped, only
/// UID `0` is trusted (plus a non-writable `/` fallback if `/proc` is absent).
/// Inside an unprivileged sandbox (such as a Nix build sandbox or bubblewrap)
/// where neither UID `0` nor `65534` is mapped in `/proc/self/uid_map`, no
/// in-namespace process can own files as `65534`, so host-root directories like
/// `/` (`0o755`) and `/tmp` (`0o1777`) project as `overflowuid` (`65534`).
fn is_trusted_root_ancestor_owner(
    uid: u32,
    mode: u32,
    euid: u32,
    is_root: bool,
    unmapped_host_root: bool,
) -> bool {
    if uid == 0 {
        return true;
    }
    if uid != NOBODY_UID || euid == NOBODY_UID {
        return false;
    }
    unmapped_host_root || (is_root && (mode & 0o022 == 0))
}

fn unmapped_host_root_in_user_namespace(euid: u32) -> bool {
    if euid == NOBODY_UID {
        return false;
    }
    let Ok(uid_map) = std::fs::read_to_string("/proc/self/uid_map") else {
        return false;
    };
    uid_map_unmaps_root_and_nobody(&uid_map)
}

fn uid_map_unmaps_root_and_nobody(uid_map: &str) -> bool {
    let mut parsed_any = false;
    for line in uid_map.lines() {
        let mut fields = line.split_whitespace();
        let (Some(inside), Some(_outside), Some(length)) =
            (fields.next(), fields.next(), fields.next())
        else {
            continue;
        };
        let (Ok(start), Ok(len)) = (inside.parse::<u64>(), length.parse::<u64>()) else {
            continue;
        };
        parsed_any = true;
        let range = start..start.saturating_add(len);
        if range.contains(&0) || range.contains(&u64::from(NOBODY_UID)) {
            return false;
        }
    }
    parsed_any
}

fn inspect_or_enforce_leaf(
    fd: &OwnedFd,
    path: &Path,
    euid: u32,
    policy: CustodyPolicy,
) -> Result<(), FsError> {
    let stat = fstat(fd).map_err(|error| io_err("statting leaf directory", error))?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::Directory {
        return Err(unsafe_custody(path, "target is not a directory"));
    }

    let owner_ok = stat.st_uid == euid || (policy.allow_root_owner && stat.st_uid == 0);
    if !owner_ok {
        return Err(unsafe_custody(
            path,
            format!("leaf directory owned by untrusted uid {}", stat.st_uid),
        ));
    }

    let desired = policy.leaf_mode & 0o7777;
    if policy.enforce_leaf_mode {
        fchmod(fd, crate::mode_from_u32(desired))
            .map_err(|error| io_err("setting private directory permissions", error))?;
        let after = fstat(fd).map_err(|error| io_err("re-statting leaf directory", error))?;
        let actual = u32::from(after.st_mode) & 0o7777;
        if actual != desired {
            return Err(unsafe_custody(
                path,
                format!("leaf directory mode {actual:04o} did not converge to {desired:04o}"),
            ));
        }
        return Ok(());
    }

    let mode = u32::from(stat.st_mode) & 0o7777;
    let private_leaf = (desired & 0o077) == 0;
    let sticky_root = !private_leaf
        && policy.allow_sticky_root_ancestors
        && stat.st_uid == 0
        && (mode & 0o1000 != 0);
    if (mode & !desired) != 0 && !sticky_root {
        return Err(unsafe_custody(
            path,
            format!("leaf directory mode {mode:04o} exceeds allowed bits {desired:04o}"),
        ));
    }

    Ok(())
}

fn unsafe_custody(path: &Path, reason: impl Into<String>) -> FsError {
    FsError::UnsafeCustody {
        path: path.display().to_string(),
        reason: reason.into(),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::fs;
    use std::os::unix::fs::{PermissionsExt as _, symlink};

    use tempfile::TempDir;

    use super::*;

    #[test]
    fn open_private_dir_rejects_dotdot_and_relative_when_required() {
        let dir = TempDir::new().unwrap();
        let traversal = dir.path().join("child/../leaf");
        let err =
            open_private_dir(&traversal, CustodyPolicy::system_or_user_private()).unwrap_err();
        assert!(matches!(err, FsError::UnsafeCustody { .. }));

        let err =
            open_private_dir(Path::new("relative/dir"), CustodyPolicy::user_private()).unwrap_err();
        assert!(matches!(err, FsError::UnsafeCustody { .. }));
    }

    #[test]
    fn open_private_dir_rejects_symlink_ancestor() {
        let dir = TempDir::new().unwrap();
        let real = dir.path().join("real");
        fs::create_dir(&real).unwrap();
        fs::set_permissions(&real, fs::Permissions::from_mode(0o700)).unwrap();

        let alias = dir.path().join("alias");
        symlink(&real, &alias).unwrap();

        let err = open_private_dir(
            &alias.join("leaf"),
            CustodyPolicy::user_private().create_missing(true),
        )
        .unwrap_err();
        assert!(matches!(err, FsError::Io { .. }));
    }

    #[test]
    fn open_private_dir_rejects_group_or_world_writable_ancestor() {
        let dir = TempDir::new().unwrap();
        let writable = dir.path().join("writable");
        fs::create_dir(&writable).unwrap();
        fs::set_permissions(&writable, fs::Permissions::from_mode(0o775)).unwrap();

        let leaf = writable.join("private");
        let err = open_private_dir(&leaf, CustodyPolicy::user_private().create_missing(true))
            .unwrap_err();
        assert!(matches!(err, FsError::UnsafeCustody { .. }));
    }

    #[test]
    fn open_private_dir_permits_sticky_tmp_and_creates_missing_leaf_with_0700() {
        let dir = TempDir::new().unwrap();
        let leaf = dir.path().join("nested/private");

        let fd =
            open_private_dir(&leaf, CustodyPolicy::user_private().create_missing(true)).unwrap();
        let stat = fstat(&fd).unwrap();
        assert_eq!(stat.st_mode & 0o7777, 0o700);
        assert_eq!(
            fs::symlink_metadata(&leaf).unwrap().permissions().mode() & 0o7777,
            0o700
        );
    }

    #[test]
    fn open_private_dir_enforces_or_rejects_existing_leaf_mode() {
        let dir = TempDir::new().unwrap();
        let leaf = dir.path().join("existing");
        fs::create_dir(&leaf).unwrap();
        fs::set_permissions(&leaf, fs::Permissions::from_mode(0o755)).unwrap();

        let err = open_private_dir(&leaf, CustodyPolicy::user_private()).unwrap_err();
        assert!(matches!(err, FsError::UnsafeCustody { .. }));

        let fd =
            open_private_dir(&leaf, CustodyPolicy::user_private().enforce_leaf_mode(true)).unwrap();
        assert_eq!(fstat(&fd).unwrap().st_mode & 0o7777, 0o700);
    }

    #[test]
    fn open_private_parent_and_verify_private_regular() {
        let dir = TempDir::new().unwrap();
        let private_dir = dir.path().join("custody");
        fs::create_dir(&private_dir).unwrap();
        fs::set_permissions(&private_dir, fs::Permissions::from_mode(0o700)).unwrap();

        let target = private_dir.join("secret.bin");
        let (_parent_fd, name) =
            open_private_parent(&target, CustodyPolicy::system_or_user_private()).unwrap();
        assert_eq!(name, OsStr::new("secret.bin"));

        fs::write(&target, b"classified").unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o644)).unwrap();
        let file = File::open(&target).unwrap();
        assert!(matches!(
            verify_private_regular(&file, true),
            Err(FsError::UnsafeCustody { .. })
        ));

        fs::set_permissions(&target, fs::Permissions::from_mode(0o600)).unwrap();
        let meta = verify_private_regular(&file, true).unwrap();
        assert_eq!(meta.len(), 10);

        let hard = private_dir.join("secret-hard.bin");
        fs::hard_link(&target, &hard).unwrap();
        assert!(matches!(
            verify_private_regular(&file, true),
            Err(FsError::MultipleHardLinks { links: 2 })
        ));
        assert!(verify_private_regular(&file, false).is_ok());
    }

    #[test]
    fn trusted_root_ancestor_owner_and_uid_map_parsing() {
        assert!(uid_map_unmaps_root_and_nobody(
            "      1000       1000          1\n"
        ));
        assert!(!uid_map_unmaps_root_and_nobody(
            "         0          0 4294967295\n"
        ));
        assert!(!uid_map_unmaps_root_and_nobody(
            "     65534      65534          1\n"
        ));
        assert!(!uid_map_unmaps_root_and_nobody(""));

        assert!(is_trusted_root_ancestor_owner(0, 0o755, 1000, false, false));
        assert!(is_trusted_root_ancestor_owner(
            NOBODY_UID, 0o755, 1000, true, false
        ));
        assert!(is_trusted_root_ancestor_owner(
            NOBODY_UID, 0o1777, 1000, false, true
        ));

        assert!(!is_trusted_root_ancestor_owner(
            NOBODY_UID, 0o755, 1000, false, false
        ));
        assert!(!is_trusted_root_ancestor_owner(
            NOBODY_UID, 0o775, 1000, true, false
        ));
        assert!(!is_trusted_root_ancestor_owner(
            NOBODY_UID, 0o755, NOBODY_UID, true, true
        ));
        assert!(!is_trusted_root_ancestor_owner(
            1001, 0o755, 1000, true, true
        ));
    }
}
