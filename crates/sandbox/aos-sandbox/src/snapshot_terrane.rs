//! Content-addressed Terrane snapshot archival and verified restoration.
//!
//! Translates between local XFS sandbox snapshots (`upper/`, `work/`,
//! `roots.json`) and canonical Terrane commits so snapshots can be
//! published (`snapshot publish`) and restored across hosts
//! (`restore --from-terrane`) while preserving overlayfs whiteouts, opaque
//! directory xattrs, and guest ownership/mode metadata.
//!
//! # Archive Layout
//!
//! Each published Terrane snapshot tree contains four top-level entries:
//!
//! - `manifest.json`: schema-versioned sandbox snapshot metadata:
//!   ```json
//!   {
//!     "schema": "aos.sandbox.terrane-snapshot/v1",
//!     "base": "/nix/store/...",
//!     "roots": ["/nix/store/..."],
//!     "created": 1735689600
//!   }
//!   ```
//! - `upper-meta.json`: deterministic list of overlayfs whiteouts
//!   (`S_IFCHR(0, 0)`), `trusted.overlay.opaque` directories, and guest
//!   `uid`/`gid`/`mode` values for every entry under `upper/`:
//!   ```json
//!   {
//!     "schema": "aos.sandbox.terrane-snapshot/v1",
//!     "entries": [
//!       {
//!         "path": "etc/obsolete",
//!         "whiteout": true,
//!         "opaque": false,
//!         "uid": 0,
//!         "gid": 0,
//!         "mode": 0
//!       }
//!     ]
//!   }
//!   ```
//! - `upper/`: sanitized copy of the snapshot overlay upper layer (regular
//!   files, directories, and symlinks; device nodes, FIFOs, and sockets stripped).
//! - `work/`: sanitized copy of the snapshot `/work` tree.
//!
//! During restoration, every path in `manifest.json`, `upper-meta.json`,
//! `work/`, and `upper/` is validated with Linux
//! `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)` to prevent path-traversal
//! or symlink-escape attacks.

use std::ffi::CString;
use std::fs::{self, File};
use std::io::{self, Read};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use aos_sandbox_core::alloc::UID_SPAN;
use aos_sandbox_core::host_policy::TerranePolicy;
use aos_sandbox_core::layout::{Item, sandbox_dir};
use aos_sandbox_core::spec::{valid_base, valid_store_path};
use serde::{Deserialize, Serialize};

use crate::terrane_bridge::{
    PublishedCommit, materialize_terrane_tree, publish_dir_to_terrane,
    resolve_terrane_tree_verified,
};

/// Canonical schema identifier for Terrane sandbox snapshot manifests and
/// overlayfs upper-layer metadata sidecars.
pub const SNAPSHOT_SCHEMA: &str = "aos.sandbox.terrane-snapshot/v1";

const RESOLVE_BENEATH: u64 = 0x08;
const RESOLVE_NO_SYMLINKS: u64 = 0x04;
const MAX_META_JSON_BYTES: usize = 32 * 1024 * 1024;

#[repr(C)]
struct OpenHow {
    flags: u64,
    mode: u64,
    resolve: u64,
}

/// Top-level `manifest.json` stored inside a published Terrane snapshot commit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TerraneSnapshotManifest {
    /// Archive format schema version ([`SNAPSHOT_SCHEMA`]).
    pub schema: String,
    /// Sandbox base identifier (store path or `terrane:...` reference).
    pub base: String,
    /// Nix store roots recorded when the snapshot was captured.
    pub roots: Vec<String>,
    /// Unix timestamp in seconds when the snapshot archive was staged.
    pub created: u64,
}

/// Per-entry overlayfs metadata stored in `upper-meta.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpperMetaEntry {
    /// Clean relative path beneath `upper/` (no leading `/`, `.`, or `..`).
    pub path: String,
    /// `true` when the original entry was an overlayfs whiteout (`S_IFCHR(0, 0)`).
    pub whiteout: bool,
    /// `true` when the original directory carried `trusted.overlay.opaque = "y"`.
    pub opaque: bool,
    /// Guest-namespace UID (`st_uid` on disk in the unshifted snapshot layer).
    pub uid: u32,
    /// Guest-namespace GID (`st_gid` on disk in the unshifted snapshot layer).
    pub gid: u32,
    /// Permission bits (`st_mode & 0o7777`).
    pub mode: u32,
}

/// Serialized `upper-meta.json` sidecar accompanying `upper/`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpperMeta {
    /// Archive format schema version ([`SNAPSHOT_SCHEMA`]).
    pub schema: String,
    /// Deterministic metadata entries in traversal order.
    pub entries: Vec<UpperMetaEntry>,
}

/// Validates a relative path from `upper-meta.json` and splits it into clean
/// single-component segments.
///
/// # Errors
/// Returns an error string if `rel` is empty, absolute, contains NUL bytes,
/// empty segments, `.`, or `..`.
pub fn validate_relative_meta_path(rel: &str) -> Result<Vec<&str>, String> {
    if rel.is_empty() || rel.starts_with('/') || rel.ends_with('/') || rel.bytes().any(|b| b == 0) {
        return Err(format!("invalid upper-meta relative path `{rel}`"));
    }
    let mut segments = Vec::new();
    for seg in rel.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(format!(
                "invalid path segment `{seg}` in upper-meta path `{rel}`"
            ));
        }
        segments.push(seg);
    }
    Ok(segments)
}

/// Stages a local snapshot directory (`snap_dir/{upper,work}`) into a clean,
/// Terrane-compatible directory at `stage_dir` alongside `manifest.json` and
/// `upper-meta.json`.
///
/// # Errors
/// Returns an error string if reading `snap_dir`, sanitizing `upper/` or
/// `work/`, or writing the JSON metadata files fails.
pub fn stage_snapshot_tree(
    snap_dir: &Path,
    base: &str,
    roots: &[String],
    created: u64,
    stage_dir: &Path,
) -> Result<UpperMeta, String> {
    let src_upper = snap_dir.join("upper");
    let src_work = snap_dir.join("work");
    if !src_upper.is_dir() || !src_work.is_dir() {
        return Err(format!(
            "snapshot directory `{}` is missing `upper/` or `work/`",
            snap_dir.display()
        ));
    }

    fs::create_dir_all(stage_dir)
        .map_err(|e| format!("create snapshot stage dir {}: {e}", stage_dir.display()))?;
    let dst_upper = stage_dir.join("upper");
    let dst_work = stage_dir.join("work");
    fs::create_dir_all(&dst_upper)
        .map_err(|e| format!("create staged upper dir {}: {e}", dst_upper.display()))?;
    fs::create_dir_all(&dst_work)
        .map_err(|e| format!("create staged work dir {}: {e}", dst_work.display()))?;

    copy_nar_sanitized_dir(&src_work, &dst_work)?;

    let mut entries = Vec::new();
    stage_upper_recursive(&src_upper, &dst_upper, "", &mut entries)?;

    let manifest = TerraneSnapshotManifest {
        schema: SNAPSHOT_SCHEMA.to_string(),
        base: base.to_string(),
        roots: roots.to_vec(),
        created,
    };
    let manifest_bytes = serde_json::to_vec_pretty(&manifest)
        .map_err(|e| format!("encode snapshot manifest.json: {e}"))?;
    fs::write(stage_dir.join("manifest.json"), manifest_bytes)
        .map_err(|e| format!("write snapshot manifest.json: {e}"))?;

    let upper_meta = UpperMeta {
        schema: SNAPSHOT_SCHEMA.to_string(),
        entries,
    };
    let meta_bytes = serde_json::to_vec_pretty(&upper_meta)
        .map_err(|e| format!("encode snapshot upper-meta.json: {e}"))?;
    fs::write(stage_dir.join("upper-meta.json"), meta_bytes)
        .map_err(|e| format!("write snapshot upper-meta.json: {e}"))?;

    Ok(upper_meta)
}

/// Stages and publishes a named local snapshot of sandbox `id` into Terrane.
///
/// Staging takes place under the sandbox's XFS directory (never tmpfs) and is
/// cleaned up on both success and failure.
///
/// # Errors
/// Returns an error string if the snapshot does not exist, staging fails, or
/// Terrane publication fails.
#[allow(clippy::too_many_arguments)]
pub fn publish_snapshot_to_terrane(
    id: u64,
    snap_name: &str,
    base: &str,
    dest_ref: &str,
    domain: &str,
    policy: &TerranePolicy,
    author: &str,
) -> Result<PublishedCommit, String> {
    let snap_dir = PathBuf::from(Item::Snapshot(snap_name).path(id));
    if !snap_dir.is_dir() {
        return Err(format!("snapshot `{snap_name}` not found on sandbox {id}"));
    }

    let roots_path = snap_dir.join("roots.json");
    let roots: Vec<String> = if roots_path.is_file() {
        let raw = fs::read_to_string(&roots_path)
            .map_err(|e| format!("read snapshot roots.json: {e}"))?;
        serde_json::from_str(&raw).map_err(|e| format!("parse snapshot roots.json: {e}"))?
    } else {
        Vec::new()
    };

    let stage_dir = PathBuf::from(sandbox_dir(id)).join(format!(
        ".snap-publish-{snap_name}-{}.tmp",
        std::process::id()
    ));
    if stage_dir.exists() {
        make_tree_removable(&stage_dir);
        let _ = fs::remove_dir_all(&stage_dir);
    }

    let created = now_unix_secs();
    let res = (|| -> Result<PublishedCommit, String> {
        let _meta = stage_snapshot_tree(&snap_dir, base, &roots, created, &stage_dir)?;
        let message = format!("sandbox {id} snapshot {snap_name}");
        publish_dir_to_terrane(
            &policy.store,
            domain,
            dest_ref,
            &stage_dir,
            author,
            &message,
        )
    })();

    make_tree_removable(&stage_dir);
    let _ = fs::remove_dir_all(&stage_dir);
    res
}

/// Replays `upper-meta.json` onto an extracted `upper/` directory under strict
/// Linux `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)` containment.
///
/// Validates every path before mutating the filesystem, recreates overlayfs
/// whiteouts (`S_IFCHR(0, 0)`), sets `trusted.overlay.opaque = "y"` on opaque
/// directories, restores ownership when running as root, and restores file and
/// directory permission bits (directories bottom-up).
///
/// # Errors
/// Returns an error string if the schema does not match, any path attempts
/// traversal or symlink escape, or replaying a whiteout/xattr/permission fails.
pub fn replay_upper_meta(upper_dir: &Path, meta: &UpperMeta) -> Result<(), String> {
    if meta.schema != SNAPSHOT_SCHEMA {
        return Err(format!(
            "unsupported upper-meta schema `{}` (expected `{SNAPSHOT_SCHEMA}`)",
            meta.schema
        ));
    }

    let root_fd = open_dir_nofollow(upper_dir)
        .map_err(|e| format!("open upper dir {}: {e}", upper_dir.display()))?;

    // Pass 1 (fail-closed validation): parse every path, validate guest
    // userns uid/gid bounds (`0..UID_SPAN`), and verify containment beneath
    // `upper_dir` via `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)`.
    let mut validated: Vec<(Vec<&str>, &UpperMetaEntry)> = Vec::with_capacity(meta.entries.len());
    for entry in &meta.entries {
        if u64::from(entry.uid) >= UID_SPAN || u64::from(entry.gid) >= UID_SPAN {
            return Err(format!(
                "upper-meta entry `{}` has out-of-range uid/gid ({}:{}, must be < {UID_SPAN})",
                entry.path, entry.uid, entry.gid
            ));
        }
        let segments = validate_relative_meta_path(&entry.path)?;
        let (leaf, parent_segs) = segments
            .split_last()
            .ok_or_else(|| format!("empty upper-meta path `{}`", entry.path))?;
        let parent_fd = open_parent_dir_beneath(root_fd.as_fd(), parent_segs).map_err(|e| {
            format!(
                "resolve parent for upper-meta entry `{}` beneath upper/: {e}",
                entry.path
            )
        })?;
        let c_leaf =
            CString::new(*leaf).map_err(|_| format!("NUL in upper-meta path `{}`", entry.path))?;
        if !entry.whiteout {
            // Confirm target exists strictly beneath `parent_fd` without traversing symlinks.
            let _probe = openat2_beneath_nofollow(
                parent_fd.as_fd(),
                &c_leaf,
                libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
            .map_err(|e| {
                format!(
                    "verify upper-meta target `{}` beneath upper/: {e}",
                    entry.path
                )
            })?;
        }
        validated.push((segments, entry));
    }

    // SAFETY: `geteuid` is always safe and side-effect free.
    let is_root = unsafe { libc::geteuid() } == 0;
    let mut deferred_dir_modes: Vec<(Vec<&str>, u32)> = Vec::new();

    // Pass 2: apply whiteouts, opaque xattrs, ownership, and non-directory modes.
    for (segments, entry) in validated {
        let Some((leaf, parent_segs)) = segments.split_last() else {
            continue;
        };
        let parent_fd = open_parent_dir_beneath(root_fd.as_fd(), parent_segs)
            .map_err(|e| format!("open parent for `{}`: {e}", entry.path))?;
        let c_leaf =
            CString::new(*leaf).map_err(|_| format!("NUL in upper-meta path `{}`", entry.path))?;
        // Strip S_ISUID (0o4000) and S_ISGID (0o2000) unconditionally on
        // restore so untrusted snapshots cannot introduce setuid/setgid files.
        let perm_mode = entry.mode & 0o1777;

        if entry.whiteout {
            // Recreate overlayfs whiteout character device (major 0, minor 0).
            let dev = libc::makedev(0, 0);
            // SAFETY: `parent_fd` is a validated directory FD strictly beneath
            // `upper_dir`, and `c_leaf` is a single non-dot filename.
            let rc = unsafe {
                libc::mknodat(
                    parent_fd.as_raw_fd(),
                    c_leaf.as_ptr(),
                    libc::S_IFCHR | perm_mode,
                    dev,
                )
            };
            if rc != 0 {
                let err = io::Error::last_os_error();
                return Err(format!(
                    "recreate overlayfs whiteout `{}` via mknodat(0,0): {err}",
                    entry.path
                ));
            }
            if is_root {
                // SAFETY: Valid directory FD and NUL-terminated single leaf name.
                let chown_rc = unsafe {
                    libc::fchownat(
                        parent_fd.as_raw_fd(),
                        c_leaf.as_ptr(),
                        entry.uid,
                        entry.gid,
                        libc::AT_SYMLINK_NOFOLLOW,
                    )
                };
                if chown_rc != 0 {
                    let err = io::Error::last_os_error();
                    return Err(format!("fchownat whiteout `{}`: {err}", entry.path));
                }
            }
            continue;
        }

        // Inspect target entry via `fstatat(..., AT_SYMLINK_NOFOLLOW)` on validated `parent_fd`.
        // SAFETY: Zero-initialized `libc::stat` out-buffer.
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: Valid open directory FD and NUL-terminated single leaf name.
        if unsafe {
            libc::fstatat(
                parent_fd.as_raw_fd(),
                c_leaf.as_ptr(),
                &raw mut st,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } != 0
        {
            let err = io::Error::last_os_error();
            return Err(format!("fstatat `{}`: {err}", entry.path));
        }

        let ftype = st.st_mode & libc::S_IFMT;
        if entry.opaque {
            if ftype != libc::S_IFDIR {
                return Err(format!(
                    "upper-meta entry `{}` marked opaque is not a directory",
                    entry.path
                ));
            }
            let dir_fd = openat2_beneath_nofollow(
                parent_fd.as_fd(),
                &c_leaf,
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
            .map_err(|e| format!("open opaque dir `{}`: {e}", entry.path))?;
            set_overlay_opaque_xattr(dir_fd.as_fd())
                .map_err(|e| format!("set trusted.overlay.opaque on `{}`: {e}", entry.path))?;
        }

        if is_root {
            // SAFETY: Valid open directory FD and NUL-terminated single leaf name.
            let chown_rc = unsafe {
                libc::fchownat(
                    parent_fd.as_raw_fd(),
                    c_leaf.as_ptr(),
                    entry.uid,
                    entry.gid,
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            };
            if chown_rc != 0 {
                let err = io::Error::last_os_error();
                return Err(format!("fchownat `{}`: {err}", entry.path));
            }
        }

        if ftype == libc::S_IFDIR {
            deferred_dir_modes.push((segments, perm_mode));
        } else if ftype == libc::S_IFREG {
            // SAFETY: Valid open directory FD, regular file leaf verified above.
            let chmod_rc =
                unsafe { libc::fchmodat(parent_fd.as_raw_fd(), c_leaf.as_ptr(), perm_mode, 0) };
            if chmod_rc != 0 {
                let err = io::Error::last_os_error();
                return Err(format!("fchmodat file `{}`: {err}", entry.path));
            }
        }
    }

    // Pass 3: restore directory modes bottom-up (deepest paths first) so
    // read-only parent directories never block child updates.
    deferred_dir_modes.sort_by_key(|(segs, _)| std::cmp::Reverse(segs.len()));
    for (segments, perm_mode) in deferred_dir_modes {
        let Some((leaf, parent_segs)) = segments.split_last() else {
            continue;
        };
        let parent_fd = open_parent_dir_beneath(root_fd.as_fd(), parent_segs)
            .map_err(|e| format!("open parent for dir mode `{}`: {e}", segments.join("/")))?;
        let c_leaf =
            CString::new(*leaf).map_err(|_| format!("NUL in dir path `{}`", segments.join("/")))?;
        // SAFETY: Valid directory FD and verified directory leaf beneath `upper_dir`.
        let chmod_rc =
            unsafe { libc::fchmodat(parent_fd.as_raw_fd(), c_leaf.as_ptr(), perm_mode, 0) };
        if chmod_rc != 0 {
            let err = io::Error::last_os_error();
            return Err(format!("fchmodat dir `{}`: {err}", segments.join("/")));
        }
    }

    Ok(())
}

/// Resolves a verified Terrane snapshot commit, materializes `work/` and
/// `upper/` into `target_dir` under strict `openat2(RESOLVE_BENEATH)` checks,
/// validates `manifest.json`, and replays `upper-meta.json`.
///
/// # Errors
/// Returns an error string if Terrane resolution/verification fails, the
/// snapshot manifest or metadata is invalid, any path escapes the staging root,
/// or replaying overlayfs metadata fails.
pub fn restore_snapshot_from_terrane(
    id: u64,
    src_ref: &str,
    domain: &str,
    policy: &TerranePolicy,
    target_dir: &Path,
) -> Result<TerraneSnapshotManifest, String> {
    if policy.store.is_empty() {
        return Err("Terrane snapshot restore requires policy.terrane.store".to_string());
    }
    if policy.issuers.is_empty() {
        return Err(
            "Terrane snapshot restore requires non-empty policy.terrane.issuers".to_string(),
        );
    }

    let resolved =
        resolve_terrane_tree_verified(&policy.store, domain, src_ref, "", &policy.issuers, true)
            .map_err(|e| format!("resolve Terrane snapshot `{src_ref}` for sandbox {id}: {e}"))?;

    fs::create_dir_all(target_dir)
        .map_err(|e| format!("create restore target dir {}: {e}", target_dir.display()))?;
    let stage_dir = target_dir.join(format!(".terrane-stage-{}", std::process::id()));
    if stage_dir.exists() {
        make_tree_removable(&stage_dir);
        let _ = fs::remove_dir_all(&stage_dir);
    }

    let res = (|| -> Result<TerraneSnapshotManifest, String> {
        materialize_terrane_tree(&resolved, &stage_dir, None)
            .map_err(|e| format!("materialize Terrane snapshot `{src_ref}`: {e}"))?;

        let stage_fd =
            open_dir_nofollow(&stage_dir).map_err(|e| format!("open snapshot stage dir: {e}"))?;

        let manifest_bytes = read_file_beneath_nofollow(stage_fd.as_fd(), "manifest.json")
            .map_err(|e| format!("read snapshot manifest.json: {e}"))?;
        let manifest: TerraneSnapshotManifest = serde_json::from_slice(&manifest_bytes)
            .map_err(|e| format!("parse snapshot manifest.json: {e}"))?;
        if manifest.schema != SNAPSHOT_SCHEMA {
            return Err(format!(
                "unsupported snapshot manifest schema `{}` (expected `{SNAPSHOT_SCHEMA}`)",
                manifest.schema
            ));
        }
        if !valid_base(&manifest.base) {
            return Err(format!(
                "invalid base `{}` in snapshot manifest.json",
                manifest.base
            ));
        }
        for root in &manifest.roots {
            if !valid_store_path(root) {
                return Err(format!(
                    "invalid store root `{root}` in snapshot manifest.json"
                ));
            }
        }

        let meta_bytes = read_file_beneath_nofollow(stage_fd.as_fd(), "upper-meta.json")
            .map_err(|e| format!("read snapshot upper-meta.json: {e}"))?;
        let upper_meta: UpperMeta = serde_json::from_slice(&meta_bytes)
            .map_err(|e| format!("parse snapshot upper-meta.json: {e}"))?;

        // Verify `work/` and `upper/` are real directories strictly beneath `stage_dir`.
        for sub in ["work", "upper"] {
            let c_sub =
                CString::new(sub).map_err(|_| format!("invalid snapshot subdir `{sub}`"))?;
            let _fd = openat2_beneath_nofollow(
                stage_fd.as_fd(),
                &c_sub,
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
            .map_err(|e| format!("verify snapshot `{sub}/` directory: {e}"))?;
        }

        let staged_upper = stage_dir.join("upper");
        let staged_work = stage_dir.join("work");
        replay_upper_meta(&staged_upper, &upper_meta)?;

        swap_restored_dirs(target_dir, &staged_upper, &staged_work)?;

        Ok(manifest)
    })();

    if stage_dir.exists() {
        make_tree_removable(&stage_dir);
        let _ = fs::remove_dir_all(&stage_dir);
    }
    res
}

/// Atomically swaps two existing paths via Linux `renameat2(RENAME_EXCHANGE)`.
fn rename_exchange(a: &Path, b: &Path) -> io::Result<()> {
    const RENAME_EXCHANGE: libc::c_uint = 2;
    let c_a = CString::new(a.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL byte in swap path"))?;
    let c_b = CString::new(b.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL byte in swap path"))?;
    // SAFETY: Linux `renameat2(2)` with valid NUL-terminated paths and `RENAME_EXCHANGE`.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            libc::AT_FDCWD,
            c_a.as_ptr(),
            libc::AT_FDCWD,
            c_b.as_ptr(),
            RENAME_EXCHANGE,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Atomically swaps staged `upper/` and `work/` into `target_dir`.
///
/// Validates both staged directories before mutating the destination. When both
/// target directories already exist, uses Linux `renameat2(RENAME_EXCHANGE)` so
/// neither `upper/` nor `work/` is ever absent during the swap, rolling back
/// the first exchange atomically if the second fails. Falls back to verified
/// backup-and-rollback renames for fresh restores or filesystems without
/// `RENAME_EXCHANGE`.
fn swap_restored_dirs(
    target_dir: &Path,
    staged_upper: &Path,
    staged_work: &Path,
) -> Result<(), String> {
    if !fs::symlink_metadata(staged_upper).is_ok_and(|m| m.file_type().is_dir()) {
        return Err(format!(
            "staged upper directory `{}` is missing or not a directory",
            staged_upper.display()
        ));
    }
    if !fs::symlink_metadata(staged_work).is_ok_and(|m| m.file_type().is_dir()) {
        return Err(format!(
            "staged work directory `{}` is missing or not a directory",
            staged_work.display()
        ));
    }

    let out_upper = target_dir.join("upper");
    let out_work = target_dir.join("work");
    let had_upper = fs::symlink_metadata(&out_upper).is_ok();
    let had_work = fs::symlink_metadata(&out_work).is_ok();

    // Fast atomic path: when both destinations exist, `RENAME_EXCHANGE` swaps
    // in-place with zero missing-directory window and atomic single-syscall rollback.
    if had_upper && had_work {
        match rename_exchange(staged_upper, &out_upper) {
            Ok(()) => match rename_exchange(staged_work, &out_work) {
                Ok(()) => {
                    // Old `upper/` and `work/` now live at `staged_upper` / `staged_work`.
                    for old in [staged_upper, staged_work] {
                        make_tree_removable(old);
                        let _ = fs::remove_dir_all(old);
                    }
                    return Ok(());
                }
                Err(err) => {
                    let _ = rename_exchange(staged_upper, &out_upper);
                    return Err(format!("atomically exchange work/ into target: {err}"));
                }
            },
            Err(err)
                if matches!(
                    err.raw_os_error(),
                    Some(libc::ENOSYS | libc::EINVAL | libc::EOPNOTSUPP)
                ) =>
            {
                // Fall through to backup-and-rollback rename path on filesystems
                // that do not support `RENAME_EXCHANGE`.
            }
            Err(err) => {
                return Err(format!("atomically exchange upper/ into target: {err}"));
            }
        }
    }

    let pid = std::process::id();
    let backup_upper = target_dir.join(format!(".terrane-old-upper-{pid}"));
    let backup_work = target_dir.join(format!(".terrane-old-work-{pid}"));

    for stale in [&backup_upper, &backup_work] {
        if fs::symlink_metadata(stale).is_ok() {
            make_tree_removable(stale);
            let _ = fs::remove_dir_all(stale);
        }
    }

    if had_upper {
        fs::rename(&out_upper, &backup_upper)
            .map_err(|e| format!("backup existing upper/ before restore: {e}"))?;
    }

    if had_work && let Err(err) = fs::rename(&out_work, &backup_work) {
        if had_upper {
            let _ = fs::rename(&backup_upper, &out_upper);
        }
        return Err(format!("backup existing work/ before restore: {err}"));
    }

    if let Err(err) = fs::rename(staged_upper, &out_upper) {
        if had_work {
            let _ = fs::rename(&backup_work, &out_work);
        }
        if had_upper {
            let _ = fs::rename(&backup_upper, &out_upper);
        }
        return Err(format!("move restored upper/ to target: {err}"));
    }

    if let Err(err) = fs::rename(staged_work, &out_work) {
        let _ = fs::rename(&out_upper, staged_upper);
        if had_upper {
            let _ = fs::rename(&backup_upper, &out_upper);
        }
        if had_work {
            let _ = fs::rename(&backup_work, &out_work);
        }
        return Err(format!("move restored work/ to target: {err}"));
    }

    for backup in [&backup_upper, &backup_work] {
        if fs::symlink_metadata(backup).is_ok() {
            make_tree_removable(backup);
            let _ = fs::remove_dir_all(backup);
        }
    }

    Ok(())
}

fn stage_upper_recursive(
    src_dir: &Path,
    dst_dir: &Path,
    rel_prefix: &str,
    entries: &mut Vec<UpperMetaEntry>,
) -> Result<(), String> {
    let mut children: Vec<(String, PathBuf)> = Vec::new();
    for entry in
        fs::read_dir(src_dir).map_err(|e| format!("read upper dir {}: {e}", src_dir.display()))?
    {
        let entry = entry.map_err(|e| format!("read upper entry: {e}"))?;
        let fname = entry.file_name();
        let Some(name_str) = fname.to_str() else {
            return Err(format!(
                "non-UTF-8 filename in snapshot upper layer under `{}`",
                src_dir.display()
            ));
        };
        children.push((name_str.to_string(), entry.path()));
    }
    children.sort_by(|a, b| a.0.cmp(&b.0));

    for (name, src_path) in children {
        let rel_path = if rel_prefix.is_empty() {
            name.clone()
        } else {
            format!("{rel_prefix}/{name}")
        };
        let meta = fs::symlink_metadata(&src_path)
            .map_err(|e| format!("lstat {}: {e}", src_path.display()))?;
        let raw_mode = meta.mode();
        let ftype = raw_mode & libc::S_IFMT;
        let perm_mode = raw_mode & 0o7777;
        let uid = meta.uid();
        let gid = meta.gid();
        let dst_path = dst_dir.join(&name);

        if ftype == libc::S_IFCHR {
            let rdev = meta.rdev();
            if libc::major(rdev) == 0 && libc::minor(rdev) == 0 {
                entries.push(UpperMetaEntry {
                    path: rel_path,
                    whiteout: true,
                    opaque: false,
                    uid,
                    gid,
                    mode: perm_mode,
                });
            }
            // Strip all character device nodes from staged Terrane tree.
            continue;
        }

        if ftype == libc::S_IFDIR {
            let opaque = has_overlay_opaque_xattr(&src_path);
            entries.push(UpperMetaEntry {
                path: rel_path.clone(),
                whiteout: false,
                opaque,
                uid,
                gid,
                mode: perm_mode,
            });
            fs::create_dir_all(&dst_path)
                .map_err(|e| format!("create staged upper dir {}: {e}", dst_path.display()))?;
            let _ = fs::set_permissions(&dst_path, fs::Permissions::from_mode(0o755));
            stage_upper_recursive(&src_path, &dst_path, &rel_path, entries)?;
        } else if ftype == libc::S_IFREG {
            entries.push(UpperMetaEntry {
                path: rel_path,
                whiteout: false,
                opaque: false,
                uid,
                gid,
                mode: perm_mode,
            });
            fs::copy(&src_path, &dst_path)
                .map_err(|e| format!("copy staged upper file {}: {e}", src_path.display()))?;
            let staged_mode = if (perm_mode & 0o111) != 0 {
                0o755
            } else {
                0o644
            };
            let _ = fs::set_permissions(&dst_path, fs::Permissions::from_mode(staged_mode));
        } else if ftype == libc::S_IFLNK {
            entries.push(UpperMetaEntry {
                path: rel_path,
                whiteout: false,
                opaque: false,
                uid,
                gid,
                mode: perm_mode,
            });
            let target = fs::read_link(&src_path)
                .map_err(|e| format!("readlink {}: {e}", src_path.display()))?;
            std::os::unix::fs::symlink(&target, &dst_path)
                .map_err(|e| format!("symlink {}: {e}", dst_path.display()))?;
        }
        // Other special files (block devices, FIFOs, sockets) are stripped.
    }

    Ok(())
}

fn copy_nar_sanitized_dir(src_dir: &Path, dst_dir: &Path) -> Result<(), String> {
    let mut children: Vec<(String, PathBuf)> = Vec::new();
    for entry in
        fs::read_dir(src_dir).map_err(|e| format!("read work dir {}: {e}", src_dir.display()))?
    {
        let entry = entry.map_err(|e| format!("read work entry: {e}"))?;
        let fname = entry.file_name();
        let Some(name_str) = fname.to_str() else {
            return Err(format!(
                "non-UTF-8 filename in snapshot work tree under `{}`",
                src_dir.display()
            ));
        };
        children.push((name_str.to_string(), entry.path()));
    }
    children.sort_by(|a, b| a.0.cmp(&b.0));

    for (name, src_path) in children {
        let meta = fs::symlink_metadata(&src_path)
            .map_err(|e| format!("lstat {}: {e}", src_path.display()))?;
        let ftype = meta.mode() & libc::S_IFMT;
        let dst_path = dst_dir.join(&name);

        if ftype == libc::S_IFDIR {
            fs::create_dir_all(&dst_path)
                .map_err(|e| format!("create staged work dir {}: {e}", dst_path.display()))?;
            let _ = fs::set_permissions(&dst_path, fs::Permissions::from_mode(0o755));
            copy_nar_sanitized_dir(&src_path, &dst_path)?;
        } else if ftype == libc::S_IFREG {
            fs::copy(&src_path, &dst_path)
                .map_err(|e| format!("copy staged work file {}: {e}", src_path.display()))?;
            let staged_mode = if (meta.mode() & 0o111) != 0 {
                0o755
            } else {
                0o644
            };
            let _ = fs::set_permissions(&dst_path, fs::Permissions::from_mode(staged_mode));
        } else if ftype == libc::S_IFLNK {
            let target = fs::read_link(&src_path)
                .map_err(|e| format!("readlink {}: {e}", src_path.display()))?;
            std::os::unix::fs::symlink(&target, &dst_path)
                .map_err(|e| format!("symlink {}: {e}", dst_path.display()))?;
        }
    }

    Ok(())
}

fn has_overlay_opaque_xattr(path: &Path) -> bool {
    let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    let name = c"trusted.overlay.opaque";
    let mut buf = [0u8; 8];
    // SAFETY: `c_path` and `name` are NUL-terminated C strings and `buf` is a
    // valid writable buffer of `buf.len()` bytes for `lgetxattr(2)`.
    let n = unsafe {
        libc::lgetxattr(
            c_path.as_ptr(),
            name.as_ptr(),
            buf.as_mut_ptr().cast(),
            buf.len(),
        )
    };
    n == 1 && buf[0] == b'y'
}

fn set_overlay_opaque_xattr(dir_fd: BorrowedFd<'_>) -> io::Result<()> {
    let name = c"trusted.overlay.opaque";
    let val = b"y";
    // SAFETY: `dir_fd` is a valid open directory FD, `name` is NUL-terminated,
    // and `val` points to 1 valid byte.
    let rc = unsafe {
        libc::fsetxattr(
            dir_fd.as_raw_fd(),
            name.as_ptr(),
            val.as_ptr().cast(),
            val.len(),
            0,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn open_dir_nofollow(path: &Path) -> io::Result<OwnedFd> {
    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in directory path"))?;
    // SAFETY: Opening existing directory with `O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`.
    let fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `open` returned a valid newly opened descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn openat2_beneath_nofollow(
    dir_fd: BorrowedFd<'_>,
    c_rel: &CString,
    flags: libc::c_int,
) -> io::Result<OwnedFd> {
    let how = OpenHow {
        flags: u64::from(flags as u32),
        mode: 0,
        resolve: RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS,
    };
    // SAFETY: Raw Linux `openat2(2)` syscall with valid `OpenHow` struct and size.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            dir_fd.as_raw_fd(),
            c_rel.as_ptr(),
            &raw const how,
            std::mem::size_of::<OpenHow>(),
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `openat2` returned a valid newly opened descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(fd as RawFd) })
}

fn open_parent_dir_beneath(root_fd: BorrowedFd<'_>, parent_segs: &[&str]) -> io::Result<OwnedFd> {
    let rel = if parent_segs.is_empty() {
        ".".to_string()
    } else {
        parent_segs.join("/")
    };
    let c_rel = CString::new(rel)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in parent path"))?;
    openat2_beneath_nofollow(
        root_fd,
        &c_rel,
        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
    )
}

fn read_file_beneath_nofollow(root_fd: BorrowedFd<'_>, rel: &str) -> io::Result<Vec<u8>> {
    let c_rel = CString::new(rel)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in file path"))?;
    let fd = openat2_beneath_nofollow(
        root_fd,
        &c_rel,
        libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
    )?;
    let file = File::from(fd);
    let mut data = Vec::new();
    Read::take(file, (MAX_META_JSON_BYTES + 1) as u64).read_to_end(&mut data)?;
    if data.len() > MAX_META_JSON_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("snapshot metadata `{rel}` exceeds {MAX_META_JSON_BYTES} bytes"),
        ));
    }
    Ok(data)
}

fn make_tree_removable(dir: &Path) {
    let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if let Ok(meta) = fs::symlink_metadata(&p)
            && meta.file_type().is_dir()
        {
            make_tree_removable(&p);
        }
    }
}

fn now_unix_secs() -> u64 {
    #[allow(clippy::disallowed_methods)]
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn temp_dir(prefix: &str) -> PathBuf {
        let n = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "aos-sbx-snap-terrane-{prefix}-{}-{n}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn validate_relative_meta_path_accepts_clean_and_rejects_escapes() {
        assert_eq!(
            validate_relative_meta_path("etc/hosts").unwrap(),
            vec!["etc", "hosts"]
        );
        assert_eq!(validate_relative_meta_path("file").unwrap(), vec!["file"]);

        for bad in [
            "",
            "/etc/hosts",
            "etc/",
            "etc//hosts",
            ".",
            "..",
            "etc/../shadow",
            "etc/./hosts",
            "../escape",
            "a\0b",
        ] {
            assert!(
                validate_relative_meta_path(bad).is_err(),
                "expected `{bad}` to be rejected"
            );
        }
    }

    #[test]
    fn upper_meta_json_roundtrips_whiteout_opaque_and_modes() {
        let meta = UpperMeta {
            schema: SNAPSHOT_SCHEMA.to_string(),
            entries: vec![
                UpperMetaEntry {
                    path: "etc/removed".to_string(),
                    whiteout: true,
                    opaque: false,
                    uid: 0,
                    gid: 0,
                    mode: 0,
                },
                UpperMetaEntry {
                    path: "var/cache".to_string(),
                    whiteout: false,
                    opaque: true,
                    uid: 0,
                    gid: 0,
                    mode: 0o755,
                },
                UpperMetaEntry {
                    path: "usr/local/bin/tool".to_string(),
                    whiteout: false,
                    opaque: false,
                    uid: 1000,
                    gid: 1000,
                    mode: 0o750,
                },
            ],
        };

        let encoded = serde_json::to_string(&meta).unwrap();
        let decoded: UpperMeta = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded, meta);
    }

    #[test]
    fn replay_upper_meta_rejects_dotdot_and_symlink_escape() {
        let root = temp_dir("escape");
        let upper = root.join("upper");
        let outside = root.join("outside");
        fs::create_dir_all(&upper).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("secret"), b"nope").unwrap();
        std::os::unix::fs::symlink(&outside, upper.join("link")).unwrap();

        let dotdot_meta = UpperMeta {
            schema: SNAPSHOT_SCHEMA.to_string(),
            entries: vec![UpperMetaEntry {
                path: "../outside/secret".to_string(),
                whiteout: false,
                opaque: false,
                uid: 0,
                gid: 0,
                mode: 0o600,
            }],
        };
        assert!(replay_upper_meta(&upper, &dotdot_meta).is_err());

        // Symlink escape through `upper/link/secret` MUST be rejected by
        // `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)`.
        let symlink_meta = UpperMeta {
            schema: SNAPSHOT_SCHEMA.to_string(),
            entries: vec![UpperMetaEntry {
                path: "link/secret".to_string(),
                whiteout: false,
                opaque: false,
                uid: 0,
                gid: 0,
                mode: 0o600,
            }],
        };
        assert!(replay_upper_meta(&upper, &symlink_meta).is_err());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn stage_publish_and_restore_terrane_snapshot_roundtrip() {
        let root = temp_dir("roundtrip");
        let store_dir = root.join("store");
        let snap_dir = root.join("snap");
        let stage_dir = root.join("stage");
        let target_dir = root.join("restored");

        fs::create_dir_all(snap_dir.join("upper/etc")).unwrap();
        fs::create_dir_all(snap_dir.join("work/src")).unwrap();
        fs::write(snap_dir.join("upper/etc/app.conf"), b"mode=prod\n").unwrap();
        fs::set_permissions(
            snap_dir.join("upper/etc/app.conf"),
            fs::Permissions::from_mode(0o640),
        )
        .unwrap();
        fs::write(snap_dir.join("work/src/main.rs"), b"fn main() {}\n").unwrap();

        let base = "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-aos-sandbox-base";
        let roots = vec!["/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-ripgrep".to_string()];
        let meta = stage_snapshot_tree(&snap_dir, base, &roots, 1_735_689_600, &stage_dir).unwrap();
        assert_eq!(meta.schema, SNAPSHOT_SCHEMA);
        assert!(
            meta.entries
                .iter()
                .any(|e| e.path == "etc/app.conf" && e.mode == 0o640 && !e.whiteout && !e.opaque)
        );

        let key_path = root.join("signer.key");
        let signing_key = crate::terrane_bridge::load_or_create_signing_key_at(&key_path).unwrap();
        let issuer_hex = terrane_core::ident::hex_encode(&signing_key.verifying_key().to_bytes());

        let store_url = format!("file://{}", store_dir.display());
        let published = crate::terrane_bridge::publish_dir_to_terrane_with_key(
            &store_url,
            "public",
            "heads/snap-v1",
            &stage_dir,
            "test:uid:0",
            "roundtrip snapshot",
            &signing_key,
        )
        .unwrap();
        assert!(published.commit.starts_with("blake3:"));

        // Empty `policy.issuers` must fail closed.
        let empty_policy = TerranePolicy {
            enabled: true,
            store: store_url.clone(),
            ipc_dir: String::new(),
            domains: vec!["public".to_string()],
            issuers: Vec::new(),
        };
        assert!(
            restore_snapshot_from_terrane(7, "heads/snap-v1", "public", &empty_policy, &target_dir)
                .is_err(),
            "empty policy.issuers must fail closed on snapshot restore"
        );

        let policy = TerranePolicy {
            enabled: true,
            store: store_url,
            ipc_dir: String::new(),
            domains: vec!["public".to_string()],
            issuers: vec![issuer_hex],
        };
        let manifest =
            restore_snapshot_from_terrane(7, "heads/snap-v1", "public", &policy, &target_dir)
                .unwrap();
        assert_eq!(manifest.schema, SNAPSHOT_SCHEMA);
        assert_eq!(manifest.base, base);
        assert_eq!(manifest.roots, roots);
        assert_eq!(manifest.created, 1_735_689_600);

        let restored_conf = target_dir.join("upper/etc/app.conf");
        assert_eq!(fs::read(&restored_conf).unwrap(), b"mode=prod\n");
        assert_eq!(
            fs::symlink_metadata(&restored_conf).unwrap().mode() & 0o7777,
            0o640
        );
        assert_eq!(
            fs::read(target_dir.join("work/src/main.rs")).unwrap(),
            b"fn main() {}\n"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn replay_upper_meta_strips_setuid_setgid_and_rejects_out_of_range_ids() {
        let root = temp_dir("sec");
        let upper = root.join("upper");
        fs::create_dir_all(upper.join("bin")).unwrap();
        fs::create_dir_all(upper.join("tmp")).unwrap();
        fs::write(upper.join("bin/suid"), b"binary").unwrap();

        // Out-of-range UID (>= UID_SPAN = 65536) must fail closed before mutating anything.
        let bad_uid_meta = UpperMeta {
            schema: SNAPSHOT_SCHEMA.to_string(),
            entries: vec![UpperMetaEntry {
                path: "bin/suid".to_string(),
                whiteout: false,
                opaque: false,
                uid: 65_536,
                gid: 0,
                mode: 0o755,
            }],
        };
        assert!(replay_upper_meta(&upper, &bad_uid_meta).is_err());

        // Out-of-range GID (>= UID_SPAN = 65536) must also fail closed.
        let bad_gid_meta = UpperMeta {
            schema: SNAPSHOT_SCHEMA.to_string(),
            entries: vec![UpperMetaEntry {
                path: "bin/suid".to_string(),
                whiteout: false,
                opaque: false,
                uid: 0,
                gid: 100_000,
                mode: 0o755,
            }],
        };
        assert!(replay_upper_meta(&upper, &bad_gid_meta).is_err());

        // S_ISUID (0o4000) and S_ISGID (0o2000) must be stripped while sticky (0o1000) survives.
        let suid_meta = UpperMeta {
            schema: SNAPSHOT_SCHEMA.to_string(),
            entries: vec![
                UpperMetaEntry {
                    path: "bin/suid".to_string(),
                    whiteout: false,
                    opaque: false,
                    uid: 0,
                    gid: 0,
                    mode: 0o6755,
                },
                UpperMetaEntry {
                    path: "tmp".to_string(),
                    whiteout: false,
                    opaque: false,
                    uid: 0,
                    gid: 0,
                    mode: 0o7777,
                },
            ],
        };
        let res = replay_upper_meta(&upper, &suid_meta);
        assert!(res.is_ok(), "replay suid_meta failed: {res:?}");
        let suid_mode = fs::symlink_metadata(upper.join("bin/suid"))
            .map(|m| m.mode() & 0o7777)
            .ok();
        assert_eq!(
            suid_mode,
            Some(0o0755),
            "S_ISUID and S_ISGID must be stripped on restored files"
        );
        let tmp_mode = fs::symlink_metadata(upper.join("tmp"))
            .map(|m| m.mode() & 0o7777)
            .ok();
        assert_eq!(
            tmp_mode,
            Some(0o1777),
            "S_ISUID and S_ISGID must be stripped on restored directories while preserving sticky bit"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn swap_restored_dirs_rolls_back_on_second_rename_failure() {
        let root = temp_dir("atomic-swap");
        let target = root.join("target");
        let stage = root.join("stage");
        assert!(fs::create_dir_all(target.join("upper")).is_ok());
        assert!(fs::create_dir_all(target.join("work")).is_ok());
        assert!(fs::write(target.join("upper/old.txt"), b"original-upper").is_ok());
        assert!(fs::write(target.join("work/old.txt"), b"original-work").is_ok());

        assert!(fs::create_dir_all(stage.join("upper")).is_ok());
        assert!(fs::write(stage.join("upper/new.txt"), b"new-upper").is_ok());
        // Intentionally omit `stage/work` so the second rename fails!
        let err = swap_restored_dirs(&target, &stage.join("upper"), &stage.join("work"));
        assert!(err.is_err());

        // Prior target upper/ and work/ must be completely restored intact.
        assert_eq!(
            fs::read(target.join("upper/old.txt")).ok().as_deref(),
            Some(b"original-upper".as_slice())
        );
        assert_eq!(
            fs::read(target.join("work/old.txt")).ok().as_deref(),
            Some(b"original-work".as_slice())
        );
        assert!(!target.join("upper/new.txt").exists());

        let _ = fs::remove_dir_all(&root);
    }
}
