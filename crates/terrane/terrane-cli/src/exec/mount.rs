//! Linux mount, unmount, and writable overlayfs state management for
//! `terrane mount`, `terrane unmount`, and writable-mount `terrane commit`.
//!
//! # Writable mount state format
//!
//! ```text
//! <mountpoint>.terrane-state/
//!   state.json         JSON metadata validated as strict-child paths under the state dir
//!   lower/             read-only FUSE or composefs lower layer
//!   upper/             overlayfs writable upper directory
//!   work/              overlayfs work directory
//! ```

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs::{self, File};
use std::io::Read as _;
use std::os::fd::BorrowedFd;
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};

use rustix::fs::{CWD, FileType, Mode, OFlags, fstat, openat};
use serde_json::{Value, json};
use terrane_core::base::{ContentRef, Digest, Kind};
use terrane_core::ident::{file_id, format_digest};
use terrane_core::tree::Node;
use terrane_format::manifest::{read_file, store_file};
use terrane_index::{IndexBuilder, IndexView};
use terrane_jobs::pack_cache::{GatewayPackCache, atomic_write_bytes};
use terrane_mount::composefs;
use terrane_mount::linux::{
    detach_top_mount, mount_erofs_image, mount_overlay, run_mkcomposefs, scan_upper_dir,
};
use terrane_mount::overlay;
use terrane_pack::{PackBody, PackCodec};

use super::store::{AuthCreds, StoreHandle, resolve_view_tree};
use super::{CliError, render_path_bytes, require_store_raw, selected_domain, selected_selector};
use crate::parser::{Failure, Invocation, Rev, parse_view};

fn append_path_suffix(path: &Path, suffix: &str) -> PathBuf {
    let trimmed = path
        .to_str()
        .map(|s| s.trim_end_matches('/'))
        .filter(|s| !s.is_empty());
    let mut os = match trimmed {
        Some(s) => OsString::from(s),
        None => path.as_os_str().to_os_string(),
    };
    os.push(suffix);
    PathBuf::from(os)
}

/// Returns the sibling state directory (`<mountpoint>.terrane-state`) used for
/// writable overlayfs mounts.
#[must_use]
pub fn writable_mount_state_dir(mountpoint: &Path) -> PathBuf {
    append_path_suffix(mountpoint, ".terrane-state")
}

/// Returns the JSON state file path (`<mountpoint>.terrane-state/state.json`)
/// recorded alongside a writable Terrane overlayfs mount.
#[must_use]
pub fn writable_mount_state_path(mountpoint: &Path) -> PathBuf {
    writable_mount_state_dir(mountpoint).join("state.json")
}

pub(super) fn resolve_mountpoint_for_lookup(path: &Path) -> PathBuf {
    fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

fn validate_strict_child(parent: &Path, child: &Path, label: &str) -> Result<(), CliError> {
    if !child.is_absolute() {
        return Err(CliError::new(
            Failure::Corrupt,
            format!(
                "mount state `{label}` path must be absolute: {}",
                child.display()
            ),
        ));
    }
    if child
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(CliError::new(
            Failure::Corrupt,
            format!(
                "mount state `{label}` path contains `..`: {}",
                child.display()
            ),
        ));
    }
    let rel = child.strip_prefix(parent).map_err(|_| {
        CliError::new(
            Failure::Corrupt,
            format!(
                "mount state `{label}` path {} is outside {}",
                child.display(),
                parent.display()
            ),
        )
    })?;
    if rel.as_os_str().is_empty() {
        return Err(CliError::new(
            Failure::Corrupt,
            format!(
                "mount state `{label}` path must be a strict child of {}",
                parent.display()
            ),
        ));
    }
    if let Ok(meta) = fs::symlink_metadata(child)
        && meta.file_type().is_symlink()
    {
        return Err(CliError::new(
            Failure::Corrupt,
            format!(
                "mount state `{label}` path {} must not be a symlink",
                child.display()
            ),
        ));
    }
    Ok(())
}

pub(super) struct WritableMountState {
    pub(super) store: String,
    pub(super) domain: String,
    pub(super) ref_name: Option<String>,
    pub(super) base_commit: String,
    pub(super) lower: PathBuf,
    pub(super) upper: PathBuf,
    pub(super) work: PathBuf,
    pub(super) index: Option<PathBuf>,
    pub(super) writable: bool,
}

pub(super) fn write_writable_mount_state(
    path: &Path,
    state: &WritableMountState,
) -> Result<(), CliError> {
    let payload = json!({
        "store": state.store,
        "domain": state.domain,
        "ref": state.ref_name,
        "baseCommit": state.base_commit,
        "lower": state.lower.display().to_string(),
        "upper": state.upper.display().to_string(),
        "work": state.work.display().to_string(),
        "index": state.index.as_ref().map(|p| p.display().to_string()),
        "writable": state.writable,
    });
    let bytes = serde_json::to_vec_pretty(&payload)
        .map_err(|err| CliError::new(Failure::Corrupt, format!("encode mount state: {err}")))?;
    atomic_write_bytes(path, &bytes).map_err(|err| {
        CliError::new(
            Failure::Unavailable,
            format!("write mount state {}: {err}", path.display()),
        )
    })
}

pub(super) fn read_writable_mount_state(
    path: &Path,
    expected_state_dir: &Path,
) -> Result<WritableMountState, CliError> {
    let fd = openat(
        CWD,
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|err| {
        CliError::new(
            Failure::Unavailable,
            format!(
                "open mount state {}: {}",
                path.display(),
                std::io::Error::from_raw_os_error(err.raw_os_error())
            ),
        )
    })?;
    let stat = fstat(&fd).map_err(|err| {
        CliError::new(
            Failure::Unavailable,
            format!(
                "stat mount state {}: {}",
                path.display(),
                std::io::Error::from_raw_os_error(err.raw_os_error())
            ),
        )
    })?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
        return Err(CliError::new(
            Failure::Corrupt,
            format!("mount state {} is not a regular file", path.display()),
        ));
    }

    let mut raw = String::new();
    File::from(fd).read_to_string(&mut raw).map_err(|err| {
        CliError::new(
            Failure::Unavailable,
            format!("read mount state {}: {err}", path.display()),
        )
    })?;
    let val: Value = serde_json::from_str(&raw).map_err(|err| {
        CliError::new(
            Failure::Corrupt,
            format!("parse mount state {}: {err}", path.display()),
        )
    })?;
    let req_str = |key: &str| -> Result<String, CliError> {
        val.get(key)
            .and_then(Value::as_str)
            .map(str::to_owned)
            .ok_or_else(|| {
                CliError::new(
                    Failure::Corrupt,
                    format!(
                        "mount state {} missing string field `{key}`",
                        path.display()
                    ),
                )
            })
    };

    let state = WritableMountState {
        store: req_str("store")?,
        domain: req_str("domain")?,
        ref_name: val.get("ref").and_then(Value::as_str).map(str::to_owned),
        base_commit: req_str("baseCommit")?,
        lower: PathBuf::from(req_str("lower")?),
        upper: PathBuf::from(req_str("upper")?),
        work: PathBuf::from(req_str("work")?),
        index: val.get("index").and_then(Value::as_str).map(PathBuf::from),
        writable: val
            .get("writable")
            .and_then(Value::as_bool)
            .unwrap_or(false),
    };
    validate_strict_child(expected_state_dir, &state.lower, "lower")?;
    validate_strict_child(expected_state_dir, &state.upper, "upper")?;
    validate_strict_child(expected_state_dir, &state.work, "work")?;
    Ok(state)
}

fn read_all_from_fd(fd: BorrowedFd<'_>) -> Result<Vec<u8>, std::io::Error> {
    let mut out = Vec::new();
    let mut buf = [0u8; 65_536];
    loop {
        match rustix::io::read(fd, &mut buf) {
            Ok(0) => break,
            Ok(n) => out.extend_from_slice(&buf[..n]),
            Err(rustix::io::Errno::INTR) => continue,
            Err(err) => return Err(std::io::Error::from(err)),
        }
    }
    Ok(out)
}

/// Scans `upper_dir` from a writable overlayfs mount, appends any newly stored
/// file chunk/manifest objects into `content_bodies`, and applies the overlay
/// delta onto `base_tree`.
pub(super) fn scan_writable_overlay_tree(
    upper_dir: &Path,
    base_tree: &Node,
    content_bodies: &mut Vec<PackBody>,
) -> Result<Node, CliError> {
    let layer = scan_upper_dir(upper_dir, |fd, _size| {
        let bytes = read_all_from_fd(fd).map_err(|source| terrane_mount::MountError::Io {
            op: "read(upper file)",
            source,
        })?;
        let (cref, objs) =
            store_file(&bytes).map_err(|err| terrane_mount::MountError::InvalidParameter {
                detail: format!("store upper file: {err}"),
            })?;
        for obj in objs {
            content_bodies.push(PackBody {
                kind: obj.kind,
                id: obj.id,
                codec: PackCodec::Raw,
                stored: obj.body,
            });
        }
        Ok(cref)
    })
    .map_err(|err| match err {
        terrane_mount::MountError::UnexpectedOverlayXattr { .. }
        | terrane_mount::MountError::XattrUnreadable { .. }
        | terrane_mount::MountError::InvalidParameter { .. }
        | terrane_mount::MountError::UnsupportedNodes { .. } => {
            CliError::new(Failure::Refused, err.to_string())
        }
        other => CliError::new(Failure::Unavailable, other.to_string()),
    })?;

    if !overlay::well_named(&layer) {
        return Err(CliError::new(
            Failure::Refused,
            "overlay upper directory contains invalid entry name",
        ));
    }

    overlay::commit(base_tree, &layer).map_err(|bad_paths| {
        let rendered: Vec<String> = bad_paths.iter().map(|p| render_path_bytes(p)).collect();
        CliError::new(
            Failure::Refused,
            format!(
                "overlay upper directory contains unsupported special node(s): {}",
                rendered.join(", ")
            ),
        )
    })
}

fn compute_sealed_file_ids(
    tree: &Node,
    objects: &BTreeMap<Digest, (Kind, Vec<u8>)>,
) -> Result<BTreeMap<ContentRef, Digest>, CliError> {
    let mut sealed_ids = BTreeMap::new();
    let mut stack = vec![tree];
    while let Some(node) = stack.pop() {
        match node {
            Node::Dir(entries) => {
                for (_, child) in entries {
                    stack.push(child);
                }
            }
            Node::File { content, .. } => {
                if !sealed_ids.contains_key(content) {
                    let bytes =
                        read_file(|id| objects.get(id).map(|(_, body)| body.clone()), content)
                            .map_err(|e| {
                                CliError::new(
                                    Failure::Corrupt,
                                    format!("read file content for mount index: {e}"),
                                )
                            })?;
                    sealed_ids.insert(*content, file_id(&bytes));
                }
            }
            Node::Symlink(_) => {}
        }
    }
    Ok(sealed_ids)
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

fn is_mounted_in_mountinfo(mountinfo: &str, target: &Path) -> bool {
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

fn is_path_mounted(target: &Path) -> bool {
    fs::read_to_string("/proc/self/mountinfo")
        .ok()
        .is_some_and(|info| is_mounted_in_mountinfo(&info, target))
}

fn is_mount_einval(err: &terrane_mount::MountError) -> bool {
    matches!(
        err,
        terrane_mount::MountError::Io { source, .. }
            if source.raw_os_error() == Some(rustix::io::Errno::INVAL.raw_os_error())
    )
}

#[allow(clippy::too_many_arguments)]
fn mount_read_only_target<F>(
    use_image: bool,
    tree: &Node,
    lookup_sealed: F,
    index_bytes: &[u8],
    ro_target: &Path,
    cfs_path: &Path,
    idx_path: &Path,
    index_only: bool,
) -> Result<Option<PathBuf>, CliError>
where
    F: Fn(&ContentRef) -> Digest,
{
    if use_image {
        let dump = composefs::image(
            |_id: &Digest| true,
            lookup_sealed,
            |id: &Digest| id.as_bytes().to_vec(),
            tree,
        )
        .ok_or_else(|| {
            CliError::new(
                Failure::Refused,
                "tree is not expressible as a composefs image",
            )
        })?;
        let mkcomposefs_bin = std::env::var_os("TERRANE_MKCOMPOSEFS")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("mkcomposefs"));
        run_mkcomposefs(&mkcomposefs_bin, &dump, cfs_path)
            .map_err(|err| CliError::new(Failure::Unavailable, err.to_string()))?;
        mount_erofs_image(cfs_path, ro_target)
            .map_err(|err| CliError::new(Failure::Unavailable, err.to_string()))?;
        return Ok(None);
    }

    fs::write(idx_path, index_bytes)
        .map_err(|err| CliError::new(Failure::Unavailable, format!("write mount index: {err}")))?;

    if !index_only {
        let cache_socket = std::env::var_os("TERRANE_CACHE_SOCKET")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/run/terrane/cache.sock"));
        let fuse_bin = find_sibling_or_path_binary("terrane-fuse");
        let canonical_target = resolve_mountpoint_for_lookup(ro_target);
        let mut child = Command::new(&fuse_bin)
            .arg("--index")
            .arg(idx_path)
            .arg("--mountpoint")
            .arg(&canonical_target)
            .arg("--cache-socket")
            .arg(&cache_socket)
            .arg("--passthrough")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|err| {
                CliError::new(
                    Failure::Unavailable,
                    format!("spawn {}: {err}", fuse_bin.display()),
                )
            })?;

        // Wait for terrane-fuse to appear in `/proc/self/mountinfo` (field 5)
        // or report immediate startup error.
        let mut mounted = false;
        for _ in 0..40 {
            if let Some(status) = child
                .try_wait()
                .map_err(|err| CliError::new(Failure::Unavailable, err.to_string()))?
            {
                return Err(CliError::new(
                    Failure::Unavailable,
                    format!("terrane-fuse exited during mount with status {status}"),
                ));
            }
            if is_path_mounted(&canonical_target) {
                mounted = true;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        if !mounted {
            let _ = child.kill();
            let _ = child.wait();
            return Err(CliError::new(
                Failure::Unavailable,
                format!(
                    "terrane-fuse failed to mount {} within startup timeout",
                    canonical_target.display()
                ),
            ));
        }
    }

    Ok(Some(idx_path.to_path_buf()))
}

pub(super) async fn cmd_mount(
    inv: &Invocation,
    pack_cache: &GatewayPackCache,
) -> Result<String, CliError> {
    let raw_url = require_store_raw(inv)?;
    let domain = selected_domain(inv)?;
    let view_raw = inv
        .args
        .first()
        .ok_or_else(|| CliError::new(Failure::Usage, "missing view argument"))?;
    let dir_raw = inv
        .args
        .get(1)
        .ok_or_else(|| CliError::new(Failure::Usage, "missing mountpoint argument"))?;
    let view = parse_view(view_raw)
        .ok_or_else(|| CliError::new(Failure::Usage, format!("invalid view: {view_raw}")))?;

    let selector = selected_selector(inv)?;
    let creds = AuthCreds::from_invocation(inv)?;
    let store = StoreHandle::open(raw_url, &creds, pack_cache).await?;
    let objects = store.load_all_objects(&domain).await?;
    let (cid, tree) =
        resolve_view_tree(&store, &domain, &objects, &view, selector.as_ref()).await?;

    // Compute real BLAKE3 file_id (`terrane-file-v1\0 || bytes`) for every
    // regular file so `terrane-seal` verifies each file's exact claim_id.
    let sealed_ids = compute_sealed_file_ids(&tree, &objects)?;
    let lookup_sealed = |cref: &ContentRef| -> Digest {
        let fallback = match cref {
            ContentRef::Inline(d) | ContentRef::Chunked(d) => *d,
        };
        sealed_ids.get(cref).copied().unwrap_or(fallback)
    };

    // Compile and validate the Terrane binary mount index (`terrane-index`).
    let _ = IndexBuilder::check_bounds(&tree)
        .map_err(|err| CliError::new(Failure::Refused, format!("index bounds check: {err}")))?;
    let index_bytes = IndexBuilder::compile(&tree, lookup_sealed)
        .map_err(|err| CliError::new(Failure::Corrupt, format!("compile mount index: {err}")))?;
    let _view_check = IndexView::validate_mount(&index_bytes)
        .map_err(|err| CliError::new(Failure::Corrupt, format!("validate mount index: {err}")))?;

    let mountpoint = Path::new(dir_raw);
    let writable = inv.has_flag("writable");
    let use_image = inv.has_flag("image");
    let index_only = std::env::var_os("TERRANE_MOUNT_INDEX_ONLY").is_some();

    let (index_out_path, state_out_path) = if writable && !index_only {
        let canonical_mountpoint = fs::canonicalize(mountpoint).map_err(|err| {
            CliError::new(
                Failure::Unavailable,
                format!("canonicalize mountpoint {}: {err}", mountpoint.display()),
            )
        })?;
        if is_path_mounted(&canonical_mountpoint) {
            return Err(CliError::new(
                Failure::Refused,
                format!(
                    "mountpoint {} is already mounted",
                    canonical_mountpoint.display()
                ),
            ));
        }
        let domain_str = domain
            .render()
            .map_err(|err| CliError::new(Failure::Corrupt, err.to_string()))?;

        let state_dir = writable_mount_state_dir(&canonical_mountpoint);
        let lower_dir = state_dir.join("lower");
        let upper_dir = state_dir.join("upper");
        let work_dir = state_dir.join("work");
        let state_path = state_dir.join("state.json");

        // Clean stale upper/ and work/ directories before creating fresh ones on remount.
        for stale_dir in [&upper_dir, &work_dir] {
            if fs::symlink_metadata(stale_dir).is_ok() {
                fs::remove_dir_all(stale_dir).map_err(|err| {
                    CliError::new(
                        Failure::Unavailable,
                        format!("clean stale overlay dir {}: {err}", stale_dir.display()),
                    )
                })?;
            }
        }

        for dir in [&lower_dir, &upper_dir, &work_dir] {
            fs::create_dir_all(dir).map_err(|err| {
                CliError::new(
                    Failure::Unavailable,
                    format!("create overlay dir {}: {err}", dir.display()),
                )
            })?;
        }

        let cfs_path = state_dir.join("lower.terrane.cfs");
        let idx_path = std::env::var_os("TERRANE_MOUNT_INDEX_OUT")
            .map(PathBuf::from)
            .unwrap_or_else(|| state_dir.join("lower.terrane.idx"));

        let idx_out = mount_read_only_target(
            use_image,
            &tree,
            lookup_sealed,
            &index_bytes,
            &lower_dir,
            &cfs_path,
            &idx_path,
            false,
        )?;

        if let Err(err) = mount_overlay(&lower_dir, &upper_dir, &work_dir, &canonical_mountpoint) {
            let _ = detach_top_mount(&lower_dir);
            return Err(CliError::new(
                Failure::Unavailable,
                format!(
                    "mount overlayfs onto {}: {err}",
                    canonical_mountpoint.display()
                ),
            ));
        }

        let ref_name = match &view.rev {
            Rev::Ref(r) => Some(r.render()),
            Rev::Commit(_) => inv.flag_value("ref").map(str::to_owned),
        };
        let state = WritableMountState {
            store: raw_url.to_owned(),
            domain: domain_str,
            ref_name,
            base_commit: format_digest(&cid),
            lower: lower_dir,
            upper: upper_dir,
            work: work_dir,
            index: idx_out.clone(),
            writable: true,
        };
        if let Err(err) = write_writable_mount_state(&state_path, &state) {
            let _ = detach_top_mount(&canonical_mountpoint);
            let _ = detach_top_mount(&state.lower);
            return Err(err);
        }

        (idx_out, Some(state_path))
    } else {
        let cfs_path = append_path_suffix(mountpoint, ".terrane.cfs");
        let idx_path = std::env::var_os("TERRANE_MOUNT_INDEX_OUT")
            .map(PathBuf::from)
            .unwrap_or_else(|| append_path_suffix(mountpoint, ".terrane.idx"));
        let idx_out = mount_read_only_target(
            use_image,
            &tree,
            lookup_sealed,
            &index_bytes,
            mountpoint,
            &cfs_path,
            &idx_path,
            index_only,
        )?;
        (idx_out, None)
    };

    if inv.has_flag("json") {
        Ok(json!({
            "mounted": dir_raw,
            "commit": format_digest(&cid),
            "indexBytes": index_bytes.len(),
            "indexPath": index_out_path.map(|p| p.display().to_string()),
            "statePath": state_out_path.map(|p| p.display().to_string()),
            "writable": writable,
            "image": use_image,
        })
        .to_string())
    } else {
        Ok(format!(
            "mounted {} at {dir_raw} (index={} bytes)",
            format_digest(&cid),
            index_bytes.len()
        ))
    }
}

pub(super) fn cmd_unmount(inv: &Invocation) -> Result<String, CliError> {
    let dir_raw = inv
        .args
        .first()
        .ok_or_else(|| CliError::new(Failure::Usage, "missing mountpoint argument"))?;
    let mountpoint = Path::new(dir_raw);
    let canonical_mountpoint = resolve_mountpoint_for_lookup(mountpoint);
    let state_dir = writable_mount_state_dir(&canonical_mountpoint);
    let state_path = state_dir.join("state.json");

    let writable_overlay = if fs::symlink_metadata(&state_path).is_ok() {
        let state = read_writable_mount_state(&state_path, &state_dir)?;
        let top_res = detach_top_mount(&canonical_mountpoint);
        if let Err(ref err) = top_res
            && !is_mount_einval(err)
        {
            return Err(CliError::new(Failure::Unavailable, err.to_string()));
        }
        let lower_res = detach_top_mount(&state.lower);
        if let Err(ref err) = lower_res
            && !is_mount_einval(err)
        {
            return Err(CliError::new(Failure::Unavailable, err.to_string()));
        }
        let _ = fs::remove_dir_all(&state.upper);
        let _ = fs::remove_dir_all(&state.work);
        let _ = fs::remove_file(&state_path);
        if let (Err(top_err), Err(_)) = (top_res, lower_res) {
            return Err(CliError::new(Failure::Unavailable, top_err.to_string()));
        }
        true
    } else {
        detach_top_mount(&canonical_mountpoint)
            .map_err(|err| CliError::new(Failure::Unavailable, err.to_string()))?;
        false
    };

    if inv.has_flag("json") {
        Ok(json!({
            "unmounted": dir_raw,
            "writableOverlay": writable_overlay,
        })
        .to_string())
    } else {
        Ok(format!("unmounted {dir_raw}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mountinfo_parser_matches_exact_unescaped_field_five() {
        let sample = "36 35 98:0 / /mnt/with\\040space/a rw,relatime - ext4 /dev/sda1 rw\n\
                      37 35 98:0 / /mnt/foo-bar rw,relatime - fuse.terrane /dev/fuse ro\n";
        assert!(is_mounted_in_mountinfo(
            sample,
            Path::new("/mnt/with space/a")
        ));
        assert!(is_mounted_in_mountinfo(sample, Path::new("/mnt/foo-bar")));
        assert!(!is_mounted_in_mountinfo(sample, Path::new("/mnt/foo")));
        assert!(!is_mounted_in_mountinfo(sample, Path::new("/dev/sda1")));
    }

    #[test]
    fn append_path_suffix_preserves_existing_extensions() {
        assert_eq!(
            append_path_suffix(Path::new("/tmp/work/my.mnt"), ".terrane.idx"),
            PathBuf::from("/tmp/work/my.mnt.terrane.idx")
        );
        assert_eq!(
            append_path_suffix(Path::new("/tmp/work/my.mnt/"), ".terrane.cfs"),
            PathBuf::from("/tmp/work/my.mnt.terrane.cfs")
        );
    }

    #[test]
    fn writable_mount_state_path_handles_trailing_slash_and_dots() {
        assert_eq!(
            writable_mount_state_path(Path::new("/tmp/work/mnt")),
            PathBuf::from("/tmp/work/mnt.terrane-state/state.json")
        );
        assert_eq!(
            writable_mount_state_path(Path::new("/tmp/work/mnt/")),
            PathBuf::from("/tmp/work/mnt.terrane-state/state.json")
        );
        assert_eq!(
            writable_mount_state_path(Path::new("/tmp/work/my.mnt")),
            PathBuf::from("/tmp/work/my.mnt.terrane-state/state.json")
        );
    }
}
