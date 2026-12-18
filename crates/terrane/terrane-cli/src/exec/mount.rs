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
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use rustix::fs::{CWD, FileType, Mode, OFlags, fstat, openat};
use serde_json::{Value, json};
use terrane_core::base::{ContentRef, Digest};
use terrane_core::tree::Node;
use terrane_mount::composefs;
use terrane_mount::linux::{
    detach_top_mount, mount_erofs_image, mount_overlay, run_mkcomposefs, scan_upper_dir,
};
use terrane_mount::overlay;
use terrane_sdk::index::LoadedIndex;
use terrane_sdk::mount::is_mountpoint;
use terrane_sdk::{BlobId, ObjectDigest, TreeEntry, TreeNode, WriteSession};

use super::client::{CliAuth, ExecOptions, convert_view, map_sdk_error, open_read_only_client};
use super::{CliError, render_path_bytes, require_store_raw, selected_domain, selected_selector};
use crate::parser::{Failure, Invocation, Rev, parse_view};

static STATE_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn atomic_write_bytes(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;

    let seq = STATE_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let leaf = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("terrane");
    let tmp_path = parent.join(format!(".{leaf}.{}.{seq}.tmp", std::process::id()));

    if let Err(err) = fs::write(&tmp_path, bytes) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    Ok(())
}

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

fn blob_id_to_core(blob: BlobId) -> ContentRef {
    let digest = Digest::new(*blob.digest().as_bytes());
    if blob.is_inline() {
        ContentRef::Inline(digest)
    } else {
        ContentRef::Chunked(digest)
    }
}

fn core_to_blob_id(cref: ContentRef) -> BlobId {
    match cref {
        ContentRef::Inline(d) => BlobId::inline(ObjectDigest::from_bytes(*d.as_bytes())),
        ContentRef::Chunked(d) => BlobId::chunked(ObjectDigest::from_bytes(*d.as_bytes())),
    }
}

fn tree_node_to_core(node: &TreeNode) -> Node {
    match node {
        TreeNode::Dir { entries } => Node::Dir(
            entries
                .iter()
                .map(|e| (e.name.clone(), tree_node_to_core(&e.node)))
                .collect(),
        ),
        TreeNode::File {
            executable,
            size,
            blob_id,
        } => Node::File {
            executable: *executable,
            size: *size,
            content: blob_id_to_core(*blob_id),
        },
        TreeNode::Symlink { target } => Node::Symlink(target.clone()),
        _ => Node::empty_dir(),
    }
}

fn core_to_tree_node(node: &Node) -> Result<TreeNode, CliError> {
    match node {
        Node::Dir(entries) => {
            let mut sdk_entries = Vec::with_capacity(entries.len());
            for (name, child) in entries {
                let entry = TreeEntry::new(name.clone(), core_to_tree_node(child)?)
                    .map_err(map_sdk_error)?;
                sdk_entries.push(entry);
            }
            TreeNode::dir(sdk_entries).map_err(map_sdk_error)
        }
        Node::File {
            executable,
            size,
            content,
        } => Ok(TreeNode::file(
            *executable,
            *size,
            core_to_blob_id(*content),
        )),
        Node::Symlink(target) => TreeNode::symlink(target.clone()).map_err(map_sdk_error),
    }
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

/// Scans `upper_dir` from a writable overlayfs mount by streaming regular
/// files directly through [`WriteSession::put_stream`] (`O(1 chunk)` RAM) and
/// applies the overlay delta onto `base_tree`.
pub(super) async fn scan_writable_overlay_tree(
    upper_dir: &Path,
    base_tree: &TreeNode,
    mut session: WriteSession,
) -> Result<(TreeNode, WriteSession), CliError> {
    let upper_owned = upper_dir.to_path_buf();
    let base_core = tree_node_to_core(base_tree);
    let rt_handle = tokio::runtime::Handle::current();

    tokio::task::spawn_blocking(move || -> Result<(TreeNode, WriteSession), CliError> {
        let mut upload_err: Option<CliError> = None;

        let layer = scan_upper_dir(&upper_owned, |fd, _size| {
            let duped = rustix::io::dup(fd).map_err(|err| terrane_mount::MountError::Io {
                op: "dup(upper file)",
                source: std::io::Error::from(err),
            })?;
            let async_file = tokio::fs::File::from_std(File::from(duped));
            match rt_handle.block_on(session.put_stream(async_file)) {
                Ok(receipt) => Ok(blob_id_to_core(receipt.blob_id)),
                Err(err) => {
                    let msg = err.to_string();
                    upload_err = Some(map_sdk_error(err));
                    Err(terrane_mount::MountError::Io {
                        op: "put_stream(upper file)",
                        source: std::io::Error::other(msg),
                    })
                }
            }
        });

        if let Some(err) = upload_err {
            return Err(err);
        }

        let layer = layer.map_err(|err| match err {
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

        let merged_core = overlay::commit(&base_core, &layer).map_err(|bad_paths| {
            let rendered: Vec<String> = bad_paths.iter().map(|p| render_path_bytes(p)).collect();
            CliError::new(
                Failure::Refused,
                format!(
                    "overlay upper directory contains unsupported special node(s): {}",
                    rendered.join(", ")
                ),
            )
        })?;

        let merged_tree = core_to_tree_node(&merged_core)?;
        Ok((merged_tree, session))
    })
    .await
    .map_err(|err| {
        CliError::new(
            Failure::Unavailable,
            format!("overlay scan worker failed: {err}"),
        )
    })?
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

fn is_mount_einval(err: &terrane_mount::MountError) -> bool {
    matches!(
        err,
        terrane_mount::MountError::Io { source, .. }
            if source.raw_os_error() == Some(rustix::io::Errno::INVAL.raw_os_error())
    )
}

#[allow(clippy::too_many_arguments)]
async fn mount_read_only_target(
    use_image: bool,
    tree: &TreeNode,
    loaded_index: &LoadedIndex,
    ro_target: &Path,
    cfs_path: &Path,
    idx_path: &Path,
    index_only: bool,
) -> Result<Option<PathBuf>, CliError> {
    if use_image {
        let idx_view = loaded_index.view();
        let mut sealed_ids: BTreeMap<ContentRef, Digest> = BTreeMap::new();
        for i in 0..idx_view.len() {
            if let (Some(blob), Some(fid)) = (idx_view.content_of(i), idx_view.sealed_of(i)) {
                sealed_ids.insert(blob_id_to_core(blob), Digest::new(*fid.as_bytes()));
            }
        }
        let lookup_sealed = |cref: &ContentRef| -> Digest {
            let fallback = match cref {
                ContentRef::Inline(d) | ContentRef::Chunked(d) => *d,
            };
            sealed_ids.get(cref).copied().unwrap_or(fallback)
        };
        let core_tree = tree_node_to_core(tree);
        let dump = composefs::image(
            |_id: &Digest| true,
            lookup_sealed,
            |id: &Digest| id.as_bytes().to_vec(),
            &core_tree,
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

    loaded_index
        .write_atomic(idx_path)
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
            if is_mountpoint(&canonical_target) {
                mounted = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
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

pub(super) async fn cmd_mount(inv: &Invocation, options: &ExecOptions) -> Result<String, CliError> {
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
    let parser_view = parse_view(view_raw)
        .ok_or_else(|| CliError::new(Failure::Usage, format!("invalid view: {view_raw}")))?;
    let sdk_view = convert_view(&parser_view)?;

    let selector = selected_selector(inv)?;
    let auth = CliAuth::from_invocation(inv)?;
    let client = open_read_only_client(raw_url, &auth, selector.clone(), options).await?;
    let resolved = client
        .domain(domain.clone())
        .resolve_tree(&sdk_view, selector.as_ref())
        .await
        .map_err(map_sdk_error)?;
    let cid = resolved
        .commit_id()
        .ok_or_else(|| CliError::new(Failure::Corrupt, "resolved tree view missing commit id"))?;

    // Stream file blobs O(1 chunk) at a time to compute canonical sealed file_ids
    // and compile + validate the `TRNINDEX` structural mount index.
    let loaded_index = resolved.compile_index().await.map_err(map_sdk_error)?;
    let index_len = loaded_index.as_bytes().len();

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
        if is_mountpoint(&canonical_mountpoint) {
            return Err(CliError::new(
                Failure::Refused,
                format!(
                    "mountpoint {} is already mounted",
                    canonical_mountpoint.display()
                ),
            ));
        }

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
            resolved.tree(),
            loaded_index,
            &lower_dir,
            &cfs_path,
            &idx_path,
            false,
        )
        .await?;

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

        let ref_name = match &parser_view.rev {
            Rev::Ref(r) => Some(r.render()),
            Rev::Commit(_) => inv.flag_value("ref").map(str::to_owned),
        };
        let state = WritableMountState {
            store: raw_url.to_owned(),
            domain: domain.to_string(),
            ref_name,
            base_commit: cid.to_string(),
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
            resolved.tree(),
            loaded_index,
            mountpoint,
            &cfs_path,
            &idx_path,
            index_only,
        )
        .await?;
        (idx_out, None)
    };

    if inv.has_flag("json") {
        Ok(json!({
            "mounted": dir_raw,
            "commit": cid.to_string(),
            "indexBytes": index_len,
            "indexPath": index_out_path.map(|p| p.display().to_string()),
            "statePath": state_out_path.map(|p| p.display().to_string()),
            "writable": writable,
            "image": use_image,
        })
        .to_string())
    } else {
        Ok(format!(
            "mounted {cid} at {dir_raw} (index={index_len} bytes)"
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
