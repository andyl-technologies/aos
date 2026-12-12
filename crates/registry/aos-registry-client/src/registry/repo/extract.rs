//! Verified Git tree extraction into local cache directories.
//!
//! Materializes a commit subtree into a staging directory and atomically swaps
//! it into place, reusing an existing directory only when every file's content
//! address, file kind, executable bit, and symlink target matches the Git tree.

use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path};

use anyhow::{Context, Result, bail};

use super::graph::{object_matches_oid, read_blob_content};
use super::{blocking, commit_tree, open};

/// Extract the directory tree at `commit:tree_path` into `output_dir`.
///
/// Replaces `git archive <commit> <tree_path>/ | tar -x --strip-components=1`.
/// An existing output is reused only when every entry matches the Git tree,
/// including content hashes, file kinds, executable bits, and symlink targets.
/// Otherwise it is replaced so deletions in the registry propagate. When
/// `tree_path` is absent, `create_empty_when_absent` selects between creating
/// an empty `output_dir` (historical `packages/` behavior) and leaving none
/// (required for `store/`, where presence is meaningful).
///
/// Regular files, executable files, and symlinks are reproduced with their git
/// file modes; nested directories are created as needed.
///
/// # Errors
///
/// Returns an error if the commit cannot be resolved or the filesystem cannot
/// be read or updated.
pub async fn extract_tree_dir(
    repo_dir: &Path,
    commit: &str,
    tree_path: &str,
    output_dir: &Path,
    create_empty_when_absent: bool,
) -> Result<()> {
    let commit = commit.to_string();
    let tree_path = tree_path.to_string();
    let output_dir = output_dir.to_path_buf();
    blocking(repo_dir, move |dir| {
        extract_tree_dir_blocking(
            dir,
            &commit,
            &tree_path,
            &output_dir,
            create_empty_when_absent,
        )
    })
    .await
}

fn extract_tree_dir_blocking(
    dir: &Path,
    commit: &str,
    tree_path: &str,
    output_dir: &Path,
    create_empty_when_absent: bool,
) -> Result<()> {
    let repo = open(dir)?;
    let tree = commit_tree(&repo, commit)?;
    let entry = match tree.get_path(Path::new(tree_path)) {
        Ok(entry) => entry,
        Err(e) if e.code() == git2::ErrorCode::NotFound => {
            clear_extracted_tree(output_dir)?;
            if create_empty_when_absent {
                std::fs::create_dir_all(output_dir)
                    .with_context(|| format!("creating {}", output_dir.display()))?;
            }
            return Ok(());
        }
        Err(e) => return Err(e).with_context(|| format!("looking up {commit}:{tree_path}")),
    };
    let object = entry
        .to_object(&repo)
        .with_context(|| format!("reading {commit}:{tree_path}"))?;
    let subtree = object
        .as_tree()
        .with_context(|| format!("{commit}:{tree_path} is not a directory"))?;
    if cached_tree_matches(&repo, subtree, output_dir)? {
        return Ok(());
    }
    // Stage extraction into a sibling temp directory before swapping into
    // place so a mid-extraction failure never leaves a partial cache tree.
    let parent = output_dir
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
    let staged = tempfile::Builder::new()
        .prefix(".extract-")
        .tempdir_in(parent)
        .with_context(|| format!("creating staging directory in {}", parent.display()))?;
    write_tree_recursive(&repo, subtree, staged.path(), staged.path())?;
    swap_extracted_tree(staged, output_dir)?;
    Ok(())
}

/// Atomically replaces `output_dir` with `staged` using a sibling backup so
/// failure restores the prior tree.
fn swap_extracted_tree(staged: tempfile::TempDir, output_dir: &Path) -> Result<()> {
    let parent = output_dir
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let staged_path = staged.keep();

    let backup_path = match std::fs::symlink_metadata(output_dir) {
        Ok(_) => {
            let backup_dir = tempfile::Builder::new()
                .prefix(".extract-old-")
                .tempdir_in(parent)
                .with_context(|| format!("creating backup slot in {}", parent.display()))?;
            let backup_slot = backup_dir.keep();
            std::fs::remove_dir(&backup_slot)
                .with_context(|| format!("preparing backup slot {}", backup_slot.display()))?;
            if let Err(err) = std::fs::rename(output_dir, &backup_slot) {
                let _ = std::fs::remove_dir_all(&staged_path);
                return Err(err).with_context(|| {
                    format!(
                        "moving previous extracted tree {} to backup",
                        output_dir.display()
                    )
                });
            }
            Some(backup_slot)
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
        Err(err) => {
            let _ = std::fs::remove_dir_all(&staged_path);
            return Err(err).with_context(|| format!("inspecting {}", output_dir.display()));
        }
    };

    if let Err(err) = std::fs::rename(&staged_path, output_dir) {
        let _ = std::fs::remove_dir_all(&staged_path);
        if let Some(backup) = backup_path {
            let _ = std::fs::rename(&backup, output_dir);
        }
        return Err(err)
            .with_context(|| format!("activating staged extracted tree {}", output_dir.display()));
    }

    if let Some(backup) = backup_path {
        let _ = clear_extracted_tree(&backup);
    }
    Ok(())
}

/// Removes a stale output without following a symlink at its root.
fn clear_extracted_tree(path: &Path) -> Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.is_dir() => std::fs::remove_dir_all(path),
        Ok(_) => std::fs::remove_file(path),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error).with_context(|| format!("inspecting {}", path.display())),
    }
    .with_context(|| format!("cleaning {}", path.display()))
}

/// Checks local bytes against authenticated Git identities, never timestamps.
///
/// Directory enumeration rejects extra entries. Symlinks are read as targets,
/// never followed, so a modified cache cannot substitute another directory.
fn cached_tree_matches(repo: &git2::Repository, tree: &git2::Tree, dest: &Path) -> Result<bool> {
    let metadata = match std::fs::symlink_metadata(dest) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error).with_context(|| format!("inspecting {}", dest.display())),
    };
    if !metadata.is_dir() {
        return Ok(false);
    }
    let mut count = 0;
    for local in std::fs::read_dir(dest).with_context(|| format!("reading {}", dest.display()))? {
        let local = local?;
        count += 1;
        let name = local.file_name();
        let Some(entry) = tree.get_name_bytes(name.as_bytes()) else {
            return Ok(false);
        };
        let path = local.path();
        let metadata = std::fs::symlink_metadata(&path)?;
        match entry.kind() {
            Some(git2::ObjectType::Tree) => {
                let subtree = repo.find_tree(entry.id())?;
                if !cached_tree_matches(repo, &subtree, &path)? {
                    return Ok(false);
                }
            }
            Some(git2::ObjectType::Blob) => {
                let bytes = if entry.filemode() == 0o120000 {
                    if !metadata.is_symlink() {
                        return Ok(false);
                    }
                    std::fs::read_link(&path)?.as_os_str().as_bytes().to_vec()
                } else {
                    let executable = metadata.permissions().mode() & 0o111 != 0;
                    if !metadata.is_file() || executable != (entry.filemode() == 0o100755) {
                        return Ok(false);
                    }
                    let (expected_len, _) = repo.odb()?.read_header(entry.id())?;
                    match aos_fs::read_regular(
                        &path,
                        aos_fs::RegularReadOptions::nofollow(expected_len),
                    ) {
                        Ok(bytes) => bytes,
                        Err(
                            aos_fs::FsError::NotRegularFile | aos_fs::FsError::ExceedsLimit { .. },
                        ) => return Ok(false),
                        Err(aos_fs::FsError::Io { source, .. })
                            if source.raw_os_error() == Some(libc::ELOOP) =>
                        {
                            return Ok(false);
                        }
                        Err(error) => return Err(error.into()),
                    }
                };
                if !object_matches_oid(entry.id(), git2::ObjectType::Blob, &bytes) {
                    return Ok(false);
                }
            }
            _ => return Ok(false),
        }
    }
    Ok(count == tree.len())
}

/// Validates that a git tree entry name is a single normal path component.
pub(super) fn validate_tree_entry_name(name: &str) -> Result<()> {
    if name.is_empty() || name.contains('/') || name.contains('\0') {
        bail!("invalid git tree entry name: {name:?}");
    }
    let mut components = Path::new(name).components();
    match (components.next(), components.next()) {
        (Some(Component::Normal(_)), None) => Ok(()),
        _ => bail!("git tree entry name must be a single normal path component: {name:?}"),
    }
}

/// Validates that a symlink target relative to `link_dir` stays within `root`.
pub(super) fn validate_contained_symlink_target(
    root: &Path,
    link_dir: &Path,
    target: &str,
) -> Result<()> {
    if target.is_empty() || target.contains('\0') {
        bail!("invalid empty or NUL symlink target");
    }
    let target_path = Path::new(target);
    if target_path.is_absolute() {
        bail!("git tree symlink target must be relative: {target:?}");
    }
    let rel_dir = link_dir
        .strip_prefix(root)
        .context("symlink parent directory outside extraction root")?;
    let mut depth: Vec<std::ffi::OsString> = rel_dir
        .components()
        .filter_map(|c| match c {
            Component::Normal(part) => Some(part.to_os_string()),
            _ => None,
        })
        .collect();
    for component in target_path.components() {
        match component {
            Component::CurDir => {}
            Component::Normal(part) => depth.push(part.to_os_string()),
            Component::ParentDir => {
                if depth.pop().is_none() {
                    bail!("git tree symlink escapes extraction root: {target:?}");
                }
            }
            Component::RootDir | Component::Prefix(_) => {
                bail!("git tree symlink target must be relative: {target:?}");
            }
        }
    }
    Ok(())
}

/// Recursively materialize `tree` under `dest`, preserving git file modes.
fn write_tree_recursive(
    repo: &git2::Repository,
    tree: &git2::Tree,
    dest: &Path,
    root: &Path,
) -> Result<()> {
    for entry in tree.iter() {
        let name = entry.name().context("non-UTF-8 tree entry name")?;
        validate_tree_entry_name(name)?;
        let path = dest.join(name);
        match entry.kind() {
            Some(git2::ObjectType::Tree) => {
                std::fs::create_dir(&path)
                    .with_context(|| format!("creating {}", path.display()))?;
                let object = entry.to_object(repo)?;
                let subtree = object
                    .as_tree()
                    .ok_or_else(|| anyhow::anyhow!("tree entry {name} is not a tree"))?;
                write_tree_recursive(repo, subtree, &path, root)?;
            }
            Some(git2::ObjectType::Blob) => {
                let content = read_blob_content(repo, entry.id())
                    .with_context(|| format!("reading blob for {}", path.display()))?;
                let filemode = entry.filemode();
                if filemode == 0o120000 {
                    let target = std::str::from_utf8(&content)
                        .with_context(|| format!("symlink target for {name} is not UTF-8"))?;
                    validate_contained_symlink_target(root, dest, target)?;
                    std::os::unix::fs::symlink(target, &path)
                        .with_context(|| format!("creating symlink {}", path.display()))?;
                } else {
                    let mode = if filemode == 0o100755 { 0o755 } else { 0o644 };
                    let mut file = std::fs::OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .mode(mode)
                        .open(&path)
                        .with_context(|| format!("creating {}", path.display()))?;
                    use std::io::Write;
                    file.write_all(&content)
                        .with_context(|| format!("writing {}", path.display()))?;
                }
            }
            // git links (submodules) and other kinds do not occur in registry
            // trees; skip them rather than fail.
            _ => {}
        }
    }
    Ok(())
}
