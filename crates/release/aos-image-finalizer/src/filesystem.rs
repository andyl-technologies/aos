//! Deterministic reconstruction of module-bearing filesystems.

use std::collections::VecDeque;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::Write as _;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::{PermissionsExt as _, symlink};
use std::path::{Component, Path, PathBuf};

use anyhow::{Context as _, Result, bail, ensure};
use rustix::fs::{AtFlags, CWD, Timespec, Timestamps, utimensat};

use crate::assembly::ImageLayoutV1;
use crate::input::VerifiedTool;
use crate::io_util::path_text;
use crate::tools::PinnedTool;

const MAX_TOOL_STDOUT_BYTES: u64 = 1024 * 1024;
const INITRD_EXPANSION_FACTOR: u64 = 32;
// Keep the normalized rebuild byte-compatible with the image-side root builder.
const EROFS_PHYSICAL_CLUSTER_ARGUMENT: &str = "-C262144";

/// Extracts one EROFS image into a newly created tree.
///
/// # Errors
///
/// Returns an error when the destination exists, extraction fails, or the
/// pinned checker does not create the requested directory.
pub async fn extract_erofs(
    fsck_erofs: &PinnedTool,
    image: &Path,
    destination: &Path,
) -> Result<()> {
    if tokio::fs::symlink_metadata(destination).await.is_ok() {
        bail!("EROFS extraction destination already exists");
    }
    let extract = format!("--extract={}", path_text(destination)?);
    // Large root images exceed the bounded diagnostic capture at default verbosity.
    let _ = fsck_erofs
        .run(
            [
                "-d0",
                extract.as_str(),
                "--xattrs",
                "--preserve",
                path_text(image)?,
            ],
            MAX_TOOL_STDOUT_BYTES,
        )
        .await?;
    if !tokio::fs::metadata(destination)
        .await
        .is_ok_and(|metadata| metadata.is_dir())
    {
        bail!("EROFS checker did not create its extraction directory");
    }
    Ok(())
}

/// Rebuilds a normalized EROFS tree according to the captured recipe.
///
/// # Errors
///
/// Returns an error when normalization, image construction, structural
/// verification, or the byte budget fails.
pub async fn rebuild_erofs(
    mkfs_erofs: &PinnedTool,
    fsck_erofs: &PinnedTool,
    hardlink_tree: &PinnedTool,
    tree: &Path,
    output: &Path,
    layout: &ImageLayoutV1,
    maximum_bytes: u64,
) -> Result<()> {
    let tree_for_norm = tree.to_path_buf();
    tokio::task::spawn_blocking(move || normalize_tree_times(&tree_for_norm, 1))
        .await
        .context("joining EROFS tree timestamp normalization worker")??;
    if tokio::fs::symlink_metadata(output).await.is_ok() {
        bail!("rebuilt EROFS output already exists");
    }
    // Match image-side inode sharing after signing changes module contents.
    let _ = hardlink_tree
        .run([path_text(tree)?], MAX_TOOL_STDOUT_BYTES)
        .await?;
    let compression = format!("zstd,level={}", layout.erofs_compression_level);
    let output_text = path_text(output)?;
    // Large root trees otherwise overflow the bounded stdout capture.
    let _ = mkfs_erofs
        .run(
            [
                "--quiet",
                "--all-root",
                "-T0",
                "-U",
                &layout.root_filesystem_uuid,
                "-z",
                &compression,
                EROFS_PHYSICAL_CLUSTER_ARGUMENT,
                "-Eztailpacking",
                "-L",
                &layout.root_filesystem_label,
                output_text,
                path_text(tree)?,
            ],
            MAX_TOOL_STDOUT_BYTES,
        )
        .await?;
    require_bounded_file(output, maximum_bytes, "rebuilt EROFS").await?;
    let _ = fsck_erofs
        .run(["-d0", output_text], MAX_TOOL_STDOUT_BYTES)
        .await?;
    Ok(())
}

/// Extracts one zstd-compressed `newc` initrd into a newly created tree.
///
/// # Errors
///
/// Returns an error when decompression exceeds its expansion bound, the
/// destination exists, or the pinned cpio implementation rejects the archive.
pub async fn extract_initrd(
    zstd: &PinnedTool,
    cpio_specification: &VerifiedTool,
    image: &Path,
    destination: &Path,
    compressed_budget_bytes: u64,
    scratch: &Path,
) -> Result<()> {
    tokio::fs::create_dir(scratch)
        .await
        .with_context(|| format!("creating initrd scratch {}", scratch.display()))?;
    let maximum_archive_bytes = compressed_budget_bytes
        .checked_mul(INITRD_EXPANSION_FACTOR)
        .context("initrd expansion budget overflow")?;
    let archive = scratch.join("initrd-uncompressed.cpio");
    let _ = zstd
        .run_to_new_file(
            ["-d", "-q", "-c", "--", path_text(image)?],
            None,
            &archive,
            maximum_archive_bytes,
        )
        .await?;
    tokio::fs::create_dir(destination)
        .await
        .with_context(|| format!("creating initrd tree {}", destination.display()))?;
    let cpio = PinnedTool::from_verified(
        cpio_specification.clone(),
        destination.to_path_buf(),
        std::time::Duration::from_secs(15 * 60),
    )?;
    let _ = cpio
        .run_with_input(
            ["--quiet", "-idmu", "--no-absolute-filenames"],
            &archive,
            MAX_TOOL_STDOUT_BYTES,
        )
        .await?;
    tokio::fs::remove_file(archive).await?;
    Ok(())
}

/// Rebuilds one deterministic zstd-compressed `newc` initrd.
///
/// # Errors
///
/// Returns an error when tree traversal finds an unsupported name, cpio or
/// zstd fails, or the finalized initrd exceeds its budget.
pub async fn rebuild_initrd(
    cpio_specification: &VerifiedTool,
    zstd: &PinnedTool,
    tree: &Path,
    output: &Path,
    maximum_bytes: u64,
    scratch: &Path,
) -> Result<()> {
    let list = scratch.join("initrd-file-list");
    let tree_for_list = tree.to_path_buf();
    let list_for_worker = list.clone();
    tokio::task::spawn_blocking(move || -> Result<()> {
        normalize_tree_times(&tree_for_list, 1)?;
        write_sorted_file_list(&tree_for_list, &list_for_worker)
    })
    .await
    .context("joining initrd file-list worker")??;
    let archive = scratch.join("initrd-rebuilt.cpio");
    let maximum_archive_bytes = maximum_bytes
        .checked_mul(INITRD_EXPANSION_FACTOR)
        .context("initrd expansion budget overflow")?;
    let cpio = PinnedTool::from_verified(
        cpio_specification.clone(),
        tree.to_path_buf(),
        std::time::Duration::from_secs(15 * 60),
    )?;
    let _ = cpio
        .run_to_new_file(
            [
                "--quiet",
                "-o",
                "-H",
                "newc",
                "-R",
                "+0:+0",
                "--reproducible",
                "--null",
            ],
            Some(&list),
            &archive,
            maximum_archive_bytes,
        )
        .await?;
    // Pin `-T8` (never `-T0`) for bit-for-bit deterministic output across hosts
    // while keeping `-19` compression for the 192 MiB aarch64 initrd budget.
    let _ = zstd
        .run_to_new_file(
            ["-19", "-T8", "-q", "-c", "--", path_text(&archive)?],
            None,
            output,
            maximum_bytes,
        )
        .await?;
    tokio::fs::remove_file(list).await?;
    tokio::fs::remove_file(archive).await?;
    Ok(())
}

/// Ensures a stage's runtime module directory is materialized outside its
/// immutable Nix store and lists every regular `.ko` file beneath it without
/// following symbolic links.
///
/// External module signing must only replace runtime module paths under
/// `/usr/lib/modules/<release>` (root) or `/lib/modules/<release>` (initrds).
/// Mutating files inside `backing_store` (`/usr/lib/aos/nix/store` or
/// `/nix/store`) would change the NAR hash of the admitted `linux` store object
/// and fail boot-time verification in `aos-package-runtime`.
///
/// If `tree.join(module_directory)` is a symbolic link into the stage's backing
/// store (as produced when no external kernel module packages are overlaid),
/// this function replaces the link with an independent copy of the target
/// directory so subsequent signing leaves the backing store untouched.
///
/// # Errors
///
/// Returns an error if `module_directory` or `backing_store` is non-normalized
/// or overlaps the Nix store, if an ancestor directory is a symbolic link, if a
/// symlink escapes `tree`, if traversal encounters a special file, or if
/// materialization fails.
pub fn prepare_runtime_kernel_modules(
    tree: &Path,
    module_directory: &Path,
    backing_store: &Path,
) -> Result<Vec<PathBuf>> {
    validate_relative_directory(module_directory, "runtime module directory")?;
    validate_relative_directory(backing_store, "backing store directory")?;
    ensure!(
        !module_directory.starts_with(backing_store)
            && !module_directory.starts_with(Path::new("nix/store")),
        "runtime module directory {} must be outside the immutable Nix store",
        module_directory.display()
    );

    // Reject any symlinked parent component above the module release directory.
    let parent_relative = module_directory
        .parent()
        .context("runtime module directory has no parent")?;
    let mut ancestor = tree.to_path_buf();
    for component in parent_relative.components() {
        ancestor.push(component);
        let metadata = fs::symlink_metadata(&ancestor).with_context(|| {
            format!("inspecting runtime module ancestor {}", ancestor.display())
        })?;
        ensure!(
            metadata.file_type().is_dir(),
            "runtime module ancestor is not a real directory: {}",
            ancestor.display()
        );
    }

    let module_root = tree.join(module_directory);
    let root_metadata = fs::symlink_metadata(&module_root).with_context(|| {
        format!(
            "inspecting runtime module directory {}",
            module_root.display()
        )
    })?;
    if root_metadata.file_type().is_symlink() {
        materialize_symlinked_module_directory(tree, module_directory, backing_store)?;
    } else if !root_metadata.file_type().is_dir() {
        bail!(
            "runtime module path is neither a directory nor a symlink: {}",
            module_root.display()
        );
    }

    let mut entries = Vec::new();
    collect_entries(tree, module_directory, &mut entries)?;

    let store_prefix = tree.join(backing_store);
    let direct_store_prefix = tree.join("nix/store");
    let mut modules = Vec::new();
    for relative in entries {
        if relative.extension() != Some(OsStr::new("ko")) {
            continue;
        }
        let full = tree.join(&relative);
        let metadata = fs::symlink_metadata(&full)?;
        if !metadata.file_type().is_file() {
            continue;
        }
        ensure!(
            full.starts_with(&module_root)
                && !full.starts_with(&store_prefix)
                && !full.starts_with(&direct_store_prefix),
            "enumerated kernel module escapes runtime module directory: {}",
            full.display()
        );
        modules.push(full);
    }
    modules.sort_by(|left, right| {
        left.as_os_str()
            .as_bytes()
            .cmp(right.as_os_str().as_bytes())
    });
    Ok(modules)
}

fn validate_relative_directory(path: &Path, label: &str) -> Result<()> {
    ensure!(
        !path.as_os_str().is_empty()
            && path
                .components()
                .all(|component| matches!(component, Component::Normal(_))),
        "{label} must be a normalized relative path: {}",
        path.display()
    );
    Ok(())
}

fn materialize_symlinked_module_directory(
    tree: &Path,
    module_directory: &Path,
    backing_store: &Path,
) -> Result<()> {
    let resolved_target = resolve_in_tree_store_directory(tree, module_directory, backing_store)?;
    let module_root = tree.join(module_directory);
    let parent = module_root
        .parent()
        .context("runtime module directory has no parent")?;
    let parent_permissions = fs::metadata(parent)?.permissions();
    let parent_was_readonly = parent_permissions.mode() & 0o200 == 0;
    if parent_was_readonly {
        fs::set_permissions(
            parent,
            fs::Permissions::from_mode(parent_permissions.mode() | 0o200),
        )?;
    }

    let materialize = (|| -> Result<()> {
        fs::remove_file(&module_root).with_context(|| {
            format!("removing runtime module symlink {}", module_root.display())
        })?;
        copy_directory_tree_nofollow(&resolved_target, &module_root)
    })();

    let restore = if parent_was_readonly {
        fs::set_permissions(parent, parent_permissions)
    } else {
        Ok(())
    };
    materialize?;
    restore.with_context(|| format!("restoring permissions on {}", parent.display()))?;
    Ok(())
}

/// Resolves a symlinked module directory strictly inside `tree`, mapping
/// `/nix/store/...` targets to `tree.join(backing_store)`.
fn resolve_in_tree_store_directory(
    tree: &Path,
    relative: &Path,
    backing_store: &Path,
) -> Result<PathBuf> {
    let mut remaining: VecDeque<OsString> = relative
        .components()
        .map(|part| part.as_os_str().to_owned())
        .collect();
    let mut resolved = PathBuf::new();
    let mut links = 0usize;

    while let Some(part) = remaining.pop_front() {
        match Path::new(&part).components().next() {
            Some(Component::RootDir) => resolved.clear(),
            Some(Component::CurDir) => {}
            Some(Component::ParentDir) => {
                ensure!(
                    resolved.pop(),
                    "runtime module symlink escapes extracted image tree"
                );
            }
            Some(Component::Normal(name)) => {
                // Rootfs images mount their immutable lower store at /nix/store
                // only at boot; map /nix/store/... into the extracted backing
                // store even when no empty /nix mountpoint exists in the tree.
                if resolved.as_os_str().is_empty()
                    && name == "nix"
                    && remaining.front().is_some_and(|next| next == "store")
                    && fs::symlink_metadata(tree.join("nix/store"))
                        .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
                    && fs::symlink_metadata(tree.join(backing_store))
                        .is_ok_and(|metadata| metadata.file_type().is_dir())
                {
                    let _ = remaining.pop_front();
                    resolved = backing_store.to_path_buf();
                    continue;
                }
                let candidate = tree.join(&resolved).join(name);
                let metadata = fs::symlink_metadata(&candidate).with_context(|| {
                    format!(
                        "resolving runtime module link component {}",
                        candidate.display()
                    )
                })?;
                if metadata.file_type().is_symlink() {
                    links += 1;
                    ensure!(links <= 40, "excessive runtime module symlink chain");
                    let target = fs::read_link(&candidate)?;
                    for target_part in target.components().rev() {
                        remaining.push_front(target_part.as_os_str().to_owned());
                    }
                } else {
                    resolved.push(name);
                }
            }
            _ => bail!("invalid component in runtime module symlink target"),
        }
    }

    let target = tree.join(&resolved);
    let metadata = fs::symlink_metadata(&target)?;
    ensure!(
        metadata.file_type().is_dir(),
        "resolved runtime module target is not a directory: {}",
        target.display()
    );
    Ok(target)
}

/// Copies a directory tree into a newly created destination with fresh inodes
/// and preserved modes, never following symbolic links.
fn copy_directory_tree_nofollow(source: &Path, destination: &Path) -> Result<()> {
    let source_meta = fs::symlink_metadata(source)?;
    ensure!(
        source_meta.file_type().is_dir(),
        "expected directory when copying {}",
        source.display()
    );
    fs::create_dir(destination)
        .with_context(|| format!("creating materialized directory {}", destination.display()))?;
    // Keep the directory owner-writable while populating children, then restore
    // its exact source mode once all entries are in place.
    let target_mode = source_meta.permissions().mode() & 0o7777;
    fs::set_permissions(destination, fs::Permissions::from_mode(target_mode | 0o700))?;

    let mut children = fs::read_dir(source)?
        .map(|entry| entry.map(|entry| entry.file_name()))
        .collect::<std::io::Result<Vec<OsString>>>()?;
    children.sort_by(|left, right| left.as_bytes().cmp(right.as_bytes()));

    for name in children {
        let src_child = source.join(&name);
        let dst_child = destination.join(&name);
        let meta = fs::symlink_metadata(&src_child)?;
        let file_type = meta.file_type();
        if file_type.is_dir() {
            copy_directory_tree_nofollow(&src_child, &dst_child)?;
        } else if file_type.is_file() {
            fs::copy(&src_child, &dst_child).with_context(|| {
                format!(
                    "materializing module tree file {} -> {}",
                    src_child.display(),
                    dst_child.display()
                )
            })?;
            fs::set_permissions(
                &dst_child,
                fs::Permissions::from_mode(meta.permissions().mode() & 0o7777),
            )?;
        } else if file_type.is_symlink() {
            let link_target = fs::read_link(&src_child)?;
            symlink(&link_target, &dst_child).with_context(|| {
                format!("materializing module tree symlink {}", dst_child.display())
            })?;
        } else {
            bail!(
                "module tree contains unsupported special file {}",
                src_child.display()
            );
        }
    }

    fs::set_permissions(destination, fs::Permissions::from_mode(target_mode))?;
    Ok(())
}

fn write_sorted_file_list(root: &Path, output: &Path) -> Result<()> {
    let mut entries = vec![PathBuf::from(".")];
    collect_entries(root, Path::new(""), &mut entries)?;
    entries.sort_by(|left, right| {
        left.as_os_str()
            .as_bytes()
            .cmp(right.as_os_str().as_bytes())
    });
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(output)?;
    for path in entries {
        let bytes = path.as_os_str().as_bytes();
        if bytes.contains(&0) {
            bail!("filesystem tree contains a NUL pathname");
        }
        file.write_all(bytes)?;
        file.write_all(&[0])?;
    }
    file.sync_all()?;
    Ok(())
}

fn collect_entries(root: &Path, relative: &Path, entries: &mut Vec<PathBuf>) -> Result<()> {
    let directory = root.join(relative);
    let mut children = fs::read_dir(&directory)?
        .map(|entry| entry.map(|entry| entry.file_name()))
        .collect::<std::io::Result<Vec<OsString>>>()?;
    children.sort_by(|left, right| left.as_bytes().cmp(right.as_bytes()));
    for name in children {
        if name.as_bytes().contains(&0) || name == OsStr::new(".") || name == OsStr::new("..") {
            bail!("filesystem tree contains an unsafe pathname component");
        }
        let child = relative.join(name);
        let metadata = fs::symlink_metadata(root.join(&child))?;
        let kind = metadata.file_type();
        if !(kind.is_dir() || kind.is_file() || kind.is_symlink()) {
            bail!("filesystem tree contains a special file");
        }
        entries.push(child.clone());
        if kind.is_dir() {
            collect_entries(root, &child, entries)?;
        }
    }
    Ok(())
}

/// Sets every entry timestamp without following symbolic links.
///
/// # Errors
///
/// Returns an error when tree traversal or a no-follow timestamp update fails.
pub fn normalize_tree_times(root: &Path, epoch_seconds: i64) -> Result<()> {
    let mut entries = vec![PathBuf::new()];
    collect_entries(root, Path::new(""), &mut entries)?;
    let epoch = Timespec {
        tv_sec: epoch_seconds,
        tv_nsec: 0,
    };
    let timestamps = Timestamps {
        last_access: epoch,
        last_modification: epoch,
    };
    for relative in entries.into_iter().rev() {
        utimensat(
            CWD,
            root.join(relative),
            &timestamps,
            AtFlags::SYMLINK_NOFOLLOW,
        )?;
    }
    Ok(())
}

/// Makes every directory and regular file beneath `root` owner-writable without
/// following symbolic links.
///
/// Unpacked Nix store trees extracted from EROFS or initrd images carry `0555`
/// directory modes and `0444` file modes, which cause subsequent cleanup
/// (`rm -rf` or `remove_dir_all`) to fail with `EACCES`. Directories receive
/// owner `rwx` (`0o700`) before descending and regular files receive owner `w`
/// (`0o200`); symbolic links are never followed or modified. Missing paths are
/// treated as a no-op.
///
/// # Errors
///
/// Returns an error if metadata inspection, permission updates, or directory
/// traversal fails on an existing path.
pub fn make_tree_owner_writable(root: &Path) -> Result<()> {
    let metadata = match fs::symlink_metadata(root) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(error)
                .with_context(|| format!("inspecting staging tree {}", root.display()));
        }
    };

    let file_type = metadata.file_type();
    if file_type.is_symlink() {
        return Ok(());
    }

    let mode = metadata.permissions().mode() & 0o7777;
    if file_type.is_dir() {
        if mode & 0o700 != 0o700 {
            fs::set_permissions(root, fs::Permissions::from_mode(mode | 0o700))
                .with_context(|| format!("making staging directory writable {}", root.display()))?;
        }
        let mut children = fs::read_dir(root)
            .with_context(|| format!("reading staging directory {}", root.display()))?
            .map(|entry| entry.map(|entry| entry.path()))
            .collect::<std::io::Result<Vec<_>>>()?;
        children.sort_by(|left, right| {
            left.as_os_str()
                .as_bytes()
                .cmp(right.as_os_str().as_bytes())
        });
        for child in children {
            make_tree_owner_writable(&child)?;
        }
    } else if file_type.is_file() && mode & 0o200 == 0 {
        fs::set_permissions(root, fs::Permissions::from_mode(mode | 0o200))
            .with_context(|| format!("making staging file writable {}", root.display()))?;
    }
    Ok(())
}

/// Normalizes read-only permissions beneath `root` and removes the staging
/// tree without following symbolic links.
///
/// # Errors
///
/// Returns an error if permission normalization or tree removal fails.
pub fn remove_staging_tree(root: &Path) -> Result<()> {
    let metadata = match fs::symlink_metadata(root) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(error)
                .with_context(|| format!("inspecting staging tree {}", root.display()));
        }
    };

    make_tree_owner_writable(root)?;
    if metadata.file_type().is_dir() {
        fs::remove_dir_all(root)
            .with_context(|| format!("removing staging directory {}", root.display()))?;
    } else {
        fs::remove_file(root)
            .with_context(|| format!("removing staging entry {}", root.display()))?;
    }
    Ok(())
}

async fn require_bounded_file(path: &Path, maximum: u64, label: &str) -> Result<u64> {
    let metadata = tokio::fs::symlink_metadata(path).await?;
    if !metadata.is_file() || metadata.len() == 0 || metadata.len() > maximum {
        bail!("{label} is empty, special, or exceeds its byte budget");
    }
    Ok(metadata.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runtime_module_walk_is_sorted_scoped_and_ignores_nix_store() -> Result<()> {
        let temporary = tempfile::tempdir()?;
        let runtime = temporary.path().join("lib/modules/7.2.3/kernel");
        let store = temporary.path().join(
            "nix/store/00000000000000000000000000000000-linux-7.2.3/lib/modules/7.2.3/kernel",
        );
        fs::create_dir_all(&runtime)?;
        fs::create_dir_all(&store)?;
        fs::write(runtime.join("z.ko"), b"z")?;
        fs::write(runtime.join("a.ko"), b"a")?;
        fs::write(store.join("store_only.ko"), b"immutable")?;
        fs::hard_link(store.join("store_only.ko"), runtime.join("shared.ko"))?;
        std::os::unix::fs::symlink("/outside.ko", runtime.join("link.ko"))?;

        let modules = prepare_runtime_kernel_modules(
            temporary.path(),
            Path::new("lib/modules/7.2.3"),
            Path::new("nix/store"),
        )?;

        assert_eq!(
            modules,
            vec![
                runtime.join("a.ko"),
                runtime.join("shared.ko"),
                runtime.join("z.ko"),
            ]
        );
        Ok(())
    }

    #[test]
    fn materializes_symlinked_root_module_directory_without_touching_store() -> Result<()> {
        let temporary = tempfile::tempdir()?;
        let store_object = "00000000000000000000000000000000-linux-7.2.3";
        let store_modules = temporary
            .path()
            .join("usr/lib/aos/nix/store")
            .join(store_object)
            .join("lib/modules/7.2.3");
        let store_kernel = store_modules.join("kernel/net");
        fs::create_dir_all(&store_kernel)?;
        fs::write(store_kernel.join("gve.ko"), b"unsigned gve")?;
        fs::write(store_modules.join("modules.dep"), b"kernel/net/gve.ko:\n")?;
        fs::set_permissions(
            store_kernel.join("gve.ko"),
            fs::Permissions::from_mode(0o444),
        )?;
        fs::set_permissions(&store_kernel, fs::Permissions::from_mode(0o555))?;
        fs::set_permissions(&store_modules, fs::Permissions::from_mode(0o555))?;

        let modules_parent = temporary.path().join("usr/lib/modules");
        fs::create_dir_all(&modules_parent)?;
        symlink(
            format!("/nix/store/{store_object}/lib/modules/7.2.3"),
            modules_parent.join("7.2.3"),
        )?;
        fs::set_permissions(&modules_parent, fs::Permissions::from_mode(0o555))?;

        let modules = prepare_runtime_kernel_modules(
            temporary.path(),
            Path::new("usr/lib/modules/7.2.3"),
            Path::new("usr/lib/aos/nix/store"),
        )?;

        let materialized_root = modules_parent.join("7.2.3");
        assert!(
            fs::symlink_metadata(&materialized_root)?
                .file_type()
                .is_dir()
        );
        assert_eq!(modules, vec![materialized_root.join("kernel/net/gve.ko")]);
        assert_eq!(
            fs::read(materialized_root.join("modules.dep"))?,
            b"kernel/net/gve.ko:\n"
        );
        assert_eq!(
            fs::metadata(&modules_parent)?.permissions().mode() & 0o7777,
            0o555
        );

        // Replacing the materialized module must leave the immutable store untouched.
        let replacement = temporary.path().join("signed.ko");
        fs::write(&replacement, b"signed gve")?;
        let materialized_dir = materialized_root.join("kernel/net");
        fs::set_permissions(&materialized_dir, fs::Permissions::from_mode(0o755))?;
        fs::rename(&replacement, materialized_root.join("kernel/net/gve.ko"))?;
        assert_eq!(fs::read(store_kernel.join("gve.ko"))?, b"unsigned gve");

        // Restore write permissions so TempDir cleanup succeeds cleanly.
        make_tree_owner_writable(temporary.path())?;
        Ok(())
    }

    #[test]
    fn rejects_runtime_module_symlink_escaping_image_tree() -> Result<()> {
        let temporary = tempfile::tempdir()?;
        let outside = tempfile::tempdir()?;
        fs::create_dir_all(temporary.path().join("usr/lib/modules"))?;
        symlink(
            outside.path(),
            temporary.path().join("usr/lib/modules/7.2.3"),
        )?;

        let error = prepare_runtime_kernel_modules(
            temporary.path(),
            Path::new("usr/lib/modules/7.2.3"),
            Path::new("usr/lib/aos/nix/store"),
        )
        .expect_err("host symlink must fail closed");
        assert!(
            error
                .to_string()
                .contains("resolving runtime module link component")
        );
        Ok(())
    }

    #[test]
    fn normalized_list_is_nul_terminated_and_sorted() -> Result<()> {
        let temporary = tempfile::tempdir()?;
        fs::create_dir(temporary.path().join("b"))?;
        fs::write(temporary.path().join("a"), b"a")?;
        let list = temporary.path().join("list");
        write_sorted_file_list(temporary.path(), &list)?;
        assert_eq!(fs::read(list)?, b".\0a\0b\0");
        Ok(())
    }

    #[test]
    fn remove_staging_tree_handles_read_only_nix_store_trees_without_following_symlinks()
    -> Result<()> {
        let workspace = tempfile::tempdir()?;
        let outside_file = workspace.path().join("outside-readonly");
        fs::write(&outside_file, b"untouched")?;
        fs::set_permissions(&outside_file, fs::Permissions::from_mode(0o444))?;

        let staging = workspace.path().join("trees");
        let store_pkg = staging.join("root/usr/lib/aos/nix/store/aaaa-pkg/bin");
        fs::create_dir_all(&store_pkg)?;
        let binary = store_pkg.join("tool");
        fs::write(&binary, b"elf")?;
        std::os::unix::fs::symlink(&outside_file, store_pkg.join("external-link"))?;

        // Lock permissions bottom-up to match unpacked Nix store 0555/0444 trees.
        fs::set_permissions(&binary, fs::Permissions::from_mode(0o444))?;
        fs::set_permissions(&store_pkg, fs::Permissions::from_mode(0o555))?;
        fs::set_permissions(
            store_pkg.parent().context("missing pkg dir")?,
            fs::Permissions::from_mode(0o555),
        )?;
        fs::set_permissions(
            staging.join("root/usr/lib/aos/nix/store"),
            fs::Permissions::from_mode(0o555),
        )?;

        // Plain remove_dir_all fails with EACCES on 0555 directories.
        assert!(fs::remove_dir_all(&staging).is_err());

        remove_staging_tree(&staging)?;
        assert!(!staging.exists());

        // Symlink target outside the staging tree must remain untouched and 0444.
        assert_eq!(fs::read(&outside_file)?, b"untouched");
        assert_eq!(
            fs::metadata(&outside_file)?.permissions().mode() & 0o7777,
            0o444
        );
        // Removing an already-absent staging path is a clean no-op.
        remove_staging_tree(&staging)?;
        Ok(())
    }
}
