//! Deterministic reconstruction of module-bearing filesystems.

use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::Write as _;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, bail};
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

/// Lists regular `.ko` files below a reconstructed tree without following
/// symbolic links.
///
/// # Errors
///
/// Returns an error when traversal fails or encounters a special file.
pub fn kernel_modules(tree: &Path) -> Result<Vec<PathBuf>> {
    let mut entries = Vec::new();
    collect_entries(tree, Path::new(""), &mut entries)?;
    let mut modules = entries
        .into_iter()
        .filter(|relative| relative.extension() == Some(OsStr::new("ko")))
        .map(|relative| tree.join(relative))
        .collect::<Vec<_>>();
    modules.sort_by(|left, right| {
        left.as_os_str()
            .as_bytes()
            .cmp(right.as_os_str().as_bytes())
    });
    Ok(modules)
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
    fn module_walk_is_sorted_and_does_not_follow_links() -> Result<()> {
        let temporary = tempfile::tempdir()?;
        fs::create_dir_all(temporary.path().join("lib/modules"))?;
        fs::write(temporary.path().join("lib/modules/z.ko"), b"z")?;
        fs::write(temporary.path().join("lib/modules/a.ko"), b"a")?;
        std::os::unix::fs::symlink("/outside.ko", temporary.path().join("lib/modules/link"))?;
        let modules = kernel_modules(temporary.path())?;
        assert!(modules[0].ends_with("a.ko"));
        assert!(modules[1].ends_with("z.ko"));
        assert_eq!(modules.len(), 2);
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
