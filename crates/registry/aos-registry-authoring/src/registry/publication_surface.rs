//! Shared file-inventory, exact-hash snapshotting, and pack validation primitives
//! for static origin upload, Hub publication inventory, and local staging.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

use anyhow::{Context as _, Result, bail};
use aos_core::Sha256Digest;
use sha2::{Digest as _, Sha256};

/// Copies exactly `expected_size` bytes from `source` to `destination`, returning
/// the lowercase hex SHA-256 digest of the transferred bytes.
///
/// Fails if `source` yields fewer or more than `expected_size` bytes.
pub(crate) fn copy_and_hash_exact(
    source: &mut impl Read,
    destination: &mut impl Write,
    expected_size: u64,
    label: &str,
) -> Result<String> {
    let mut digest = Sha256::new();
    let mut remaining = expected_size;
    let mut buffer = [0_u8; 64 * 1024];

    while remaining > 0 {
        let limit = usize::try_from(remaining.min(buffer.len() as u64))?;
        let count = source
            .read(&mut buffer[..limit])
            .with_context(|| format!("reading publication object {label}"))?;
        anyhow::ensure!(
            count != 0,
            "publication object is shorter than its declared size: {label}"
        );
        destination
            .write_all(&buffer[..count])
            .with_context(|| format!("copying publication object {label}"))?;
        digest.update(&buffer[..count]);
        remaining -= u64::try_from(count)?;
    }

    anyhow::ensure!(
        source
            .read(&mut buffer[..1])
            .with_context(|| format!("checking publication object size {label}"))?
            == 0,
        "publication object is longer than its declared size: {label}"
    );
    Ok(hex::encode(digest.finalize()))
}

/// Opens `path` as a regular file without following symlinks and reads its
/// entire contents bounded by `maximum_bytes`, failing if the file changes size.
pub(crate) fn read_bounded_regular_nofollow(path: &Path, maximum_bytes: u64) -> Result<Vec<u8>> {
    let mut source = aos_fs::open_regular_nofollow(path, false)
        .with_context(|| format!("opening {} without following links", path.display()))?;
    let metadata = source
        .metadata()
        .with_context(|| format!("reading metadata for {}", path.display()))?;
    if !metadata.is_file() || metadata.len() > maximum_bytes {
        bail!(
            "{} is absent or exceeds its publication limit",
            path.display()
        );
    }
    let limit = usize::try_from(maximum_bytes).context("publication size limit overflow")?;
    let bytes = aos_fs::read_bounded(&mut source, limit)
        .with_context(|| format!("reading {}", path.display()))?;
    if bytes.len() as u64 != metadata.len() {
        bail!(
            "{} changed or exceeds its publication limit",
            path.display()
        );
    }
    Ok(bytes)
}

/// Reads an already-opened pinned file handle from offset 0, ensuring it stays
/// within `maximum_bytes` and does not grow while read.
pub(crate) fn read_pinned_exact(
    mut file: File,
    label: &str,
    maximum_bytes: u64,
) -> Result<Vec<u8>> {
    let size = file.metadata()?.len();
    anyhow::ensure!(
        size <= maximum_bytes,
        "publication control object exceeds its {maximum_bytes} byte limit: {label}"
    );
    file.seek(SeekFrom::Start(0))?;
    let mut bytes = vec![0_u8; usize::try_from(size)?];
    file.read_exact(&mut bytes)
        .with_context(|| format!("reading pinned publication object {label}"))?;
    let mut excess = [0_u8; 1];
    anyhow::ensure!(
        file.read(&mut excess)? == 0,
        "publication control object grew while it was read: {label}"
    );
    Ok(bytes)
}

/// Hashes a regular file and verifies its observed byte count matches its metadata
/// length before and after hashing, returning `(byte_size, "sha256:<hex>")`.
pub(crate) fn hash_regular_file_prefixed(path: &Path) -> Result<(u64, String)> {
    let mut file = File::open(path).with_context(|| format!("opening {}", path.display()))?;
    let expected_size = file.metadata()?.len();
    let (observed_size, digest) = Sha256Digest::from_reader_counted(&mut file)
        .with_context(|| format!("hashing {}", path.display()))?;
    if observed_size != expected_size || file.metadata()?.len() != expected_size {
        bail!("file changed while hashing: {}", path.display());
    }
    Ok((observed_size, format!("sha256:{}", digest.hex())))
}

/// Writes `bytes` into an unnamed temporary file snapshot and flushes it.
pub(crate) fn snapshot_bytes_to_tempfile(
    bytes: &[u8],
    description: &str,
) -> Result<tempfile::NamedTempFile> {
    let mut snapshot = tempfile::NamedTempFile::new()
        .with_context(|| format!("creating {description}"))?;
    snapshot
        .write_all(bytes)
        .with_context(|| format!("writing {description}"))?;
    snapshot
        .flush()
        .with_context(|| format!("flushing {description}"))?;
    Ok(snapshot)
}

/// Snapshots a local file into a descriptor-stable temporary file while
/// verifying no symlinks, exact byte length, mtime stability, and lowercase hex SHA-256.
pub(crate) fn snapshot_verified_file(
    source_path: &Path,
    relative_path: &str,
    expected_size: u64,
    expected_sha256: &str,
) -> Result<tempfile::NamedTempFile> {
    let before = std::fs::symlink_metadata(source_path)
        .with_context(|| format!("stat staged delivery object {}", source_path.display()))?;
    if before.file_type().is_symlink() || !before.is_file() || before.len() != expected_size {
        bail!(
            "staged delivery object '{relative_path}' is absent or does not match signed size"
        );
    }

    let mut source = aos_fs::open_regular_nofollow(source_path, false)
        .with_context(|| format!("opening staged delivery object {}", source_path.display()))?;
    let opened = source.metadata().with_context(|| {
        format!(
            "stat opened staged delivery object {}",
            source_path.display()
        )
    })?;
    if opened.len() != before.len() || opened.modified().ok() != before.modified().ok() {
        bail!("staged delivery object '{relative_path}' changed while it was opened");
    }

    let mut snapshot = tempfile::NamedTempFile::new()
        .context("creating descriptor-stable delivery upload snapshot")?;
    let digest = copy_and_hash_exact(&mut source, &mut snapshot, expected_size, relative_path)
        .with_context(|| {
            format!("staged delivery object '{relative_path}' changed or exceeded signed size")
        })?;

    let after = source
        .metadata()
        .with_context(|| format!("restat staged delivery object {}", source_path.display()))?;
    if after.len() != before.len()
        || after.modified().ok() != before.modified().ok()
        || digest != expected_sha256
    {
        bail!(
            "staged delivery object '{relative_path}' changed or does not match signed identity"
        );
    }
    snapshot
        .flush()
        .context("flushing descriptor-stable delivery upload snapshot")?;
    Ok(snapshot)
}

/// Validates a Git pack index against its companion `.pack` file on disk using
/// bounded, non-symlink reads, returning the validated index bytes.
pub(crate) fn read_and_validate_pack_index_pair(
    index_relative_path: &str,
    index_source: &Path,
    pack_source: &Path,
) -> Result<Vec<u8>> {
    let index_bytes = read_bounded_regular_nofollow(
        index_source,
        aos_registry_format::pack_index::MAX_PUBLISHED_PACK_INDEX_BYTES,
    )?;
    let pack_bytes = read_bounded_regular_nofollow(
        pack_source,
        aos_registry_format::pack_index::MAX_PUBLISHED_PACK_BYTES,
    )?;
    aos_registry_format::pack_index::validate_against_pack(
        index_relative_path,
        &index_bytes,
        &pack_bytes,
    )
    .with_context(|| format!("validating pack/index pair {index_relative_path}"))?;
    Ok(index_bytes)
}

/// Atomically creates a new durable file without overwriting an existing one,
/// fsyncing both the file and its parent directory.
pub(crate) fn write_new_durable(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path.parent().context("durable target path lacks a parent")?;
    std::fs::create_dir_all(parent)?;
    let mut temporary = tempfile::NamedTempFile::new_in(parent)?;
    temporary.write_all(bytes)?;
    temporary.as_file().sync_all()?;
    temporary
        .persist_noclobber(path)
        .map_err(|error| error.error)?;
    aos_fs::sync_directory(parent)?;
    Ok(())
}
