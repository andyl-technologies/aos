//! Safe OCI archive ingestion and deterministic OCI/Docker archive export.
//!
//! OCI archives are treated as transport envelopes: extraction accepts only
//! regular files and directories beneath the temporary layout root. Symlinks,
//! hard links, devices, duplicate paths, absolute paths, and parent traversal
//! are rejected before any entry is unpacked.

use std::fs::{self, File};
use std::io::{BufReader, Seek as _, SeekFrom, Write as _};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};
use aos_archive::{DeterministicTarBuilder, SafeTarOptions, extract_tar_safe};
use aos_fs::{Durability, OverwritePolicy, StagedFile};
use aos_oci_types::{
    ImageIndex, MediaType, RepositoryName, Sha256Digest, Tag, to_canonical_json,
};
use serde::Serialize;
use tempfile::{NamedTempFile, TempDir};

use crate::layout::{
    OCI_LAYOUT_MARKER, VerifiedImage, copy_uncompressed_layer, copy_verified_blob,
    open_verified_blob, read_verified_blob,
};
use crate::reference::PlatformSelector;
use crate::verify_layout;

const MAX_ARCHIVE_ENTRIES: usize = 100_000;
const MAX_ARCHIVE_BYTES: u64 = 64 * 1024 * 1024 * 1024;

/// A directory-backed OCI layout, optionally owned by a temporary extraction.
pub struct PreparedLayout {
    root: PathBuf,
    _temporary: Option<TempDir>,
}

impl PreparedLayout {
    /// Returns the directory containing `oci-layout`, `index.json`, and blobs.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }
}

/// Opens a directory layout or safely extracts an OCI archive into a temporary layout.
///
/// The top-level source may be a symlink, matching the conventional Nix
/// result-link workflow. Directory entries and archive members remain subject
/// to the stricter no-link traversal policy.
///
/// # Errors
///
/// Returns an error when the source is neither a directory nor a regular file,
/// the tar stream is malformed, an entry is unsafe or duplicated, or the
/// bounded entry/byte totals are exceeded.
pub fn prepare_layout(source: &Path) -> Result<PreparedLayout> {
    let metadata = fs::metadata(source)
        .with_context(|| format!("reading OCI source metadata at {}", source.display()))?;
    if metadata.is_dir() {
        let root = if source.join("oci-layout").is_file() {
            source.to_path_buf()
        } else if source.join("layout/oci-layout").is_file() {
            source.join("layout")
        } else {
            source.to_path_buf()
        };
        return Ok(PreparedLayout {
            root,
            _temporary: None,
        });
    }
    ensure!(
        metadata.file_type().is_file(),
        "OCI source must be a directory or regular tar file"
    );

    let temporary = tempfile::tempdir().context("creating OCI archive extraction directory")?;
    let file = File::open(source).with_context(|| format!("opening {}", source.display()))?;
    extract_tar_safe(
        BufReader::new(file),
        temporary.path(),
        SafeTarOptions::new(MAX_ARCHIVE_ENTRIES, MAX_ARCHIVE_BYTES, MAX_ARCHIVE_BYTES),
    )
    .context("extracting OCI archive")?;

    Ok(PreparedLayout {
        root: temporary.path().to_path_buf(),
        _temporary: Some(temporary),
    })
}

/// Writes a deterministic uncompressed OCI-layout tar archive.
///
/// # Errors
///
/// Returns an error when layout traversal encounters a link or special file,
/// an input changes while being archived, the destination parent is absent, or
/// the temporary archive cannot be atomically persisted.
pub fn write_oci_archive(root: &Path, output: &Path) -> Result<()> {
    let verified = verify_layout(root, None)?;
    let index = selected_index_bytes(&verified)?;
    let mut descriptors = vec![verified.manifest.clone(), verified.config.clone()];
    descriptors.extend(verified.layers.clone());
    descriptors.sort_by_key(|descriptor| descriptor.digest);
    descriptors.dedup_by_key(|descriptor| descriptor.digest);

    atomic_tar(output, |builder| {
        builder
            .append_directory(Path::new("blobs"), 0o755)
            .context("archiving directory blobs")?;
        builder
            .append_directory(Path::new("blobs/sha256"), 0o755)
            .context("archiving directory blobs/sha256")?;
        for descriptor in &descriptors {
            let mut file = open_verified_blob(root, descriptor)?;
            let path = PathBuf::from("blobs/sha256").join(descriptor.digest.encoded());
            builder
                .append_reader(&path, &mut file, descriptor.size, 0o644)
                .with_context(|| format!("archiving {}", path.display()))?;
        }
        builder
            .append_bytes(Path::new("index.json"), &index, 0o644)
            .context("archiving index.json")?;
        builder
            .append_bytes(Path::new("oci-layout"), OCI_LAYOUT_MARKER, 0o644)
            .context("archiving oci-layout")?;
        Ok(())
    })
}

/// Copies one verified, reachable image graph into a clean OCI layout directory.
///
/// The destination must already exist and be empty. Only the selected index,
/// manifest, config, and ordered layers are copied, so resumable-state debris
/// and stale blobs can never enter the published layout.
///
/// # Errors
///
/// Returns an error when verification fails, the destination is not an empty
/// directory, a source changes, or any output cannot be created exclusively.
pub fn write_oci_layout(root: &Path, output: &Path) -> Result<VerifiedImage> {
    let mut verified = verify_layout(root, None)?;
    ensure!(output.is_dir(), "OCI layout destination is not a directory");
    ensure!(
        fs::read_dir(output)
            .context("reading OCI layout destination")?
            .next()
            .is_none(),
        "OCI layout destination is not empty"
    );
    let blob_directory = output.join("blobs/sha256");
    fs::create_dir_all(&blob_directory).context("creating OCI blob destination")?;

    let index_bytes = selected_index_bytes(&verified)?;
    write_new_file(&output.join("oci-layout"), OCI_LAYOUT_MARKER)?;
    write_new_file(&output.join("index.json"), &index_bytes)?;

    let mut descriptors = vec![verified.manifest.clone(), verified.config.clone()];
    descriptors.extend(verified.layers.clone());
    descriptors.sort_by_key(|descriptor| descriptor.digest);
    descriptors.dedup_by_key(|descriptor| descriptor.digest);

    for descriptor in &descriptors {
        let path = blob_directory.join(descriptor.digest.encoded());
        copy_verified_blob(root, descriptor, &path)?;
    }

    // Source blobs and layer DiffIDs were verified above, and each copied blob
    // was size- and SHA-256-verified in-flight while writing to `output`.
    // Return the matching projection for the freshly written root index without
    // re-reading and decompressing the output layout a third time.
    verified.index_digest = Sha256Digest::digest(&index_bytes);
    verified.manifest.platform = Some(verified.platform.clone());
    Ok(verified)
}

fn selected_index_bytes(verified: &VerifiedImage) -> Result<Vec<u8>> {
    let mut manifest = verified.manifest.clone();
    manifest.platform = Some(verified.platform.clone());
    let index = ImageIndex {
        schema_version: 2,
        media_type: Some(MediaType::OciImageIndex),
        artifact_type: None,
        manifests: vec![manifest],
        subject: None,
        annotations: verified.index_annotations.clone(),
    };
    index.validate()?;
    to_canonical_json(&index).map_err(Into::into)
}

fn write_new_file(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .with_context(|| format!("creating {}", path.display()))?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

/// Writes a deterministic Docker-load archive for one verified platform.
///
/// Layers are decompressed to Docker `layer.tar` members and named by their
/// already-verified DiffIDs. The config bytes are preserved exactly. No Docker
/// or Podman daemon is invoked.
///
/// # Errors
///
/// Returns an error when layout verification fails, a layer cannot be
/// decompressed, a descriptor blob is unavailable, the repository tag is
/// malformed for Docker archive JSON, or the output cannot be persisted.
pub fn write_docker_archive(
    root: &Path,
    output: &Path,
    platform: Option<&PlatformSelector>,
    repository_tags: &[String],
) -> Result<VerifiedImage> {
    for repository_tag in repository_tags {
        validate_docker_repository_tag(repository_tag)?;
    }
    let verified = verify_layout(root, platform)?;
    let parent = output_parent(output);
    ensure!(
        parent.is_dir(),
        "Docker archive output parent does not exist"
    );

    let config_hex = digest_hex(&verified.config.digest)?;
    let config_name = format!("{config_hex}.json");
    let config_bytes = read_verified_blob(root, &verified.config)?;

    let mut layer_files = Vec::new();
    let mut layer_names = Vec::new();
    for ((descriptor, diff_id), index) in verified
        .layers
        .iter()
        .zip(&verified.image_config.rootfs.diff_ids)
        .zip(0_usize..)
    {
        let diff_hex = digest_hex(diff_id)?;
        let layer_name = format!("{diff_hex}/layer.tar");
        let mut temporary = NamedTempFile::new_in(parent)
            .with_context(|| format!("creating temporary Docker layer {index}"))?;
        let source = open_verified_blob(root, descriptor)?;
        let size = copy_uncompressed_layer(source, descriptor.media_type, temporary.as_file_mut())?;
        temporary
            .as_file_mut()
            .seek(SeekFrom::Start(0))
            .context("rewinding temporary Docker layer")?;
        layer_files.push((diff_hex, temporary, size));
        layer_names.push(layer_name);
    }

    #[derive(Serialize)]
    struct DockerManifest<'a> {
        #[serde(rename = "Config")]
        config: &'a str,
        #[serde(rename = "RepoTags")]
        repo_tags: &'a [String],
        #[serde(rename = "Layers")]
        layers: &'a [String],
    }
    let manifest = serde_json::to_vec(&[DockerManifest {
        config: &config_name,
        repo_tags: repository_tags,
        layers: &layer_names,
    }])
    .context("encoding Docker archive manifest")?;

    atomic_tar(output, |builder| {
        for (diff_hex, temporary, size) in &mut layer_files {
            builder
                .append_directory(Path::new(diff_hex), 0o755)
                .with_context(|| format!("archiving directory {diff_hex}"))?;
            let layer_name = PathBuf::from(diff_hex.as_str()).join("layer.tar");
            builder
                .append_reader(&layer_name, temporary.as_file_mut(), *size, 0o644)
                .with_context(|| format!("archiving {}", layer_name.display()))?;
        }
        builder
            .append_bytes(Path::new(&config_name), &config_bytes, 0o644)
            .with_context(|| format!("archiving {config_name}"))?;
        builder
            .append_bytes(Path::new("manifest.json"), &manifest, 0o644)
            .context("archiving manifest.json")?;
        Ok(())
    })?;

    Ok(verified)
}

fn validate_docker_repository_tag(value: &str) -> Result<()> {
    ensure!(
        !value.contains('@'),
        "Docker archive RepoTags must not contain a digest"
    );
    let final_slash = value.rfind('/').map_or(0, |index| index + 1);
    let tag_offset = value[final_slash..]
        .rfind(':')
        .context("Docker archive RepoTag must include a tag")?;
    let split = final_slash + tag_offset;
    let name = &value[..split];
    let tag = &value[split + 1..];
    Tag::parse(tag)?;

    let first = name.split('/').next().unwrap_or_default();
    if name.contains('/')
        && (first.contains('.') || first.contains(':') || first.eq_ignore_ascii_case("localhost"))
    {
        crate::RegistryReference::parse(value)?;
    } else {
        RepositoryName::parse(name)?;
    }
    Ok(())
}

fn atomic_tar(
    output: &Path,
    populate: impl FnOnce(&mut DeterministicTarBuilder<StagedFile>) -> Result<()>,
) -> Result<()> {
    let parent = output_parent(output);
    ensure!(parent.is_dir(), "archive output parent does not exist");
    let mut builder = DeterministicTarBuilder::create_staged(output, 0o644)
        .context("creating temporary archive")?;
    populate(&mut builder)?;
    builder
        .finish_atomic(OverwritePolicy::Replace, Durability::Full)
        .with_context(|| format!("persisting archive to {}", output.display()))?;
    Ok(())
}

fn output_parent(path: &Path) -> &Path {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

fn digest_hex(digest: &aos_oci_types::Sha256Digest) -> Result<String> {
    digest
        .to_string()
        .strip_prefix("sha256:")
        .map(str::to_owned)
        .context("SHA-256 digest lost its algorithm prefix")
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn archive_path_validation_rejects_every_escape_shape() {
        assert!(aos_archive::validate_relative_path(Path::new("blobs/sha256/abc")).is_ok());
        for path in [
            "",
            ".",
            "../index.json",
            "/index.json",
            "blobs/../index.json",
        ] {
            assert!(
                aos_archive::validate_relative_path(Path::new(path)).is_err(),
                "{path}"
            );
        }
    }
}
