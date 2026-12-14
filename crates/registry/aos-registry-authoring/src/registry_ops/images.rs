//! Provider-neutral disk-image publication inspection.
//!
//! The registry authenticates disk bytes and an opaque provider-owned artifact
//! contract. It does not interpret boot media, slot, recovery, verification, or
//! filesystem fields inside that contract.
//!
//! One artifact set may contain several disk encodings. Each format selects
//! `image-delivery-<format>.json`; single-format producers may retain the
//! original `image-delivery.json`. All encodings bind the same opaque
//! `image-info.json` and immutable artifact-set reference.

use crate::registry_ops::images::files::{
    FileIdentity, ValidatedImageDirectory, ValidatedImageFile, file_identity,
    open_canonical_store_regular_file, open_stable_regular_file_at_with_links, sha256_open_file,
    validate_lower_sha256, validate_single_filename, verify_stable_regular_file,
};
use crate::registry_ops::store_paths::{StorePathInfo, store_dir_from_store_path};
use anyhow::{Context, Result, bail};
use aos_registry_client::registry::parse::{
    ImageArtifactContractDocumentReference, ImageArtifactContractReference, ImageCompression,
    ImageDelivery, ImageStoreReference, ImageTarget,
};
use aos_registry_format::consumer::validate_package_name;
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::{Seek as _, SeekFrom};
use std::path::PathBuf;

/// A fully validated provider-neutral disk-image publication input.
pub(in crate::registry_ops) struct PublishedImage {
    pub(in crate::registry_ops) format: String,
    /// Canonical directory store output interpreted by the selected provider.
    pub(in crate::registry_ops) payload: StorePathInfo,
    /// Canonical regular-file store output containing the disk encoding.
    pub(in crate::registry_ops) store: StorePathInfo,
    /// Canonical regular-file store output containing the artifact contract.
    pub(in crate::registry_ops) info_store: StorePathInfo,
    pub(in crate::registry_ops) delivery: ImageDelivery,
    /// Pinned provider artifact directory retained through commit.
    pub(in crate::registry_ops) directory: ValidatedImageDirectory,
    /// Exact validated disk store output retained through commit.
    pub(in crate::registry_ops) disk: ValidatedImageFile,
    /// Exact validated contract store output retained through commit.
    pub(in crate::registry_ops) image_info: ValidatedImageFile,
    /// Neutral delivery envelope retained to detect replacement.
    pub(in crate::registry_ops) producer_delivery: ValidatedImageFile,
    /// Contract copy in the provider artifact set, retained to detect replacement.
    pub(in crate::registry_ops) producer_image_info: ValidatedImageFile,
}

/// Provider-neutral delivery envelope projected from the selected contract.
///
/// Unknown fields remain opaque. The selected image package validates their
/// schema before publishing this store output.
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ProducerImageInfo {
    schema_version: u32,
    name: String,
    version: String,
    architecture: String,
    platform: String,
    format: String,
    filename: String,
    media_type: String,
    compression: ImageCompression,
    byte_size: u64,
    sha256: String,
    logical_disk_sha256: String,
    compatible_targets: Vec<ImageTarget>,
}

const MAX_IMAGE_INFO_BYTES: u64 = 1024 * 1024;

/// Store path metadata for an image artifact set and its projected disk/info outputs.
pub(in crate::registry_ops) struct PublishedImageStorePaths {
    pub payload: StorePathInfo,
    pub disk: StorePathInfo,
    pub info: StorePathInfo,
}

/// Validates generic artifact identities without interpreting provider fields.
pub(in crate::registry_ops) fn inspect_published_image(
    format: &str,
    contract_schema: &str,
    coordinate: crate::registry_ops::PackageCoordinate<'_>,
    stores: PublishedImageStorePaths,
) -> Result<PublishedImage> {
    let PublishedImageStorePaths {
        payload,
        disk: disk_store,
        info: info_store,
    } = stores;
    validate_single_filename(format, "image format")?;

    let directory = open_validated_artifact_root(&payload)?;
    let (producer, producer_delivery) =
        read_and_validate_delivery_envelope(&directory, format, coordinate)?;
    let disk = verify_disk_artifact(&directory, &disk_store, &producer)?;
    let contract = verify_contract_artifact(&directory, &info_store)?;

    let delivery = build_validated_delivery(
        format,
        contract_schema,
        coordinate,
        &payload,
        &info_store,
        producer,
        &contract,
    )?;

    Ok(PublishedImage {
        format: format.to_string(),
        payload,
        store: disk_store,
        info_store,
        delivery,
        directory,
        disk,
        image_info: contract.image_info,
        producer_delivery,
        producer_image_info: contract.producer_image_info,
    })
}

fn open_validated_artifact_root(payload: &StorePathInfo) -> Result<ValidatedImageDirectory> {
    if store_dir_from_store_path(&payload.path).is_none() {
        bail!("published image artifact set must be a canonical Nix store path");
    }
    let root_path = PathBuf::from(&payload.path);
    let canonical_payload = fs::canonicalize(&root_path)
        .with_context(|| format!("canonicalizing image artifact set {}", payload.path))?;
    if canonical_payload != root_path {
        bail!("published image artifact set must not traverse aliases or symlinks");
    }

    let root_meta = fs::symlink_metadata(&root_path)
        .with_context(|| format!("inspecting image artifact set {}", root_path.display()))?;
    if root_meta.file_type().is_symlink() || !root_meta.is_dir() {
        bail!("published image artifact set must be a real directory");
    }
    let root_handle = rustix::fs::open(
        &root_path,
        rustix::fs::OFlags::RDONLY
            | rustix::fs::OFlags::DIRECTORY
            | rustix::fs::OFlags::CLOEXEC
            | rustix::fs::OFlags::NOFOLLOW,
        rustix::fs::Mode::empty(),
    )
    .with_context(|| format!("opening image artifact set {}", root_path.display()))?;
    let root_file = fs::File::from(root_handle);
    let root_identity = file_identity(&root_file.metadata()?);
    if file_identity(&root_meta) != root_identity {
        bail!("image artifact set identity changed while opening");
    }

    Ok(ValidatedImageDirectory {
        path: root_path,
        file: root_file,
        identity: root_identity,
    })
}

fn read_and_validate_delivery_envelope(
    directory: &ValidatedImageDirectory,
    format: &str,
    coordinate: crate::registry_ops::PackageCoordinate<'_>,
) -> Result<(ProducerImageInfo, ValidatedImageFile)> {
    // Delivery facts and provider facts have separate owners. The registry
    // interprets the former while authenticating the latter as opaque bytes.
    let format_delivery = format!("image-delivery-{format}.json");
    let delivery_name = match fs::symlink_metadata(directory.path.join(&format_delivery)) {
        Ok(_) => format_delivery,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            "image-delivery.json".to_string()
        }
        Err(error) => return Err(error).context("inspecting image delivery envelope"),
    };
    let delivery_path = directory.path.join(&delivery_name);
    let (mut delivery_file, delivery_identity) = open_stable_regular_file_at_with_links(
        &directory.file,
        &delivery_name,
        &delivery_path,
        true,
    )?;
    let delivery_bytes =
        read_bounded_document(&mut delivery_file, &delivery_path, &delivery_identity)?;
    let producer: ProducerImageInfo = serde_json::from_slice(&delivery_bytes)
        .with_context(|| format!("parsing delivery envelope in {}", delivery_path.display()))?;
    if producer.schema_version != 2 {
        bail!("image delivery schemaVersion must be 2");
    }

    validate_package_name(&producer.name).context("validating image contract package name")?;
    if producer.name != coordinate.name
        || producer.version != coordinate.version
        || producer.platform != coordinate.platform
        || producer.format != format
    {
        bail!("image delivery envelope disagrees with its signed package identity");
    }
    let architecture = coordinate
        .platform
        .split_once('-')
        .map(|(architecture, _)| architecture)
        .filter(|architecture| !architecture.is_empty())
        .context("published platform has no architecture component")?;
    if producer.architecture != architecture {
        bail!("image delivery envelope architecture disagrees with its platform");
    }
    validate_single_filename(&producer.filename, "image filename")?;
    validate_lower_sha256(&producer.logical_disk_sha256, "logical disk")?;

    Ok((
        producer,
        ValidatedImageFile {
            path: delivery_path,
            file: delivery_file,
            identity: delivery_identity,
            path_bound: true,
        },
    ))
}

fn verify_disk_artifact(
    directory: &ValidatedImageDirectory,
    disk_store: &StorePathInfo,
    producer: &ProducerImageInfo,
) -> Result<ValidatedImageFile> {
    let payload_image_path = directory.path.join(&producer.filename);
    let (mut payload_image_file, payload_image_identity) = open_stable_regular_file_at_with_links(
        &directory.file,
        &producer.filename,
        &payload_image_path,
        true,
    )?;
    let payload_sha256 = sha256_open_file(&mut payload_image_file, &payload_image_path)?;
    verify_stable_regular_file(
        &payload_image_path,
        &payload_image_file,
        &payload_image_identity,
    )?;

    let (mut image_file, image_identity, image_path) =
        open_canonical_store_regular_file(disk_store, "image disk")?;
    let actual_sha256 = sha256_open_file(&mut image_file, &image_path)?;
    verify_stable_regular_file(&image_path, &image_file, &image_identity)?;
    if payload_image_identity.len != image_identity.len || payload_sha256 != actual_sha256 {
        bail!("image artifact disk does not match the explicit disk store output");
    }
    if producer.byte_size != image_identity.len || producer.sha256 != actual_sha256 {
        bail!("image delivery envelope disagrees with the disk byte identity");
    }

    Ok(ValidatedImageFile {
        path: image_path,
        file: image_file,
        identity: image_identity,
        path_bound: true,
    })
}

struct VerifiedContractArtifact {
    image_info: ValidatedImageFile,
    producer_image_info: ValidatedImageFile,
    sha256: String,
    byte_size: u64,
}

fn verify_contract_artifact(
    directory: &ValidatedImageDirectory,
    info_store: &StorePathInfo,
) -> Result<VerifiedContractArtifact> {
    let info_path = directory.path.join("image-info.json");
    let (mut info_file, info_identity) = open_stable_regular_file_at_with_links(
        &directory.file,
        "image-info.json",
        &info_path,
        true,
    )?;
    let info_bytes = read_bounded_document(&mut info_file, &info_path, &info_identity)?;

    let (mut canonical_info_file, canonical_info_identity, canonical_info_path) =
        open_canonical_store_regular_file(info_store, "image artifact contract")?;
    let published_info_bytes = read_bounded_document(
        &mut canonical_info_file,
        &canonical_info_path,
        &canonical_info_identity,
    )?;
    if published_info_bytes != info_bytes {
        bail!("explicit image contract output does not match the provider artifact set");
    }
    let sha256 = aos_core::Sha256Digest::of_bytes(&published_info_bytes).hex();
    let byte_size = published_info_bytes.len() as u64;
    canonical_info_file.seek(SeekFrom::Start(0))?;

    Ok(VerifiedContractArtifact {
        image_info: ValidatedImageFile {
            path: canonical_info_path,
            file: canonical_info_file,
            identity: canonical_info_identity,
            path_bound: true,
        },
        producer_image_info: ValidatedImageFile {
            path: info_path,
            file: info_file,
            identity: info_identity,
            path_bound: true,
        },
        sha256,
        byte_size,
    })
}

fn build_validated_delivery(
    format: &str,
    contract_schema: &str,
    coordinate: crate::registry_ops::PackageCoordinate<'_>,
    payload: &StorePathInfo,
    info_store: &StorePathInfo,
    producer: ProducerImageInfo,
    contract: &VerifiedContractArtifact,
) -> Result<ImageDelivery> {
    let delivery = ImageDelivery {
        schema_version: producer.schema_version,
        release: coordinate.version.to_string(),
        platform: producer.platform,
        architecture: producer.architecture,
        logical_image_id: producer.logical_disk_sha256.clone(),
        logical_disk_sha256: producer.logical_disk_sha256,
        filename: producer.filename,
        object_key: String::new(),
        media_type: producer.media_type,
        compression: producer.compression,
        byte_size: producer.byte_size,
        sha256: producer.sha256,
        compatible_targets: producer.compatible_targets,
        artifact_contract: ImageArtifactContractReference {
            schema: contract_schema.to_string(),
            document: ImageArtifactContractDocumentReference {
                filename: "image-info.json".to_string(),
                object_key: String::new(),
                store_path: info_store.path.clone(),
                nar_hash: info_store.nar_hash.clone(),
                nar_size: info_store.nar_size,
                media_type: "application/vnd.aos.image-info+json".to_string(),
                byte_size: contract.byte_size,
                sha256: contract.sha256.clone(),
            },
            artifacts: Some(ImageStoreReference {
                store_path: payload.path.clone(),
                nar_hash: payload.nar_hash.clone(),
                nar_size: payload.nar_size,
            }),
        },
    };
    delivery
        .validate(format, coordinate.version, coordinate.platform)
        .with_context(|| format!("validating image delivery contract for {format}"))?;
    Ok(delivery)
}

/// Reads one pinned public document without weakening either ownership boundary.
fn read_bounded_document(
    file: &mut fs::File,
    path: &std::path::Path,
    identity: &FileIdentity,
) -> Result<Vec<u8>> {
    if identity.len == 0 || identity.len > MAX_IMAGE_INFO_BYTES {
        bail!("image document size is outside its bound");
    }
    let bytes = match aos_core::io::read_bounded(&mut *file, MAX_IMAGE_INFO_BYTES as usize) {
        Ok(bytes) => bytes,
        Err(aos_core::io::BoundedReadError::ExceedsLimit { .. }) => {
            bail!("image document length changed while it was read");
        }
        Err(aos_core::io::BoundedReadError::Io(err)) => {
            return Err(err).with_context(|| format!("reading image document {}", path.display()));
        }
    };
    if bytes.len() as u64 != identity.len {
        bail!("image document length changed while it was read");
    }
    verify_stable_regular_file(path, file, identity)?;
    let public_text = std::str::from_utf8(&bytes).context("image document is not UTF-8")?;
    if public_text.contains("/nix/store/")
        || public_text.contains("/aos/store/")
        || public_text.contains("file://")
    {
        bail!("image document contains a private build or filesystem path");
    }
    Ok(bytes)
}

impl PublishedImage {
    pub(in crate::registry_ops) fn recheck_for_commit(&self) -> Result<()> {
        let path_metadata = fs::symlink_metadata(&self.directory.path)?;
        if path_metadata.file_type().is_symlink()
            || !path_metadata.is_dir()
            || file_identity(&path_metadata) != self.directory.identity
            || file_identity(&self.directory.file.metadata()?) != self.directory.identity
        {
            bail!("image artifact set identity changed before commit");
        }
        self.disk.recheck()?;
        self.image_info.recheck()?;
        self.producer_delivery.recheck()?;
        self.producer_image_info.recheck()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests;

pub(super) mod files;

pub(super) mod receipts;
