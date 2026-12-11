//! Signed container release assembly, OCI layout materialization, and archive packaging.
//!
//! Builds the DSSE signature referrer manifest and final [`ContainerRelease`],
//! copies verified blobs into the finalized OCI layout directory, and writes the
//! deterministic uncompressed `image.oci.tar` archive.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::path::Path;

use anyhow::{Context, Result, ensure};
use aos_archive::DeterministicTarBuilder;
use aos_fs::{Durability, OverwritePolicy};
use aos_oci_types::{
    Annotations, CONTAINER_RELEASE_SCHEMA_VERSION, ContainerReferrers, ContainerRelease,
    ContainerSignatureInput, ImageManifest, MediaType, Sha256Digest, to_canonical_json,
};

use crate::layout::{OCI_LAYOUT_MARKER, open_verified_blob, read_root_file};

use super::graph::descriptor;
use super::validate::ValidatedInputs;
use super::write_new_file;

pub(super) fn signed_release(
    input: &ContainerSignatureInput,
    envelope: &[u8],
) -> Result<(ContainerRelease, BTreeMap<Sha256Digest, Vec<u8>>)> {
    let envelope_descriptor = descriptor(MediaType::DsseEnvelope, envelope, None);
    let empty = b"{}".to_vec();
    let empty_descriptor = descriptor(MediaType::OciEmptyJson, &empty, None);
    let signature_manifest = ImageManifest {
        schema_version: 2,
        media_type: Some(MediaType::OciImageManifest),
        artifact_type: Some(MediaType::DsseEnvelope),
        config: empty_descriptor.clone(),
        layers: vec![envelope_descriptor],
        subject: Some(input.oci.index.clone()),
        annotations: Annotations::new(),
    };
    signature_manifest.validate()?;
    let signature_manifest = to_canonical_json(&signature_manifest)?;
    let mut signature_descriptor = descriptor(
        MediaType::OciImageManifest,
        &signature_manifest,
        Some(MediaType::DsseEnvelope),
    );
    signature_descriptor.artifact_type = Some(MediaType::DsseEnvelope);

    let release = ContainerRelease {
        schema_version: CONTAINER_RELEASE_SCHEMA_VERSION,
        media_type: MediaType::AosContainerRelease,
        identity: input.identity.clone(),
        oci: input.oci.clone(),
        nix: input.nix.clone(),
        evidence: ContainerReferrers {
            deployment: input.evidence.deployment.clone(),
            abilities: input.evidence.abilities.clone(),
            sbom: input.evidence.sbom.clone(),
            source: input.evidence.source.clone(),
            license: input.evidence.license.clone(),
            provenance: input.evidence.provenance.clone(),
            signature: signature_descriptor,
        },
    };
    release.validate()?;

    let mut generated = BTreeMap::new();
    for bytes in [empty, envelope.to_vec(), signature_manifest] {
        generated.insert(Sha256Digest::digest(&bytes), bytes);
    }
    Ok((release, generated))
}

pub(super) fn write_complete_layout(
    validated: &ValidatedInputs,
    generated: &BTreeMap<Sha256Digest, Vec<u8>>,
    output: &Path,
) -> Result<()> {
    let blobs = output.join("blobs/sha256");
    fs::create_dir_all(&blobs).context("creating finalized OCI blob directory")?;
    write_new_file(&output.join("oci-layout"), OCI_LAYOUT_MARKER)?;
    let index = read_root_file(&validated.evidence_layout, "index.json")?;
    write_new_file(&output.join("index.json"), &index)?;

    for (digest, descriptor) in &validated.objects {
        let path = blobs.join(digest.encoded());
        if let Some(bytes) = generated.get(digest) {
            ensure!(
                descriptor.size == bytes.len() as u64,
                "generated OCI object size drifted"
            );
            write_new_file(&path, bytes)?;
            continue;
        }
        let mut source = open_verified_blob(&validated.evidence_layout, descriptor)?;
        let mut destination = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .with_context(|| format!("creating finalized OCI blob {}", path.display()))?;
        let copied = std::io::copy(&mut source, &mut destination)?;
        ensure!(
            copied == descriptor.size,
            "OCI object changed while finalizing"
        );
        destination.sync_all()?;
    }
    for (digest, bytes) in generated {
        let path = blobs.join(digest.encoded());
        if !path.exists() {
            write_new_file(&path, bytes)?;
        }
    }
    Ok(())
}

pub(super) fn write_complete_archive(layout: &Path, output: &Path) -> Result<()> {
    let index = read_root_file(layout, "index.json")?;
    let marker = read_root_file(layout, "oci-layout")?;
    let mut blobs = fs::read_dir(layout.join("blobs/sha256"))
        .context("reading finalized OCI blobs for archive")?
        .map(|entry| entry.map(|entry| entry.path()))
        .collect::<std::io::Result<Vec<_>>>()?;
    blobs.sort();

    let mut builder = DeterministicTarBuilder::create_staged(output, 0o644)
        .with_context(|| format!("creating finalized OCI archive {}", output.display()))?;
    builder.append_directory(Path::new("blobs"), 0o755)?;
    builder.append_directory(Path::new("blobs/sha256"), 0o755)?;
    for blob in blobs {
        let metadata = fs::symlink_metadata(&blob)?;
        ensure!(
            metadata.is_file(),
            "finalized OCI archive encountered a non-file blob"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            ensure!(
                metadata.nlink() == 1,
                "finalized OCI blob must not be hard-linked"
            );
        }
        let mut source = File::open(&blob)?;
        let name = blob
            .file_name()
            .context("finalized OCI blob lost its name")?;
        builder.append_reader(
            &Path::new("blobs/sha256").join(name),
            &mut source,
            metadata.len(),
            0o644,
        )?;
    }
    builder.append_bytes(Path::new("index.json"), &index, 0o644)?;
    builder.append_bytes(Path::new("oci-layout"), &marker, 0o644)?;
    builder
        .finish_atomic(OverwritePolicy::FailIfExists, Durability::Full)
        .with_context(|| format!("persisting finalized OCI archive {}", output.display()))
}
