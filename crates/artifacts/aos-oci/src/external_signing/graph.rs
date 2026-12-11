//! Bounded OCI graph traversal and descriptor consistency verification.
//!
//! Walks image indices, image manifests, and evidence referrer manifests from a
//! set of root descriptors, verifying every digest/size/media-type binding and
//! checking that evidence referrers point to the signed root index.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use anyhow::{Context, Result, ensure};
use aos_oci_types::{
    Annotations, ContainerRelease, Descriptor, ImageIndex, ImageManifest, MediaType, Sha256Digest,
};

use crate::layout::{open_verified_blob, read_verified_blob};

const MAX_GRAPH_OBJECTS: usize = 100_000;

pub(super) fn validate_graph(
    layout: &Path,
    roots: &[Descriptor],
    subject: &Descriptor,
) -> Result<BTreeMap<Sha256Digest, Descriptor>> {
    let mut objects = BTreeMap::new();
    let evidence = roots
        .iter()
        .skip(1)
        .map(|root| root.digest)
        .collect::<BTreeSet<_>>();
    for root in roots {
        visit_descriptor(layout, root, subject, &evidence, &mut objects)?;
    }
    ensure!(
        objects.len() <= MAX_GRAPH_OBJECTS,
        "container publication graph exceeds object bound"
    );
    Ok(objects)
}

fn visit_descriptor(
    layout: &Path,
    descriptor: &Descriptor,
    subject: &Descriptor,
    evidence_roots: &BTreeSet<Sha256Digest>,
    objects: &mut BTreeMap<Sha256Digest, Descriptor>,
) -> Result<()> {
    if let Some(previous) = objects.get(&descriptor.digest) {
        ensure!(
            previous.size == descriptor.size && previous.media_type == descriptor.media_type,
            "one OCI digest was declared with conflicting descriptor identity"
        );
        return Ok(());
    }
    ensure!(
        objects.len() < MAX_GRAPH_OBJECTS,
        "container publication graph exceeds object bound"
    );
    objects.insert(descriptor.digest, descriptor.clone());

    if descriptor.media_type.is_image_index() {
        let bytes = read_verified_blob(layout, descriptor)?;
        let index = ImageIndex::from_json(&bytes).context("validating publication graph index")?;
        for child in &index.manifests {
            visit_descriptor(layout, child, subject, evidence_roots, objects)?;
        }
    } else if descriptor.media_type.is_image_manifest() {
        let bytes = read_verified_blob(layout, descriptor)?;
        let manifest =
            ImageManifest::from_json(&bytes).context("validating publication graph manifest")?;
        if evidence_roots.contains(&descriptor.digest) {
            ensure!(
                manifest.subject.as_ref() == Some(subject),
                "evidence manifest subject differs from signed root index"
            );
            ensure!(
                manifest.artifact_type == descriptor.artifact_type,
                "evidence manifest artifact type differs from its root descriptor"
            );
        }
        visit_descriptor(layout, &manifest.config, subject, evidence_roots, objects)?;
        for child in &manifest.layers {
            visit_descriptor(layout, child, subject, evidence_roots, objects)?;
        }
    } else {
        open_verified_blob(layout, descriptor)
            .with_context(|| format!("verifying publication graph object {}", descriptor.digest))?;
    }
    Ok(())
}

pub(super) fn validate_finalized_graph(layout: &Path, release: &ContainerRelease) -> Result<()> {
    let mut roots = vec![
        release.oci.index.clone(),
        release.nix.closure.clone(),
        release.evidence.sbom.clone(),
        release.evidence.source.clone(),
        release.evidence.license.clone(),
        release.evidence.provenance.clone(),
        release.evidence.signature.clone(),
    ];
    roots.extend(release.evidence.abilities.clone());
    if let Some(deployment) = &release.evidence.deployment {
        roots.push(deployment.clone());
    }

    let objects = validate_graph(layout, &roots, &release.oci.index)?;
    ensure!(
        objects.len() >= roots.len(),
        "finalized OCI graph lost a release root"
    );
    Ok(())
}

pub(super) fn descriptor(
    media_type: MediaType,
    bytes: &[u8],
    artifact_type: Option<MediaType>,
) -> Descriptor {
    Descriptor {
        media_type,
        digest: Sha256Digest::digest(bytes),
        size: bytes.len() as u64,
        urls: Vec::new(),
        annotations: Annotations::new(),
        data: None,
        artifact_type,
        platform: None,
    }
}
