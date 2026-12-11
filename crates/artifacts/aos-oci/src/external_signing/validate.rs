//! Validation of unsigned Nix `publicationInputs` directories before signing or finalization.
//!
//! Checks `signature-input.json`, `signing-request.json`, `publication-roots.json`,
//! OCI layout markers and root indexes, and the full bounded object graph.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};
use aos_oci_types::limits::MAX_JSON_BYTES;
use aos_oci_types::{
    CONTAINER_RELEASE_SIDECAR_PATH, CONTAINER_SIGNATURE_INPUT_MEDIA_TYPE,
    CONTAINER_SIGNATURE_INPUT_SCHEMA, ContainerSignatureInput, Descriptor, ImageIndex, MediaType,
    Sha256Digest,
};
use serde_json::Value;

use crate::layout::{OCI_LAYOUT_MARKER, read_root_file, read_verified_blob};

use super::graph::validate_graph;
use super::read_regular_bounded;

pub(super) struct ValidatedInputs {
    pub(super) signature_input: ContainerSignatureInput,
    pub(super) signature_input_bytes: Vec<u8>,
    pub(super) evidence_layout: PathBuf,
    pub(super) objects: BTreeMap<Sha256Digest, Descriptor>,
}

pub(super) fn validate_publication_inputs(inputs: &Path) -> Result<ValidatedInputs> {
    let metadata = fs::metadata(inputs)
        .with_context(|| format!("reading publication inputs metadata {}", inputs.display()))?;
    ensure!(metadata.is_dir(), "publication inputs must be a directory");

    let signature_input_path = inputs.join("signature-input.json");
    let signature_input_bytes = read_regular_bounded(
        &signature_input_path,
        "canonical container signature input",
        MAX_JSON_BYTES,
    )?;
    let signature_input = ContainerSignatureInput::from_canonical_json(&signature_input_bytes)
        .context("validating canonical container signature input")?;
    ensure!(
        signature_input.schema == CONTAINER_SIGNATURE_INPUT_SCHEMA,
        "container external signing supports only signature-input schema {}; got {}",
        CONTAINER_SIGNATURE_INPUT_SCHEMA,
        signature_input.schema
    );
    validate_signing_request(inputs, &signature_input, &signature_input_bytes)?;
    validate_publication_roots(inputs, &signature_input)?;

    let image_layout = inputs.join("oci-layout");
    let evidence_layout = inputs.join("evidence-layout");
    let image_index =
        read_root_file(&image_layout, "index.json").context("reading publication image index")?;
    let evidence_index = read_root_file(&evidence_layout, "index.json")
        .context("reading publication evidence index")?;
    ensure!(
        image_index == evidence_index,
        "publication image and evidence layouts contain different root indexes"
    );
    ensure!(
        read_root_file(&image_layout, "oci-layout")? == OCI_LAYOUT_MARKER,
        "publication image layout marker is not canonical OCI 1.0"
    );
    ensure!(
        read_root_file(&evidence_layout, "oci-layout")? == OCI_LAYOUT_MARKER,
        "publication evidence layout marker is not canonical OCI 1.0"
    );

    let layout_index =
        ImageIndex::from_json(&image_index).context("validating publication layout index")?;
    ensure!(
        layout_index.manifests == vec![signature_input.oci.index.clone()],
        "publication layout index does not contain the exact signed root descriptor"
    );
    let root_index_bytes = read_verified_blob(&evidence_layout, &signature_input.oci.index)
        .context("binding publication layouts to the signed root index")?;
    let root_index = ImageIndex::from_json(&root_index_bytes)
        .context("validating signed publication root index")?;
    ensure!(
        root_index.manifests == signature_input.oci.platform_manifests,
        "publication root index platform manifests differ from signature input"
    );
    let roots = unsigned_roots(&signature_input);
    let objects = validate_graph(&evidence_layout, &roots, &signature_input.oci.index)?;
    Ok(ValidatedInputs {
        signature_input,
        signature_input_bytes,
        evidence_layout,
        objects,
    })
}

fn validate_signing_request(
    inputs: &Path,
    input: &ContainerSignatureInput,
    input_bytes: &[u8],
) -> Result<()> {
    let bytes = read_regular_bounded(
        &inputs.join("signing-request.json"),
        "container signing request",
        MAX_JSON_BYTES,
    )?;
    let request: Value =
        serde_json::from_slice(&bytes).context("decoding container signing request")?;
    ensure!(
        request["schema"] == "aos.container.signing-request/v2",
        "unexpected container signing request schema"
    );
    ensure!(
        request["input"]["mediaType"] == CONTAINER_SIGNATURE_INPUT_MEDIA_TYPE
            && request["input"]["digest"] == Sha256Digest::digest(input_bytes).to_string()
            && request["input"]["size"] == input_bytes.len(),
        "container signing request does not bind the exact signature input"
    );
    ensure!(
        request["requiredOutput"]["payloadMediaType"] == MediaType::DsseEnvelope.as_str()
            && request["requiredOutput"]["artifactManifestMediaType"]
                == MediaType::OciImageManifest.as_str()
            && request["requiredOutput"]["artifactSubject"]
                == serde_json::to_value(&input.oci.index)?
            && request["requiredOutput"]["finalSidecarPath"] == CONTAINER_RELEASE_SIDECAR_PATH
            && request["requiredOutput"]["finalSidecarMediaType"]
                == MediaType::AosContainerRelease.as_str(),
        "container signing request required output contract drifted"
    );
    let mut unsigned = serde_json::to_value(input).context("encoding unsigned release identity")?;
    unsigned
        .as_object_mut()
        .context("container signature input did not encode as an object")?
        .remove("schema");
    ensure!(
        request["unsignedRelease"] == unsigned,
        "container signing request unsigned release differs from signature input"
    );
    for constraint in [
        "exactInputBytesRequired",
        "privateMaterialPermittedInNixBuild",
        "finalizerMustVerifyEnvelope",
        "finalizerMustAddSignatureReferrerDescriptor",
        "releaseSurfaceMustSignFinalSidecar",
    ] {
        let expected = constraint != "privateMaterialPermittedInNixBuild";
        ensure!(
            request["constraints"][constraint] == expected,
            "container signing request constraint {constraint} drifted"
        );
    }
    Ok(())
}

fn validate_publication_roots(inputs: &Path, input: &ContainerSignatureInput) -> Result<()> {
    let bytes = read_regular_bounded(
        &inputs.join("publication-roots.json"),
        "container publication roots",
        MAX_JSON_BYTES,
    )?;
    let roots: Value =
        serde_json::from_slice(&bytes).context("decoding container publication roots")?;
    ensure!(
        roots["schema"] == "aos.container.publication-roots/v1",
        "unexpected container publication roots schema"
    );
    ensure!(
        roots["image"] == serde_json::to_value(&input.oci.index)?,
        "container publication root index differs from signature input"
    );
    let mut expected = unsigned_evidence(input)
        .into_iter()
        .map(serde_json::to_value)
        .collect::<std::result::Result<Vec<_>, _>>()?;
    expected.sort_by_key(Value::to_string);
    let mut observed = roots["referrers"]
        .as_array()
        .context("container publication referrers must be an array")?
        .clone();
    observed.sort_by_key(Value::to_string);
    ensure!(
        observed == expected,
        "container publication referrer roots differ from signature input"
    );
    Ok(())
}

fn unsigned_evidence(input: &ContainerSignatureInput) -> Vec<&Descriptor> {
    let mut descriptors = vec![
        &input.nix.closure,
        &input.evidence.sbom,
        &input.evidence.source,
        &input.evidence.license,
        &input.evidence.provenance,
    ];
    descriptors.extend(input.evidence.abilities.as_ref());
    if let Some(deployment) = &input.evidence.deployment {
        descriptors.push(deployment);
    }
    descriptors
}

fn unsigned_roots(input: &ContainerSignatureInput) -> Vec<Descriptor> {
    let mut roots = vec![input.oci.index.clone()];
    roots.extend(unsigned_evidence(input).into_iter().cloned());
    roots
}
