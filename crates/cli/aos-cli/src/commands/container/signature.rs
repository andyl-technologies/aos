//! Offline OCI container release signature preparation and finalization.

use std::fs::{self, File};
use std::path::Path;

use anyhow::{Context, Result, ensure};
use aos_cli_ui::output::Printer;
use aos_oci_types::{ContainerRelease, ContainerSignatureInput, Sha256Digest};
use serde_json::json;

use super::OUTPUT_SCHEMA;

pub(super) fn prepare_signature(inputs: &Path, output: &Path, printer: &Printer) -> Result<()> {
    let pae = aos_oci::write_container_signature_pae(inputs, output)?;
    let response = json!({
        "schema": OUTPUT_SCHEMA,
        "operation": "prepare-signature",
        "inputs": inputs,
        "output": output,
        "namespace": aos_oci_types::CONTAINER_DSSE_SIGNATURE_NAMESPACE,
        "byte_size": pae.len(),
        "sha256": Sha256Digest::digest(&pae),
    });
    if !printer.json_if_active(&response) {
        printer.success(&format!(
            "Prepared {} externally signable bytes at {}",
            pae.len(),
            output.display()
        ));
        printer.kv(
            "SSHSIG namespace",
            aos_oci_types::CONTAINER_DSSE_SIGNATURE_NAMESPACE,
        );
    }
    Ok(())
}

pub(super) fn finalize_signature(
    inputs: &Path,
    signer: &str,
    signature: &Path,
    output: &Path,
    printer: &Printer,
) -> Result<()> {
    let finalized = aos_oci::finalize_container_publication(inputs, signer, signature, output)?;
    let response = json!({
        "schema": OUTPUT_SCHEMA,
        "operation": "finalize-signature",
        "bundle": finalized.bundle,
        "layout": finalized.layout,
        "archive": finalized.archive,
        "release": finalized.release,
        "signature_input": finalized.signature_input,
        "release_identity": finalized.declaration.identity.release,
        "index_digest": finalized.declaration.oci.index.digest,
        "verification": "verified-external-sshsig",
    });
    if !printer.json_if_active(&response) {
        printer.success(&format!(
            "Verified external SSHSIG and finalized {}",
            output.display()
        ));
        printer.kv("Layout", &finalized.layout.display().to_string());
        printer.kv("Archive", &finalized.archive.display().to_string());
        printer.kv("Release", &finalized.release.display().to_string());
    }
    Ok(())
}


pub(super) fn read_release_sidecar(path: &Path) -> Result<Vec<u8>> {
    let metadata = fs::metadata(path)
        .with_context(|| format!("reading signed release sidecar metadata {}", path.display()))?;
    ensure!(metadata.is_file(), "signed release sidecar is not a file");
    ensure!(
        metadata.len() <= 4 * 1024 * 1024,
        "signed release sidecar exceeds the 4 MiB limit"
    );
    let bytes = fs::read(path)
        .with_context(|| format!("reading signed release sidecar {}", path.display()))?;
    ensure!(
        bytes.len() <= 4 * 1024 * 1024,
        "signed release sidecar grew beyond the 4 MiB limit"
    );
    Ok(bytes)
}

pub(super) fn validate_signature_input(path: &Path, release: &ContainerRelease) -> Result<()> {
    let bytes = read_bounded_json_file(path, "Nix signature input")?;
    let input = ContainerSignatureInput::from_canonical_json(&bytes)
        .with_context(|| format!("validating Nix signature input {}", path.display()))?;
    input
        .validate_final_release(release)
        .context("binding Nix signature input to the signed container release")
}

pub(super) fn read_bounded_json_file(path: &Path, label: &str) -> Result<Vec<u8>> {
    read_bounded_json_file_with_limit(path, label, 4 * 1024 * 1024)
}

pub(super) fn read_bounded_json_file_with_limit(
    path: &Path,
    label: &str,
    maximum_bytes: u64,
) -> Result<Vec<u8>> {
    use std::io::Read as _;
    let metadata = fs::metadata(path)
        .with_context(|| format!("reading {label} metadata {}", path.display()))?;
    ensure!(metadata.is_file(), "{label} is not a file");
    ensure!(
        metadata.len() <= maximum_bytes,
        "{label} exceeds the {maximum_bytes}-byte limit"
    );
    let mut bytes = Vec::new();
    File::open(path)?
        .take(maximum_bytes + 1)
        .read_to_end(&mut bytes)
        .with_context(|| format!("reading {label} {}", path.display()))?;
    ensure!(
        u64::try_from(bytes.len())? <= maximum_bytes,
        "{label} grew beyond the {maximum_bytes}-byte limit"
    );
    Ok(bytes)
}

