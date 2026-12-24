//! Private-key-free finalization of externally signed container publications.
//!
//! A hermetic Nix build emits an unsigned `publicationInputs` directory. This
//! module derives the exact DSSE pre-authentication bytes for an external
//! signer, then verifies the returned SSHSIG against an explicit AOS trust
//! identity before assembling the signed OCI graph. Private key material is
//! never accepted by this API.

mod graph;
mod package;
mod validate;

#[cfg(test)]
mod tests;

use std::fs::{self, File};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};
use aos_oci_types::release::dsse_pae;
use aos_oci_types::{
    CONTAINER_DSSE_SIGNATURE_NAMESPACE, CONTAINER_SIGNATURE_INPUT_MEDIA_TYPE,
    ContainerDsseEnvelope, ContainerDsseSignature, ContainerRelease, to_canonical_json,
};
use base64::Engine as _;

use graph::validate_finalized_graph;
use package::{signed_release, write_complete_archive, write_complete_layout};
use validate::validate_publication_inputs;

const MAX_SIGNATURE_BYTES: usize = 16 * 1024;

/// Exact paths and signed release identity installed by external finalization.
#[derive(Clone, Debug)]
pub struct FinalizedContainerPublication {
    /// Atomically installed bundle directory.
    pub bundle: PathBuf,
    /// Complete OCI image-layout directory within [`Self::bundle`].
    pub layout: PathBuf,
    /// Deterministic uncompressed OCI archive within [`Self::bundle`].
    pub archive: PathBuf,
    /// Canonical signed container-release sidecar within [`Self::bundle`].
    pub release: PathBuf,
    /// Canonical unsigned input copied into [`Self::bundle`].
    pub signature_input: PathBuf,
    /// Exact signed release declaration.
    pub declaration: ContainerRelease,
}

/// Returns the exact DSSE PAE bytes authorized by an external signer.
///
/// `inputs` must name a complete `publicationInputs` directory. The canonical
/// signature input, signing request, publication roots, image layout, and
/// evidence graph are checked before bytes are returned.
///
/// # Errors
///
/// Returns an error when the input bundle is malformed, changed, uses an
/// unsupported schema, is non-canonical, or missing any exact descriptor in its bounded OCI graph.
pub fn container_signature_pae(inputs: &Path) -> Result<Vec<u8>> {
    let validated = validate_publication_inputs(inputs)?;
    Ok(dsse_pae(
        CONTAINER_SIGNATURE_INPUT_MEDIA_TYPE,
        &validated.signature_input_bytes,
    ))
}

/// Writes exact external-signing bytes without overwriting an existing path.
///
/// The destination is created through a same-directory temporary file and a
/// no-clobber persist after the complete publication input has been validated.
///
/// # Errors
///
/// Returns an error under the same conditions as [`container_signature_pae`],
/// when the output parent is absent, when the destination already exists, or
/// when the durable no-clobber write fails.
pub fn write_container_signature_pae(inputs: &Path, output: &Path) -> Result<Vec<u8>> {
    let pae = container_signature_pae(inputs)?;
    let parent = output_parent(output);
    ensure!(parent.is_dir(), "signature output parent does not exist");
    aos_fs::write_atomic(
        output,
        &pae,
        aos_fs::AtomicWriteOptions::new()
            .mode(0o600)
            .overwrite(aos_fs::OverwritePolicy::FailIfExists),
    )
    .with_context(|| {
        format!(
            "installing PAE output {} without overwrite",
            output.display()
        )
    })?;
    Ok(pae)
}

/// Verifies an external SSHSIG and atomically installs a complete signed bundle.
///
/// `signer` is the exact `name:Ed25519:<base64 SSH public-key blob>` identity
/// printed by AOS key tooling. `signature` is armored SSHSIG output from an
/// external signer using namespace [`CONTAINER_DSSE_SIGNATURE_NAMESPACE`]. The
/// output bundle must not exist and contains fixed `layout/`, `image.oci.tar`,
/// `container-release.json`, and `signature-input.json` children.
///
/// All input and signature validation completes before the staging directory
/// is created. Installation is one same-directory `RENAME_NOREPLACE`, so a
/// failed operation cannot expose a partial or overwritten final bundle.
///
/// # Errors
///
/// Returns an error for malformed inputs, a malformed signer,
/// an invalid/wrong-key/wrong-namespace signature, graph corruption, an
/// existing output, an unsafe output path, or any staging, sync, or atomic
/// installation failure.
pub fn finalize_container_publication(
    inputs: &Path,
    signer: &str,
    signature: &Path,
    output: &Path,
) -> Result<FinalizedContainerPublication> {
    let signature_bytes = read_regular_bounded(signature, "armored SSHSIG", MAX_SIGNATURE_BYTES)?;
    let armored = std::str::from_utf8(&signature_bytes).context("armored SSHSIG is not UTF-8")?;
    finalize_container_publication_with_armored_signature(inputs, signer, armored, output)
}

/// Verifies an in-memory armored SSHSIG (for example from `sign-exchange-v1`
/// using `SignerRole::Container`) and atomically installs a complete signed
/// bundle without touching temporary signature files or shelling out to
/// `ssh-keygen`.
///
/// # Errors
///
/// Returns an error under the same conditions as
/// [`finalize_container_publication`], or when `armored_signature` exceeds the
/// bounded SSHSIG size limit.
pub fn finalize_container_publication_with_armored_signature(
    inputs: &Path,
    signer: &str,
    armored_signature: &str,
    output: &Path,
) -> Result<FinalizedContainerPublication> {
    let signature_bytes = armored_signature.as_bytes();
    ensure!(
        signature_bytes.len() <= MAX_SIGNATURE_BYTES,
        "armored SSHSIG exceeds the {MAX_SIGNATURE_BYTES}-byte limit"
    );
    let validated = validate_publication_inputs(inputs)?;
    let signer_key = exact_signer_key(signer)?;
    let pae = dsse_pae(
        CONTAINER_SIGNATURE_INPUT_MEDIA_TYPE,
        &validated.signature_input_bytes,
    );
    let verified = aos_sshsig::verify_armored_namespace(
        armored_signature,
        &pae,
        std::slice::from_ref(&signer_key),
        CONTAINER_DSSE_SIGNATURE_NAMESPACE,
    )
    .context("verifying external container SSHSIG")?;
    ensure!(
        verified.base64_blob() == signer_key.base64_blob(),
        "verified SSHSIG key differs from the exact supplied signer identity"
    );

    let envelope = ContainerDsseEnvelope {
        payload_type: CONTAINER_SIGNATURE_INPUT_MEDIA_TYPE.to_string(),
        payload: base64::engine::general_purpose::STANDARD.encode(&validated.signature_input_bytes),
        signatures: vec![ContainerDsseSignature {
            keyid: signer_key.base64_blob().to_string(),
            sig: base64::engine::general_purpose::STANDARD.encode(signature_bytes),
        }],
    };
    let envelope_bytes =
        to_canonical_json(&envelope).context("encoding canonical DSSE envelope")?;
    ensure!(
        envelope.pae()? == pae,
        "DSSE envelope changed the exact externally signed PAE bytes"
    );
    let (release, generated) = signed_release(&validated.signature_input, &envelope_bytes)?;
    validated
        .signature_input
        .validate_final_release(&release)
        .context("binding final sidecar to the externally signed input")?;

    let parent = fs::canonicalize(output_parent(output))
        .context("resolving finalized bundle output parent")?;
    ensure!(
        parent.is_dir(),
        "finalized bundle output parent is not a directory"
    );
    let output_name = output
        .file_name()
        .context("finalized bundle output must have one file name")?;
    ensure!(
        output
            .parent()
            .is_none_or(|candidate| candidate == output_parent(output)),
        "finalized bundle output path is malformed"
    );
    ensure!(
        fs::symlink_metadata(output)
            .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound),
        "finalized bundle output already exists"
    );

    let staging = tempfile::Builder::new()
        .prefix(".aos-container-finalize-")
        .tempdir_in(&parent)
        .context("creating finalized publication staging directory")?;
    let layout = staging.path().join("layout");
    fs::create_dir(&layout).context("creating finalized OCI layout")?;
    write_complete_layout(&validated, &generated, &layout)?;
    validate_finalized_graph(&layout, &release)?;

    let release_bytes = to_canonical_json(&release).context("encoding final container release")?;
    write_new_file(
        &staging.path().join("container-release.json"),
        &release_bytes,
    )?;
    write_new_file(
        &staging.path().join("signature-input.json"),
        &validated.signature_input_bytes,
    )?;
    write_complete_archive(&layout, &staging.path().join("image.oci.tar"))?;
    sync_directory(&layout.join("blobs/sha256"))?;
    sync_directory(&layout.join("blobs"))?;
    sync_directory(&layout)?;
    sync_directory(staging.path())?;

    let staging_path = staging.keep();
    let install_result = (|| -> Result<()> {
        let staging_name = staging_path
            .file_name()
            .context("publication staging path lost its file name")?;
        let parent_handle =
            File::open(&parent).context("opening finalized bundle output parent")?;
        rustix::fs::renameat_with(
            &parent_handle,
            staging_name,
            &parent_handle,
            output_name,
            rustix::fs::RenameFlags::NOREPLACE,
        )
        .context("atomically installing finalized publication bundle without overwrite")?;
        rustix::fs::fsync(&parent_handle).context("syncing finalized bundle output parent")?;
        Ok(())
    })();
    if let Err(err) = install_result {
        let _ = fs::remove_dir_all(&staging_path);
        return Err(err);
    }

    let bundle = parent.join(output_name);
    Ok(FinalizedContainerPublication {
        layout: bundle.join("layout"),
        archive: bundle.join("image.oci.tar"),
        release: bundle.join("container-release.json"),
        signature_input: bundle.join("signature-input.json"),
        bundle,
        declaration: release,
    })
}

pub(super) fn exact_signer_key(signer: &str) -> Result<aos_sshsig::TrustedEd25519Key> {
    aos_sshsig::TrustedEd25519Key::parse(signer)
        .context("--signer must be name:Ed25519:<base64 SSH public-key blob>")
}

pub(super) fn read_regular_bounded(path: &Path, label: &str, limit: usize) -> Result<Vec<u8>> {
    aos_fs::read_regular(path, aos_fs::RegularReadOptions::nofollow(limit))
        .with_context(|| format!("reading {label} {}", path.display()))
}

pub(super) fn write_new_file(path: &Path, bytes: &[u8]) -> Result<()> {
    aos_fs::write_atomic(
        path,
        bytes,
        aos_fs::AtomicWriteOptions::new()
            .mode(0o644)
            .overwrite(aos_fs::OverwritePolicy::FailIfExists),
    )
    .with_context(|| format!("creating {}", path.display()))
}

fn sync_directory(path: &Path) -> Result<()> {
    aos_fs::sync_directory(path).with_context(|| format!("syncing directory {}", path.display()))
}

fn output_parent(path: &Path) -> &Path {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}
