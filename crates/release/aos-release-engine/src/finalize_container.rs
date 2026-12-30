//! First-class OCI container release signing and finalization via `sign-exchange-v1`.
//!
//! Replaces the manual `inputs/container/` + `ssh-keygen` sideband flow for
//! canonical releases: each [`ContainerPlan`] declared in [`ReleasePlan`] is
//! validated against its unsigned `publicationInputs` tree before signing,
//! signed through [`ExternalSigner`] under [`SignerRole::Container`] and
//! [`SigningContext::Container`], staged and verified in a sibling temporary
//! directory, and atomically installed at `args.output` via `RENAME_NOREPLACE`.

use std::collections::BTreeSet;
use std::fs::File;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context as _, Result, bail};
use aos_cli_ui::output::Printer;
use aos_oci::external_signing::{
    FinalizedContainerPublication, container_signature_pae,
    finalize_container_publication_with_armored_signature,
};
use aos_oci_types::{CONTAINER_DSSE_SIGNATURE_NAMESPACE, ContainerSignatureInput};
use aos_release_coordinator::signer::ExternalSigner;
use aos_release_format::canonical;
use aos_release_format::digest::Sha256Digest;
use aos_release_format::plan::{ContainerPlan, ReleasePlan};
use aos_release_format::platform::Platform;
use aos_release_format::signing::{
    SIGNING_REQUEST_DOMAIN, SignatureAlgorithm, SignerRequirement, SignerRole, SigningContext,
    SigningOperation, SigningRequest,
};
use aos_release_format::version::ReleaseVersion;

use super::{capture, container_binding};

/// Inputs required to sign and finalize one planned canonical OCI container.
#[derive(Clone, Debug)]
pub(crate) struct FinalizeContainerArgs {
    /// Path to canonical `plan.json`.
    pub plan: PathBuf,
    /// Target OCI repository name from `plan.containers`.
    pub repository: String,
    /// Logical container image name from `plan.containers`.
    pub image: String,
    /// Unsigned Nix `publicationInputs` directory (defaults to `ContainerPlan::store_path`).
    pub inputs: Option<PathBuf>,
    /// Container signing key specification (`KEY_ID=PATH_TO_TRUST_LINE`).
    pub container_key: String,
    /// Pinned external verification identity for `SignerRole::Container`.
    pub verification_identity: String,
    /// Optional explicit external signer executable path.
    pub signer_executable: Option<PathBuf>,
    /// Optional external signer configuration path.
    pub signer_config: Option<PathBuf>,
    /// Bound on one signer exchange invocation.
    pub signer_timeout_seconds: u64,
    /// Non-existent output directory where the finalized container bundle is installed atomically.
    pub output: PathBuf,
}

/// Inputs required to sign and finalize an unsigned OCI `publicationInputs`
/// directory into `inputs/container/` when `plan.containers` is empty.
#[derive(Clone, Debug)]
pub(crate) struct FinalizeContainerInputsArgs {
    /// Path to canonical `plan.json`.
    pub plan: PathBuf,
    /// Built unsigned Nix `publicationInputs` directory.
    pub inputs: PathBuf,
    /// Container signing key specification (`KEY_ID=PATH_TO_TRUST_LINE`).
    pub container_key: String,
    /// Pinned external verification identity for `SignerRole::Container`.
    pub verification_identity: String,
    /// Optional explicit external signer executable path.
    pub signer_executable: Option<PathBuf>,
    /// Optional external signer configuration path.
    pub signer_config: Option<PathBuf>,
    /// Bound on one signer exchange invocation.
    pub signer_timeout_seconds: u64,
    /// Non-existent output directory where the finalized container bundle is installed atomically.
    pub output: PathBuf,
}

/// Signs an unsigned OCI `publicationInputs` bundle over `sign-exchange-v1`
/// using [`SignerRole::Container`] and atomically installs the finalized bundle
/// at `args.output` (typically `inputs/container/`).
///
/// Validates the unsigned `signature-input.json` against the frozen release
/// plan before invoking the external signer, then verifies the signed
/// [`aos_oci_types::ContainerRelease`] with [`container_binding::validate`]
/// before atomic `RENAME_NOREPLACE` installation.
///
/// # Errors
///
/// Returns an error if the plan is invalid, `inputs/signature-input.json`
/// contradicts the release plan's version, package matrix, image variants, or
/// released Linux platforms, the signer key does not match
/// `SignerRole::Container`, signing fails, or `args.output` already exists.
pub(crate) async fn run_for_inputs(
    args: &FinalizeContainerInputsArgs,
    printer: &Printer,
) -> Result<FinalizedContainerPublication> {
    run_for_inputs_with_signer(args, printer, |request, pae, trust_line| {
        let executable = args.signer_executable.clone();
        let config = args.signer_config.clone();
        let timeout = Duration::from_secs(args.signer_timeout_seconds);
        let verification_identity = args.verification_identity.clone();
        async move {
            let external =
                ExternalSigner::resolve(executable.as_deref(), config.as_deref(), timeout)?;
            let (_, armored) = external
                .sign_sshsig(
                    &request,
                    &pae,
                    &trust_line,
                    CONTAINER_DSSE_SIGNATURE_NAMESPACE,
                    &verification_identity,
                )
                .await?;
            Ok(armored)
        }
    })
    .await
}

async fn run_for_inputs_with_signer<F, Fut>(
    args: &FinalizeContainerInputsArgs,
    printer: &Printer,
    sign_dsse: F,
) -> Result<FinalizedContainerPublication>
where
    F: FnOnce(SigningRequest, Vec<u8>, String) -> Fut,
    Fut: Future<Output = Result<String>>,
{
    let plan_bytes = capture::control_file(&args.plan, "release plan")?;
    canonical::require_canonical(&plan_bytes, "release plan")?;
    let plan: ReleasePlan = canonical::from_slice(&plan_bytes, "release plan")?;
    plan.validate()?;
    let plan_digest = Sha256Digest::of_bytes(&plan_bytes);

    let release_version = ReleaseVersion::parse(&plan.version)?;
    let release_tag = release_version.oci_tag();
    let (key_id, trust_line) = read_container_key_spec(&args.container_key)?;
    let requirement = container_signer_requirement(&plan, &key_id)?;

    let input = validate_unsigned_inputs_against_plan(&args.inputs, &plan)?;
    if std::fs::symlink_metadata(&args.output).is_ok() {
        bail!(
            "container finalized output already exists: {}",
            args.output.display()
        );
    }
    let pae = container_signature_pae(&args.inputs).with_context(|| {
        format!(
            "computing container DSSE PAE for {} from {}",
            input.identity.image,
            args.inputs.display()
        )
    })?;

    let mut seen_nonces = BTreeSet::new();
    let nonce = aos_crypto::nonce::try_unique_random_hex::<32>(&mut seen_nonces)
        .context("allocating unique container signing nonce")?;
    let repository = input.identity.image.clone();
    let request = SigningRequest {
        schema_version: SIGNING_REQUEST_DOMAIN.to_owned(),
        request_id: format!("container-{}", &nonce[..24]),
        nonce,
        registry: plan.registry.clone(),
        release_id: plan.release_id.clone(),
        plan_digest,
        manifest_digest: None,
        role: SignerRole::Container,
        key_id,
        provider_revision: requirement.provider_revision.clone(),
        algorithm: SignatureAlgorithm::SshsigEd25519,
        operation: SigningOperation::SignPayload,
        context: SigningContext::Container {
            repository: repository.clone(),
            image: input.identity.image.clone(),
            release_tag: release_tag.to_string(),
        },
        payload_digest: Sha256Digest::of_bytes(&pae),
        approval_policy_digest: plan.restricted_operator_policy_digest,
    };
    request.validate()?;

    let armored_signature = sign_dsse(request, pae, trust_line.clone())
        .await
        .with_context(|| {
            format!(
                "signing OCI container DSSE attestation for {}/{} via sign-exchange-v1",
                repository, input.identity.image
            )
        })?;

    let finalized = stage_and_install_signed_container(
        &args.inputs,
        &trust_line,
        &armored_signature,
        &args.output,
        &plan,
        None,
    )?;

    printer.success(&format!(
        "Signed and finalized OCI container {}/{} ({}) into {}",
        repository,
        input.identity.image,
        finalized.declaration.oci.index.digest,
        args.output.display()
    ));
    Ok(finalized)
}

/// Validates an unsigned `publicationInputs` tree against the frozen release
/// plan before invoking any external container signer.
fn validate_unsigned_inputs_against_plan(
    inputs_path: &Path,
    plan: &ReleasePlan,
) -> Result<ContainerSignatureInput> {
    let input_path = inputs_path.join("signature-input.json");
    let input_bytes = capture::control_file(&input_path, "container signature input")?;
    let input = ContainerSignatureInput::from_canonical_json(&input_bytes)
        .map_err(anyhow::Error::msg)
        .context("validating unsigned container signature-input.json before signing")?;

    container_binding::require_released_platforms(
        input
            .oci
            .platform_manifests
            .iter()
            .map(|descriptor| descriptor.platform.as_ref()),
        &plan.qualification,
    )?;
    if input.identity.release != plan.version {
        bail!(
            "unsigned container signature-input release '{}' differs from planned version '{}'",
            input.identity.release,
            plan.version
        );
    }
    let planned_package = plan
        .packages
        .iter()
        .find(|package| package.name == input.identity.package)
        .and_then(|package| package.publication.as_ref())
        .with_context(|| {
            format!(
                "container package '{}' is not publishable in the release plan",
                input.identity.package
            )
        })?;
    if input.identity.package_version != planned_package.version {
        bail!(
            "unsigned container signature-input packageVersion '{}' differs from planned version '{}'",
            input.identity.package_version,
            planned_package.version
        );
    }
    container_binding::validate_image_attribute(&input.nix.definition.attribute, &plan.images)?;
    Ok(input)
}

/// Stages a signed container bundle into a sibling temporary directory, checks
/// [`container_binding::validate`] and optional [`ContainerPlan`] pins, and
/// atomically installs it at `output` via `RENAME_NOREPLACE`.
fn stage_and_install_signed_container(
    inputs_path: &Path,
    trust_line: &str,
    armored_signature: &str,
    output: &Path,
    plan: &ReleasePlan,
    planned: Option<&ContainerPlan>,
) -> Result<FinalizedContainerPublication> {
    let parent = output
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let output_name = output
        .file_name()
        .context("container output path must have a file name")?;
    if std::fs::symlink_metadata(output).is_ok() {
        bail!(
            "container finalized output already exists: {}",
            output.display()
        );
    }
    std::fs::create_dir_all(parent)
        .with_context(|| format!("creating container output parent {}", parent.display()))?;
    let parent_canonical = std::fs::canonicalize(parent)
        .with_context(|| format!("resolving container output parent {}", parent.display()))?;

    let staging = tempfile::Builder::new()
        .prefix(".tmp-container-")
        .tempdir_in(&parent_canonical)
        .context("creating container finalization staging directory")?;
    let staged_bundle = staging.path().join("bundle");
    let staged = finalize_container_publication_with_armored_signature(
        inputs_path,
        trust_line,
        armored_signature,
        &staged_bundle,
    )?;

    container_binding::validate(&staged.declaration, plan)?;
    if let Some(container) = planned {
        verify_planned_attestation_pins(container, &staged)?;
    }

    let parent_handle = File::open(&parent_canonical)
        .with_context(|| format!("opening {}", parent_canonical.display()))?;
    let staging_handle = File::open(staging.path())
        .with_context(|| format!("opening {}", staging.path().display()))?;
    rustix::fs::renameat_with(
        &staging_handle,
        "bundle",
        &parent_handle,
        output_name,
        rustix::fs::RenameFlags::NOREPLACE,
    )
    .with_context(|| {
        format!(
            "atomically installing finalized container bundle at {}",
            output.display()
        )
    })?;
    rustix::fs::fsync(&parent_handle).context("syncing container output parent")?;

    let installed = parent_canonical.join(output_name);
    Ok(FinalizedContainerPublication {
        layout: installed.join("layout"),
        archive: installed.join("image.oci.tar"),
        release: installed.join("container-release.json"),
        signature_input: installed.join("signature-input.json"),
        bundle: installed,
        declaration: staged.declaration,
    })
}

/// Signs one planned container's DSSE attestation over `sign-exchange-v1` and
/// atomically installs its finalized OCI bundle at `args.output`.
///
/// All `ContainerPlan` fields and attestation pins are verified against the
/// unsigned `signature-input.json` before invoking the external signer. The
/// signed bundle is staged into a sibling temporary directory and verified
/// completely before atomic installation via `RENAME_NOREPLACE`, so a failed
/// check never leaves `container-release.json` at `args.output`.
///
/// # Errors
///
/// Returns an error if the plan is invalid, the container is not planned, the
/// unsigned `publicationInputs` contradicts any planned field or pin, the
/// signer key does not match `SignerRole::Container`, the external signer
/// exchange fails, the returned SSHSIG does not verify in
/// [`CONTAINER_DSSE_SIGNATURE_NAMESPACE`], or staging/atomic install fails.
pub(crate) async fn run(
    args: &FinalizeContainerArgs,
    printer: &Printer,
) -> Result<FinalizedContainerPublication> {
    run_with_signer(args, printer, |request, pae, trust_line| {
        let executable = args.signer_executable.clone();
        let config = args.signer_config.clone();
        let timeout = Duration::from_secs(args.signer_timeout_seconds);
        let verification_identity = args.verification_identity.clone();
        async move {
            let external =
                ExternalSigner::resolve(executable.as_deref(), config.as_deref(), timeout)?;
            let (_, armored) = external
                .sign_sshsig(
                    &request,
                    &pae,
                    &trust_line,
                    CONTAINER_DSSE_SIGNATURE_NAMESPACE,
                    &verification_identity,
                )
                .await?;
            Ok(armored)
        }
    })
    .await
}

async fn run_with_signer<F, Fut>(
    args: &FinalizeContainerArgs,
    printer: &Printer,
    sign_dsse: F,
) -> Result<FinalizedContainerPublication>
where
    F: FnOnce(SigningRequest, Vec<u8>, String) -> Fut,
    Fut: Future<Output = Result<String>>,
{
    let plan_bytes = capture::control_file(&args.plan, "release plan")?;
    canonical::require_canonical(&plan_bytes, "release plan")?;
    let plan: ReleasePlan = canonical::from_slice(&plan_bytes, "release plan")?;
    plan.validate()?;
    let plan_digest = Sha256Digest::of_bytes(&plan_bytes);

    let container = select_container_plan(&plan, &args.repository, &args.image)?;
    let release_version = ReleaseVersion::parse(&plan.version)?;
    let release_tag = release_version.oci_tag();

    let (key_id, trust_line) = read_container_key_spec(&args.container_key)?;
    let requirement = container_signer_requirement(&plan, &key_id)?;

    let inputs_path = args
        .inputs
        .as_deref()
        .unwrap_or_else(|| Path::new(&container.store_path));

    // Validate the unsigned signature-input.json against every planned
    // ContainerPlan field and attestation pin BEFORE computing PAE or calling
    // the external signer, so mismatched inputs never trigger a signature.
    validate_unsigned_signature_input(inputs_path, container, &plan)?;
    if std::fs::symlink_metadata(&args.output).is_ok() {
        bail!(
            "container finalized output already exists: {}",
            args.output.display()
        );
    }

    let pae = container_signature_pae(inputs_path).with_context(|| {
        format!(
            "computing container DSSE PAE for {}/{} from {}",
            container.repository,
            container.image,
            inputs_path.display()
        )
    })?;

    let mut seen_nonces = BTreeSet::new();
    let nonce = aos_crypto::nonce::try_unique_random_hex::<32>(&mut seen_nonces)
        .context("allocating unique container signing nonce")?;
    let request = SigningRequest {
        schema_version: SIGNING_REQUEST_DOMAIN.to_owned(),
        request_id: format!("container-{}", &nonce[..24]),
        nonce,
        registry: plan.registry.clone(),
        release_id: plan.release_id.clone(),
        plan_digest,
        manifest_digest: None,
        role: SignerRole::Container,
        key_id,
        provider_revision: requirement.provider_revision.clone(),
        algorithm: SignatureAlgorithm::SshsigEd25519,
        operation: SigningOperation::SignPayload,
        context: SigningContext::Container {
            repository: container.repository.clone(),
            image: container.image.clone(),
            release_tag: release_tag.to_string(),
        },
        payload_digest: Sha256Digest::of_bytes(&pae),
        approval_policy_digest: plan.restricted_operator_policy_digest,
    };
    request.validate()?;

    let armored_signature = sign_dsse(request, pae, trust_line.clone())
        .await
        .with_context(|| {
            format!(
                "signing OCI container DSSE attestation for {}/{} via sign-exchange-v1",
                container.repository, container.image
            )
        })?;

    // Stage finalization inside a sibling temporary directory and validate the
    // resulting ContainerRelease before atomically installing at args.output.
    let finalized = stage_and_install_signed_container(
        inputs_path,
        &trust_line,
        &armored_signature,
        &args.output,
        &plan,
        Some(container),
    )?;

    printer.success(&format!(
        "Signed and finalized OCI container {}/{} ({}) via sign-exchange-v1",
        container.repository, container.image, finalized.declaration.oci.index.digest
    ));
    Ok(finalized)
}

/// Validates every planned [`ContainerPlan`] field and optional attestation pin
/// against `inputs/signature-input.json` before invoking any external signer.
fn validate_unsigned_signature_input(
    inputs_path: &Path,
    container: &ContainerPlan,
    plan: &ReleasePlan,
) -> Result<()> {
    let input_path = inputs_path.join("signature-input.json");
    let input_bytes = capture::control_file(&input_path, "container signature input")?;
    let input = ContainerSignatureInput::from_canonical_json(&input_bytes)
        .map_err(anyhow::Error::msg)
        .context("validating unsigned container signature-input.json before signing")?;

    if input.identity.release != plan.version {
        bail!(
            "unsigned container signature-input release '{}' differs from planned version '{}'",
            input.identity.release,
            plan.version
        );
    }
    if input.identity.image != container.image {
        bail!(
            "unsigned container signature-input image '{}' differs from planned image '{}'",
            input.identity.image,
            container.image
        );
    }
    if input.identity.package != container.package {
        bail!(
            "unsigned container signature-input package '{}' differs from planned package '{}'",
            input.identity.package,
            container.package
        );
    }
    let planned_package = plan
        .packages
        .iter()
        .find(|package| package.name == container.package)
        .and_then(|package| package.publication.as_ref())
        .with_context(|| {
            format!(
                "container package '{}' is not publishable in the release plan",
                container.package
            )
        })?;
    if input.identity.package_version != planned_package.version {
        bail!(
            "unsigned container signature-input packageVersion '{}' differs from planned version '{}'",
            input.identity.package_version,
            planned_package.version
        );
    }

    if input.nix.definition.attribute != container.nix_attribute {
        bail!(
            "unsigned container nix attribute '{}' differs from planned '{}'",
            input.nix.definition.attribute,
            container.nix_attribute
        );
    }
    if input.nix.definition.derivation_path != container.derivation {
        bail!(
            "unsigned container derivation '{}' differs from planned '{}'",
            input.nix.definition.derivation_path,
            container.derivation
        );
    }
    if input.nix.output.name != container.output {
        bail!(
            "unsigned container output name '{}' differs from planned '{}'",
            input.nix.output.name,
            container.output
        );
    }
    if input.nix.output.store_path != container.store_path {
        bail!(
            "unsigned container store path '{}' differs from planned '{}'",
            input.nix.output.store_path,
            container.store_path
        );
    }

    let mut actual_platforms: Vec<Platform> = input
        .oci
        .platform_manifests
        .iter()
        .map(|descriptor| {
            let platform = descriptor
                .platform
                .as_ref()
                .context("unsigned container platform manifest lacks a platform")?;
            container_binding::release_platform(platform)
        })
        .collect::<Result<Vec<_>>>()?;
    actual_platforms.sort();
    let mut planned_platforms = container.platforms.clone();
    planned_platforms.sort();
    if actual_platforms != planned_platforms {
        bail!(
            "unsigned container platforms {actual_platforms:?} differ from planned {planned_platforms:?}"
        );
    }

    if let Some(attestation) = &container.attestation {
        if let Some(expected_input_digest) = attestation.signature_input_digest {
            let actual_input_digest = Sha256Digest::of_bytes(&input_bytes);
            if actual_input_digest != expected_input_digest {
                bail!(
                    "unsigned container signature-input digest {actual_input_digest} differs from planned pin {expected_input_digest}"
                );
            }
        }
        if let Some(expected_index_digest) = attestation.index_digest {
            let actual_index_digest = Sha256Digest::parse(&input.oci.index.digest.to_string())?;
            if actual_index_digest != expected_index_digest {
                bail!(
                    "unsigned container OCI index digest {actual_index_digest} differs from planned pin {expected_index_digest}"
                );
            }
        }
    }

    Ok(())
}

fn select_container_plan<'a>(
    plan: &'a ReleasePlan,
    repository: &str,
    image: &str,
) -> Result<&'a ContainerPlan> {
    plan.containers
        .iter()
        .find(|container| container.repository == repository && container.image == image)
        .with_context(|| {
            format!(
                "release plan does not declare container repository='{repository}' image='{image}'"
            )
        })
}

fn container_signer_requirement<'a>(
    plan: &'a ReleasePlan,
    key_id: &str,
) -> Result<&'a SignerRequirement> {
    let requirement = plan
        .signers
        .iter()
        .find(|requirement| requirement.role == SignerRole::Container)
        .context("release plan lacks SignerRole::Container policy")?;
    if requirement.threshold != 1 || requirement.key_ids.as_slice() != [key_id] {
        bail!("container DSSE signing requires one exact key and a threshold of one");
    }
    Ok(requirement)
}

fn read_container_key_spec(spec: &str) -> Result<(String, String)> {
    let parsed = aos_crypto::key_spec::parse_key_spec(spec)
        .context("container key must use nonempty KEY_ID=PATH")?;
    let bytes = capture::control_file(Path::new(parsed.path), "container public key")?;
    let trust_line = std::str::from_utf8(&bytes)
        .context("container public key is not UTF-8")?
        .trim()
        .to_owned();
    let (_, algorithm, _) = aos_registry_client::security::parse_signing_key(&trust_line)?;
    if algorithm != "Ed25519" {
        bail!("container public key must be Ed25519");
    }
    Ok((parsed.key_id.to_owned(), trust_line))
}

fn verify_planned_attestation_pins(
    container: &ContainerPlan,
    finalized: &FinalizedContainerPublication,
) -> Result<()> {
    let Some(attestation) = &container.attestation else {
        return Ok(());
    };
    if let Some(expected_index) = attestation.index_digest {
        let actual_index =
            Sha256Digest::parse(&finalized.declaration.oci.index.digest.to_string())?;
        if actual_index != expected_index {
            bail!(
                "finalized container index digest {actual_index} differs from planned pin {expected_index}"
            );
        }
    }
    if let Some(expected_input) = attestation.signature_input_digest {
        let input_bytes =
            capture::control_file(&finalized.signature_input, "container signature input")?;
        let actual_input = Sha256Digest::of_bytes(&input_bytes);
        if actual_input != expected_input {
            bail!(
                "finalized container signature-input digest {actual_input} differs from planned pin {expected_input}"
            );
        }
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use std::collections::BTreeMap;
    use std::os::unix::fs::PermissionsExt as _;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use aos_cli_ui::output::Printer;
    use aos_oci_types::{
        Annotations, CONTAINER_SIGNATURE_INPUT_SCHEMA, ContainerNixProvenance, ContainerOciRelease,
        ContainerReleaseIdentity, ContainerSignatureInput, ContainerSignatureInputEvidence,
        Descriptor, ImageConfig, ImageIndex, ImageManifest, ImageRuntimeConfig, MediaType,
        NixDefinitionIdentity, NixOutputIdentity, Platform as OciPlatform, RootFs, RootFsType,
        Sha256Digest as OciSha256Digest, to_canonical_json,
    };
    use aos_release_format::digest::Sha256Digest;
    use aos_release_format::inventory::PackagePublicationMetadata;
    use aos_release_format::plan::{
        ContainerAttestationPlan, ContainerPlan, ImagePlan, PackagePlan, PlannedArtifact,
        PlannedArtifactSet, PlannedSurface, PlatformCell, ReleaseClass, ReleasePlan,
        RequestedDestination, RetentionPolicy, SourceIdentity, SurfaceKind, SurfaceRole,
        planned_destinations,
    };
    use aos_release_format::platform::{MatrixCell, Platform};
    use aos_release_format::qualification::change_scope::{CHANGE_SCOPE, ChangeScope};
    use aos_release_format::signing::{SignerRequirement, SignerRole};
    use aos_release_format::test_support::qualification as qualification_fixture;
    use aos_release_format::version::ReleaseVersion;

    use super::*;

    fn plain_descriptor(media_type: MediaType, digest: OciSha256Digest, size: u64) -> Descriptor {
        Descriptor {
            media_type,
            digest,
            size,
            urls: Vec::new(),
            annotations: Annotations::default(),
            data: None,
            artifact_type: None,
            platform: None,
        }
    }

    fn write_blob(layout: &Path, bytes: &[u8]) -> (OciSha256Digest, u64) {
        let digest = OciSha256Digest::digest(bytes);
        let dir = layout.join("blobs/sha256");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(digest.encoded()), bytes).unwrap();
        (digest, u64::try_from(bytes.len()).unwrap())
    }

    fn write_evidence_manifest(
        layout: &Path,
        subject: &Descriptor,
        artifact_type: MediaType,
        payload_media_type: MediaType,
        payload: &[u8],
    ) -> Descriptor {
        let (config_digest, config_size) = write_blob(layout, b"{}");
        let (layer_digest, layer_size) = write_blob(layout, payload);
        let mut layers = vec![plain_descriptor(
            payload_media_type,
            layer_digest,
            layer_size,
        )];
        if artifact_type == MediaType::AosSourceClosure {
            let (archive_digest, archive_size) = write_blob(layout, b"source-archive-tar-gz");
            layers.push(plain_descriptor(
                MediaType::AosSourceArchive,
                archive_digest,
                archive_size,
            ));
        }
        let manifest = ImageManifest {
            schema_version: 2,
            media_type: Some(MediaType::OciImageManifest),
            artifact_type: Some(artifact_type),
            config: plain_descriptor(MediaType::OciEmptyJson, config_digest, config_size),
            layers,
            subject: Some(subject.clone()),
            annotations: Annotations::default(),
        };
        let manifest_bytes = to_canonical_json(&manifest).unwrap();
        let (manifest_digest, manifest_size) = write_blob(layout, &manifest_bytes);
        Descriptor {
            media_type: MediaType::OciImageManifest,
            digest: manifest_digest,
            size: manifest_size,
            urls: Vec::new(),
            annotations: Annotations::default(),
            data: None,
            artifact_type: Some(artifact_type),
            platform: None,
        }
    }

    struct UnsignedFixture {
        inputs_dir: PathBuf,
        derivation: String,
        store_path: String,
        index_digest: Sha256Digest,
        signature_input_digest: Sha256Digest,
    }

    fn write_unsigned_publication_inputs(root: &Path, version: &str) -> UnsignedFixture {
        let image_layout = root.join("oci-layout");
        let evidence_layout = root.join("evidence-layout");
        for layout in [&image_layout, &evidence_layout] {
            std::fs::create_dir_all(layout.join("blobs/sha256")).unwrap();
            std::fs::write(
                layout.join("oci-layout"),
                br#"{"imageLayoutVersion":"1.0.0"}"#,
            )
            .unwrap();
        }

        let mut platform_manifests = Vec::new();
        for (arch, layer_seed) in [
            ("amd64", b"amd64-layer-bytes"),
            ("arm64", b"arm64-layer-bytes"),
        ] {
            let (layer_digest, layer_size) = write_blob(&evidence_layout, layer_seed);
            write_blob(&image_layout, layer_seed);
            let config = ImageConfig {
                architecture: arch.to_owned(),
                os: "linux".to_owned(),
                os_version: None,
                os_features: Vec::new(),
                variant: None,
                created: None,
                author: None,
                config: Some(ImageRuntimeConfig::default()),
                rootfs: RootFs {
                    rootfs_type: RootFsType::Layers,
                    diff_ids: vec![layer_digest],
                },
                history: Vec::new(),
            };
            let config_bytes = to_canonical_json(&config).unwrap();
            let (config_digest, config_size) = write_blob(&evidence_layout, &config_bytes);
            write_blob(&image_layout, &config_bytes);
            let manifest = ImageManifest {
                schema_version: 2,
                media_type: Some(MediaType::OciImageManifest),
                artifact_type: None,
                config: plain_descriptor(MediaType::OciImageConfig, config_digest, config_size),
                layers: vec![plain_descriptor(
                    MediaType::OciLayerZstd,
                    layer_digest,
                    layer_size,
                )],
                subject: None,
                annotations: Annotations::default(),
            };
            let manifest_bytes = to_canonical_json(&manifest).unwrap();
            let (manifest_digest, manifest_size) = write_blob(&evidence_layout, &manifest_bytes);
            write_blob(&image_layout, &manifest_bytes);
            let platform = if arch == "amd64" {
                OciPlatform::linux_amd64()
            } else {
                OciPlatform::linux_arm64()
            };
            platform_manifests.push(Descriptor {
                media_type: MediaType::OciImageManifest,
                digest: manifest_digest,
                size: manifest_size,
                urls: Vec::new(),
                annotations: Annotations::default(),
                data: None,
                artifact_type: None,
                platform: Some(platform),
            });
        }

        let index = ImageIndex {
            schema_version: 2,
            media_type: Some(MediaType::OciImageIndex),
            artifact_type: None,
            manifests: platform_manifests.clone(),
            subject: None,
            annotations: Annotations::default(),
        };
        let index_bytes = to_canonical_json(&index).unwrap();
        let (index_digest, index_size) = write_blob(&evidence_layout, &index_bytes);
        write_blob(&image_layout, &index_bytes);
        let index_descriptor = plain_descriptor(MediaType::OciImageIndex, index_digest, index_size);

        let closure = write_evidence_manifest(
            &evidence_layout,
            &index_descriptor,
            MediaType::AosNixClosure,
            MediaType::AosNixClosure,
            br#"{"closure":[]}"#,
        );
        let abilities = write_evidence_manifest(
            &evidence_layout,
            &index_descriptor,
            MediaType::AosContainerStaticAbilities,
            MediaType::AosContainerStaticAbilities,
            br#"{"abilities":[]}"#,
        );
        let sbom = write_evidence_manifest(
            &evidence_layout,
            &index_descriptor,
            MediaType::SpdxJson,
            MediaType::SpdxJson,
            br#"{"spdxVersion":"SPDX-2.3"}"#,
        );
        let source = write_evidence_manifest(
            &evidence_layout,
            &index_descriptor,
            MediaType::AosSourceClosure,
            MediaType::AosSourceClosure,
            br#"{"sources":[]}"#,
        );
        let license = write_evidence_manifest(
            &evidence_layout,
            &index_descriptor,
            MediaType::AosLicenseReport,
            MediaType::AosLicenseReport,
            br#"{"licenses":[]}"#,
        );
        let provenance = write_evidence_manifest(
            &evidence_layout,
            &index_descriptor,
            MediaType::InTotoJson,
            MediaType::InTotoJson,
            br#"{"predicateType":"https://slsa.dev/provenance/v1"}"#,
        );

        let root_index = ImageIndex {
            schema_version: 2,
            media_type: Some(MediaType::OciImageIndex),
            artifact_type: None,
            manifests: vec![index_descriptor.clone()],
            subject: None,
            annotations: Annotations::default(),
        };
        let root_index_bytes = to_canonical_json(&root_index).unwrap();
        std::fs::write(image_layout.join("index.json"), &root_index_bytes).unwrap();
        std::fs::write(evidence_layout.join("index.json"), &root_index_bytes).unwrap();

        let derivation = format!("/nix/store/{}-aos-container.drv", "a".repeat(32));
        let store_path = format!("/nix/store/{}-aos-container", "b".repeat(32));
        let signature_input = ContainerSignatureInput {
            schema: CONTAINER_SIGNATURE_INPUT_SCHEMA.to_owned(),
            identity: ContainerReleaseIdentity {
                release: version.to_owned(),
                package: "aos".to_owned(),
                package_version: "0.1.0".to_owned(),
                image: "aos".to_owned(),
            },
            oci: ContainerOciRelease {
                index: index_descriptor.clone(),
                platform_manifests,
            },
            nix: ContainerNixProvenance {
                definition: NixDefinitionIdentity {
                    attribute: "systems.server.build.containers.aos".to_owned(),
                    derivation_path: derivation.clone(),
                },
                output: NixOutputIdentity {
                    name: "out".to_owned(),
                    store_path: store_path.clone(),
                },
                closure: closure.clone(),
            },
            evidence: ContainerSignatureInputEvidence {
                deployment: None,
                abilities: Some(abilities.clone()),
                sbom: sbom.clone(),
                source: source.clone(),
                license: license.clone(),
                provenance: provenance.clone(),
            },
        };
        let input_bytes = to_canonical_json(&signature_input).unwrap();
        std::fs::write(root.join("signature-input.json"), &input_bytes).unwrap();

        let mut unsigned_release = serde_json::to_value(&signature_input).unwrap();
        unsigned_release.as_object_mut().unwrap().remove("schema");
        let signing_request = serde_json::json!({
            "schema": "aos.container.signing-request/v2",
            "input": {
                "mediaType": aos_oci_types::CONTAINER_SIGNATURE_INPUT_MEDIA_TYPE,
                "digest": OciSha256Digest::digest(&input_bytes).to_string(),
                "size": input_bytes.len(),
            },
            "requiredOutput": {
                "payloadMediaType": MediaType::DsseEnvelope.as_str(),
                "artifactManifestMediaType": MediaType::OciImageManifest.as_str(),
                "artifactSubject": index_descriptor,
                "finalSidecarPath": aos_oci_types::CONTAINER_RELEASE_SIDECAR_PATH,
                "finalSidecarMediaType": MediaType::AosContainerRelease.as_str(),
            },
            "unsignedRelease": unsigned_release,
            "constraints": {
                "exactInputBytesRequired": true,
                "privateMaterialPermittedInNixBuild": false,
                "finalizerMustVerifyEnvelope": true,
                "finalizerMustAddSignatureReferrerDescriptor": true,
                "releaseSurfaceMustSignFinalSidecar": true,
            },
        });
        std::fs::write(
            root.join("signing-request.json"),
            to_canonical_json(&signing_request).unwrap(),
        )
        .unwrap();

        let publication_roots = serde_json::json!({
            "schema": "aos.container.publication-roots/v1",
            "image": signature_input.oci.index,
            "referrers": [closure, abilities, sbom, source, license, provenance],
        });
        std::fs::write(
            root.join("publication-roots.json"),
            to_canonical_json(&publication_roots).unwrap(),
        )
        .unwrap();

        UnsignedFixture {
            inputs_dir: root.to_path_buf(),
            derivation,
            store_path,
            index_digest: Sha256Digest::parse(&index_digest.to_string()).unwrap(),
            signature_input_digest: Sha256Digest::of_bytes(&input_bytes),
        }
    }

    fn write_test_ssh_keypair(dir: &Path, seed: [u8; 32]) -> (PathBuf, ssh_key::PrivateKey) {
        let signing_key =
            ssh_key::PrivateKey::from(ssh_key::private::Ed25519Keypair::from_seed(&seed));
        let pub_openssh = signing_key.public_key().to_openssh().unwrap();
        let pub_blob = pub_openssh.split_whitespace().nth(1).unwrap().to_owned();
        let trust_line = format!("andyl:Ed25519:{pub_blob}");
        let key_path = dir.join("container.pub");
        std::fs::write(&key_path, format!("{trust_line}\n")).unwrap();
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        (key_path, signing_key)
    }

    fn build_plan_fixture(version: &str, fixture: &UnsignedFixture) -> ReleasePlan {
        let parsed_version = ReleaseVersion::parse(version).unwrap();
        let digest = Sha256Digest::of_bytes(b"policy");
        let mut signers: Vec<SignerRequirement> = [
            SignerRole::Registry,
            SignerRole::Cache,
            SignerRole::Provenance,
            SignerRole::Container,
            SignerRole::ReleaseEvidence,
            SignerRole::Qualification,
            SignerRole::TufRoot,
            SignerRole::TufTargets,
            SignerRole::TufEdge,
            SignerRole::TufSnapshot,
            SignerRole::TufTimestamp,
            SignerRole::Channel,
        ]
        .into_iter()
        .map(|role| SignerRequirement {
            role,
            key_ids: vec![format!("{role:?}-v1").to_lowercase()],
            threshold: 1,
            provider_revision: "provider-v1".to_owned(),
        })
        .collect();
        signers
            .iter_mut()
            .find(|s| s.role == SignerRole::Container)
            .unwrap()
            .key_ids = vec!["container-v1".to_owned()];

        let mut contract = qualification_fixture::contract().unwrap();
        contract.package_rules = vec![aos_release_format::qualification::PackageRule {
            name: "aos".to_owned(),
            role: aos_release_format::qualification::PackageRole::GeneralCatalog,
            inherit_dependency_obligations: true,
            execution: None,
        }];
        let contract_digest = contract.digest().unwrap();
        let requested = vec![
            RequestedDestination {
                surface: SurfaceRole::Staging,
                channel: "edge".to_owned(),
                effective: None,
            },
            RequestedDestination {
                surface: SurfaceRole::Production,
                channel: "edge".to_owned(),
                effective: None,
            },
        ];
        let change_scope = ChangeScope {
            schema_version: CHANGE_SCOPE.to_owned(),
            predecessor_manifest_digest: None,
            image_affecting: true,
            container_affecting: true,
            changed_package_cells: Vec::new(),
            reason: "first release container test".to_owned(),
        };
        let destinations = planned_destinations(
            &contract,
            "andyl/experimental",
            &requested,
            Some(&change_scope),
        )
        .unwrap();
        let pkg_drv = format!("/nix/store/{}-aos.drv", "c".repeat(32));
        let pkg_out = format!("/nix/store/{}-aos", "d".repeat(32));

        let mut attestation = ContainerAttestationPlan::canonical_default();
        attestation.index_digest = Some(fixture.index_digest);
        attestation.signature_input_digest = Some(fixture.signature_input_digest);

        let plan = ReleasePlan {
            schema_version: aos_release_format::RELEASE_PLAN.to_owned(),
            qualification: contract,
            qualification_predecessor: None,
            release_id: parsed_version.release_id().to_string(),
            version: parsed_version.to_string(),
            release_class: ReleaseClass::from_release_version(&parsed_version),
            registry: "andyl/experimental".to_owned(),
            registry_tier: None,
            registry_base_commit: "a".repeat(64),
            registry_base_generation: 0,
            first_release: true,
            source: SourceIdentity {
                commit: "b".repeat(40),
                tree_digest: digest,
                protected_branch: "master".to_owned(),
                source_tag: parsed_version.source_tag().to_string(),
                contributor_authorization_digest: digest,
            },
            packages: vec![PackagePlan {
                name: "aos".to_owned(),
                publication: Some(PackagePublicationMetadata {
                    output_packages: BTreeMap::new(),
                    version: "0.1.0".to_owned(),
                    description: "AOS CLI".to_owned(),
                    homepage: Some("https://andyl.com".to_owned()),
                    license_expression: "Apache-2.0".to_owned(),
                    maintainers: vec!["dev@andyl.com".to_owned()],
                }),
                platform_versions: BTreeMap::new(),
                platforms: Platform::ALL
                    .into_iter()
                    .map(|platform| PlatformCell {
                        platform,
                        decision: MatrixCell::Artifact {
                            artifact: PlannedArtifactSet {
                                artifacts: vec![PlannedArtifact {
                                    id: format!("pkg/aos/{platform}"),
                                    derivation: Some(pkg_drv.clone()),
                                    output: Some("out".to_owned()),
                                    store_path: Some(pkg_out.clone()),
                                    source_store_paths: Vec::new(),
                                }],
                            },
                        },
                    })
                    .collect(),
            }],
            images: vec![ImagePlan {
                system_variant: "server".to_owned(),
                platforms: Platform::LINUX
                    .into_iter()
                    .map(|platform| PlatformCell {
                        platform,
                        decision: MatrixCell::Artifact {
                            artifact: PlannedArtifactSet {
                                artifacts: vec![PlannedArtifact {
                                    id: format!("image/server/{platform}/logical-disk"),
                                    derivation: None,
                                    output: None,
                                    store_path: None,
                                    source_store_paths: Vec::new(),
                                }],
                            },
                        },
                    })
                    .collect(),
            }],
            containers: vec![ContainerPlan {
                repository: "aos".to_owned(),
                image: "aos".to_owned(),
                package: "aos".to_owned(),
                nix_attribute: "systems.server.build.containers.aos".to_owned(),
                derivation: fixture.derivation.clone(),
                output: "out".to_owned(),
                store_path: fixture.store_path.clone(),
                platforms: vec![Platform::X86_64Linux, Platform::Aarch64Linux],
                oci_tags: vec![parsed_version.oci_tag()],
                attestation: Some(attestation),
            }],
            signers,
            surfaces: vec![
                PlannedSurface {
                    role: SurfaceRole::Staging,
                    kind: SurfaceKind::Hub,
                    origin: "https://aos.staging.andyl.org".to_owned(),
                    readback_origin: None,
                    identity: "staging-hub-v1".to_owned(),
                },
                PlannedSurface {
                    role: SurfaceRole::Production,
                    kind: SurfaceKind::Hub,
                    origin: "https://aos.andyl.org".to_owned(),
                    readback_origin: None,
                    identity: "production-hub-v1".to_owned(),
                },
            ],
            destinations,
            change_scope: Some(change_scope),
            profile_overrides: Vec::new(),
            retention: RetentionPolicy {
                policy_id: "retention-v1".to_owned(),
                policy_digest: digest,
                require_corresponding_source: true,
            },
            public_evidence_policy_digest: contract_digest,
            restricted_operator_policy_digest: digest,
        };
        plan.validate()
            .expect("unified container plan must validate");
        plan
    }

    #[tokio::test]
    async fn run_with_signer_signs_stages_and_atomically_installs_without_sideband() {
        let dir = tempfile::tempdir().unwrap();
        let version = "2026.12.0-dev.20261217.1";
        let fixture =
            write_unsigned_publication_inputs(&dir.path().join("publication-inputs"), version);
        let (key_path, priv_key) = write_test_ssh_keypair(dir.path(), [7_u8; 32]);
        let plan = build_plan_fixture(version, &fixture);
        let plan_path = dir.path().join("plan.json");
        std::fs::write(&plan_path, canonical::to_vec(&plan).unwrap()).unwrap();

        let output_dir = dir.path().join("containers/aos/aos/finalized");
        let args = FinalizeContainerArgs {
            plan: plan_path,
            repository: "aos".to_owned(),
            image: "aos".to_owned(),
            inputs: Some(fixture.inputs_dir.clone()),
            container_key: format!("container-v1={}", key_path.display()),
            verification_identity: "container-authority".to_owned(),
            signer_executable: None,
            signer_config: None,
            signer_timeout_seconds: 60,
            output: output_dir.clone(),
        };
        let printer = Printer::new(0, true, false);

        let finalized = run_with_signer(&args, &printer, |request, pae, _trust_line| async move {
            assert_eq!(request.role, SignerRole::Container);
            assert_eq!(request.algorithm, SignatureAlgorithm::SshsigEd25519);
            assert_eq!(
                request.context,
                SigningContext::Container {
                    repository: "aos".to_owned(),
                    image: "aos".to_owned(),
                    release_tag: version.to_owned(),
                }
            );
            request.verify_payload_bytes(&pae)?;
            let armored = priv_key
                .sign(
                    CONTAINER_DSSE_SIGNATURE_NAMESPACE,
                    ssh_key::HashAlg::Sha512,
                    &pae,
                )
                .unwrap()
                .to_pem(ssh_key::LineEnding::LF)
                .unwrap();
            Ok(armored)
        })
        .await
        .expect("finalize container end-to-end");

        assert_eq!(
            finalized.bundle,
            std::fs::canonicalize(&output_dir).unwrap()
        );
        assert!(finalized.release.is_file());
        assert!(finalized.signature_input.is_file());
        assert!(finalized.layout.is_dir());
        assert!(finalized.archive.is_file());
        assert!(!dir.path().join("inputs/container").exists());
    }

    #[tokio::test]
    async fn run_rejects_mismatched_container_plan_or_pins_before_signing_without_output() {
        let dir = tempfile::tempdir().unwrap();
        let version = "2026.12.0-dev.20261217.1";
        let fixture =
            write_unsigned_publication_inputs(&dir.path().join("publication-inputs"), version);
        let (key_path, _) = write_test_ssh_keypair(dir.path(), [9_u8; 32]);
        let base_plan = build_plan_fixture(version, &fixture);
        let printer = Printer::new(0, true, false);

        let cases: Vec<(&str, Box<dyn FnOnce(&mut ReleasePlan)>)> = vec![
            (
                "derivation mismatch",
                Box::new(|plan| {
                    plan.containers[0].derivation =
                        format!("/nix/store/{}-other.drv", "9".repeat(32));
                }),
            ),
            (
                "store_path mismatch",
                Box::new(|plan| {
                    plan.containers[0].store_path = format!("/nix/store/{}-other", "8".repeat(32));
                }),
            ),
            (
                "platform subset mismatch",
                Box::new(|plan| {
                    plan.containers[0].platforms = vec![Platform::X86_64Linux];
                }),
            ),
            (
                "index_digest pin mismatch",
                Box::new(|plan| {
                    plan.containers[0]
                        .attestation
                        .as_mut()
                        .unwrap()
                        .index_digest = Some(Sha256Digest::of_bytes(b"wrong-index"));
                }),
            ),
            (
                "signature_input_digest pin mismatch",
                Box::new(|plan| {
                    plan.containers[0]
                        .attestation
                        .as_mut()
                        .unwrap()
                        .signature_input_digest = Some(Sha256Digest::of_bytes(b"wrong-input"));
                }),
            ),
        ];

        for (index, (label, mutate)) in cases.into_iter().enumerate() {
            let mut plan = base_plan.clone();
            mutate(&mut plan);
            let plan_path = dir.path().join(format!("plan-{index}.json"));
            std::fs::write(&plan_path, canonical::to_vec(&plan).unwrap()).unwrap();
            let output_dir = dir.path().join(format!("out-{index}/finalized"));
            let signer_called = Arc::new(AtomicBool::new(false));
            let called_flag = Arc::clone(&signer_called);

            let args = FinalizeContainerArgs {
                plan: plan_path,
                repository: "aos".to_owned(),
                image: "aos".to_owned(),
                inputs: Some(fixture.inputs_dir.clone()),
                container_key: format!("container-v1={}", key_path.display()),
                verification_identity: "container-authority".to_owned(),
                signer_executable: Some(dir.path().join("must-not-be-invoked")),
                signer_config: None,
                signer_timeout_seconds: 60,
                output: output_dir.clone(),
            };

            // Exercise the real `run()` entry point: pre-signing validation must
            // fail BEFORE `ExternalSigner::resolve` is even reached.
            let err = run(&args, &printer)
                .await
                .expect_err(&format!("{label} must fail closed before signing"));
            assert!(
                !err.to_string().contains("must-not-be-invoked"),
                "{label}: failed at signer resolution instead of pre-sign validation: {err:#}"
            );
            assert!(
                !output_dir.exists(),
                "{label}: failed validation must leave no output at {}",
                output_dir.display()
            );

            // Also verify `run_with_signer` never invokes the signing callback.
            let _ = run_with_signer(&args, &printer, |_, _, _| async move {
                called_flag.store(true, Ordering::SeqCst);
                bail!("signer should not have been called")
            })
            .await
            .expect_err("must reject before callback");
            assert!(
                !signer_called.load(Ordering::SeqCst),
                "{label}: signer callback must not be invoked"
            );
            assert!(!output_dir.join("container-release.json").exists());
        }
    }

    #[tokio::test]
    async fn run_for_inputs_automates_signing_into_inputs_container_and_fails_closed() {
        let dir = tempfile::tempdir().unwrap();
        let inputs_dir = dir.path().join("publication-inputs");
        std::fs::create_dir_all(&inputs_dir).unwrap();
        let version = "2026.12.0-dev.20261229.1";
        let fixture = write_unsigned_publication_inputs(&inputs_dir, version);
        let (key_path, signing_key) = write_test_ssh_keypair(dir.path(), [29_u8; 32]);

        let mut plan = build_plan_fixture(version, &fixture);
        // Simulate a plan without `plan.containers` (automated into `inputs/container/`).
        plan.containers.clear();
        let plan_path = dir.path().join("plan.json");
        std::fs::write(&plan_path, canonical::to_vec(&plan).unwrap()).unwrap();

        let output_dir = dir.path().join("inputs/container");
        let printer = Printer::new(0, true, false);
        let args = FinalizeContainerInputsArgs {
            plan: plan_path.clone(),
            inputs: fixture.inputs_dir.clone(),
            container_key: format!("container-v1={}", key_path.display()),
            verification_identity: "container-authority".to_owned(),
            signer_executable: None,
            signer_config: None,
            signer_timeout_seconds: 60,
            output: output_dir.clone(),
        };

        let finalized = run_for_inputs_with_signer(&args, &printer, |request, pae, _| async move {
            assert_eq!(request.role, SignerRole::Container);
            let sig = signing_key
                .sign(
                    CONTAINER_DSSE_SIGNATURE_NAMESPACE,
                    ssh_key::HashAlg::Sha512,
                    &pae,
                )
                .unwrap();
            Ok(sig.to_pem(ssh_key::LineEnding::LF).unwrap())
        })
        .await
        .unwrap();

        assert!(output_dir.join("container-release.json").is_file());
        assert!(output_dir.join("signature-input.json").is_file());
        assert!(output_dir.join("layout").is_dir());
        container_binding::validate(&finalized.declaration, &plan).unwrap();

        // Never overwrites an already-present `inputs/container/` bundle, and
        // fails closed BEFORE invoking the external signer.
        let overwrite_signer_called = Arc::new(AtomicBool::new(false));
        let overwrite_flag = Arc::clone(&overwrite_signer_called);
        let overwrite_err = run_for_inputs_with_signer(&args, &printer, |_, _, _| async move {
            overwrite_flag.store(true, Ordering::SeqCst);
            bail!("signer must not be invoked when output already exists")
        })
        .await
        .expect_err("existing inputs/container/ must never be overwritten");
        assert!(
            !overwrite_signer_called.load(Ordering::SeqCst),
            "signer callback must not run when output already exists"
        );
        assert!(
            overwrite_err.to_string().contains("already exists"),
            "{overwrite_err:#}"
        );

        // Mismatched system variant fails closed BEFORE invoking the signer.
        let mut wrong_variant_plan = plan.clone();
        wrong_variant_plan.images[0].system_variant = "other".to_owned();
        let bad_plan_path = dir.path().join("bad-plan.json");
        std::fs::write(
            &bad_plan_path,
            canonical::to_vec(&wrong_variant_plan).unwrap(),
        )
        .unwrap();
        let signer_called = Arc::new(AtomicBool::new(false));
        let called_flag = Arc::clone(&signer_called);
        let bad_args = FinalizeContainerInputsArgs {
            plan: bad_plan_path,
            output: dir.path().join("inputs/bad-container"),
            ..args
        };
        let err = run_for_inputs_with_signer(&bad_args, &printer, |_, _, _| async move {
            called_flag.store(true, Ordering::SeqCst);
            bail!("signer must not run")
        })
        .await
        .expect_err("mismatched variant must fail closed before signing");
        assert!(!signer_called.load(Ordering::SeqCst));
        assert!(
            err.to_string().contains("absent from the release plan"),
            "{err:#}"
        );
    }
}
