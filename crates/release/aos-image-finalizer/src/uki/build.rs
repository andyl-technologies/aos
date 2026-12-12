//! Normal/recovery UKI assembly, PCR policy signing, and Authenticode PE signing.
//!
//! Invokes pinned `ukify`, `systemd-measure`, `openssl`, and `sbverify` tools
//! together with the external [`ImageSigner`] to construct and verify individual
//! normal UKIs, recovery UKIs, and Authenticode-signed PE binaries.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, bail};
use aos_release_format::digest::Sha256Digest;
use aos_release_format::platform::Platform;
use aos_release_format::signing::{
    SignatureAlgorithm, SignatureResponse, SignerRole, SigningContext, SigningOperation,
    verify_response_binding,
};

use crate::assembly::UnsignedImageAssemblyV1;
use crate::input::digest_regular_file;
use crate::pcr::{
    PcrSections, SignedPcrPolicyV1, UkiMeasurementSpec, UkiMeasurementV1, sign_pcr_policy,
    sign_uki_measurement,
};
use crate::request::{ImageRequestAuthorizer, ImageSigningIntent, verify_intent};
use crate::signer::ImageSigner;
use crate::tools::PinnedTool;

use super::MAX_TOOL_STDOUT_BYTES;
use super::verify::{extract_section, verify_pe_machine, verify_uki_sections};

/// Shared assembly metadata, verified tools, and signing hooks for EFI artifact construction.
pub(super) struct UkiBuildContext<'a> {
    pub(super) assembly: &'a UnsignedImageAssemblyV1,
    pub(super) kernel: &'a Path,
    pub(super) stub: &'a Path,
    pub(super) sbat: &'a Path,
    pub(super) expected_sbat: &'a PathBuf,
    pub(super) pcr_public_key: &'a Path,
    pub(super) certificate: &'a Path,
    pub(super) output: &'a Path,
    pub(super) scratch: &'a Path,
    pub(super) ukify: &'a PinnedTool,
    pub(super) objcopy: &'a PinnedTool,
    pub(super) measure: &'a PinnedTool,
    pub(super) openssl: &'a PinnedTool,
    pub(super) sbverify: &'a PinnedTool,
    pub(super) signer: &'a dyn ImageSigner,
    pub(super) authorizer: &'a dyn ImageRequestAuthorizer,
    pub(super) maximum_bytes: u64,
}

/// Slot-specific inputs differentiating normal and recovery UKI builds.
pub(super) struct UkiSlotInputs<'a> {
    pub(super) name: &'a str,
    pub(super) initrd: &'a Path,
    pub(super) os_release: &'a Path,
    pub(super) cmdline: &'a Path,
}

/// Section and output parameters for a single `ukify build` invocation.
struct UkiBuildSpec<'a> {
    stub: &'a Path,
    kernel: &'a Path,
    initrd: &'a Path,
    os_release: &'a Path,
    cmdline: &'a Path,
    sbat: &'a Path,
    pcr_public_key: Option<&'a Path>,
    pcr_signature: Option<&'a Path>,
    output: &'a Path,
    maximum_bytes: u64,
}

/// Parameters for Authenticode-signing one EFI PE binary.
pub(super) struct PeSignSpec<'a> {
    pub(super) artifact_kind: &'a str,
    pub(super) sbat_generation: u64,
    pub(super) unsigned: &'a Path,
    pub(super) signed: &'a Path,
}

pub(super) async fn build_normal_uki(
    ctx: &UkiBuildContext<'_>,
    slot: &UkiSlotInputs<'_>,
) -> Result<(
    PathBuf,
    SignedPcrPolicyV1,
    UkiMeasurementV1,
    Vec<SignatureResponse>,
)> {
    let operation = ctx.scratch.join(slot.name);
    tokio::fs::create_dir(&operation).await?;

    // ukify detects the kernel release and adds .uname even without an explicit
    // --uname argument. Measure those exact bytes alongside the supplied inputs;
    // otherwise the signed policy cannot match the UKI's live PCR 11.
    let measurement_input = operation.join("measurement-input.efi");
    build_uki(
        ctx.ukify,
        &UkiBuildSpec {
            stub: ctx.stub,
            kernel: ctx.kernel,
            initrd: slot.initrd,
            os_release: slot.os_release,
            cmdline: slot.cmdline,
            sbat: ctx.sbat,
            pcr_public_key: Some(ctx.pcr_public_key),
            pcr_signature: None,
            output: &measurement_input,
            maximum_bytes: ctx.maximum_bytes,
        },
    )
    .await?;
    let uname = operation.join("uname");
    extract_section(ctx.objcopy, &measurement_input, "uname", &uname).await?;
    let uname = (tokio::fs::metadata(&uname).await?.len() != 0).then_some(uname);

    let pcr = sign_pcr_policy(
        ctx.assembly,
        &PcrSections {
            linux: ctx.kernel,
            osrel: slot.os_release,
            cmdline: slot.cmdline,
            initrd: slot.initrd,
            sbat: ctx.expected_sbat,
            pcrpkey: ctx.pcr_public_key,
            uname: uname.as_deref(),
        },
        &operation.join("pcr"),
        ctx.measure,
        ctx.openssl,
        ctx.signer,
        ctx.authorizer,
    )
    .await?;
    let unsigned = operation.join("unsigned.efi");
    build_uki(
        ctx.ukify,
        &UkiBuildSpec {
            stub: ctx.stub,
            kernel: ctx.kernel,
            initrd: slot.initrd,
            os_release: slot.os_release,
            cmdline: slot.cmdline,
            sbat: ctx.sbat,
            pcr_public_key: Some(ctx.pcr_public_key),
            pcr_signature: Some(&pcr.signed_policy),
            output: &unsigned,
            maximum_bytes: ctx.maximum_bytes,
        },
    )
    .await?;
    let mut expected_sections = vec![("sbat", ctx.expected_sbat), ("pcrsig", &pcr.signed_policy)];
    if let Some(uname) = uname.as_ref() {
        expected_sections.push(("uname", uname));
    }
    verify_uki_sections(
        ctx.objcopy,
        &unsigned,
        &expected_sections,
        &operation.join("verify-unsigned"),
    )
    .await?;
    let finalized = ctx.output.join(format!("{}.efi", slot.name));
    let authenticode = sign_pe(
        ctx,
        &PeSignSpec {
            artifact_kind: "uki",
            sbat_generation: ctx.assembly.sbat_generation,
            unsigned: &unsigned,
            signed: &finalized,
        },
    )
    .await?;
    let measurement = sign_uki_measurement(&UkiMeasurementSpec {
        assembly: ctx.assembly,
        finalized_uki: &finalized,
        expected_ready_pcr11: pcr.expected_ready_pcr11,
        pcr_public_key: ctx.pcr_public_key,
        scratch: &operation,
        openssl: ctx.openssl,
        signer: ctx.signer,
        authorizer: ctx.authorizer,
    })
    .await?;
    let operations = vec![
        pcr.signing_operation.clone(),
        authenticode,
        measurement.signing_operation.clone(),
    ];
    Ok((finalized, pcr, measurement, operations))
}

pub(super) async fn build_recovery_uki(
    ctx: &UkiBuildContext<'_>,
    slot: &UkiSlotInputs<'_>,
) -> Result<(PathBuf, SignatureResponse)> {
    let operation = ctx.scratch.join(slot.name);
    tokio::fs::create_dir(&operation).await?;
    let unsigned = operation.join("unsigned.efi");
    build_uki(
        ctx.ukify,
        &UkiBuildSpec {
            stub: ctx.stub,
            kernel: ctx.kernel,
            initrd: slot.initrd,
            os_release: slot.os_release,
            cmdline: slot.cmdline,
            sbat: ctx.sbat,
            pcr_public_key: None,
            pcr_signature: None,
            output: &unsigned,
            maximum_bytes: ctx.maximum_bytes,
        },
    )
    .await?;
    let finalized = ctx.output.join(format!("{}.efi", slot.name));
    let response = sign_pe(
        ctx,
        &PeSignSpec {
            artifact_kind: "recovery-uki",
            sbat_generation: ctx.assembly.sbat_generation,
            unsigned: &unsigned,
            signed: &finalized,
        },
    )
    .await?;
    Ok((finalized, response))
}

async fn build_uki(ukify: &PinnedTool, spec: &UkiBuildSpec<'_>) -> Result<()> {
    let mut command = vec![
        OsString::from("build"),
        option_path("--stub=", spec.stub),
        option_path("--linux=", spec.kernel),
        option_path("--initrd=", spec.initrd),
        option_path("--cmdline=@", spec.cmdline),
        option_path("--os-release=@", spec.os_release),
        option_path("--sbat=@", spec.sbat),
    ];
    if let Some(public_key) = spec.pcr_public_key {
        command.push(option_path("--pcrpkey=", public_key));
    }
    if let Some(signature) = spec.pcr_signature {
        // ukify's join command only updates a .pcrsig section that already exists.
        command.push(option_path("--section=.pcrsig:@", signature));
    }
    command.push(option_path("--output=", spec.output));
    let _ = ukify.run(command, MAX_TOOL_STDOUT_BYTES).await?;
    let output_path = spec.output.to_path_buf();
    let max_bytes = spec.maximum_bytes;
    tokio::task::spawn_blocking(move || require_bounded_file(&output_path, max_bytes))
        .await
        .context("joining EFI size check task")??;
    Ok(())
}

pub(super) async fn sign_pe(
    ctx: &UkiBuildContext<'_>,
    spec: &PeSignSpec<'_>,
) -> Result<SignatureResponse> {
    let (_, payload_digest) = digest_regular_file_async(spec.unsigned).await?;
    let intent = ImageSigningIntent {
        assembly_policy_id: &ctx.assembly.signer_roles.secure_boot,
        role: SignerRole::SecureBootDb,
        algorithm: SignatureAlgorithm::Authenticode,
        operation: SigningOperation::SignPe,
        context: SigningContext::Pe {
            platform: ctx.assembly.platform,
            system_variant: ctx.assembly.system_variant.clone(),
            pe_machine: pe_machine(ctx.assembly.platform)?.to_owned(),
            sbat_generation: spec.sbat_generation,
            artifact_kind: spec.artifact_kind.to_owned(),
        },
        payload_digest,
    };
    let request = ctx.authorizer.authorize(&intent)?;
    verify_intent(&request, &intent)?;
    let response = ctx
        .signer
        .transform(&request, spec.unsigned, spec.signed, ctx.maximum_bytes)
        .await?;
    verify_response_binding(&request, &response)?;
    let (_, output_digest) = digest_regular_file_async(spec.signed).await?;
    let (_, certificate_digest) = digest_regular_file_async(ctx.certificate).await?;
    if response.output_digest != Some(output_digest)
        || response.verification_material_digest != certificate_digest
    {
        bail!("Authenticode signer response differs from signed bytes or db certificate");
    }
    let signed_path = spec.signed.to_path_buf();
    let expected_machine = pe_machine(ctx.assembly.platform)?;
    tokio::task::spawn_blocking(move || verify_pe_machine(&signed_path, expected_machine))
        .await
        .context("joining PE machine verification task")??;
    let _ = ctx
        .sbverify
        .run(
            [
                "--cert",
                path_text(ctx.certificate)?,
                path_text(spec.signed)?,
            ],
            MAX_TOOL_STDOUT_BYTES,
        )
        .await?;
    Ok(response)
}

async fn digest_regular_file_async(path: &Path) -> Result<(u64, Sha256Digest)> {
    let owned = path.to_path_buf();
    tokio::task::spawn_blocking(move || digest_regular_file(&owned))
        .await
        .context("joining file digest task")?
}

pub(super) fn pe_machine(platform: Platform) -> Result<&'static str> {
    match platform {
        Platform::X86_64Linux => Ok("8664"),
        Platform::Aarch64Linux => Ok("aa64"),
        Platform::X86_64Darwin | Platform::Aarch64Darwin => {
            bail!("Darwin does not produce EFI images")
        }
    }
}

fn option_path(prefix: &str, path: &Path) -> OsString {
    let mut option = OsString::from(prefix);
    option.push(path);
    option
}

pub(super) fn require_bounded_file(path: &Path, maximum: u64) -> Result<u64> {
    let metadata = path.symlink_metadata()?;
    if !metadata.is_file() || metadata.len() == 0 || metadata.len() > maximum {
        bail!("EFI output is empty, special, or exceeds its byte budget");
    }
    Ok(metadata.len())
}

pub(super) fn mebibytes(value: u64) -> Result<u64> {
    value
        .checked_mul(1024 * 1024)
        .context("EFI artifact byte budget overflow")
}

fn path_text(path: &Path) -> Result<&str> {
    path.to_str()
        .ok_or_else(|| anyhow::anyhow!("EFI finalizer path is not UTF-8"))
}
