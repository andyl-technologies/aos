//! Normal/recovery UKI and bootloader construction with external signing.
//!
//! Orchestrates staged input capture, SBAT combination, normal slot A/B UKI
//! construction and PCR signing, recovery manifest finalization, recovery slot
//! A/B UKI construction, PE section verification, and systemd-boot signing.

mod build;
mod sbat;
mod verify;

#[cfg(test)]
mod tests;

use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context as _, Result};
use aos_release_format::signing::SignatureResponse;

use crate::assembly::{AssemblyFileKind, UnsignedImageAssemblyV1};
use crate::finalize::PreparedFilesystemsV1;
use crate::input::{VerifiedInput, verified_tool};
use crate::io_util::{read_regular_bounded_async, write_new_async};
use crate::pcr::{SignedPcrPolicyV1, UkiMeasurementV1};
use crate::recovery::{RecoveryFinalizeSpec, finalize_recovery};
use crate::request::ImageRequestAuthorizer;
use crate::signer::ImageSigner;
use crate::tools::PinnedTool;

use build::{
    PeSignSpec, UkiBuildContext, UkiSlotInputs, build_normal_uki, build_recovery_uki, mebibytes,
    sign_pe,
};
use sbat::{combine_sbat_sections, sbat_policy};
use verify::{extract_section, verify_absent_section, verify_uki_sections};

const TOOL_TIMEOUT: Duration = Duration::from_secs(60 * 60);
pub(super) const MAX_TOOL_STDOUT_BYTES: u64 = 1024 * 1024;
const MAX_SBAT_BYTES: usize = 1024 * 1024;

/// Complete externally signed EFI artifact set for one Linux architecture.
#[derive(Debug)]
pub struct SignedEfiArtifactsV1 {
    /// Authenticode-signed systemd-boot.
    pub bootloader: PathBuf,
    /// Signed normal slot-A UKI with PCR policy.
    pub uki_a: PathBuf,
    /// Signed normal slot-B UKI with PCR policy.
    pub uki_b: PathBuf,
    /// Signed recovery slot-A UKI without normal PCR authorization.
    pub recovery_uki_a: PathBuf,
    /// Signed recovery slot-B UKI without normal PCR authorization.
    pub recovery_uki_b: PathBuf,
    /// Canonical db-signed recovery slot manifest.
    pub recovery_manifest: PathBuf,
    /// Raw detached signature over the recovery slot manifest.
    pub recovery_manifest_signature: PathBuf,
    /// Slot-A measured-boot evidence.
    pub pcr_a: SignedPcrPolicyV1,
    /// Slot-B measured-boot evidence.
    pub pcr_b: SignedPcrPolicyV1,
    /// Signed slot-A ready-phase measurement sidecar.
    pub measurement_a: UkiMeasurementV1,
    /// Signed slot-B ready-phase measurement sidecar.
    pub measurement_b: UkiMeasurementV1,
    /// Provider operations in deterministic execution order.
    pub signing_operations: Vec<SignatureResponse>,
}

struct EfiTools {
    ukify: PinnedTool,
    measure: PinnedTool,
    openssl: PinnedTool,
    sbverify: PinnedTool,
    objcopy: PinnedTool,
}

struct StagedEfiInputs {
    kernel: PathBuf,
    stub: PathBuf,
    os_release: PathBuf,
    recovery_os_release_a: PathBuf,
    recovery_os_release_b: PathBuf,
    pcr_public_key: PathBuf,
    secure_boot_certificate: PathBuf,
    unsigned_bootloader: PathBuf,
    sbat: PathBuf,
    expected_sbat: PathBuf,
    cmdline_a: PathBuf,
    cmdline_b: PathBuf,
    recovery_cmdline: PathBuf,
}

/// Constructs normal/recovery UKIs and Authenticode-signs every EFI binary.
///
/// # Errors
///
/// Returns an error for assembly/tool drift, unsafe existing stage paths,
/// unauthorized requests, invalid PCR signatures, failed Authenticode public
/// verification, wrong PE architecture, or any artifact budget violation.
pub async fn build_signed_efi_artifacts(
    assembly_root: &Path,
    assembly: &UnsignedImageAssemblyV1,
    prepared: &PreparedFilesystemsV1,
    work: &Path,
    signer: &dyn ImageSigner,
    authorizer: &dyn ImageRequestAuthorizer,
    mut resolve_owner_nar_hash: impl FnMut(&str) -> Result<String>,
) -> Result<SignedEfiArtifactsV1> {
    assembly.validate()?;
    let tools = load_efi_tools(assembly, work, &mut resolve_owner_nar_hash)?;

    let inputs_dir = work.join("efi-inputs");
    let output_dir = work.join("efi-output");
    let scratch_dir = work.join("efi-scratch");
    for directory in [&inputs_dir, &output_dir, &scratch_dir] {
        tokio::fs::create_dir(directory)
            .await
            .with_context(|| format!("creating EFI stage {}", directory.display()))?;
    }

    let staged = stage_efi_inputs(
        assembly_root,
        assembly,
        prepared,
        &inputs_dir,
        &tools.objcopy,
    )
    .await?;

    let uki_budget = mebibytes(assembly.budgets.uki_mib)?;
    let ctx = UkiBuildContext {
        assembly,
        kernel: &staged.kernel,
        stub: &staged.stub,
        sbat: &staged.sbat,
        expected_sbat: &staged.expected_sbat,
        pcr_public_key: &staged.pcr_public_key,
        certificate: &staged.secure_boot_certificate,
        output: &output_dir,
        scratch: &scratch_dir,
        ukify: &tools.ukify,
        objcopy: &tools.objcopy,
        measure: &tools.measure,
        openssl: &tools.openssl,
        sbverify: &tools.sbverify,
        signer,
        authorizer,
        maximum_bytes: uki_budget,
    };

    let (uki_a, pcr_a, measurement_a, operations_a) = build_and_verify_normal_slot(
        &ctx,
        &staged,
        "uki-a",
        &prepared.initrd,
        &staged.cmdline_a,
        "verify-uki-a",
    )
    .await?;
    let (uki_b, pcr_b, measurement_b, operations_b) = build_and_verify_normal_slot(
        &ctx,
        &staged,
        "uki-b",
        &prepared.initrd,
        &staged.cmdline_b,
        "verify-uki-b",
    )
    .await?;

    let recovery = finalize_recovery(
        &RecoveryFinalizeSpec {
            assembly,
            normal_uki_a: &uki_a,
            normal_uki_b: &uki_b,
            root_hash: &prepared.verity.root_hash,
            recovery_initrd_a: &prepared.recovery_initrd_a,
            recovery_initrd_b: &prepared.recovery_initrd_b,
            secure_boot_certificate: &staged.secure_boot_certificate,
            work,
            signer,
            authorizer,
        },
        &mut resolve_owner_nar_hash,
    )
    .await?;

    let (recovery_uki_a, recovery_operation_a) = build_and_verify_recovery_slot(
        &ctx,
        &staged,
        "recovery-uki-a",
        &recovery.initrd_a,
        &staged.recovery_os_release_a,
        "verify-recovery-a",
    )
    .await?;
    let (recovery_uki_b, recovery_operation_b) = build_and_verify_recovery_slot(
        &ctx,
        &staged,
        "recovery-uki-b",
        &recovery.initrd_b,
        &staged.recovery_os_release_b,
        "verify-recovery-b",
    )
    .await?;

    let bootloader = output_dir.join("systemd-boot.efi");
    let bootloader_operation = sign_pe(
        &ctx,
        &PeSignSpec {
            artifact_kind: "bootloader",
            sbat_generation: 1,
            unsigned: &staged.unsigned_bootloader,
            signed: &bootloader,
        },
    )
    .await?;

    let mut signing_operations = Vec::new();
    signing_operations.extend(operations_a);
    signing_operations.extend(operations_b);
    signing_operations.push(recovery.signing_operation);
    signing_operations.push(recovery_operation_a);
    signing_operations.push(recovery_operation_b);
    signing_operations.push(bootloader_operation);

    Ok(SignedEfiArtifactsV1 {
        bootloader,
        uki_a,
        uki_b,
        recovery_uki_a,
        recovery_uki_b,
        recovery_manifest: recovery.manifest,
        recovery_manifest_signature: recovery.signature,
        pcr_a,
        pcr_b,
        measurement_a,
        measurement_b,
        signing_operations,
    })
}

fn load_efi_tools(
    assembly: &UnsignedImageAssemblyV1,
    work: &Path,
    resolve_owner_nar_hash: &mut impl FnMut(&str) -> Result<String>,
) -> Result<EfiTools> {
    let mut load = |name| {
        PinnedTool::from_verified(
            verified_tool(assembly, name, &mut *resolve_owner_nar_hash)?,
            work.to_path_buf(),
            TOOL_TIMEOUT,
        )
    };
    Ok(EfiTools {
        ukify: load("ukify")?,
        measure: load("systemd_measure")?,
        openssl: load("openssl")?,
        sbverify: load("sbverify")?,
        objcopy: load("objcopy")?,
    })
}

async fn stage_efi_inputs(
    assembly_root: &Path,
    assembly: &UnsignedImageAssemblyV1,
    prepared: &PreparedFilesystemsV1,
    inputs: &Path,
    objcopy: &PinnedTool,
) -> Result<StagedEfiInputs> {
    let kernel = capture_copy(
        assembly_root,
        assembly,
        AssemblyFileKind::Kernel,
        &inputs.join("vmlinuz"),
    )?;
    let stub = capture_copy(
        assembly_root,
        assembly,
        AssemblyFileKind::UkiStub,
        &inputs.join("uki-stub.efi"),
    )?;
    let os_release = capture_copy(
        assembly_root,
        assembly,
        AssemblyFileKind::OsRelease,
        &inputs.join("os-release"),
    )?;
    let recovery_os_release_a = capture_copy(
        assembly_root,
        assembly,
        AssemblyFileKind::RecoveryOsReleaseA,
        &inputs.join("recovery-os-release-a"),
    )?;
    let recovery_os_release_b = capture_copy(
        assembly_root,
        assembly,
        AssemblyFileKind::RecoveryOsReleaseB,
        &inputs.join("recovery-os-release-b"),
    )?;
    let pcr_public_key = capture_copy(
        assembly_root,
        assembly,
        AssemblyFileKind::PcrPublicKey,
        &inputs.join("pcr-public.pem"),
    )?;
    let secure_boot_certificate = capture_copy(
        assembly_root,
        assembly,
        AssemblyFileKind::SecureBootCertificate,
        &inputs.join("secure-boot-db.crt"),
    )?;
    let unsigned_bootloader = capture_copy(
        assembly_root,
        assembly,
        AssemblyFileKind::Bootloader,
        &inputs.join("systemd-boot.efi"),
    )?;

    let sbat = inputs.join("aos.sbat");
    let sbat_bytes = sbat_policy(assembly)?.into_bytes();
    write_new_async(&sbat, sbat_bytes.clone()).await?;
    let stub_sbat = inputs.join("stub.sbat");
    extract_section(objcopy, &stub, "sbat", &stub_sbat).await?;
    let stub_sbat_bytes = read_regular_bounded_async(&stub_sbat, MAX_SBAT_BYTES).await?;
    let expected_sbat = inputs.join("combined.sbat");
    let combined_sbat = combine_sbat_sections(&stub_sbat_bytes, &sbat_bytes)?;
    write_new_async(&expected_sbat, combined_sbat).await?;

    let cmdline_a = inputs.join("cmdline-a");
    let cmdline_b = inputs.join("cmdline-b");
    let recovery_cmdline = inputs.join("cmdline-recovery");
    write_new_async(
        &cmdline_a,
        prepared.command_lines.slot_a.as_bytes().to_vec(),
    )
    .await?;
    write_new_async(
        &cmdline_b,
        prepared.command_lines.slot_b.as_bytes().to_vec(),
    )
    .await?;
    write_new_async(
        &recovery_cmdline,
        prepared.command_lines.recovery.as_bytes().to_vec(),
    )
    .await?;

    Ok(StagedEfiInputs {
        kernel,
        stub,
        os_release,
        recovery_os_release_a,
        recovery_os_release_b,
        pcr_public_key,
        secure_boot_certificate,
        unsigned_bootloader,
        sbat,
        expected_sbat,
        cmdline_a,
        cmdline_b,
        recovery_cmdline,
    })
}

async fn build_and_verify_normal_slot(
    ctx: &UkiBuildContext<'_>,
    staged: &StagedEfiInputs,
    slot_name: &str,
    initrd: &PathBuf,
    cmdline: &PathBuf,
    verify_prefix: &str,
) -> Result<(
    PathBuf,
    SignedPcrPolicyV1,
    UkiMeasurementV1,
    Vec<SignatureResponse>,
)> {
    let (uki, pcr, measurement, operations) = build_normal_uki(
        ctx,
        &UkiSlotInputs {
            name: slot_name,
            initrd,
            os_release: &staged.os_release,
            cmdline,
        },
    )
    .await?;
    verify_uki_sections(
        ctx.objcopy,
        &uki,
        &[
            ("linux", &staged.kernel),
            ("initrd", initrd),
            ("osrel", &staged.os_release),
            ("cmdline", cmdline),
            ("sbat", &staged.expected_sbat),
            ("pcrpkey", &staged.pcr_public_key),
            ("pcrsig", &pcr.signed_policy),
        ],
        &ctx.scratch.join(verify_prefix),
    )
    .await?;
    Ok((uki, pcr, measurement, operations))
}

async fn build_and_verify_recovery_slot(
    ctx: &UkiBuildContext<'_>,
    staged: &StagedEfiInputs,
    slot_name: &str,
    initrd: &PathBuf,
    os_release: &PathBuf,
    verify_prefix: &str,
) -> Result<(PathBuf, SignatureResponse)> {
    let (recovery_uki, operation) = build_recovery_uki(
        ctx,
        &UkiSlotInputs {
            name: slot_name,
            initrd,
            os_release,
            cmdline: &staged.recovery_cmdline,
        },
    )
    .await?;
    verify_uki_sections(
        ctx.objcopy,
        &recovery_uki,
        &[
            ("linux", &staged.kernel),
            ("initrd", initrd),
            ("osrel", os_release),
            ("cmdline", &staged.recovery_cmdline),
            ("sbat", &staged.expected_sbat),
        ],
        &ctx.scratch.join(verify_prefix),
    )
    .await?;
    verify_absent_section(
        ctx.objcopy,
        &recovery_uki,
        "pcrsig",
        &ctx.scratch.join(format!("{verify_prefix}-pcrsig")),
    )
    .await?;
    verify_absent_section(
        ctx.objcopy,
        &recovery_uki,
        "pcrpkey",
        &ctx.scratch.join(format!("{verify_prefix}-pcrpkey")),
    )
    .await?;
    Ok((recovery_uki, operation))
}

fn capture_copy(
    root: &Path,
    assembly: &UnsignedImageAssemblyV1,
    kind: AssemblyFileKind,
    destination: &Path,
) -> Result<PathBuf> {
    VerifiedInput::open(root, assembly, kind)?.copy_new(destination)?;
    Ok(destination.to_path_buf())
}
