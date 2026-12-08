//! Normal/recovery UKI and bootloader construction with external signing.

use std::ffi::OsString;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context as _, Result, bail};
use aos_release_format::platform::Platform;
use aos_release_format::signing::{
    SignatureAlgorithm, SignatureResponse, SignerRole, SigningContext, SigningOperation,
    verify_response_binding,
};

use crate::assembly::{AssemblyFileKind, UnsignedImageAssemblyV1};
use crate::finalize::PreparedFilesystemsV1;
use crate::input::{VerifiedInput, digest_regular_file, verified_tool};
use crate::pcr::{
    PcrSections, SignedPcrPolicyV1, UkiMeasurementV1, sign_pcr_policy, sign_uki_measurement,
};
use crate::recovery::{RecoveryFinalizeSpec, finalize_recovery};
use crate::request::{ImageRequestAuthorizer, ImageSigningIntent, verify_intent};
use crate::signer::ImageSigner;
use crate::tools::PinnedTool;

const TOOL_TIMEOUT: Duration = Duration::from_secs(60 * 60);
const MAX_TOOL_STDOUT_BYTES: u64 = 1024 * 1024;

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
    let ukify = PinnedTool::from_verified(
        verified_tool(assembly, "ukify", &mut resolve_owner_nar_hash)?,
        work.to_path_buf(),
        TOOL_TIMEOUT,
    )?;
    let measure = PinnedTool::from_verified(
        verified_tool(assembly, "systemd_measure", &mut resolve_owner_nar_hash)?,
        work.to_path_buf(),
        TOOL_TIMEOUT,
    )?;
    let openssl = PinnedTool::from_verified(
        verified_tool(assembly, "openssl", &mut resolve_owner_nar_hash)?,
        work.to_path_buf(),
        TOOL_TIMEOUT,
    )?;
    let sbverify = PinnedTool::from_verified(
        verified_tool(assembly, "sbverify", &mut resolve_owner_nar_hash)?,
        work.to_path_buf(),
        TOOL_TIMEOUT,
    )?;
    let objcopy = PinnedTool::from_verified(
        verified_tool(assembly, "objcopy", &mut resolve_owner_nar_hash)?,
        work.to_path_buf(),
        TOOL_TIMEOUT,
    )?;

    let inputs = work.join("efi-inputs");
    let output = work.join("efi-output");
    let scratch = work.join("efi-scratch");
    for directory in [&inputs, &output, &scratch] {
        fs::create_dir(directory)
            .with_context(|| format!("creating EFI stage {}", directory.display()))?;
    }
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
    write_new(&sbat, sbat_policy(assembly)?.as_bytes())?;
    let stub_sbat = inputs.join("stub.sbat");
    extract_section(&objcopy, &stub, "sbat", &stub_sbat).await?;
    let expected_sbat = inputs.join("combined.sbat");
    write_new(
        &expected_sbat,
        &combine_sbat_sections(&fs::read(&stub_sbat)?, &fs::read(&sbat)?)?,
    )?;
    let cmdline_a = inputs.join("cmdline-a");
    let cmdline_b = inputs.join("cmdline-b");
    let recovery_cmdline = inputs.join("cmdline-recovery");
    write_new(&cmdline_a, prepared.command_lines.slot_a.as_bytes())?;
    write_new(&cmdline_b, prepared.command_lines.slot_b.as_bytes())?;
    write_new(
        &recovery_cmdline,
        prepared.command_lines.recovery.as_bytes(),
    )?;

    let uki_budget = mebibytes(assembly.budgets.uki_mib)?;
    let ctx = UkiBuildContext {
        assembly,
        kernel: &kernel,
        stub: &stub,
        sbat: &sbat,
        expected_sbat: &expected_sbat,
        pcr_public_key: &pcr_public_key,
        certificate: &secure_boot_certificate,
        output: &output,
        scratch: &scratch,
        ukify: &ukify,
        objcopy: &objcopy,
        measure: &measure,
        openssl: &openssl,
        sbverify: &sbverify,
        signer,
        authorizer,
        maximum_bytes: uki_budget,
    };

    let (uki_a, pcr_a, measurement_a, operations_a) = build_normal_uki(
        &ctx,
        &UkiSlotInputs {
            name: "uki-a",
            initrd: &prepared.initrd,
            os_release: &os_release,
            cmdline: &cmdline_a,
        },
    )
    .await?;
    verify_uki_sections(
        &objcopy,
        &uki_a,
        &[
            ("linux", &kernel),
            ("initrd", &prepared.initrd),
            ("osrel", &os_release),
            ("cmdline", &cmdline_a),
            ("sbat", &expected_sbat),
            ("pcrpkey", &pcr_public_key),
            ("pcrsig", &pcr_a.signed_policy),
        ],
        &scratch.join("verify-uki-a"),
    )
    .await?;
    let (uki_b, pcr_b, measurement_b, operations_b) = build_normal_uki(
        &ctx,
        &UkiSlotInputs {
            name: "uki-b",
            initrd: &prepared.initrd,
            os_release: &os_release,
            cmdline: &cmdline_b,
        },
    )
    .await?;
    verify_uki_sections(
        &objcopy,
        &uki_b,
        &[
            ("linux", &kernel),
            ("initrd", &prepared.initrd),
            ("osrel", &os_release),
            ("cmdline", &cmdline_b),
            ("sbat", &expected_sbat),
            ("pcrpkey", &pcr_public_key),
            ("pcrsig", &pcr_b.signed_policy),
        ],
        &scratch.join("verify-uki-b"),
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
            secure_boot_certificate: &secure_boot_certificate,
            work,
            signer,
            authorizer,
        },
        &mut resolve_owner_nar_hash,
    )
    .await?;
    let (recovery_uki_a, recovery_operation_a) = build_recovery_uki(
        &ctx,
        &UkiSlotInputs {
            name: "recovery-uki-a",
            initrd: &recovery.initrd_a,
            os_release: &recovery_os_release_a,
            cmdline: &recovery_cmdline,
        },
    )
    .await?;
    verify_uki_sections(
        &objcopy,
        &recovery_uki_a,
        &[
            ("linux", &kernel),
            ("initrd", &recovery.initrd_a),
            ("osrel", &recovery_os_release_a),
            ("cmdline", &recovery_cmdline),
            ("sbat", &expected_sbat),
        ],
        &scratch.join("verify-recovery-a"),
    )
    .await?;
    verify_absent_section(
        &objcopy,
        &recovery_uki_a,
        "pcrsig",
        &scratch.join("verify-recovery-a-pcrsig"),
    )
    .await?;
    verify_absent_section(
        &objcopy,
        &recovery_uki_a,
        "pcrpkey",
        &scratch.join("verify-recovery-a-pcrpkey"),
    )
    .await?;
    let (recovery_uki_b, recovery_operation_b) = build_recovery_uki(
        &ctx,
        &UkiSlotInputs {
            name: "recovery-uki-b",
            initrd: &recovery.initrd_b,
            os_release: &recovery_os_release_b,
            cmdline: &recovery_cmdline,
        },
    )
    .await?;
    verify_uki_sections(
        &objcopy,
        &recovery_uki_b,
        &[
            ("linux", &kernel),
            ("initrd", &recovery.initrd_b),
            ("osrel", &recovery_os_release_b),
            ("cmdline", &recovery_cmdline),
            ("sbat", &expected_sbat),
        ],
        &scratch.join("verify-recovery-b"),
    )
    .await?;
    verify_absent_section(
        &objcopy,
        &recovery_uki_b,
        "pcrsig",
        &scratch.join("verify-recovery-b-pcrsig"),
    )
    .await?;
    verify_absent_section(
        &objcopy,
        &recovery_uki_b,
        "pcrpkey",
        &scratch.join("verify-recovery-b-pcrpkey"),
    )
    .await?;
    let bootloader = output.join("systemd-boot.efi");
    let bootloader_operation = sign_pe(
        &ctx,
        &PeSignSpec {
            artifact_kind: "bootloader",
            sbat_generation: 1,
            unsigned: &unsigned_bootloader,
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

/// Shared assembly metadata, verified tools, and signing hooks for EFI artifact construction.
struct UkiBuildContext<'a> {
    assembly: &'a UnsignedImageAssemblyV1,
    kernel: &'a Path,
    stub: &'a Path,
    sbat: &'a Path,
    expected_sbat: &'a PathBuf,
    pcr_public_key: &'a Path,
    certificate: &'a Path,
    output: &'a Path,
    scratch: &'a Path,
    ukify: &'a PinnedTool,
    objcopy: &'a PinnedTool,
    measure: &'a PinnedTool,
    openssl: &'a PinnedTool,
    sbverify: &'a PinnedTool,
    signer: &'a dyn ImageSigner,
    authorizer: &'a dyn ImageRequestAuthorizer,
    maximum_bytes: u64,
}

/// Slot-specific inputs differentiating normal and recovery UKI builds.
struct UkiSlotInputs<'a> {
    name: &'a str,
    initrd: &'a Path,
    os_release: &'a Path,
    cmdline: &'a Path,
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
struct PeSignSpec<'a> {
    artifact_kind: &'a str,
    sbat_generation: u64,
    unsigned: &'a Path,
    signed: &'a Path,
}

async fn build_normal_uki(
    ctx: &UkiBuildContext<'_>,
    slot: &UkiSlotInputs<'_>,
) -> Result<(
    PathBuf,
    SignedPcrPolicyV1,
    UkiMeasurementV1,
    Vec<SignatureResponse>,
)> {
    let operation = ctx.scratch.join(slot.name);
    fs::create_dir(&operation)?;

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
    let uname = (uname.metadata()?.len() != 0).then_some(uname);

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
    let measurement = sign_uki_measurement(
        ctx.assembly,
        &finalized,
        pcr.expected_ready_pcr11,
        ctx.pcr_public_key,
        &operation,
        ctx.openssl,
        ctx.signer,
        ctx.authorizer,
    )
    .await?;
    let operations = vec![
        pcr.signing_operation.clone(),
        authenticode,
        measurement.signing_operation.clone(),
    ];
    Ok((finalized, pcr, measurement, operations))
}

async fn build_recovery_uki(
    ctx: &UkiBuildContext<'_>,
    slot: &UkiSlotInputs<'_>,
) -> Result<(PathBuf, SignatureResponse)> {
    let operation = ctx.scratch.join(slot.name);
    fs::create_dir(&operation)?;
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
    require_bounded_file(spec.output, spec.maximum_bytes)?;
    Ok(())
}

async fn sign_pe(ctx: &UkiBuildContext<'_>, spec: &PeSignSpec<'_>) -> Result<SignatureResponse> {
    let (_, payload_digest) = digest_regular_file(spec.unsigned)?;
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
    let (_, output_digest) = digest_regular_file(spec.signed)?;
    let (_, certificate_digest) = digest_regular_file(ctx.certificate)?;
    if response.output_digest != Some(output_digest)
        || response.verification_material_digest != certificate_digest
    {
        bail!("Authenticode signer response differs from signed bytes or db certificate");
    }
    verify_pe_machine(spec.signed, pe_machine(ctx.assembly.platform)?)?;
    let _ = ctx
        .sbverify
        .run(
            ["--cert", path_text(ctx.certificate)?, path_text(spec.signed)?],
            MAX_TOOL_STDOUT_BYTES,
        )
        .await?;
    Ok(response)
}

async fn verify_uki_sections(
    objcopy: &PinnedTool,
    uki: &Path,
    expected: &[(&str, &PathBuf)],
    scratch: &Path,
) -> Result<()> {
    fs::create_dir(scratch)?;
    for (section, source) in expected {
        let extracted = scratch.join(section);
        extract_section(objcopy, uki, section, &extracted).await?;
        let expected = fs::read(source)?;
        let actual = fs::read(&extracted)?;
        if actual.len() < expected.len()
            || actual[..expected.len()] != expected
            || actual[expected.len()..].iter().any(|byte| *byte != 0)
        {
            bail!("final UKI section .{section} differs from its authorized input");
        }
    }
    Ok(())
}

async fn verify_absent_section(
    objcopy: &PinnedTool,
    uki: &Path,
    section: &str,
    scratch: &Path,
) -> Result<()> {
    fs::create_dir(scratch)?;
    let extracted = scratch.join(section);
    extract_section(objcopy, uki, section, &extracted).await?;
    if extracted
        .metadata()
        .is_ok_and(|metadata| metadata.len() != 0)
    {
        bail!("recovery UKI unexpectedly carries .{section}");
    }
    Ok(())
}

async fn extract_section(
    _objcopy: &PinnedTool,
    uki: &Path,
    section: &str,
    output: &Path,
) -> Result<()> {
    // Native binutils need not recognize the target architecture's PE format.
    aos_boot_identity::pe::copy_section(uki, section, output)
        .context("extracting image-owned PE section")
}

fn verify_pe_machine(path: &Path, expected: &str) -> Result<()> {
    use std::io::{Read as _, Seek as _, SeekFrom};

    let mut file = fs::File::open(path)?;
    let mut dos = [0_u8; 64];
    file.read_exact(&mut dos)?;
    if &dos[..2] != b"MZ" {
        bail!("signed EFI artifact lacks a DOS header");
    }
    let offset = u64::from(u32::from_le_bytes([dos[60], dos[61], dos[62], dos[63]]));
    file.seek(SeekFrom::Start(offset))?;
    let mut header = [0_u8; 6];
    file.read_exact(&mut header)?;
    if &header[..4] != b"PE\0\0" {
        bail!("signed EFI artifact lacks a PE header");
    }
    let actual = format!("{:04x}", u16::from_le_bytes([header[4], header[5]]));
    if actual != expected {
        bail!("signed EFI artifact has PE machine {actual}, expected {expected}");
    }
    Ok(())
}

fn sbat_policy(assembly: &UnsignedImageAssemblyV1) -> Result<String> {
    assembly.validate()?;
    Ok(format!(
        "sbat,1,SBAT Version,sbat,1,https://github.com/rhboot/shim/blob/main/SBAT.md\n{},{},{},{},{},{}\n",
        assembly.sbat.component,
        assembly.sbat_generation,
        assembly.sbat.vendor,
        assembly.sbat.package,
        assembly.version,
        assembly.sbat.url,
    ))
}

fn combine_sbat_sections(stub_section: &[u8], aos_policy: &[u8]) -> Result<Vec<u8>> {
    let stub_length = stub_section
        .iter()
        .rposition(|byte| *byte != 0)
        .map(|index| index + 1)
        .context("UKI stub has no SBAT section content")?;
    let stub = &stub_section[..stub_length];
    if stub.contains(&0) || !stub.ends_with(b"\n") {
        bail!("UKI stub SBAT section is malformed");
    }
    if aos_policy.contains(&0) || !aos_policy.ends_with(b"\n") {
        bail!("AOS SBAT policy is malformed");
    }

    let stub_header_end = stub
        .iter()
        .position(|byte| *byte == b'\n')
        .context("UKI stub SBAT section has no header")?;
    let policy_header_end = aos_policy
        .iter()
        .position(|byte| *byte == b'\n')
        .context("AOS SBAT policy has no header")?;
    if stub[..=stub_header_end] != aos_policy[..=policy_header_end] {
        bail!("UKI stub and AOS SBAT headers differ");
    }

    let policy_rows = &aos_policy[policy_header_end + 1..];
    if policy_rows.is_empty() {
        bail!("AOS SBAT policy has no component row");
    }

    // ukify keeps the stub rows and appends the AOS row without a second header.
    let mut combined = stub.to_vec();
    combined.extend_from_slice(policy_rows);
    Ok(combined)
}

fn pe_machine(platform: Platform) -> Result<&'static str> {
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

fn capture_copy(
    root: &Path,
    assembly: &UnsignedImageAssemblyV1,
    kind: AssemblyFileKind,
    destination: &Path,
) -> Result<PathBuf> {
    VerifiedInput::open(root, assembly, kind)?.copy_new(destination)?;
    Ok(destination.to_path_buf())
}

fn write_new(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

fn require_bounded_file(path: &Path, maximum: u64) -> Result<u64> {
    let metadata = path.symlink_metadata()?;
    if !metadata.is_file() || metadata.len() == 0 || metadata.len() > maximum {
        bail!("EFI output is empty, special, or exceeds its byte budget");
    }
    Ok(metadata.len())
}

fn mebibytes(value: u64) -> Result<u64> {
    value
        .checked_mul(1024 * 1024)
        .context("EFI artifact byte budget overflow")
}

fn path_text(path: &Path) -> Result<&str> {
    path.to_str()
        .ok_or_else(|| anyhow::anyhow!("EFI finalizer path is not UTF-8"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn machine_values_cover_only_linux_image_targets() {
        assert!(matches!(pe_machine(Platform::X86_64Linux), Ok("8664")));
        assert!(matches!(pe_machine(Platform::Aarch64Linux), Ok("aa64")));
        assert!(pe_machine(Platform::Aarch64Darwin).is_err());
    }

    #[test]
    fn combined_sbat_retains_stub_rows_and_one_header() {
        let stub = b"sbat,1,SBAT Version\nsystemd-stub,1,systemd\n\0\0";
        let aos = b"sbat,1,SBAT Version\naos,1,Andyl\n";

        let combined = combine_sbat_sections(stub, aos).unwrap();

        assert_eq!(
            combined.as_slice(),
            b"sbat,1,SBAT Version\nsystemd-stub,1,systemd\naos,1,Andyl\n".as_slice()
        );
    }

    #[test]
    fn combined_sbat_rejects_changed_header_and_missing_aos_row() {
        let stub = b"sbat,1,SBAT Version\nsystemd-stub,1,systemd\n";

        assert!(combine_sbat_sections(stub, b"sbat,2,SBAT Version\naos,1,Andyl\n").is_err());
        assert!(combine_sbat_sections(stub, b"sbat,1,SBAT Version\n").is_err());
        assert!(combine_sbat_sections(b"\0\0\0", b"sbat,1,SBAT Version\naos,1,Andyl\n").is_err());
        assert!(combine_sbat_sections(b"sbat,1\0bad\n", b"sbat,1\naos,1\n").is_err());
        assert!(combine_sbat_sections(stub, b"sbat,1,SBAT Version\naos,1,Andyl").is_err());
    }

    fn build_synthetic_pe(machine: u16, sections: &[(&str, &[u8])]) -> Vec<u8> {
        let pe_offset: usize = 0x80;
        let coff_size: usize = 24;
        let section_table_offset = pe_offset + coff_size;
        let data_start = (section_table_offset + sections.len() * 40).div_ceil(0x200) * 0x200;

        let mut image = vec![0_u8; data_start];
        image[0..2].copy_from_slice(b"MZ");
        image[60..64].copy_from_slice(&(pe_offset as u32).to_le_bytes());

        image[pe_offset..pe_offset + 4].copy_from_slice(b"PE\0\0");
        image[pe_offset + 4..pe_offset + 6].copy_from_slice(&machine.to_le_bytes());
        image[pe_offset + 6..pe_offset + 8]
            .copy_from_slice(&(sections.len() as u16).to_le_bytes());

        let mut cursor = data_start;
        for (index, (name, payload)) in sections.iter().enumerate() {
            let entry = section_table_offset + index * 40;
            let raw_name = name.as_bytes();
            let copy_len = raw_name.len().min(8);
            image[entry..entry + copy_len].copy_from_slice(&raw_name[..copy_len]);

            let raw_size = payload.len().max(1).div_ceil(0x200) * 0x200;
            image[entry + 8..entry + 12].copy_from_slice(&(payload.len() as u32).to_le_bytes());
            image[entry + 16..entry + 20].copy_from_slice(&(raw_size as u32).to_le_bytes());
            image[entry + 20..entry + 24].copy_from_slice(&(cursor as u32).to_le_bytes());

            image.resize(cursor + raw_size, 0);
            image[cursor..cursor + payload.len()].copy_from_slice(payload);
            cursor += raw_size;
        }
        image
    }

    #[test]
    fn verify_pe_machine_checks_dos_pe_headers_and_architecture() -> Result<()> {
        let dir = tempfile::tempdir()?;

        let x86 = dir.path().join("x86.efi");
        fs::write(&x86, build_synthetic_pe(0x8664, &[(".cmdline", b"ok")]))?;
        verify_pe_machine(&x86, "8664")?;
        assert!(verify_pe_machine(&x86, "aa64").is_err());

        let arm = dir.path().join("arm.efi");
        fs::write(&arm, build_synthetic_pe(0xaa64, &[(".cmdline", b"ok")]))?;
        verify_pe_machine(&arm, "aa64")?;
        assert!(verify_pe_machine(&arm, "8664").is_err());

        let bad_dos = dir.path().join("bad-dos.efi");
        fs::write(&bad_dos, vec![0_u8; 256])?;
        assert!(verify_pe_machine(&bad_dos, "8664").is_err());

        let mut bad_pe = build_synthetic_pe(0x8664, &[]);
        bad_pe[0x80..0x84].copy_from_slice(b"NOPE");
        let bad_pe_path = dir.path().join("bad-pe.efi");
        fs::write(&bad_pe_path, bad_pe)?;
        assert!(verify_pe_machine(&bad_pe_path, "8664").is_err());
        Ok(())
    }

    #[test]
    fn pe_section_extraction_and_budget_checks() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let payload = b"root=/dev/mapper/root\0\0";
        let pe_bytes = build_synthetic_pe(
            0x8664,
            &[
                (".linux", b"kernel-bytes"),
                (".cmdline", payload),
                (".osrel", b"VERSION=\"2026.08\"\n"),
            ],
        );
        let uki = dir.path().join("test.efi");
        fs::write(&uki, &pe_bytes)?;

        // Verify aligned PE section extraction preserves exact bytes and rejects missing sections.
        let extracted = dir.path().join("cmdline.out");
        aos_boot_identity::pe::copy_section(&uki, "cmdline", &extracted)?;
        assert_eq!(fs::read(&extracted)?, payload);

        let absent = dir.path().join("pcrsig.out");
        aos_boot_identity::pe::copy_section(&uki, "pcrsig", &absent)?;
        assert_eq!(absent.metadata()?.len(), 0);

        // Budget helpers enforce bounds and arithmetic overflow checks.
        assert_eq!(require_bounded_file(&uki, pe_bytes.len() as u64)?, pe_bytes.len() as u64);
        assert!(require_bounded_file(&uki, (pe_bytes.len() - 1) as u64).is_err());
        let empty = dir.path().join("empty.efi");
        fs::write(&empty, b"")?;
        assert!(require_bounded_file(&empty, 1024).is_err());

        assert_eq!(mebibytes(2)?, 2 * 1024 * 1024);
        assert!(mebibytes(u64::MAX).is_err());
        Ok(())
    }
}
