//! Complete fail-closed image finalization orchestration.

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context as _, Result, bail};
use aos_release_format::artifact::BundlePath;
use aos_release_format::canonical;
use aos_release_format::digest::Sha256Digest;

use crate::assembly::{AssemblyFileKind, UnsignedImageAssemblyV1};
use crate::bundle::{SealImageRequest, SealedImageArtifactsV1, seal_image_artifacts};
use crate::disk::{LogicalDiskV1, build_logical_disk};
use crate::finalize::{PreparedFilesystemsV1, prepare_filesystems};
use crate::formats::{DiskFormatsV1, build_disk_formats};
use crate::input::{VerifiedInput, digest_regular_file, verified_tool};
use crate::request::ImageRequestAuthorizer;
use crate::result::{
    FINALIZED_IMAGE_SET_V1, FinalizedImageArtifactV1, FinalizedImageKind, FinalizedImageSetV1,
};
use crate::signer::ImageSigner;
use crate::tools::PinnedTool;
use crate::uki::{SignedEfiArtifactsV1, build_signed_efi_artifacts};

const TOOL_TIMEOUT: Duration = Duration::from_secs(60 * 60);

/// Complete finalized image-set output rooted in a private work directory.
#[derive(Debug)]
pub struct FinalizedImageOutputV1 {
    /// Directory containing the stable artifact paths and manifest.
    pub root: PathBuf,
    /// Canonical finalized image-set manifest.
    pub manifest: PathBuf,
    /// Validated in-memory form of the manifest.
    pub image_set: FinalizedImageSetV1,
}

/// Finalizes one captured public assembly into all production image artifacts.
///
/// The caller supplies the signer and authorization policy, while this
/// function owns stage ordering and makes no artifact visible in the returned
/// output directory until every signing and reconstruction check has passed.
/// `work` must not exist. It is created mode `0700` and should be placed on a
/// filesystem with enough capacity for the sparse logical disk and all
/// downloadable encodings.
///
/// # Errors
///
/// Returns an error for an invalid assembly, an existing or non-absolute work
/// path, tool or input drift, unauthorized/invalid signing, reconstruction
/// failure, artifact budget overflow, or inability to durably seal the final
/// manifest.
pub async fn finalize_image_set(
    assembly_root: &Path,
    assembly: &UnsignedImageAssemblyV1,
    work: &Path,
    signer: &dyn ImageSigner,
    authorizer: &dyn ImageRequestAuthorizer,
    mut resolve_owner_nar_hash: impl FnMut(&str) -> Result<String>,
) -> Result<FinalizedImageOutputV1> {
    assembly.validate()?;
    create_private_work_dir(work).await?;

    let prepared_work = create_stage(work, "filesystem-stage").await?;
    let prepared = prepare_filesystems(
        assembly_root,
        assembly,
        &prepared_work,
        signer,
        authorizer,
        &mut resolve_owner_nar_hash,
    )
    .await?;

    let efi_work = create_stage(work, "efi-stage").await?;
    let efi = build_signed_efi_artifacts(
        assembly_root,
        assembly,
        &prepared,
        &efi_work,
        signer,
        authorizer,
        &mut resolve_owner_nar_hash,
    )
    .await?;

    let disk = run_disk_stage(assembly, &prepared, &efi, work, &mut resolve_owner_nar_hash).await?;
    let formats = run_format_stage(assembly, &disk, work, &mut resolve_owner_nar_hash).await?;

    let ctx = BundleStageContext {
        assembly_root,
        assembly,
        work,
        signer,
        authorizer,
    };
    let sealed = run_bundle_stage(
        &ctx,
        &prepared,
        &efi,
        &disk,
        &formats,
        &mut resolve_owner_nar_hash,
    )
    .await?;

    let final_root = work.join("finalized");
    let artifacts =
        install_finalized_artifacts(&final_root, &efi, &disk, &formats, &sealed).await?;

    let mut signing_operations = prepared.signing_operations;
    signing_operations.extend(efi.signing_operations);
    signing_operations.push(sealed.signing_operation);
    write_finalized_manifest(final_root, assembly, artifacts, signing_operations).await
}

struct BundleStageContext<'a> {
    assembly_root: &'a Path,
    assembly: &'a UnsignedImageAssemblyV1,
    work: &'a Path,
    signer: &'a dyn ImageSigner,
    authorizer: &'a dyn ImageRequestAuthorizer,
}

async fn create_private_work_dir(work: &Path) -> Result<()> {
    if !work.is_absolute() || tokio::fs::symlink_metadata(work).await.is_ok() {
        bail!("finalizer work path must be a new absolute path");
    }
    tokio::fs::create_dir(work)
        .await
        .with_context(|| format!("creating private finalizer work path {}", work.display()))?;
    tokio::fs::set_permissions(work, fs::Permissions::from_mode(0o700)).await?;
    Ok(())
}

async fn run_disk_stage(
    assembly: &UnsignedImageAssemblyV1,
    prepared: &PreparedFilesystemsV1,
    efi: &SignedEfiArtifactsV1,
    work: &Path,
    resolver: &mut impl FnMut(&str) -> Result<String>,
) -> Result<LogicalDiskV1> {
    let disk_work = create_stage(work, "disk-stage").await?;
    let mkfs_vfat = pin_tool(assembly, "mkfs_vfat", &disk_work, resolver)?;
    let mcopy = pin_tool(assembly, "mcopy", &disk_work, resolver)?;
    let sfdisk = pin_tool(assembly, "sfdisk", &disk_work, resolver)?;
    build_logical_disk(
        assembly, prepared, efi, &disk_work, &mkfs_vfat, &mcopy, &sfdisk,
    )
    .await
}

async fn run_format_stage(
    assembly: &UnsignedImageAssemblyV1,
    disk: &LogicalDiskV1,
    work: &Path,
    resolver: &mut impl FnMut(&str) -> Result<String>,
) -> Result<DiskFormatsV1> {
    let format_work = create_stage(work, "format-stage").await?;
    let zstd = pin_tool(assembly, "zstd", &format_work, resolver)?;
    let xz = pin_tool(assembly, "xz", &format_work, resolver)?;
    let qemu_img = pin_tool(assembly, "qemu_img", &format_work, resolver)?;
    build_disk_formats(
        &disk.path,
        &format_work.join("output"),
        &format_work.join("scratch"),
        mebibytes(assembly.budgets.download_mib)?,
        mebibytes(assembly.budgets.converted_download_limit_mib())?,
        &zstd,
        &xz,
        &qemu_img,
    )
    .await
}

async fn run_bundle_stage(
    ctx: &BundleStageContext<'_>,
    prepared: &PreparedFilesystemsV1,
    efi: &SignedEfiArtifactsV1,
    disk: &LogicalDiskV1,
    formats: &DiskFormatsV1,
    resolver: &mut impl FnMut(&str) -> Result<String>,
) -> Result<SealedImageArtifactsV1> {
    let bundle_work = create_stage(ctx.work, "bundle-stage").await?;
    let tar = pin_tool(ctx.assembly, "tar", &bundle_work, resolver)?;
    let bundle_zstd = pin_tool(ctx.assembly, "zstd", &bundle_work, resolver)?;
    let openssl = pin_tool(ctx.assembly, "openssl", &bundle_work, resolver)?;

    let bundle_inputs = bundle_work.join("inputs");
    tokio::fs::create_dir(&bundle_inputs).await?;
    let secure_boot_certificate = bundle_inputs.join("secure-boot-db.crt");
    let cert_assembly_root = ctx.assembly_root.to_path_buf();
    let cert_assembly = ctx.assembly.clone();
    let cert_dest = secure_boot_certificate.clone();
    tokio::task::spawn_blocking(move || -> Result<()> {
        VerifiedInput::open(
            &cert_assembly_root,
            &cert_assembly,
            AssemblyFileKind::SecureBootCertificate,
        )?
        .copy_new(&cert_dest)
    })
    .await
    .context("joining secure-boot certificate copy task")??;

    seal_image_artifacts(&SealImageRequest {
        assembly_root: ctx.assembly_root,
        assembly: ctx.assembly,
        prepared,
        efi,
        disk,
        formats,
        work: &bundle_work,
        secure_boot_certificate: &secure_boot_certificate,
        tar: &tar,
        zstd: &bundle_zstd,
        openssl: &openssl,
        signer: ctx.signer,
        authorizer: ctx.authorizer,
    })
    .await
}

async fn install_finalized_artifacts(
    final_root: &Path,
    efi: &SignedEfiArtifactsV1,
    disk: &LogicalDiskV1,
    formats: &DiskFormatsV1,
    sealed: &SealedImageArtifactsV1,
) -> Result<Vec<FinalizedImageArtifactV1>> {
    let artifacts_root = final_root.join("artifacts");
    tokio::fs::create_dir(final_root).await?;
    tokio::fs::create_dir(&artifacts_root).await?;
    // Both slot identities need their authenticated PCR evidence during OTA
    // staging, even though the initial disk boots only slot A.
    for (name, source) in [
        ("uki-a.efi.measurement", &efi.measurement_a.measurement),
        ("uki-a.efi.measurement.sig", &efi.measurement_a.signature),
        ("uki-b.efi.measurement", &efi.measurement_b.measurement),
        ("uki-b.efi.measurement.sig", &efi.measurement_b.signature),
    ] {
        tokio::fs::copy(source, artifacts_root.join(name)).await?;
    }

    let logical_digest = formats.logical_disk_sha256;
    let mut artifacts = Vec::new();
    for (id, kind, source, name, reconstruction) in [
        (
            "logical-disk",
            FinalizedImageKind::LogicalDisk,
            disk.path.as_path(),
            "aos.logical.raw",
            None,
        ),
        (
            "raw",
            FinalizedImageKind::Raw,
            formats.raw_zstd.as_path(),
            "aos.raw.zst",
            Some(logical_digest),
        ),
        (
            "raw-xz",
            FinalizedImageKind::RawXz,
            formats.raw_xz.as_path(),
            "aos.raw.xz",
            Some(logical_digest),
        ),
        (
            "qcow2",
            FinalizedImageKind::Qcow2,
            formats.qcow2.as_path(),
            "aos.qcow2",
            Some(logical_digest),
        ),
        (
            "qcow2-xz",
            FinalizedImageKind::Qcow2Xz,
            formats.qcow2_xz.as_path(),
            "aos.qcow2.xz",
            Some(logical_digest),
        ),
        (
            "vmdk",
            FinalizedImageKind::Vmdk,
            formats.vmdk.as_path(),
            "aos.vmdk",
            Some(logical_digest),
        ),
        (
            "vmdk-xz",
            FinalizedImageKind::VmdkXz,
            formats.vmdk_xz.as_path(),
            "aos.vmdk.xz",
            Some(logical_digest),
        ),
        (
            "vhd",
            FinalizedImageKind::Vhd,
            formats.vhd.as_path(),
            "aos.vhd",
            Some(logical_digest),
        ),
        (
            "vhd-xz",
            FinalizedImageKind::VhdXz,
            formats.vhd_xz.as_path(),
            "aos.vhd.xz",
            Some(logical_digest),
        ),
        (
            "uki-a",
            FinalizedImageKind::UkiA,
            efi.uki_a.as_path(),
            "aos-a.efi",
            None,
        ),
        (
            "uki-b",
            FinalizedImageKind::UkiB,
            efi.uki_b.as_path(),
            "aos-b.efi",
            None,
        ),
        (
            "recovery-uki-a",
            FinalizedImageKind::RecoveryUkiA,
            efi.recovery_uki_a.as_path(),
            "aos-recovery-a.efi",
            None,
        ),
        (
            "recovery-uki-b",
            FinalizedImageKind::RecoveryUkiB,
            efi.recovery_uki_b.as_path(),
            "aos-recovery-b.efi",
            None,
        ),
        (
            "recovery-bundle",
            FinalizedImageKind::RecoveryBundle,
            sealed.recovery_bundle.as_path(),
            "aos-recovery.tar.zst",
            None,
        ),
        (
            "metadata",
            FinalizedImageKind::Metadata,
            sealed.metadata.as_path(),
            "image-info.json",
            None,
        ),
    ] {
        let relative = BundlePath::parse(format!("artifacts/{name}"))?;
        let destination = final_root.join(relative.as_str());
        tokio::fs::rename(source, &destination)
            .await
            .with_context(|| format!("installing finalized artifact {}", destination.display()))?;
        let digest_path = destination.clone();
        let (size_bytes, sha256) =
            tokio::task::spawn_blocking(move || digest_regular_file(&digest_path))
                .await
                .context("joining finalized artifact digest task")??;
        artifacts.push(FinalizedImageArtifactV1 {
            id: id.to_owned(),
            kind,
            publication: kind.publication(),
            path: relative,
            size_bytes,
            sha256,
            reconstructed_logical_disk: reconstruction,
        });
    }
    artifacts.sort_by(|left, right| left.id.cmp(&right.id));
    Ok(artifacts)
}

async fn write_finalized_manifest(
    final_root: PathBuf,
    assembly: &UnsignedImageAssemblyV1,
    artifacts: Vec<FinalizedImageArtifactV1>,
    signing_operations: Vec<aos_release_format::signing::SignatureResponse>,
) -> Result<FinalizedImageOutputV1> {
    let image_set = FinalizedImageSetV1 {
        schema_version: FINALIZED_IMAGE_SET_V1.to_owned(),
        assembly_digest: Sha256Digest::of_canonical(&assembly.schema_version, assembly)?,
        platform: assembly.platform,
        system_variant: assembly.system_variant.clone(),
        artifacts,
        signing_operations,
    };
    image_set.validate(assembly)?;
    write_new_synced(
        &final_root.join("unsigned-image-assembly.json"),
        &canonical::to_vec(assembly)?,
    )
    .await?;
    let manifest = final_root.join("finalized-image-set.json");
    write_new_synced(&manifest, &canonical::to_vec(&image_set)?).await?;
    tokio::fs::File::open(&final_root).await?.sync_all().await?;

    Ok(FinalizedImageOutputV1 {
        root: final_root,
        manifest,
        image_set,
    })
}

async fn create_stage(work: &Path, name: &str) -> Result<PathBuf> {
    let stage = work.join(name);
    tokio::fs::create_dir(&stage).await?;
    Ok(stage)
}

fn pin_tool(
    assembly: &UnsignedImageAssemblyV1,
    id: &str,
    work: &Path,
    resolver: &mut impl FnMut(&str) -> Result<String>,
) -> Result<PinnedTool> {
    PinnedTool::from_verified(
        verified_tool(assembly, id, resolver)?,
        work.to_path_buf(),
        TOOL_TIMEOUT,
    )
}

async fn write_new_synced(path: &Path, bytes: &[u8]) -> Result<()> {
    use tokio::io::AsyncWriteExt as _;

    let mut file = tokio::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .await?;
    file.write_all(bytes).await?;
    file.sync_all().await?;
    Ok(())
}

fn mebibytes(value: u64) -> Result<u64> {
    value
        .checked_mul(1024 * 1024)
        .context("byte budget overflow")
}
