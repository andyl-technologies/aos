//! Final image metadata and signed recovery-bundle sealing.

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, bail};
use aos_release_format::canonical;
use aos_release_format::digest::Sha256Digest;
use aos_release_format::platform::Platform;
use aos_release_format::signing::{
    SignatureAlgorithm, SignatureResponse, SignerRole, SigningContext, SigningOperation,
    verify_response_binding,
};

use serde::Serialize;

use crate::assembly::{AssemblyFileKind, UnsignedImageAssemblyV1};
use crate::disk::LogicalDiskV1;
use crate::finalize::PreparedFilesystemsV1;
use crate::formats::DiskFormatsV1;
use crate::input::{VerifiedInput, digest_regular_file};
use crate::metadata::{
    ArtifactFact, DiskMetadata, EfiMetadata, ImageMetadata, RootMetadata, artifact_fact,
    uki_metadata,
};
use crate::request::{ImageRequestAuthorizer, ImageSigningIntent, verify_intent};
use crate::signer::ImageSigner;
use crate::tools::PinnedTool;
use crate::uki::SignedEfiArtifactsV1;

const MAX_BUNDLE_SIGNATURE_BYTES: usize = 64 * 1024;
const MAX_TOOL_STDOUT_BYTES: u64 = 1024 * 1024;

/// Final metadata and downloadable signed recovery archive.
#[derive(Debug)]
pub struct SealedImageArtifactsV1 {
    /// Canonical final image metadata.
    pub metadata: PathBuf,
    /// Zstandard-compressed deterministic recovery tar archive.
    pub recovery_bundle: PathBuf,
    /// Canonical signed component manifest inside the archive.
    pub recovery_bundle_manifest: PathBuf,
    /// Raw signature over the component manifest.
    pub recovery_bundle_signature: PathBuf,
    /// Audited provider response for the bundle manifest.
    pub signing_operation: SignatureResponse,
}

#[derive(Serialize)]
#[serde(deny_unknown_fields)]
struct RecoveryBundleManifest<'a> {
    schema: &'static str,
    release: &'a str,
    platform: Platform,
    recovery_abi: u64,
    components: Vec<ArtifactFact>,
}

/// Inputs required to write canonical image metadata and seal the signed recovery bundle.
pub struct SealImageRequest<'a> {
    /// Captured assembly root directory holding verified public inputs.
    pub assembly_root: &'a Path,
    /// Unsigned image assembly contract being finalized.
    pub assembly: &'a UnsignedImageAssemblyV1,
    /// Prepared root filesystem, verity tree, and initrd artifacts.
    pub prepared: &'a PreparedFilesystemsV1,
    /// Signed EFI artifacts (normal/recovery UKIs, bootloader, measurements).
    pub efi: &'a SignedEfiArtifactsV1,
    /// Assembled logical disk image and partition layout.
    pub disk: &'a LogicalDiskV1,
    /// Derived download formats (raw.zst, qcow2, vmdk, vhd).
    pub formats: &'a DiskFormatsV1,
    /// Scratch/output working directory for bundle staging.
    pub work: &'a Path,
    /// Secure Boot db certificate matching the detached-signing key.
    pub secure_boot_certificate: &'a Path,
    /// Pinned GNU tar executable.
    pub tar: &'a PinnedTool,
    /// Pinned zstd compressor executable.
    pub zstd: &'a PinnedTool,
    /// Pinned OpenSSL executable used for independent signature verification.
    pub openssl: &'a PinnedTool,
    /// External signing provider for the recovery-bundle manifest.
    pub signer: &'a dyn ImageSigner,
    /// Policy authorizer gating signing requests.
    pub authorizer: &'a dyn ImageRequestAuthorizer,
}

/// Writes canonical image metadata and seals a complete recovery archive.
///
/// # Errors
///
/// Returns an error for file identity drift, unsafe bundle paths, unauthorized
/// signing, invalid db-key signature, archive failure, or a download-budget
/// violation.
pub async fn seal_image_artifacts(
    request: &SealImageRequest<'_>,
) -> Result<SealedImageArtifactsV1> {
    let output = request.work.join("sealed-output");
    let bundle_tree = request.work.join("recovery-bundle-tree");
    let scratch = request.work.join("bundle-scratch");
    tokio::fs::create_dir(&output).await?;
    tokio::fs::create_dir(&bundle_tree).await?;
    tokio::fs::create_dir(&scratch).await?;

    let metadata = write_image_metadata_file(request, &output).await?;
    let components = stage_recovery_bundle_components(request, &metadata, &bundle_tree).await?;

    let bundle_manifest = output.join("recovery-bundle.json");
    let bundle_value = RecoveryBundleManifest {
        schema: "aos.recovery-bundle/v1",
        release: &request.assembly.version,
        platform: request.assembly.platform,
        recovery_abi: request.assembly.recovery_abi,
        components,
    };
    let manifest_bytes = canonical::to_vec(&bundle_value)?;
    write_atomic_async(bundle_manifest.clone(), manifest_bytes).await?;

    let (bundle_signature, response) =
        sign_and_verify_bundle_manifest(request, &bundle_manifest, &output, &scratch).await?;

    copy_signed_manifest_into_tree(&bundle_manifest, &bundle_signature, &bundle_tree).await?;
    let recovery_bundle = archive_recovery_bundle(request, &bundle_tree, &scratch, &output).await?;

    Ok(SealedImageArtifactsV1 {
        metadata,
        recovery_bundle,
        recovery_bundle_manifest: bundle_manifest,
        recovery_bundle_signature: bundle_signature,
        signing_operation: response,
    })
}

async fn write_image_metadata_file(
    request: &SealImageRequest<'_>,
    output: &Path,
) -> Result<PathBuf> {
    let metadata = output.join("image-info.json");
    let inputs = OwnedMetadataInputs::from_request(request);
    let metadata_bytes = tokio::task::spawn_blocking(move || inputs.render_canonical())
        .await
        .context("joining image metadata hashing worker")??;
    write_atomic_async(metadata.clone(), metadata_bytes).await?;
    Ok(metadata)
}

async fn stage_recovery_bundle_components(
    request: &SealImageRequest<'_>,
    metadata: &Path,
    bundle_tree: &Path,
) -> Result<Vec<ArtifactFact>> {
    let entries = vec![
        (
            "root-image",
            request.prepared.root_filesystem.clone(),
            "root.img",
        ),
        (
            "root-verity",
            request.prepared.verity.hash_tree.clone(),
            "root.verity",
        ),
        (
            "root-hash",
            request.prepared.verity.root_hash_file.clone(),
            "root.roothash",
        ),
        ("normal-uki-a", request.efi.uki_a.clone(), "uki-a.efi"),
        ("normal-uki-b", request.efi.uki_b.clone(), "uki-b.efi"),
        (
            "recovery-uki-a",
            request.efi.recovery_uki_a.clone(),
            "recovery-a.efi",
        ),
        (
            "recovery-uki-b",
            request.efi.recovery_uki_b.clone(),
            "recovery-b.efi",
        ),
        (
            "measurement-a",
            request.efi.measurement_a.measurement.clone(),
            "uki-a.efi.measurement",
        ),
        (
            "measurement-a-signature",
            request.efi.measurement_a.signature.clone(),
            "uki-a.efi.measurement.sig",
        ),
        (
            "measurement-b",
            request.efi.measurement_b.measurement.clone(),
            "uki-b.efi.measurement",
        ),
        (
            "measurement-b-signature",
            request.efi.measurement_b.signature.clone(),
            "uki-b.efi.measurement.sig",
        ),
        (
            "recovery-slot-manifest",
            request.efi.recovery_manifest.clone(),
            "slot-manifest.json",
        ),
        (
            "recovery-slot-manifest-signature",
            request.efi.recovery_manifest_signature.clone(),
            "slot-manifest.json.sig",
        ),
        ("image-metadata", metadata.to_path_buf(), "image-info.json"),
    ];
    let assembly_root = request.assembly_root.to_path_buf();
    let assembly = request.assembly.clone();
    let secure_boot_certificate = request.secure_boot_certificate.to_path_buf();
    let bundle_tree = bundle_tree.to_path_buf();

    tokio::task::spawn_blocking(move || -> Result<Vec<ArtifactFact>> {
        let mut components = Vec::with_capacity(entries.len() + 2);
        for (id, source, relative) in entries {
            let destination = bundle_tree.join(relative);
            copy_new(&source, &destination)?;
            components.push(artifact_fact(id, relative, &destination)?);
        }

        let enrollment = bundle_tree.join("firmware-enrollment.tar");
        VerifiedInput::open(
            &assembly_root,
            &assembly,
            AssemblyFileKind::FirmwareEnrollment,
        )?
        .copy_new(&enrollment)?;
        components.push(artifact_fact(
            "firmware-enrollment",
            "firmware-enrollment.tar",
            &enrollment,
        )?);

        let certificate_dest = bundle_tree.join("secure-boot-db.crt");
        copy_new(&secure_boot_certificate, &certificate_dest)?;
        components.push(artifact_fact(
            "secure-boot-certificate",
            "secure-boot-db.crt",
            &certificate_dest,
        )?);
        components.sort_by(|left, right| left.id.cmp(&right.id));
        Ok(components)
    })
    .await
    .context("joining recovery bundle staging worker")?
}

async fn sign_and_verify_bundle_manifest(
    request: &SealImageRequest<'_>,
    bundle_manifest: &Path,
    output: &Path,
    scratch: &Path,
) -> Result<(PathBuf, SignatureResponse)> {
    let manifest_for_digest = bundle_manifest.to_path_buf();
    let cert_for_digest = request.secure_boot_certificate.to_path_buf();
    let (payload_digest, certificate_digest) = tokio::task::spawn_blocking(move || -> Result<_> {
        let (_, payload_digest) = digest_regular_file(&manifest_for_digest)?;
        let (_, certificate_digest) = digest_regular_file(&cert_for_digest)?;
        Ok((payload_digest, certificate_digest))
    })
    .await
    .context("joining recovery bundle digest worker")??;

    let intent = ImageSigningIntent {
        assembly_policy_id: &request.assembly.signer_roles.secure_boot,
        role: SignerRole::SecureBootDb,
        algorithm: SignatureAlgorithm::PublicKeySha256,
        operation: SigningOperation::SignPayload,
        context: SigningContext::Payload {
            artifact_kind: "recovery-bundle".to_owned(),
        },
        payload_digest,
    };
    let signing_request = request.authorizer.authorize(&intent)?;
    verify_intent(&signing_request, &intent)?;
    let response = request
        .signer
        .sign_detached(&signing_request, bundle_manifest)
        .await?;
    verify_response_binding(&signing_request, &response)?;
    if response.output_digest.is_some()
        || response.verification_material_digest != certificate_digest
    {
        bail!("recovery bundle signer response differs from the db certificate");
    }

    let signature_bytes = aos_core::encoding::decode_base64_canonical(&response.signature_base64)
        .context("decoding recovery bundle signature")?;
    if signature_bytes.is_empty() || signature_bytes.len() > MAX_BUNDLE_SIGNATURE_BYTES {
        bail!("recovery bundle signature is empty or oversized");
    }

    let bundle_signature = output.join("recovery-bundle.json.sig");
    write_atomic_async(bundle_signature.clone(), signature_bytes).await?;
    crate::recovery::verify_manifest_signature(
        bundle_manifest,
        &bundle_signature,
        request.secure_boot_certificate,
        scratch,
        request.openssl,
    )
    .await?;

    Ok((bundle_signature, response))
}

async fn copy_signed_manifest_into_tree(
    bundle_manifest: &Path,
    bundle_signature: &Path,
    bundle_tree: &Path,
) -> Result<()> {
    let manifest_src = bundle_manifest.to_path_buf();
    let sig_src = bundle_signature.to_path_buf();
    let manifest_dst = bundle_tree.join("recovery-bundle.json");
    let sig_dst = bundle_tree.join("recovery-bundle.json.sig");
    tokio::task::spawn_blocking(move || -> Result<()> {
        copy_new(&manifest_src, &manifest_dst)?;
        copy_new(&sig_src, &sig_dst)
    })
    .await
    .context("joining recovery manifest copy worker")?
}

async fn archive_recovery_bundle(
    request: &SealImageRequest<'_>,
    bundle_tree: &Path,
    scratch: &Path,
    output: &Path,
) -> Result<PathBuf> {
    let archive = scratch.join("recovery-bundle.tar");
    let _ = request
        .tar
        .run(
            [
                "--sort=name",
                "--mtime=@0",
                "--owner=0",
                "--group=0",
                "--numeric-owner",
                "-cf",
                path_text(&archive)?,
                "-C",
                path_text(bundle_tree)?,
                ".",
            ],
            MAX_TOOL_STDOUT_BYTES,
        )
        .await?;

    let recovery_bundle = output.join("aos-recovery.tar.zst");
    let maximum = request
        .assembly
        .budgets
        .recovery_bundle_limit_mib()
        .checked_mul(1024 * 1024)
        .context("recovery bundle byte budget overflow")?;
    let _ = request
        .zstd
        .run_to_new_file(
            [
                "--ultra",
                "-22",
                "-T1",
                "-q",
                "-c",
                "--",
                path_text(&archive)?,
            ],
            None,
            &recovery_bundle,
            maximum,
        )
        .await?;
    Ok(recovery_bundle)
}

struct OwnedMetadataInputs {
    assembly: UnsignedImageAssemblyV1,
    capabilities: Option<aos_release_format::qualification::capabilities::ImageCapabilities>,
    root_filesystem: PathBuf,
    verity_hash_tree: PathBuf,
    verity_root_hash: String,
    uki_a: PathBuf,
    uki_b: PathBuf,
    pcr_a: aos_release_format::digest::Sha256Digest,
    pcr_b: aos_release_format::digest::Sha256Digest,
    measurement_a: PathBuf,
    measurement_a_sig: PathBuf,
    measurement_b: PathBuf,
    measurement_b_sig: PathBuf,
    recovery_uki_a: PathBuf,
    recovery_uki_b: PathBuf,
    bootloader: PathBuf,
    disk_path: PathBuf,
    disk_layout: crate::disk::FinalDiskLayoutV1,
    raw_zstd: PathBuf,
    qcow2: PathBuf,
    vmdk: PathBuf,
    vhd: PathBuf,
    secure_boot_certificate: PathBuf,
}

impl OwnedMetadataInputs {
    fn from_request(request: &SealImageRequest<'_>) -> Self {
        Self {
            assembly: request.assembly.clone(),
            capabilities: request.prepared.capabilities.clone(),
            root_filesystem: request.prepared.root_filesystem.clone(),
            verity_hash_tree: request.prepared.verity.hash_tree.clone(),
            verity_root_hash: request.prepared.verity.root_hash.clone(),
            uki_a: request.efi.uki_a.clone(),
            uki_b: request.efi.uki_b.clone(),
            pcr_a: request.efi.pcr_a.expected_ready_pcr11,
            pcr_b: request.efi.pcr_b.expected_ready_pcr11,
            measurement_a: request.efi.measurement_a.measurement.clone(),
            measurement_a_sig: request.efi.measurement_a.signature.clone(),
            measurement_b: request.efi.measurement_b.measurement.clone(),
            measurement_b_sig: request.efi.measurement_b.signature.clone(),
            recovery_uki_a: request.efi.recovery_uki_a.clone(),
            recovery_uki_b: request.efi.recovery_uki_b.clone(),
            bootloader: request.efi.bootloader.clone(),
            disk_path: request.disk.path.clone(),
            disk_layout: request.disk.layout.clone(),
            raw_zstd: request.formats.raw_zstd.clone(),
            qcow2: request.formats.qcow2.clone(),
            vmdk: request.formats.vmdk.clone(),
            vhd: request.formats.vhd.clone(),
            secure_boot_certificate: request.secure_boot_certificate.to_path_buf(),
        }
    }

    fn render_canonical(&self) -> Result<Vec<u8>> {
        let value = ImageMetadata {
            schema_version: if self.capabilities.is_some() {
                "aos.image.metadata/v2"
            } else {
                "aos.image.metadata/v1"
            },
            capabilities: self.capabilities.clone(),
            assembly_digest: Some(Sha256Digest::of_canonical(
                &self.assembly.schema_version,
                &self.assembly,
            )?),
            release_id: Some(&self.assembly.release_id),
            version: &self.assembly.version,
            platform: self.assembly.platform,
            system_variant: &self.assembly.system_variant,
            sbat_generation: Some(self.assembly.sbat_generation),
            secure_boot_certificate_sha256: Some(
                digest_regular_file(&self.secure_boot_certificate)?.1,
            ),
            root: RootMetadata {
                filesystem_sha256: digest_regular_file(&self.root_filesystem)?.1,
                filesystem_size_bytes: fs::metadata(&self.root_filesystem)?.len(),
                verity_sha256: Some(digest_regular_file(&self.verity_hash_tree)?.1),
                verity_size_bytes: Some(fs::metadata(&self.verity_hash_tree)?.len()),
                root_hash: Some(self.verity_root_hash.clone()),
            },
            efi: EfiMetadata {
                normal_a: uki_metadata(
                    "uki-a",
                    &self.uki_a,
                    self.pcr_a,
                    &self.measurement_a,
                    &self.measurement_a_sig,
                )?,
                normal_b: uki_metadata(
                    "uki-b",
                    &self.uki_b,
                    self.pcr_b,
                    &self.measurement_b,
                    &self.measurement_b_sig,
                )?,
                recovery_a: Some(artifact_fact(
                    "recovery-uki-a",
                    "recovery-a.efi",
                    &self.recovery_uki_a,
                )?),
                recovery_b: Some(artifact_fact(
                    "recovery-uki-b",
                    "recovery-b.efi",
                    &self.recovery_uki_b,
                )?),
                bootloader: artifact_fact("bootloader", "systemd-boot.efi", &self.bootloader)?,
            },
            disk: DiskMetadata {
                logical: artifact_fact("logical-disk", "image.logical.raw", &self.disk_path)?,
                disk_guid: &self.assembly.layout.disk_guid,
                fat_volume_id: &self.assembly.layout.fat_volume_id,
                layout: &self.disk_layout,
                inactive_slot_state: "zero-filled",
            },
            formats: vec![
                artifact_fact("raw", "aos.raw.zst", &self.raw_zstd)?,
                artifact_fact("qcow2", "aos.qcow2", &self.qcow2)?,
                artifact_fact("vmdk", "aos.vmdk", &self.vmdk)?,
                artifact_fact("vhd", "aos.vhd", &self.vhd)?,
            ],
        };
        canonical::to_vec(&value)
    }
}

async fn write_atomic_async(path: PathBuf, bytes: Vec<u8>) -> Result<()> {
    tokio::task::spawn_blocking(move || {
        aos_fs::write_atomic(&path, &bytes, aos_fs::AtomicWriteOptions::new().mode(0o644))
            .with_context(|| format!("atomically writing {}", path.display()))
    })
    .await
    .context("joining atomic bundle write worker")?
}

fn copy_new(source: &Path, destination: &Path) -> Result<()> {
    let mut input = fs::File::open(source)?;
    let mut output = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(destination)?;
    std::io::copy(&mut input, &mut output)?;
    output.sync_all()?;
    Ok(())
}

fn path_text(path: &Path) -> Result<&str> {
    path.to_str()
        .ok_or_else(|| anyhow::anyhow!("bundle finalizer path is not UTF-8"))
}
