//! Signed recovery-slot manifest construction and initrd injection.

use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context as _, Result, bail};
use aos_release_format::canonical;
use aos_release_format::digest::Sha256Digest;
use aos_release_format::signing::{
    SignatureAlgorithm, SignatureResponse, SignerRole, SigningContext, SigningOperation,
    verify_response_binding,
};
use serde::Serialize;

use crate::assembly::UnsignedImageAssemblyV1;
use crate::filesystem::{
    extract_initrd, make_tree_owner_writable, rebuild_initrd, remove_staging_tree,
};
use crate::input::{digest_regular_file, verified_tool};
use crate::io_util::{path_text, write_new_async};
use crate::request::{ImageRequestAuthorizer, ImageSigningIntent, verify_intent};
use crate::signer::ImageSigner;
use crate::tools::PinnedTool;

const TOOL_TIMEOUT: Duration = Duration::from_secs(60 * 60);
const MAX_SIGNATURE_BYTES: usize = 64 * 1024;

/// Signed manifest and recovery initrds that contain its exact bytes.
#[derive(Debug)]
pub struct FinalizedRecoveryV1 {
    /// Canonical recovery-slot manifest.
    pub manifest: PathBuf,
    /// Raw X.509-key signature over the manifest.
    pub signature: PathBuf,
    /// Rebuilt slot-A recovery initrd containing manifest and signature.
    pub initrd_a: PathBuf,
    /// Rebuilt slot-B recovery initrd containing manifest and signature.
    pub initrd_b: PathBuf,
    /// Audited detached-signature provider response.
    pub signing_operation: SignatureResponse,
}

#[derive(Serialize)]
#[serde(deny_unknown_fields)]
struct RecoveryManifest<'a> {
    schema: &'static str,
    release: &'a str,
    #[serde(rename = "recoveryAbi")]
    recovery_abi: u64,
    slots: RecoverySlots,
}

#[derive(Serialize)]
#[serde(deny_unknown_fields)]
struct RecoverySlots {
    #[serde(rename = "A")]
    a: RecoverySlot,
    #[serde(rename = "B")]
    b: RecoverySlot,
}

#[derive(Serialize)]
#[serde(deny_unknown_fields)]
struct RecoverySlot {
    #[serde(rename = "rootData")]
    root_data: &'static str,
    #[serde(rename = "rootHashDevice")]
    root_hash_device: &'static str,
    #[serde(rename = "rootHash")]
    root_hash: String,
    #[serde(rename = "ukiSha256")]
    uki_sha256: String,
}

/// Inputs required to sign a recovery-slot manifest and inject it into both recovery initrds.
pub struct RecoveryFinalizeSpec<'a> {
    /// Unsigned image assembly contract being finalized.
    pub assembly: &'a UnsignedImageAssemblyV1,
    /// Signed normal slot-A UKI whose digest is bound into the manifest.
    pub normal_uki_a: &'a Path,
    /// Signed normal slot-B UKI whose digest is bound into the manifest.
    pub normal_uki_b: &'a Path,
    /// Hex-encoded dm-verity root hash for the finalized root filesystem.
    pub root_hash: &'a str,
    /// Prepared slot-A recovery initrd archive before manifest injection.
    pub recovery_initrd_a: &'a Path,
    /// Prepared slot-B recovery initrd archive before manifest injection.
    pub recovery_initrd_b: &'a Path,
    /// Secure Boot db certificate matching the detached-signing key.
    pub secure_boot_certificate: &'a Path,
    /// Scratch/output working directory for recovery staging.
    pub work: &'a Path,
    /// External signing provider for the detached manifest signature.
    pub signer: &'a dyn ImageSigner,
    /// Policy authorizer gating signing requests.
    pub authorizer: &'a dyn ImageRequestAuthorizer,
}

/// Signs the exact normal-slot identities and injects them into both recoveries.
///
/// # Errors
///
/// Returns an error for tool drift, unauthorized signing, invalid detached
/// signature, recovery archive reconstruction failure, or an initrd budget
/// violation.
pub async fn finalize_recovery(
    spec: &RecoveryFinalizeSpec<'_>,
    mut resolve_owner_nar_hash: impl FnMut(&str) -> Result<String>,
) -> Result<FinalizedRecoveryV1> {
    let RecoveryFinalizeSpec {
        assembly,
        normal_uki_a,
        normal_uki_b,
        root_hash,
        recovery_initrd_a,
        recovery_initrd_b,
        secure_boot_certificate,
        work,
        signer,
        authorizer,
    } = *spec;
    aos_release_format::digest::Sha256Digest::parse(&format!("sha256:{root_hash}"))?;
    let zstd_spec = verified_tool(assembly, "zstd", &mut resolve_owner_nar_hash)?;
    let cpio_spec = verified_tool(assembly, "cpio", &mut resolve_owner_nar_hash)?;
    let openssl = PinnedTool::from_verified(
        verified_tool(assembly, "openssl", &mut resolve_owner_nar_hash)?,
        work.to_path_buf(),
        TOOL_TIMEOUT,
    )?;
    let zstd = PinnedTool::from_verified(zstd_spec, work.to_path_buf(), TOOL_TIMEOUT)?;
    let output = work.join("recovery-output");
    let scratch = work.join("recovery-scratch");
    tokio::fs::create_dir(&output).await?;
    tokio::fs::create_dir(&scratch).await?;

    let manifest_path = output.join("slot-manifest.json");
    let uki_a_sha256 = digest_regular_file_async(normal_uki_a).await?.1.hex();
    let uki_b_sha256 = digest_regular_file_async(normal_uki_b).await?.1.hex();
    let manifest = RecoveryManifest {
        schema: "aos.recovery-slot-manifest/v1",
        release: &assembly.version,
        recovery_abi: assembly.recovery_abi,
        slots: RecoverySlots {
            a: RecoverySlot {
                root_data: "/dev/disk/by-partlabel/root-a",
                root_hash_device: "/dev/disk/by-partlabel/root-a-hash",
                root_hash: root_hash.to_owned(),
                uki_sha256: uki_a_sha256,
            },
            b: RecoverySlot {
                root_data: "/dev/disk/by-partlabel/root-b",
                root_hash_device: "/dev/disk/by-partlabel/root-b-hash",
                root_hash: root_hash.to_owned(),
                uki_sha256: uki_b_sha256,
            },
        },
    };
    let manifest_bytes = canonical::to_vec(&manifest)?;
    write_new_async(&manifest_path, manifest_bytes.clone()).await?;
    let (_, payload_digest) = digest_regular_file_async(&manifest_path).await?;
    let intent = ImageSigningIntent {
        assembly_policy_id: &assembly.signer_roles.secure_boot,
        role: SignerRole::SecureBootDb,
        algorithm: SignatureAlgorithm::PublicKeySha256,
        operation: SigningOperation::SignPayload,
        context: SigningContext::Payload {
            artifact_kind: "recovery-slot-manifest".to_owned(),
        },
        payload_digest,
    };
    let request = authorizer.authorize(&intent)?;
    verify_intent(&request, &intent)?;
    let response = signer.sign_detached(&request, &manifest_path).await?;
    verify_response_binding(&request, &response)?;
    let (_, certificate_digest) = digest_regular_file_async(secure_boot_certificate).await?;
    if response.output_digest.is_some()
        || response.verification_material_digest != certificate_digest
    {
        bail!("recovery signer response differs from the db certificate");
    }
    let signature = aos_core::encoding::decode_base64_canonical(&response.signature_base64)
        .context("decoding recovery manifest signature")?;
    if signature.is_empty() || signature.len() > MAX_SIGNATURE_BYTES {
        bail!("recovery manifest signature is empty or oversized");
    }
    let signature_path = output.join("slot-manifest.json.sig");
    write_new_async(&signature_path, signature.clone()).await?;
    verify_manifest_signature(
        &manifest_path,
        &signature_path,
        secure_boot_certificate,
        &scratch,
        &openssl,
    )
    .await?;

    let maximum_initrd_bytes = assembly
        .budgets
        .initrd_mib
        .checked_mul(1024 * 1024)
        .context("recovery initrd budget overflow")?;
    let initrd_a = output.join("recovery-a.img");
    let initrd_b = output.join("recovery-b.img");
    for (name, source, destination) in [
        ("a", recovery_initrd_a, &initrd_a),
        ("b", recovery_initrd_b, &initrd_b),
    ] {
        let operation = scratch.join(name);
        tokio::fs::create_dir(&operation).await?;
        let tree = operation.join("tree");
        let extract_scratch = operation.join("extract");
        let slot_result: Result<()> = async {
            extract_initrd(
                &zstd,
                &cpio_spec,
                source,
                &tree,
                maximum_initrd_bytes,
                &extract_scratch,
            )
            .await?;
            let manifest_directory = tree.join("lib/aos/recovery");
            if !tokio::fs::metadata(&manifest_directory)
                .await
                .is_ok_and(|metadata| metadata.is_dir())
            {
                bail!("recovery initrd lacks its fixed manifest directory");
            }
            if tokio::fs::symlink_metadata(manifest_directory.join("slot-manifest.json"))
                .await
                .is_ok()
                || tokio::fs::symlink_metadata(manifest_directory.join("slot-manifest.json.sig"))
                    .await
                    .is_ok()
            {
                bail!("unsigned recovery initrd unexpectedly contains release-time manifest data");
            }
            write_new_async(
                &manifest_directory.join("slot-manifest.json"),
                manifest_bytes.clone(),
            )
            .await?;
            write_new_async(
                &manifest_directory.join("slot-manifest.json.sig"),
                signature.clone(),
            )
            .await?;
            let rebuild_scratch = operation.join("rebuild");
            tokio::fs::create_dir(&rebuild_scratch).await?;
            rebuild_initrd(
                &cpio_spec,
                &zstd,
                &tree,
                destination,
                maximum_initrd_bytes,
                &rebuild_scratch,
            )
            .await
        }
        .await;
        let tree_for_cleanup = tree.clone();
        match slot_result {
            Ok(()) => {
                tokio::task::spawn_blocking(move || remove_staging_tree(&tree_for_cleanup))
                    .await
                    .context("joining recovery staging-tree cleanup worker")??;
            }
            Err(error) => {
                let _ = tokio::task::spawn_blocking(move || {
                    make_tree_owner_writable(&tree_for_cleanup)
                })
                .await;
                return Err(error);
            }
        }
    }
    Ok(FinalizedRecoveryV1 {
        manifest: manifest_path,
        signature: signature_path,
        initrd_a,
        initrd_b,
        signing_operation: response,
    })
}

pub(crate) async fn verify_manifest_signature(
    manifest: &Path,
    signature: &Path,
    certificate: &Path,
    scratch: &Path,
    openssl: &PinnedTool,
) -> Result<()> {
    let public_key = scratch.join("secure-boot-db-public.pem");
    let _ = openssl
        .run_to_new_file(
            ["x509", "-pubkey", "-noout", "-in", path_text(certificate)?],
            None,
            &public_key,
            1024 * 1024,
        )
        .await?;
    let _ = openssl
        .run(
            [
                "dgst",
                "-sha256",
                "-verify",
                path_text(&public_key)?,
                "-signature",
                path_text(signature)?,
                path_text(manifest)?,
            ],
            1024,
        )
        .await?;
    Ok(())
}

async fn digest_regular_file_async(path: &Path) -> Result<(u64, Sha256Digest)> {
    let owned = path.to_path_buf();
    tokio::task::spawn_blocking(move || digest_regular_file(&owned))
        .await
        .context("joining file digest task")?
}
