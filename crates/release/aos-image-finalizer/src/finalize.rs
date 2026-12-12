//! Effectful sequencing for externally signed image construction.

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context as _, Result, bail};
use aos_release_format::signing::{
    SignatureAlgorithm, SignatureResponse, SignerRole, SigningContext, SigningOperation,
    verify_response_binding,
};

use crate::assembly::{AssemblyFileKind, ImageCommandLinesV1, UnsignedImageAssemblyV1};
use crate::filesystem::{
    extract_erofs, extract_initrd, kernel_modules, rebuild_erofs, rebuild_initrd,
};
use crate::input::{
    VerifiedInput, digest_native_document_beneath, digest_regular_file, verified_tool,
};
use crate::module_signature::verify_signed_module;
use crate::request::{ImageRequestAuthorizer, ImageSigningIntent, verify_intent};
use crate::signer::ImageSigner;
use crate::tools::PinnedTool;
use crate::verity::{VerityOutputV1, bind_root_hash, build_verity};

const TOOL_TIMEOUT: Duration = Duration::from_secs(60 * 60);
const MODULE_SIGNATURE_OVERHEAD_BYTES: u64 = 4 * 1024 * 1024;

/// Reconstructed module-bearing inputs ready for verity and UKI construction.
#[derive(Debug)]
pub struct PreparedFilesystemsV1 {
    /// Build-derived inventory of the final signed filesystem contents.
    pub capabilities: Option<aos_release_format::qualification::capabilities::ImageCapabilities>,
    /// Deterministically rebuilt signed EROFS root.
    pub root_filesystem: PathBuf,
    /// Deterministically rebuilt normal initrd.
    pub initrd: PathBuf,
    /// Deterministically rebuilt slot-A recovery initrd.
    pub recovery_initrd_a: PathBuf,
    /// Deterministically rebuilt slot-B recovery initrd.
    pub recovery_initrd_b: PathBuf,
    /// Deterministic verified dm-verity tree and root hash.
    pub verity: VerityOutputV1,
    /// Normal command lines rebound to the rebuilt root hash.
    pub command_lines: ImageCommandLinesV1,
    /// Audited provider responses for every signed module instance.
    pub signing_operations: Vec<SignatureResponse>,
}

/// Signs every module instance and deterministically rebuilds root and initrds.
///
/// `resolve_owner_nar_hash` must independently query the current NAR hash for
/// each exact executable owner. `work` must be a new private directory owned by
/// the caller; this function refuses any of its stage paths that already exist.
///
/// # Errors
///
/// Returns an error for assembly drift, tool-owner drift, unsafe filesystem
/// content, unauthorized signer requests, invalid provider responses, failed
/// cryptographic verification, nondeterministic reconstruction, or a budget
/// violation.
pub async fn prepare_filesystems(
    assembly_root: &Path,
    assembly: &UnsignedImageAssemblyV1,
    work: &Path,
    signer: &dyn ImageSigner,
    authorizer: &dyn ImageRequestAuthorizer,
    mut resolve_owner_nar_hash: impl FnMut(&str) -> Result<String>,
) -> Result<PreparedFilesystemsV1> {
    assembly.validate()?;
    if !work.is_absolute()
        || !tokio::fs::metadata(work)
            .await
            .is_ok_and(|metadata| metadata.is_dir())
    {
        bail!("finalizer work path must be an existing absolute directory");
    }
    let fsck_erofs_spec = verified_tool(assembly, "fsck_erofs", &mut resolve_owner_nar_hash)?;
    let mkfs_erofs_spec = verified_tool(assembly, "mkfs_erofs", &mut resolve_owner_nar_hash)?;
    let hardlink_tree_spec = verified_tool(assembly, "hardlink_tree", &mut resolve_owner_nar_hash)?;
    let zstd_spec = verified_tool(assembly, "zstd", &mut resolve_owner_nar_hash)?;
    let cpio_spec = verified_tool(assembly, "cpio", &mut resolve_owner_nar_hash)?;
    let openssl_spec = verified_tool(assembly, "openssl", &mut resolve_owner_nar_hash)?;
    let veritysetup_spec = verified_tool(assembly, "veritysetup", &mut resolve_owner_nar_hash)?;

    let fsck_erofs = PinnedTool::from_verified(fsck_erofs_spec, work.to_path_buf(), TOOL_TIMEOUT)?;
    let mkfs_erofs = PinnedTool::from_verified(mkfs_erofs_spec, work.to_path_buf(), TOOL_TIMEOUT)?;
    let hardlink_tree =
        PinnedTool::from_verified(hardlink_tree_spec, work.to_path_buf(), TOOL_TIMEOUT)?;
    let zstd = PinnedTool::from_verified(zstd_spec, work.to_path_buf(), TOOL_TIMEOUT)?;
    let openssl = PinnedTool::from_verified(openssl_spec, work.to_path_buf(), TOOL_TIMEOUT)?;
    let veritysetup =
        PinnedTool::from_verified(veritysetup_spec, work.to_path_buf(), TOOL_TIMEOUT)?;

    let input = work.join("captured-inputs");
    let trees = work.join("trees");
    let module_scratch = work.join("module-signing");
    let initrd_scratch = work.join("initrd-scratch");
    let output = work.join("prepared");
    for directory in [&input, &trees, &module_scratch, &initrd_scratch, &output] {
        tokio::fs::create_dir(directory)
            .await
            .with_context(|| format!("creating finalizer stage {}", directory.display()))?;
    }

    let (root_input, initrd_input, recovery_a_input, recovery_b_input, module_certificate) =
        capture_stage_inputs(assembly_root, assembly, &input).await?;

    let root_tree = trees.join("root");
    let initrd_tree = trees.join("initrd");
    let recovery_a_tree = trees.join("recovery-a");
    let recovery_b_tree = trees.join("recovery-b");
    extract_erofs(&fsck_erofs, &root_input, &root_tree).await?;
    let initrd_budget = mebibytes(assembly.budgets.initrd_mib)?;
    extract_initrd(
        &zstd,
        &cpio_spec,
        &initrd_input,
        &initrd_tree,
        initrd_budget,
        &initrd_scratch.join("normal"),
    )
    .await?;
    extract_initrd(
        &zstd,
        &cpio_spec,
        &recovery_a_input,
        &recovery_a_tree,
        initrd_budget,
        &initrd_scratch.join("recovery-a"),
    )
    .await?;
    extract_initrd(
        &zstd,
        &cpio_spec,
        &recovery_b_input,
        &recovery_b_tree,
        initrd_budget,
        &initrd_scratch.join("recovery-b"),
    )
    .await?;

    if assembly.schema_version == crate::assembly::UNSIGNED_IMAGE_ASSEMBLY_V3 {
        let assembly_root_owned = assembly_root.to_path_buf();
        let assembly_owned = assembly.clone();
        let input_owned = input.clone();
        let initrd_tree_owned = initrd_tree.clone();
        let root_tree_owned = root_tree.clone();
        tokio::task::spawn_blocking(move || {
            verify_native_deployment_attachments(
                &assembly_root_owned,
                &assembly_owned,
                &input_owned,
                &initrd_tree_owned,
                &root_tree_owned,
            )
        })
        .await
        .context("joining native deployment attachment verification worker")??;
    }

    let cert_for_digest = module_certificate.clone();
    let certificate_digest =
        tokio::task::spawn_blocking(move || digest_regular_file(&cert_for_digest))
            .await
            .context("joining module certificate digest worker")??
            .1;
    let module_signing = ModuleSigningContext {
        assembly,
        certificate: &module_certificate,
        certificate_digest,
        openssl: &openssl,
        scratch: &module_scratch,
        signer,
        authorizer,
    };
    let mut signing_operations = Vec::new();
    for (scope, tree) in [
        ("root", &root_tree),
        ("initrd", &initrd_tree),
        ("recovery-a", &recovery_a_tree),
        ("recovery-b", &recovery_b_tree),
    ] {
        signing_operations.extend(sign_tree_modules(&module_signing, scope, tree).await?);
    }

    let root_filesystem = output.join("root.img");
    rebuild_erofs(
        &mkfs_erofs,
        &fsck_erofs,
        &hardlink_tree,
        &root_tree,
        &root_filesystem,
        &assembly.layout,
        mebibytes(assembly.budgets.root_mib)?,
    )
    .await?;
    let verity = build_verity(&veritysetup, &root_filesystem, &output, &assembly.layout).await?;
    let command_lines = ImageCommandLinesV1 {
        slot_a: bind_root_hash(&assembly.command_lines.slot_a, &verity.root_hash)?,
        slot_b: bind_root_hash(&assembly.command_lines.slot_b, &verity.root_hash)?,
        recovery: assembly.command_lines.recovery.clone(),
    };
    let initrd = output.join("initrd.img");
    let recovery_initrd_a = output.join("recovery-a.img");
    let recovery_initrd_b = output.join("recovery-b.img");
    for (name, tree, destination) in [
        ("normal", &initrd_tree, &initrd),
        ("recovery-a", &recovery_a_tree, &recovery_initrd_a),
        ("recovery-b", &recovery_b_tree, &recovery_initrd_b),
    ] {
        let scratch = initrd_scratch.join(format!("rebuild-{name}"));
        tokio::fs::create_dir(&scratch).await?;
        rebuild_initrd(
            &cpio_spec,
            &zstd,
            tree,
            destination,
            initrd_budget,
            &scratch,
        )
        .await?;
    }

    let capabilities = if assembly.schema_version == crate::assembly::UNSIGNED_IMAGE_ASSEMBLY_V3 {
        let assembly_root_owned = assembly_root.to_path_buf();
        let assembly_owned = assembly.clone();
        let config = input.join("kernel.config");
        tokio::task::spawn_blocking(move || -> Result<_> {
            capture_copy(
                &assembly_root_owned,
                &assembly_owned,
                AssemblyFileKind::KernelConfig,
                &config,
            )?;
            crate::capabilities::capture(
                &assembly_owned.kernel_release,
                &config,
                &root_tree,
                &initrd_tree,
                &recovery_a_tree,
                &recovery_b_tree,
            )
        })
        .await
        .context("joining image capability capture worker")??
        .into()
    } else {
        None
    };
    Ok(PreparedFilesystemsV1 {
        capabilities,
        root_filesystem,
        initrd,
        recovery_initrd_a,
        recovery_initrd_b,
        verity,
        command_lines,
        signing_operations,
    })
}

async fn capture_stage_inputs(
    assembly_root: &Path,
    assembly: &UnsignedImageAssemblyV1,
    input: &Path,
) -> Result<(PathBuf, PathBuf, PathBuf, PathBuf, PathBuf)> {
    let assembly_root = assembly_root.to_path_buf();
    let assembly = assembly.clone();
    let input = input.to_path_buf();
    tokio::task::spawn_blocking(move || -> Result<_> {
        let root_input = capture_copy(
            &assembly_root,
            &assembly,
            AssemblyFileKind::RootFilesystem,
            &input.join("root.img"),
        )?;
        let initrd_input = capture_copy(
            &assembly_root,
            &assembly,
            AssemblyFileKind::Initrd,
            &input.join("initrd.img"),
        )?;
        let recovery_a_input = capture_copy(
            &assembly_root,
            &assembly,
            AssemblyFileKind::RecoveryInitrdA,
            &input.join("recovery-a.img"),
        )?;
        let recovery_b_input = capture_copy(
            &assembly_root,
            &assembly,
            AssemblyFileKind::RecoveryInitrdB,
            &input.join("recovery-b.img"),
        )?;
        let module_certificate = capture_copy(
            &assembly_root,
            &assembly,
            AssemblyFileKind::ModuleCertificate,
            &input.join("module-signing.crt"),
        )?;
        Ok((
            root_input,
            initrd_input,
            recovery_a_input,
            recovery_b_input,
            module_certificate,
        ))
    })
    .await
    .context("joining assembly input capture worker")?
}

/// Shared signing tools, certificate identity, and external signer for kernel modules.
struct ModuleSigningContext<'a> {
    assembly: &'a UnsignedImageAssemblyV1,
    certificate: &'a Path,
    certificate_digest: aos_release_format::digest::Sha256Digest,
    openssl: &'a PinnedTool,
    scratch: &'a Path,
    signer: &'a dyn ImageSigner,
    authorizer: &'a dyn ImageRequestAuthorizer,
}

async fn sign_tree_modules(
    ctx: &ModuleSigningContext<'_>,
    scope: &str,
    tree: &Path,
) -> Result<Vec<SignatureResponse>> {
    let ModuleSigningContext {
        assembly,
        certificate,
        certificate_digest,
        openssl,
        scratch,
        signer,
        authorizer,
    } = *ctx;
    let tree_for_walk = tree.to_path_buf();
    let modules = tokio::task::spawn_blocking(move || kernel_modules(&tree_for_walk))
        .await
        .context("joining kernel module enumeration worker")??;
    let mut responses = Vec::with_capacity(modules.len());
    for (index, module) in modules.into_iter().enumerate() {
        let relative = module.strip_prefix(tree)?;
        let module_id = format!("{scope}/{}", path_text(relative)?);
        let operation = scratch.join(format!("{scope}-{index:08}"));
        tokio::fs::create_dir(&operation).await?;
        let unsigned = operation.join("unsigned.ko");
        tokio::fs::copy(&module, &unsigned).await?;
        let unsigned_for_digest = unsigned.clone();
        let (unsigned_size, payload_digest) =
            tokio::task::spawn_blocking(move || digest_regular_file(&unsigned_for_digest))
                .await
                .context("joining unsigned module digest worker")??;
        let intent = ImageSigningIntent {
            assembly_policy_id: &assembly.signer_roles.module,
            role: SignerRole::KernelModule,
            algorithm: SignatureAlgorithm::KernelModule,
            operation: SigningOperation::SignKernelModule,
            context: SigningContext::KernelModule {
                platform: assembly.platform,
                system_variant: assembly.system_variant.clone(),
                kernel_release: assembly.kernel_release.clone(),
                module_id,
            },
            payload_digest,
        };
        let request = authorizer.authorize(&intent)?;
        verify_intent(&request, &intent)?;
        let signed = operation.join("signed.ko");
        let maximum = unsigned_size
            .checked_add(MODULE_SIGNATURE_OVERHEAD_BYTES)
            .context("signed module budget overflow")?;
        let response = signer
            .transform(&request, &unsigned, &signed, maximum)
            .await?;
        verify_response_binding(&request, &response)?;
        let signed_for_digest = signed.clone();
        let (_, signed_digest) =
            tokio::task::spawn_blocking(move || digest_regular_file(&signed_for_digest))
                .await
                .context("joining signed module digest worker")??;
        if response.output_digest != Some(signed_digest)
            || response.verification_material_digest != certificate_digest
        {
            bail!("module signer response differs from signed bytes or certificate");
        }
        verify_signed_module(&unsigned, &signed, certificate, openssl, &operation).await?;

        tokio::task::spawn_blocking(move || -> Result<()> {
            let mode = fs::symlink_metadata(&module)?.permissions().mode();
            fs::set_permissions(&signed, fs::Permissions::from_mode(mode))?;
            replace_signed_module(&signed, &module)
        })
        .await
        .context("joining signed module installation worker")??;
        responses.push(response);
    }
    Ok(responses)
}

fn replace_signed_module(signed: &Path, module: &Path) -> Result<()> {
    let parent = module
        .parent()
        .context("kernel module has no parent directory")?;
    let original_permissions = fs::metadata(parent)?.permissions();
    if original_permissions.mode() & 0o200 != 0 {
        fs::rename(signed, module)?;
        return Ok(());
    }

    // Extracted image directories can be read-only. Change only the parent
    // while replacing the module, then restore its exact recorded mode.
    fs::set_permissions(
        parent,
        fs::Permissions::from_mode(original_permissions.mode() | 0o200),
    )?;
    let replacement = fs::rename(signed, module);
    let restoration = fs::set_permissions(parent, original_permissions);
    replacement.with_context(|| format!("replacing signed module {}", module.display()))?;
    restoration.with_context(|| format!("restoring module directory {}", parent.display()))?;
    Ok(())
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

/// Captures native stage deployments and binds initrd documents to the archive.
///
/// Both archives must contain the exact captured native inputs. Store aliases
/// resolve only inside the extracted image, with every target component opened
/// without following links. `captured_inputs` must exist and must not already
/// contain either native stage directory.
/// `initrd_tree` and `root_tree` must be the caller's private extracted images;
/// identical embedded documents may share inodes within those filesystems.
///
/// # Errors
///
/// Returns an error when an assembly sidecar changed, the embedded initrd
/// contract is absent or has an unexpected alias, a parent escapes its extracted
/// tree, or its exact bytes differ.
pub fn verify_native_deployment_attachments(
    assembly_root: &Path,
    assembly: &UnsignedImageAssemblyV1,
    captured_inputs: &Path,
    initrd_tree: &Path,
    root_tree: &Path,
) -> Result<()> {
    for stage in ["initrd", "host"] {
        let destination = captured_inputs.join(format!("{stage}-deployment"));
        std::fs::create_dir(&destination)?;
        for (kind, filename) in crate::assembly::native_deployment_files(stage) {
            let captured =
                capture_copy(assembly_root, assembly, kind, &destination.join(filename))?;
            let (tree, relative, store) = if stage == "initrd" {
                (
                    initrd_tree,
                    Path::new("lib/aos/initrd/deployment").join(filename),
                    Path::new("nix/store"),
                )
            } else {
                (
                    root_tree,
                    Path::new("usr/lib/aos/host/deployment").join(filename),
                    Path::new("usr/lib/aos/nix/store"),
                )
            };
            if digest_regular_file(&captured)?
                != digest_native_document_beneath(tree, &relative, store)?
            {
                bail!(
                    "captured native {stage} document {filename} differs from embedded deployment"
                );
            }
        }
    }
    Ok(())
}

fn mebibytes(value: u64) -> Result<u64> {
    value
        .checked_mul(1024 * 1024)
        .context("image byte budget overflow")
}

fn path_text(path: &Path) -> Result<&str> {
    path.to_str()
        .ok_or_else(|| anyhow::anyhow!("finalizer path is not UTF-8"))
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::symlink;

    use super::*;

    fn require_embedded_contract_matches(
        captured: &Path,
        tree: &Path,
        embedded: &Path,
        label: &str,
    ) -> Result<()> {
        let captured_identity = digest_regular_file(captured)?;
        let embedded_identity = crate::input::digest_regular_file_beneath(tree, embedded)?;
        if captured_identity != embedded_identity {
            bail!("captured {label} differs from the contract embedded in its filesystem");
        }
        Ok(())
    }

    #[test]
    fn rejects_a_sidecar_that_differs_from_the_embedded_contract() -> Result<()> {
        let temporary = tempfile::tempdir()?;
        let sidecar = temporary.path().join("sidecar.json");
        let tree = temporary.path().join("tree");
        let embedded = tree.join("lib/aos/initrd/deployment/transaction.json");
        fs::create_dir_all(
            embedded
                .parent()
                .context("fixture contract has no parent")?,
        )?;
        symlink(".", tree.join("usr"))?;
        fs::write(&sidecar, b"{\"stage\":\"initrd\"}")?;
        fs::write(&embedded, b"{\"stage\":\"initrd\"}")?;
        require_embedded_contract_matches(
            &sidecar,
            &tree,
            Path::new("lib/aos/initrd/deployment/transaction.json"),
            "test",
        )?;
        assert_eq!(
            fs::read(tree.join("usr/lib/aos/initrd/deployment/transaction.json"))?,
            fs::read(&sidecar)?,
        );

        fs::write(&sidecar, b"{\"stage\":\"host\"}")?;
        let error = require_embedded_contract_matches(
            &sidecar,
            &tree,
            Path::new("lib/aos/initrd/deployment/transaction.json"),
            "test",
        )
        .expect_err("a changed sidecar must not bind an unchanged filesystem");
        assert!(
            error
                .to_string()
                .contains("differs from the contract embedded")
        );
        Ok(())
    }

    #[test]
    fn replaces_module_in_read_only_image_directory() -> Result<()> {
        let work = tempfile::tempdir()?;
        let module_directory = work.path().join("modules");
        fs::create_dir(&module_directory)?;
        let module = module_directory.join("driver.ko");
        let signed = work.path().join("signed.ko");
        fs::write(&module, b"unsigned")?;
        fs::write(&signed, b"signed")?;
        fs::set_permissions(&module_directory, fs::Permissions::from_mode(0o555))?;

        replace_signed_module(&signed, &module)?;

        assert_eq!(fs::read(&module)?, b"signed");
        assert!(!signed.exists());
        assert_eq!(
            fs::metadata(&module_directory)?.permissions().mode() & 0o7777,
            0o555
        );
        Ok(())
    }

    #[test]
    fn restores_directory_mode_when_replacement_fails() -> Result<()> {
        let work = tempfile::tempdir()?;
        let module_directory = work.path().join("modules");
        fs::create_dir(&module_directory)?;
        fs::set_permissions(&module_directory, fs::Permissions::from_mode(0o555))?;

        let missing_signed = work.path().join("missing-signed.ko");
        let module = module_directory.join("driver.ko");
        assert!(replace_signed_module(&missing_signed, &module).is_err());
        assert_eq!(
            fs::metadata(&module_directory)?.permissions().mode() & 0o7777,
            0o555
        );
        Ok(())
    }
}
