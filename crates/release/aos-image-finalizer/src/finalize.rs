//! Effectful sequencing for externally signed image construction.

use std::collections::VecDeque;
use std::fs;
use std::future::Future;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::Poll;
use std::time::Duration;

use anyhow::{Context as _, Result, bail};
use aos_release_format::signing::{
    SignatureAlgorithm, SignatureResponse, SignerRole, SigningContext, SigningOperation,
    verify_response_binding,
};

use crate::assembly::{AssemblyFileKind, ImageCommandLinesV1, UnsignedImageAssemblyV1};
use crate::filesystem::{
    extract_erofs, extract_initrd, make_tree_owner_writable, prepare_runtime_kernel_modules,
    rebuild_erofs, rebuild_initrd, remove_staging_tree,
};
use crate::input::{
    VerifiedInput, VerifiedTool, digest_native_document_beneath, digest_regular_file, verified_tool,
};
use crate::io_util::path_text;
use crate::module_signature::verify_signed_module;
use crate::nar::verify_stage_admitted_store_roots;
use crate::request::{ImageRequestAuthorizer, ImageSigningIntent, verify_intent};
use crate::signer::ImageSigner;
use crate::tools::PinnedTool;
use crate::verity::{VerityOutputV1, bind_root_hash, build_verity};

const TOOL_TIMEOUT: Duration = Duration::from_secs(60 * 60);
const MODULE_SIGNATURE_OVERHEAD_BYTES: u64 = 4 * 1024 * 1024;
/// Maximum concurrent external module signing and verification pipelines per image.
const MAX_CONCURRENT_MODULE_SIGNS: usize = 16;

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

struct PrepareTools {
    fsck_erofs: PinnedTool,
    mkfs_erofs: PinnedTool,
    hardlink_tree: PinnedTool,
    zstd: PinnedTool,
    cpio_spec: VerifiedTool,
    openssl: PinnedTool,
    veritysetup: PinnedTool,
}

struct PrepareStages {
    input: PathBuf,
    trees: PathBuf,
    module_scratch: PathBuf,
    initrd_scratch: PathBuf,
    output: PathBuf,
}

struct ExtractedTrees {
    root: PathBuf,
    initrd: PathBuf,
    recovery_a: PathBuf,
    recovery_b: PathBuf,
}

struct RebuiltArtifacts {
    root_filesystem: PathBuf,
    initrd: PathBuf,
    recovery_initrd_a: PathBuf,
    recovery_initrd_b: PathBuf,
    verity: VerityOutputV1,
    command_lines: ImageCommandLinesV1,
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

    let tools = load_prepare_tools(assembly, work, &mut resolve_owner_nar_hash)?;
    let stages = create_prepare_stages(work).await?;
    let (root_input, initrd_input, recovery_a_input, recovery_b_input, module_certificate) =
        capture_stage_inputs(assembly_root, assembly, &stages.input).await?;

    let initrd_budget = mebibytes(assembly.budgets.initrd_mib)?;
    let outcome: Result<PreparedFilesystemsV1> = async {
        let trees = extract_stage_trees(
            &tools,
            &stages,
            &root_input,
            &initrd_input,
            &recovery_a_input,
            &recovery_b_input,
            initrd_budget,
        )
        .await?;

        verify_v3_attachments(assembly_root, assembly, &stages.input, &trees).await?;

        let signing_operations = sign_all_tree_modules(
            assembly,
            &module_certificate,
            &tools.openssl,
            &stages.module_scratch,
            &trees,
            signer,
            authorizer,
        )
        .await?;

        verify_v3_admitted_store_roots(assembly, &stages.input, &trees).await?;

        let rebuilt =
            rebuild_prepared_artifacts(&tools, assembly, &stages, &trees, initrd_budget).await?;
        let capabilities =
            capture_image_capabilities(assembly_root, assembly, &stages.input, &trees).await?;

        Ok(PreparedFilesystemsV1 {
            capabilities,
            root_filesystem: rebuilt.root_filesystem,
            initrd: rebuilt.initrd,
            recovery_initrd_a: rebuilt.recovery_initrd_a,
            recovery_initrd_b: rebuilt.recovery_initrd_b,
            verity: rebuilt.verity,
            command_lines: rebuilt.command_lines,
            signing_operations,
        })
    }
    .await;

    let trees_dir = stages.trees.clone();
    match outcome {
        Ok(prepared) => {
            // Rebuilt EROFS/initrd images and capabilities are sealed under
            // `stages.output`; remove the unpacked `0555` staging trees so the
            // work directory remains cleanly removable and does not retain
            // gigabytes of duplicate read-only Nix store paths.
            tokio::task::spawn_blocking(move || remove_staging_tree(&trees_dir))
                .await
                .context("joining staging-tree cleanup worker")??;
            Ok(prepared)
        }
        Err(error) => {
            // Normalize permissions on retained failed staging trees so
            // subsequent retirement or `rm -rf` cleanup never fails with EACCES.
            let _ = tokio::task::spawn_blocking(move || make_tree_owner_writable(&trees_dir)).await;
            Err(error)
        }
    }
}

fn load_prepare_tools(
    assembly: &UnsignedImageAssemblyV1,
    work: &Path,
    resolve_owner_nar_hash: &mut impl FnMut(&str) -> Result<String>,
) -> Result<PrepareTools> {
    let fsck_erofs_spec = verified_tool(assembly, "fsck_erofs", &mut *resolve_owner_nar_hash)?;
    let mkfs_erofs_spec = verified_tool(assembly, "mkfs_erofs", &mut *resolve_owner_nar_hash)?;
    let hardlink_tree_spec =
        verified_tool(assembly, "hardlink_tree", &mut *resolve_owner_nar_hash)?;
    let zstd_spec = verified_tool(assembly, "zstd", &mut *resolve_owner_nar_hash)?;
    let cpio_spec = verified_tool(assembly, "cpio", &mut *resolve_owner_nar_hash)?;
    let openssl_spec = verified_tool(assembly, "openssl", &mut *resolve_owner_nar_hash)?;
    let veritysetup_spec = verified_tool(assembly, "veritysetup", &mut *resolve_owner_nar_hash)?;

    Ok(PrepareTools {
        fsck_erofs: PinnedTool::from_verified(fsck_erofs_spec, work.to_path_buf(), TOOL_TIMEOUT)?,
        mkfs_erofs: PinnedTool::from_verified(mkfs_erofs_spec, work.to_path_buf(), TOOL_TIMEOUT)?,
        hardlink_tree: PinnedTool::from_verified(
            hardlink_tree_spec,
            work.to_path_buf(),
            TOOL_TIMEOUT,
        )?,
        zstd: PinnedTool::from_verified(zstd_spec, work.to_path_buf(), TOOL_TIMEOUT)?,
        cpio_spec,
        openssl: PinnedTool::from_verified(openssl_spec, work.to_path_buf(), TOOL_TIMEOUT)?,
        veritysetup: PinnedTool::from_verified(veritysetup_spec, work.to_path_buf(), TOOL_TIMEOUT)?,
    })
}

async fn create_prepare_stages(work: &Path) -> Result<PrepareStages> {
    let stages = PrepareStages {
        input: work.join("captured-inputs"),
        trees: work.join("trees"),
        module_scratch: work.join("module-signing"),
        initrd_scratch: work.join("initrd-scratch"),
        output: work.join("prepared"),
    };
    for directory in [
        &stages.input,
        &stages.trees,
        &stages.module_scratch,
        &stages.initrd_scratch,
        &stages.output,
    ] {
        tokio::fs::create_dir(directory)
            .await
            .with_context(|| format!("creating finalizer stage {}", directory.display()))?;
    }
    Ok(stages)
}

async fn extract_stage_trees(
    tools: &PrepareTools,
    stages: &PrepareStages,
    root_input: &Path,
    initrd_input: &Path,
    recovery_a_input: &Path,
    recovery_b_input: &Path,
    initrd_budget: u64,
) -> Result<ExtractedTrees> {
    let trees = ExtractedTrees {
        root: stages.trees.join("root"),
        initrd: stages.trees.join("initrd"),
        recovery_a: stages.trees.join("recovery-a"),
        recovery_b: stages.trees.join("recovery-b"),
    };
    let normal_scratch = stages.initrd_scratch.join("normal");
    let recovery_a_scratch = stages.initrd_scratch.join("recovery-a");
    let recovery_b_scratch = stages.initrd_scratch.join("recovery-b");
    tokio::try_join!(
        extract_erofs(&tools.fsck_erofs, root_input, &trees.root),
        extract_initrd(
            &tools.zstd,
            &tools.cpio_spec,
            initrd_input,
            &trees.initrd,
            initrd_budget,
            &normal_scratch,
        ),
        extract_initrd(
            &tools.zstd,
            &tools.cpio_spec,
            recovery_a_input,
            &trees.recovery_a,
            initrd_budget,
            &recovery_a_scratch,
        ),
        extract_initrd(
            &tools.zstd,
            &tools.cpio_spec,
            recovery_b_input,
            &trees.recovery_b,
            initrd_budget,
            &recovery_b_scratch,
        ),
    )?;
    Ok(trees)
}

async fn verify_v3_attachments(
    assembly_root: &Path,
    assembly: &UnsignedImageAssemblyV1,
    input: &Path,
    trees: &ExtractedTrees,
) -> Result<()> {
    if assembly.schema_version != crate::assembly::UNSIGNED_IMAGE_ASSEMBLY_V3 {
        return Ok(());
    }
    let assembly_root_owned = assembly_root.to_path_buf();
    let assembly_owned = assembly.clone();
    let input_owned = input.to_path_buf();
    let initrd_tree_owned = trees.initrd.clone();
    let root_tree_owned = trees.root.clone();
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
    .context("joining native deployment attachment verification worker")?
}

async fn sign_all_tree_modules(
    assembly: &UnsignedImageAssemblyV1,
    module_certificate: &Path,
    openssl: &PinnedTool,
    module_scratch: &Path,
    trees: &ExtractedTrees,
    signer: &dyn ImageSigner,
    authorizer: &dyn ImageRequestAuthorizer,
) -> Result<Vec<SignatureResponse>> {
    let release = validated_kernel_release(&assembly.kernel_release)?;
    let root_module_dir = PathBuf::from("usr/lib/modules").join(release);
    let initrd_module_dir = PathBuf::from("lib/modules").join(release);
    let cert_for_digest = module_certificate.to_path_buf();
    let (certificate_digest, root_modules, initrd_modules, recovery_a_modules, recovery_b_modules) =
        tokio::try_join!(
            async {
                tokio::task::spawn_blocking(move || digest_regular_file(&cert_for_digest))
                    .await
                    .context("joining module certificate digest worker")?
                    .map(|(_, digest)| digest)
            },
            enumerate_stage_modules(
                &trees.root,
                root_module_dir,
                PathBuf::from("usr/lib/aos/nix/store"),
            ),
            enumerate_stage_modules(
                &trees.initrd,
                initrd_module_dir.clone(),
                PathBuf::from("nix/store"),
            ),
            enumerate_stage_modules(
                &trees.recovery_a,
                initrd_module_dir.clone(),
                PathBuf::from("nix/store"),
            ),
            enumerate_stage_modules(
                &trees.recovery_b,
                initrd_module_dir,
                PathBuf::from("nix/store"),
            ),
        )?;

    let module_signing = ModuleSigningContext {
        assembly,
        certificate: module_certificate,
        certificate_digest,
        openssl,
        scratch: module_scratch,
        signer,
        authorizer,
    };

    // Flatten all four trees into one bounded concurrent pool while keeping
    // exact deterministic response order (root, initrd, recovery-a, recovery-b).
    let mut tasks = Vec::with_capacity(
        root_modules.len()
            + initrd_modules.len()
            + recovery_a_modules.len()
            + recovery_b_modules.len(),
    );
    for (scope, tree, modules) in [
        ("root", trees.root.as_path(), root_modules),
        ("initrd", trees.initrd.as_path(), initrd_modules),
        ("recovery-a", trees.recovery_a.as_path(), recovery_a_modules),
        ("recovery-b", trees.recovery_b.as_path(), recovery_b_modules),
    ] {
        // Modules within one extracted tree can share a read-only 0555 parent
        // directory; serialize only the fast chmod+rename+restore step per tree.
        let replace_lock = Arc::new(Mutex::new(()));
        for (index, module) in modules.into_iter().enumerate() {
            tasks.push(sign_one_module(
                &module_signing,
                scope,
                index,
                tree,
                module,
                Arc::clone(&replace_lock),
            ));
        }
    }

    run_bounded_in_order(tasks, MAX_CONCURRENT_MODULE_SIGNS).await
}

fn validated_kernel_release(release: &str) -> Result<&str> {
    if release.is_empty()
        || release == "."
        || release == ".."
        || release.contains('/')
        || release.contains('\0')
    {
        bail!("invalid kernel release in unsigned image assembly: {release:?}");
    }
    Ok(release)
}

async fn enumerate_stage_modules(
    tree: &Path,
    module_directory: PathBuf,
    backing_store: PathBuf,
) -> Result<Vec<PathBuf>> {
    let owned = tree.to_path_buf();
    tokio::task::spawn_blocking(move || {
        prepare_runtime_kernel_modules(&owned, &module_directory, &backing_store)
    })
    .await
    .context("joining kernel module enumeration worker")?
}

async fn verify_v3_admitted_store_roots(
    assembly: &UnsignedImageAssemblyV1,
    captured_inputs: &Path,
    trees: &ExtractedTrees,
) -> Result<()> {
    if assembly.schema_version != crate::assembly::UNSIGNED_IMAGE_ASSEMBLY_V3 {
        return Ok(());
    }
    let initrd_inputs = captured_inputs.join("initrd-deployment");
    let host_inputs = captured_inputs.join("host-deployment");
    let initrd_tree = trees.initrd.clone();
    let root_tree = trees.root.clone();

    let (initrd_verified, host_verified) = tokio::try_join!(
        tokio::task::spawn_blocking(move || {
            verify_captured_stage_store(
                "initrd",
                &initrd_inputs,
                &initrd_tree,
                Path::new("nix/store"),
            )
        }),
        tokio::task::spawn_blocking(move || {
            verify_captured_stage_store(
                "host",
                &host_inputs,
                &root_tree,
                Path::new("usr/lib/aos/nix/store"),
            )
        }),
    )?;
    initrd_verified?;
    host_verified?;
    Ok(())
}

fn verify_captured_stage_store(
    stage: &str,
    captured_stage_dir: &Path,
    tree: &Path,
    store_relative: &Path,
) -> Result<usize> {
    let admission_bytes = fs::read(captured_stage_dir.join("admission.json"))
        .with_context(|| format!("reading captured {stage} admission.json"))?;
    let digest_text = fs::read_to_string(captured_stage_dir.join("admission-sha256"))
        .with_context(|| format!("reading captured {stage} admission-sha256"))?;
    let admission_digest = aos_core::Sha256Digest::parse(digest_text.trim())
        .with_context(|| format!("parsing captured {stage} admission-sha256"))?;
    verify_stage_admitted_store_roots(
        stage,
        &admission_bytes,
        admission_digest,
        tree,
        store_relative,
    )
}

async fn rebuild_prepared_artifacts(
    tools: &PrepareTools,
    assembly: &UnsignedImageAssemblyV1,
    stages: &PrepareStages,
    trees: &ExtractedTrees,
    initrd_budget: u64,
) -> Result<RebuiltArtifacts> {
    let root_budget = mebibytes(assembly.budgets.root_mib)?;
    let root_filesystem = stages.output.join("root.img");
    let initrd = stages.output.join("initrd.img");
    let recovery_initrd_a = stages.output.join("recovery-a.img");
    let recovery_initrd_b = stages.output.join("recovery-b.img");

    let root_branch = async {
        rebuild_erofs(
            &tools.mkfs_erofs,
            &tools.fsck_erofs,
            &tools.hardlink_tree,
            &trees.root,
            &root_filesystem,
            &assembly.layout,
            root_budget,
        )
        .await?;
        let verity = build_verity(
            &tools.veritysetup,
            &root_filesystem,
            &stages.output,
            &assembly.layout,
        )
        .await?;
        let command_lines = ImageCommandLinesV1 {
            slot_a: bind_root_hash(&assembly.command_lines.slot_a, &verity.root_hash)?,
            slot_b: bind_root_hash(&assembly.command_lines.slot_b, &verity.root_hash)?,
            recovery: assembly.command_lines.recovery.clone(),
        };
        Ok::<_, anyhow::Error>((verity, command_lines))
    };

    let ((verity, command_lines), (), (), ()) = tokio::try_join!(
        root_branch,
        rebuild_one_initrd(
            tools,
            &stages.initrd_scratch,
            "normal",
            &trees.initrd,
            &initrd,
            initrd_budget,
        ),
        rebuild_one_initrd(
            tools,
            &stages.initrd_scratch,
            "recovery-a",
            &trees.recovery_a,
            &recovery_initrd_a,
            initrd_budget,
        ),
        rebuild_one_initrd(
            tools,
            &stages.initrd_scratch,
            "recovery-b",
            &trees.recovery_b,
            &recovery_initrd_b,
            initrd_budget,
        ),
    )?;

    Ok(RebuiltArtifacts {
        root_filesystem,
        initrd,
        recovery_initrd_a,
        recovery_initrd_b,
        verity,
        command_lines,
    })
}

async fn rebuild_one_initrd(
    tools: &PrepareTools,
    initrd_scratch: &Path,
    name: &str,
    tree: &Path,
    destination: &Path,
    initrd_budget: u64,
) -> Result<()> {
    let scratch = initrd_scratch.join(format!("rebuild-{name}"));
    tokio::fs::create_dir(&scratch).await?;
    rebuild_initrd(
        &tools.cpio_spec,
        &tools.zstd,
        tree,
        destination,
        initrd_budget,
        &scratch,
    )
    .await
}

async fn capture_image_capabilities(
    assembly_root: &Path,
    assembly: &UnsignedImageAssemblyV1,
    input: &Path,
    trees: &ExtractedTrees,
) -> Result<Option<aos_release_format::qualification::capabilities::ImageCapabilities>> {
    if assembly.schema_version != crate::assembly::UNSIGNED_IMAGE_ASSEMBLY_V3 {
        return Ok(None);
    }
    let assembly_root_owned = assembly_root.to_path_buf();
    let assembly_owned = assembly.clone();
    let config = input.join("kernel.config");
    let root_tree = trees.root.clone();
    let initrd_tree = trees.initrd.clone();
    let recovery_a_tree = trees.recovery_a.clone();
    let recovery_b_tree = trees.recovery_b.clone();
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
    .context("joining image capability capture worker")?
    .map(Some)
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

async fn sign_one_module(
    ctx: &ModuleSigningContext<'_>,
    scope: &str,
    index: usize,
    tree: &Path,
    module: PathBuf,
    replace_lock: Arc<Mutex<()>>,
) -> Result<SignatureResponse> {
    let ModuleSigningContext {
        assembly,
        certificate,
        certificate_digest,
        openssl,
        scratch,
        signer,
        authorizer,
    } = *ctx;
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
        let _guard = replace_lock
            .lock()
            .map_err(|_| anyhow::anyhow!("module replacement mutex poisoned"))?;
        replace_signed_module(&signed, &module)
    })
    .await
    .context("joining signed module installation worker")??;
    Ok(response)
}

/// Polls `tasks` concurrently with at most `max_concurrency` in flight,
/// returning outputs in exact input order and failing closed with the
/// lowest-index error after draining active in-flight tasks.
async fn run_bounded_in_order<'a, T, Fut>(tasks: Vec<Fut>, max_concurrency: usize) -> Result<Vec<T>>
where
    Fut: Future<Output = Result<T>> + 'a,
{
    let total = tasks.len();
    if total == 0 {
        return Ok(Vec::new());
    }
    if max_concurrency <= 1 || total == 1 {
        let mut results = Vec::with_capacity(total);
        for task in tasks {
            results.push(task.await?);
        }
        return Ok(results);
    }

    let limit = max_concurrency.min(total);
    let mut pending: VecDeque<(usize, Fut)> = tasks.into_iter().enumerate().collect();
    let mut active: Vec<(usize, Pin<Box<Fut>>)> = Vec::with_capacity(limit);
    let mut results: Vec<Option<T>> = (0..total).map(|_| None).collect();
    let mut first_error: Option<(usize, anyhow::Error)> = None;

    std::future::poll_fn(|cx| {
        loop {
            while first_error.is_none() && active.len() < limit {
                let Some((index, future)) = pending.pop_front() else {
                    break;
                };
                active.push((index, Box::pin(future)));
            }

            let mut completed_any = false;
            let mut i = 0;
            while i < active.len() {
                match active[i].1.as_mut().poll(cx) {
                    Poll::Ready(Ok(value)) => {
                        let (index, _) = active.swap_remove(i);
                        results[index] = Some(value);
                        completed_any = true;
                    }
                    Poll::Ready(Err(error)) => {
                        let (index, _) = active.swap_remove(i);
                        if first_error
                            .as_ref()
                            .is_none_or(|(existing, _)| index < *existing)
                        {
                            first_error = Some((index, error));
                        }
                        pending.clear();
                        completed_any = true;
                    }
                    Poll::Pending => {
                        i += 1;
                    }
                }
            }

            if active.is_empty() && (pending.is_empty() || first_error.is_some()) {
                return Poll::Ready(());
            }
            if !(completed_any && first_error.is_none() && !pending.is_empty()) {
                return Poll::Pending;
            }
        }
    })
    .await;

    if let Some((_, error)) = first_error {
        return Err(error);
    }
    results
        .into_iter()
        .map(|slot| slot.context("missing bounded concurrent task result"))
        .collect()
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

    #[tokio::test]
    async fn bounded_runner_bounds_concurrency_and_preserves_deterministic_order() -> Result<()> {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let in_flight = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let limit = 4;

        let tasks = (0..16_usize)
            .map(|idx| {
                let in_flight = Arc::clone(&in_flight);
                let peak = Arc::clone(&peak);
                async move {
                    let current = in_flight.fetch_add(1, Ordering::SeqCst) + 1;
                    peak.fetch_max(current, Ordering::SeqCst);
                    // Invert completion delays so tasks finish out of submission order.
                    tokio::time::sleep(Duration::from_millis(((16 - idx) % 5) as u64 + 1)).await;
                    in_flight.fetch_sub(1, Ordering::SeqCst);
                    Ok::<usize, anyhow::Error>(idx * 10)
                }
            })
            .collect();

        let outputs = run_bounded_in_order(tasks, limit).await?;
        assert_eq!(
            outputs,
            (0..16_usize).map(|idx| idx * 10).collect::<Vec<_>>()
        );
        assert!(peak.load(Ordering::SeqCst) > 1);
        assert!(peak.load(Ordering::SeqCst) <= limit);
        Ok(())
    }

    #[tokio::test]
    async fn bounded_runner_fails_closed_with_earliest_error_and_drains_active() -> Result<()> {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let completed = Arc::new(AtomicUsize::new(0));
        let tasks = (0..8_usize)
            .map(|idx| {
                let completed = Arc::clone(&completed);
                async move {
                    if idx == 1 {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                        bail!("error-at-1");
                    }
                    if idx == 2 {
                        bail!("error-at-2");
                    }
                    tokio::time::sleep(Duration::from_millis(15)).await;
                    completed.fetch_add(1, Ordering::SeqCst);
                    Ok::<usize, anyhow::Error>(idx)
                }
            })
            .collect();

        let error = run_bounded_in_order(tasks, 4)
            .await
            .expect_err("failed task must fail closed");
        assert!(
            error.to_string().contains("error-at-1"),
            "expected earliest-index error, got: {error:#}"
        );
        // Active tasks 0 and 3 that started with the first batch must drain cleanly,
        // while queued tasks 4..8 must not start after failure.
        assert_eq!(completed.load(Ordering::SeqCst), 2);
        Ok(())
    }
}
