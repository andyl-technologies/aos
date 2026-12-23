//! No-follow capture of a Nix-produced unsigned assembly.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::Read as _;
use std::os::unix::fs::MetadataExt as _;
use std::path::Path;

use anyhow::{Context as _, Result, bail};
use aos_deployment_format::admission::AdmissionCatalog;
use aos_deployment_format::input::EvaluationInput;
use aos_deployment_format::model::{Deployment, ResolvedPackages};
use aos_release_format::artifact::BundlePath;
use aos_release_format::canonical;
use aos_release_format::digest::Sha256Digest;
use aos_release_format::platform::Platform;
use serde::Deserialize;
use sha2::{Digest as _, Sha256};

use crate::assembly::{
    AssemblyFileKind, AssemblyFileV1, AssemblyToolV1, ImageBudgetsV1, ImageCommandLinesV1,
    ImageLayoutV1, ImageSignerRolesV1, UNSIGNED_IMAGE_ASSEMBLY_V3, UnsignedImageAssemblyV1,
};
use crate::initrd_contract::InitrdStageContractV1;

const RECIPE_SCHEMA_V3: &str = "aos.image.assembly-recipe/v3";
const MAX_RECIPE_BYTES: u64 = 1024 * 1024;
const MAX_DEPLOYMENT_DOCUMENT_BYTES: u64 = 32 * 1024 * 1024;

/// Static unsigned input files required in every Linux image assembly directory.
const ASSEMBLY_FILE_SPECS: &[(&str, AssemblyFileKind, &str)] = &[
    (
        "bootloader",
        AssemblyFileKind::Bootloader,
        "inputs/systemd-boot.efi",
    ),
    (
        "enrollment",
        AssemblyFileKind::FirmwareEnrollment,
        "inputs/firmware-enrollment.tar",
    ),
    ("initrd", AssemblyFileKind::Initrd, "inputs/initrd.img"),
    ("kernel", AssemblyFileKind::Kernel, "inputs/vmlinuz"),
    (
        "kernel-config",
        AssemblyFileKind::KernelConfig,
        "inputs/kernel.config",
    ),
    (
        "module-certificate",
        AssemblyFileKind::ModuleCertificate,
        "trust/module-signing.crt",
    ),
    (
        "os-release",
        AssemblyFileKind::OsRelease,
        "inputs/os-release",
    ),
    (
        "pcr-public-key",
        AssemblyFileKind::PcrPublicKey,
        "trust/pcr-public.pem",
    ),
    (
        "recovery-initrd-a",
        AssemblyFileKind::RecoveryInitrdA,
        "inputs/recovery-initrd-a.img",
    ),
    (
        "recovery-initrd-b",
        AssemblyFileKind::RecoveryInitrdB,
        "inputs/recovery-initrd-b.img",
    ),
    (
        "recovery-os-release-a",
        AssemblyFileKind::RecoveryOsReleaseA,
        "inputs/recovery-os-release-a",
    ),
    (
        "recovery-os-release-b",
        AssemblyFileKind::RecoveryOsReleaseB,
        "inputs/recovery-os-release-b",
    ),
    (
        "root-filesystem",
        AssemblyFileKind::RootFilesystem,
        "inputs/root.img",
    ),
    (
        "secure-boot-certificate",
        AssemblyFileKind::SecureBootCertificate,
        "trust/secure-boot-db.crt",
    ),
    ("uki-stub", AssemblyFileKind::UkiStub, "inputs/uki-stub.efi"),
    (
        "verity-root-hash",
        AssemblyFileKind::VerityRootHash,
        "inputs/root.roothash",
    ),
    (
        "verity-tree",
        AssemblyFileKind::VerityTree,
        "inputs/root.verity",
    ),
];

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AssemblyRecipeV1 {
    schema_version: String,
    release: String,
    platform: Platform,
    system_variant: String,
    kernel_release: String,
    recovery_abi: u64,
    sbat_generation: u64,
    sbat: crate::assembly::SbatPolicyV1,
    command_lines: CommandLines,
    signer_roles: SignerRoles,
    layout: ImageLayoutV1,
    budgets: ImageBudgetsV1,
    tools: BTreeMap<String, RecipeTool>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RecipeTool {
    executable: String,
    environment: BTreeMap<String, String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CommandLines {
    slot_a: String,
    slot_b: String,
    recovery: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SignerRoles {
    secure_boot: String,
    module: String,
    pcr: String,
}

/// Captures one immutable assembly directory into its public contract.
///
/// `resolve_owner_nar_hash` receives each exact tool executable and must return
/// the independently queried NAR hash of its owning store output.
///
/// # Errors
///
/// Returns an error for a noncanonical or oversized recipe, a link or special
/// input, a changed file during capture, an unknown/missing tool identity, or
/// any invalid resulting assembly contract.
pub fn capture_unsigned_assembly(
    root: &Path,
    release_id: &str,
    resolve_owner_nar_hash: impl FnMut(&str) -> Result<String>,
) -> Result<UnsignedImageAssemblyV1> {
    let recipe = load_assembly_recipe(root)?;
    let (files, initrd_contract) = capture_assembly_files(root, recipe.platform)?;
    let tools = resolve_assembly_tools(recipe.tools, resolve_owner_nar_hash)?;

    let assembly = UnsignedImageAssemblyV1 {
        schema_version: UNSIGNED_IMAGE_ASSEMBLY_V3.to_owned(),
        release_id: release_id.to_owned(),
        version: recipe.release,
        platform: recipe.platform,
        system_variant: recipe.system_variant,
        kernel_release: recipe.kernel_release,
        recovery_abi: recipe.recovery_abi,
        sbat_generation: recipe.sbat_generation,
        sbat: recipe.sbat,
        command_lines: ImageCommandLinesV1 {
            slot_a: recipe.command_lines.slot_a,
            slot_b: recipe.command_lines.slot_b,
            recovery: recipe.command_lines.recovery,
        },
        signer_roles: ImageSignerRolesV1 {
            secure_boot: recipe.signer_roles.secure_boot,
            module: recipe.signer_roles.module,
            pcr: recipe.signer_roles.pcr,
        },
        layout: recipe.layout,
        budgets: recipe.budgets,
        initrd_contract: Some(initrd_contract),
        files,
        tools,
    };
    assembly.validate()?;
    Ok(assembly)
}

fn load_assembly_recipe(root: &Path) -> Result<AssemblyRecipeV1> {
    let recipe_path = root.join("assembly-recipe.json");
    let recipe_bytes = capture_control_file(&recipe_path, "image assembly recipe")?;
    parse_assembly_recipe(&recipe_bytes)
}

fn parse_assembly_recipe(recipe_bytes: &[u8]) -> Result<AssemblyRecipeV1> {
    canonical::require_canonical(recipe_bytes, "image assembly recipe")?;
    let recipe: AssemblyRecipeV1 = canonical::from_slice(recipe_bytes, "image assembly recipe")?;
    if recipe.schema_version != RECIPE_SCHEMA_V3 {
        bail!("unsupported image assembly recipe schema");
    }
    if [
        recipe.command_lines.slot_a.as_str(),
        recipe.command_lines.slot_b.as_str(),
        recipe.command_lines.recovery.as_str(),
        recipe.signer_roles.secure_boot.as_str(),
        recipe.signer_roles.module.as_str(),
        recipe.signer_roles.pcr.as_str(),
    ]
    .iter()
    .any(|value| value.is_empty())
    {
        bail!("image assembly recipe has an empty command line or signer role");
    }
    Ok(recipe)
}

/// Validates canonical JSON bytes against the `aos.image.assembly-recipe/v3` contract.
///
/// This executes the same strict deserializer (`#[serde(deny_unknown_fields)]`)
/// and structural invariants enforced during [`capture_unsigned_assembly`],
/// allowing pure Nix-to-Rust schema checks to fail closed without materializing
/// full disk images.
///
/// # Errors
///
/// Returns an error if `recipe_bytes` is not canonical JSON, fails strict
/// deserialization (such as type drift or unknown fields), selects an
/// unsupported schema or non-image platform, or violates layout, SBAT, budget,
/// command-line, signer-role, or tool store-path invariants.
pub fn validate_assembly_recipe_bytes(recipe_bytes: &[u8]) -> Result<()> {
    let recipe = parse_assembly_recipe(recipe_bytes)?;
    if !recipe.platform.supports_images() {
        bail!("image assembly recipe requires a Linux platform");
    }
    aos_release_format::artifact::require_identifier(&recipe.system_variant, "system variant")?;
    aos_release_format::artifact::require_identifier(&recipe.kernel_release, "kernel release")?;
    if recipe.release.is_empty() || recipe.recovery_abi == 0 || recipe.sbat_generation == 0 {
        bail!("image assembly recipe has an invalid release version or monotonic generation");
    }

    recipe.layout.validate()?;
    recipe.sbat.validate()?;

    let required_budgets = [
        recipe.budgets.root_mib,
        recipe.budgets.initrd_mib,
        recipe.budgets.uki_mib,
        recipe.budgets.download_mib,
    ];
    if required_budgets.contains(&0)
        || recipe.budgets.converted_download_mib == Some(0)
        || recipe.budgets.recovery_bundle_mib == Some(0)
    {
        bail!("image assembly recipe budgets must be nonzero");
    }

    if recipe.tools.is_empty() {
        bail!("image assembly recipe must declare at least one tool");
    }
    for (id, tool) in &recipe.tools {
        crate::assembly::validate_tool_spec(id, &tool.executable, &tool.environment)?;
    }

    Ok(())
}

fn capture_assembly_files(
    root: &Path,
    platform: Platform,
) -> Result<(Vec<AssemblyFileV1>, InitrdStageContractV1)> {
    let mut files = ASSEMBLY_FILE_SPECS
        .iter()
        .map(|&(id, kind, relative)| {
            let path = BundlePath::parse(relative)?;
            let (size_bytes, sha256) = capture_regular_file(&root.join(relative))?;
            Ok(AssemblyFileV1 {
                id: id.to_owned(),
                kind,
                path,
                size_bytes,
                sha256,
            })
        })
        .collect::<Result<Vec<_>>>()?;

    let relative = "inputs/initrd-stage-contract.json";
    let contract_bytes = capture_control_file(&root.join(relative), "initrd stage contract")?;
    canonical::require_canonical(&contract_bytes, "initrd stage contract")?;
    let initrd_contract: InitrdStageContractV1 =
        canonical::from_slice(&contract_bytes, "initrd stage contract")?;
    files.push(AssemblyFileV1 {
        id: "initrd-contract".to_owned(),
        kind: AssemblyFileKind::InitrdContract,
        path: BundlePath::parse(relative)?,
        size_bytes: u64::try_from(contract_bytes.len())?,
        sha256: Sha256Digest::of_bytes(&contract_bytes),
    });

    for stage in ["initrd", "host"] {
        files.extend(capture_deployment(root, stage, platform)?);
    }
    files.sort_by(|left, right| left.id.cmp(&right.id));
    Ok((files, initrd_contract))
}

fn resolve_assembly_tools(
    tools: BTreeMap<String, RecipeTool>,
    mut resolve_owner_nar_hash: impl FnMut(&str) -> Result<String>,
) -> Result<Vec<AssemblyToolV1>> {
    tools
        .into_iter()
        .map(|(id, tool)| {
            let owner_nar_hash = resolve_owner_nar_hash(&tool.executable)
                .with_context(|| format!("resolving owner NAR hash for tool {id}"))?;
            Ok(AssemblyToolV1 {
                id,
                executable: tool.executable,
                owner_nar_hash,
                environment: tool.environment,
            })
        })
        .collect()
}

fn capture_deployment(root: &Path, stage: &str, platform: Platform) -> Result<Vec<AssemblyFileV1>> {
    let mut documents = BTreeMap::new();
    let mut files = Vec::new();
    for (kind, filename) in crate::assembly::native_deployment_files(stage) {
        let relative = format!("inputs/{stage}-deployment/{filename}");
        let bytes = capture_control_file_with_limit(
            &root.join(&relative),
            "native deployment document",
            MAX_DEPLOYMENT_DOCUMENT_BYTES,
        )?;
        files.push(AssemblyFileV1 {
            id: format!("{stage}-{}", filename.replace('.', "-")),
            kind,
            path: BundlePath::parse(&relative)?,
            size_bytes: u64::try_from(bytes.len())?,
            sha256: Sha256Digest::of_bytes(&bytes),
        });
        documents.insert(filename, bytes);
    }
    let packages: ResolvedPackages = serde_json::from_slice(&documents["packages.json"])?;
    let deployment = Deployment::decode(&documents["transaction.json"], &packages)?;
    let expected_platform = match platform {
        Platform::X86_64Linux => "x86_64-linux",
        Platform::Aarch64Linux => "aarch64-linux",
        _ => bail!("native boot deployment requires a Linux platform"),
    };
    if packages.system != expected_platform {
        bail!("native deployment target differs from the image target");
    }
    let scope = deployment.scope();
    if (stage == "host" && scope != ["profile", "system"])
        || (stage == "initrd" && (scope.len() != 2 || scope[1] != "initrd"))
    {
        bail!("native deployment has the wrong stage scope");
    }
    let evaluation = EvaluationInput::decode(&documents["evaluation.json"])?;
    if evaluation.schema != "aos.package.evaluation-input"
        || evaluation.packages != packages
        || evaluation.scope != scope
    {
        bail!("native evaluation descriptor differs from the checked deployment");
    }
    for source in std::iter::once(&evaluation.library)
        .chain(&evaluation.configuration)
        .chain(&evaluation.runtime_configuration)
    {
        let source = source.to_str().context("native source path is not UTF-8")?;
        let suffix = source
            .strip_prefix("/nix/store/")
            .context("native source is outside the store")?;
        let component = suffix
            .split('/')
            .next()
            .context("native source lacks its store root")?;
        let root = format!("/nix/store/{component}");
        aos_release_format::artifact::require_store_path(&root, false)?;
        if !deployment.inputs().contains(&root) {
            bail!("native evaluation source is not retained by the deployment");
        }
    }
    let expected_digest =
        Sha256Digest::parse(std::str::from_utf8(&documents["admission-sha256"])?.trim())?;
    let admission = AdmissionCatalog::decode(&documents["admission.json"], expected_digest)?;
    let mut required_roots = BTreeSet::new();
    for artifact in &packages.artifacts {
        required_roots.insert(artifact.path.as_str());
    }
    for module in &packages.modules {
        required_roots.insert(module.config_root.as_str());
    }
    admission.require_roots(required_roots)?;
    for source in evaluation
        .configuration
        .iter()
        .chain(&evaluation.runtime_configuration)
    {
        let source = source
            .to_str()
            .context("native configuration source is not UTF-8")?;
        let suffix = source
            .strip_prefix("/nix/store/")
            .context("native source is outside store")?;
        let component = suffix
            .split('/')
            .next()
            .context("native source lacks root")?;
        admission.require_roots(std::iter::once(format!("/nix/store/{component}").as_str()))?;
    }
    if stage == "host" {
        let installed: Vec<aos_deployment_format::inventory::InstalledPackageRecord> =
            serde_json::from_slice(&documents["installed.json"])?;
        let selected: BTreeSet<_> = packages
            .artifacts
            .iter()
            .map(|artifact| artifact.path.as_str())
            .collect();
        let records: BTreeSet<_> = installed
            .iter()
            .map(|record| record.store_path.as_str())
            .collect();
        if records.len() != installed.len() || records != selected {
            bail!("native installed metadata differs from selected image payloads");
        }
        for record in &installed {
            let package = record
                .apm
                .as_ref()
                .context("image payload lacks package metadata")?;
            let envelope = package
                .deployment
                .as_ref()
                .context("image payload lacks native envelope locator")?;
            admission.require_roots(std::iter::once(envelope.store_path.as_str()))?;
            if !deployment.inputs().contains(&envelope.store_path) {
                bail!("native package envelope is not retained by image deployment");
            }
            if let Some(documentation) = &package.module_documentation {
                admission.require_roots(std::iter::once(documentation.store_path.as_str()))?;
                if !deployment.inputs().contains(&documentation.store_path) {
                    bail!("native module documentation is not retained by image deployment");
                }
            }
        }
    }
    let library = evaluation
        .library
        .to_str()
        .context("native library is not UTF-8")?;
    let component = library
        .strip_prefix("/nix/store/")
        .context("native library is outside store")?
        .split('/')
        .next()
        .context("native library lacks root")?;
    let library_root = format!("/nix/store/{component}");
    admission.require_roots(std::iter::once(library_root.as_str()))?;
    let identity = admission
        .roots()
        .get(&library_root)
        .context("native library lacks admission")?;
    if identity.nar_hash != evaluation.library_nar_hash.to_string() {
        bail!("native library descriptor differs from admitted NAR identity");
    }
    Ok(files)
}

fn capture_control_file(path: &Path, label: &str) -> Result<Vec<u8>> {
    capture_control_file_with_limit(path, label, MAX_RECIPE_BYTES)
}

fn capture_control_file_with_limit(path: &Path, label: &str, maximum: u64) -> Result<Vec<u8>> {
    let file = open_regular_nofollow(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.nlink() != 1 || metadata.len() > maximum {
        bail!("{label} must be a bounded single-link regular file");
    }
    let mut bytes = Vec::new();
    file.take(maximum + 1).read_to_end(&mut bytes)?;
    let current = path.symlink_metadata()?;
    if u64::try_from(bytes.len())? != metadata.len()
        || current.dev() != metadata.dev()
        || current.ino() != metadata.ino()
    {
        bail!("{label} changed during capture");
    }
    Ok(bytes)
}

fn capture_regular_file(path: &Path) -> Result<(u64, Sha256Digest)> {
    let mut file = open_regular_nofollow(path)?;
    let before = file.metadata()?;
    if !before.is_file() || before.nlink() != 1 || before.len() == 0 {
        bail!("assembly input must be a nonempty single-link regular file");
    }
    let mut hasher = Sha256::new();
    let mut size = 0_u64;
    let mut buffer = [0_u8; 64 * 1024];
    loop {
        let count = file.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        size = size
            .checked_add(u64::try_from(count)?)
            .context("assembly input size overflow")?;
        hasher.update(&buffer[..count]);
    }
    let after = file.metadata()?;
    let current = path.symlink_metadata()?;
    if before.dev() != after.dev()
        || before.ino() != after.ino()
        || before.len() != after.len()
        || before.mtime() != after.mtime()
        || before.mtime_nsec() != after.mtime_nsec()
        || size != before.len()
        || current.dev() != before.dev()
        || current.ino() != before.ino()
    {
        bail!("assembly input changed during capture");
    }
    let digest: [u8; 32] = hasher.finalize().into();
    Ok((size, Sha256Digest::from_bytes(digest)))
}

fn open_regular_nofollow(path: &Path) -> Result<File> {
    aos_fs::open_regular_nofollow(path, false)
        .with_context(|| format!("opening assembly input {}", path.display()))
}

#[cfg(test)]
#[path = "capture_tests.rs"]
mod tests;
