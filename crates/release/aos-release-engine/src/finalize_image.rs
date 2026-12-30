//! Release-plan-bound external finalization of one Linux image assembly.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{Read as _, Write as _};
use std::path::{Component, Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

use anyhow::{Context as _, Result, bail};
use aos_cli_ui::output::Printer;
use aos_image_finalizer::assembly::UnsignedImageAssemblyV1;
use aos_image_finalizer::capture::capture_unsigned_assembly;
use aos_image_finalizer::pipeline::finalize_image_set;
use aos_image_finalizer::request::{ImageRequestAuthorizer, ImageSigningIntent};
use aos_image_finalizer::result::FinalizedImageSetV1;
use aos_nix::NixRunner;
use aos_release_format::canonical;
use aos_release_format::digest::Sha256Digest;
use aos_release_format::plan::ReleasePlan;
use aos_release_format::platform::MatrixCell;
use aos_release_format::signing::{
    SIGNING_REQUEST_DOMAIN, SignerRequirement, SignerRole, SigningRequest,
};
use sha2::{Digest as _, Sha256};

use crate::options::ReleaseFinalizeImageArgs;

use super::capture;
use aos_release_coordinator::signer::ExternalSigner;

/// Finalizes the requested image (or reuses a verified unchanged predecessor
/// image set) and atomically installs its sealed output at `args.work` via
/// sibling tempdir staging (`RENAME_NOREPLACE` + `fsync`).
pub(super) async fn run(
    args: &ReleaseFinalizeImageArgs,
    nix: &NixRunner,
    printer: &Printer,
) -> Result<()> {
    if fs::symlink_metadata(&args.work).is_ok() {
        bail!(
            "image finalization output already exists: {}",
            args.work.display()
        );
    }
    let plan_bytes = capture::control_file(&args.plan, "release plan")?;
    canonical::require_canonical(&plan_bytes, "release plan")?;
    let plan: ReleasePlan = canonical::from_slice(&plan_bytes, "release plan")?;
    plan.validate()?;
    super::artifact_profiles::require_plan(nix, &plan)?;
    let plan_digest = Sha256Digest::of_bytes(&plan_bytes);

    let mut resolver = NarHashResolver::new(nix);
    let assembly = capture_unsigned_assembly(&args.assembly, &plan.release_id, |executable| {
        resolver.resolve(executable)
    })?;
    require_planned_assembly(&plan, &assembly, &args.assembly)?;

    let selected_keys = parse_role_keys(&args.signer_keys)?;
    let authorizer = PlanImageAuthorizer::new(&plan, plan_digest, selected_keys.clone())?;

    if !args.no_delta_reuse
        && let Some(predecessor) = args.predecessor_bundle.as_deref()
        && let Some(reused) = try_reuse_predecessor_image(
            &plan,
            &assembly,
            &selected_keys,
            predecessor,
            &args.predecessor_trusted_keys,
            &args.work,
        )?
    {
        if printer.json_if_active(&serde_json::json!({
            "schema_version": "aos.release.image-finalization-result/v1",
            "release_id": plan.release_id,
            "platform": assembly.platform,
            "system_variant": assembly.system_variant,
            "assembly_digest": reused.image_set.assembly_digest,
            "artifact_count": reused.image_set.artifacts.len(),
            "signing_operation_count": reused.image_set.signing_operations.len(),
            "reused_predecessor": true,
            "output": reused.root,
            "manifest": reused.manifest,
        })) {
            return Ok(());
        }
        printer.success(&format!(
            "Reused verified predecessor {} {} image ({} artifacts) at {}",
            assembly.platform,
            assembly.system_variant,
            reused.image_set.artifacts.len(),
            reused.root.display()
        ));
        return Ok(());
    }

    let signer = ExternalSigner::resolve(
        args.signer_executable.as_deref(),
        args.signer_config.as_deref(),
        Duration::from_secs(args.signer_timeout_seconds),
    )?;

    // Stage the entire finalizer run inside a sibling `.tmp-image-*` directory
    // and expose `args.work` atomically via RENAME_NOREPLACE + fsync so a
    // failure or SIGKILL never leaves an incomplete committed output directory.
    let (parent_canonical, output_name) = prepare_output_parent(&args.work)?;
    let staging = tempfile::Builder::new()
        .prefix(".tmp-image-")
        .tempdir_in(&parent_canonical)
        .context("creating image finalization sibling staging directory")?;
    let staged_work = staging.path().join("work");

    let finalize_result = finalize_image_set(
        &args.assembly,
        &assembly,
        &staged_work,
        &signer,
        &authorizer,
        |executable| resolver.resolve(executable),
    )
    .await;

    let finalized = match finalize_result {
        Ok(output) => output,
        Err(error) => {
            normalize_staging_permissions(&staged_work);
            return Err(error);
        }
    };

    install_staged_dir(
        &staging.path().join("work"),
        &parent_canonical,
        &output_name,
    )
    .with_context(|| {
        format!(
            "atomically installing finalized image directory {}",
            args.work.display()
        )
    })?;

    let installed_root = args.work.join("finalized");
    let installed_manifest = installed_root.join("finalized-image-set.json");

    if printer.json_if_active(&serde_json::json!({
        "schema_version": "aos.release.image-finalization-result/v1",
        "release_id": plan.release_id,
        "platform": assembly.platform,
        "system_variant": assembly.system_variant,
        "assembly_digest": finalized.image_set.assembly_digest,
        "artifact_count": finalized.image_set.artifacts.len(),
        "signing_operation_count": finalized.image_set.signing_operations.len(),
        "reused_predecessor": false,
        "output": installed_root,
        "manifest": installed_manifest,
    })) {
        return Ok(());
    }
    printer.success(&format!(
        "Finalized {} {} image with {} artifacts at {}",
        assembly.platform,
        assembly.system_variant,
        finalized.image_set.artifacts.len(),
        installed_root.display()
    ));
    Ok(())
}

/// Prepared parent directory and final path component for atomic installation.
fn prepare_output_parent(output: &Path) -> Result<(PathBuf, std::ffi::OsString)> {
    let parent = output
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let output_name = output
        .file_name()
        .context("image output path must have a file name")?
        .to_os_string();
    fs::create_dir_all(parent)
        .with_context(|| format!("creating image output parent {}", parent.display()))?;
    let parent_canonical = fs::canonicalize(parent)
        .with_context(|| format!("resolving image output parent {}", parent.display()))?;
    Ok((parent_canonical, output_name))
}

/// Syncs `staged_dir` and atomically installs it at `parent/output_name`
/// without overwriting any existing path.
fn install_staged_dir(
    staged_dir: &Path,
    parent_canonical: &Path,
    output_name: &std::ffi::OsStr,
) -> Result<()> {
    File::open(staged_dir)?.sync_all()?;
    let target = parent_canonical.join(output_name);
    rustix::fs::renameat_with(
        rustix::fs::CWD,
        staged_dir,
        rustix::fs::CWD,
        &target,
        rustix::fs::RenameFlags::NOREPLACE,
    )?;
    File::open(parent_canonical)?.sync_all()?;
    Ok(())
}

/// Makes unpacked read-only image trees owner-writable before removing a failed
/// staging tempdir so cleanup does not fail with EACCES.
fn normalize_staging_permissions(staged_work: &Path) {
    for relative in ["filesystem-stage/trees", "bundle-stage/recovery-scratch"] {
        let _ =
            aos_image_finalizer::filesystem::make_tree_owner_writable(&staged_work.join(relative));
    }
}

/// Reused image-set summary installed at `work/finalized`.
struct ReusedImageOutput {
    root: PathBuf,
    manifest: PathBuf,
    image_set: FinalizedImageSetV1,
}

/// Checks whether a cryptographically verified predecessor release bundle
/// holds an identical finalized image for `assembly` signed by the exact
/// active image signer keys, and if so installs it atomically at `work`.
///
/// Unverified bare directories without a valid `release-manifest.json` are
/// rejected fail-closed. Every provenance JSON file and image artifact is
/// checked against the verified predecessor manifest's file closure, and each
/// artifact is streamed and SHA-256-verified directly from a single
/// `O_NOFOLLOW` file descriptor into the sibling staging directory (eliminating
/// hash-to-copy TOCTOU).
///
/// Returns `Ok(None)` when the verified predecessor bundle lacks this image
/// cell, the unsigned assembly differs, or any active image signing key or
/// provider revision changed (forcing fresh finalization). Fails closed with an
/// error if the predecessor bundle fails verification, omits files from its
/// manifest, or contains symlinked or tampered artifacts.
fn try_reuse_predecessor_image(
    plan: &ReleasePlan,
    assembly: &UnsignedImageAssemblyV1,
    selected_keys: &BTreeMap<SignerRole, String>,
    predecessor_root: &Path,
    trusted_key_specs: &[String],
    work: &Path,
) -> Result<Option<ReusedImageOutput>> {
    let manifest_path = predecessor_root.join("release-manifest.json");
    let manifest_meta = fs::symlink_metadata(&manifest_path).with_context(|| {
        format!(
            "predecessor bundle {} lacks release-manifest.json; unverified bare directories are rejected",
            predecessor_root.display()
        )
    })?;
    if !manifest_meta.file_type().is_file() {
        bail!(
            "predecessor bundle {} release-manifest.json must be a regular file",
            predecessor_root.display()
        );
    }

    let verified_files = verify_predecessor_bundle(plan, predecessor_root, trusted_key_specs)?;

    let assembly_rel = format!(
        "evidence/images/{}/{}/unsigned-image-assembly.json",
        assembly.system_variant,
        assembly.platform.as_str()
    );
    let set_rel = format!(
        "evidence/images/{}/{}/finalized-image-set.json",
        assembly.system_variant,
        assembly.platform.as_str()
    );
    let assembly_path = predecessor_root.join(&assembly_rel);
    let set_path = predecessor_root.join(&set_rel);

    let (expected_assembly_id, expected_set_id) = match (
        verified_files.get(&assembly_rel),
        verified_files.get(&set_rel),
    ) {
        (Some(asm_id), Some(set_id)) => (*asm_id, *set_id),
        (None, None) => {
            if fs::symlink_metadata(&assembly_path).is_ok()
                || fs::symlink_metadata(&set_path).is_ok()
            {
                bail!(
                    "predecessor image provenance for {} {} exists on disk but is omitted from the verified predecessor manifest",
                    assembly.system_variant,
                    assembly.platform
                );
            }
            return Ok(None);
        }
        _ => {
            bail!(
                "verified predecessor manifest has incomplete image provenance for {} {}",
                assembly.system_variant,
                assembly.platform
            );
        }
    };

    let pred_assembly_bytes =
        capture::control_file(&assembly_path, "predecessor unsigned image assembly")?;
    if u64::try_from(pred_assembly_bytes.len())? != expected_assembly_id.0
        || Sha256Digest::of_bytes(&pred_assembly_bytes) != expected_assembly_id.1
    {
        bail!("predecessor unsigned image assembly changed after bundle verification");
    }
    let pred_assembly: UnsignedImageAssemblyV1 =
        canonical::from_slice(&pred_assembly_bytes, "predecessor unsigned image assembly")?;
    if pred_assembly != *assembly {
        return Ok(None);
    }

    let pred_set_bytes = capture::control_file(&set_path, "predecessor finalized image set")?;
    if u64::try_from(pred_set_bytes.len())? != expected_set_id.0
        || Sha256Digest::of_bytes(&pred_set_bytes) != expected_set_id.1
    {
        bail!("predecessor finalized image set changed after bundle verification");
    }
    let pred_set: FinalizedImageSetV1 =
        canonical::from_slice(&pred_set_bytes, "predecessor finalized image set")?;
    let expected_digest = Sha256Digest::of_canonical(&assembly.schema_version, assembly)?;
    if pred_set.assembly_digest != expected_digest
        || pred_set.platform != assembly.platform
        || pred_set.system_variant != assembly.system_variant
    {
        return Ok(None);
    }
    pred_set
        .validate(assembly)
        .context("validating predecessor finalized image set against current assembly")?;

    if !signing_keys_match_active_policy(&pred_set, plan, selected_keys) {
        return Ok(None);
    }

    // Bind every artifact to the verified predecessor manifest closure before staging.
    let mut manifest_bound_sources = Vec::with_capacity(pred_set.artifacts.len());
    for artifact in &pred_set.artifacts {
        let artifact_rel = format!(
            "images/{}/{}/{}",
            assembly.system_variant,
            assembly.platform.as_str(),
            artifact.id
        );
        let Some(&(manifest_size, manifest_sha)) = verified_files.get(&artifact_rel) else {
            bail!(
                "predecessor finalized image artifact {artifact_rel} is not covered by the verified predecessor manifest"
            );
        };
        if manifest_size != artifact.size_bytes || manifest_sha != artifact.sha256 {
            bail!(
                "predecessor finalized image artifact {artifact_rel} disagrees with verified manifest digest"
            );
        }
        manifest_bound_sources.push((predecessor_root.join(&artifact_rel), artifact));
    }

    // Atomically stage by streaming and hashing directly from one O_NOFOLLOW fd
    // per artifact (no hash-to-copy TOCTOU), then install via RENAME_NOREPLACE.
    let (parent_canonical, output_name) = prepare_output_parent(work)?;
    let staging = tempfile::Builder::new()
        .prefix(".tmp-image-reuse-")
        .tempdir_in(&parent_canonical)
        .context("creating predecessor image reuse staging directory")?;
    let staged_work = staging.path().join("work");
    let staged_finalized = staged_work.join("finalized");
    let staged_artifacts = staged_finalized.join("artifacts");
    fs::create_dir_all(&staged_artifacts)?;

    for (source, artifact) in manifest_bound_sources {
        let destination = staged_finalized.join(artifact.path.as_str());
        if let Some(parent) = destination.parent() {
            fs::create_dir_all(parent)?;
        }
        copy_and_verify_predecessor_artifact(
            &source,
            &destination,
            artifact.size_bytes,
            artifact.sha256,
        )
        .with_context(|| {
            format!(
                "staging verified predecessor finalized image artifact {}",
                artifact.id
            )
        })?;
    }

    let assembly_canonical = canonical::to_vec(assembly)?;
    let set_canonical = canonical::to_vec(&pred_set)?;
    crate::write_new_file(
        &staged_finalized.join("unsigned-image-assembly.json"),
        &assembly_canonical,
    )?;
    crate::write_new_file(
        &staged_finalized.join("finalized-image-set.json"),
        &set_canonical,
    )?;
    File::open(&staged_artifacts)?.sync_all()?;
    File::open(&staged_finalized)?.sync_all()?;
    install_staged_dir(&staged_work, &parent_canonical, &output_name)?;

    let installed_root = work.join("finalized");
    Ok(Some(ReusedImageOutput {
        manifest: installed_root.join("finalized-image-set.json"),
        root: installed_root,
        image_set: pred_set,
    }))
}

/// Opens `source` once with `O_NOFOLLOW`, requires it to be a regular file,
/// streams its bytes directly into a newly created `destination` file while
/// computing SHA-256 and byte length in a single pass, syncs `destination`,
/// and enforces exact `(expected_size, expected_sha256)`.
fn copy_and_verify_predecessor_artifact(
    source: &Path,
    destination: &Path,
    expected_size: u64,
    expected_sha256: Sha256Digest,
) -> Result<()> {
    let fd = rustix::fs::open(
        source,
        rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::NOFOLLOW,
        rustix::fs::Mode::empty(),
    )
    .with_context(|| format!("opening predecessor artifact {}", source.display()))?;
    let mut reader = File::from(fd);
    let meta = reader.metadata()?;
    if !meta.file_type().is_file() {
        bail!(
            "predecessor finalized image artifact is not a regular file: {}",
            source.display()
        );
    }

    let mut writer = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(destination)
        .with_context(|| format!("creating staged artifact {}", destination.display()))?;

    let mut hasher = Sha256::new();
    let mut buffer = [0_u8; 64 * 1024];
    let mut total: u64 = 0;
    loop {
        let read = reader.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        let chunk = &buffer[..read];
        writer.write_all(chunk)?;
        hasher.update(chunk);
        total = total
            .checked_add(u64::try_from(read)?)
            .context("predecessor artifact byte count overflow")?;
    }
    writer.sync_all()?;

    let actual_sha256 = Sha256Digest::parse(&format!("sha256:{}", hex::encode(hasher.finalize())))?;
    if total != expected_size || actual_sha256 != expected_sha256 {
        bail!(
            "corrupted predecessor finalized image artifact {}: expected {} ({} bytes), got {} ({} bytes)",
            source.display(),
            expected_sha256,
            expected_size,
            actual_sha256,
            total
        );
    }
    Ok(())
}

/// Verifies a predecessor release bundle offline, confirms its identity matches
/// `plan.registry` and `plan.qualification_predecessor` (when present), and
/// returns the verified manifest file closure (`relative_path -> (size, sha256)`).
fn verify_predecessor_bundle(
    plan: &ReleasePlan,
    bundle: &Path,
    trusted_key_specs: &[String],
) -> Result<BTreeMap<String, (u64, Sha256Digest)>> {
    if trusted_key_specs.is_empty() {
        bail!(
            "verifying predecessor bundle {} requires --predecessor-trusted-key",
            bundle.display()
        );
    }
    let captured = capture::bundle(bundle)
        .with_context(|| format!("capturing predecessor bundle {}", bundle.display()))?;
    let trusted = super::verify::load_trusted_keys(trusted_key_specs)?;
    let summary = aos_release_format::verify::verify_release(
        &captured.plan_bytes,
        &captured.manifest_bytes,
        &captured.files,
        &trusted,
    )
    .with_context(|| format!("verifying predecessor bundle {}", bundle.display()))?;
    let pred_plan: ReleasePlan =
        canonical::from_slice(&captured.plan_bytes, "predecessor release plan")?;
    if pred_plan.registry != plan.registry {
        bail!(
            "predecessor bundle belongs to registry {}, not {}",
            pred_plan.registry,
            plan.registry
        );
    }
    if let Some(expected) = &plan.qualification_predecessor
        && (expected.registry != pred_plan.registry
            || expected.release_id != summary.release_id
            || expected.manifest_digest != summary.manifest_digest)
    {
        bail!(
            "predecessor bundle {} does not match planned qualification_predecessor {}",
            summary.release_id,
            expected.release_id
        );
    }
    let verified_files = captured
        .files
        .into_iter()
        .map(|file| {
            (
                file.path.as_str().to_owned(),
                (file.size_bytes, file.sha256),
            )
        })
        .collect();
    Ok(verified_files)
}

/// Schema identifier for canonical release signature responses.
const SIGNATURE_RESPONSE_SCHEMA: &str = "aos.release.signature-response/v1";

/// Returns whether every signing operation in `pred_set` matches the active
/// selected image signing keys and plan provider revisions for all three roles.
fn signing_keys_match_active_policy(
    pred_set: &FinalizedImageSetV1,
    plan: &ReleasePlan,
    selected_keys: &BTreeMap<SignerRole, String>,
) -> bool {
    if pred_set.signing_operations.is_empty() {
        return false;
    }
    let requirements: BTreeMap<SignerRole, &SignerRequirement> =
        plan.signers.iter().map(|req| (req.role, req)).collect();
    let mut seen_roles = BTreeSet::new();
    for operation in &pred_set.signing_operations {
        if operation.schema_version != SIGNATURE_RESPONSE_SCHEMA
            || operation.provider_operation_id.trim().is_empty()
            || operation.verification_identity.trim().is_empty()
            || operation.signature_base64.trim().is_empty()
        {
            return false;
        }
        let Some(active_key_id) = selected_keys.get(&operation.role) else {
            return false;
        };
        let Some(requirement) = requirements.get(&operation.role) else {
            return false;
        };
        if operation.key_id != *active_key_id
            || operation.provider_revision != requirement.provider_revision
        {
            return false;
        }
        seen_roles.insert(operation.role);
    }
    [
        SignerRole::SecureBootDb,
        SignerRole::KernelModule,
        SignerRole::PcrPolicy,
    ]
    .into_iter()
    .all(|role| seen_roles.contains(&role))
}

fn require_planned_assembly(
    plan: &ReleasePlan,
    assembly: &UnsignedImageAssemblyV1,
    assembly_root: &Path,
) -> Result<()> {
    if assembly.version != plan.version {
        bail!("image assembly version differs from the release plan");
    }
    let image = plan
        .images
        .iter()
        .find(|image| image.system_variant == assembly.system_variant)
        .context("release plan does not contain the assembly system variant")?;
    let cell = image
        .platforms
        .iter()
        .find(|cell| cell.platform == assembly.platform)
        .context("release plan does not contain the assembly platform")?;
    let MatrixCell::Artifact { artifact } = &cell.decision else {
        bail!("release plan does not authorize an image artifact for this platform");
    };
    let assembly_text = assembly_root
        .to_str()
        .context("image assembly path is not UTF-8")?;
    if !artifact
        .artifacts
        .iter()
        .any(|planned| planned.store_path.as_deref() == Some(assembly_text))
    {
        bail!("image assembly store path is not an exact planned artifact");
    }
    Ok(())
}

fn parse_role_keys(values: &[String]) -> Result<BTreeMap<SignerRole, String>> {
    let mut keys = BTreeMap::new();
    for value in values {
        let (role, key_id) = value
            .split_once('=')
            .context("image signer key must use ROLE=KEY_ID")?;
        let role = match role {
            "secure-boot-db" => SignerRole::SecureBootDb,
            "kernel-module" => SignerRole::KernelModule,
            "pcr-policy" => SignerRole::PcrPolicy,
            _ => bail!("unknown image signer role {role}"),
        };
        if key_id.is_empty() || keys.insert(role, key_id.to_owned()).is_some() {
            bail!("image signer roles must have one nonempty key id each");
        }
    }
    for required in [
        SignerRole::SecureBootDb,
        SignerRole::KernelModule,
        SignerRole::PcrPolicy,
    ] {
        if !keys.contains_key(&required) {
            bail!("image finalization lacks a selected {required:?} key");
        }
    }
    Ok(keys)
}

struct PlanImageAuthorizer<'a> {
    plan: &'a ReleasePlan,
    plan_digest: Sha256Digest,
    selected_keys: BTreeMap<SignerRole, String>,
    requirements: BTreeMap<SignerRole, &'a SignerRequirement>,
    nonces: Mutex<BTreeSet<String>>,
}

impl<'a> PlanImageAuthorizer<'a> {
    fn new(
        plan: &'a ReleasePlan,
        plan_digest: Sha256Digest,
        selected_keys: BTreeMap<SignerRole, String>,
    ) -> Result<Self> {
        let requirements = plan
            .signers
            .iter()
            .filter(|requirement| selected_keys.contains_key(&requirement.role))
            .map(|requirement| (requirement.role, requirement))
            .collect::<BTreeMap<_, _>>();
        for (role, key_id) in &selected_keys {
            let requirement = requirements
                .get(role)
                .with_context(|| format!("release plan lacks {role:?} signer policy"))?;
            if requirement.threshold != 1 || !requirement.key_ids.contains(key_id) {
                bail!("selected {role:?} key is not a single-key image signer policy");
            }
        }
        Ok(Self {
            plan,
            plan_digest,
            selected_keys,
            requirements,
            nonces: Mutex::new(BTreeSet::new()),
        })
    }

    fn policy_id(role: SignerRole) -> Result<&'static str> {
        match role {
            SignerRole::SecureBootDb => Ok("secure-boot-release"),
            SignerRole::KernelModule => Ok("kernel-module-release"),
            SignerRole::PcrPolicy => Ok("pcr-policy-release"),
            _ => bail!("image mechanics requested a non-image signer role"),
        }
    }

    fn fresh_nonce(&self) -> Result<String> {
        let mut seen = self
            .nonces
            .lock()
            .map_err(|_| anyhow::anyhow!("image signer nonce state is unavailable"))?;
        aos_crypto::nonce::try_unique_random_hex::<32>(&mut seen)
            .context("could not allocate a unique image signer nonce")
    }
}

impl ImageRequestAuthorizer for PlanImageAuthorizer<'_> {
    fn authorize(&self, intent: &ImageSigningIntent<'_>) -> Result<SigningRequest> {
        if intent.assembly_policy_id != Self::policy_id(intent.role)? {
            bail!("unsigned assembly requests an unreviewed image signer policy");
        }
        let requirement = self
            .requirements
            .get(&intent.role)
            .context("release plan lacks the requested image signer policy")?;
        let key_id = self
            .selected_keys
            .get(&intent.role)
            .context("image signer key was not selected")?;
        let nonce = self.fresh_nonce()?;
        let request = SigningRequest {
            schema_version: SIGNING_REQUEST_DOMAIN.to_owned(),
            request_id: format!("image-{}", &nonce[..24]),
            nonce,
            registry: self.plan.registry.clone(),
            release_id: self.plan.release_id.clone(),
            plan_digest: self.plan_digest,
            manifest_digest: None,
            role: intent.role,
            key_id: key_id.clone(),
            provider_revision: requirement.provider_revision.clone(),
            algorithm: intent.algorithm,
            operation: intent.operation,
            context: intent.context.clone(),
            payload_digest: intent.payload_digest,
            approval_policy_digest: self.plan.restricted_operator_policy_digest,
        };
        request.validate()?;
        Ok(request)
    }
}

struct NarHashResolver<'a> {
    nix: &'a NixRunner,
    cache: BTreeMap<PathBuf, String>,
}

impl<'a> NarHashResolver<'a> {
    fn new(nix: &'a NixRunner) -> Self {
        Self {
            nix,
            cache: BTreeMap::new(),
        }
    }

    fn resolve(&mut self, executable: &str) -> Result<String> {
        let owner = store_owner(executable)?;
        if let Some(hash) = self.cache.get(&owner) {
            return Ok(hash.clone());
        }
        let value = self.nix.path_info_json(std::slice::from_ref(&owner))?;
        let hash = value
            .get(
                owner
                    .to_str()
                    .context("Nix store owner path is not UTF-8")?,
            )
            .and_then(|info| info.get("narHash"))
            .and_then(serde_json::Value::as_str)
            .context("Nix path info lacks a NAR hash for the tool owner")?
            .to_owned();
        self.cache.insert(owner, hash.clone());
        Ok(hash)
    }
}

fn store_owner(executable: &str) -> Result<PathBuf> {
    let relative = Path::new(executable)
        .strip_prefix("/nix/store")
        .context("tool executable is outside the Nix store")?;
    let Some(Component::Normal(owner)) = relative.components().next() else {
        bail!("tool executable does not identify a Nix store output");
    };
    Ok(Path::new("/nix/store").join(owner))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn role_key_selection_is_closed_and_complete() -> Result<()> {
        let keys = parse_role_keys(&[
            "secure-boot-db=db-1".to_owned(),
            "kernel-module=module-1".to_owned(),
            "pcr-policy=pcr-1".to_owned(),
        ])?;
        assert_eq!(keys.len(), 3);
        assert!(parse_role_keys(&["secure-boot-db=db-1".to_owned()]).is_err());
        assert!(
            parse_role_keys(&[
                "secure-boot-db=db-1".to_owned(),
                "secure-boot-db=db-2".to_owned(),
                "kernel-module=module-1".to_owned(),
                "pcr-policy=pcr-1".to_owned(),
            ])
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn tool_owner_is_the_exact_store_output() -> Result<()> {
        assert_eq!(
            store_owner("/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-tool/bin/tool")?,
            PathBuf::from("/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-tool")
        );
        assert!(store_owner("/usr/bin/tool").is_err());
        Ok(())
    }

    fn fixture_assembly(release_id: &str, version: &str) -> UnsignedImageAssemblyV1 {
        use aos_image_finalizer::assembly::{
            AssemblyFileKind, AssemblyFileV1, AssemblyToolV1, EfiFilenamesV1, ImageBudgetsV1,
            ImageCommandLinesV1, ImageLayoutV1, ImageSignerRolesV1, PartitionGuidsV1,
            PartitionTypeGuidsV1, SbatPolicyV1, UNSIGNED_IMAGE_ASSEMBLY_V1,
        };
        use aos_release_format::artifact::BundlePath;
        use aos_release_format::platform::Platform;

        let files = [
            ("kernel", AssemblyFileKind::Kernel, "kernel/bzImage"),
            ("initrd", AssemblyFileKind::Initrd, "initrd/initrd.img"),
            (
                "root-fs",
                AssemblyFileKind::RootFilesystem,
                "root/root.erofs",
            ),
            (
                "verity-tree",
                AssemblyFileKind::VerityTree,
                "root/verity.bin",
            ),
            (
                "verity-root-hash",
                AssemblyFileKind::VerityRootHash,
                "root/verity.roothash",
            ),
            ("bootloader", AssemblyFileKind::Bootloader, "efi/boot.efi"),
            ("uki-stub", AssemblyFileKind::UkiStub, "efi/stub.efi"),
            ("os-release", AssemblyFileKind::OsRelease, "efi/os-release"),
            (
                "recovery-initrd-a",
                AssemblyFileKind::RecoveryInitrdA,
                "recovery/initrd-a.img",
            ),
            (
                "recovery-initrd-b",
                AssemblyFileKind::RecoveryInitrdB,
                "recovery/initrd-b.img",
            ),
            (
                "recovery-os-release-a",
                AssemblyFileKind::RecoveryOsReleaseA,
                "recovery/os-release-a",
            ),
            (
                "recovery-os-release-b",
                AssemblyFileKind::RecoveryOsReleaseB,
                "recovery/os-release-b",
            ),
            (
                "secure-boot-cert",
                AssemblyFileKind::SecureBootCertificate,
                "certs/db.crt",
            ),
            (
                "module-cert",
                AssemblyFileKind::ModuleCertificate,
                "certs/module.crt",
            ),
            ("pcr-pub", AssemblyFileKind::PcrPublicKey, "certs/pcr.pub"),
            (
                "firmware",
                AssemblyFileKind::FirmwareEnrollment,
                "certs/firmware.tar",
            ),
        ]
        .into_iter()
        .map(|(id, kind, path)| AssemblyFileV1 {
            id: id.to_owned(),
            kind,
            path: BundlePath::parse(path).expect("valid bundle path"),
            size_bytes: 16,
            sha256: Sha256Digest::of_bytes(id.as_bytes()),
        })
        .collect::<Vec<_>>();
        let mut files = files;
        files.sort_by(|a, b| a.id.cmp(&b.id));

        let mut tools = [
            "cpio",
            "fsck_erofs",
            "mcopy",
            "mkfs_erofs",
            "mkfs_vfat",
            "openssl",
            "qemu_img",
            "sfdisk",
            "systemd_measure",
            "tar",
            "ukify",
            "veritysetup",
            "zstd",
        ]
        .into_iter()
        .map(|id| AssemblyToolV1 {
            id: id.to_owned(),
            executable: format!("/nix/store/{}-{id}/bin/{id}", "a".repeat(32)),
            owner_nar_hash: format!("sha256:{}", "11".repeat(32)),
            environment: BTreeMap::new(),
        })
        .collect::<Vec<_>>();
        tools.sort_by(|a, b| a.id.cmp(&b.id));

        UnsignedImageAssemblyV1 {
            schema_version: UNSIGNED_IMAGE_ASSEMBLY_V1.to_owned(),
            release_id: release_id.to_owned(),
            version: version.to_owned(),
            platform: Platform::X86_64Linux,
            system_variant: "server".to_owned(),
            kernel_release: "6.12.0".to_owned(),
            recovery_abi: 1,
            sbat_generation: 1,
            sbat: SbatPolicyV1 {
                component: "aos".to_owned(),
                vendor: "AOS".to_owned(),
                package: "aos-uki".to_owned(),
                url: "https://aos.example".to_owned(),
            },
            command_lines: ImageCommandLinesV1 {
                slot_a: "ro root=slot-a".to_owned(),
                slot_b: "ro root=slot-b".to_owned(),
                recovery: "ro root=recovery".to_owned(),
            },
            signer_roles: ImageSignerRolesV1 {
                secure_boot: "secure-boot-release".to_owned(),
                module: "kernel-module-release".to_owned(),
                pcr: "pcr-policy-release".to_owned(),
            },
            layout: ImageLayoutV1 {
                sector_size: 512,
                alignment_sectors: 2048,
                esp_start_sector: 2048,
                esp_size_mib: 512,
                root_partition_mib: 1024,
                verity_partition_mib: 64,
                root_filesystem_type: "erofs".to_owned(),
                root_filesystem_uuid: "01234567-89ab-4def-8123-456789abcdef".to_owned(),
                root_filesystem_label: "AOS_ROOT".to_owned(),
                erofs_compression_level: 3,
                verity_uuid: "11234567-89ab-4def-8123-456789abcdef".to_owned(),
                verity_salt: "ab".repeat(32),
                esp_extra_free_mib: 32,
                disk_guid: "21234567-89ab-4def-8123-456789abcdef".to_owned(),
                partition_type_guids: PartitionTypeGuidsV1 {
                    esp: "c12a7328-f81f-11d2-ba4b-00a0c93ec93b".to_owned(),
                    root: "4f68bce3-e8cd-4db1-96e7-fbcaf984b709".to_owned(),
                    verity: "2c7357ed-ebd2-46d9-aec1-23d437ec2bf5".to_owned(),
                },
                partition_guids: PartitionGuidsV1 {
                    esp: "31234567-89ab-4def-8123-456789abcdef".to_owned(),
                    root_a: "41234567-89ab-4def-8123-456789abcdef".to_owned(),
                    root_a_hash: "51234567-89ab-4def-8123-456789abcdef".to_owned(),
                    root_b: "61234567-89ab-4def-8123-456789abcdef".to_owned(),
                    root_b_hash: "71234567-89ab-4def-8123-456789abcdef".to_owned(),
                },
                fat_volume_id: "1234ABCD".to_owned(),
                loader_timeout_seconds: 3,
                efi_filenames: EfiFilenamesV1 {
                    fallback: "BOOTX64.EFI".to_owned(),
                    systemd_boot: "systemd-bootx64.efi".to_owned(),
                    normal_uki: "aos-x86_64.efi".to_owned(),
                },
            },
            budgets: ImageBudgetsV1 {
                root_mib: 1024,
                initrd_mib: 128,
                uki_mib: 128,
                download_mib: 512,
                converted_download_mib: Some(512),
                recovery_bundle_mib: Some(256),
            },
            initrd_contract: None,
            files,
            tools,
        }
    }

    struct SignedPredecessorBundle {
        dir: PathBuf,
        trusted_key_spec: String,
        manifest_digest: Sha256Digest,
    }

    fn write_signed_predecessor_bundle(
        root: &Path,
        pred_plan: &ReleasePlan,
        assembly: &UnsignedImageAssemblyV1,
        image_keys: &BTreeMap<SignerRole, String>,
    ) -> Result<SignedPredecessorBundle> {
        use aos_image_finalizer::result::{
            FINALIZED_IMAGE_SET_V1, FinalizedImageArtifactV1, FinalizedImageKind,
        };
        use aos_release_format::artifact::{
            ArtifactKind, ArtifactRecord, ArtifactRelation, ArtifactRelationship, BundlePath,
            Compression, ImageArtifactIdentity,
        };
        use aos_release_format::manifest::{
            FinalArtifactSet, ImageResult, MANIFEST_DOMAIN, MANIFEST_ENVELOPE_V1,
            ManifestEnvelopeV1, ManifestSignature, PackageResult, ReleaseManifestV1,
        };
        use aos_release_format::plan::PlatformCell;
        use aos_release_format::signing::{
            SignatureAlgorithm, SignatureResponse, SigningContext, SigningOperation,
        };
        use base64::Engine as _;
        use ed25519_dalek::{Signer as _, SigningKey};

        let bundle_dir = root.join("predecessor-bundle");
        fs::create_dir_all(&bundle_dir)?;

        let plan_bytes = canonical::to_vec(pred_plan)?;
        fs::write(bundle_dir.join("release-plan.json"), &plan_bytes)?;

        let logical_bytes = b"logical-disk-content";
        let logical_sha = Sha256Digest::of_bytes(logical_bytes);

        let mut set_artifacts = Vec::new();
        let mut bundle_records = Vec::new();

        bundle_records.push(ArtifactRecord {
            id: "control/release-plan".to_owned(),
            kind: ArtifactKind::ReleasePlan,
            platform: None,
            system_variant: None,
            image: None,
            path: BundlePath::parse("release-plan.json")?,
            size_bytes: u64::try_from(plan_bytes.len())?,
            sha256: Sha256Digest::of_bytes(&plan_bytes),
            media_type: "application/json".to_owned(),
            compression: Compression::None,
            derivation: None,
            output: None,
            store_path: None,
            nar_hash: None,
            relationships: Vec::new(),
        });

        let write_bundle_file =
            |rel: &str, bytes: &[u8]| -> Result<(BundlePath, u64, Sha256Digest)> {
                let path = BundlePath::parse(rel)?;
                let full = bundle_dir.join(path.as_str());
                if let Some(parent) = full.parent() {
                    fs::create_dir_all(parent)?;
                }
                fs::write(&full, bytes)?;
                Ok((
                    path,
                    u64::try_from(bytes.len())?,
                    Sha256Digest::of_bytes(bytes),
                ))
            };

        // Write unsigned-image-assembly.json and finalized-image-set.json for x86_64-linux.
        let variant = &assembly.system_variant;
        let platform = assembly.platform;
        let images_prefix = format!("images/{variant}/{}", platform.as_str());
        let evidence_prefix = format!("evidence/images/{variant}/{}", platform.as_str());

        let mut artifact_bytes_by_id = BTreeMap::new();
        for kind in FinalizedImageKind::ALL {
            let id = kind.artifact_id();
            let rel = BundlePath::parse(format!("artifacts/{id}.bin"))?;
            let bytes = if kind == FinalizedImageKind::LogicalDisk {
                logical_bytes.to_vec()
            } else {
                format!("artifact-{id}").into_bytes()
            };
            let reconstruction = matches!(
                kind,
                FinalizedImageKind::Raw
                    | FinalizedImageKind::Qcow2
                    | FinalizedImageKind::Vmdk
                    | FinalizedImageKind::Vhd
            )
            .then_some(logical_sha);
            set_artifacts.push(FinalizedImageArtifactV1 {
                id: id.to_owned(),
                kind,
                publication: kind.publication(),
                path: rel,
                size_bytes: u64::try_from(bytes.len())?,
                sha256: Sha256Digest::of_bytes(&bytes),
                reconstructed_logical_disk: reconstruction,
            });
            artifact_bytes_by_id.insert(id.to_owned(), bytes);
        }
        set_artifacts.sort_by(|a, b| a.id.cmp(&b.id));

        let signing_operations = [
            (SignerRole::SecureBootDb, SignatureAlgorithm::Authenticode),
            (SignerRole::KernelModule, SignatureAlgorithm::KernelModule),
            (SignerRole::PcrPolicy, SignatureAlgorithm::PcrPolicy),
        ]
        .into_iter()
        .map(|(role, algorithm)| SignatureResponse {
            schema_version: SIGNATURE_RESPONSE_SCHEMA.to_owned(),
            request_digest: Sha256Digest::of_bytes(format!("req-{role:?}").as_bytes()),
            role,
            key_id: image_keys[&role].clone(),
            provider_revision: "provider-v1".to_owned(),
            algorithm,
            provider_operation_id: format!("op-{role:?}"),
            verification_identity: format!("id-{role:?}"),
            verification_material_digest: Sha256Digest::of_bytes(b"cert"),
            output_digest: Some(Sha256Digest::of_bytes(b"signed")),
            signature_base64: "AAAA".to_owned(),
        })
        .collect();

        let set = FinalizedImageSetV1 {
            schema_version: FINALIZED_IMAGE_SET_V1.to_owned(),
            assembly_digest: Sha256Digest::of_canonical(&assembly.schema_version, assembly)?,
            platform,
            system_variant: variant.clone(),
            artifacts: set_artifacts,
            signing_operations,
        };
        set.validate(assembly)?;

        let asm_bytes = canonical::to_vec(assembly)?;
        let (asm_path, asm_size, asm_sha) = write_bundle_file(
            &format!("{evidence_prefix}/unsigned-image-assembly.json"),
            &asm_bytes,
        )?;
        bundle_records.push(ArtifactRecord {
            id: format!("evidence:images:{variant}:{platform}:unsigned-assembly"),
            kind: ArtifactKind::Provenance,
            platform: Some(platform),
            system_variant: None,
            image: None,
            path: asm_path,
            size_bytes: asm_size,
            sha256: asm_sha,
            media_type: "application/json".to_owned(),
            compression: Compression::None,
            derivation: None,
            output: None,
            store_path: None,
            nar_hash: None,
            relationships: Vec::new(),
        });

        let set_bytes = canonical::to_vec(&set)?;
        let set_contract_id = format!("evidence:images:{variant}:{platform}:finalized-set");
        let (set_path, set_size, set_sha) = write_bundle_file(
            &format!("{evidence_prefix}/finalized-image-set.json"),
            &set_bytes,
        )?;
        bundle_records.push(ArtifactRecord {
            id: set_contract_id.clone(),
            kind: ArtifactKind::Provenance,
            platform: Some(platform),
            system_variant: None,
            image: None,
            path: set_path,
            size_bytes: set_size,
            sha256: set_sha,
            media_type: "application/json".to_owned(),
            compression: Compression::None,
            derivation: None,
            output: None,
            store_path: None,
            nar_hash: None,
            relationships: Vec::new(),
        });

        // Populate planned image matrix cells and all 11 finalized x86_64-linux artifacts.
        let mut image_results = Vec::new();
        for planned_image in &pred_plan.images {
            let mut result_cells = Vec::new();
            for cell in &planned_image.platforms {
                match &cell.decision {
                    MatrixCell::Artifact {
                        artifact: planned_set,
                    } => {
                        let planned_art = &planned_set.artifacts[0];
                        let (contract_id, file_path, file_size, file_sha) = if cell.platform
                            == platform
                            && planned_image.system_variant == *variant
                        {
                            let (p, s, h) = write_bundle_file(
                                &format!("{images_prefix}/logical-disk"),
                                &artifact_bytes_by_id["logical-disk"],
                            )?;
                            (set_contract_id.clone(), p, s, h)
                        } else {
                            let other_contract_id = format!(
                                "evidence:images:{}:{}:finalized-set",
                                planned_image.system_variant, cell.platform
                            );
                            let (cp, cs, ch) = write_bundle_file(
                                &format!(
                                    "evidence/images/{}/{}/finalized-image-set.json",
                                    planned_image.system_variant, cell.platform
                                ),
                                b"{}\n",
                            )?;
                            bundle_records.push(ArtifactRecord {
                                id: other_contract_id.clone(),
                                kind: ArtifactKind::Provenance,
                                platform: Some(cell.platform),
                                system_variant: None,
                                image: None,
                                path: cp,
                                size_bytes: cs,
                                sha256: ch,
                                media_type: "application/json".to_owned(),
                                compression: Compression::None,
                                derivation: None,
                                output: None,
                                store_path: None,
                                nar_hash: None,
                                relationships: Vec::new(),
                            });
                            let (p, s, h) = write_bundle_file(
                                &format!(
                                    "images/{}/{}/logical-disk",
                                    planned_image.system_variant, cell.platform
                                ),
                                b"other-platform-logical-disk",
                            )?;
                            (other_contract_id, p, s, h)
                        };
                        bundle_records.push(ArtifactRecord {
                            id: planned_art.id.clone(),
                            kind: ArtifactKind::Image,
                            platform: Some(cell.platform),
                            system_variant: Some(planned_image.system_variant.clone()),
                            image: Some(ImageArtifactIdentity {
                                contract_schema: FINALIZED_IMAGE_SET_V1.to_owned(),
                                contract_artifact: contract_id.clone(),
                                role: FinalizedImageKind::LogicalDisk.publication().role,
                            }),
                            path: file_path,
                            size_bytes: file_size,
                            sha256: file_sha,
                            media_type: "application/octet-stream".to_owned(),
                            compression: Compression::None,
                            derivation: planned_art.derivation.clone(),
                            output: planned_art.output.clone(),
                            store_path: planned_art.store_path.clone(),
                            nar_hash: Some(Sha256Digest::of_bytes(planned_art.id.as_bytes())),
                            relationships: vec![ArtifactRelationship {
                                relation: ArtifactRelation::Documents,
                                target: contract_id,
                            }],
                        });
                        result_cells.push(PlatformCell {
                            platform: cell.platform,
                            decision: MatrixCell::Artifact {
                                artifact: FinalArtifactSet {
                                    artifact_ids: vec![planned_art.id.clone()],
                                },
                            },
                        });
                    }
                    MatrixCell::NotApplicable { rule, reason } => {
                        result_cells.push(PlatformCell {
                            platform: cell.platform,
                            decision: MatrixCell::NotApplicable {
                                rule: rule.clone(),
                                reason: reason.clone(),
                            },
                        });
                    }
                    MatrixCell::Blocked {
                        required_work,
                        failure_evidence,
                    } => {
                        result_cells.push(PlatformCell {
                            platform: cell.platform,
                            decision: MatrixCell::Blocked {
                                required_work: required_work.clone(),
                                failure_evidence: failure_evidence.clone(),
                            },
                        });
                    }
                }
            }
            image_results.push(ImageResult {
                system_variant: planned_image.system_variant.clone(),
                platforms: result_cells,
            });
        }

        // Write the remaining 10 finalized image artifacts under images/<variant>/<platform>/<id>.
        for (art_id, bytes) in &artifact_bytes_by_id {
            if art_id == "logical-disk" {
                continue;
            }
            let (path, size_bytes, sha256) =
                write_bundle_file(&format!("{images_prefix}/{art_id}"), bytes)?;
            bundle_records.push(ArtifactRecord {
                id: format!("image:{variant}:{platform}:{art_id}"),
                kind: ArtifactKind::Evidence,
                platform: Some(platform),
                system_variant: None,
                image: None,
                path,
                size_bytes,
                sha256,
                media_type: "application/octet-stream".to_owned(),
                compression: Compression::None,
                derivation: None,
                output: None,
                store_path: None,
                nar_hash: None,
                relationships: Vec::new(),
            });
        }

        // Write OCI index + per-Linux-platform OCI manifests required by the qualification contract.
        for linux_platform in aos_release_format::platform::Platform::LINUX {
            let (oci_path, oci_size, oci_sha) = write_bundle_file(
                &format!("oci/{linux_platform}.json"),
                b"{\"schemaVersion\":2}\n",
            )?;
            bundle_records.push(ArtifactRecord {
                id: format!("oci/{linux_platform}"),
                kind: ArtifactKind::OciManifest,
                platform: Some(linux_platform),
                system_variant: None,
                image: None,
                path: oci_path,
                size_bytes: oci_size,
                sha256: oci_sha,
                media_type: "application/vnd.oci.image.manifest.v1+json".to_owned(),
                compression: Compression::None,
                derivation: None,
                output: None,
                store_path: None,
                nar_hash: None,
                relationships: Vec::new(),
            });
        }
        let (idx_path, idx_size, idx_sha) = write_bundle_file(
            "oci/index.json",
            b"{\"schemaVersion\":2,\"manifests\":[]}\n",
        )?;
        bundle_records.push(ArtifactRecord {
            id: "oci/index".to_owned(),
            kind: ArtifactKind::OciIndex,
            platform: None,
            system_variant: None,
            image: None,
            path: idx_path,
            size_bytes: idx_size,
            sha256: idx_sha,
            media_type: "application/vnd.oci.image.index.v1+json".to_owned(),
            compression: Compression::None,
            derivation: None,
            output: None,
            store_path: None,
            nar_hash: None,
            relationships: Vec::new(),
        });

        let packages = pred_plan
            .packages
            .iter()
            .map(|pkg| PackageResult {
                name: pkg.name.clone(),
                platforms: pkg
                    .platforms
                    .iter()
                    .map(|cell| match &cell.decision {
                        MatrixCell::NotApplicable { rule, reason } => PlatformCell {
                            platform: cell.platform,
                            decision: MatrixCell::NotApplicable {
                                rule: rule.clone(),
                                reason: reason.clone(),
                            },
                        },
                        _ => unreachable!("sample_plan packages are NotApplicable"),
                    })
                    .collect(),
            })
            .collect();

        let manifest = ReleaseManifestV1 {
            schema_version: aos_release_format::RELEASE_MANIFEST_V2.to_owned(),
            release_id: pred_plan.release_id.clone(),
            version: pred_plan.version.clone(),
            release_class: pred_plan.release_class,
            registry: pred_plan.registry.clone(),
            plan_digest: Sha256Digest::of_bytes(&plan_bytes),
            source_commit: pred_plan.source.commit.clone(),
            packages,
            images: image_results,
            artifacts: bundle_records,
        };
        let manifest_digest = Sha256Digest::of_canonical(MANIFEST_DOMAIN, &manifest)?;

        let evidence_req = pred_plan
            .signers
            .iter()
            .find(|req| req.role == SignerRole::ReleaseEvidence)
            .context("predecessor plan lacks ReleaseEvidence signer")?;
        let signing_key = SigningKey::from_bytes(&[9_u8; 32]);
        let pubkey_path = root.join("pred-evidence.pub");
        fs::write(&pubkey_path, signing_key.verifying_key().to_bytes())?;
        let trusted_key_spec = format!("{}={}", evidence_req.key_ids[0], pubkey_path.display());

        let request = SigningRequest {
            schema_version: SIGNING_REQUEST_DOMAIN.to_owned(),
            request_id: "pred-manifest-sig-1".to_owned(),
            nonce: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_owned(),
            registry: pred_plan.registry.clone(),
            release_id: pred_plan.release_id.clone(),
            plan_digest: manifest.plan_digest,
            manifest_digest: Some(manifest_digest),
            role: SignerRole::ReleaseEvidence,
            key_id: evidence_req.key_ids[0].clone(),
            provider_revision: evidence_req.provider_revision.clone(),
            algorithm: SignatureAlgorithm::Ed25519,
            operation: SigningOperation::SignPayload,
            context: SigningContext::Payload {
                artifact_kind: "release-manifest".to_owned(),
            },
            payload_digest: manifest_digest,
            approval_policy_digest: pred_plan.restricted_operator_policy_digest,
        };
        let request_digest = request.digest()?;
        let signature = signing_key.sign(request_digest.as_bytes());
        let response = SignatureResponse {
            schema_version: SIGNATURE_RESPONSE_SCHEMA.to_owned(),
            request_digest,
            role: request.role,
            key_id: request.key_id.clone(),
            provider_revision: request.provider_revision.clone(),
            algorithm: request.algorithm,
            provider_operation_id: "pred-op-1".to_owned(),
            verification_identity: "pred-key-1".to_owned(),
            verification_material_digest: Sha256Digest::of_bytes(
                signing_key.verifying_key().as_bytes(),
            ),
            output_digest: None,
            signature_base64: base64::engine::general_purpose::STANDARD
                .encode(signature.to_bytes()),
        };
        let envelope = ManifestEnvelopeV1 {
            schema_version: MANIFEST_ENVELOPE_V1.to_owned(),
            payload: manifest,
            payload_digest: manifest_digest,
            signatures: vec![ManifestSignature { request, response }],
        };
        fs::write(
            bundle_dir.join("release-manifest.json"),
            canonical::to_vec(&envelope)?,
        )?;

        Ok(SignedPredecessorBundle {
            dir: bundle_dir,
            trusted_key_spec,
            manifest_digest,
        })
    }

    #[test]
    fn predecessor_image_reuse_verifies_signed_bundle_manifest_closure_and_fail_closed_invariants()
    -> Result<()> {
        let mut pred_plan =
            crate::workflow::testing::sample_plan("release-2026.9.0-dev.20260929.1")?;
        let mut plan = crate::workflow::testing::sample_plan("release-2026.10.0-dev.20261001.1")?;
        for target_plan in [&mut pred_plan, &mut plan] {
            for (role, key_id) in [
                (SignerRole::SecureBootDb, "db-1"),
                (SignerRole::KernelModule, "mod-1"),
                (SignerRole::PcrPolicy, "pcr-1"),
            ] {
                target_plan.signers.push(SignerRequirement {
                    role,
                    key_ids: vec![key_id.to_owned()],
                    threshold: 1,
                    provider_revision: "provider-v1".to_owned(),
                });
            }
        }
        let selected_keys = parse_role_keys(&[
            "secure-boot-db=db-1".to_owned(),
            "kernel-module=mod-1".to_owned(),
            "pcr-policy=pcr-1".to_owned(),
        ])?;
        let assembly = fixture_assembly(&plan.release_id, &plan.version);

        let root = tempfile::tempdir()?;
        let signed_bundle =
            write_signed_predecessor_bundle(root.path(), &pred_plan, &assembly, &selected_keys)?;
        // Bind plan.qualification_predecessor to the signed predecessor bundle's exact identity.
        if let Some(pred) = plan.qualification_predecessor.as_mut() {
            pred.release_id = pred_plan.release_id.clone();
            pred.manifest_digest = signed_bundle.manifest_digest;
        }
        let trusted_keys = vec![signed_bundle.trusted_key_spec.clone()];

        // 1. Cryptographically verified predecessor bundle reuses & installs atomically.
        let out_ok = root.path().join("reused-work");
        let reused = try_reuse_predecessor_image(
            &plan,
            &assembly,
            &selected_keys,
            &signed_bundle.dir,
            &trusted_keys,
            &out_ok,
        )?;
        let reused = reused.context("verified predecessor image should be reused")?;
        assert!(reused.manifest.is_file());
        assert_eq!(reused.image_set.artifacts.len(), 11);

        // 2. Bare unverified directory without release-manifest.json fails closed.
        let bare_dir = root.path().join("bare-unverified");
        fs::create_dir_all(&bare_dir)?;
        let out_bare = root.path().join("bare-work");
        let err = try_reuse_predecessor_image(
            &plan,
            &assembly,
            &selected_keys,
            &bare_dir,
            &trusted_keys,
            &out_bare,
        )
        .err()
        .context("bare unverified directory must fail closed")?;
        assert!(err.to_string().contains("release-manifest.json"), "{err:#}");
        assert!(!out_bare.exists());

        // 3. Missing trusted keys fails closed.
        let out_untrusted = root.path().join("untrusted-work");
        assert!(
            try_reuse_predecessor_image(
                &plan,
                &assembly,
                &selected_keys,
                &signed_bundle.dir,
                &[],
                &out_untrusted,
            )
            .is_err()
        );

        // 4. Single-byte unsigned assembly change returns Ok(None) (forces fresh finalization).
        let mut changed_assembly = assembly.clone();
        changed_assembly.sbat_generation += 1;
        let out_changed = root.path().join("changed-work");
        assert!(
            try_reuse_predecessor_image(
                &plan,
                &changed_assembly,
                &selected_keys,
                &signed_bundle.dir,
                &trusted_keys,
                &out_changed,
            )?
            .is_none()
        );
        assert!(!out_changed.exists());

        // 5. Active signing key rotation returns Ok(None) (forces fresh finalization).
        let rotated_keys = parse_role_keys(&[
            "secure-boot-db=db-2".to_owned(),
            "kernel-module=mod-1".to_owned(),
            "pcr-policy=pcr-1".to_owned(),
        ])?;
        let out_rotated = root.path().join("rotated-work");
        assert!(
            try_reuse_predecessor_image(
                &plan,
                &assembly,
                &rotated_keys,
                &signed_bundle.dir,
                &trusted_keys,
                &out_rotated,
            )?
            .is_none()
        );

        // 6. Corrupted predecessor artifact bytes fail closed!
        let uki_path = signed_bundle.dir.join("images/server/x86_64-linux/uki-a");
        let original_uki = fs::read(&uki_path)?;
        fs::write(&uki_path, b"tampered-uki")?;
        let out_corrupt = root.path().join("corrupt-work");
        assert!(
            try_reuse_predecessor_image(
                &plan,
                &assembly,
                &selected_keys,
                &signed_bundle.dir,
                &trusted_keys,
                &out_corrupt,
            )
            .is_err()
        );
        assert!(!out_corrupt.exists());
        fs::write(&uki_path, &original_uki)?;

        // 7. Extra unmanifested file in the bundle fails closed!
        let extra_path = signed_bundle.dir.join("evidence/unlisted.json");
        fs::write(&extra_path, b"{}\n")?;
        let out_extra = root.path().join("extra-work");
        assert!(
            try_reuse_predecessor_image(
                &plan,
                &assembly,
                &selected_keys,
                &signed_bundle.dir,
                &trusted_keys,
                &out_extra,
            )
            .is_err()
        );
        assert!(!out_extra.exists());
        fs::remove_file(&extra_path)?;

        // 8. Symlinked artifact fails closed!
        #[cfg(unix)]
        {
            let external = root.path().join("external-uki");
            fs::write(&external, &original_uki)?;
            fs::remove_file(&uki_path)?;
            std::os::unix::fs::symlink(&external, &uki_path)?;
            let out_symlink = root.path().join("symlink-work");
            assert!(
                try_reuse_predecessor_image(
                    &plan,
                    &assembly,
                    &selected_keys,
                    &signed_bundle.dir,
                    &trusted_keys,
                    &out_symlink,
                )
                .is_err()
            );
            assert!(!out_symlink.exists());
        }
        Ok(())
    }
}
