//! Prepared and finalized registry releases through external SSHSIG providers.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

use anyhow::{Context as _, Result, bail};
use aos_oci_types::CONTAINER_RELEASE_SIDECAR_PATH;
use aos_registry_authoring::provenance::{ProvenanceSignature, ProvenanceSigner};
use aos_registry_authoring::registry::container_stage::prepare_container_stage;
use aos_registry_authoring::registry::release::{
    CanonicalRegistryEntryAuthor, FinalizedRegistryRelease, INTENT_SCHEMA, PrepareRegistryOptions,
    RegistryCommitIdentity, RegistryGitObjectKind, RegistryGitSignature, RegistryGitSigningRequest,
    RegistryObjectSigner, RegistryPackagePublication, RegistryReleaseIntent,
    RegistryReleaseLifecycle, RegistryReleaseTransaction, extract_predecessor_registry_commit_tree,
    require_active_signing_key,
};
use aos_registry_authoring::registry::tuf::{
    MetadataSigningIdentity, MetadataSigningRequest, RegistryMetadataSigner,
};
use aos_registry_authoring::registry_ops::{
    ContainerReleaseAttachment, load_container_release_attachment, local_registry_name,
};
use aos_registry_client::config::ApmConfig;
use aos_registry_client::registry::support::SupportSectionWrite;
use aos_registry_client::types::ProfileScope;
use aos_registry_format::provenance::DSSE_SIGNATURE_NAMESPACE;
use aos_registry_format::tuf::REGISTRY_METADATA_SIGNATURE_NAMESPACE;
use aos_release_format::build::BuildReportV1;
use aos_release_format::canonical;
use aos_release_format::catalog::{
    RELEASE_CATALOG_SIGNATURE_NAMESPACE, SignedReleaseCatalogV1, catalog_path,
};
use aos_release_format::digest::Sha256Digest;
use aos_release_format::plan::ReleasePlan;
use aos_release_format::signing::{
    SIGNING_REQUEST_DOMAIN, SignatureAlgorithm, SignerRequirement, SignerRole, SigningContext,
    SigningOperation, SigningRequest,
};

use crate::options::{ReleaseFinalizeRegistryArgs, ReleasePrepareRegistryArgs};

use super::{capture, container_binding};
use aos_release_coordinator::signer::ExternalSigner;

/// Authors every planned entry once and emits its exact review transaction.
pub(super) async fn prepare(
    args: &ReleasePrepareRegistryArgs,
    printer: &aos_cli_ui::output::Printer,
) -> Result<()> {
    require_new_path(&args.transaction, "registry transaction")?;
    let (plan, report, plan_digest) = load_release_inputs(&args.plan, &args.build_report)?;
    let container_release = load_container_release_attachment(
        &semver::Version::parse(&plan.version).context("parsing planned release version")?,
        args.container_release.as_deref(),
        args.container_signature_input.as_deref(),
    )?;
    if let Some(attachment) = &container_release {
        container_binding::validate(&attachment.release, &plan)?;
    }
    if container_release.is_none() && args.container_repository.is_some() {
        bail!("container repository requires a signed container release and complete layout");
    }
    let container_graph = match (&container_release, &args.container_layout) {
        (Some(attachment), Some(layout)) => Some(prepare_container_stage(
            layout,
            args.container_repository
                .as_deref()
                .unwrap_or(&attachment.release.identity.image),
            &attachment.release,
        )?),
        (Some(_), None) => {
            bail!("container release preparation requires its complete --container-layout")
        }
        (None, Some(_)) => bail!("container layout requires a signed container release"),
        (None, None) => None,
    };

    let provenance_key = read_key_spec(&args.provenance_key, "provenance")?;
    require_active_signing_key(&args.source_registry, &provenance_key.0, &provenance_key.1)?;
    let provenance_requirement =
        signer_requirement(&plan, SignerRole::Provenance, &provenance_key.0)?;
    let external = ExternalSigner::resolve(
        args.signer_executable.as_deref(),
        args.signer_config.as_deref(),
        Duration::from_secs(args.signer_timeout_seconds),
    )?;
    let signer = ReleaseRegistrySigner {
        external,
        plan: &plan,
        plan_digest,
        role: SignerRole::Provenance,
        requirement: provenance_requirement,
        key: provenance_key,
        verification_identity: &args.provenance_verification_identity,
        seen_nonces: Mutex::new(BTreeSet::new()),
    };

    let registry_key = read_key_spec(&args.registry_key, "registry catalog metadata")?;
    require_active_signing_key(&args.source_registry, &registry_key.0, &registry_key.1)?;
    let registry_requirement = signer_requirement(&plan, SignerRole::Registry, &registry_key.0)?;
    let mut metadata_signer = ReleaseRegistrySigner {
        external: ExternalSigner::resolve(
            args.signer_executable.as_deref(),
            args.signer_config.as_deref(),
            Duration::from_secs(args.signer_timeout_seconds),
        )?,
        plan: &plan,
        plan_digest,
        role: SignerRole::Registry,
        requirement: registry_requirement,
        key: registry_key,
        verification_identity: &args.registry_verification_identity,
        seen_nonces: Mutex::new(BTreeSet::new()),
    };

    let intent = registry_intent(&plan, &report, plan_digest)?;
    let publications = publication_map(&plan)?;
    let expected_nars = expected_nar_map(&report);
    let config = ApmConfig::load(ProfileScope::User)?;
    // Hub destinations are owner/name pairs; local authoring uses the name
    // committed in the source registry's manifest.
    let authoring_registry = local_registry_name(&args.source_registry)?;
    require_new_path(&args.output, "prepared registry")?;
    let output_parent = args
        .output
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(output_parent)?;
    let staging = tempfile::Builder::new()
        .prefix(".tmp-registry-")
        .tempdir_in(output_parent)?;
    let staged_output = staging.path().join("prepared");

    let predecessor_registry = if !args.no_delta_reuse
        && let Some(bundle) = args.predecessor_bundle.as_deref()
    {
        Some(materialize_verified_predecessor_registry(
            &plan,
            bundle,
            &args.predecessor_trusted_keys,
            staging.path(),
        )?)
    } else {
        None
    };

    let (transaction, prepared) = {
        let mut author = CanonicalRegistryEntryAuthor::new(
            &config,
            &authoring_registry,
            &publications,
            &intent.entries,
            &signer,
            printer,
        )
        .with_expected_nars(expected_nars);
        intent
            .prepare_with_options(
                &args.source_registry,
                &staged_output,
                &mut author,
                Some(&mut metadata_signer),
                PrepareRegistryOptions {
                    container_release: container_release
                        .as_ref()
                        .map(|attachment| attachment.canonical_bytes.as_slice()),
                    container_graph: container_graph.as_ref(),
                    predecessor_registry: predecessor_registry.as_deref(),
                    authoring_concurrency: None,
                },
            )
            .await?
    };
    fs::File::open(&staged_output)?.sync_all()?;
    rustix::fs::renameat_with(
        rustix::fs::CWD,
        &staged_output,
        rustix::fs::CWD,
        &args.output,
        rustix::fs::RenameFlags::NOREPLACE,
    )
    .with_context(|| format!("installing prepared registry {}", args.output.display()))?;
    fs::File::open(output_parent)?.sync_all()?;
    let transaction_bytes = canonical::to_vec(&transaction)?;
    crate::write_new_file(&args.transaction, &transaction_bytes)?;

    if printer.json_if_active(&serde_json::json!({
        "schema_version": "aos.release.registry-preparation-result/v1",
        "registry": prepared.registry,
        "release": prepared.release,
        "entry_count": prepared.entry_count,
        "surfaces": prepared.surfaces,
        "directory": args.output,
        "transaction": args.transaction,
    })) {
        return Ok(());
    }
    printer.success(&format!(
        "Prepared {} registry entries for transaction review",
        prepared.entry_count
    ));
    Ok(())
}

/// Verifies a reviewed prepared tree and creates one signed commit and tag.
pub(super) async fn finalize(
    args: &ReleaseFinalizeRegistryArgs,
    printer: &aos_cli_ui::output::Printer,
) -> Result<()> {
    require_new_path(&args.result, "registry finalization result")?;
    let (plan, report, plan_digest) = load_release_inputs(&args.plan, &args.build_report)?;
    let transaction_bytes = capture::control_file(&args.transaction, "registry transaction")?;
    canonical::require_canonical(&transaction_bytes, "registry transaction")?;
    let transaction: RegistryReleaseTransaction =
        canonical::from_slice(&transaction_bytes, "registry transaction")?;
    validate_transaction_binding(&transaction, &plan, &report, plan_digest)?;

    let container_release = load_container_release_attachment(
        &semver::Version::parse(&plan.version).context("parsing planned release version")?,
        args.container_release.as_deref(),
        args.container_signature_input.as_deref(),
    )?;
    if let Some(attachment) = &container_release {
        container_binding::validate(&attachment.release, &plan)?;
    }
    validate_prepared_container(&args.prepared_registry, container_release.as_ref())?;

    let mut finalized = if let Some(finalized) =
        RegistryReleaseLifecycle::resume_transaction(&transaction, &args.prepared_registry).await?
    {
        finalized
    } else {
        let mut signer = resolve_registry_signer(args, &plan, plan_digest)?;
        let prepared = transaction.verify_prepared(&args.prepared_registry)?;
        let identity = RegistryCommitIdentity {
            name: args.git_name.clone(),
            email: args.git_email.clone(),
            unix_seconds: args.git_unix_seconds,
            offset_minutes: args.git_offset_minutes,
        };
        let mut finalized = prepared.finalize(&identity, &mut signer).await?;
        emit_signed_release_catalog(
            &args.prepared_registry,
            args.cache_dir.as_deref(),
            args.predecessor_catalog.as_deref(),
            &plan,
            &mut finalized,
            &mut signer,
        )
        .await?;
        finalized
    };

    // Ensure resumed transactions also carry the signed release catalog when
    // resuming from a pre-catalog interruption.
    let expected_catalog_path = catalog_path(plan.release_class, &plan.version);
    if !finalized
        .static_surface
        .iter()
        .any(|file| file.path == expected_catalog_path)
    {
        let mut signer = resolve_registry_signer(args, &plan, plan_digest)?;
        emit_signed_release_catalog(
            &args.prepared_registry,
            args.cache_dir.as_deref(),
            args.predecessor_catalog.as_deref(),
            &plan,
            &mut finalized,
            &mut signer,
        )
        .await?;
    }
    let result = canonical::to_vec(&finalized)?;
    crate::write_new_file(&args.result, &result)?;

    if printer.json_if_active(&serde_json::json!({
        "schema_version": "aos.release.registry-finalization-result/v1",
        "registry": finalized.registry,
        "release": finalized.release,
        "commit": finalized.commit,
        "tag_object": finalized.tag_object,
        "entry_count": transaction.entries.len(),
        "directory": args.prepared_registry,
        "result": args.result,
    })) {
        return Ok(());
    }
    printer.success(&format!(
        "Finalized {} registry entries in signed commit {}",
        transaction.entries.len(),
        finalized.commit
    ));
    Ok(())
}

fn load_release_inputs(
    plan_path: &Path,
    report_path: &Path,
) -> Result<(ReleasePlan, BuildReportV1, Sha256Digest)> {
    let plan_bytes = capture::control_file(plan_path, "release plan")?;
    canonical::require_canonical(&plan_bytes, "release plan")?;
    let plan: ReleasePlan = canonical::from_slice(&plan_bytes, "release plan")?;
    plan.validate()?;
    let plan_digest = Sha256Digest::of_bytes(&plan_bytes);

    let report_bytes = capture::control_file(report_path, "build report")?;
    canonical::require_canonical(&report_bytes, "build report")?;
    let report: BuildReportV1 = canonical::from_slice(&report_bytes, "build report")?;
    report.validate(&plan, plan_digest)?;

    Ok((plan, report, plan_digest))
}

pub(crate) fn registry_intent(
    plan: &ReleasePlan,
    report: &BuildReportV1,
    plan_digest: Sha256Digest,
) -> Result<RegistryReleaseIntent> {
    let planned_support =
        SupportSectionWrite::from_policy(&plan.version, &plan.qualification.support)?;
    let entries =
        super::registry_entries::from_build(&plan.packages, &report.outputs, &report.sources)?;

    Ok(RegistryReleaseIntent {
        schema: INTENT_SCHEMA.to_string(),
        registry: plan.registry.clone(),
        base_commit: plan.registry_base_commit.clone(),
        release: plan.version.clone(),
        plan_digest: plan_digest.to_string(),
        entries,
        support: planned_support,
    })
}

/// Upper bound on prepared container release sidecar documents.
const MAX_CONTAINER_SIDECAR_BYTES: usize = 4 * 1024 * 1024;

fn validate_prepared_container(
    prepared_registry: &Path,
    attachment: Option<&ContainerReleaseAttachment>,
) -> Result<()> {
    let path = prepared_registry.join(CONTAINER_RELEASE_SIDECAR_PATH);
    let existing = aos_fs::read_regular_optional(
        &path,
        aos_fs::RegularReadOptions::nofollow(MAX_CONTAINER_SIDECAR_BYTES),
    )
    .with_context(|| format!("reading prepared container sidecar {}", path.display()))?;
    match (attachment, existing) {
        (Some(attachment), Some(bytes)) if bytes == attachment.canonical_bytes => Ok(()),
        (Some(_), Some(_)) => bail!("prepared container sidecar differs from its reviewed input"),
        (Some(_), None) => bail!("prepared container sidecar is missing: {}", path.display()),
        (None, None) => Ok(()),
        (None, Some(_)) => bail!("prepared registry contains an unexpected container sidecar"),
    }
}

fn require_new_path(path: &Path, description: &str) -> Result<()> {
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => {
            Err(error).with_context(|| format!("checking {description} {}", path.display()))
        }
        Ok(_) => bail!("{description} already exists: {}", path.display()),
    }
}

pub(crate) fn validate_transaction_binding(
    transaction: &RegistryReleaseTransaction,
    plan: &ReleasePlan,
    report: &BuildReportV1,
    plan_digest: Sha256Digest,
) -> Result<()> {
    if transaction.registry != plan.registry
        || transaction.base_commit != plan.registry_base_commit
        || transaction.release != plan.version
        || transaction.plan_digest != plan_digest.to_string()
    {
        bail!("registry transaction identity differs from its release plan");
    }
    // The support tables a release may write are fixed by its version and
    // its frozen contract; the transaction must state exactly those.
    let planned_support =
        SupportSectionWrite::from_policy(&plan.version, &plan.qualification.support)?;
    if transaction.support != planned_support {
        bail!("registry transaction support tables differ from the release plan's contract");
    }
    if transaction.entries
        != super::registry_entries::from_build(&plan.packages, &report.outputs, &report.sources)?
    {
        bail!("registry transaction differs from the frozen package artifacts");
    }
    Ok(())
}

fn publication_map(plan: &ReleasePlan) -> Result<BTreeMap<String, RegistryPackagePublication>> {
    Ok(plan
        .packages
        .iter()
        .filter_map(|package| {
            package.publication.as_ref().map(|publication| {
                (
                    package.name.clone(),
                    RegistryPackagePublication {
                        description: publication.description.clone(),
                        homepage: publication.homepage.clone(),
                        license_expression: publication.license_expression.clone(),
                        maintainers: publication.maintainers.clone(),
                    },
                )
            })
        })
        .collect())
}

fn signer_requirement<'a>(
    plan: &'a ReleasePlan,
    role: SignerRole,
    key_id: &str,
) -> Result<&'a SignerRequirement> {
    let requirement = plan
        .signers
        .iter()
        .find(|requirement| requirement.role == role)
        .with_context(|| format!("release plan lacks {role:?} signer policy"))?;
    if requirement.threshold != 1 || requirement.key_ids.as_slice() != [key_id] {
        bail!("{role:?} format requires one exact key and a threshold of one");
    }
    Ok(requirement)
}

fn read_key_spec(spec: &str, role: &str) -> Result<(String, String)> {
    let parsed = aos_crypto::key_spec::parse_key_spec(spec)
        .with_context(|| format!("{role} key must use nonempty KEY_ID=PATH"))?;
    let (key_id, path) = (parsed.key_id, parsed.path);
    let bytes = capture::control_file(Path::new(path), &format!("{role} public key"))?;
    let trust_line = std::str::from_utf8(&bytes)
        .with_context(|| format!("{role} public key is not UTF-8"))?
        .trim()
        .to_string();
    let (_, algorithm, _) = aos_registry_client::security::parse_signing_key(&trust_line)?;
    if algorithm != "Ed25519" {
        bail!("{role} public key must be Ed25519");
    }
    Ok((key_id.to_string(), trust_line))
}

fn expected_nar_map(report: &BuildReportV1) -> BTreeMap<String, (String, u64)> {
    report
        .outputs
        .iter()
        .map(|output| {
            (
                output.store_path.clone(),
                (output.nar_hash.clone(), output.nar_size),
            )
        })
        .collect()
}

/// Cryptographically verifies a predecessor release bundle offline and
/// materializes its finalized registry commit tree into a temporary directory
/// under `staging_dir` for fail-closed reuse during `prepare-registry`.
///
/// Unverified bare directories without a valid signed `release-manifest.json`
/// are rejected fail-closed. Only regular Git blobs under the registry
/// metadata, catalog, store graph, provenance, and transparency trees are
/// extracted.
fn materialize_verified_predecessor_registry(
    plan: &ReleasePlan,
    bundle: &Path,
    trusted_key_specs: &[String],
    staging_dir: &Path,
) -> Result<PathBuf> {
    if trusted_key_specs.is_empty() {
        bail!(
            "verifying predecessor bundle {} requires --predecessor-trusted-key",
            bundle.display()
        );
    }
    let manifest_path = bundle.join("release-manifest.json");
    let manifest_meta = fs::symlink_metadata(&manifest_path).with_context(|| {
        format!(
            "predecessor bundle {} lacks release-manifest.json; unverified bare directories are rejected",
            bundle.display()
        )
    })?;
    if !manifest_meta.file_type().is_file() {
        bail!(
            "predecessor bundle manifest {} must be a regular file",
            manifest_path.display()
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

    let verified_files: BTreeMap<&str, (u64, Sha256Digest)> = captured
        .files
        .iter()
        .map(|file| (file.path.as_str(), (file.size_bytes, file.sha256)))
        .collect();
    let finalization_rel = "evidence/registry-finalization.json";
    let &(expected_size, expected_sha256) = verified_files
        .get(finalization_rel)
        .with_context(|| format!("verified predecessor bundle lacks {finalization_rel}"))?;
    let finalization_path = bundle.join(finalization_rel);
    let finalization_bytes =
        capture::control_file(&finalization_path, "predecessor registry finalization")?;
    if u64::try_from(finalization_bytes.len())? != expected_size
        || Sha256Digest::of_bytes(&finalization_bytes) != expected_sha256
    {
        bail!("predecessor {finalization_rel} changed after manifest verification");
    }
    canonical::require_canonical(&finalization_bytes, "predecessor registry finalization")?;
    let finalized: FinalizedRegistryRelease =
        canonical::from_slice(&finalization_bytes, "predecessor registry finalization")?;
    if finalized.registry != plan.registry {
        bail!(
            "predecessor registry finalization belongs to {}, not {}",
            finalized.registry,
            plan.registry
        );
    }

    let objects_dir = bundle.join("registry").join("objects");
    let tree_dir = staging_dir.join("predecessor-tree");
    extract_predecessor_registry_commit_tree(&objects_dir, &finalized.commit, &tree_dir)?;
    Ok(tree_dir)
}

struct ReleaseRegistrySigner<'a> {
    external: ExternalSigner,
    plan: &'a ReleasePlan,
    plan_digest: Sha256Digest,
    role: SignerRole,
    requirement: &'a SignerRequirement,
    key: (String, String),
    verification_identity: &'a str,
    seen_nonces: Mutex<BTreeSet<String>>,
}

fn resolve_registry_signer<'a>(
    args: &'a ReleaseFinalizeRegistryArgs,
    plan: &'a ReleasePlan,
    plan_digest: Sha256Digest,
) -> Result<ReleaseRegistrySigner<'a>> {
    let registry_key = read_key_spec(&args.registry_key, "registry")?;
    require_active_signing_key(&args.prepared_registry, &registry_key.0, &registry_key.1)?;
    let registry_requirement = signer_requirement(plan, SignerRole::Registry, &registry_key.0)?;
    let external = ExternalSigner::resolve(
        args.signer_executable.as_deref(),
        args.signer_config.as_deref(),
        Duration::from_secs(args.signer_timeout_seconds),
    )?;
    Ok(ReleaseRegistrySigner {
        external,
        plan,
        plan_digest,
        role: SignerRole::Registry,
        requirement: registry_requirement,
        key: registry_key,
        verification_identity: &args.registry_verification_identity,
        seen_nonces: Mutex::new(BTreeSet::new()),
    })
}

async fn emit_signed_release_catalog(
    prepared_registry: &Path,
    cache_dir: Option<&Path>,
    predecessor_catalog: Option<&Path>,
    plan: &ReleasePlan,
    finalized: &mut aos_registry_authoring::registry::release::FinalizedRegistryRelease,
    signer: &mut ReleaseRegistrySigner<'_>,
) -> Result<()> {
    let predecessor_docs = match predecessor_catalog {
        Some(path) => crate::release_catalog::load_verified_predecessor_docs(
            path,
            prepared_registry,
            &plan.registry,
            std::slice::from_ref(&signer.key.1),
        )?,
        None => BTreeMap::new(),
    };
    let catalog = crate::release_catalog::build_release_catalog_from_local_tree_with_predecessor(
        prepared_registry,
        cache_dir,
        &predecessor_docs,
        &plan.registry,
        &plan.release_id,
        &plan.version,
        plan.release_class,
        &finalized.commit,
    )?;
    let payload_bytes = catalog.canonical_bytes()?;
    let signature = signer.sign_release_catalog(&payload_bytes).await?;
    let signed = SignedReleaseCatalogV1::from_signature(catalog, signature)?;
    let surface_file = crate::release_catalog::write_signed_release_catalog_to_git_dir(
        prepared_registry,
        &signed,
    )?;
    if !finalized
        .static_surface
        .iter()
        .any(|file| file.path == surface_file.path)
    {
        finalized.static_surface.push(surface_file);
        finalized
            .static_surface
            .sort_by(|left, right| left.path.cmp(&right.path));
    }
    Ok(())
}

impl ReleaseRegistrySigner<'_> {
    async fn sign_release_catalog(&mut self, payload: &[u8]) -> Result<String> {
        let signing_request = self.request(
            SignerRole::Registry,
            payload,
            SigningOperation::SignPayload,
            SigningContext::Payload {
                artifact_kind: "release-catalog".to_string(),
            },
        )?;
        let (_, armored_signature) = self
            .external
            .sign_sshsig(
                &signing_request,
                payload,
                &self.key.1,
                RELEASE_CATALOG_SIGNATURE_NAMESPACE,
                self.verification_identity,
            )
            .await?;
        Ok(armored_signature)
    }

    fn fresh_nonce(&self) -> Result<String> {
        let mut seen = self
            .seen_nonces
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        aos_crypto::nonce::try_unique_random_hex::<32>(&mut seen)
            .context("could not allocate a unique registry signer nonce")
    }

    fn request(
        &self,
        role: SignerRole,
        payload: &[u8],
        operation: SigningOperation,
        context: SigningContext,
    ) -> Result<SigningRequest> {
        if role != self.role || !matches!(role, SignerRole::Provenance | SignerRole::Registry) {
            bail!("registry operation requested an unavailable signer role");
        }
        let nonce = self.fresh_nonce()?;
        Ok(SigningRequest {
            schema_version: SIGNING_REQUEST_DOMAIN.to_string(),
            request_id: format!("registry-{}", &nonce[..24]),
            nonce,
            registry: self.plan.registry.clone(),
            release_id: self.plan.release_id.clone(),
            plan_digest: self.plan_digest,
            manifest_digest: None,
            role,
            key_id: self.key.0.clone(),
            provider_revision: self.requirement.provider_revision.clone(),
            algorithm: SignatureAlgorithm::SshsigEd25519,
            operation,
            context,
            payload_digest: Sha256Digest::of_bytes(payload),
            approval_policy_digest: self.plan.restricted_operator_policy_digest,
        })
    }
}

#[async_trait::async_trait]
impl ProvenanceSigner for ReleaseRegistrySigner<'_> {
    fn key_id(&self) -> &str {
        &self.key.0
    }

    fn trusted_key_line(&self) -> Option<&str> {
        Some(&self.key.1)
    }

    async fn sign_provenance(&self, payload: &[u8]) -> Result<ProvenanceSignature> {
        let request = self.request(
            SignerRole::Provenance,
            payload,
            SigningOperation::SignPayload,
            SigningContext::Payload {
                artifact_kind: "package-provenance-dsse".to_string(),
            },
        )?;
        let (response, armored_signature) = self
            .external
            .sign_sshsig(
                &request,
                payload,
                &self.key.1,
                DSSE_SIGNATURE_NAMESPACE,
                self.verification_identity,
            )
            .await?;
        Ok(ProvenanceSignature {
            key_id: response.key_id,
            provider_operation_id: response.provider_operation_id,
            armored_signature,
        })
    }
}

#[async_trait::async_trait]
impl RegistryMetadataSigner for ReleaseRegistrySigner<'_> {
    fn signing_identities(&self) -> Vec<MetadataSigningIdentity> {
        vec![MetadataSigningIdentity {
            key_id: self.key.0.clone(),
            key: self.key.1.clone(),
            role_key: true,
        }]
    }

    async fn sign_metadata(&mut self, request: MetadataSigningRequest) -> Result<String> {
        let (catalog_registry, _, _) =
            aos_registry_client::security::parse_signing_key(&self.key.1)?;
        if request.registry != catalog_registry
            || request.release != self.plan.version
            || request.key_id != self.key.0
        {
            bail!("catalog metadata signing request differs from the frozen registry authority");
        }
        let signing_request = self.request(
            SignerRole::Registry,
            &request.payload,
            SigningOperation::SignPayload,
            SigningContext::CatalogTuf {
                catalog_registry: request.registry,
                metadata_role: request.role,
                metadata_version: request.version,
            },
        )?;
        let (_, signature) = self
            .external
            .sign_sshsig(
                &signing_request,
                &request.payload,
                &self.key.1,
                REGISTRY_METADATA_SIGNATURE_NAMESPACE,
                self.verification_identity,
            )
            .await?;
        Ok(signature)
    }
}

#[async_trait::async_trait]
impl RegistryObjectSigner for ReleaseRegistrySigner<'_> {
    async fn sign_git_object(
        &mut self,
        request: RegistryGitSigningRequest,
    ) -> Result<RegistryGitSignature> {
        if request.registry != self.plan.registry
            || request.release != self.plan.version
            || request.plan_digest != self.plan_digest.to_string()
            || request.payload_digest != Sha256Digest::of_bytes(&request.payload).to_string()
        {
            bail!("registry Git signing request differs from the frozen release");
        }
        let object_kind = match request.kind {
            RegistryGitObjectKind::Commit => "commit",
            RegistryGitObjectKind::Tag => "tag",
        };
        let signing_request = self.request(
            SignerRole::Registry,
            &request.payload,
            SigningOperation::SignGitObject,
            SigningContext::Git {
                object_kind: object_kind.to_string(),
            },
        )?;
        let (response, armored_signature) = self
            .external
            .sign_sshsig(
                &signing_request,
                &request.payload,
                &self.key.1,
                "git",
                self.verification_identity,
            )
            .await?;
        Ok(RegistryGitSignature {
            kind: request.kind,
            payload_digest: request.payload_digest,
            key_id: response.key_id,
            provider_operation_id: response.provider_operation_id,
            armored_signature,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    use aos_registry_authoring::registry::release::RegistrySurfaceDigests;
    use aos_release_format::artifact::{
        ArtifactKind, ArtifactRecord, ArtifactRelation, ArtifactRelationship, BundlePath,
        Compression, ImageArtifactIdentity,
    };
    use aos_release_format::manifest::{
        FinalArtifactSet, ImageResult, MANIFEST_DOMAIN, MANIFEST_ENVELOPE_V1, ManifestEnvelopeV1,
        ManifestSignature, PackageResult, ReleaseManifestV1,
    };
    use aos_release_format::plan::PlatformCell;
    use aos_release_format::platform::MatrixCell;
    use aos_release_format::release_tests::QualificationPredecessor;
    use aos_release_format::signing::SignatureResponse;
    use base64::Engine as _;
    use ed25519_dalek::{Signer as _, SigningKey};

    fn git_stdout(dir: &Path, args: &[&str]) -> Result<String> {
        let output = Command::new("git")
            .current_dir(dir)
            .args(args)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .output()
            .with_context(|| format!("running git {:?}", args))?;
        if !output.status.success() {
            bail!(
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&output.stderr)
            );
        }
        Ok(String::from_utf8(output.stdout)?.trim().to_owned())
    }

    fn copy_dir_recursive(src: &Path, dst: &Path) -> Result<()> {
        fs::create_dir_all(dst)?;
        for entry in fs::read_dir(src)? {
            let entry = entry?;
            let path = entry.path();
            let target = dst.join(entry.file_name());
            if path.is_dir() {
                copy_dir_recursive(&path, &target)?;
            } else {
                fs::copy(&path, &target)?;
            }
        }
        Ok(())
    }

    fn collect_bundle_records(
        bundle_dir: &Path,
        dir: &Path,
        kind: ArtifactKind,
        records: &mut Vec<ArtifactRecord>,
    ) -> Result<()> {
        let mut entries: Vec<_> = fs::read_dir(dir)?.collect::<std::io::Result<Vec<_>>>()?;
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            let path = entry.path();
            if path.is_dir() {
                collect_bundle_records(bundle_dir, &path, kind, records)?;
            } else {
                let rel = path
                    .strip_prefix(bundle_dir)?
                    .to_string_lossy()
                    .into_owned();
                let bytes = fs::read(&path)?;
                records.push(ArtifactRecord {
                    id: format!("registry/{}", Sha256Digest::of_bytes(rel.as_bytes()).hex()),
                    kind,
                    platform: None,
                    system_variant: None,
                    image: None,
                    path: BundlePath::parse(rel)?,
                    size_bytes: u64::try_from(bytes.len())?,
                    sha256: Sha256Digest::of_bytes(&bytes),
                    media_type: "application/octet-stream".to_owned(),
                    compression: Compression::None,
                    derivation: None,
                    output: None,
                    store_path: None,
                    nar_hash: None,
                    relationships: Vec::new(),
                });
            }
        }
        Ok(())
    }

    #[test]
    fn materialize_verified_predecessor_registry_extracts_verified_bundle_and_fails_closed()
    -> Result<()> {
        let temp = tempfile::tempdir()?;

        // 1. Build a real SHA-256 Git registry commit representing the predecessor release.
        let pred_repo_dir = temp.path().join("pred-repo");
        fs::create_dir(&pred_repo_dir)?;
        git_stdout(
            &pred_repo_dir,
            &["init", "--object-format=sha256", "-b", "master"],
        )?;
        git_stdout(&pred_repo_dir, &["config", "user.name", "AOS Test"])?;
        git_stdout(
            &pred_repo_dir,
            &["config", "user.email", "test@example.invalid"],
        )?;
        git_stdout(&pred_repo_dir, &["config", "commit.gpgsign", "false"])?;
        fs::write(
            pred_repo_dir.join("registry.toml"),
            b"[registry]\nname = \"main\"\n",
        )?;
        fs::write(pred_repo_dir.join("keys.toml"), b"active = []\n")?;
        fs::create_dir_all(pred_repo_dir.join("packages/a"))?;
        fs::write(
            pred_repo_dir.join("packages/a/alpha.toml"),
            b"[package]\nname = \"alpha\"\n",
        )?;
        fs::create_dir_all(pred_repo_dir.join("store/00"))?;
        fs::write(
            pred_repo_dir.join("store/00/00000000000000000000000000000000"),
            b"nar:sha256:1b8m6vizwgzrbq6ks7yk3pnjnj91xbcrz0v6dyqgxqkj3ka2lkfy:128\n",
        )?;
        fs::create_dir_all(pred_repo_dir.join("provenance/a/alpha/x86_64-linux"))?;
        fs::write(
            pred_repo_dir.join("provenance/a/alpha/x86_64-linux/test.intoto.jsonl"),
            b"{}\n",
        )?;
        fs::create_dir_all(pred_repo_dir.join("transparency"))?;
        fs::write(
            pred_repo_dir.join("transparency/package-provenance.jsonl"),
            b"{}\n",
        )?;
        git_stdout(&pred_repo_dir, &["add", "."])?;
        git_stdout(&pred_repo_dir, &["commit", "-m", "predecessor release"])?;
        let commit_hex = git_stdout(&pred_repo_dir, &["rev-parse", "HEAD"])?;

        // 2. Assemble a signed predecessor bundle with `evidence/registry-finalization.json`
        //    and `registry/objects/`.
        let pred_plan = crate::workflow::testing::sample_plan("release-2026.9.0-dev.20260929.1")?;
        let pred_plan_bytes = canonical::to_vec(&pred_plan)?;
        let pred_plan_digest = Sha256Digest::of_bytes(&pred_plan_bytes);

        let bundle_dir = temp.path().join("predecessor-bundle");
        fs::create_dir_all(bundle_dir.join("evidence"))?;
        fs::write(bundle_dir.join("release-plan.json"), &pred_plan_bytes)?;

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

        let empty_digest = format!("sha256:{}", "0".repeat(64));
        let finalized = FinalizedRegistryRelease {
            registry: pred_plan.registry.clone(),
            release: pred_plan.version.clone(),
            plan_digest: pred_plan_digest.to_string(),
            commit: commit_hex.clone(),
            tag_object: commit_hex,
            signer_key_ids: vec!["registry-1".to_owned()],
            provider_operation_ids: vec!["op-1".to_owned()],
            surfaces: RegistrySurfaceDigests {
                catalog: empty_digest.clone(),
                store_graph: empty_digest.clone(),
                policy: empty_digest,
            },
            static_surface: Vec::new(),
            source_branch: "maintainer/release-2026.9.0-dev.20260929.1".to_owned(),
            container: None,
            full_pack: None,
            full_packs: Vec::new(),
            deltas: Vec::new(),
        };
        let finalization_bytes = canonical::to_vec(&finalized)?;
        fs::write(
            bundle_dir.join("evidence/registry-finalization.json"),
            &finalization_bytes,
        )?;
        copy_dir_recursive(
            &pred_repo_dir.join(".git/objects"),
            &bundle_dir.join("registry/objects"),
        )?;

        let mut records = vec![
            ArtifactRecord {
                id: "control/release-plan".to_owned(),
                kind: ArtifactKind::ReleasePlan,
                platform: None,
                system_variant: None,
                image: None,
                path: BundlePath::parse("release-plan.json")?,
                size_bytes: u64::try_from(pred_plan_bytes.len())?,
                sha256: pred_plan_digest,
                media_type: "application/json".to_owned(),
                compression: Compression::None,
                derivation: None,
                output: None,
                store_path: None,
                nar_hash: None,
                relationships: Vec::new(),
            },
            ArtifactRecord {
                id: "provenance/registry-finalization".to_owned(),
                kind: ArtifactKind::Provenance,
                platform: None,
                system_variant: None,
                image: None,
                path: BundlePath::parse("evidence/registry-finalization.json")?,
                size_bytes: u64::try_from(finalization_bytes.len())?,
                sha256: Sha256Digest::of_bytes(&finalization_bytes),
                media_type: "application/vnd.aos.registry-finalization.v1+json".to_owned(),
                compression: Compression::None,
                derivation: None,
                output: None,
                store_path: None,
                nar_hash: None,
                relationships: Vec::new(),
            },
        ];

        // Populate planned image matrix cells and OCI records to satisfy `verify_release`.
        let mut image_results = Vec::new();
        for planned_image in &pred_plan.images {
            let mut result_cells = Vec::new();
            for cell in &planned_image.platforms {
                match &cell.decision {
                    MatrixCell::Artifact {
                        artifact: planned_set,
                    } => {
                        let planned_art = &planned_set.artifacts[0];
                        let contract_id = format!(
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
                        records.push(ArtifactRecord {
                            id: contract_id.clone(),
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
                            b"logical-disk-bytes",
                        )?;
                        records.push(ArtifactRecord {
                            id: planned_art.id.clone(),
                            kind: ArtifactKind::Image,
                            platform: Some(cell.platform),
                            system_variant: Some(planned_image.system_variant.clone()),
                            image: Some(ImageArtifactIdentity {
                                contract_schema:
                                    aos_image_finalizer::result::FINALIZED_IMAGE_SET_V1.to_owned(),
                                contract_artifact: contract_id.clone(),
                                role: aos_image_finalizer::result::FinalizedImageKind::LogicalDisk
                                    .publication()
                                    .role,
                            }),
                            path: p,
                            size_bytes: s,
                            sha256: h,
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

        for linux_platform in aos_release_format::platform::Platform::LINUX {
            let (oci_path, oci_size, oci_sha) = write_bundle_file(
                &format!("oci/{linux_platform}.json"),
                b"{\"schemaVersion\":2}\n",
            )?;
            records.push(ArtifactRecord {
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
        records.push(ArtifactRecord {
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

        collect_bundle_records(
            &bundle_dir,
            &bundle_dir.join("registry/objects"),
            ArtifactKind::RegistryObject,
            &mut records,
        )?;
        records.sort_by(|left, right| left.id.cmp(&right.id));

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
            plan_digest: pred_plan_digest,
            source_commit: pred_plan.source.commit.clone(),
            packages,
            images: image_results,
            artifacts: records,
        };
        let manifest_digest = Sha256Digest::of_canonical(MANIFEST_DOMAIN, &manifest)?;

        let evidence_req = pred_plan
            .signers
            .iter()
            .find(|req| req.role == SignerRole::ReleaseEvidence)
            .context("predecessor plan lacks ReleaseEvidence signer")?;
        let signing_key = SigningKey::from_bytes(&[55_u8; 32]);
        let pub_path = temp.path().join("release-evidence.pub");
        fs::write(&pub_path, signing_key.verifying_key().to_bytes())?;
        let trusted_key_spec = format!("{}={}", evidence_req.key_ids[0], pub_path.display());

        let request = SigningRequest {
            schema_version: SIGNING_REQUEST_DOMAIN.to_owned(),
            request_id: "pred-manifest-sig-1".to_owned(),
            nonce: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_owned(),
            registry: pred_plan.registry.clone(),
            release_id: pred_plan.release_id.clone(),
            plan_digest: pred_plan_digest,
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
            schema_version: "aos.release.signature-response/v1".to_owned(),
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

        // 3. Verify valid extraction succeeds and produces all expected surfaces.
        let mut next_plan =
            crate::workflow::testing::sample_plan("release-2026.9.0-dev.20260929.2")?;
        next_plan.qualification_predecessor = Some(QualificationPredecessor {
            registry: pred_plan.registry.clone(),
            release_id: pred_plan.release_id.clone(),
            manifest_digest,
        });
        let staging = temp.path().join("staging-ok");
        fs::create_dir(&staging)?;
        let extracted = materialize_verified_predecessor_registry(
            &next_plan,
            &bundle_dir,
            std::slice::from_ref(&trusted_key_spec),
            &staging,
        )?;
        assert_eq!(
            fs::read(extracted.join("packages/a/alpha.toml"))?,
            b"[package]\nname = \"alpha\"\n"
        );
        assert!(
            extracted
                .join("store/00/00000000000000000000000000000000")
                .is_file()
        );
        assert!(
            extracted
                .join("provenance/a/alpha/x86_64-linux/test.intoto.jsonl")
                .is_file()
        );
        assert!(
            extracted
                .join("transparency/package-provenance.jsonl")
                .is_file()
        );

        // 4. Fail-closed checks:
        // (a) Missing `--predecessor-trusted-key`.
        let staging_no_keys = temp.path().join("staging-no-keys");
        fs::create_dir(&staging_no_keys)?;
        assert!(
            materialize_verified_predecessor_registry(
                &next_plan,
                &bundle_dir,
                &[],
                &staging_no_keys
            )
            .is_err()
        );

        // (b) Unverified bare directory without `release-manifest.json`.
        let bare = temp.path().join("bare-dir");
        fs::create_dir(&bare)?;
        let staging_bare = temp.path().join("staging-bare");
        fs::create_dir(&staging_bare)?;
        assert!(
            materialize_verified_predecessor_registry(
                &next_plan,
                &bare,
                std::slice::from_ref(&trusted_key_spec),
                &staging_bare,
            )
            .is_err()
        );

        // (c) Wrong `qualification_predecessor` manifest digest.
        let mut wrong_pred_plan = next_plan.clone();
        wrong_pred_plan.qualification_predecessor = Some(QualificationPredecessor {
            registry: pred_plan.registry.clone(),
            release_id: pred_plan.release_id.clone(),
            manifest_digest: Sha256Digest::of_bytes(b"different-manifest"),
        });
        let staging_wrong = temp.path().join("staging-wrong-pred");
        fs::create_dir(&staging_wrong)?;
        assert!(
            materialize_verified_predecessor_registry(
                &wrong_pred_plan,
                &bundle_dir,
                std::slice::from_ref(&trusted_key_spec),
                &staging_wrong,
            )
            .is_err()
        );

        // (d) Tampered `evidence/registry-finalization.json` fails manifest verification.
        let tampered_bundle = temp.path().join("tampered-bundle");
        copy_dir_recursive(&bundle_dir, &tampered_bundle)?;
        fs::write(
            tampered_bundle.join("evidence/registry-finalization.json"),
            b"{\"tampered\":true}",
        )?;
        let staging_tampered = temp.path().join("staging-tampered");
        fs::create_dir(&staging_tampered)?;
        assert!(
            materialize_verified_predecessor_registry(
                &next_plan,
                &tampered_bundle,
                std::slice::from_ref(&trusted_key_spec),
                &staging_tampered,
            )
            .is_err()
        );

        Ok(())
    }

    #[tokio::test]
    async fn concurrent_provenance_signer_allocates_unique_nonces_across_tasks() -> Result<()> {
        use std::os::unix::fs::PermissionsExt as _;

        let temp = tempfile::tempdir()?;
        let dummy_signer = temp.path().join("dummy-signer");
        fs::write(&dummy_signer, b"#!/bin/sh\nexit 0\n")?;
        fs::set_permissions(&dummy_signer, fs::Permissions::from_mode(0o700))?;

        let plan = crate::workflow::testing::sample_plan("release-2026.9.0-dev.20260929.1")?;
        let plan_digest = Sha256Digest::of_bytes(canonical::to_vec(&plan)?);
        let requirement = plan
            .signers
            .iter()
            .find(|req| req.role == SignerRole::Provenance)
            .context("sample plan provenance signer")?;
        let external = ExternalSigner::resolve(Some(&dummy_signer), None, Duration::from_secs(5))?;
        let signer = ReleaseRegistrySigner {
            external,
            plan: &plan,
            plan_digest,
            role: SignerRole::Provenance,
            requirement,
            key: (
                requirement.key_ids[0].clone(),
                "main:Ed25519:AAAA".to_owned(),
            ),
            verification_identity: "test-provider",
            seen_nonces: Mutex::new(BTreeSet::new()),
        };

        let mut handles = Vec::new();
        for _ in 0..16 {
            let signer = &signer;
            handles.push(async move {
                let mut local = Vec::with_capacity(64);
                for _ in 0..64 {
                    local.push(signer.fresh_nonce()?);
                    tokio::task::yield_now().await;
                }
                Ok::<Vec<String>, anyhow::Error>(local)
            });
        }
        let batches = futures_util::future::try_join_all(handles).await?;
        let all: BTreeSet<String> = batches.into_iter().flatten().collect();
        assert_eq!(all.len(), 16 * 64);
        Ok(())
    }
}
