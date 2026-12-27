//! Prepared and finalized registry releases through external SSHSIG providers.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::time::Duration;

use anyhow::{Context as _, Result, bail};
use aos_oci_types::CONTAINER_RELEASE_SIDECAR_PATH;
use aos_registry_authoring::provenance::{ProvenanceSignature, ProvenanceSigner};
use aos_registry_authoring::registry::container_stage::prepare_container_stage;
use aos_registry_authoring::registry::release::{
    CanonicalRegistryEntryAuthor, INTENT_SCHEMA, RegistryCommitIdentity, RegistryGitObjectKind,
    RegistryGitSignature, RegistryGitSigningRequest, RegistryObjectSigner,
    RegistryPackagePublication, RegistryReleaseIntent, RegistryReleaseLifecycle,
    RegistryReleaseTransaction, require_active_signing_key,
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
    let mut signer = ReleaseRegistrySigner {
        external,
        plan: &plan,
        plan_digest,
        role: SignerRole::Provenance,
        requirement: provenance_requirement,
        key: provenance_key,
        verification_identity: &args.provenance_verification_identity,
        seen_nonces: BTreeSet::new(),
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
        seen_nonces: BTreeSet::new(),
    };

    let intent = registry_intent(&plan, &report, plan_digest)?;
    let publications = publication_map(&plan)?;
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

    let (transaction, prepared) = {
        let mut author = CanonicalRegistryEntryAuthor::new(
            &config,
            &authoring_registry,
            &publications,
            &intent.entries,
            &mut signer,
            printer,
        );
        intent
            .prepare_with_metadata_signer_and_container_graph(
                &args.source_registry,
                &staged_output,
                &mut author,
                container_release
                    .as_ref()
                    .map(|attachment| attachment.canonical_bytes.as_slice()),
                &mut metadata_signer,
                container_graph.as_ref(),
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

struct ReleaseRegistrySigner<'a> {
    external: ExternalSigner,
    plan: &'a ReleasePlan,
    plan_digest: Sha256Digest,
    role: SignerRole,
    requirement: &'a SignerRequirement,
    key: (String, String),
    verification_identity: &'a str,
    seen_nonces: BTreeSet<String>,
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
        seen_nonces: BTreeSet::new(),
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

    fn fresh_nonce(&mut self) -> Result<String> {
        aos_crypto::nonce::try_unique_random_hex::<32>(&mut self.seen_nonces)
            .context("could not allocate a unique registry signer nonce")
    }

    fn request(
        &mut self,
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

    async fn sign_provenance(&mut self, payload: &[u8]) -> Result<ProvenanceSignature> {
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
