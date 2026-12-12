//! Independent re-derivation and TPM/source verification for native generation records.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};
use aos_core::Sha256Digest;
use aos_registry_client::registry::ReleaseTrustReceipt;
use serde::{Deserialize, Serialize};

use super::{
    GENERATION_SCHEMA, GenerationRecord, ImageCatalogRef, InputIdentity, MeasuredImageEvidence,
    record_hash,
};
use crate::attestation;

/// Describes a signed release whose tag and catalog the verifier authenticated.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct VerifiedRelease {
    /// Carries the independently verified name-bound tag and signer identity.
    pub receipt: ReleaseTrustReceipt,
    /// Carries exact NAR identities recovered from the authenticated store graph.
    pub roots: BTreeMap<String, InputIdentity>,
}

/// Describes source roots authenticated independently under a domain proof.
///
/// The verifier's caller checks the domain authority and recovers this exact NAR
/// map from that authority. A proof pin by itself does not authorize any root.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct VerifiedSourceAuthorization {
    /// Pins the original independently verified domain proof.
    pub authority: crate::native_deployment::SourceAuthorization,
    /// Maps authorized roots to their exact NAR identities and direct references.
    pub roots: BTreeMap<String, InputIdentity>,
}

/// Supplies independent boot pins and source authorities for native verification.
pub struct VerifierPolicy {
    /// Pins the selected authenticated image and its physical expectations.
    pub image: MeasuredImageEvidence,
    /// Pins Secure Boot state PCR 7.
    pub expected_pcr7: String,
    /// Pins the verifier-authorized boot-input state PCR 12.
    pub expected_pcr12: String,
    /// Pins the generic module library admitted by the image/runtime authority.
    pub library_nar_hash: Sha256Digest,
    /// Supplies the validated PCR 15 value preceding the replayed CEL prefix.
    pub pcr15_baseline: Option<String>,
    /// Supplies the ordered validated CEL prefix preceding this record.
    pub prior_pcr15_event_digests: Vec<String>,
    /// Names active registry tag signers in the authenticated roster.
    pub roster_fingerprints: Vec<String>,
    /// Names revoked roster signers, which always override active membership.
    pub revoked_roster_fingerprints: Vec<String>,
    /// Supplies independently authenticated signed release catalogs.
    pub releases: Vec<VerifiedRelease>,
    /// Supplies original image receipt identities and their authenticated roots.
    pub image_roots: Vec<(ImageCatalogRef, BTreeMap<String, InputIdentity>)>,
    /// Explicitly accepts local root as authority for operator module snapshots.
    pub allow_local_root_runtime_modules: bool,
    /// Supplies independently authenticated domain proof pins; quote claims cannot supply these.
    pub source_authorities: Vec<VerifiedSourceAuthorization>,
}

/// Replays the exact immutable native evaluation and validates retained results.
///
/// Original input authority must be checked independently before this function.
///
/// # Errors
///
/// Returns an error for changed descriptor bytes/NARs, failed pure evaluation,
/// unknown or malformed retained results, or an incomplete result set.
pub fn rederive(record: &GenerationRecord) -> Result<String> {
    let descriptor = aos_deployment::input::read_evaluation_input(&record.evaluation_input)?;
    ensure!(
        descriptor == record.evaluation,
        "attested descriptor roles changed"
    );
    ensure!(
        Sha256Digest::of_bytes(crate::native_deployment::read_regular_document(
            &record.evaluation_input
        )?) == record.evaluation_sha256,
        "attested descriptor bytes changed"
    );
    let executable = PathBuf::from(
        std::env::var_os("AOS_NIX_STORE")
            .context("native attestation replay requires its packaged Nix store")?,
    );
    for evidence in record.inputs.values() {
        aos_deployment::store::verification::verify_store_object_in(
            &evidence.store_path,
            evidence.nar_hash,
            evidence.nar_size,
            &evidence.references,
            Some(&executable),
        )?;
    }
    let declarations = crate::native_deployment::retained_declarations(
        &descriptor.package_envelopes,
        descriptor.os_release.as_ref(),
        &executable,
    )?;
    let evaluation = aos_deployment::evaluation::Evaluation {
        os_release: descriptor.os_release.clone(),
        os_requirements: declarations.os_requirements,
        package_releases: declarations.package_releases,
        module_requirements: descriptor
            .resolution_lock
            .as_ref()
            .map_or_else(Vec::new, |lock| lock.module_requirements()),
        nix_store: executable.clone(),
        library: descriptor.library,
        scope: descriptor.scope,
        packages: descriptor.packages,
        configuration: descriptor
            .configuration
            .into_iter()
            .chain(descriptor.runtime_configuration)
            .collect(),
        retained_inputs: record.deployment_inputs.iter().map(PathBuf::from).collect(),
        evaluation_input: Some(record.evaluation_input.clone()),
    };
    let staging = tempfile::tempdir()?;
    let deployment = evaluation.evaluate(
        staging.path(),
        90_000,
        &aos_activation::adapter::CancellationToken::default(),
    )?;
    let graph = deployment.graph().graph();
    ensure!(
        record.outputs.len() == graph.nodes.len(),
        "native quote omitted checked runtime results"
    );
    for (key, result) in &record.outputs {
        graph
            .nodes
            .get(key)
            .context("native quote contains an unknown effect result")?
            .check_results(result)?;
    }
    deployment.id()
}

fn same_nar(left: &InputIdentity, right: &InputIdentity) -> bool {
    left.store_path == right.store_path
        && left.nar_hash == right.nar_hash
        && left.nar_size == right.nar_size
        && left.references == right.references
}

/// Verifies the native record's TPM, image, signer, source, and re-derivation bindings.
///
/// `rederive` must authenticate the exact descriptor bytes/NAR and its sources,
/// replay the native evaluation, validate the checked runtime result contracts,
/// and return the resulting deployment content ID. It must not take trust
/// anchors from the record being verified.
///
/// # Errors
///
/// Returns an error for missing physical pins, invalid TPM evidence or CEL
/// replay, source identity or signer mismatches, disallowed operator authority,
/// or a native re-derivation that differs from the committed deployment.
pub fn verify(
    record: &GenerationRecord,
    checker: &dyn attestation::QuoteChecker,
    policy: &VerifierPolicy,
    nonce: &[u8],
    rederive: &dyn Fn(&GenerationRecord) -> Result<String>,
) -> Result<()> {
    verify_quote_and_pcrs(record, checker, policy, nonce)?;

    let (descriptor_root, _) =
        aos_deployment::nix::store_root_and_suffix(&record.evaluation_input)?;
    let (library_root, _) = aos_deployment::nix::store_root_and_suffix(&record.evaluation.library)?;
    verify_admitted_inputs(record, policy, &descriptor_root, &library_root)?;
    verify_source_admissions(record, &descriptor_root)?;

    ensure!(
        rederive(record)? == record.content,
        "native source re-derivation differs from committed content"
    );
    Ok(())
}

/// Checks record metadata, image physical pins, TPM quote PCR bindings, and library hash.
fn verify_quote_and_pcrs(
    record: &GenerationRecord,
    checker: &dyn attestation::QuoteChecker,
    policy: &VerifierPolicy,
    nonce: &[u8],
) -> Result<()> {
    ensure!(
        record.schema == GENERATION_SCHEMA
            && record.sequence > 0
            && record.quote_status == attestation::QUOTE_STATUS_QUOTED
            && !record.quote.is_empty(),
        "native generation has no valid quoted identity"
    );
    ensure!(
        record.image == policy.image,
        "native quote names another authenticated image"
    );
    let expected_pcr11 = policy
        .image
        .expected_pcr11
        .context("authenticated image has no PCR 11 expectation")?;
    let expected_root = policy
        .image
        .root_verity_roothash
        .as_ref()
        .context("authenticated image has no root verity expectation")?;
    ensure!(
        attestation::is_verity_roothash(expected_root),
        "invalid authenticated root verity hash"
    );

    let quote = hex::decode(&record.quote)?;
    let pcrs = checker.check(&quote, nonce)?;
    ensure!(
        attestation::ct_eq(&pcrs.pcr7, attestation::strip_sha256(&policy.expected_pcr7)),
        "Secure Boot PCR 7 binding failed"
    );
    ensure!(
        attestation::ct_eq(&pcrs.pcr11, &expected_pcr11.hex()),
        "published PCR 11 binding failed"
    );
    ensure!(
        attestation::ct_eq(
            &pcrs.pcr12,
            attestation::strip_sha256(&policy.expected_pcr12)
        ),
        "authorized PCR 12 binding failed"
    );

    let digest = record_hash(record)?;
    let expected_pcr15 = attestation::expected_app_pcr_after(
        policy.pcr15_baseline.as_deref(),
        &policy.prior_pcr15_event_digests,
        digest.as_bytes(),
    )?;
    ensure!(
        attestation::ct_eq(&pcrs.pcr15, &expected_pcr15),
        "native record PCR 15 binding failed"
    );
    ensure!(
        record.evaluation.library_nar_hash == policy.library_nar_hash,
        "native library differs from its authorized identity"
    );
    Ok(())
}

/// Validates canonical shape and independent authority for every input in `record.inputs`.
fn verify_admitted_inputs(
    record: &GenerationRecord,
    policy: &VerifierPolicy,
    descriptor_root: &Path,
    library_root: &Path,
) -> Result<()> {
    let runtime_roots = record
        .evaluation
        .runtime_configuration
        .iter()
        .map(|source| aos_deployment::nix::store_root_and_suffix(source).map(|(root, _)| root))
        .collect::<Result<Vec<_>>>()?;

    for (root, evidence) in &record.inputs {
        validate_input_identity_shape(root, evidence)?;
        ensure!(
            input_has_independent_authority(
                root,
                evidence,
                record,
                policy,
                descriptor_root,
                library_root,
                &runtime_roots,
            )?,
            "native input lacks independent authority: {root}"
        );
    }
    Ok(())
}

/// Checks canonical store-root form, positive NAR size, and sorted unique references.
fn validate_input_identity_shape(root: &str, evidence: &InputIdentity) -> Result<()> {
    let (canonical, suffix) = aos_deployment::nix::store_root_and_suffix(Path::new(root))?;
    ensure!(
        canonical == Path::new(root) && suffix.as_os_str().is_empty(),
        "native input is not a canonical store root"
    );
    ensure!(
        root == evidence.store_path && evidence.nar_size > 0,
        "native input identity is malformed"
    );
    let mut references = evidence.references.clone();
    references.sort();
    references.dedup();
    ensure!(
        references == evidence.references,
        "native input references are not canonical"
    );
    Ok(())
}

/// Evaluates whether a single admitted store root is backed by an authorized trust source.
fn input_has_independent_authority(
    root: &str,
    evidence: &InputIdentity,
    record: &GenerationRecord,
    policy: &VerifierPolicy,
    descriptor_root: &Path,
    library_root: &Path,
    runtime_roots: &[PathBuf],
) -> Result<bool> {
    let registry_trusted = evidence.release.as_ref().is_some_and(|release| {
        release.schema == "aos.registry-release-trust/v1"
            && policy.roster_fingerprints.contains(&release.tag_signer_key)
            && !policy
                .revoked_roster_fingerprints
                .contains(&release.tag_signer_key)
            && policy.releases.iter().any(|verified| {
                &verified.receipt == release
                    && verified
                        .roots
                        .get(root)
                        .is_some_and(|expected| same_nar(expected, evidence))
            })
    });
    let image_trusted = evidence.image.as_ref().is_some_and(|receipt| {
        policy.image_roots.iter().any(|(expected_receipt, roots)| {
            expected_receipt == receipt
                && roots
                    .get(root)
                    .is_some_and(|expected| same_nar(expected, evidence))
        })
    });
    let receipt_trusted = trusted_receipt_root(root, evidence, policy)?;
    let generated_descriptor = evidence.release.is_none()
        && evidence.image.is_none()
        && Path::new(root) == descriptor_root;
    let pinned_library =
        Path::new(root) == library_root && evidence.nar_hash == policy.library_nar_hash;
    let source_trusted = verify_input_source_authority(root, evidence, record, policy)?;
    let authorized_operator = policy.allow_local_root_runtime_modules
        && evidence.release.is_none()
        && evidence.image.is_none()
        && runtime_roots
            .iter()
            .any(|expected| Path::new(root) == expected);

    Ok(registry_trusted
        || image_trusted
        || receipt_trusted
        || generated_descriptor
        || pinned_library
        || authorized_operator
        || source_trusted)
}

/// Validates an optional domain-proof source authority and its retained proof input.
fn verify_input_source_authority(
    root: &str,
    evidence: &InputIdentity,
    record: &GenerationRecord,
    policy: &VerifierPolicy,
) -> Result<bool> {
    let Some(authority) = &evidence.source_authority else {
        return Ok(false);
    };
    ensure!(
        policy.source_authorities.iter().any(|verified| {
            &verified.authority == authority
                && verified
                    .roots
                    .get(root)
                    .is_some_and(|expected| same_nar(expected, evidence))
        }),
        "native source authority is unpinned or unknown"
    );
    authority.verify_integrity()?;
    let (proof_root, _) = aos_deployment::nix::store_root_and_suffix(&authority.proof)?;
    ensure!(
        record
            .deployment_inputs
            .iter()
            .any(|input| Path::new(input) == proof_root),
        "native source omitted its original authority proof"
    );
    Ok(true)
}

/// Verifies every evaluation source path and the descriptor root have an admitted NAR identity.
fn verify_source_admissions(record: &GenerationRecord, descriptor_root: &Path) -> Result<()> {
    for source in std::iter::once(&record.evaluation.library)
        .chain(&record.evaluation.configuration)
        .chain(&record.evaluation.runtime_configuration)
        .chain(&record.evaluation.supplemental_inputs)
        .chain(record.evaluation.module_envelopes.values())
    {
        let (root, _) = aos_deployment::nix::store_root_and_suffix(source)?;
        ensure!(
            record
                .inputs
                .contains_key(root.to_str().context("source root is not UTF-8")?),
            "native source omitted its original admission"
        );
    }
    ensure!(
        record.inputs.contains_key(
            descriptor_root
                .to_str()
                .context("descriptor root is not UTF-8")?
        ),
        "native descriptor omitted its NAR identity"
    );
    Ok(())
}

// A catalog cannot contain its own NAR identity. Its sole document is instead
// authenticated by the verifier's original image digest; live NAR replay still
// checks the evidence for this root before evaluating the retained sources.
pub(super) fn trusted_receipt_root(
    root: &str,
    evidence: &InputIdentity,
    policy: &VerifierPolicy,
) -> Result<bool> {
    let Some(receipt) = evidence.image.as_ref() else {
        return Ok(false);
    };
    if !policy
        .image_roots
        .iter()
        .any(|(expected, _)| expected == receipt)
    {
        return Ok(false);
    }
    let (receipt_root, suffix) = aos_deployment::nix::store_root_and_suffix(&receipt.path)?;
    if receipt_root != Path::new(root) {
        return Ok(false);
    }
    ensure!(
        suffix.as_os_str().is_empty(),
        "authenticated receipt must be a regular store-root file"
    );
    let executable = crate::install::native::packaged_path("AOS_NIX_STORE")?;
    let bytes = aos_deployment::document::read_regular_store_document_in(
        &receipt.path,
        &executable,
        &aos_activation::adapter::CancellationToken::default(),
    )?;
    aos_deployment_format::admission::AdmissionCatalog::decode(&bytes, receipt.digest)?;
    Ok(true)
}
