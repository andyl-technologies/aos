//! Qualification attempt orchestration, executor observation collection, and authority receipt signing.

use std::collections::BTreeMap;
use std::path::Path;

use anyhow::{Context as _, Result, bail};
use aos_cli_ui::output::Printer;
use aos_release_coordinator::signer::ExternalSigner;
use aos_release_coordinator::{readback, surface_layout};
use aos_release_format::canonical;
use aos_release_format::digest::Sha256Digest;
use aos_release_format::evidence::{
    Outcome, QUALIFICATION_EXECUTOR_REQUEST, QUALIFICATION_REPORT, QualificationExecutorRequest,
    QualificationReport,
};
use aos_release_format::plan::{PlannedDestination, ReleasePlan, SurfaceKind, SurfaceRole};
use aos_release_format::platform::Platform;
use aos_release_format::qualification::QualificationPhase;
use aos_release_format::receipt::{
    RECEIPT_SIGNATURE_DOMAIN, SIGNED_RECEIPT, SignedEnvelope, StagingTestApproval,
    verify_signed_receipt_with_key,
};
use aos_release_format::signing::{
    SignatureAlgorithm, SignerRole, SigningContext, SigningOperation, SigningRequest,
    TrustedEd25519Key,
};

use super::evidence::{
    OwnedQualificationPersistRequest, bounded_timeout, executor_nonce, invoke_executor,
    persist_async, platform_paths, platform_values, report_filename, validate_nonce,
    verify_executor_response, write_artifact_atomic,
};
use crate::access::{self, SignerNeed};
use crate::capture;
use crate::options::ReleaseQualifyRunArgs;
use crate::qualification_objects::{predecessor_bundle, public_objects, retained_predecessor};
use crate::qualification_transition::{self, AdmissionSigning, STAGING_POLICY_ID};
use crate::surface::{self, SignedReceipt};
use crate::verify::{VerifiedBundle, verified_bundle};

/// Executes a single qualification attempt inside `attempt`, producing either a
/// prepared observation directory or a signed qualification/admission output.
pub(super) async fn run_attempt(
    args: &ReleaseQualifyRunArgs,
    printer: &Printer,
    attempt: &Path,
) -> Result<()> {
    let phase = parse_phase(&args.phase)?;
    let bundle = verified_bundle(&args.bundle, &args.trusted_keys)?;
    let plan = &bundle.plan;
    let destination = plan.destination(&args.to)?;
    let manifest_digest = bundle.summary.manifest_digest;

    // The staging phase observes the staging surface; later phases observe
    // the destination's own surface.
    let role = match phase {
        QualificationPhase::Staging => SurfaceRole::Staging,
        _ => destination.surface,
    };
    let publication = SignedReceipt::read(&args.staging_receipt, "publication receipt")?;
    verify_qualification_publication(
        plan,
        destination,
        role,
        &publication,
        &args.hub_receipt_keys,
        &bundle,
    )?;

    let client = access::connect(plan, role, None, None, SignerNeed::None).await?;
    client.verify_identity().await?;

    validate_nonce(&args.executor_nonce, "executor nonce")?;
    validate_nonce(&args.authority_nonce, "authority nonce")?;
    let (evidence, reports) = if args.report_input.is_none() {
        collect_observations(
            args,
            &bundle,
            destination,
            phase,
            role,
            &publication,
            attempt,
        )
        .await?
    } else {
        (Vec::new(), BTreeMap::new())
    };

    let mut resolved_args = args.clone();
    if resolved_args.qualified_at == "now" {
        resolved_args.qualified_at = crate::journal::now_utc();
    }
    let args = &resolved_args;
    let ResolvedQualificationReport {
        report,
        report_bytes,
        reports,
    } = resolve_qualification_report(
        args,
        &bundle,
        destination,
        phase,
        &publication,
        evidence,
        reports,
    )?;

    if args.prepare_only {
        persist_async(OwnedQualificationPersistRequest {
            output: args.output.clone(),
            staging: publication.bytes.clone(),
            report: report_bytes,
            executor_reports: reports,
            receipt: Vec::new(),
            signed_receipt: Vec::new(),
            signing_response: Vec::new(),
            review_paths: Vec::new(),
        })
        .await?;
        printer.success("Collected qualification observations for independent review; no authority signature was requested");
        return Ok(());
    }

    qualification_transition::verify_reviews(
        plan,
        &destination.name,
        &report_bytes,
        &args.review_receipts,
        &bundle.manifest_keys,
    )?;
    if phase != QualificationPhase::Staging {
        return qualification_transition::sign(
            AdmissionSigning {
                args,
                plan,
                destination,
                manifest_digest,
                publication: &publication,
                report: &report_bytes,
                reports: &reports,
                phase,
            },
            printer,
        )
        .await;
    }

    finalize_staging_approval(
        StagingApprovalContext {
            args,
            plan,
            destination,
            manifest_digest,
            publication: &publication,
            report: &report,
            report_bytes,
            reports,
        },
        printer,
    )
    .await
}

fn parse_phase(phase: &str) -> Result<QualificationPhase> {
    match phase {
        "staging" => Ok(QualificationPhase::Staging),
        "rollout" => Ok(QualificationPhase::Rollout),
        "complete" => Ok(QualificationPhase::Complete),
        _ => bail!("unknown qualification hold point"),
    }
}

fn verify_qualification_publication(
    plan: &ReleasePlan,
    destination: &PlannedDestination,
    role: SurfaceRole,
    publication: &SignedReceipt,
    hub_receipt_keys: &[String],
    bundle: &VerifiedBundle,
) -> Result<()> {
    let view_destination = receipt_destination(plan, destination, role)?;
    let receipt = surface::verify_publication_receipt(
        plan,
        view_destination,
        publication,
        &surface::key_map(hub_receipt_keys)?,
    )?;
    if receipt.bundle_digest != bundle.bundle_digest
        || receipt.manifest_digest != bundle.summary.manifest_digest
    {
        bail!("publication receipt does not bind the qualification input");
    }
    Ok(())
}

struct ResolvedQualificationReport {
    report: QualificationReport,
    report_bytes: Vec<u8>,
    reports: BTreeMap<String, Vec<u8>>,
}

fn resolve_qualification_report(
    args: &ReleaseQualifyRunArgs,
    bundle: &VerifiedBundle,
    destination: &PlannedDestination,
    phase: QualificationPhase,
    publication: &SignedReceipt,
    evidence: Vec<aos_release_format::evidence::TestResult>,
    mut reports: BTreeMap<String, Vec<u8>>,
) -> Result<ResolvedQualificationReport> {
    let plan = &bundle.plan;
    let manifest_digest = bundle.summary.manifest_digest;
    let report = match &args.report_input {
        Some(path) => {
            let bytes = capture::control_file(path, "prepared qualification report")?;
            canonical::require_canonical(&bytes, "prepared qualification report")?;
            canonical::from_slice::<QualificationReport>(&bytes, "prepared qualification report")?
        }
        None => QualificationReport {
            claims: aos_release_format::release_tests::assess_observations(
                plan,
                &bundle.manifest.payload,
                Some(&destination.name),
                phase,
                &evidence,
                &args.qualified_at,
                None,
            )?,
            destination: destination.name.clone(),
            phase,
            admitted_at: args.qualified_at.clone(),
            schema_version: QUALIFICATION_REPORT.to_owned(),
            staging_receipt_digest: publication.digest,
            manifest_digest,
            evidence,
        },
    };
    if report.phase != phase
        || report.destination != destination.name
        || report.staging_receipt_digest != publication.digest
        || report.manifest_digest != manifest_digest
    {
        bail!("prepared qualification report differs from this destination and hold point");
    }
    report.validate_phase(
        plan,
        &bundle.manifest.payload,
        &destination.name,
        phase,
        &args.qualified_at,
    )?;
    let report_bytes = canonical::to_vec(&report)?;
    if let Some(path) = &args.report_input {
        let parent = path
            .parent()
            .context("prepared report lacks parent directory")?;
        for record in &report.evidence {
            let bytes = capture::control_file(
                &parent.join("reports").join(report_filename(&record.id)),
                "prepared executor report",
            )?;
            if Sha256Digest::of_bytes(&bytes) != record.report_digest {
                bail!("prepared executor report digest differs from its observation");
            }
            reports.insert(record.id.clone(), bytes);
        }
    }
    Ok(ResolvedQualificationReport {
        report,
        report_bytes,
        reports,
    })
}

struct StagingApprovalContext<'a> {
    args: &'a ReleaseQualifyRunArgs,
    plan: &'a ReleasePlan,
    destination: &'a PlannedDestination,
    manifest_digest: Sha256Digest,
    publication: &'a SignedReceipt,
    report: &'a QualificationReport,
    report_bytes: Vec<u8>,
    reports: BTreeMap<String, Vec<u8>>,
}

async fn finalize_staging_approval(
    context: StagingApprovalContext<'_>,
    printer: &Printer,
) -> Result<()> {
    let StagingApprovalContext {
        args,
        plan,
        destination,
        manifest_digest,
        publication,
        report,
        report_bytes,
        reports,
    } = context;
    let receipt = StagingTestApproval {
        schema_version: aos_release_format::receipt::QUALIFICATION_RECEIPT.to_owned(),
        staging_receipt_digest: publication.digest,
        manifest_digest,
        policy_id: STAGING_POLICY_ID.to_owned(),
        policy_digest: plan.public_evidence_policy_digest,
        result: Outcome::Passed,
        report_digest: Sha256Digest::of_bytes(&report_bytes),
        authority_id: String::new(),
        nonce: args.authority_nonce.clone(),
        qualified_at: args.qualified_at.clone(),
    };
    let (receipt, signed_receipt, signing_response) =
        sign_receipt(args, plan, destination, receipt).await?;
    let receipt_bytes = canonical::to_vec(&receipt)?;
    persist_async(OwnedQualificationPersistRequest {
        output: args.output.clone(),
        staging: publication.bytes.clone(),
        report: report_bytes,
        executor_reports: reports,
        receipt: receipt_bytes,
        signed_receipt,
        signing_response,
        review_paths: args.review_receipts.clone(),
    })
    .await?;

    if printer.json_if_active(&serde_json::json!({
        "schema_version": "aos.release.qualify-run-result/v1",
        "destination": destination.name,
        "release_id": plan.release_id,
        "evidence_count": report.evidence.len(),
        "claims": report.claims,
        "qualification_report_digest": receipt.report_digest,
        "output": args.output,
    })) {
        return Ok(());
    }
    printer.success(&format!(
        "Qualified {} case executions of {} for {}",
        report.evidence.len(),
        destination.name,
        plan.release_id
    ));
    Ok(())
}

/// Picks the planned destination through which a surface's receipt is viewed.
///
/// Hub receipts are not destination-bound; any planned destination on the
/// surface role names the view, preferring the destination under test.
fn receipt_destination<'a>(
    plan: &'a ReleasePlan,
    destination: &'a PlannedDestination,
    role: SurfaceRole,
) -> Result<&'a PlannedDestination> {
    if destination.surface == role {
        return Ok(destination);
    }
    plan.destinations
        .iter()
        .find(|candidate| candidate.surface == role)
        .with_context(|| format!("release plan has no {role} destination"))
}

/// Runs every case of the phase on its executor and returns sorted evidence.
async fn collect_observations(
    args: &ReleaseQualifyRunArgs,
    bundle: &VerifiedBundle,
    destination: &PlannedDestination,
    phase: QualificationPhase,
    role: SurfaceRole,
    publication: &SignedReceipt,
    attempt: &Path,
) -> Result<(
    Vec<aos_release_format::evidence::TestResult>,
    BTreeMap<String, Vec<u8>>,
)> {
    let plan = &bundle.plan;
    let executors = platform_paths(&args.executors)?;
    let identities = platform_values(&args.executor_identities, "executor identity")?;
    let timeout = bounded_timeout(args.executor_timeout_seconds, "executor")?;
    let cases = aos_release_format::release_tests::cases(
        plan,
        &bundle.manifest.payload,
        Some(&destination.name),
        phase,
    )?;
    let needs_predecessor = cases.iter().any(|case| case.predecessor.is_some());
    let predecessor = match (needs_predecessor, &args.predecessor_bundle) {
        (true, Some(path)) => Some(retained_predecessor(
            path,
            plan.qualification_predecessor
                .as_ref()
                .context("update case lacks its planned predecessor")?,
            &bundle.manifest_keys,
        )?),
        (true, None) => bail!("image update qualification requires --predecessor-bundle"),
        (false, Some(_)) => bail!("qualification phase has no predecessor update case"),
        (false, None) => None,
    };

    let base = objects_base(plan, role)?;
    let projection = surface_layout::plan_surface_layout(&args.bundle, &bundle.manifest.payload)?;
    let mut evidence = Vec::with_capacity(cases.len());
    let mut reports = BTreeMap::new();
    for case in cases {
        let platform = case.platform.unwrap_or(Platform::X86_64Linux);
        let request = QualificationExecutorRequest {
            schema_version: QUALIFICATION_EXECUTOR_REQUEST.to_owned(),
            registry: plan.registry.clone(),
            release_id: plan.release_id.clone(),
            staging_receipt_digest: publication.digest,
            manifest_digest: bundle.summary.manifest_digest,
            policy_id: case.requirement_id.clone(),
            policy_digest: case.policy_digest,
            platform,
            subjects: case.subjects.clone(),
            objects: public_objects(
                &base,
                &projection,
                &bundle.manifest,
                &bundle.captured.manifest_bytes,
                &case.subjects,
            )?,
            retained_predecessor: predecessor_bundle(predecessor.as_ref(), &case)?,
            nonce: executor_nonce(&args.executor_nonce, &case.id, platform),
            qualification_case: case,
        };
        request.validate()?;
        let executable = executors
            .get(&request.platform)
            .context("missing applicable qualification executor")?;
        let identity = identities
            .get(&request.platform)
            .context("missing applicable executor identity")?;
        let request_bytes = canonical::to_vec(&request)?;
        let case_name = Sha256Digest::of_bytes(&request_bytes).hex();
        write_artifact_atomic(
            attempt.join(format!("{case_name}-request.json")),
            request_bytes,
        )
        .await?;
        let response = invoke_executor(executable, timeout, &request).await?;
        let response_bytes = canonical::to_vec(&response)?;
        write_artifact_atomic(
            attempt.join(format!("{case_name}-response.json")),
            response_bytes,
        )
        .await?;
        verify_executor_response(&request, identity, &response)?;
        let report_bytes = canonical::canonical_json(&response.report)?;
        if reports
            .insert(response.evidence.id.clone(), report_bytes)
            .is_some()
        {
            bail!("qualification executor returned a duplicate evidence id");
        }
        evidence.push(response.evidence);
    }
    evidence.sort_by(|left, right| left.id.cmp(&right.id));
    Ok((evidence, reports))
}

/// Returns the anonymous object base of the surface with `role`.
///
/// Hub objects are namespaced below `<hub>/<registry>/`; a static surface's
/// read-back origin is the registry root.
fn objects_base(plan: &ReleasePlan, role: SurfaceRole) -> Result<url::Url> {
    let surface = plan.surface(role)?;
    match surface.kind {
        SurfaceKind::Hub => readback::base_url(&format!("{}/{}", surface.origin, plan.registry)),
        SurfaceKind::Static => readback::base_url(surface.readback()),
    }
}

async fn sign_receipt(
    args: &ReleaseQualifyRunArgs,
    plan: &ReleasePlan,
    destination: &PlannedDestination,
    mut receipt: StagingTestApproval,
) -> Result<(StagingTestApproval, Vec<u8>, Vec<u8>)> {
    let key_spec = aos_crypto::key_spec::parse_key_spec(&args.authority_key)
        .context("qualification authority key must use nonempty KEY_ID=PATH")?;
    let (key_id, key_path) = (key_spec.key_id, key_spec.path);
    let requirement = plan
        .signers
        .iter()
        .find(|requirement| requirement.role == SignerRole::Qualification)
        .context("release plan lacks a qualification signer")?;
    if requirement.threshold != 1 || requirement.key_ids.as_slice() != [key_id] {
        bail!("qualification receipt format requires the exact planned single-key authority");
    }
    receipt.authority_id = key_id.to_owned();
    receipt.validate()?;
    let payload = canonical::to_vec(&receipt)?;
    let receipt_digest = Sha256Digest::separated(RECEIPT_SIGNATURE_DOMAIN, &payload);
    let request = SigningRequest {
        schema_version: aos_release_format::signing::SIGNING_REQUEST_DOMAIN.to_owned(),
        request_id: format!(
            "qualification-receipt/{}/{}",
            plan.release_id,
            destination.name.replace('/', "-")
        ),
        nonce: args.authority_nonce.clone(),
        registry: plan.registry.clone(),
        release_id: plan.release_id.clone(),
        plan_digest: Sha256Digest::of_bytes(&canonical::to_vec(plan)?),
        manifest_digest: Some(receipt.manifest_digest),
        role: SignerRole::Qualification,
        key_id: key_id.to_owned(),
        provider_revision: requirement.provider_revision.clone(),
        algorithm: SignatureAlgorithm::Ed25519Payload,
        operation: SigningOperation::SignPayload,
        context: SigningContext::Payload {
            artifact_kind: "qualification-receipt-digest".to_owned(),
        },
        payload_digest: Sha256Digest::of_bytes(receipt_digest.as_bytes()),
        approval_policy_digest: plan.restricted_operator_policy_digest,
    };
    let key_bytes =
        capture::control_file(Path::new(key_path), "qualification authority public key")?;
    let trusted = TrustedEd25519Key::from_encoded(key_id, &key_bytes)?;
    let signer = ExternalSigner::resolve(
        args.authority_executable.as_deref(),
        args.authority_config.as_deref(),
        bounded_timeout(args.authority_timeout_seconds, "qualification authority")?,
    )?;
    let response = signer
        .sign_ed25519_payload(
            &request,
            receipt_digest.as_bytes(),
            &trusted,
            &args.authority_verification_identity,
        )
        .await?;
    let signing_response = canonical::to_vec(&response)?;
    let envelope = SignedEnvelope {
        schema_version: SIGNED_RECEIPT.to_owned(),
        key_id: key_id.to_owned(),
        payload: serde_json::to_value(&receipt)?,
        signature_base64: response.signature_base64,
    };
    let bytes = canonical::to_vec(&envelope)?;
    let trusted_keys = BTreeMap::from([(key_id.to_owned(), trusted.public_key)]);
    let (_, verified): (String, StagingTestApproval) =
        verify_signed_receipt_with_key(&bytes, &trusted_keys)?;
    if verified != receipt {
        bail!("qualification authority envelope changed the receipt");
    }
    Ok((receipt, bytes, signing_response))
}
