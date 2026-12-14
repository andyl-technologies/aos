//! Signer exchange, qualification executor, review, fitness, and bootstrap intent fixtures.

use std::fs;
use std::io::{BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use anyhow::{Context as _, Result, bail};
use aos_release_format::canonical;
use aos_release_format::digest::Sha256Digest;
use aos_release_format::evidence::{
    Outcome, QUALIFICATION_EXECUTOR_RESPONSE, QualificationExecutorRequest,
    QualificationExecutorResponse, TestResult,
};
use aos_release_format::fitness::{
    FITNESS_REPORT, FitnessReport, LiveBindings, signer_roster_digest,
};
use aos_release_format::plan::{PlannedSurface, ReleasePlan, SurfaceRole};
use aos_release_format::qualification_admission::{QUALIFICATION_REVIEW, QualificationReview};
use aos_release_format::receipt::{
    HubEnvironment, REGISTRY_BOOTSTRAP_INTENT, RegistryBootstrapIntent,
};
use aos_release_format::release_tests::CheckResult;
use aos_release_format::signing::{SignatureAlgorithm, SignerRole, SigningRequest};
use aos_release_format::test_support::qualification as qualification_fixture;
use ed25519_dalek::SigningKey;
use futures_util::{StreamExt as _, TryStreamExt as _, stream};
use serde_json::json;

use super::{
    ALERT_CONFIG_LABEL, HUB_SCHEMA, PRODUCTION_DESTINATION, QUALIFICATION_SEED, RELEASE_KEY_ID,
    SIGNER_REQUEST_DOMAIN, SIGNER_RESPONSE_DOMAIN, TIME, TOOLING_LABEL, digest, read_frame,
    release_evidence_envelope, signature_response, write_frame, write_new,
};

pub(crate) fn signer_exchange() -> Result<()> {
    let mut input = std::io::stdin().lock();
    let mut domain = vec![0; SIGNER_REQUEST_DOMAIN.len()];
    input.read_exact(&mut domain)?;
    if domain != SIGNER_REQUEST_DOMAIN {
        bail!("wrong signer request domain");
    }
    let request_bytes = read_frame(&mut input)?;
    let payload = read_frame(&mut input)?;
    let request: SigningRequest = canonical::from_slice(&request_bytes, "signing request")?;
    request.validate()?;
    request.verify_payload_bytes(&payload)?;
    let (key, signed_bytes) = match request.role {
        SignerRole::Qualification => {
            let signed_bytes = if request.algorithm == SignatureAlgorithm::Ed25519Payload {
                payload.clone()
            } else {
                request.digest()?.as_bytes().to_vec()
            };
            (SigningKey::from_bytes(&QUALIFICATION_SEED), signed_bytes)
        }
        _ => bail!("fleet signer refuses role {:?}", request.role),
    };
    let response = canonical::to_vec(&signature_response(&request, &key, &signed_bytes)?)?;
    let mut output = std::io::stdout().lock();
    output.write_all(SIGNER_RESPONSE_DOMAIN)?;
    write_frame(&mut output, &response)?;
    write_frame(&mut output, &[])?;
    output.flush()?;
    Ok(())
}

pub(crate) async fn qualification_executor() -> Result<()> {
    let mut input = String::new();
    std::io::stdin().read_to_string(&mut input)?;
    let request: QualificationExecutorRequest =
        canonical::from_slice(input.as_bytes(), "qualification request")?;
    request.validate()?;
    let mut builder = reqwest::Client::builder();
    let bundle = fs::read("/etc/ssl/certs/ca-certificates.crt")?;
    for certificate in rustls_pemfile::certs(&mut BufReader::new(bundle.as_slice())) {
        builder = builder.add_root_certificate(reqwest::Certificate::from_der(&certificate?)?);
    }
    let client = builder.build()?;
    stream::iter(&request.objects)
        .map(|object| {
            let client = &client;
            async move {
                let bytes = client
                    .get(&object.url)
                    .send()
                    .await?
                    .error_for_status()?
                    .bytes()
                    .await?;
                if u64::try_from(bytes.len())? != object.size_bytes
                    || Sha256Digest::of_bytes(&bytes) != object.sha256
                {
                    bail!(
                        "public qualification object changed: {}",
                        object.artifact_id
                    );
                }
                Result::<()>::Ok(())
            }
        })
        .buffer_unordered(32)
        .try_collect::<Vec<_>>()
        .await?;
    let report = json!({
        "schema_version": "aos.release.fleet-executor-report/v1",
        "platform": request.platform,
        "objects_verified": request.objects.len()
    });
    let case = &request.qualification_case;
    // Whole seconds: coordinators admit observations against a
    // seconds-precision `now`, so a sub-second finish could read as future.
    let now = humantime::format_rfc3339_seconds(SystemTime::now()).to_string();
    let response = QualificationExecutorResponse {
        schema_version: QUALIFICATION_EXECUTOR_RESPONSE.into(),
        request_digest: request.digest()?,
        evidence: fixture_evidence(
            case,
            Sha256Digest::of_bytes(canonical::canonical_json(&report)?),
            &format!("fleet-executor-{}", request.platform),
            Some(request.nonce.clone()),
            &now,
        )?,
        report,
    };
    std::io::stdout().write_all(&canonical::to_vec(&response)?)?;
    Ok(())
}

/// Generates synthetic observations only for the isolated publication protocol fixture.
fn fixture_evidence(
    case: &aos_release_format::release_tests::ReleaseTest,
    report_digest: Sha256Digest,
    authority: &str,
    nonce: Option<String>,
    finish: &str,
) -> Result<TestResult> {
    use aos_release_format::release_tests::{
        CheckResult, NATIVE_ADAPTER_MATRIX_CHECK, NATIVE_ADAPTER_MATRIX_REQUIREMENT,
        QualificationObservation, native_adapter_matrix_check,
        validate_native_adapter_matrix_observation,
    };

    let seconds = if case.phase == aos_release_format::qualification::QualificationPhase::Complete {
        14 * 24 * 60 * 60
    } else {
        0
    };
    let finished = humantime::parse_rfc3339(finish)?;
    let environment = qualification_fixture::environment(case)?;
    let capabilities = qualification_fixture::capabilities(case)?;
    let executor_digest = digest("synthetic-protocol-executor");
    let mut environment_digest = environment
        .as_ref()
        .map(|environment| environment.digest())
        .transpose()?
        .unwrap_or(digest("synthetic-protocol-environment"));
    let mut checks: std::collections::BTreeMap<String, CheckResult> = case
        .checks
        .iter()
        .map(|id| {
            (
                id.clone(),
                CheckResult {
                    passed: true,
                    detail: "Synthetic protocol fixture; no OS qualification claim".into(),
                },
            )
        })
        .collect();
    let mut operations = if case.target.is_some() {
        qualification_fixture::measurements()
    } else {
        std::collections::BTreeMap::from([("synthetic-requests".into(), 1)])
    };

    let native_adapter_matrix = if case.requirement_id == NATIVE_ADAPTER_MATRIX_REQUIREMENT {
        let synthetic = qualification_fixture::synthetic_native_adapter_matrix(
            case,
            executor_digest,
            "fleet-fixture-cohort",
            "Synthetic protocol fixture postcondition",
        )?;
        environment_digest = synthetic.environment_digest;
        let matrix = synthetic.observation;
        let passed = validate_native_adapter_matrix_observation(
            case,
            environment_digest,
            executor_digest,
            &matrix,
        )?;
        let matrix_check = case
            .checks
            .iter()
            .find(|check| check.as_str() == NATIVE_ADAPTER_MATRIX_CHECK)
            .context("matrix fixture case lacks its policy check")?;
        checks.insert(
            matrix_check.clone(),
            native_adapter_matrix_check(&matrix, passed)?,
        );

        operations = case
            .measurements
            .iter()
            .map(|(name, requirement)| (name.clone(), requirement.minimum))
            .collect();
        operations.insert("matrix_cells_reported".into(), synthetic.cell_count);
        operations.insert(
            "matrix_postconditions_reported".into(),
            synthetic.postcondition_count,
        );

        Some(matrix)
    } else {
        None
    };

    Ok(TestResult {
        qualification: Some(QualificationObservation {
            environment,
            capabilities,
            assessment: qualification_fixture::assessment(case)?,
            native_adapter_matrix,
            case_digest: case.digest()?,
            executor_digest,
            environment_digest,
            checks,
            observed_seconds: seconds,
            operations,
            predecessor: case.predecessor.clone(),
        }),
        id: format!("qualification/{}", case.id),
        policy_id: case.requirement_id.clone(),
        policy_digest: case.policy_digest,
        platform: case.platform,
        subjects: case.subjects.clone(),
        result: Outcome::Passed,
        report_digest,
        authority_id: authority.into(),
        nonce,
        started_at: humantime::format_rfc3339_seconds(
            finished - std::time::Duration::from_secs(seconds),
        )
        .to_string(),
        finished_at: finish.into(),
    })
}

pub(crate) fn review(arguments: &[String]) -> Result<()> {
    if arguments.len() != 3 {
        bail!("usage: review PLAN REPORT OUTPUT");
    }
    let payload = QualificationReview {
        schema_version: QUALIFICATION_REVIEW.into(),
        plan_digest: Sha256Digest::of_bytes(fs::read(&arguments[0])?),
        report_digest: Sha256Digest::of_bytes(fs::read(&arguments[1])?),
        authority_id: RELEASE_KEY_ID.into(),
        accepted: true,
    };
    write_new(
        PathBuf::from(&arguments[2]),
        &release_evidence_envelope(&payload)?,
    )
}

/// Writes one signed attestation per fitness kind the production destination demands.
///
/// Each attestation is bound to the fleet's live identities: the production
/// Hub deployment, the plan's signer roster, and the fixed Hub schema,
/// tooling, and alert-configuration identities the fleet test passes to
/// `publish` and `channel advance`. It prints those three flag values as JSON.
pub(crate) fn fitness(arguments: &[String]) -> Result<()> {
    if arguments.len() != 2 {
        bail!("usage: fitness PLAN OUTPUT");
    }
    let plan: ReleasePlan = canonical::from_slice(&fs::read(&arguments[0])?, "release plan")?;
    let output = Path::new(&arguments[1]);
    if output.exists() {
        bail!("fitness output must not already exist");
    }

    let destination = plan.destination(PRODUCTION_DESTINATION)?;
    let surface = plan.surface(destination.surface)?;
    let live = fleet_live_bindings(&plan, surface)?;
    let performed_at = humantime::format_rfc3339_seconds(SystemTime::now()).to_string();
    let profile = plan.qualification.profile(&destination.profile)?;
    for name in profile.fitness.keys() {
        let kind = plan.qualification.fitness_kind(name)?;
        let report = FitnessReport {
            schema_version: FITNESS_REPORT.into(),
            performed_at: performed_at.clone(),
            checks: kind
                .checks
                .iter()
                .map(|check| {
                    (
                        check.clone(),
                        CheckResult {
                            passed: true,
                            detail: "Synthetic fleet exercise; no environment fitness claim".into(),
                        },
                    )
                })
                .collect(),
            operator: "fleet-operator".into(),
        };
        let evidence_digest = Sha256Digest::of_bytes(canonical::to_vec(&report)?);
        let attestation = report.attest(kind, &live, evidence_digest, RELEASE_KEY_ID)?;
        write_new(
            output.join(name).join(format!("{performed_at}.json")),
            &release_evidence_envelope(&attestation)?,
        )?;
    }

    println!(
        "{}",
        json!({
            "hub_schema": HUB_SCHEMA,
            "tooling_digest": digest(TOOLING_LABEL).to_string(),
            "alert_config_digest": digest(ALERT_CONFIG_LABEL).to_string(),
        })
    );
    Ok(())
}

/// Returns the live identities `aos maintain release step` derives for a Hub surface
/// when given the fleet's fitness flags.
fn fleet_live_bindings(plan: &ReleasePlan, surface: &PlannedSurface) -> Result<LiveBindings> {
    Ok(LiveBindings {
        registry: plan.registry.clone(),
        surface: Some(surface.identity.clone()),
        surface_kind: Some(surface.kind),
        hub_schema: Some(HUB_SCHEMA.into()),
        signer_roster: Some(signer_roster_digest(plan)?),
        tooling: Some(digest(TOOLING_LABEL)),
        alert_config: Some(digest(ALERT_CONFIG_LABEL)),
    })
}

/// Signs the bootstrap intent for one environment of a prepared plan.
///
/// The fixture's plan requires one release-evidence signature, so a single
/// envelope satisfies the planned threshold.
pub(crate) fn bootstrap_intent(arguments: &[String]) -> Result<()> {
    if arguments.len() != 3 {
        bail!("usage: bootstrap-intent PLAN staging|production OUTPUT");
    }
    let plan_bytes = fs::read(&arguments[0])?;
    let plan: ReleasePlan = canonical::from_slice(&plan_bytes, "release plan")?;
    let (role, environment) = match arguments[1].as_str() {
        "staging" => (SurfaceRole::Staging, HubEnvironment::Staging),
        "production" => (SurfaceRole::Production, HubEnvironment::Production),
        other => bail!("unknown bootstrap environment {other}"),
    };
    let intent = RegistryBootstrapIntent {
        schema_version: REGISTRY_BOOTSTRAP_INTENT.into(),
        environment,
        deployment_id: plan.surface(role)?.identity.clone(),
        registry: plan.registry.clone(),
        base_commit: plan.registry_base_commit.clone(),
        plan_digest: Sha256Digest::of_bytes(&plan_bytes),
        authority_id: "fleet-release-evidence".into(),
        approved_at: TIME.into(),
    };
    intent.validate()?;
    write_new(
        PathBuf::from(&arguments[2]),
        &release_evidence_envelope(&intent)?,
    )
}
