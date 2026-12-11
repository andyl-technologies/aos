//! Scenario report validation and canonical executor response assembly.
//!
//! Verifies that a raw native scenario report binds the exact request identity,
//! case checks, monotonic UTC execution timestamps, environment inventory, and
//! native adapter matrix observations before constructing the canonical
//! [`QualificationExecutorResponse`].

use std::collections::BTreeMap;

use anyhow::{Context as _, Result, bail};
use aos_release_format::Sha256Digest;
use aos_release_format::canonical;
use aos_release_format::evidence::{
    Outcome, QUALIFICATION_EXECUTOR_RESPONSE, QualificationExecutorRequest,
    QualificationExecutorResponse, TestResult,
};
use aos_release_format::qualification::claims::CompatibilityAssessment;
use aos_release_format::qualification::environment::EnvironmentInventory;
use aos_release_format::release_tests::{
    CheckResult, NATIVE_ADAPTER_MATRIX_CHECK, NATIVE_ADAPTER_MATRIX_REQUIREMENT,
    NativeAdapterMatrixObservation, QualificationObservation, native_adapter_matrix_check,
    validate_native_adapter_matrix_observation,
};
use serde::Deserialize;

use super::super::qualification_run;

pub(super) const SCENARIO_REPORT: &str = "aos.release.qualification-scenario-report/v1";

/// Common evidence fields embedded in every canonical native scenario report.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ScenarioReport {
    pub(super) schema_version: String,
    pub(super) registry: String,
    pub(super) release_id: String,
    pub(super) staging_receipt_digest: Sha256Digest,
    pub(super) manifest_digest: Sha256Digest,
    pub(super) case_digest: Sha256Digest,
    pub(super) started_at: String,
    pub(super) finished_at: String,
    pub(super) observed_seconds: u64,
    pub(super) checks: BTreeMap<String, CheckResult>,
    pub(super) operations: BTreeMap<String, u64>,
    #[serde(default)]
    pub(super) environment: Option<serde_json::Value>,
    #[serde(default)]
    pub(super) assessment: Option<CompatibilityAssessment>,
    #[serde(default)]
    pub(super) capabilities:
        Option<aos_release_format::qualification::capabilities::CapabilityEvidence>,
    #[serde(default)]
    pub(super) native_adapter_matrix: Option<NativeAdapterMatrixObservation>,
}

pub(super) fn build_response(
    request: &QualificationExecutorRequest,
    registry_bytes: &[u8],
    report_bytes: &[u8],
    report: serde_json::Value,
    fields: ScenarioReport,
    identity: &str,
) -> Result<QualificationExecutorResponse> {
    let case = &request.qualification_case;
    validate_report_fields(request, case, &fields)?;

    let environment = match (&case.target, fields.environment.as_ref()) {
        (Some(_), Some(value)) => Some(serde_json::from_value::<EnvironmentInventory>(
            value.clone(),
        )?),
        _ => None,
    };
    let environment_digest = if let Some(environment) = &environment {
        environment.digest()?
    } else if let Some(assessment) = &fields.assessment {
        assessment.scope_digest
    } else {
        let value = fields
            .environment
            .as_ref()
            .context("scenario report lacks its execution environment inventory")?;
        Sha256Digest::of_bytes(&canonical::canonical_json(value)?)
    };
    let executor_digest = Sha256Digest::of_bytes(registry_bytes);
    let (checks, native_adapter_matrix) = if case.requirement_id
        == NATIVE_ADAPTER_MATRIX_REQUIREMENT
    {
        let matrix = fields.native_adapter_matrix.ok_or_else(|| {
            anyhow::anyhow!("native adapter matrix report lacks exact per-cell evidence")
        })?;
        let passed = validate_native_adapter_matrix_observation(
            case,
            environment_digest,
            executor_digest,
            &matrix,
        )?;
        let check_name = case
            .checks
            .iter()
            .find(|check| check.as_str() == NATIVE_ADAPTER_MATRIX_CHECK)
            .ok_or_else(|| anyhow::anyhow!("native adapter matrix case lacks its policy check"))?;
        let mut checks = fields.checks;
        checks.insert(
            check_name.clone(),
            native_adapter_matrix_check(&matrix, passed)?,
        );
        (checks, Some(matrix))
    } else {
        (fields.checks, None)
    };
    let passed = checks.values().all(|check| check.passed);
    let evidence = TestResult {
        qualification: Some(QualificationObservation {
            capabilities: fields.capabilities,
            environment,
            assessment: fields.assessment,
            native_adapter_matrix,
            case_digest: case.digest()?,
            executor_digest,
            environment_digest,
            checks,
            observed_seconds: fields.observed_seconds,
            operations: fields.operations,
            predecessor: case.predecessor.clone(),
        }),
        id: format!("qualification/{}", case.id),
        policy_id: request.policy_id.clone(),
        policy_digest: request.policy_digest,
        platform: case.platform,
        subjects: request.subjects.clone(),
        result: if passed {
            Outcome::Passed
        } else {
            Outcome::Failed
        },
        report_digest: Sha256Digest::of_bytes(report_bytes),
        authority_id: identity.to_owned(),
        nonce: Some(request.nonce.clone()),
        started_at: fields.started_at,
        finished_at: fields.finished_at,
    };
    evidence.validate()?;
    let response = QualificationExecutorResponse {
        schema_version: QUALIFICATION_EXECUTOR_RESPONSE.to_owned(),
        request_digest: request.digest()?,
        evidence,
        report,
    };
    qualification_run::verify_executor_response(request, identity, &response)?;
    Ok(response)
}

pub(super) fn validate_report_fields(
    request: &QualificationExecutorRequest,
    case: &aos_release_format::release_tests::ReleaseTest,
    report: &ScenarioReport,
) -> Result<()> {
    if report.schema_version != SCENARIO_REPORT {
        bail!("unsupported qualification scenario report schema");
    }
    if report.registry != request.registry
        || report.release_id != request.release_id
        || report.staging_receipt_digest != request.staging_receipt_digest
        || report.manifest_digest != request.manifest_digest
        || report.case_digest != case.digest()?
    {
        bail!("scenario report identity differs from the exact qualification request");
    }
    if case.requirement_id == NATIVE_ADAPTER_MATRIX_REQUIREMENT {
        let matrix_checks = case
            .checks
            .iter()
            .filter(|check| check.as_str() == NATIVE_ADAPTER_MATRIX_CHECK)
            .collect::<Vec<_>>();
        let required = case
            .checks
            .iter()
            .filter(|check| check.as_str() != NATIVE_ADAPTER_MATRIX_CHECK)
            .collect::<std::collections::BTreeSet<_>>();
        let actual = report
            .checks
            .keys()
            .collect::<std::collections::BTreeSet<_>>();
        if matrix_checks.len() != 1
            || report.native_adapter_matrix.is_none()
            || actual != required
            || report
                .checks
                .values()
                .any(|check| check.detail.trim().is_empty())
        {
            bail!("native adapter matrix report checks differ from the exact qualification case");
        }
    } else {
        let required = case
            .checks
            .iter()
            .collect::<std::collections::BTreeSet<_>>();
        let actual = report
            .checks
            .keys()
            .collect::<std::collections::BTreeSet<_>>();
        if report.native_adapter_matrix.is_some()
            || actual != required
            || report
                .checks
                .values()
                .any(|check| check.detail.trim().is_empty())
        {
            bail!("scenario report checks differ from the exact qualification case");
        }
    }
    let start = humantime::parse_rfc3339(&report.started_at)?;
    let finish = humantime::parse_rfc3339(&report.finished_at)?;
    if !report.started_at.ends_with('Z')
        || !report.finished_at.ends_with('Z')
        || start > finish
        || report.observed_seconds > finish.duration_since(start)?.as_secs()
    {
        bail!("scenario report has inconsistent execution times");
    }
    match (&case.target, &report.environment, &report.assessment) {
        (Some(_), Some(_), Some(_)) => {}
        (Some(_), None, Some(_))
            if case.claim.as_ref().is_some_and(|claim| {
                claim.minimum_assurance
                    == aos_release_format::qualification::claims::AssuranceLevel::A1
            }) => {}
        (Some(_), _, _) => {
            bail!("target scenario report lacks its environment or compatibility assessment")
        }
        (None, Some(_), None) => {}
        (None, _, _) => {
            bail!("release and package reports require an unscoped environment inventory")
        }
    }
    Ok(())
}
