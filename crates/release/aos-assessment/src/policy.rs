//! Deterministic automation exit-policy evaluation over immutable assessments.
//!
//! Both `aos maintain assess` and `aos hub maintain scan --wait` evaluate
//! `--fail-on updates,vulnerabilities,coverage` through [`evaluate_policy`],
//! returning [`crate::POLICY_FAILURE_EXIT_CODE`] (`20`) whenever any requested
//! trigger matches without modifying committed scan receipts or granting
//! release authority.

use std::collections::BTreeSet;

use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};

use crate::POLICY_FAILURE_EXIT_CODE;
use crate::evaluator::PackageAssessmentV1;
use crate::model::Severity;

/// One trigger selectable via `--fail-on`.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum FailOnCondition {
    /// Fail when any subject has an eligible upstream update.
    Updates,
    /// Fail when any subject has an unresolved vulnerability meeting `min_severity`.
    Vulnerabilities,
    /// Fail when any subject profile has a non-complete coverage state.
    Coverage,
}

impl FailOnCondition {
    /// Parses a comma-separated `--fail-on` list into a sorted condition set.
    ///
    /// # Errors
    ///
    /// Returns an error if the list is empty or contains an unknown condition.
    pub fn parse_list(raw: &str) -> Result<BTreeSet<Self>> {
        let mut set = BTreeSet::new();
        for token in raw.split(',').map(str::trim).filter(|t| !t.is_empty()) {
            let cond = match token {
                "updates" => Self::Updates,
                "vulnerabilities" => Self::Vulnerabilities,
                "coverage" => Self::Coverage,
                other => bail!(
                    "unsupported --fail-on condition '{other}'; expected updates, vulnerabilities, or coverage"
                ),
            };
            set.insert(cond);
        }
        if set.is_empty() {
            bail!("--fail-on requires at least one condition");
        }
        Ok(set)
    }

    /// Returns the canonical wire name for this condition.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Updates => "updates",
            Self::Vulnerabilities => "vulnerabilities",
            Self::Coverage => "coverage",
        }
    }
}

/// Caller-supplied automation gate policy.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct FailOnPolicy {
    /// Conditions that trigger a policy exit.
    pub conditions: BTreeSet<FailOnCondition>,
    /// Minimum severity for `Vulnerabilities` matches (defaults to `Low`).
    #[serde(default = "default_min_severity")]
    pub min_severity: Severity,
}

const fn default_min_severity() -> Severity {
    Severity::Low
}

/// Deterministic policy evaluation result bound to an assessment digest.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct PolicyOutcome {
    /// Whether any requested condition matched.
    pub failed: bool,
    /// Process exit code (`0` on pass, [`POLICY_FAILURE_EXIT_CODE`] on match).
    pub exit_code: i32,
    /// Conditions that matched the assessment.
    pub matched_conditions: Vec<FailOnCondition>,
    /// Human-readable match reasons.
    pub reasons: Vec<String>,
}

/// Evaluates `policy` against an immutable [`PackageAssessmentV1`].
#[must_use]
pub fn evaluate_policy(assessment: &PackageAssessmentV1, policy: &FailOnPolicy) -> PolicyOutcome {
    let mut matched = Vec::new();
    let mut reasons = Vec::new();

    if policy.conditions.contains(&FailOnCondition::Updates)
        && assessment.summary.subjects_with_updates > 0
    {
        matched.push(FailOnCondition::Updates);
        reasons.push(format!(
            "{} subject(s) have eligible upstream updates",
            assessment.summary.subjects_with_updates
        ));
    }

    if policy
        .conditions
        .contains(&FailOnCondition::Vulnerabilities)
    {
        let matching_vulns: usize = assessment
            .subjects
            .iter()
            .flat_map(|subject| subject.vulnerabilities.iter())
            .filter(|finding| finding.is_unresolved() && finding.severity >= policy.min_severity)
            .count();
        if matching_vulns > 0 {
            matched.push(FailOnCondition::Vulnerabilities);
            reasons.push(format!(
                "{matching_vulns} unresolved vulnerability finding(s) at or above severity {}",
                policy.min_severity
            ));
        }
    }

    if policy.conditions.contains(&FailOnCondition::Coverage)
        && assessment.summary.coverage_gaps > 0
    {
        matched.push(FailOnCondition::Coverage);
        reasons.push(format!(
            "{} subject profile(s) have incomplete, stale, or failed coverage",
            assessment.summary.coverage_gaps
        ));
    }

    let failed = !matched.is_empty();
    PolicyOutcome {
        failed,
        exit_code: if failed { POLICY_FAILURE_EXIT_CODE } else { 0 },
        matched_conditions: matched,
        reasons,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evaluator::{AssessmentInput, DEFAULT_FRESHNESS_TTL_SECONDS, evaluate};
    use crate::model::{AssessmentProfile, Timestamp};

    #[test]
    fn parses_conditions_and_rejects_unknown() {
        let parsed = FailOnCondition::parse_list("updates,vulnerabilities,coverage").expect("ok");
        assert_eq!(parsed.len(), 3);
        assert!(FailOnCondition::parse_list("unknown").is_err());
        assert!(FailOnCondition::parse_list("").is_err());
    }

    #[test]
    fn empty_policy_passes_with_zero_exit() {
        let assessment = evaluate(&AssessmentInput {
            profiles: vec![AssessmentProfile::Updates],
            evaluated_at: Timestamp::from_unix_seconds(1_770_000_000).expect("ts"),
            freshness_ttl_seconds: DEFAULT_FRESHNESS_TTL_SECONDS,
            subjects: Vec::new(),
            upstream_observations: Vec::new(),
            advisory_observations: Vec::new(),
            advisories: Vec::new(),
            kev_cves: BTreeSet::new(),
            dispositions: Vec::new(),
        })
        .expect("eval");

        let outcome = evaluate_policy(&assessment, &FailOnPolicy::default());
        assert!(!outcome.failed);
        assert_eq!(outcome.exit_code, 0);
    }
}
