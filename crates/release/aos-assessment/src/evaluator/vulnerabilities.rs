//! Vulnerability profile evaluation, advisory matching, and disposition resolution.
//!
//! Matches normalized advisory records against component security identities,
//! merges alias groups into canonical CVE-preferred findings, annotates CISA KEV
//! membership, and applies active reviewed dispositions without erasing findings.

use std::collections::{BTreeMap, BTreeSet};

use crate::model::{
    AdvisoryObservation, AdvisoryPackage, AdvisoryRecord, AssessmentProfile, ObservationStatus,
    SecurityDisposition, SecurityIdentity, Severity, SubjectDeclaration, Timestamp,
};
use crate::ranges::{RangeMatch, match_affected_range};

use super::output::{AppliedDisposition, ProfileCoverage, VulnerabilityFinding};
use super::{derive_coverage_state, is_stale};

pub(super) fn index_advisory_observations(
    observations: &[AdvisoryObservation],
) -> BTreeMap<(&str, &str), Vec<&AdvisoryObservation>> {
    let mut map: BTreeMap<(&str, &str), Vec<&AdvisoryObservation>> = BTreeMap::new();
    for obs in observations {
        map.entry((obs.subject_ref.as_str(), obs.component_name.as_str()))
            .or_default()
            .push(obs);
    }
    map
}

pub(super) fn evaluate_vulnerabilities_profile(
    subject: &SubjectDeclaration,
    observations: &BTreeMap<(&str, &str), Vec<&AdvisoryObservation>>,
    advisories: &[AdvisoryRecord],
    kev_cves: &BTreeSet<String>,
    dispositions: &[SecurityDisposition],
    evaluated_at: Timestamp,
    ttl_seconds: u64,
) -> (ProfileCoverage, Vec<VulnerabilityFinding>) {
    let mut reasons = BTreeSet::new();
    let mut evaluated = 0_u32;
    let mut any_failed = false;
    let mut any_stale = false;
    let mut findings = Vec::new();

    for component in &subject.components {
        let Some(security) = &component.security else {
            reasons.insert("missing-security-identity".to_owned());
            continue;
        };

        let actionable_identities: Vec<&SecurityIdentity> = security
            .identities
            .iter()
            .filter(|id| !matches!(id, SecurityIdentity::Unmapped { .. }))
            .collect();
        if actionable_identities.is_empty() {
            reasons.insert("unmapped-security-identity".to_owned());
            continue;
        }

        let Some(comp_obs) =
            observations.get(&(subject.subject_ref.as_str(), component.name.as_str()))
        else {
            reasons.insert("missing-advisory-observation".to_owned());
            continue;
        };

        let mut comp_failed = false;
        let mut comp_stale = false;
        for obs in comp_obs {
            match obs.status {
                ObservationStatus::Failed => {
                    comp_failed = true;
                    any_failed = true;
                    reasons.insert("provider-unavailable".to_owned());
                }
                ObservationStatus::Truncated => {
                    comp_failed = true;
                    any_failed = true;
                    reasons.insert("coverage-truncated".to_owned());
                }
                ObservationStatus::Complete => {}
            }
            if is_stale(obs.observed_at, evaluated_at, ttl_seconds) {
                comp_stale = true;
                any_stale = true;
                reasons.insert("observation-stale".to_owned());
            }
        }

        let mut matched_records: Vec<(&AdvisoryRecord, Option<String>)> = Vec::new();
        let mut unsupported_range = false;
        for record in advisories {
            if record.withdrawn {
                continue;
            }
            match match_record_to_component(
                record,
                &actionable_identities,
                &component.current_version,
            ) {
                ComponentMatch::Affected { fixed_version } => {
                    matched_records.push((record, fixed_version));
                }
                ComponentMatch::Unsupported => {
                    unsupported_range = true;
                    reasons.insert("advisory-range-unsupported".to_owned());
                }
                ComponentMatch::Unaffected => {}
            }
        }

        if !comp_failed && !comp_stale && !unsupported_range {
            evaluated = evaluated.saturating_add(1);
        }

        findings.extend(merge_component_findings(
            &subject.subject_ref,
            &component.name,
            &matched_records,
            kev_cves,
            dispositions,
            evaluated_at,
        ));
    }

    let total = u32::try_from(subject.components.len()).unwrap_or(u32::MAX);
    let state = derive_coverage_state(total, evaluated, any_failed, any_stale, !reasons.is_empty());

    (
        ProfileCoverage {
            profile: AssessmentProfile::Vulnerabilities,
            state,
            components_total: total,
            components_evaluated: evaluated,
            reasons: reasons.into_iter().collect(),
        },
        findings,
    )
}

enum ComponentMatch {
    Affected { fixed_version: Option<String> },
    Unaffected,
    Unsupported,
}

fn match_record_to_component(
    record: &AdvisoryRecord,
    identities: &[&SecurityIdentity],
    version: &str,
) -> ComponentMatch {
    let mut saw_unsupported = false;
    for affected in &record.affected {
        if !identities
            .iter()
            .any(|identity| identity_matches_package(identity, affected))
        {
            continue;
        }
        if affected.ranges.is_empty() {
            saw_unsupported = true;
            continue;
        }
        for range in &affected.ranges {
            match match_affected_range(version, range) {
                RangeMatch::Affected => {
                    return ComponentMatch::Affected {
                        fixed_version: range.fixed.clone(),
                    };
                }
                RangeMatch::Unsupported => saw_unsupported = true,
                RangeMatch::Unaffected => {}
            }
        }
    }
    if saw_unsupported {
        ComponentMatch::Unsupported
    } else {
        ComponentMatch::Unaffected
    }
}

fn identity_matches_package(identity: &SecurityIdentity, pkg: &AdvisoryPackage) -> bool {
    match identity {
        SecurityIdentity::Ecosystem { ecosystem, name } => {
            pkg.ecosystem
                .as_deref()
                .is_some_and(|e| e.eq_ignore_ascii_case(ecosystem))
                && pkg
                    .name
                    .as_deref()
                    .is_some_and(|n| n.eq_ignore_ascii_case(name))
        }
        SecurityIdentity::Purl { value } => pkg.purl.as_deref().is_some_and(|p| {
            let clean_id = value.split('@').next().unwrap_or(value);
            let clean_pkg = p.split('@').next().unwrap_or(p);
            clean_id.eq_ignore_ascii_case(clean_pkg)
        }),
        SecurityIdentity::Cpe { .. } => {
            let Some(prefix) = identity.cpe_prefix() else {
                return false;
            };
            pkg.cpe_prefix
                .as_deref()
                .is_some_and(|candidate| candidate.eq_ignore_ascii_case(&prefix))
        }
        SecurityIdentity::Git { .. } | SecurityIdentity::Unmapped { .. } => false,
    }
}

fn merge_component_findings(
    subject_ref: &str,
    component_name: &str,
    records: &[(&AdvisoryRecord, Option<String>)],
    kev_cves: &BTreeSet<String>,
    dispositions: &[SecurityDisposition],
    evaluated_at: Timestamp,
) -> Vec<VulnerabilityFinding> {
    // Group records sharing a canonical primary ID (preferring CVE IDs when present).
    let mut grouped: BTreeMap<String, Vec<(&AdvisoryRecord, &Option<String>)>> = BTreeMap::new();
    for (record, fixed_version) in records {
        let canonical_id = canonical_advisory_id(record);
        grouped
            .entry(canonical_id)
            .or_default()
            .push((*record, fixed_version));
    }

    let mut findings = Vec::with_capacity(grouped.len());
    for (primary_id, group) in grouped {
        let mut all_ids = BTreeSet::new();
        all_ids.insert(primary_id.clone());
        let mut severity = Severity::Unknown;
        let mut cvss_tenths: Option<u16> = None;
        let mut summary = String::new();
        let mut fixed_version: Option<String> = None;
        let mut refs = BTreeSet::new();

        for (record, fixed) in group {
            all_ids.insert(record.advisory_id.clone());
            all_ids.extend(record.aliases.iter().cloned());
            if record.severity > severity {
                severity = record.severity;
            }
            if let Some(tenths) = record.cvss_tenths {
                cvss_tenths = Some(cvss_tenths.map_or(tenths, |prev| prev.max(tenths)));
            }
            if summary.is_empty() && !record.summary.is_empty() {
                summary.clone_from(&record.summary);
            }
            if fixed_version.is_none()
                && let Some(ver) = fixed
            {
                fixed_version = Some(ver.clone());
            }
            refs.extend(record.references.iter().cloned());
        }

        let known_exploited = all_ids.iter().any(|id| kev_cves.contains(id));
        let disposition =
            find_active_disposition(dispositions, subject_ref, &all_ids, evaluated_at);

        let mut aliases = all_ids;
        aliases.remove(&primary_id);

        findings.push(VulnerabilityFinding {
            component_name: component_name.to_owned(),
            advisory_id: primary_id,
            aliases,
            severity,
            cvss_tenths,
            known_exploited,
            summary: if summary.is_empty() {
                "Advisory details unavailable".to_owned()
            } else {
                summary
            },
            fixed_version,
            disposition,
            references: refs.into_iter().collect(),
        });
    }
    findings
}

fn canonical_advisory_id(record: &AdvisoryRecord) -> String {
    if record.advisory_id.starts_with("CVE-") {
        return record.advisory_id.clone();
    }
    if let Some(cve) = record.aliases.iter().find(|id| id.starts_with("CVE-")) {
        return cve.clone();
    }
    record.advisory_id.clone()
}

fn find_active_disposition(
    dispositions: &[SecurityDisposition],
    subject_ref: &str,
    advisory_ids: &BTreeSet<String>,
    evaluated_at: Timestamp,
) -> Option<AppliedDisposition> {
    dispositions
        .iter()
        .filter(|d| {
            d.subject_ref == subject_ref
                && advisory_ids.contains(&d.advisory_id)
                && d.expires_at > evaluated_at
        })
        .min_by(|a, b| a.disposition_id.cmp(&b.disposition_id))
        .map(|d| AppliedDisposition {
            disposition_id: d.disposition_id.clone(),
            decision: d.decision,
            expires_at: d.expires_at,
        })
}
