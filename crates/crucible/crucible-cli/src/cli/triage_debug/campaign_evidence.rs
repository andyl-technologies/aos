//! Campaign finding capture, compact summary ledger serialization, and triage projection.
//!
//! A campaign findings ledger carries the semantic finding records and native
//! triage replay payloads without embedding raw RPC request/response
//! transcripts:
//!
//! ```text
//! crucible.failure-triage.findings-ledger.v4
//! ledger_kind=campaign
//! {"findings":[...]}
//! ```

use serde::{Deserialize, Serialize};

use super::*;
use crate::cli_triage_debug::ledger_format::{
    ledger_hex, parse_reproduction_finding_evidence, reproduction_findings_ledger_bytes,
};

#[path = "campaign_evidence/capture.rs"]
mod capture;

#[cfg(test)]
pub(crate) use capture::capture_campaign_triage_finding;
pub(crate) use capture::capture_campaign_triage_finding_from_service;

const MAX_CAMPAIGN_FINDINGS_LEDGER_BYTES: usize = 1024 * 1024 * 1024;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SerializedCampaignFindingsLedger {
    findings: Vec<SerializedCampaignFindingSummary>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SerializedCampaignFindingSummary {
    campaign: String,
    snapshot: String,
    finding_hex: String,
    observation_hex: String,
    reproduction_hex: String,
    minimized_reproduction_hex: Option<String>,
    occurrences: Vec<SerializedCampaignOccurrenceSummary>,
    report_ledger: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SerializedCampaignOccurrenceSummary {
    bundle_hex: String,
    observation_hex: String,
    reproduction_hex: String,
    minimized_reproduction_hex: String,
    triage_replays: Option<SerializedCampaignOccurrenceTriageReplays>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SerializedCampaignOccurrenceTriageReplays {
    minimization_original_hex: String,
    minimization_selected_hex: String,
    verification_original_hex: String,
    verification_selected_hex: String,
}

pub(crate) fn campaign_findings_ledger_bytes(
    evidence: &[CampaignTriageFindingEvidence],
) -> Result<Vec<u8>, CliError> {
    let mut canonical = BTreeMap::new();
    for item in evidence {
        let finding_id = item
            .finding
            .id()
            .map_err(|error| artifact_error(format!("campaign finding ID is invalid: {error}")))?;
        validate_campaign_triage_finding(0, finding_id, item)?;
        if let Some(existing) = canonical.insert(finding_id, item)
            && existing != item
        {
            return Err(artifact_error(
                "cannot write conflicting campaign evidence for one finding",
            ));
        }
    }

    let mut findings = Vec::with_capacity(canonical.len());
    for item in canonical.values() {
        let report_bytes = reproduction_findings_ledger_bytes(std::slice::from_ref(&item.report))?;
        let report_ledger = String::from_utf8(report_bytes)
            .map_err(|_| artifact_error("campaign finding report ledger is not UTF-8"))?;
        let occurrences = item
            .occurrences
            .iter()
            .map(|occurrence| SerializedCampaignOccurrenceSummary {
                bundle_hex: ledger_hex(&occurrence.bundle.canonical_bytes()),
                observation_hex: ledger_hex(&occurrence.observation.canonical_bytes()),
                reproduction_hex: ledger_hex(&occurrence.reproduction.canonical_bytes()),
                minimized_reproduction_hex: ledger_hex(
                    &occurrence.minimized_reproduction.canonical_bytes(),
                ),
                triage_replays: occurrence.triage_replays.as_ref().map(|replays| {
                    SerializedCampaignOccurrenceTriageReplays {
                        minimization_original_hex: ledger_hex(
                            &replays.minimization_original.canonical_bytes(),
                        ),
                        minimization_selected_hex: ledger_hex(
                            &replays.minimization_selected.canonical_bytes(),
                        ),
                        verification_original_hex: ledger_hex(
                            &replays.verification_original.canonical_bytes(),
                        ),
                        verification_selected_hex: ledger_hex(
                            &replays.verification_selected.canonical_bytes(),
                        ),
                    }
                }),
            })
            .collect();
        findings.push(SerializedCampaignFindingSummary {
            campaign: item.campaign.as_str().to_owned(),
            snapshot: item.snapshot.to_string(),
            finding_hex: ledger_hex(&item.finding.canonical_bytes()),
            observation_hex: ledger_hex(&item.observation.canonical_bytes()),
            reproduction_hex: ledger_hex(&item.reproduction.canonical_bytes()),
            minimized_reproduction_hex: item
                .minimized_reproduction
                .as_ref()
                .map(|reproduction| ledger_hex(&reproduction.canonical_bytes())),
            occurrences,
            report_ledger,
        });
    }

    let body = serde_json::to_string(&SerializedCampaignFindingsLedger { findings })
        .map_err(|error| artifact_error(format!("serialize campaign findings ledger: {error}")))?;
    let total_len = FAILURE_TRIAGE_FINDINGS_LEDGER_SCHEMA.len() + 24 + body.len();
    if total_len > MAX_CAMPAIGN_FINDINGS_LEDGER_BYTES {
        return Err(artifact_error(format!(
            "campaign findings ledger ({total_len} bytes) exceeds {MAX_CAMPAIGN_FINDINGS_LEDGER_BYTES} bytes"
        )));
    }
    let mut bytes = Vec::with_capacity(total_len);
    bytes.extend_from_slice(FAILURE_TRIAGE_FINDINGS_LEDGER_SCHEMA.as_bytes());
    bytes.extend_from_slice(b"\nledger_kind=campaign\n");
    bytes.extend_from_slice(body.as_bytes());
    drop(body);
    bytes.push(b'\n');
    Ok(bytes)
}

pub(crate) fn parse_campaign_findings_ledger_bytes(
    store: &crucible_engine::LocalDagStore,
    bytes: &[u8],
    text: &str,
) -> Result<LoadedTriageFindings, CliError> {
    if bytes.len() > MAX_CAMPAIGN_FINDINGS_LEDGER_BYTES {
        return Err(artifact_error(format!(
            "campaign findings ledger exceeds {MAX_CAMPAIGN_FINDINGS_LEDGER_BYTES} bytes"
        )));
    }

    let mut lines = text.lines();
    if lines.next() != Some(FAILURE_TRIAGE_FINDINGS_LEDGER_SCHEMA)
        || lines.next() != Some("ledger_kind=campaign")
    {
        return Err(artifact_error(
            "unsupported campaign findings ledger schema",
        ));
    }
    let body = lines
        .next()
        .ok_or_else(|| artifact_error("campaign findings ledger is missing summary payload"))?;
    if lines.any(|line| !line.trim().is_empty()) {
        return Err(artifact_error(
            "campaign findings ledger contains unexpected trailing lines",
        ));
    }
    let serialized: SerializedCampaignFindingsLedger = serde_json::from_str(body)
        .map_err(|error| artifact_error(format!("malformed campaign findings ledger: {error}")))?;

    let mut signed_findings = Vec::new();
    let mut report_evidence = BTreeMap::new();
    let mut campaign_evidence = Vec::new();
    let mut previous_finding_id = None;
    for (index, entry) in serialized.findings.into_iter().enumerate() {
        let item = decode_campaign_finding_summary(store, index, entry)?;
        let finding_id = item
            .finding
            .id()
            .map_err(|error| artifact_error(format!("finding {index} ID is invalid: {error}")))?;
        if previous_finding_id.is_some_and(|previous| previous >= finding_id) {
            return Err(artifact_error(
                "campaign findings are not in canonical finding-ID order",
            ));
        }
        previous_finding_id = Some(finding_id);
        validate_campaign_triage_finding(index, finding_id, &item)?;

        let mut occurrence_reports = Vec::new();
        for occurrence in &item.occurrences {
            let Some(replays) =
                campaign_occurrence_native_triage_replays(occurrence, &item.report)?
            else {
                continue;
            };
            let report = triage_finding_evidence_from_replay(&replays.minimization_original);
            let stored = store
                .put(&report.finding.artifact.to_compact_binary())
                .map_err(CliError::Store)?;
            if stored != report.finding.artifact.id() {
                return Err(artifact_error(format!(
                    "finding {index} occurrence reproduction payload has the wrong identity"
                )));
            }
            occurrence_reports.push(report);
        }
        if occurrence_reports
            .iter()
            .all(|report| report.finding.artifact.id() != item.report.finding.artifact.id())
        {
            occurrence_reports.push(item.report.clone());
        }
        for report in occurrence_reports {
            let artifact = report.finding.artifact.id();
            match report_evidence.entry(artifact) {
                Entry::Vacant(slot) => {
                    signed_findings.push(crucible_engine::FailureClusterFinding::new(
                        artifact,
                        report.discovery_signature.clone(),
                    ));
                    slot.insert(report);
                }
                Entry::Occupied(slot)
                    if slot.get().discovery_signature.report_material()
                        == report.discovery_signature.report_material() => {}
                Entry::Occupied(_) => {
                    return Err(artifact_error(
                        "campaign findings repeat a reproduction artifact with conflicting authenticated native signatures",
                    ));
                }
            }
        }
        campaign_evidence.push(item);
    }

    let ledger = crucible_engine::FailureFindingsLedger::from_signed_findings(signed_findings)
        .map_err(|_| artifact_error("campaign findings contain conflicting signatures"))?;
    Ok(LoadedTriageFindings {
        ledger,
        evidence: report_evidence,
        campaign_evidence,
        artifact_bytes: bytes.to_vec(),
    })
}

fn decode_campaign_finding_summary(
    store: &crucible_engine::LocalDagStore,
    index: usize,
    entry: SerializedCampaignFindingSummary,
) -> Result<CampaignTriageFindingEvidence, CliError> {
    let campaign = crucible_campaign::CampaignName::new(&entry.campaign)
        .map_err(|error| artifact_error(format!("finding {index} campaign is invalid: {error}")))?;
    let snapshot = crucible_campaign::CampaignSnapshotId::parse(&entry.snapshot)
        .map_err(|error| artifact_error(format!("finding {index} snapshot is invalid: {error}")))?;
    let finding = crucible_campaign::Finding::from_canonical_bytes(&parse_hex_bytes(
        index,
        "finding_hex",
        &entry.finding_hex,
    )?)
    .map_err(|error| artifact_error(format!("finding {index} body is invalid: {error}")))?;
    let observation = crucible_campaign::Observation::from_canonical_bytes(&parse_hex_bytes(
        index,
        "observation_hex",
        &entry.observation_hex,
    )?)
    .map_err(|error| artifact_error(format!("finding {index} observation is invalid: {error}")))?;
    let reproduction = crucible_campaign::ReproductionArtifact::from_canonical_bytes(
        &parse_hex_bytes(index, "reproduction_hex", &entry.reproduction_hex)?,
    )
    .map_err(|error| artifact_error(format!("finding {index} reproduction is invalid: {error}")))?;
    let minimized_reproduction = entry
        .minimized_reproduction_hex
        .as_deref()
        .map(|hex| {
            crucible_campaign::ReproductionArtifact::from_canonical_bytes(&parse_hex_bytes(
                index,
                "minimized_reproduction_hex",
                hex,
            )?)
            .map_err(|error| {
                artifact_error(format!(
                    "finding {index} minimized reproduction is invalid: {error}"
                ))
            })
        })
        .transpose()?;

    if entry.occurrences.len() > crucible_campaign::MAX_FINDING_OCCURRENCES as usize {
        return Err(artifact_error(format!(
            "finding {index} occurrence count exceeds bound"
        )));
    }
    let mut occurrences = Vec::with_capacity(entry.occurrences.len());
    for occurrence in entry.occurrences {
        let bundle = crucible_campaign::FindingCandidateBundle::from_canonical_bytes(
            &parse_hex_bytes(index, "bundle_hex", &occurrence.bundle_hex)?,
        )
        .map_err(|error| artifact_error(format!("finding {index} bundle is invalid: {error}")))?;
        let obs = crucible_campaign::Observation::from_canonical_bytes(&parse_hex_bytes(
            index,
            "occurrence.observation_hex",
            &occurrence.observation_hex,
        )?)
        .map_err(|error| {
            artifact_error(format!(
                "finding {index} occurrence observation is invalid: {error}"
            ))
        })?;
        let repro =
            crucible_campaign::ReproductionArtifact::from_canonical_bytes(&parse_hex_bytes(
                index,
                "occurrence.reproduction_hex",
                &occurrence.reproduction_hex,
            )?)
            .map_err(|error| {
                artifact_error(format!(
                    "finding {index} occurrence reproduction is invalid: {error}"
                ))
            })?;
        let min_repro =
            crucible_campaign::ReproductionArtifact::from_canonical_bytes(&parse_hex_bytes(
                index,
                "occurrence.minimized_reproduction_hex",
                &occurrence.minimized_reproduction_hex,
            )?)
            .map_err(|error| {
                artifact_error(format!(
                    "finding {index} occurrence minimized reproduction is invalid: {error}"
                ))
            })?;
        let triage_replays = occurrence
            .triage_replays
            .map(|replays| {
                Ok::<_, CliError>(CampaignFindingOccurrenceTriageReplays {
                    minimization_original: decode_triage_replay_record(
                        index,
                        "minimization_original_hex",
                        &replays.minimization_original_hex,
                    )?,
                    minimization_selected: decode_triage_replay_record(
                        index,
                        "minimization_selected_hex",
                        &replays.minimization_selected_hex,
                    )?,
                    verification_original: decode_triage_replay_record(
                        index,
                        "verification_original_hex",
                        &replays.verification_original_hex,
                    )?,
                    verification_selected: decode_triage_replay_record(
                        index,
                        "verification_selected_hex",
                        &replays.verification_selected_hex,
                    )?,
                })
            })
            .transpose()?;
        occurrences.push(CampaignFindingOccurrenceSummary {
            bundle,
            observation: obs,
            reproduction: repro,
            minimized_reproduction: min_repro,
            triage_replays,
        });
    }

    let stored = store.put(reproduction.payload()).map_err(CliError::Store)?;
    if stored != crucible_engine::ContentHash::from_bytes(reproduction.payload()) {
        return Err(artifact_error(format!(
            "finding {index} reproduction payload has the wrong content hash"
        )));
    }
    let report =
        decode_embedded_report_for_occurrences(store, index, &occurrences, &entry.report_ledger)?;

    Ok(CampaignTriageFindingEvidence {
        campaign,
        snapshot,
        finding,
        observation,
        reproduction,
        minimized_reproduction,
        occurrences,
        report,
    })
}

fn decode_triage_replay_record(
    index: usize,
    field: &str,
    hex: &str,
) -> Result<crucible_campaign::FindingTriageReplayEvidence, CliError> {
    let bytes = parse_hex_bytes(index, field, hex)?;
    crucible_campaign::FindingTriageReplayEvidence::from_canonical_bytes(&bytes).map_err(|error| {
        artifact_error(format!(
            "finding {index} triage replay `{field}` is invalid: {error}"
        ))
    })
}

fn decode_embedded_report_for_occurrences(
    store: &crucible_engine::LocalDagStore,
    index: usize,
    occurrences: &[CampaignFindingOccurrenceSummary],
    report_ledger: &str,
) -> Result<TriageFindingEvidence, CliError> {
    // Reconstruct the embedded report from authenticated native occurrence
    // replay evidence when present (preserving full causal_entries for
    // OfflineAssertionChecker) and verify report_ledger byte-for-byte.
    let mut saw_native_replay = false;
    for occurrence in occurrences {
        let Some(report) = capture::report_from_occurrence(occurrence)? else {
            continue;
        };
        saw_native_replay = true;
        let expected_ledger = reproduction_findings_ledger_bytes(std::slice::from_ref(&report))?;
        if expected_ledger.as_slice() == report_ledger.as_bytes() {
            return Ok(report);
        }
    }
    if saw_native_replay {
        return Err(artifact_error(format!(
            "finding {index} embedded report ledger disagrees with authenticated occurrence replay"
        )));
    }
    parse_embedded_report_ledger(store, index, report_ledger)
}

fn parse_embedded_report_ledger(
    store: &crucible_engine::LocalDagStore,
    index: usize,
    text: &str,
) -> Result<TriageFindingEvidence, CliError> {
    let mut lines = text.lines();
    if lines.next() != Some(FAILURE_TRIAGE_FINDINGS_LEDGER_SCHEMA)
        || lines.next() != Some("ledger_kind=reproduction")
        || lines.next() != Some("finding_count=1")
    {
        return Err(artifact_error(format!(
            "finding {index} embedded report ledger header is invalid"
        )));
    }
    let mut fields = BTreeMap::new();
    for line in lines {
        if line.trim().is_empty() {
            continue;
        }
        let Some(rest) = line.strip_prefix("finding.0.") else {
            return Err(artifact_error(format!(
                "finding {index} embedded report ledger line is malformed"
            )));
        };
        let Some((key, value)) = rest.split_once('=') else {
            return Err(artifact_error(format!(
                "finding {index} embedded report ledger field is malformed"
            )));
        };
        if fields.insert(key.to_owned(), value.to_owned()).is_some() {
            return Err(artifact_error(format!(
                "finding {index} embedded report ledger has a duplicate field"
            )));
        }
    }
    parse_reproduction_finding_evidence(store, index, &fields)
}

pub(super) fn validate_campaign_triage_finding(
    index: usize,
    expected_finding_id: crucible_campaign::FindingId,
    item: &CampaignTriageFindingEvidence,
) -> Result<(), CliError> {
    let finding_id = item
        .finding
        .id()
        .map_err(|error| artifact_error(format!("finding {index} ID is invalid: {error}")))?;
    let observation_id = item.observation.id().map_err(|error| {
        artifact_error(format!(
            "finding {index} observation ID is invalid: {error}"
        ))
    })?;
    let reproduction_id = item.reproduction.id().map_err(|error| {
        artifact_error(format!(
            "finding {index} reproduction ID is invalid: {error}"
        ))
    })?;
    let minimized_id = item
        .minimized_reproduction
        .as_ref()
        .map(crucible_campaign::ReproductionArtifact::id)
        .transpose()
        .map_err(|error| {
            artifact_error(format!(
                "finding {index} minimized reproduction ID is invalid: {error}"
            ))
        })?;
    let expected_occurrences =
        usize::try_from(item.finding.candidate_occurrence_count()).map_err(|_| {
            artifact_error(format!(
                "finding {index} candidate occurrence count is invalid"
            ))
        })?;
    if item.occurrences.len() != expected_occurrences {
        return Err(artifact_error(format!(
            "finding {index} occurrence count disagrees with finding record"
        )));
    }
    for occurrence in &item.occurrences {
        validate_campaign_occurrence(index, occurrence, &item.report)?;
    }

    let report_fingerprint =
        crucible_campaign::CampaignHash::from_bytes(item.report.finding.finding_fingerprint.bytes);
    let report_configuration =
        crucible_campaign::CampaignHash::from_bytes(item.report.finding.configuration.bytes);
    let report_failure_matches = match (item.finding.signature().kind(), &item.report.failure) {
        (
            crucible_campaign::FindingKind::PropertyViolation,
            crucible_model::FailureClusterReportFailure::Property(property),
        ) => {
            item.finding.signature().property() == Some(property.violation.assertion.name.as_str())
        }
        (
            crucible_campaign::FindingKind::Timeout,
            crucible_model::FailureClusterReportFailure::Timeout(_),
        ) => true,
        _ => false,
    };
    if finding_id != expected_finding_id
        || item.finding.observation() != observation_id
        || item.finding.reproduction() != reproduction_id
        || item.finding.minimized() != minimized_id
        || item.reproduction.configuration() != item.observation.child()
        || item.reproduction.configuration_artifact() != item.observation.child_content()
        || item.reproduction.finding_fingerprint() != item.finding.signature().fingerprint()
        || item.reproduction.finding_fingerprint() != report_fingerprint
        || item.reproduction.configuration().as_hash() != report_configuration
        || item.reproduction.payload() != item.report.finding.artifact.to_compact_binary()
        || !report_failure_matches
    {
        return Err(artifact_error(format!(
            "finding {index} campaign records disagree with their report projection"
        )));
    }
    Ok(())
}

fn validate_campaign_occurrence(
    index: usize,
    occurrence: &CampaignFindingOccurrenceSummary,
    template: &TriageFindingEvidence,
) -> Result<(), CliError> {
    let obs_id = occurrence.observation.id().map_err(|error| {
        artifact_error(format!(
            "finding {index} occurrence observation ID is invalid: {error}"
        ))
    })?;
    let repro_id = occurrence.reproduction.id().map_err(|error| {
        artifact_error(format!(
            "finding {index} occurrence reproduction ID is invalid: {error}"
        ))
    })?;
    let min_id = occurrence.minimized_reproduction.id().map_err(|error| {
        artifact_error(format!(
            "finding {index} occurrence minimized ID is invalid: {error}"
        ))
    })?;
    if occurrence.bundle.observation() != obs_id
        || occurrence.bundle.reproduction() != repro_id
        || occurrence.bundle.minimized() != min_id
        || occurrence.bundle.triage_evidence().is_some() != occurrence.triage_replays.is_some()
    {
        return Err(artifact_error(format!(
            "finding {index} occurrence summary disagrees with its candidate bundle"
        )));
    }
    let _ = campaign_occurrence_native_triage_replays(occurrence, template)?;
    Ok(())
}

pub(super) fn build_campaign_triage_minimization(
    plan: &TriageInvocationPlan,
    clustering: &crucible_engine::FailureClusteringResult,
    findings: &LoadedTriageFindings,
) -> Result<crucible_engine::FailureSignaturePreservingMinimizationResult, CliError> {
    let mut campaign_by_artifact = BTreeMap::new();
    for item in &findings.campaign_evidence {
        campaign_by_artifact
            .entry(item.report.finding.artifact.id())
            .or_insert(item);
        for occurrence in &item.occurrences {
            if occurrence.triage_replays.is_some() {
                campaign_by_artifact
                    .entry(crucible_engine::ContentHash::from_bytes(
                        occurrence.reproduction.payload(),
                    ))
                    .or_insert(item);
            }
        }
    }
    let mut runs = Vec::new();
    for cluster in &clustering.clusters {
        let selected_members = selected_triage_members(plan.minimize, cluster.members.as_slice())?;
        for member in selected_members {
            let item = campaign_by_artifact
                .get(&member.reproduction_artifact)
                .copied()
                .ok_or_else(|| {
                    artifact_error("campaign finding is missing for a selected triage member")
                })?;
            let occurrence = campaign_occurrence_for_artifact(item, member.reproduction_artifact)
                .ok_or_else(|| {
                artifact_error(
                    "campaign finding has no retained candidate occurrence for a selected triage member",
                )
            })?;
            let replays = campaign_occurrence_native_triage_replays(occurrence, &item.report)?
                .ok_or_else(|| {
                    artifact_error(
                        "campaign finding candidate predates native triage replay evidence",
                    )
                })?;
            let target_signature_key = member
                .signature
                .signature_key(plan.policy)
                .map_err(|_| campaign_signature_policy_error("triage member"))?;
            let observed_signatures: [(&str, &crucible_engine::FailureSignature); 4] = [
                (
                    "minimization original",
                    replays.minimization_original.signature(),
                ),
                (
                    "minimization selected",
                    replays.minimization_selected.signature(),
                ),
                (
                    "verification original",
                    replays.verification_original.signature(),
                ),
                (
                    "verification selected",
                    replays.verification_selected.signature(),
                ),
            ];
            for (name, signature) in observed_signatures {
                let observed_key = signature
                    .signature_key(plan.policy)
                    .map_err(|_| campaign_signature_policy_error(name))?;
                if observed_key != target_signature_key {
                    return Err(CliError::Triage(format!(
                        "campaign {name} replay changed the selected triage signature for {}",
                        member.reproduction_artifact.to_hex()
                    )));
                }
            }
            if replays.minimization_original.finding().artifact.id() != member.reproduction_artifact
            {
                return Err(CliError::Triage(format!(
                    "campaign original replay names another selected triage member for {}",
                    member.reproduction_artifact.to_hex()
                )));
            }
            let timeout = member.signature.failure_kind == crucible_engine::FailureKind::Timeout;
            let original = replays.minimization_original.finding().clone();
            let minimized = if timeout {
                original.clone()
            } else {
                replays.minimization_selected.finding().clone()
            };
            runs.push(crucible_model::FailureSignaturePreservingMinimizationRun {
                cluster_id: cluster.id,
                representative_artifact: member.reproduction_artifact,
                target_signature_key: target_signature_key.clone(),
                minimized_signature_key: target_signature_key,
                disposition: if timeout {
                    crucible_model::FailureMinimizationDisposition::NotApplicableTimeout
                } else {
                    crucible_model::FailureMinimizationDisposition::Minimized
                },
                minimization: crucible_model::MinimizationRun {
                    seed: minimized.artifact.seed(),
                    interesting_window: None,
                    causally_relevant_seqs: None,
                    target_fingerprint: item.report.finding.finding_fingerprint,
                    original,
                    minimized,
                    attempts: Vec::new(),
                },
            });
        }
    }
    Ok(
        crucible_engine::FailureSignaturePreservingMinimizationResult {
            policy: plan.policy,
            runs,
        },
    )
}

fn campaign_signature_policy_error(source: &str) -> CliError {
    CliError::Triage(format!(
        "campaign {source} signature does not project under the active policy"
    ))
}

struct CampaignOccurrenceNativeTriageReplays {
    minimization_original: crucible_engine::FailureTriageReplayEvidence,
    minimization_selected: crucible_engine::FailureTriageReplayEvidence,
    verification_original: crucible_engine::FailureTriageReplayEvidence,
    verification_selected: crucible_engine::FailureTriageReplayEvidence,
}

fn campaign_occurrence_for_artifact(
    item: &CampaignTriageFindingEvidence,
    artifact: crucible_engine::ContentHash,
) -> Option<&CampaignFindingOccurrenceSummary> {
    item.occurrences.iter().find(|occurrence| {
        crucible_engine::ContentHash::from_bytes(occurrence.reproduction.payload()) == artifact
            && occurrence.triage_replays.is_some()
    })
}

fn campaign_model_finding_reproduction(
    template: &crucible_engine::FindingReproductionArtifact,
    reproduction: &crucible_campaign::ReproductionArtifact,
) -> Result<crucible_engine::FindingReproductionArtifact, CliError> {
    let artifact =
        crucible_engine::ReproductionArtifact::from_compact_binary(reproduction.payload())
            .map_err(|error| {
                artifact_error(format!(
                    "campaign minimized reproduction payload is invalid: {error}"
                ))
            })?;
    let replay = artifact.replay().map_err(|error| {
        artifact_error(format!(
            "campaign minimized reproduction does not replay: {error}"
        ))
    })?;
    let configuration = crucible_engine::Configuration {
        def: artifact.scenario_def(),
        schedule: artifact.schedule().clone(),
    };
    let finding = crucible_engine::FindingReproductionArtifact {
        discovery_path: template.discovery_path,
        finding_fingerprint: template.finding_fingerprint,
        configuration: configuration.id(),
        artifact,
        replay,
    };
    let campaign_configuration =
        crucible_campaign::CampaignHash::from_bytes(finding.configuration.bytes);
    let campaign_scenario =
        crucible_campaign::CampaignHash::from_bytes(finding.artifact.scenario_def().id().bytes);
    if reproduction.scenario().as_hash() != campaign_scenario
        || reproduction.configuration().as_hash() != campaign_configuration
        || reproduction.finding_fingerprint()
            != crucible_campaign::CampaignHash::from_bytes(finding.finding_fingerprint.bytes)
    {
        return Err(artifact_error(
            "campaign minimized reproduction semantic identity is inconsistent",
        ));
    }
    Ok(finding)
}

fn campaign_occurrence_native_triage_replays(
    occurrence: &CampaignFindingOccurrenceSummary,
    template: &TriageFindingEvidence,
) -> Result<Option<CampaignOccurrenceNativeTriageReplays>, CliError> {
    let Some(triage) = &occurrence.triage_replays else {
        return Ok(None);
    };
    let bundle_triage = occurrence
        .bundle
        .triage_evidence()
        .ok_or_else(|| artifact_error("campaign occurrence bundle has no triage evidence set"))?;
    let original_finding =
        campaign_model_finding_reproduction(&template.finding, &occurrence.reproduction)?;
    let selected_finding =
        campaign_model_finding_reproduction(&template.finding, &occurrence.minimized_reproduction)?;

    Ok(Some(CampaignOccurrenceNativeTriageReplays {
        minimization_original: decode_campaign_occurrence_triage_replay(
            &triage.minimization_original,
            bundle_triage.minimization_original(),
            &occurrence.reproduction,
            original_finding.clone(),
        )?,
        minimization_selected: decode_campaign_occurrence_triage_replay(
            &triage.minimization_selected,
            bundle_triage.minimization_selected(),
            &occurrence.minimized_reproduction,
            selected_finding.clone(),
        )?,
        verification_original: decode_campaign_occurrence_triage_replay(
            &triage.verification_original,
            bundle_triage.verification_original(),
            &occurrence.reproduction,
            original_finding,
        )?,
        verification_selected: decode_campaign_occurrence_triage_replay(
            &triage.verification_selected,
            bundle_triage.verification_selected(),
            &occurrence.minimized_reproduction,
            selected_finding,
        )?,
    }))
}

fn decode_campaign_occurrence_triage_replay(
    record: &crucible_campaign::FindingTriageReplayEvidence,
    expected_evidence: crucible_campaign::FindingTriageReplayEvidenceId,
    reproduction: &crucible_campaign::ReproductionArtifact,
    finding: crucible_engine::FindingReproductionArtifact,
) -> Result<crucible_engine::FailureTriageReplayEvidence, CliError> {
    let reproduction_id = reproduction.id().map_err(|error| {
        artifact_error(format!(
            "campaign occurrence triage reproduction ID is invalid: {error}"
        ))
    })?;
    if record.id().ok() != Some(expected_evidence)
        || record.reproduction() != reproduction_id
        || record.payload_schema() != crucible_engine::FAILURE_TRIAGE_REPLAY_EVIDENCE_SCHEMA_VERSION
    {
        return Err(artifact_error(
            "campaign occurrence triage payload has an incompatible semantic binding",
        ));
    }
    let replay = crucible_engine::FailureTriageReplayEvidence::from_compact_binary(
        finding,
        record.payload(),
    )
    .map_err(|error| {
        artifact_error(format!(
            "campaign occurrence triage payload is invalid: {error}"
        ))
    })?;
    validate_campaign_native_signature_binding(record, reproduction, &replay)?;
    Ok(replay)
}

pub(super) fn validate_campaign_native_signature_binding(
    record: &crucible_campaign::FindingTriageReplayEvidence,
    reproduction: &crucible_campaign::ReproductionArtifact,
    replay: &crucible_engine::FailureTriageReplayEvidence,
) -> Result<(), CliError> {
    let observed = record.observed_signature();
    let native = replay.signature();
    let kind_matches = matches!(
        (observed.kind(), native.failure_kind),
        (
            crucible_campaign::FindingKind::PropertyViolation,
            crucible_engine::FailureKind::PropertyViolation
        ) | (
            crucible_campaign::FindingKind::Divergence,
            crucible_engine::FailureKind::Divergence
        ) | (
            crucible_campaign::FindingKind::Timeout,
            crucible_engine::FailureKind::Timeout
        ) | (
            crucible_campaign::FindingKind::GuestCrash,
            crucible_engine::FailureKind::GuestCrash
        )
    );
    let native_property = native
        .property
        .as_ref()
        .map(|property| property.id.name.as_str());
    let target_matches = matches!(
        observed.target(),
        Some(crucible_campaign::FindingTarget::Configuration(target))
            if target == reproduction.configuration_artifact()
    );
    let finding = replay.finding();
    let fingerprint =
        crucible_campaign::CampaignHash::from_bytes(finding.finding_fingerprint.bytes);
    let scenario =
        crucible_campaign::CampaignHash::from_bytes(finding.artifact.scenario_def().id().bytes);
    let configuration = crucible_campaign::CampaignHash::from_bytes(finding.configuration.bytes);

    if !kind_matches
        || observed.property() != native_property
        || observed.fingerprint() != fingerprint
        || reproduction.finding_fingerprint() != fingerprint
        || reproduction.scenario().as_hash() != scenario
        || reproduction.configuration().as_hash() != configuration
        || !target_matches
    {
        return Err(artifact_error(
            "campaign occurrence triage payload disagrees with its observed campaign signature",
        ));
    }
    Ok(())
}

pub(super) fn triage_finding_evidence_from_replay(
    replay: &crucible_engine::FailureTriageReplayEvidence,
) -> TriageFindingEvidence {
    TriageFindingEvidence {
        finding: replay.finding().clone(),
        causal_entries: replay.causal_entries().to_vec(),
        recorded_event_log: replay.recorded_event_log().clone(),
        failure: replay.failure().clone(),
        discovery_signature: replay.signature().clone(),
        recorded_event_frames: replay.recorded_event_frames().to_vec(),
    }
}

pub(super) fn campaign_triage_report_evidence_for_run(
    run: &crucible_engine::FailureSignaturePreservingMinimizationRun,
    evidence: &[CampaignTriageFindingEvidence],
) -> Result<TriageFindingEvidence, CliError> {
    for item in evidence {
        let Some(occurrence) = campaign_occurrence_for_artifact(item, run.representative_artifact)
        else {
            continue;
        };
        let replays = campaign_occurrence_native_triage_replays(occurrence, &item.report)?
            .ok_or_else(|| {
                artifact_error("campaign candidate predates native triage report evidence")
            })?;
        let selected = triage_finding_evidence_from_replay(&replays.minimization_selected);
        if selected.finding.artifact.id() != run.minimized_artifact() {
            return Err(artifact_error(
                "campaign selected replay disagrees with its minimized triage result",
            ));
        }
        return Ok(selected);
    }
    Err(artifact_error(
        "campaign minimized triage result has no authenticated replay evidence",
    ))
}
