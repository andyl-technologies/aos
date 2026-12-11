//! Live campaign-service capture of structured finding summaries and triage replays.

use super::*;

#[derive(Clone)]
struct CampaignFindingOccurrenceScope {
    principal: crucible_campaign::CampaignPrincipal,
    campaign: crucible_campaign::CampaignName,
    snapshot: crucible_campaign::CampaignSnapshotId,
    finding: crucible_campaign::FindingId,
    bundle: crucible_campaign::FindingCandidateBundleId,
}

#[cfg(test)]
pub(crate) fn capture_campaign_triage_finding<S>(
    client: &crucible_campaign::CampaignClient<S>,
    principal: crucible_campaign::CampaignPrincipal,
    campaign: crucible_campaign::CampaignName,
    snapshot: crucible_campaign::CampaignSnapshotId,
    finding_id: crucible_campaign::FindingId,
    report: TriageFindingEvidence,
) -> Result<CampaignTriageFindingEvidence, CliError>
where
    S: crucible_campaign::CampaignFindingOccurrenceService,
    S::Error: crucible_campaign::CampaignServiceFailureSource,
{
    capture_campaign_triage_finding_with_report(
        client,
        principal,
        campaign,
        snapshot,
        finding_id,
        Some(report),
    )
}

pub(crate) fn capture_campaign_triage_finding_from_service<S>(
    client: &crucible_campaign::CampaignClient<S>,
    principal: crucible_campaign::CampaignPrincipal,
    campaign: crucible_campaign::CampaignName,
    snapshot: crucible_campaign::CampaignSnapshotId,
    finding_id: crucible_campaign::FindingId,
) -> Result<CampaignTriageFindingEvidence, CliError>
where
    S: crucible_campaign::CampaignFindingOccurrenceService,
    S::Error: crucible_campaign::CampaignServiceFailureSource,
{
    capture_campaign_triage_finding_with_report(
        client, principal, campaign, snapshot, finding_id, None,
    )
}

fn capture_campaign_triage_finding_with_report<S>(
    client: &crucible_campaign::CampaignClient<S>,
    principal: crucible_campaign::CampaignPrincipal,
    campaign: crucible_campaign::CampaignName,
    snapshot: crucible_campaign::CampaignSnapshotId,
    finding_id: crucible_campaign::FindingId,
    report: Option<TriageFindingEvidence>,
) -> Result<CampaignTriageFindingEvidence, CliError>
where
    S: crucible_campaign::CampaignFindingOccurrenceService,
    S::Error: crucible_campaign::CampaignServiceFailureSource,
{
    let mut after = None;
    let finding = loop {
        let request = crucible_campaign::QueryCampaignFindingsRequest::new(
            principal.clone(),
            campaign.clone(),
            snapshot,
            after,
            crucible_campaign::MAX_CAMPAIGN_FINDING_QUERY_PAGE_ITEMS,
        )
        .map_err(|error| artifact_error(format!("build campaign finding query: {error}")))?;
        let response = client
            .query_campaign_findings(&request)
            .map_err(|error| artifact_error(format!("query campaign finding evidence: {error}")))?;
        if let Some(found) = response
            .entries()
            .iter()
            .find(|entry| entry.id() == Ok(finding_id))
            .cloned()
        {
            break found;
        }
        after = response.next_after();
        if after.is_none() {
            return Err(artifact_error(
                "campaign snapshot does not retain the requested finding",
            ));
        }
    };

    let observation = match fetch_finding_object(
        client,
        principal.clone(),
        campaign.clone(),
        snapshot,
        finding_id,
        crucible_campaign::CampaignFindingObjectKind::Observation,
    )? {
        crucible_campaign::CampaignFindingObject::Observation(value) => value,
        _ => return Err(artifact_error("campaign returned another observation kind")),
    };
    let reproduction = match fetch_finding_object(
        client,
        principal.clone(),
        campaign.clone(),
        snapshot,
        finding_id,
        crucible_campaign::CampaignFindingObjectKind::Reproduction,
    )? {
        crucible_campaign::CampaignFindingObject::Reproduction(value) => value,
        _ => {
            return Err(artifact_error(
                "campaign returned another reproduction kind",
            ));
        }
    };
    let minimized_reproduction = finding
        .minimized()
        .map(|_| {
            match fetch_finding_object(
                client,
                principal.clone(),
                campaign.clone(),
                snapshot,
                finding_id,
                crucible_campaign::CampaignFindingObjectKind::MinimizedReproduction,
            )? {
                crucible_campaign::CampaignFindingObject::MinimizedReproduction(value) => Ok(value),
                _ => Err(artifact_error(
                    "campaign returned another minimized reproduction kind",
                )),
            }
        })
        .transpose()?;

    let expected_occurrences = usize::try_from(finding.candidate_occurrence_count())
        .map_err(|_| artifact_error("campaign finding occurrence count is invalid"))?;
    let mut occurrences = Vec::with_capacity(expected_occurrences);
    let mut occurrence_after = None;
    while occurrences.len() < expected_occurrences {
        let request = crucible_campaign::QueryCampaignFindingOccurrencesRequest::new(
            principal.clone(),
            campaign.clone(),
            snapshot,
            finding_id,
            occurrence_after,
            1,
        )
        .map_err(|error| artifact_error(format!("build campaign occurrence query: {error}")))?;
        let response = client
            .query_campaign_finding_occurrences(&request)
            .map_err(|error| artifact_error(format!("query campaign occurrence: {error}")))?;
        let bundle = response
            .entries()
            .first()
            .ok_or_else(|| artifact_error("campaign occurrence query ended before its count"))?
            .bundle()
            .clone();
        let bundle_id = bundle.id().map_err(|error| {
            artifact_error(format!("campaign occurrence bundle ID is invalid: {error}"))
        })?;
        let scope = CampaignFindingOccurrenceScope {
            principal: principal.clone(),
            campaign: campaign.clone(),
            snapshot,
            finding: finding_id,
            bundle: bundle_id,
        };
        let occ_observation = match fetch_occurrence_object(
            client,
            &scope,
            crucible_campaign::CampaignFindingOccurrenceObjectKind::Observation,
        )? {
            crucible_campaign::CampaignFindingOccurrenceObject::Observation(value) => value,
            _ => {
                return Err(artifact_error(
                    "campaign occurrence returned another observation kind",
                ));
            }
        };
        let occ_reproduction = match fetch_occurrence_object(
            client,
            &scope,
            crucible_campaign::CampaignFindingOccurrenceObjectKind::Reproduction,
        )? {
            crucible_campaign::CampaignFindingOccurrenceObject::Reproduction(value) => value,
            _ => {
                return Err(artifact_error(
                    "campaign occurrence returned another reproduction kind",
                ));
            }
        };
        let occ_minimized = match fetch_occurrence_object(
            client,
            &scope,
            crucible_campaign::CampaignFindingOccurrenceObjectKind::MinimizedReproduction,
        )? {
            crucible_campaign::CampaignFindingOccurrenceObject::MinimizedReproduction(value) => {
                value
            }
            _ => {
                return Err(artifact_error(
                    "campaign occurrence returned another minimized reproduction kind",
                ));
            }
        };
        let triage_replays = bundle
            .triage_evidence()
            .as_ref()
            .map(|evidence| fetch_triage_replay_set(client, &scope, evidence))
            .transpose()?;
        occurrence_after = response.next_after();
        occurrences.push(CampaignFindingOccurrenceSummary {
            bundle,
            observation: occ_observation,
            reproduction: occ_reproduction,
            minimized_reproduction: occ_minimized,
            triage_replays,
        });
    }

    let report = match report {
        Some(report) => report,
        None => report_from_occurrences(&occurrences)?,
    };
    let evidence = CampaignTriageFindingEvidence {
        campaign,
        snapshot,
        finding,
        observation,
        reproduction,
        minimized_reproduction,
        occurrences,
        report,
    };
    validate_campaign_triage_finding(0, finding_id, &evidence)?;
    Ok(evidence)
}

pub(super) fn report_from_occurrence(
    occurrence: &CampaignFindingOccurrenceSummary,
) -> Result<Option<TriageFindingEvidence>, CliError> {
    let Some(triage) = occurrence.triage_replays.as_ref() else {
        return Ok(None);
    };
    let expected = occurrence
        .bundle
        .triage_evidence()
        .ok_or_else(|| artifact_error("campaign occurrence has no triage evidence set"))?
        .minimization_original();
    let record = &triage.minimization_original;
    let reproduction = &occurrence.reproduction;
    if record.id().ok() != Some(expected)
        || record.reproduction()
            != reproduction.id().map_err(|error| {
                artifact_error(format!("campaign reproduction ID is invalid: {error}"))
            })?
        || record.payload_schema() != crucible_engine::FAILURE_TRIAGE_REPLAY_EVIDENCE_SCHEMA_VERSION
    {
        return Err(artifact_error(
            "campaign occurrence triage payload has an incompatible semantic binding",
        ));
    }
    let artifact =
        crucible_engine::ReproductionArtifact::from_compact_binary(reproduction.payload())
            .map_err(|error| {
                artifact_error(format!("campaign reproduction is invalid: {error}"))
            })?;
    let replay =
        crucible_engine::FailureTriageReplayEvidence::from_compact_binary_for_reproduction(
            crucible_engine::ContentHash {
                bytes: reproduction.finding_fingerprint().as_bytes(),
            },
            artifact,
            record.payload(),
        )
        .map_err(|error| {
            artifact_error(format!(
                "campaign occurrence triage payload is invalid: {error}"
            ))
        })?;
    validate_campaign_native_signature_binding(record, reproduction, &replay)?;
    Ok(Some(triage_finding_evidence_from_replay(&replay)))
}

fn report_from_occurrences(
    occurrences: &[CampaignFindingOccurrenceSummary],
) -> Result<TriageFindingEvidence, CliError> {
    for occurrence in occurrences {
        if let Some(report) = report_from_occurrence(occurrence)? {
            return Ok(report);
        }
    }

    Err(artifact_error(
        "campaign finding has no retained native triage replay evidence",
    ))
}

fn fetch_finding_object<S>(
    client: &crucible_campaign::CampaignClient<S>,
    principal: crucible_campaign::CampaignPrincipal,
    campaign: crucible_campaign::CampaignName,
    snapshot: crucible_campaign::CampaignSnapshotId,
    finding: crucible_campaign::FindingId,
    kind: crucible_campaign::CampaignFindingObjectKind,
) -> Result<crucible_campaign::CampaignFindingObject, CliError>
where
    S: crucible_campaign::CampaignService,
    S::Error: crucible_campaign::CampaignServiceFailureSource,
{
    let request = crucible_campaign::GetCampaignFindingObjectRequest::new(
        principal, campaign, snapshot, finding, kind,
    )
    .map_err(|error| artifact_error(format!("build campaign finding object query: {error}")))?;
    let response = client
        .get_campaign_finding_object(&request)
        .map_err(|error| artifact_error(format!("query campaign finding object: {error}")))?;
    Ok(response.object().clone())
}

fn fetch_occurrence_object<S>(
    client: &crucible_campaign::CampaignClient<S>,
    scope: &CampaignFindingOccurrenceScope,
    kind: crucible_campaign::CampaignFindingOccurrenceObjectKind,
) -> Result<crucible_campaign::CampaignFindingOccurrenceObject, CliError>
where
    S: crucible_campaign::CampaignFindingOccurrenceService,
    S::Error: crucible_campaign::CampaignServiceFailureSource,
{
    let request = crucible_campaign::GetCampaignFindingOccurrenceObjectRequest::new(
        scope.principal.clone(),
        scope.campaign.clone(),
        scope.snapshot,
        scope.finding,
        scope.bundle,
        kind,
    )
    .map_err(|error| artifact_error(format!("build campaign occurrence object query: {error}")))?;
    let response = client
        .get_campaign_finding_occurrence_object(&request)
        .map_err(|error| artifact_error(format!("query campaign occurrence object: {error}")))?;
    Ok(response.object().clone())
}

fn fetch_triage_replay_set<S>(
    client: &crucible_campaign::CampaignClient<S>,
    scope: &CampaignFindingOccurrenceScope,
    evidence: &crucible_campaign::FindingTriageEvidenceSet,
) -> Result<CampaignFindingOccurrenceTriageReplays, CliError>
where
    S: crucible_campaign::CampaignFindingOccurrenceService,
    S::Error: crucible_campaign::CampaignServiceFailureSource,
{
    Ok(CampaignFindingOccurrenceTriageReplays {
        minimization_original: fetch_triage_replay(
            client,
            scope,
            crucible_campaign::CampaignFindingTriageReplayRole::MinimizationOriginal,
            evidence.minimization_original(),
        )?,
        minimization_selected: fetch_triage_replay(
            client,
            scope,
            crucible_campaign::CampaignFindingTriageReplayRole::MinimizationSelected,
            evidence.minimization_selected(),
        )?,
        verification_original: fetch_triage_replay(
            client,
            scope,
            crucible_campaign::CampaignFindingTriageReplayRole::VerificationOriginal,
            evidence.verification_original(),
        )?,
        verification_selected: fetch_triage_replay(
            client,
            scope,
            crucible_campaign::CampaignFindingTriageReplayRole::VerificationSelected,
            evidence.verification_selected(),
        )?,
    })
}

fn fetch_triage_replay<S>(
    client: &crucible_campaign::CampaignClient<S>,
    scope: &CampaignFindingOccurrenceScope,
    role: crucible_campaign::CampaignFindingTriageReplayRole,
    evidence: crucible_campaign::FindingTriageReplayEvidenceId,
) -> Result<crucible_campaign::FindingTriageReplayEvidence, CliError>
where
    S: crucible_campaign::CampaignFindingOccurrenceService,
    S::Error: crucible_campaign::CampaignServiceFailureSource,
{
    let selection = crucible_campaign::CampaignFindingTriageReplaySelection::new(
        scope.principal.clone(),
        scope.campaign.clone(),
        scope.snapshot,
        scope.finding,
        scope.bundle,
        role,
        evidence,
    );
    let first_request = crucible_campaign::GetCampaignFindingTriageReplaySegmentRequest::new(
        selection.clone(),
        crucible_campaign::CampaignFindingTriageReplaySegment::new(0, evidence.content_id(), 0),
    )
    .map_err(|error| artifact_error(format!("build campaign triage segment query: {error}")))?;
    let first_response = client
        .get_campaign_finding_triage_replay_segment(&first_request)
        .map_err(|error| artifact_error(format!("query campaign triage segment: {error}")))?;
    let description = first_response.description().clone();

    let mut envelopes = Vec::with_capacity(description.objects().len());
    for (object_index, object) in description.objects().iter().enumerate() {
        let object_bytes = usize::try_from(object.stored_envelope_bytes())
            .map_err(|_| artifact_error("campaign triage storage envelope length is invalid"))?;
        let segment_count = object_segment_count(object.stored_envelope_bytes())?;
        let mut envelope = Vec::with_capacity(object_bytes);
        for segment_index in 0..segment_count {
            if object_index == 0 && segment_index == 0 {
                envelope.extend_from_slice(first_response.range_bytes());
                continue;
            }
            let request = crucible_campaign::GetCampaignFindingTriageReplaySegmentRequest::new(
                selection.clone(),
                crucible_campaign::CampaignFindingTriageReplaySegment::new(
                    object.ordinal(),
                    object.content(),
                    segment_index,
                ),
            )
            .map_err(|error| {
                artifact_error(format!("build campaign triage segment query: {error}"))
            })?;
            let response = client
                .get_campaign_finding_triage_replay_segment(&request)
                .map_err(|error| {
                    artifact_error(format!("query campaign triage segment: {error}"))
                })?;
            if response.description() != &description {
                return Err(artifact_error(
                    "campaign triage storage description drifted mid-transfer",
                ));
            }
            envelope.extend_from_slice(response.range_bytes());
        }
        if envelope.len() != object_bytes {
            return Err(artifact_error(
                "campaign triage storage envelope transfer is incomplete",
            ));
        }
        if object_index == 0 {
            description
                .authenticate_root_envelope(&envelope)
                .map_err(|error| {
                    artifact_error(format!(
                        "campaign triage root storage proof is invalid: {error}"
                    ))
                })?;
        }
        envelopes.push(envelope);
    }

    let replay = crucible_campaign::FindingTriageReplayEvidence::from_storage_envelopes(
        &description,
        &envelopes,
    )
    .map_err(|error| {
        artifact_error(format!("campaign triage storage proof is invalid: {error}"))
    })?;
    if replay.id().ok() != Some(evidence) {
        return Err(artifact_error(
            "campaign triage replay identity changed during reassembly",
        ));
    }
    Ok(replay)
}

fn object_segment_count(stored_envelope_bytes: u64) -> Result<u32, CliError> {
    let count = stored_envelope_bytes
        .checked_add(crucible_campaign::MAX_FINDING_TRIAGE_REPLAY_STORAGE_RANGE_BYTES - 1)
        .ok_or_else(|| artifact_error("campaign triage segment count overflows"))?
        / crucible_campaign::MAX_FINDING_TRIAGE_REPLAY_STORAGE_RANGE_BYTES;
    u32::try_from(count).map_err(|_| artifact_error("campaign triage segment count is invalid"))
}
