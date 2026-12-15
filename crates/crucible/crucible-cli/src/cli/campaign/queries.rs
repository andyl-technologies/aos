//! Campaign list, head, status, and paginated inspection queries.

use super::*;

pub(super) fn validate_campaign_page_with_limits<F>(
    page: &CampaignPageArgs,
    kind: &str,
    maximum: u32,
    limits: CampaignClientLimits,
    parse_cursor: F,
) -> Result<(), CliError>
where
    F: FnOnce(&str) -> Result<(), crucible_campaign::CampaignCodecError>,
{
    campaign_name(&page.name)?;
    CampaignSnapshotId::parse(&page.snapshot)
        .map_err(|error| usage_error(format!("invalid campaign page snapshot: {error}")))?;
    if let Some(after) = page.after.as_deref() {
        parse_cursor(after)
            .map_err(|error| usage_error(format!("invalid campaign {kind} cursor: {error}")))?;
    }
    if page.limit == 0 || page.limit > maximum {
        return Err(usage_error(format!(
            "campaign {kind} page limit must be between 1 and {maximum}"
        )));
    }
    validate_campaign_page_aggregation_with_limits(page, kind, limits)
}

pub(super) fn validate_campaign_page_aggregation_with_limits(
    page: &CampaignPageArgs,
    kind: &str,
    limits: CampaignClientLimits,
) -> Result<(), CliError> {
    let max_pages = limits.max_pages;
    let max_entries = limits.max_aggregate_entries;
    if page.pages == 0 || page.pages > max_pages {
        return Err(usage_error(format!(
            "campaign {kind} page budget must be between 1 and {max_pages}"
        )));
    }
    let aggregate_entries = usize::try_from(page.limit)
        .ok()
        .and_then(|limit| {
            usize::try_from(page.pages)
                .ok()
                .and_then(|pages| limit.checked_mul(pages))
        })
        .ok_or_else(|| usage_error("campaign page aggregate entry count overflows"))?;
    if aggregate_entries > max_entries {
        return Err(usage_error(format!(
            "campaign {kind} page request exceeds the {max_entries}-entry aggregate bound"
        )));
    }
    Ok(())
}

#[cfg(test)]
pub(super) fn validate_campaign_list(list: &CampaignListArgs) -> Result<(), CliError> {
    validate_campaign_list_with_limits(list, CampaignClientLimits::default())
}

pub(super) fn validate_campaign_list_with_limits(
    list: &CampaignListArgs,
    limits: CampaignClientLimits,
) -> Result<(), CliError> {
    let max_pages = limits.max_pages;
    let max_entries = limits.max_aggregate_entries;
    if let Some(after) = list.after.as_deref() {
        campaign_name(after)?;
    }
    if list.limit == 0 || list.limit > MAX_CAMPAIGN_LIST_PAGE_ITEMS {
        return Err(usage_error(format!(
            "campaign list page limit must be between 1 and {MAX_CAMPAIGN_LIST_PAGE_ITEMS}"
        )));
    }
    if list.pages == 0 || list.pages > max_pages {
        return Err(usage_error(format!(
            "campaign list page budget must be between 1 and {max_pages}"
        )));
    }
    let entries = usize::try_from(list.limit)
        .ok()
        .and_then(|limit| {
            usize::try_from(list.pages)
                .ok()
                .and_then(|pages| limit.checked_mul(pages))
        })
        .ok_or_else(|| usage_error("campaign list aggregate entry count overflows"))?;
    if entries > max_entries {
        return Err(usage_error(format!(
            "campaign list request exceeds the {max_entries}-entry aggregate bound"
        )));
    }
    Ok(())
}

#[cfg(test)]
pub(super) fn query_campaign_list<S>(
    client: &CampaignClient<S>,
    principal: CampaignPrincipal,
    list: &CampaignListArgs,
) -> Result<CampaignListReport, CliError>
where
    S: CampaignService,
    S::Error: CampaignServiceFailureSource,
{
    query_campaign_list_with_limits(client, principal, list, CampaignClientLimits::default())
}

pub(super) fn query_campaign_list_with_limits<S>(
    client: &CampaignClient<S>,
    principal: CampaignPrincipal,
    list: &CampaignListArgs,
    limits: CampaignClientLimits,
) -> Result<CampaignListReport, CliError>
where
    S: CampaignService,
    S::Error: CampaignServiceFailureSource,
{
    validate_campaign_list_with_limits(list, limits)?;
    let max_entries = limits.max_aggregate_entries;
    let start_after = list.after.clone();
    let mut after = list.after.as_deref().map(campaign_name).transpose()?;
    let mut seen = BTreeSet::new();
    let mut entries = Vec::new();
    let mut pages_scanned = 0_u32;
    let mut response_bytes = 0_u64;
    let mut complete = false;

    for _ in 0..list.pages {
        let request = ListCampaignsRequest::new(principal.clone(), after.clone(), list.limit)
            .map_err(|error| usage_error(format!("invalid campaign list request: {error}")))?;
        let response = client
            .list_campaigns(&request)
            .map_err(|error| backend_error(format!("campaign list failed: {error}")))?;
        pages_scanned = pages_scanned
            .checked_add(1)
            .ok_or_else(|| backend_error("campaign list page count overflowed"))?;
        response_bytes = response_bytes
            .checked_add(
                u64::try_from(response.canonical_bytes().len())
                    .map_err(|_| backend_error("campaign list response size overflowed"))?,
            )
            .ok_or_else(|| backend_error("campaign list response bytes overflowed"))?;
        if response_bytes > MAX_CAMPAIGN_PAGE_AGGREGATE_RESPONSE_BYTES {
            return Err(backend_error(format!(
                "campaign list responses exceed the {MAX_CAMPAIGN_PAGE_AGGREGATE_RESPONSE_BYTES}-byte aggregate bound"
            )));
        }
        for entry in response.entries() {
            if entries.len() >= max_entries {
                return Err(backend_error(format!(
                    "campaign list exceeds the {max_entries}-entry aggregate bound"
                )));
            }
            entries.push(CampaignListReportEntry {
                campaign: entry.name().as_str().to_owned(),
                snapshot: entry.snapshot().to_string(),
                lineage: entry.lineage().to_string(),
                policy: entry.policy().to_string(),
                state: campaign_state_label(entry.state()),
            });
        }
        match response.next_after().cloned() {
            Some(next) => {
                if !seen.insert(next.clone()) {
                    return Err(backend_error("campaign list cursor cycle detected"));
                }
                after = Some(next);
            }
            None => {
                after = None;
                complete = true;
                break;
            }
        }
    }

    Ok(CampaignListReport {
        schema: CAMPAIGN_LIST_REPORT_SCHEMA,
        operation: "list",
        start_after,
        page_limit: list.limit,
        page_budget: list.pages,
        pages_scanned,
        response_bytes,
        complete,
        next_after: after.map(|name| name.as_str().to_owned()),
        entries,
    })
}

pub(super) fn query_campaign_head<S>(
    client: &CampaignClient<S>,
    principal: CampaignPrincipal,
    command: &CampaignCommand,
) -> Result<CampaignHeadReport, CliError>
where
    S: CampaignService,
    S::Error: CampaignServiceFailureSource,
{
    match command {
        CampaignCommand::Status(status) => {
            let campaign = campaign_name(&status.name)?;
            let request =
                GetCampaignRequest::new(principal, campaign.clone()).map_err(|error| {
                    usage_error(format!("invalid campaign status request: {error}"))
                })?;
            let (response, status_response) = retry_campaign_status_pair(|| {
                let response = client.get_campaign(&request)?;
                let status_request = GetCampaignStatusRequest::new(
                    request.principal().clone(),
                    campaign.clone(),
                    response.snapshot(),
                )
                .map_err(|_| CampaignServiceFailure::ProtocolViolation)?;
                let status_response = client.get_campaign_status(&status_request)?;

                Ok((response, status_response))
            })
            .map_err(|error| backend_error(format!("campaign status failed: {error}")))?;
            let status_summary = status_response.status();
            let semantic = status_summary.semantic();
            let continuations = semantic.continuations();
            let semantic = CampaignSemanticStatusReport {
                latent_or_open_continuations: continuations.latent_or_open().map_err(|error| {
                    backend_error(format!("campaign status is invalid: {error}"))
                })?,
                ready_continuations: continuations.ready(),
                waiting_for_feedback_continuations: continuations.waiting_for_feedback(),
                open_continuations: continuations.open(),
                exhausted_continuations: continuations.exhausted(),
                closed_continuations: continuations.closed(),
                admitted_attempts: semantic.admitted_attempts(),
                stored_graph_nodes: semantic.stored_graph_nodes(),
                continuation_records_scanned: semantic.continuation_records_scanned(),
                continuation_bytes_scanned: semantic.continuation_bytes_scanned(),
            };
            let operational = match status_summary.operational() {
                crucible_campaign::CampaignOperationalStatus::Unavailable => {
                    CampaignOperationalStatusReport::Unavailable
                }
                crucible_campaign::CampaignOperationalStatus::Observed(evidence) => {
                    let worlds = evidence.worlds();
                    CampaignOperationalStatusReport::Observed {
                        daemon_epoch: format!(
                            "{:032x}",
                            u128::from_be_bytes(evidence.daemon_epoch().as_bytes())
                        ),
                        inventory_generation: evidence.inventory_generation().to_hex(),
                        preparing_worlds: worlds.preparing(),
                        running_worlds: worlds.running(),
                        checkpointing_worlds: worlds.checkpointing(),
                        publishing_worlds: worlds.publishing(),
                        canceling_worlds: worlds.canceling(),
                        paused_worlds: worlds.paused(),
                        retained_checkpoint_roots: evidence.retained_checkpoint_roots(),
                        materialized_checkpoints: evidence.materialized_checkpoints(),
                    }
                }
            };
            Ok(CampaignHeadReport {
                schema: CAMPAIGN_HEAD_REPORT_SCHEMA,
                operation: "status",
                campaign: campaign.as_str().to_owned(),
                snapshot: response.snapshot().to_string(),
                lineage: response.lineage().to_string(),
                policy: response.policy().to_string(),
                state: campaign_state_label(response.state()),
                advanced: None,
                semantic: Some(semantic),
                operational: Some(operational),
            })
        }
        CampaignCommand::Watch(watch) => {
            let campaign = campaign_name(&watch.name)?;
            let after = watch
                .after
                .as_deref()
                .map(CampaignSnapshotId::parse)
                .transpose()
                .map_err(|error| usage_error(format!("invalid campaign watch cursor: {error}")))?;
            let request = WatchCampaignRequest::new(principal, campaign.clone(), after)
                .map_err(|error| usage_error(format!("invalid campaign watch request: {error}")))?;
            let response = client
                .watch_campaign(&request)
                .map_err(|error| backend_error(format!("campaign watch failed: {error}")))?;
            Ok(CampaignHeadReport {
                schema: CAMPAIGN_HEAD_REPORT_SCHEMA,
                operation: "watch",
                campaign: campaign.as_str().to_owned(),
                snapshot: response.snapshot().to_string(),
                lineage: response.lineage().to_string(),
                policy: response.policy().to_string(),
                state: campaign_state_label(response.state()),
                advanced: Some(response.advanced()),
                semantic: None,
                operational: None,
            })
        }
        _ => Err(backend_error(
            "campaign mutation reached the read-only command path",
        )),
    }
}

pub(super) const MAX_CAMPAIGN_STATUS_PAIR_ATTEMPTS: usize = 3;

pub(super) fn retry_campaign_status_pair<T>(
    mut read_pair: impl FnMut() -> Result<T, CampaignClientError>,
) -> Result<T, CampaignClientError> {
    for _ in 1..MAX_CAMPAIGN_STATUS_PAIR_ATTEMPTS {
        match read_pair() {
            Ok(value) => return Ok(value),
            Err(CampaignClientError::Service(CampaignServiceFailure::Stale { .. })) => {}
            Err(error) => return Err(error),
        }
    }

    read_pair()
}

#[cfg(test)]
pub(super) fn query_campaign_page<S>(
    client: &CampaignClient<S>,
    principal: CampaignPrincipal,
    command: &CampaignCommand,
) -> Result<CampaignPageReport, CliError>
where
    S: CampaignService,
    S::Error: CampaignServiceFailureSource,
{
    query_campaign_page_with_limits(client, principal, command, CampaignClientLimits::default())
}

pub(super) fn query_campaign_page_with_limits<S>(
    client: &CampaignClient<S>,
    principal: CampaignPrincipal,
    command: &CampaignCommand,
    limits: CampaignClientLimits,
) -> Result<CampaignPageReport, CliError>
where
    S: CampaignService,
    S::Error: CampaignServiceFailureSource,
{
    match command {
        CampaignCommand::Graph(page) => {
            let (campaign, snapshot) = campaign_page_basis(page)?;
            let after = page
                .after
                .as_deref()
                .map(CampaignHash::parse)
                .transpose()
                .map_err(|error| usage_error(format!("invalid campaign graph cursor: {error}")))?;
            let aggregation = collect_campaign_pages_with_limits(
                page,
                "graph",
                after,
                limits,
                |cursor| cursor.to_hex(),
                |cursor| {
                    let request = QueryCampaignGraphRequest::new(
                        principal.clone(),
                        campaign.clone(),
                        snapshot,
                        cursor,
                        page.limit,
                    )
                    .map_err(|error| {
                        usage_error(format!("invalid campaign graph query: {error}"))
                    })?;
                    let response = client.query_campaign_graph(&request).map_err(|error| {
                        backend_error(format!("campaign graph query failed: {error}"))
                    })?;
                    Ok(CampaignPageBatch {
                        response_bytes: response.canonical_bytes().len(),
                        next_after: response.next_after(),
                        entries: response
                            .entries()
                            .iter()
                            .map(|entry| CampaignPageEntry::Graph {
                                key: entry.key().to_hex(),
                                object: entry.object().to_string(),
                            })
                            .collect(),
                    })
                },
            )?;
            Ok(campaign_page_report(
                "graph",
                &campaign,
                snapshot,
                page,
                aggregation,
            ))
        }
        CampaignCommand::Choices(page) => {
            let (campaign, snapshot) = campaign_page_basis(page)?;
            let after = page
                .after
                .as_deref()
                .map(ChoiceOpportunityId::parse)
                .transpose()
                .map_err(|error| usage_error(format!("invalid campaign choice cursor: {error}")))?;
            let aggregation = collect_campaign_pages_with_limits(
                page,
                "choice",
                after,
                limits,
                ToString::to_string,
                |cursor| {
                    let request = QueryCampaignChoicesRequest::new(
                        principal.clone(),
                        campaign.clone(),
                        snapshot,
                        cursor,
                        page.limit,
                    )
                    .map_err(|error| {
                        usage_error(format!("invalid campaign choices query: {error}"))
                    })?;
                    let response = client.query_campaign_choices(&request).map_err(|error| {
                        backend_error(format!("campaign choices query failed: {error}"))
                    })?;
                    Ok(CampaignPageBatch {
                        response_bytes: response.canonical_bytes().len(),
                        next_after: response.next_after(),
                        entries: response
                            .entries()
                            .iter()
                            .map(|entry| CampaignPageEntry::Choice {
                                opportunity: entry.opportunity().to_string(),
                            })
                            .collect(),
                    })
                },
            )?;
            Ok(campaign_page_report(
                "choices",
                &campaign,
                snapshot,
                page,
                aggregation,
            ))
        }
        CampaignCommand::Frontier(page) => {
            let (campaign, snapshot) = campaign_page_basis(page)?;
            let after = page
                .after
                .as_deref()
                .map(BranchRequestId::parse)
                .transpose()
                .map_err(|error| {
                    usage_error(format!("invalid campaign frontier cursor: {error}"))
                })?;
            let aggregation = collect_campaign_pages_with_limits(
                page,
                "frontier",
                after,
                limits,
                ToString::to_string,
                |cursor| {
                    let request = QueryCampaignFrontierRequest::new(
                        principal.clone(),
                        campaign.clone(),
                        snapshot,
                        cursor,
                        page.limit,
                    )
                    .map_err(|error| {
                        usage_error(format!("invalid campaign frontier query: {error}"))
                    })?;
                    let response = client.query_campaign_frontier(&request).map_err(|error| {
                        backend_error(format!("campaign frontier query failed: {error}"))
                    })?;
                    Ok(CampaignPageBatch {
                        response_bytes: response.canonical_bytes().len(),
                        next_after: response.next_after(),
                        entries: response
                            .entries()
                            .iter()
                            .map(|projection| {
                                let (state, completed_visits, required_visits) =
                                    continuation_state_report(projection.state());
                                CampaignPageEntry::Frontier {
                                    request: projection.request().to_string(),
                                    branch_point: projection.branch_point().to_string(),
                                    state,
                                    completed_visits,
                                    required_visits,
                                }
                            })
                            .collect(),
                    })
                },
            )?;
            Ok(campaign_page_report(
                "frontier",
                &campaign,
                snapshot,
                page,
                aggregation,
            ))
        }
        CampaignCommand::Findings(page) => {
            let (campaign, snapshot) = campaign_page_basis(page)?;
            let after = page
                .after
                .as_deref()
                .map(CampaignHash::parse)
                .transpose()
                .map_err(|error| {
                    usage_error(format!("invalid campaign finding cursor: {error}"))
                })?;
            let aggregation = collect_campaign_pages_with_limits(
                page,
                "finding",
                after,
                limits,
                |cursor| cursor.to_hex(),
                |cursor| {
                    let request = QueryCampaignFindingsRequest::new(
                        principal.clone(),
                        campaign.clone(),
                        snapshot,
                        cursor,
                        page.limit,
                    )
                    .map_err(|error| {
                        usage_error(format!("invalid campaign findings query: {error}"))
                    })?;
                    let response = client.query_campaign_findings(&request).map_err(|error| {
                        backend_error(format!("campaign findings query failed: {error}"))
                    })?;
                    let entries = response
                        .entries()
                        .iter()
                        .map(|finding| {
                            let finding_id = finding.id().map_err(|error| {
                                backend_error(format!("validated finding identity failed: {error}"))
                            })?;
                            Ok(CampaignPageEntry::Finding {
                                finding: finding_id.to_string(),
                                cluster: finding.signature().cluster_key().to_hex(),
                                finding_kind: finding_kind_label(finding.signature().kind()),
                                fingerprint: finding.signature().fingerprint().to_hex(),
                                property: finding.signature().property().map(str::to_owned),
                                failure_class: finding.signature().failure_class().to_owned(),
                                observation: finding.observation().to_string(),
                                occurrences: finding.occurrence_count(),
                                reproduction: finding.reproduction().to_string(),
                                minimized: finding.minimized().map(|id| id.to_string()),
                            })
                        })
                        .collect::<Result<Vec<_>, CliError>>()?;
                    Ok(CampaignPageBatch {
                        response_bytes: response.canonical_bytes().len(),
                        next_after: response.next_after(),
                        entries,
                    })
                },
            )?;
            Ok(campaign_page_report(
                "findings",
                &campaign,
                snapshot,
                page,
                aggregation,
            ))
        }
        _ => Err(backend_error(
            "non-page campaign command reached the page query path",
        )),
    }
}

#[cfg(test)]
pub(super) fn collect_campaign_pages<C, E, F>(
    page: &CampaignPageArgs,
    kind: &str,
    initial_after: Option<C>,
    encode_cursor: E,
    fetch: F,
) -> Result<CampaignPageAggregation, CliError>
where
    C: Clone,
    E: Fn(&C) -> String,
    F: FnMut(Option<C>) -> Result<CampaignPageBatch<C>, CliError>,
{
    collect_campaign_pages_with_limits(
        page,
        kind,
        initial_after,
        CampaignClientLimits::default(),
        encode_cursor,
        fetch,
    )
}

pub(super) fn collect_campaign_pages_with_limits<C, E, F>(
    page: &CampaignPageArgs,
    kind: &str,
    initial_after: Option<C>,
    limits: CampaignClientLimits,
    encode_cursor: E,
    mut fetch: F,
) -> Result<CampaignPageAggregation, CliError>
where
    C: Clone,
    E: Fn(&C) -> String,
    F: FnMut(Option<C>) -> Result<CampaignPageBatch<C>, CliError>,
{
    validate_campaign_page_aggregation_with_limits(page, kind, limits)?;
    let max_entries = limits.max_aggregate_entries;

    let start_after = initial_after.as_ref().map(&encode_cursor);
    let mut seen = BTreeSet::new();
    if let Some(cursor) = &start_after {
        seen.insert(cursor.clone());
    }
    let mut cursor = initial_after;
    let mut pages_scanned = 0_u32;
    let mut response_bytes = 0_u64;
    let mut entries = Vec::new();

    for _ in 0..page.pages {
        let mut batch = fetch(cursor.clone())?;
        pages_scanned = pages_scanned
            .checked_add(1)
            .ok_or_else(|| backend_error("campaign page counter overflow"))?;
        let batch_bytes = u64::try_from(batch.response_bytes)
            .map_err(|_| backend_error("campaign page response byte count overflows"))?;
        response_bytes = response_bytes
            .checked_add(batch_bytes)
            .ok_or_else(|| backend_error("campaign page response byte count overflows"))?;
        if response_bytes > MAX_CAMPAIGN_PAGE_AGGREGATE_RESPONSE_BYTES {
            return Err(backend_error(format!(
                "campaign {kind} scan exceeds the {MAX_CAMPAIGN_PAGE_AGGREGATE_RESPONSE_BYTES}-byte aggregate response bound"
            )));
        }
        let next_entry_count = entries
            .len()
            .checked_add(batch.entries.len())
            .ok_or_else(|| backend_error("campaign page aggregate entry count overflows"))?;
        if next_entry_count > max_entries {
            return Err(backend_error(format!(
                "campaign {kind} scan exceeds the {max_entries}-entry aggregate bound"
            )));
        }
        entries.append(&mut batch.entries);

        let next = batch.next_after;
        if let Some(encoded) = next.as_ref().map(&encode_cursor)
            && !seen.insert(encoded)
        {
            return Err(backend_error(format!(
                "campaign {kind} scan returned a repeated cursor"
            )));
        }
        cursor = next;
        if cursor.is_none() {
            break;
        }
    }

    Ok(CampaignPageAggregation {
        start_after,
        pages_scanned,
        response_bytes,
        complete: cursor.is_none(),
        next_after: cursor.as_ref().map(encode_cursor),
        entries,
    })
}

pub(super) fn campaign_page_report(
    operation: &'static str,
    campaign: &CampaignName,
    snapshot: CampaignSnapshotId,
    page: &CampaignPageArgs,
    aggregation: CampaignPageAggregation,
) -> CampaignPageReport {
    CampaignPageReport {
        schema: CAMPAIGN_PAGE_REPORT_SCHEMA,
        operation,
        campaign: campaign.as_str().to_owned(),
        snapshot: snapshot.to_string(),
        start_after: aggregation.start_after,
        page_limit: page.limit,
        page_budget: page.pages,
        pages_scanned: aggregation.pages_scanned,
        response_bytes: aggregation.response_bytes,
        complete: aggregation.complete,
        next_after: aggregation.next_after,
        entries: aggregation.entries,
    }
}

pub(super) fn campaign_page_basis(
    page: &CampaignPageArgs,
) -> Result<(CampaignName, CampaignSnapshotId), CliError> {
    let campaign = campaign_name(&page.name)?;
    let snapshot = CampaignSnapshotId::parse(&page.snapshot)
        .map_err(|error| usage_error(format!("invalid campaign page snapshot: {error}")))?;
    Ok((campaign, snapshot))
}

pub(super) const fn continuation_state_report(
    state: ContinuationState,
) -> (&'static str, Option<u64>, Option<u64>) {
    match state {
        ContinuationState::Ready => ("ready", None, None),
        ContinuationState::WaitingForFeedback(wait) => (
            "waiting-for-feedback",
            Some(wait.completed_visits()),
            Some(wait.required_visits()),
        ),
        ContinuationState::Open => ("open", None, None),
        ContinuationState::Exhausted => ("exhausted", None, None),
        ContinuationState::Closed => ("closed", None, None),
    }
}
