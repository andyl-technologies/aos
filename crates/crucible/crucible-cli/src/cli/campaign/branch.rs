//! Campaign branch request preparation, selector resolution, and value parsing.

use super::*;

pub(super) fn prepare_campaign_branch(
    branch: &CampaignBranchArgs,
    principal: &CampaignPrincipal,
) -> Result<PreparedCampaignCommand, CliError> {
    let basis = parse_campaign_branch_basis(branch)?;
    prepare_campaign_branch_with_basis(branch, principal, basis)
}

pub(super) fn prepare_campaign_branch_with_basis(
    branch: &CampaignBranchArgs,
    principal: &CampaignPrincipal,
    basis: ParsedCampaignBranchBasis,
) -> Result<PreparedCampaignCommand, CliError> {
    if branch.all || (branch.generator.is_some() && !branch.values.is_empty()) {
        return Err(usage_error(
            "campaign branch must use exactly one of finite values, a generator, or --all",
        ));
    }
    let mut values = BTreeSet::new();
    for value in &branch.values {
        let value = parse_campaign_choice_value(value)?;
        if !values.insert(value) {
            return Err(usage_error("campaign branch contains a duplicate value"));
        }
    }
    let (source, proposals) = if let Some(generator) = &branch.generator {
        let generator = CandidateGeneratorSpecId::parse(generator)
            .map_err(|error| usage_error(format!("invalid candidate generator: {error}")))?;
        let proposals = branch.proposals.ok_or_else(|| {
            usage_error("campaign generated branch requires an explicit proposal budget")
        })?;
        (CandidateSource::generated(generator), proposals)
    } else {
        let proposals = branch
            .proposals
            .unwrap_or(u64::try_from(values.len()).map_err(|_| {
                usage_error("campaign branch value count exceeds the budget width")
            })?);
        let source = CandidateSource::finite(values)
            .map_err(|error| usage_error(format!("invalid finite branch source: {error}")))?;
        (source, proposals)
    };
    let budget = BranchBudget::new(proposals, branch.attempts)
        .map_err(|error| usage_error(format!("invalid campaign branch budget: {error}")))?;
    let request =
        BranchRequest::new(
            BranchRequest::identity(
                basis.branch_point,
                basis.parent,
                basis.opportunity,
                basis.domain,
            ),
            source,
            BranchRequestCause::Operator(basis.command.ok_or_else(|| {
                usage_error("campaign operator branch requires an exact command ID")
            })?),
            budget,
            basis.stop,
        )
        .map_err(|error| usage_error(format!("invalid campaign branch request: {error}")))?;

    let submission = SubmitCampaignBranchRequest::new(
        principal.clone(),
        basis.campaign,
        basis.expected,
        request,
    )
    .map_err(|error| usage_error(format!("invalid campaign branch submission: {error}")))?;
    Ok(PreparedCampaignCommand::Branch(submission))
}

pub(super) fn apply_campaign_direct_branch<S>(
    client: &CampaignClient<S>,
    principal: CampaignPrincipal,
    branch: &CampaignBranchArgs,
) -> Result<CampaignAcceptanceReport, CliError>
where
    S: CampaignService,
    S::Error: CampaignServiceFailureSource,
{
    let mut basis = parse_campaign_branch_basis(branch)?;
    basis.stop = campaign_policy_bound_stop(
        client,
        &principal,
        &basis.campaign,
        basis.expected,
        basis.stop,
    )?;
    let prepared = prepare_campaign_branch_with_basis(branch, &principal, basis)?;
    apply_campaign_acceptance(client, prepared)
}

pub(super) fn campaign_policy_bound_stop<S>(
    client: &CampaignClient<S>,
    principal: &CampaignPrincipal,
    campaign: &CampaignName,
    expected: CampaignSnapshotId,
    primary: StopCondition,
) -> Result<StopCondition, CliError>
where
    S: CampaignService,
    S::Error: CampaignServiceFailureSource,
{
    let request = GetCampaignRequest::new(principal.clone(), campaign.clone())
        .map_err(|error| usage_error(format!("invalid campaign policy query: {error}")))?;
    let response = client
        .get_campaign(&request)
        .map_err(|error| backend_error(format!("campaign policy query failed: {error}")))?;
    if response.snapshot() != expected {
        return Err(usage_error(
            "campaign branch snapshot precondition is no longer the current head",
        ));
    }
    response
        .policy_body()
        .bound_stop(primary)
        .map_err(|error| backend_error(format!("active campaign policy stop is invalid: {error}")))
}

pub(super) fn apply_campaign_selector_branch<S>(
    client: &CampaignClient<S>,
    principal: CampaignPrincipal,
    branch: &CampaignBranchArgs,
) -> Result<CampaignAcceptanceReport, CliError>
where
    S: CampaignService,
    S::Error: CampaignServiceFailureSource,
{
    let selectors = parse_campaign_choice_selectors(&branch.selector)?;
    let scan_limit = validate_campaign_selector_scan_limit(branch.selector_scan_limit)?;
    let common = parse_campaign_branch_common_basis(branch)?;
    let (opportunity, domain) = resolve_campaign_choice_selector(
        client,
        &principal,
        &common.campaign,
        common.expected,
        &selectors,
        branch.instance.as_deref(),
        scan_limit,
    )?;
    let mut basis = parse_campaign_branch_basis_with_choice(
        branch,
        &opportunity.to_string(),
        &domain.to_string(),
    )?;

    if branch.all {
        return apply_campaign_all_branch_with_basis(client, principal, branch, basis);
    }
    basis.stop = campaign_policy_bound_stop(
        client,
        &principal,
        &basis.campaign,
        basis.expected,
        basis.stop,
    )?;
    let prepared = prepare_campaign_branch_with_basis(branch, &principal, basis)?;
    apply_campaign_acceptance(client, prepared)
}

pub(super) fn resolve_campaign_choice_selector<S>(
    client: &CampaignClient<S>,
    principal: &CampaignPrincipal,
    campaign: &CampaignName,
    snapshot: CampaignSnapshotId,
    selectors: &[CampaignChoiceSelector],
    instance: Option<&str>,
    scan_limit: usize,
) -> Result<(ChoiceOpportunityId, ChoiceDomainId), CliError>
where
    S: CampaignService,
    S::Error: CampaignServiceFailureSource,
{
    let mut after = None;
    let mut scanned = 0usize;
    let mut matched = None;
    loop {
        let remaining = scan_limit.saturating_sub(scanned);
        if remaining == 0 {
            return Err(usage_error(format!(
                "campaign selector scan exceeded {scan_limit} authenticated opportunities"
            )));
        }
        let limit = u32::try_from(
            remaining.min(
                usize::try_from(MAX_CAMPAIGN_CHOICE_QUERY_PAGE_ITEMS)
                    .map_err(|_| backend_error("campaign choice page bound exceeds usize"))?,
            ),
        )
        .map_err(|_| backend_error("campaign selector page bound exceeds u32"))?;
        let request = QueryCampaignChoicesRequest::new(
            principal.clone(),
            campaign.clone(),
            snapshot,
            after,
            limit,
        )
        .map_err(|error| usage_error(format!("invalid campaign selector query: {error}")))?;
        let response = client.query_campaign_choices(&request).map_err(|error| {
            backend_error(format!("campaign selector choice scan failed: {error}"))
        })?;
        scanned = scanned
            .checked_add(response.entries().len())
            .ok_or_else(|| backend_error("campaign selector scan count overflowed"))?;

        for entry in response.entries() {
            let opportunity_id = entry.opportunity();
            let declaration_request = GetCampaignChoiceObjectRequest::new(
                principal.clone(),
                campaign.clone(),
                snapshot,
                opportunity_id,
                CampaignChoiceObjectKind::Declaration,
            )
            .map_err(|error| usage_error(format!("invalid selector declaration query: {error}")))?;
            let declaration_response = client
                .get_campaign_choice_object(&declaration_request)
                .map_err(|error| {
                    backend_error(format!(
                        "campaign selector declaration query failed: {error}"
                    ))
                })?;
            let CampaignChoiceObject::Declaration(declaration) = declaration_response.object()
            else {
                return Err(backend_error(
                    "authenticated selector declaration query returned another object kind",
                ));
            };
            let opportunity = declaration_response.opportunity();
            if instance.is_some_and(|expected| opportunity.instance() != expected) {
                continue;
            }
            if !campaign_choice_selectors_match(selectors, declaration)? {
                continue;
            }
            if matched
                .replace((opportunity_id, opportunity.domain()))
                .is_some()
            {
                return Err(usage_error(
                    "campaign selector matches multiple opportunities; add --instance or use --opportunity",
                ));
            }
        }

        after = response.next_after();
        if after.is_none() {
            break;
        }
    }

    let (opportunity, domain) = matched.ok_or_else(|| {
        usage_error("campaign selector matches no authenticated choice opportunity")
    })?;
    let domain_request = GetCampaignChoiceObjectRequest::new(
        principal.clone(),
        campaign.clone(),
        snapshot,
        opportunity,
        CampaignChoiceObjectKind::Domain,
    )
    .map_err(|error| usage_error(format!("invalid selector domain query: {error}")))?;
    let domain_response = client
        .get_campaign_choice_object(&domain_request)
        .map_err(|error| {
            backend_error(format!("campaign selector domain query failed: {error}"))
        })?;
    let CampaignChoiceObject::Domain(value) = domain_response.object() else {
        return Err(backend_error(
            "authenticated selector domain query returned another object kind",
        ));
    };
    if value
        .id()
        .map_err(|error| backend_error(format!("selector domain identity failed: {error}")))?
        != domain
    {
        return Err(backend_error(
            "authenticated selector domain differs from its opportunity",
        ));
    }
    Ok((opportunity, domain))
}

pub(super) fn parse_campaign_choice_selector(
    value: &str,
) -> Result<CampaignChoiceSelector, CliError> {
    if let Some(value) = value.strip_prefix("id:") {
        return SelectableId::parse(value)
            .map(CampaignChoiceSelector::Declaration)
            .map_err(|error| usage_error(format!("invalid campaign selectable ID: {error}")));
    }
    if let Some(value) = value.strip_prefix("tag:") {
        validate_campaign_selector_atom(value, "campaign choice tag")?;
        return Ok(CampaignChoiceSelector::Tag(value.to_owned()));
    }
    let value = value.strip_prefix("name:").unwrap_or(value);
    validate_campaign_selector_atom(value, "campaign choice name")?;
    Ok(CampaignChoiceSelector::Name(value.to_owned()))
}

pub(super) fn parse_campaign_choice_selectors(
    values: &[String],
) -> Result<Vec<CampaignChoiceSelector>, CliError> {
    if values.is_empty() || values.len() > MAX_CAMPAIGN_SELECTOR_PREDICATES {
        return Err(usage_error(format!(
            "campaign branch requires 1..={MAX_CAMPAIGN_SELECTOR_PREDICATES} selectors"
        )));
    }
    values
        .iter()
        .map(|value| parse_campaign_choice_selector(value))
        .collect()
}

pub(super) fn validate_campaign_selector_atom(value: &str, label: &str) -> Result<(), CliError> {
    if value.is_empty()
        || value.len() > 512
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-/:".contains(&byte))
    {
        return Err(usage_error(format!("invalid {label}")));
    }
    Ok(())
}

pub(super) fn validate_campaign_selector_scan_limit(value: u32) -> Result<usize, CliError> {
    if value == 0 || value > MAX_CAMPAIGN_SELECTOR_SCAN_ITEMS {
        return Err(usage_error(format!(
            "campaign selector scan limit must be within 1..={MAX_CAMPAIGN_SELECTOR_SCAN_ITEMS}"
        )));
    }
    usize::try_from(value).map_err(|_| backend_error("campaign selector scan limit exceeds usize"))
}

pub(super) fn campaign_choice_selector_matches(
    selector: &CampaignChoiceSelector,
    declaration: &SelectableDeclaration,
) -> Result<bool, CliError> {
    match selector {
        CampaignChoiceSelector::Name(name) => Ok(declaration.name() == name),
        CampaignChoiceSelector::Declaration(id) => declaration
            .id()
            .map(|actual| actual == *id)
            .map_err(|error| {
                backend_error(format!(
                    "authenticated selectable declaration identity failed: {error}"
                ))
            }),
        CampaignChoiceSelector::Tag(tag) => Ok(declaration.semantic_tags().contains(tag)),
    }
}

pub(super) fn campaign_choice_selectors_match(
    selectors: &[CampaignChoiceSelector],
    declaration: &SelectableDeclaration,
) -> Result<bool, CliError> {
    for selector in selectors {
        if !campaign_choice_selector_matches(selector, declaration)? {
            return Ok(false);
        }
    }
    Ok(true)
}

pub(super) fn parse_campaign_branch_basis(
    branch: &CampaignBranchArgs,
) -> Result<ParsedCampaignBranchBasis, CliError> {
    let opportunity = branch.opportunity.as_deref().ok_or_else(|| {
        usage_error("campaign branch requires --opportunity unless --selector is used")
    })?;
    let domain = branch.domain.as_deref().ok_or_else(|| {
        usage_error("campaign branch requires --domain unless --selector is used")
    })?;
    parse_campaign_branch_basis_with_choice(branch, opportunity, domain)
}

pub(super) fn parse_campaign_branch_basis_with_choice(
    branch: &CampaignBranchArgs,
    opportunity: &str,
    domain: &str,
) -> Result<ParsedCampaignBranchBasis, CliError> {
    let common = parse_campaign_branch_common_basis(branch)?;
    Ok(ParsedCampaignBranchBasis {
        campaign: common.campaign,
        expected: common.expected,
        command: common.command,
        branch_point: common.branch_point,
        parent: common.parent,
        opportunity: ChoiceOpportunityId::parse(opportunity)
            .map_err(|error| usage_error(format!("invalid choice opportunity: {error}")))?,
        domain: ChoiceDomainId::parse(domain)
            .map_err(|error| usage_error(format!("invalid choice domain: {error}")))?,
        stop: common.stop,
    })
}

pub(super) fn parse_campaign_branch_common_basis(
    branch: &CampaignBranchArgs,
) -> Result<ParsedCampaignBranchCommonBasis, CliError> {
    Ok(ParsedCampaignBranchCommonBasis {
        campaign: campaign_name(&branch.name)?,
        expected: CampaignSnapshotId::parse(&branch.expected).map_err(|error| {
            usage_error(format!("invalid campaign snapshot precondition: {error}"))
        })?,
        command: branch
            .command
            .as_deref()
            .map(CampaignCommandId::parse)
            .transpose()
            .map_err(|error| usage_error(format!("invalid campaign command ID: {error}")))?,
        branch_point: BranchPointId::parse(&branch.branch_point)
            .map_err(|error| usage_error(format!("invalid branch-point ID: {error}")))?,
        parent: ConfigurationArtifactId::parse(&branch.parent).map_err(|error| {
            usage_error(format!("invalid parent configuration artifact: {error}"))
        })?,
        stop: parse_campaign_stop_condition(&branch.stop)?,
    })
}

pub(super) fn apply_campaign_all_branch<S>(
    client: &CampaignClient<S>,
    principal: CampaignPrincipal,
    branch: &CampaignBranchArgs,
) -> Result<CampaignAcceptanceReport, CliError>
where
    S: CampaignService,
    S::Error: CampaignServiceFailureSource,
{
    let basis = parse_campaign_branch_basis(branch)?;
    apply_campaign_all_branch_with_basis(client, principal, branch, basis)
}

pub(super) fn apply_campaign_all_branch_with_basis<S>(
    client: &CampaignClient<S>,
    principal: CampaignPrincipal,
    branch: &CampaignBranchArgs,
    mut basis: ParsedCampaignBranchBasis,
) -> Result<CampaignAcceptanceReport, CliError>
where
    S: CampaignService,
    S::Error: CampaignServiceFailureSource,
{
    let domain_request = GetCampaignChoiceObjectRequest::new(
        principal.clone(),
        basis.campaign.clone(),
        basis.expected,
        basis.opportunity,
        CampaignChoiceObjectKind::Domain,
    )
    .map_err(|error| usage_error(format!("invalid exhaustive domain query: {error}")))?;
    let domain_response = client
        .get_campaign_choice_object(&domain_request)
        .map_err(|error| {
            backend_error(format!("campaign exhaustive domain query failed: {error}"))
        })?;
    let CampaignChoiceObject::Domain(domain) = domain_response.object() else {
        return Err(backend_error(
            "authenticated exhaustive domain query returned another object kind",
        ));
    };
    if domain.id().map_err(|error| {
        backend_error(format!(
            "authenticated exhaustive domain identity failed: {error}"
        ))
    })? != basis.domain
    {
        return Err(usage_error(
            "campaign --all domain differs from the authenticated opportunity domain",
        ));
    }
    if !matches!(domain, ChoiceDomain::Boolean(_) | ChoiceDomain::Discrete(_)) {
        return Err(usage_error(
            "campaign --all currently supports only finite Boolean or discrete domains",
        ));
    }
    let proposals = u64::try_from(domain.cardinality())
        .map_err(|_| usage_error("campaign --all domain cardinality exceeds u64"))?;
    let generator = CandidateGeneratorSpec::new(
        STATIC_ALL_GENERATOR_IMPLEMENTATION_VERSION,
        CandidateGeneratorAlgorithm::All,
    )
    .map_err(|error| backend_error(format!("canonical all generator is invalid: {error}")))?
    .id()
    .map_err(|error| backend_error(format!("canonical all generator identity failed: {error}")))?;
    basis.stop = campaign_policy_bound_stop(
        client,
        &principal,
        &basis.campaign,
        basis.expected,
        basis.stop,
    )?;
    let request = BranchRequest::new(
        BranchRequest::identity(
            basis.branch_point,
            basis.parent,
            basis.opportunity,
            basis.domain,
        ),
        CandidateSource::generated(generator),
        BranchRequestCause::ExhaustivePolicy(domain_response.snapshot_body().active_policy()),
        BranchBudget::new(proposals, branch.attempts)
            .map_err(|error| usage_error(format!("invalid campaign --all budget: {error}")))?,
        basis.stop,
    )
    .map_err(|error| usage_error(format!("invalid campaign --all request: {error}")))?;
    let submission =
        SubmitCampaignBranchRequest::new(principal, basis.campaign, basis.expected, request)
            .map_err(|error| usage_error(format!("invalid campaign --all submission: {error}")))?;
    apply_campaign_acceptance(client, PreparedCampaignCommand::Branch(submission))
}

pub(super) fn parse_campaign_choice_value(value: &str) -> Result<ChoiceValue, CliError> {
    match value {
        "true" => Ok(ChoiceValue::Boolean(true)),
        "false" => Ok(ChoiceValue::Boolean(false)),
        _ => {
            let (kind, body) = value.split_once(':').ok_or_else(|| {
                usage_error(
                    "campaign branch value must be true, false, i64:N, u64:N, discrete:ID, or group:HEX",
                )
            })?;
            match kind {
                "i64" => body
                    .parse::<i64>()
                    .map(IntegerValue::Signed)
                    .map(ChoiceValue::Integer)
                    .map_err(|error| usage_error(format!("invalid signed branch value: {error}"))),
                "u64" => body
                    .parse::<u64>()
                    .map(IntegerValue::Unsigned)
                    .map(ChoiceValue::Integer)
                    .map_err(|error| {
                        usage_error(format!("invalid unsigned branch value: {error}"))
                    }),
                "discrete" => AlternativeId::parse(body)
                    .map(ChoiceValue::Discrete)
                    .map_err(|error| {
                        usage_error(format!("invalid discrete branch value: {error}"))
                    }),
                "group" => parse_campaign_group_value(body),
                _ => Err(usage_error(
                    "campaign branch value kind must be i64, u64, discrete, or group",
                )),
            }
        }
    }
}

pub(super) fn parse_campaign_group_value(body: &str) -> Result<ChoiceValue, CliError> {
    if body.is_empty()
        || body.len() > MAX_CAMPAIGN_GROUP_VALUE_BYTES * 2
        || !body.len().is_multiple_of(2)
        || !body
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(usage_error(
            "group branch value must be bounded, even-length lowercase hexadecimal",
        ));
    }

    let bytes = hex::decode(body)
        .map_err(|error| usage_error(format!("invalid group branch value hex: {error}")))?;
    let value = ChoiceValue::from_canonical_bytes(&bytes)
        .map_err(|error| usage_error(format!("invalid canonical group branch value: {error}")))?;
    if !matches!(value, ChoiceValue::Group(_)) {
        return Err(usage_error("group branch value does not encode a group"));
    }
    Ok(value)
}

pub(super) fn parse_campaign_stop_condition(value: &str) -> Result<StopCondition, CliError> {
    match value {
        "next-choice" => Ok(StopCondition::NextChoice),
        "terminal" => Ok(StopCondition::Terminal),
        _ => {
            let (kind, body) = value.split_once(':').ok_or_else(|| {
                usage_error(
                    "campaign stop must be next-choice, terminal, boundary:NAME, virtual-time-ps:N, events:N, execution-quanta:N, or virtual-time-or-execution-quanta:TIME:QUANTA",
                )
            })?;
            match kind {
                "boundary" => Ok(StopCondition::NamedBoundary(body.to_owned())),
                "virtual-time-ps" => body
                    .parse::<u64>()
                    .map(StopCondition::VirtualTimePicoseconds)
                    .map_err(|error| usage_error(format!("invalid virtual-time stop: {error}"))),
                "events" => body
                    .parse::<u64>()
                    .map(StopCondition::EventCount)
                    .map_err(|error| usage_error(format!("invalid event-count stop: {error}"))),
                "execution-quanta" => body
                    .parse::<u64>()
                    .map(StopCondition::ExecutionQuanta)
                    .map_err(|error| {
                        usage_error(format!("invalid execution-quanta stop: {error}"))
                    }),
                "virtual-time-or-execution-quanta" => {
                    let (virtual_time, execution_quanta) = body.split_once(':').ok_or_else(|| {
                        usage_error(
                            "combined campaign stop must be virtual-time-or-execution-quanta:TIME:QUANTA",
                        )
                    })?;
                    Ok(StopCondition::VirtualTimeOrExecutionQuanta {
                        virtual_time_picoseconds: virtual_time.parse::<u64>().map_err(|error| {
                            usage_error(format!("invalid combined virtual-time stop: {error}"))
                        })?,
                        execution_quanta: execution_quanta.parse::<u64>().map_err(|error| {
                            usage_error(format!("invalid combined execution-quanta stop: {error}"))
                        })?,
                    })
                }
                _ => Err(usage_error("unknown campaign stop-condition kind")),
            }
        }
    }
}
