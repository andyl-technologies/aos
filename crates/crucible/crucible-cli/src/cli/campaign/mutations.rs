//! Campaign command preparation, creation, mutation, and pinning handlers.

use super::*;

#[cfg(test)]
pub(super) fn validate_campaign_command(command: &CampaignCommand) -> Result<(), CliError> {
    let principal = CampaignPrincipal::new("validation")
        .map_err(|error| backend_error(format!("validation principal is invalid: {error}")))?;
    prepare_campaign_command(command, &principal).map(|_| ())
}

#[cfg(test)]
pub(super) fn prepare_campaign_command(
    command: &CampaignCommand,
    principal: &CampaignPrincipal,
) -> Result<Option<PreparedCampaignCommand>, CliError> {
    prepare_campaign_command_with_limits(command, principal, CampaignClientLimits::default())
}

pub(super) fn prepare_campaign_command_with_limits(
    command: &CampaignCommand,
    principal: &CampaignPrincipal,
    limits: CampaignClientLimits,
) -> Result<Option<PreparedCampaignCommand>, CliError> {
    match command {
        CampaignCommand::Fixture(_) => Ok(None),
        CampaignCommand::ValidateImport(_) => Ok(None),
        CampaignCommand::Validate(_) => Ok(None),
        CampaignCommand::Scenario(_) => Ok(None),
        CampaignCommand::Configuration(_) => Ok(None),
        CampaignCommand::Schedule(_) => Ok(None),
        CampaignCommand::Policy(_) => Ok(None),
        CampaignCommand::Lineage(_) => Ok(None),
        CampaignCommand::Archive(_) => Ok(None),
        CampaignCommand::FindingBundle(bundle) => {
            if let CampaignFindingBundleCommand::Export(export) = &bundle.command {
                campaign_name(&export.name)?;
                CampaignSnapshotId::parse(&export.snapshot).map_err(|error| {
                    usage_error(format!("invalid finding bundle snapshot: {error}"))
                })?;
                crucible_campaign::FindingId::parse(&export.finding).map_err(|error| {
                    usage_error(format!("invalid finding bundle finding: {error}"))
                })?;
            }
            Ok(None)
        }
        CampaignCommand::Create(create) => {
            let campaign = campaign_name(&create.name)?;
            let lineage = CampaignLineage::from_canonical_bytes(&read_campaign_record(
                &create.lineage,
                "campaign lineage",
            )?)
            .map_err(|error| usage_error(format!("invalid campaign lineage record: {error}")))?;
            let policy = CampaignPolicy::from_canonical_bytes(&read_campaign_record(
                &create.policy,
                "campaign policy",
            )?)
            .map_err(|error| usage_error(format!("invalid campaign policy record: {error}")))?;
            let request = CreateCampaignRequest::new(principal.clone(), campaign, lineage, policy)
                .map_err(|error| {
                    usage_error(format!("invalid campaign creation basis: {error}"))
                })?;
            let start_command = create
                .start_command
                .as_deref()
                .map(CampaignCommandId::parse)
                .transpose()
                .map_err(|error| {
                    usage_error(format!("invalid campaign start command ID: {error}"))
                })?;
            Ok(Some(match start_command {
                Some(command) => PreparedCampaignCommand::CreateAndStart(request, command),
                None => PreparedCampaignCommand::Create(request),
            }))
        }
        CampaignCommand::List(list) => {
            validate_campaign_list_with_limits(list, limits)?;
            Ok(None)
        }
        CampaignCommand::Attach(attach) => {
            let request = AttachCampaignRuntimeRequest::new(
                principal.clone(),
                campaign_name(&attach.name)?,
                attach.executor_socket.clone(),
            )
            .map_err(|error| {
                usage_error(format!("invalid campaign runtime attachment: {error}"))
            })?;
            Ok(Some(PreparedCampaignCommand::Attach(request)))
        }
        CampaignCommand::Derive(derive) => {
            let source = campaign_name(&derive.source)?;
            let target = campaign_name(&derive.target)?;
            let snapshot = CampaignSnapshotId::parse(&derive.snapshot)
                .map_err(|error| usage_error(format!("invalid derivation snapshot: {error}")))?;
            let policy = derive
                .policy
                .as_ref()
                .map(|path| {
                    CampaignPolicy::from_canonical_bytes(&read_campaign_record(
                        path,
                        "campaign policy",
                    )?)
                    .map_err(|error| {
                        usage_error(format!("invalid campaign policy record: {error}"))
                    })
                })
                .transpose()?;
            let request =
                DeriveCampaignRequest::new(principal.clone(), source, snapshot, target, policy)
                    .map_err(|error| {
                        usage_error(format!("invalid campaign derivation basis: {error}"))
                    })?;
            Ok(Some(PreparedCampaignCommand::Derive(request)))
        }
        CampaignCommand::Branch(branch) if !branch.selector.is_empty() => {
            parse_campaign_branch_common_basis(branch)?;
            parse_campaign_choice_selectors(&branch.selector)?;
            validate_campaign_selector_scan_limit(branch.selector_scan_limit)?;
            if let Some(instance) = &branch.instance {
                validate_campaign_selector_atom(instance, "campaign choice instance")?;
            }
            if branch.all
                && (branch.command.is_some()
                    || !branch.values.is_empty()
                    || branch.generator.is_some()
                    || branch.proposals.is_some())
            {
                return Err(usage_error(concat!(
                    "campaign --all branch cannot carry an operator command, values, ",
                    "a generator, or a proposal budget",
                )));
            }
            if !branch.all && branch.generator.is_none() && branch.values.is_empty() {
                return Err(usage_error(
                    "campaign selector branch requires finite values, a generator, or --all",
                ));
            }
            Ok(None)
        }
        CampaignCommand::Branch(branch) if branch.all => {
            parse_campaign_branch_basis(branch)?;
            if branch.command.is_some()
                || !branch.values.is_empty()
                || branch.generator.is_some()
                || branch.proposals.is_some()
            {
                return Err(usage_error(concat!(
                    "campaign --all branch cannot carry an operator command, values, ",
                    "a generator, or a proposal budget",
                )));
            }
            Ok(None)
        }
        CampaignCommand::Branch(branch) => {
            // The request is rebuilt with the authenticated active policy after connection.
            prepare_campaign_branch(branch, principal)?;
            Ok(None)
        }
        CampaignCommand::Status(status) => {
            campaign_name(&status.name)?;
            Ok(None)
        }
        CampaignCommand::Report(_) => {
            validate_campaign_report_command_with_limits(command, limits)?;
            Ok(None)
        }
        CampaignCommand::Watch(watch) => {
            campaign_name(&watch.name)?;
            watch
                .after
                .as_deref()
                .map(CampaignSnapshotId::parse)
                .transpose()
                .map_err(|error| usage_error(format!("invalid campaign watch cursor: {error}")))?;
            Ok(None)
        }
        CampaignCommand::Graph(page) => {
            validate_campaign_page_with_limits(
                page,
                "graph",
                MAX_CAMPAIGN_QUERY_PAGE_ITEMS,
                limits,
                |cursor| CampaignHash::parse(cursor).map(|_| ()),
            )?;
            Ok(None)
        }
        CampaignCommand::Choices(page) => {
            validate_campaign_page_with_limits(
                page,
                "choice",
                MAX_CAMPAIGN_CHOICE_QUERY_PAGE_ITEMS,
                limits,
                |cursor| ChoiceOpportunityId::parse(cursor).map(|_| ()),
            )?;
            Ok(None)
        }
        CampaignCommand::Frontier(page) => {
            validate_campaign_page_with_limits(
                page,
                "frontier",
                MAX_CAMPAIGN_FRONTIER_QUERY_PAGE_ITEMS,
                limits,
                |cursor| BranchRequestId::parse(cursor).map(|_| ()),
            )?;
            Ok(None)
        }
        CampaignCommand::Findings(page) => {
            validate_campaign_page_with_limits(
                page,
                "finding",
                MAX_CAMPAIGN_FINDING_QUERY_PAGE_ITEMS,
                limits,
                |cursor| CampaignHash::parse(cursor).map(|_| ()),
            )?;
            Ok(None)
        }
        CampaignCommand::GraphObject(object) => {
            validate_campaign_object_basis(&object.name, &object.snapshot)?;
            CampaignHash::parse(&object.key)
                .map_err(|error| usage_error(format!("invalid campaign graph key: {error}")))?;
            Ok(None)
        }
        CampaignCommand::Snapshot(_) | CampaignCommand::Compare(_) => {
            validate_campaign_snapshot_command(command)?;
            Ok(None)
        }
        CampaignCommand::Explain(_) => {
            validate_campaign_explain_command(command)?;
            Ok(None)
        }
        CampaignCommand::ExplainFinding(_) => {
            validate_campaign_finding_explain_command(command)?;
            Ok(None)
        }
        CampaignCommand::ExplainAttempt(_) => {
            validate_campaign_attempt_explain_command(command)?;
            Ok(None)
        }
        CampaignCommand::CaptureAttempt(_)
        | CampaignCommand::CaptureStatus(_)
        | CampaignCommand::SelectCapture(_) => Ok(Some(PreparedCampaignCommand::Savepoint(
            prepare_campaign_savepoint_command(command, principal)?,
        ))),
        CampaignCommand::Rankings(_) => {
            validate_campaign_rankings_command(command)?;
            Ok(None)
        }
        CampaignCommand::RequestAttempts(request) => {
            validate_campaign_request_attempts_with_limits(request, limits)?;
            Ok(None)
        }
        CampaignCommand::ChoiceObject(object) => {
            validate_campaign_object_basis(&object.name, &object.snapshot)?;
            ChoiceOpportunityId::parse(&object.opportunity).map_err(|error| {
                usage_error(format!("invalid campaign choice opportunity: {error}"))
            })?;
            Ok(None)
        }
        CampaignCommand::ChoiceValue(value) => {
            validate_campaign_choice_value(value)?;
            Ok(None)
        }
        CampaignCommand::FrontierObject(object) => {
            validate_campaign_object_basis(&object.name, &object.snapshot)?;
            BranchRequestId::parse(&object.request).map_err(|error| {
                usage_error(format!("invalid campaign frontier request: {error}"))
            })?;
            Ok(None)
        }
        CampaignCommand::Replay(_) => {
            validate_campaign_replay_command(command)?;
            Ok(None)
        }
        CampaignCommand::Triage(triage) => {
            campaign_name(&triage.name)?;
            CampaignSnapshotId::parse(&triage.snapshot).map_err(|error| {
                usage_error(format!("invalid campaign triage snapshot: {error}"))
            })?;
            Ok(None)
        }
        CampaignCommand::Debug(debug) => {
            campaign_name(&debug.name)?;
            CampaignSnapshotId::parse(&debug.snapshot).map_err(|error| {
                usage_error(format!("invalid campaign debug snapshot: {error}"))
            })?;
            crucible_campaign::FindingId::parse(&debug.finding)
                .map_err(|error| usage_error(format!("invalid campaign debug finding: {error}")))?;
            Ok(None)
        }
        CampaignCommand::Pin(_) | CampaignCommand::Unpin(_) => {
            let (basis, _, _) = campaign_pin_spec(command)?;
            campaign_name(basis.name)?;
            CampaignCommandId::parse(basis.command)
                .map_err(|error| usage_error(format!("invalid campaign command ID: {error}")))?;
            CampaignSnapshotId::parse(basis.expected).map_err(|error| {
                usage_error(format!("invalid campaign snapshot precondition: {error}"))
            })?;
            Ok(None)
        }
        _ => {
            let (basis, _, _) = campaign_mutation_spec(command)?;
            campaign_name(basis.name)?;
            CampaignCommandId::parse(basis.command)
                .map_err(|error| usage_error(format!("invalid campaign command ID: {error}")))?;
            CampaignSnapshotId::parse(basis.expected).map_err(|error| {
                usage_error(format!("invalid campaign snapshot precondition: {error}"))
            })?;
            Ok(None)
        }
    }
}

pub(super) fn render_campaign_import_validation(
    report: &CampaignImportValidationReport,
    format: OutputFormat,
) -> Result<String, CliError> {
    render_structured(
        report,
        format,
        "campaign import JSON encoding failed",
        |human| match human {
            OutputFormat::Table => {
                let mut lines = vec![
                    format!("{:<16} {}", "manifests", report.manifest_count()),
                    format!("{:<16} {}", "configurations", report.configurations().len()),
                    format!("{:<16} {}", "generators", report.generators().len()),
                ];
                lines.extend(
                    report
                        .configurations()
                        .iter()
                        .map(|id| format!("{:<16} {id}", "configuration")),
                );
                lines.extend(
                    report
                        .generators()
                        .iter()
                        .map(|id| format!("{:<16} {id}", "generator")),
                );
                Ok(lines.join("\n"))
            }
            _ => {
                let mut lines = vec![
                    String::from("| Kind | Identity |"),
                    String::from("| --- | --- |"),
                    format!("| manifests | {} |", report.manifest_count()),
                ];
                lines.extend(
                    report
                        .configurations()
                        .iter()
                        .map(|id| format!("| configuration | {id} |")),
                );
                lines.extend(
                    report
                        .generators()
                        .iter()
                        .map(|id| format!("| generator | {id} |")),
                );
                Ok(lines.join("\n"))
            }
        },
    )
}

pub(super) fn read_campaign_record(path: &Path, kind: &str) -> Result<Vec<u8>, CliError> {
    let file = File::open(path).map_err(|error| {
        CliError::Io(io::Error::new(
            error.kind(),
            format!("could not open {kind} at {}: {error}", path.display()),
        ))
    })?;
    let maximum = u64::try_from(MAX_CAMPAIGN_SERVICE_MESSAGE_BYTES)
        .map_err(|_| backend_error("campaign message bound exceeds u64"))?;
    let mut bytes = Vec::new();
    file.take(maximum.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|error| {
            CliError::Io(io::Error::new(
                error.kind(),
                format!("could not read {kind} at {}: {error}", path.display()),
            ))
        })?;
    if bytes.len() > MAX_CAMPAIGN_SERVICE_MESSAGE_BYTES {
        return Err(usage_error(format!(
            "{kind} exceeds the {MAX_CAMPAIGN_SERVICE_MESSAGE_BYTES}-byte campaign message bound"
        )));
    }
    Ok(bytes)
}

pub(super) fn apply_campaign_acceptance<S>(
    client: &CampaignClient<S>,
    prepared: PreparedCampaignCommand,
) -> Result<CampaignAcceptanceReport, CliError>
where
    S: CampaignService,
    S::Error: CampaignServiceFailureSource,
{
    match prepared {
        PreparedCampaignCommand::Create(request) => apply_campaign_create(client, request, None),
        PreparedCampaignCommand::CreateAndStart(request, command) => {
            apply_campaign_create(client, request, Some(command))
        }
        PreparedCampaignCommand::Derive(request) => {
            let response = client
                .derive_campaign(&request)
                .map_err(|error| backend_error(format!("campaign derivation failed: {error}")))?;
            Ok(CampaignAcceptanceReport::Derive {
                schema: CAMPAIGN_ACCEPTANCE_REPORT_SCHEMA,
                source_campaign: request.source_campaign().as_str().to_owned(),
                source_snapshot: response.source_snapshot().to_string(),
                campaign: request.target_campaign().as_str().to_owned(),
                new_snapshot: response.new_snapshot().to_string(),
                active_policy: response.active_policy().to_string(),
                replayed: response.replayed(),
            })
        }
        PreparedCampaignCommand::Branch(request) => {
            let response = client
                .submit_branch_request(&request)
                .map_err(|error| backend_error(format!("campaign branch failed: {error}")))?;
            Ok(CampaignAcceptanceReport::Branch {
                schema: CAMPAIGN_ACCEPTANCE_REPORT_SCHEMA,
                campaign: request.campaign().as_str().to_owned(),
                request: response.request().to_string(),
                prior_snapshot: response.prior_snapshot().to_string(),
                new_snapshot: response.new_snapshot().to_string(),
                summary: CampaignBranchAcceptanceSummaryReport::new(response.summary()),
                replayed: response.replayed(),
            })
        }
        PreparedCampaignCommand::Attach(_) => Err(backend_error(
            "campaign runtime attachment reached semantic acceptance dispatch",
        )),
        PreparedCampaignCommand::Savepoint(_) => Err(backend_error(
            "campaign savepoint reached acceptance dispatch",
        )),
    }
}

pub(super) fn apply_campaign_create<S>(
    client: &CampaignClient<S>,
    request: CreateCampaignRequest,
    start_command: Option<CampaignCommandId>,
) -> Result<CampaignAcceptanceReport, CliError>
where
    S: CampaignService,
    S::Error: CampaignServiceFailureSource,
{
    let response = client
        .create_campaign(&request)
        .map_err(|error| backend_error(format!("campaign creation failed: {error}")))?;
    let start = if let Some(command) = start_command {
        let control = ControlRequest {
            command,
            expected_snapshot: response.snapshot(),
            action: CampaignControlAction::Resume,
        };
        let start_request = ApplyCampaignCommandRequest::new(
            request.principal().clone(),
            request.campaign().clone(),
            control,
        )
        .map_err(|error| usage_error(format!("invalid campaign start request: {error}")))?;
        let started = client
            .apply_campaign_command(&start_request)
            .map_err(|error| {
                backend_error(format!(
                    "campaign was created but immediate start failed: {error}"
                ))
            })?;
        Some(CampaignCreateStartReport {
            command: command.to_string(),
            prior_snapshot: started.prior_snapshot().to_string(),
            new_snapshot: started.new_snapshot().to_string(),
            replayed: started.replayed(),
        })
    } else {
        None
    };

    Ok(CampaignAcceptanceReport::Create {
        schema: CAMPAIGN_ACCEPTANCE_REPORT_SCHEMA,
        campaign: request.campaign().as_str().to_owned(),
        snapshot: response.snapshot().to_string(),
        lineage: response.lineage().to_string(),
        active_policy: response.active_policy().to_string(),
        replayed: response.replayed(),
        start,
    })
}

pub(super) fn apply_campaign_mutation<S>(
    client: &CampaignClient<S>,
    principal: CampaignPrincipal,
    command: &CampaignCommand,
) -> Result<CampaignMutationReport, CliError>
where
    S: CampaignService,
    S::Error: CampaignServiceFailureSource,
{
    let (basis, operation, action) = campaign_mutation_spec(command)?;
    let campaign = campaign_name(basis.name)?;
    let command_id = CampaignCommandId::parse(basis.command)
        .map_err(|error| usage_error(format!("invalid campaign command ID: {error}")))?;
    let expected_snapshot = CampaignSnapshotId::parse(basis.expected)
        .map_err(|error| usage_error(format!("invalid campaign snapshot precondition: {error}")))?;
    let control = ControlRequest {
        command: command_id,
        expected_snapshot,
        action,
    };
    let request = ApplyCampaignCommandRequest::new(principal, campaign.clone(), control)
        .map_err(|error| usage_error(format!("invalid campaign mutation request: {error}")))?;
    let response = client
        .apply_campaign_command(&request)
        .map_err(|error| backend_error(format!("campaign {operation} failed: {error}")))?;

    Ok(CampaignMutationReport {
        schema: CAMPAIGN_MUTATION_REPORT_SCHEMA,
        operation,
        campaign: campaign.as_str().to_owned(),
        command: command_id.to_string(),
        prior_snapshot: response.prior_snapshot().to_string(),
        new_snapshot: response.new_snapshot().to_string(),
        replayed: response.replayed(),
    })
}

pub(super) fn apply_campaign_pin<S>(
    client: &CampaignClient<S>,
    principal: CampaignPrincipal,
    command: &CampaignCommand,
) -> Result<CampaignMutationReport, CliError>
where
    S: CampaignService,
    S::Error: CampaignServiceFailureSource,
{
    let (basis, operation, change) = campaign_pin_spec(command)?;
    let campaign = campaign_name(basis.name)?;
    let command_id = CampaignCommandId::parse(basis.command)
        .map_err(|error| usage_error(format!("invalid campaign command ID: {error}")))?;
    let expected_snapshot = CampaignSnapshotId::parse(basis.expected)
        .map_err(|error| usage_error(format!("invalid campaign snapshot precondition: {error}")))?;
    let request = PinCampaignRequest::new(
        principal,
        campaign.clone(),
        PinRequest {
            command: command_id,
            expected_snapshot,
            change,
        },
    )
    .map_err(|error| usage_error(format!("invalid campaign pin request: {error}")))?;
    let response = client
        .pin_campaign(&request)
        .map_err(|error| backend_error(format!("campaign {operation} failed: {error}")))?;

    Ok(CampaignMutationReport {
        schema: CAMPAIGN_MUTATION_REPORT_SCHEMA,
        operation,
        campaign: campaign.as_str().to_owned(),
        command: command_id.to_string(),
        prior_snapshot: response.prior_snapshot().to_string(),
        new_snapshot: response.new_snapshot().to_string(),
        replayed: response.replayed(),
    })
}

pub(super) fn campaign_pin_spec(
    command: &CampaignCommand,
) -> Result<(CampaignMutationBasisRef<'_>, &'static str, PinChange), CliError> {
    let (basis, operation, configuration, retention, reason) = match command {
        CampaignCommand::Pin(pin) => (
            mutation_basis_ref(&pin.basis),
            "pin",
            pin.configuration.as_str(),
            Some(match pin.tier {
                CampaignPinRetentionArg::Thin => PinRetention::Thin,
                CampaignPinRetentionArg::Exact => PinRetention::Exact,
            }),
            pin.reason.as_str(),
        ),
        CampaignCommand::Unpin(unpin) => (
            mutation_basis_ref(&unpin.basis),
            "unpin",
            unpin.configuration.as_str(),
            None,
            unpin.reason.as_str(),
        ),
        _ => {
            return Err(backend_error(
                "campaign non-pin operation reached the pin-mutation path",
            ));
        }
    };
    let configuration = ConfigurationId::parse(configuration)
        .map_err(|error| usage_error(format!("invalid campaign configuration ID: {error}")))?;
    let change = PinChange::new(configuration, retention, reason)
        .map_err(|error| usage_error(format!("invalid campaign pin change: {error}")))?;
    Ok((basis, operation, change))
}

pub(super) fn campaign_mutation_spec(
    command: &CampaignCommand,
) -> Result<
    (
        CampaignMutationBasisRef<'_>,
        &'static str,
        CampaignControlAction,
    ),
    CliError,
> {
    match command {
        CampaignCommand::Start(basis) => Ok((
            mutation_basis_ref(basis),
            "start",
            CampaignControlAction::Resume,
        )),
        CampaignCommand::Resume(basis) => Ok((
            mutation_basis_ref(basis),
            "resume",
            CampaignControlAction::Resume,
        )),
        CampaignCommand::Pause(pause) => Ok((
            mutation_basis_ref(&pause.basis),
            "pause",
            CampaignControlAction::Pause(pause.active.control_policy()),
        )),
        CampaignCommand::Stop(stop) => Ok((
            mutation_basis_ref(&stop.basis),
            if stop.seal { "seal" } else { "stop" },
            if stop.seal {
                CampaignControlAction::Seal
            } else {
                CampaignControlAction::Complete
            },
        )),
        CampaignCommand::Unseal(basis) => Ok((
            mutation_basis_ref(basis),
            "unseal",
            CampaignControlAction::Unseal,
        )),
        CampaignCommand::Budget(budget) => {
            let CampaignBudgetCommand::Add(add) = &budget.operation;
            let grant = BudgetGrant::new(add.proposals, add.attempts)
                .map_err(|error| usage_error(format!("invalid campaign budget grant: {error}")))?;
            Ok((
                CampaignMutationBasisRef {
                    name: &budget.name,
                    expected: &budget.expected,
                    command: &budget.command,
                },
                "budget-add",
                CampaignControlAction::GrantBudget(grant),
            ))
        }
        CampaignCommand::Steer(steer) => {
            let policy = CampaignPolicyId::parse(&steer.policy)
                .map_err(|error| usage_error(format!("invalid campaign policy ID: {error}")))?;
            Ok((
                mutation_basis_ref(&steer.basis),
                "steer",
                CampaignControlAction::ActivatePolicy(policy),
            ))
        }
        CampaignCommand::ValidateImport(_)
        | CampaignCommand::Validate(_)
        | CampaignCommand::Fixture(_)
        | CampaignCommand::Scenario(_)
        | CampaignCommand::Configuration(_)
        | CampaignCommand::Schedule(_)
        | CampaignCommand::Policy(_)
        | CampaignCommand::Lineage(_)
        | CampaignCommand::Archive(_)
        | CampaignCommand::Create(_)
        | CampaignCommand::List(_)
        | CampaignCommand::Attach(_)
        | CampaignCommand::Derive(_)
        | CampaignCommand::Branch(_)
        | CampaignCommand::Status(_)
        | CampaignCommand::Report(_)
        | CampaignCommand::Watch(_)
        | CampaignCommand::Snapshot(_)
        | CampaignCommand::Compare(_)
        | CampaignCommand::Explain(_)
        | CampaignCommand::ExplainFinding(_)
        | CampaignCommand::ExplainAttempt(_)
        | CampaignCommand::CaptureAttempt(_)
        | CampaignCommand::CaptureStatus(_)
        | CampaignCommand::SelectCapture(_)
        | CampaignCommand::Rankings(_)
        | CampaignCommand::RequestAttempts(_)
        | CampaignCommand::Graph(_)
        | CampaignCommand::GraphObject(_)
        | CampaignCommand::Choices(_)
        | CampaignCommand::ChoiceObject(_)
        | CampaignCommand::ChoiceValue(_)
        | CampaignCommand::Frontier(_)
        | CampaignCommand::Findings(_)
        | CampaignCommand::FrontierObject(_)
        | CampaignCommand::Replay(_)
        | CampaignCommand::FindingBundle(_)
        | CampaignCommand::Triage(_)
        | CampaignCommand::Debug(_)
        | CampaignCommand::Pin(_)
        | CampaignCommand::Unpin(_) => Err(backend_error(
            "campaign non-control operation reached the control-mutation path",
        )),
    }
}

pub(super) fn mutation_basis_ref(
    basis: &CampaignMutationBasisArgs,
) -> CampaignMutationBasisRef<'_> {
    CampaignMutationBasisRef {
        name: &basis.name,
        expected: &basis.expected,
        command: &basis.command,
    }
}

impl CampaignPausePolicyArg {
    const fn control_policy(self) -> ActiveAttemptPolicy {
        match self {
            Self::Drain => ActiveAttemptPolicy::Drain,
            Self::Checkpoint => ActiveAttemptPolicy::ExactCheckpoint,
            Self::Retry => ActiveAttemptPolicy::CancelAndRetry,
        }
    }
}

pub(super) fn campaign_name(value: &str) -> Result<CampaignName, CliError> {
    CampaignName::new(value.to_owned())
        .map_err(|error| usage_error(format!("invalid campaign name: {error}")))
}

pub(super) const fn campaign_state_label(state: CampaignState) -> &'static str {
    match state {
        CampaignState::Created => "created",
        CampaignState::Running => "running",
        CampaignState::Paused => "paused",
        CampaignState::Completed => "completed",
        CampaignState::Sealed => "sealed",
    }
}
