//! Authenticated replay of campaign-retained finding reproductions.

use super::*;

use serde::Serialize;

const CAMPAIGN_REPLAY_REPORT_SCHEMA: &str = "crucible.cli.campaign-replay.v2";

/// Selected execution mode for `crucible campaign replay`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum CampaignReplayDispatchPlan {
    /// Execute real production QEMU replay (default).
    LiveQemu {
        /// Whether bounded host scheduler preemption is required.
        bounded_scheduler_preemption: bool,
    },
    /// Verify only the authenticated model reproduction hash without launching QEMU.
    HashOnly,
}

impl CampaignReplayDispatchPlan {
    pub(super) const fn from_args(args: &CampaignReplayArgs) -> Self {
        if args.hash_only {
            Self::HashOnly
        } else {
            Self::LiveQemu {
                bounded_scheduler_preemption: args.bounded_scheduler_preemption,
            }
        }
    }

    pub(super) const fn label(self) -> &'static str {
        match self {
            Self::LiveQemu { .. } => "live-qemu",
            Self::HashOnly => "hash-only",
        }
    }
}

#[derive(Serialize)]
pub(super) struct CampaignReplayReport {
    schema: &'static str,
    operation: &'static str,
    campaign: String,
    snapshot: String,
    finding: String,
    reproduction: String,
    minimized: bool,
    replay_mode: &'static str,
    artifact: String,
    scenario: String,
    configuration: String,
    replayed_state: String,
    authenticated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    live_qemu: Option<CampaignLiveQemuReplayProof>,
}

pub(super) fn validate_campaign_replay_command(command: &CampaignCommand) -> Result<(), CliError> {
    let CampaignCommand::Replay(args) = command else {
        return Err(backend_error(
            "non-replay campaign command reached replay validation",
        ));
    };
    if args.hash_only && args.bounded_scheduler_preemption {
        return Err(usage_error(
            "--hash-only cannot be combined with --bounded-scheduler-preemption",
        ));
    }
    args.formal_oracle.validate_static()?;
    if args.hash_only && args.formal_oracle.has_attached_oracles() {
        return Err(usage_error(
            "--formal-model, --workload-oracle, and --formal-resolution require live QEMU replay and cannot be combined with --hash-only",
        ));
    }
    campaign_name(&args.name)?;
    crucible_campaign::CampaignSnapshotId::parse(&args.snapshot)
        .map_err(|error| usage_error(format!("invalid campaign replay snapshot: {error}")))?;
    crucible_campaign::FindingId::parse(&args.finding)
        .map_err(|error| usage_error(format!("invalid campaign replay finding: {error}")))?;
    Ok(())
}

pub(super) fn query_campaign_replay<S>(
    cli: &Cli,
    client: &crucible_campaign::CampaignClient<S>,
    principal: crucible_campaign::CampaignPrincipal,
    command: &CampaignCommand,
) -> Result<CampaignReplayReport, CliError>
where
    S: crucible_campaign::CampaignService,
    S::Error: crucible_campaign::CampaignServiceFailureSource,
{
    let CampaignCommand::Replay(args) = command else {
        return Err(backend_error(
            "non-replay campaign command reached replay execution",
        ));
    };
    validate_campaign_replay_command(command)?;
    let campaign = campaign_name(&args.name)?;
    let snapshot = crucible_campaign::CampaignSnapshotId::parse(&args.snapshot)
        .map_err(|error| usage_error(format!("invalid campaign replay snapshot: {error}")))?;
    let finding = crucible_campaign::FindingId::parse(&args.finding)
        .map_err(|error| usage_error(format!("invalid campaign replay finding: {error}")))?;
    let kind = if args.minimized {
        crucible_campaign::CampaignFindingObjectKind::MinimizedReproduction
    } else {
        crucible_campaign::CampaignFindingObjectKind::Reproduction
    };
    let request = crucible_campaign::GetCampaignFindingObjectRequest::new(
        principal.clone(),
        campaign.clone(),
        snapshot,
        finding,
        kind,
    )
    .map_err(|error| usage_error(format!("invalid campaign replay query: {error}")))?;
    let response = client
        .get_campaign_finding_object(&request)
        .map_err(|error| backend_error(format!("campaign replay query failed: {error}")))?;
    let reproduction = match (args.minimized, response.object()) {
        (false, crucible_campaign::CampaignFindingObject::Reproduction(value))
        | (true, crucible_campaign::CampaignFindingObject::MinimizedReproduction(value)) => value,
        _ => {
            return Err(backend_error(
                "campaign replay response carried another finding dependency kind",
            ));
        }
    };

    let plan = CampaignReplayDispatchPlan::from_args(args);
    let mut report =
        replay_finding_object(&campaign, snapshot, finding, args.minimized, reproduction)?;
    match plan {
        CampaignReplayDispatchPlan::HashOnly => {
            report.replay_mode = plan.label();
            Ok(report)
        }
        CampaignReplayDispatchPlan::LiveQemu {
            bounded_scheduler_preemption,
        } => {
            let model = crucible_engine::ReproductionArtifact::from_compact_binary(
                reproduction.payload(),
            )
            .map_err(|error| {
                backend_error(format!(
                    "campaign reproduction payload is not a current replay artifact: {error}"
                ))
            })?;
            let observation_request = crucible_campaign::GetCampaignFindingObjectRequest::new(
                principal,
                campaign.clone(),
                snapshot,
                finding,
                crucible_campaign::CampaignFindingObjectKind::Observation,
            )
            .map_err(|error| usage_error(format!("invalid campaign observation query: {error}")))?;
            let observation = client
                .get_campaign_finding_object(&observation_request)
                .ok()
                .and_then(|response| match response.object() {
                    crucible_campaign::CampaignFindingObject::Observation(value) => {
                        Some(value.clone())
                    }
                    _ => None,
                });
            let live_proof = replay_campaign_finding_in_live_qemu(
                cli,
                &model,
                &report.configuration,
                observation.as_ref(),
                None,
                bounded_scheduler_preemption,
                &args.formal_oracle,
            )?;
            report.replay_mode = plan.label();
            report.live_qemu = Some(live_proof);
            Ok(report)
        }
    }
}

/// Replays one authenticated reproduction and constructs its CLI report.
///
/// # Errors
///
/// Returns an error when the stored payload or replayed semantic binding is invalid.
pub(super) fn replay_finding_object(
    campaign: &crucible_campaign::CampaignName,
    snapshot: crucible_campaign::CampaignSnapshotId,
    finding: crucible_campaign::FindingId,
    minimized: bool,
    reproduction: &crucible_campaign::ReproductionArtifact,
) -> Result<CampaignReplayReport, CliError> {
    let replayed = authenticate_and_replay(reproduction)?;
    let reproduction_id = reproduction.id().map_err(|error| {
        backend_error(format!(
            "campaign reproduction identity is invalid after replay: {error}"
        ))
    })?;

    Ok(CampaignReplayReport {
        schema: CAMPAIGN_REPLAY_REPORT_SCHEMA,
        operation: "replay-finding",
        campaign: campaign.as_str().to_owned(),
        snapshot: snapshot.to_string(),
        finding: finding.to_string(),
        reproduction: reproduction_id.to_string(),
        minimized,
        replay_mode: CampaignReplayDispatchPlan::HashOnly.label(),
        artifact: replayed.artifact,
        scenario: replayed.scenario,
        configuration: replayed.configuration,
        replayed_state: replayed.replayed_state,
        authenticated: true,
        live_qemu: None,
    })
}

struct AuthenticatedCampaignReplay {
    artifact: String,
    scenario: String,
    configuration: String,
    replayed_state: String,
}

fn authenticate_and_replay(
    reproduction: &crucible_campaign::ReproductionArtifact,
) -> Result<AuthenticatedCampaignReplay, CliError> {
    if reproduction.payload_schema() != crucible_daemon::CRUCIBLE_REPRODUCTION_PAYLOAD_SCHEMA_V4 {
        return Err(backend_error(
            "campaign reproduction payload uses an unsupported schema",
        ));
    }
    let artifact =
        crucible_engine::ReproductionArtifact::from_compact_binary(reproduction.payload())
            .map_err(|error| {
                backend_error(format!(
                    "campaign reproduction payload is not a current replay artifact: {error}"
                ))
            })?;
    let replay = artifact
        .replay()
        .map_err(|error| backend_error(format!("campaign reproduction replay failed: {error}")))?;
    let scenario = artifact.scenario_form().id().to_hex();
    let configuration = reproduction.configuration().to_hex();
    let reproduced_configuration = crucible_engine::Configuration {
        def: artifact.scenario_def(),
        schedule: artifact.schedule().clone(),
    }
    .id()
    .to_hex();
    if scenario != reproduction.scenario().to_hex()
        || reproduced_configuration != configuration
        || artifact.id().to_hex()
            != crucible_engine::ContentHash::from_bytes(reproduction.payload()).to_hex()
    {
        return Err(backend_error(
            "campaign reproduction payload disagrees with its authenticated semantic binding",
        ));
    }

    Ok(AuthenticatedCampaignReplay {
        artifact: artifact.id().to_hex(),
        scenario,
        configuration,
        replayed_state: replay.state.to_hex(),
    })
}

pub(super) fn render_campaign_replay(
    report: &CampaignReplayReport,
    format: OutputFormat,
) -> Result<String, CliError> {
    render_compact_structured(
        report,
        format,
        "campaign replay encoding failed",
        |human| match human {
            OutputFormat::Table => Ok(format!(
                "campaign={} snapshot={} finding={} reproduction={} minimized={} replay-mode={} artifact={} scenario={} configuration={} replayed-state={} authenticated={}",
                report.campaign,
                report.snapshot,
                report.finding,
                report.reproduction,
                report.minimized,
                report.replay_mode,
                report.artifact,
                report.scenario,
                report.configuration,
                report.replayed_state,
                report.authenticated,
            )),
            _ => Ok(format!(
                "| Field | Value |\n| --- | --- |\n| campaign | `{}` |\n| snapshot | `{}` |\n| finding | `{}` |\n| reproduction | `{}` |\n| minimized | {} |\n| replay mode | `{}` |\n| artifact | `{}` |\n| scenario | `{}` |\n| configuration | `{}` |\n| replayed state | `{}` |\n| authenticated | {} |",
                report.campaign,
                report.snapshot,
                report.finding,
                report.reproduction,
                report.minimized,
                report.replay_mode,
                report.artifact,
                report.scenario,
                report.configuration,
                report.replayed_state,
                report.authenticated,
            )),
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn campaign_replay_authenticates_the_wrapper_semantic_binding()
    -> Result<(), Box<dyn std::error::Error>> {
        let scenario_fixture = crucible_engine::happy_path_scenario()?;
        let scenario = crucible_engine::ScenarioDefForm::from_components(
            scenario_fixture.scenario.world(),
            &crucible_engine::Plan::empty(),
            &crucible_engine::Properties::empty(),
            scenario_fixture.scenario.seed(),
        )?;
        let artifact = crucible_engine::ReproductionArtifact::capture(
            &scenario,
            &crucible_engine::Schedule::empty(),
        )?;
        let replay = artifact.replay()?;
        let scenario_id = crucible_campaign::ScenarioDefId::parse(&scenario.id().to_hex())?;
        let configuration = crucible_engine::Configuration {
            def: artifact.scenario_def(),
            schedule: artifact.schedule().clone(),
        };
        let configuration_id =
            crucible_campaign::ConfigurationId::parse(&configuration.id().to_hex())?;
        let reproduction = crucible_campaign::ReproductionArtifact::new(
            crucible_campaign::ReproductionArtifactBasis::new(
                scenario_id,
                crucible_campaign::ScenarioArtifactId::parse(&format!(
                    "crucible.campaign.scenario-artifact@{}",
                    crucible_daemon::campaign_store_composition::ContentId::for_bytes(
                        crucible_daemon::campaign_store_composition::ObjectKind::Scenario,
                        1,
                        b"campaign replay scenario artifact",
                    )
                ))?,
                configuration_id,
                crucible_campaign::ConfigurationArtifactId::parse(&format!(
                    "crucible.campaign.configuration-artifact@{}",
                    crucible_daemon::campaign_store_composition::ContentId::for_bytes(
                        crucible_daemon::campaign_store_composition::ObjectKind::Configuration,
                        1,
                        b"campaign replay configuration artifact",
                    )
                ))?,
                crucible_campaign::CampaignHash::derive(
                    "crucible.cli.campaign-replay-test.finding",
                    b"campaign replay finding",
                ),
            ),
            crucible_daemon::CRUCIBLE_REPRODUCTION_PAYLOAD_SCHEMA_V4,
            artifact.to_compact_binary(),
        )?;

        let authenticated = authenticate_and_replay(&reproduction)?;
        assert_eq!(authenticated.artifact, artifact.id().to_hex());
        assert_eq!(authenticated.configuration, configuration.id().to_hex());
        assert_eq!(authenticated.replayed_state, replay.state.to_hex());

        let mismatched = crucible_campaign::ReproductionArtifact::new(
            crucible_campaign::ReproductionArtifactBasis::new(
                scenario_id,
                reproduction.scenario_artifact(),
                crucible_campaign::ConfigurationId::from_hash(
                    crucible_campaign::CampaignHash::derive(
                        "crucible.cli.campaign-replay-test.configuration",
                        b"another configuration",
                    ),
                ),
                reproduction.configuration_artifact(),
                reproduction.finding_fingerprint(),
            ),
            crucible_daemon::CRUCIBLE_REPRODUCTION_PAYLOAD_SCHEMA_V4,
            artifact.to_compact_binary(),
        )?;
        let error = authenticate_and_replay(&mismatched)
            .err()
            .ok_or("mismatched campaign replay unexpectedly authenticated")?;
        assert!(error.to_string().contains("semantic binding"));

        let mismatched_scenario = crucible_campaign::ReproductionArtifact::new(
            crucible_campaign::ReproductionArtifactBasis::new(
                crucible_campaign::ScenarioDefId::from_hash(
                    crucible_campaign::CampaignHash::derive(
                        "crucible.cli.campaign-replay-test.scenario",
                        b"another scenario",
                    ),
                ),
                reproduction.scenario_artifact(),
                configuration_id,
                reproduction.configuration_artifact(),
                reproduction.finding_fingerprint(),
            ),
            crucible_daemon::CRUCIBLE_REPRODUCTION_PAYLOAD_SCHEMA_V4,
            artifact.to_compact_binary(),
        )?;
        let error = authenticate_and_replay(&mismatched_scenario)
            .err()
            .ok_or("scenario-mismatched campaign replay unexpectedly authenticated")?;
        assert!(error.to_string().contains("semantic binding"));

        let wrong_schema = crucible_campaign::ReproductionArtifact::new(
            crucible_campaign::ReproductionArtifactBasis::new(
                scenario_id,
                reproduction.scenario_artifact(),
                configuration_id,
                reproduction.configuration_artifact(),
                reproduction.finding_fingerprint(),
            ),
            crucible_daemon::CRUCIBLE_REPRODUCTION_PAYLOAD_SCHEMA_V4 + 1,
            artifact.to_compact_binary(),
        )?;
        let error = authenticate_and_replay(&wrong_schema)
            .err()
            .ok_or("wrong-schema campaign replay unexpectedly authenticated")?;
        assert!(error.to_string().contains("unsupported schema"));
        Ok(())
    }

    #[test]
    fn campaign_replay_flags_default_to_live_qemu_and_support_hash_only_and_preemption()
    -> Result<(), Box<dyn std::error::Error>> {
        let snapshot = format!(
            "crucible.campaign.snapshot@{}",
            crucible_daemon::campaign_store_composition::ContentId::for_bytes(
                crucible_daemon::campaign_store_composition::ObjectKind::CampaignSnapshot,
                3,
                b"snapshot-flag-test",
            )
        );
        let finding = format!(
            "crucible.campaign.finding@{}",
            crucible_daemon::campaign_store_composition::ContentId::for_bytes(
                crucible_daemon::campaign_store_composition::ObjectKind::Finding,
                1,
                b"finding-flag-test",
            )
        );

        let default_cli = Cli::try_parse_from([
            "crucible",
            "campaign",
            "--socket",
            "/tmp/campaign.sock",
            "--principal",
            "operator",
            "replay",
            "alpha",
            "--snapshot",
            &snapshot,
            "--finding",
            &finding,
        ])?;
        let Commands::Campaign(campaign_args) = &default_cli.command else {
            panic!("expected campaign command");
        };
        let CampaignCommand::Replay(args) = &campaign_args.command else {
            panic!("expected campaign replay command");
        };
        assert_eq!(
            CampaignReplayDispatchPlan::from_args(args),
            CampaignReplayDispatchPlan::LiveQemu {
                bounded_scheduler_preemption: false,
            }
        );

        let preempt_cli = Cli::try_parse_from([
            "crucible",
            "campaign",
            "--socket",
            "/tmp/campaign.sock",
            "--principal",
            "operator",
            "replay",
            "alpha",
            "--snapshot",
            &snapshot,
            "--finding",
            &finding,
            "--bounded-scheduler-preemption",
        ])?;
        let Commands::Campaign(campaign_args) = &preempt_cli.command else {
            panic!("expected campaign command");
        };
        let CampaignCommand::Replay(args) = &campaign_args.command else {
            panic!("expected campaign replay command");
        };
        assert_eq!(
            CampaignReplayDispatchPlan::from_args(args),
            CampaignReplayDispatchPlan::LiveQemu {
                bounded_scheduler_preemption: true,
            }
        );

        let hash_only_cli = Cli::try_parse_from([
            "crucible",
            "campaign",
            "--socket",
            "/tmp/campaign.sock",
            "--principal",
            "operator",
            "replay",
            "alpha",
            "--snapshot",
            &snapshot,
            "--finding",
            &finding,
            "--hash-only",
        ])?;
        let Commands::Campaign(campaign_args) = &hash_only_cli.command else {
            panic!("expected campaign command");
        };
        let CampaignCommand::Replay(args) = &campaign_args.command else {
            panic!("expected campaign replay command");
        };
        assert_eq!(
            CampaignReplayDispatchPlan::from_args(args),
            CampaignReplayDispatchPlan::HashOnly
        );

        // Combining --hash-only and --bounded-scheduler-preemption is rejected at parse time.
        assert!(
            Cli::try_parse_from([
                "crucible",
                "campaign",
                "--socket",
                "/tmp/campaign.sock",
                "--principal",
                "operator",
                "replay",
                "alpha",
                "--snapshot",
                &snapshot,
                "--finding",
                &finding,
                "--hash-only",
                "--bounded-scheduler-preemption",
            ])
            .is_err()
        );
        Ok(())
    }
}
