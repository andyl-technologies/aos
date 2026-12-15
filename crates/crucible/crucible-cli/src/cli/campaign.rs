//! Thin local client for authenticated lazy-campaign inspection and control.

use super::cli_campaign_import::{
    CampaignImportValidationReport, validate_campaign_import_manifests,
};
use super::*;

#[path = "campaign/acceptance.rs"]
mod acceptance;
#[path = "campaign/archive.rs"]
mod archive;
#[path = "campaign/authoring.rs"]
mod authoring;
#[path = "campaign/choice_value.rs"]
mod choice_value;
#[path = "campaign/configuration.rs"]
mod configuration;
#[path = "campaign/explain.rs"]
mod explain;
#[path = "campaign/finding_bundle.rs"]
pub(crate) mod finding_bundle;
#[path = "campaign/fixture.rs"]
mod fixture;
#[path = "campaign/lineage.rs"]
mod lineage;
#[path = "campaign/object.rs"]
mod object;
#[path = "campaign/policy.rs"]
mod policy;
#[path = "campaign/ranking.rs"]
mod ranking;
#[path = "campaign/replay.rs"]
mod replay;
#[path = "campaign/report.rs"]
mod report;
#[path = "campaign/request_attempts.rs"]
mod request_attempts;
#[path = "campaign/savepoint.rs"]
mod savepoint;
#[path = "campaign/scenario.rs"]
mod scenario;
#[path = "campaign/schedule.rs"]
mod schedule;
#[path = "campaign/snapshot.rs"]
mod snapshot;
#[path = "campaign/validation.rs"]
mod validation;

use acceptance::CampaignBranchAcceptanceSummaryReport;
use archive::run_campaign_archive;
use choice_value::{
    encode_campaign_choice_value, render_campaign_choice_value, validate_campaign_choice_value,
};
use configuration::{compile_campaign_configuration, render_campaign_configuration_compilation};
use explain::{
    query_campaign_attempt_explanation, query_campaign_explanation,
    query_campaign_finding_explanation, render_campaign_attempt_explanation,
    render_campaign_explanation, render_campaign_finding_explanation,
    validate_campaign_attempt_explain_command, validate_campaign_explain_command,
    validate_campaign_finding_explain_command,
};
use finding_bundle::{
    export_finding_bundle, run_finding_bundle_branch, run_finding_bundle_fork_write,
    run_finding_bundle_midpoint, verify_exported_finding,
};
use fixture::{generate_worked_network_fixture, render_worked_network_fixture};
use lineage::{compile_campaign_lineage, render_campaign_lineage_compilation};
use object::{query_campaign_object, render_campaign_object, validate_campaign_object_basis};
use policy::{compile_campaign_policy, render_campaign_policy_compilation};
use ranking::{
    query_campaign_rankings, render_campaign_rankings, validate_campaign_rankings_command,
};
use replay::{query_campaign_replay, render_campaign_replay, validate_campaign_replay_command};
use report::{
    query_campaign_report_with_limits, render_campaign_report,
    validate_campaign_report_command_with_limits,
};
use request_attempts::{
    query_campaign_request_attempts_with_limits, render_campaign_request_attempts,
    validate_campaign_request_attempts_with_limits,
};
use savepoint::{
    prepare_campaign_savepoint_command, query_campaign_savepoint, render_campaign_savepoint,
};
use scenario::{compile_campaign_scenario, render_campaign_scenario_compilation};
use schedule::{compile_campaign_schedule, render_campaign_schedule_compilation};
use snapshot::{
    query_campaign_snapshot, render_campaign_snapshot, validate_campaign_snapshot_command,
};
use validation::{
    query_campaign_validation, render_campaign_validation, validate_campaign_policy_file,
};

use std::collections::BTreeSet;
use std::fs::File;
use std::io::Read;
use std::os::unix::net::UnixStream;

use crucible_campaign::{
    ActiveAttemptPolicy, AlternativeId, ApplyCampaignCommandRequest, BranchBudget, BranchPointId,
    BranchRequest, BranchRequestCause, BranchRequestId, BudgetGrant, CampaignChoiceObject,
    CampaignChoiceObjectKind, CampaignClient, CampaignClientError, CampaignCommandId,
    CampaignControlAction, CampaignHash, CampaignLineage, CampaignName, CampaignPolicy,
    CampaignPolicyId, CampaignPrincipal, CampaignService, CampaignServiceFailure,
    CampaignServiceFailureSource, CampaignSnapshotId, CampaignState, CandidateGeneratorAlgorithm,
    CandidateGeneratorSpec, CandidateGeneratorSpecId, CandidateSource, ChoiceDomain,
    ChoiceDomainId, ChoiceOpportunityId, ChoiceValue, ConfigurationArtifactId, ConfigurationId,
    ContinuationState, ControlRequest, CreateCampaignRequest, DeriveCampaignRequest, FindingKind,
    GetCampaignChoiceObjectRequest, GetCampaignRequest, GetCampaignStatusRequest, IntegerValue,
    ListCampaignsRequest, MAX_CAMPAIGN_CHOICE_QUERY_PAGE_ITEMS,
    MAX_CAMPAIGN_FINDING_QUERY_PAGE_ITEMS, MAX_CAMPAIGN_FRONTIER_QUERY_PAGE_ITEMS,
    MAX_CAMPAIGN_LIST_PAGE_ITEMS, MAX_CAMPAIGN_QUERY_PAGE_ITEMS,
    MAX_CAMPAIGN_SERVICE_MESSAGE_BYTES, PinCampaignRequest, PinChange, PinRequest, PinRetention,
    QueryCampaignChoicesRequest, QueryCampaignFindingsRequest, QueryCampaignFrontierRequest,
    QueryCampaignGraphRequest, STATIC_ALL_GENERATOR_IMPLEMENTATION_VERSION, SelectableDeclaration,
    SelectableId, StopCondition, SubmitCampaignBranchRequest, WatchCampaignRequest,
};
use crucible_daemon::{
    AttachCampaignRuntimeRequest, CampaignRuntimeAttachmentDisposition, LoopbackCampaignService,
};
use serde::Serialize;

const CAMPAIGN_HEAD_REPORT_SCHEMA: &str = "crucible.cli.campaign-head.v2";
const CAMPAIGN_LIST_REPORT_SCHEMA: &str = "crucible.cli.campaign-list.v1";
const CAMPAIGN_MUTATION_REPORT_SCHEMA: &str = "crucible.cli.campaign-mutation.v1";
const CAMPAIGN_PAGE_REPORT_SCHEMA: &str = "crucible.cli.campaign-page.v2";
const CAMPAIGN_ACCEPTANCE_REPORT_SCHEMA: &str = "crucible.cli.campaign-acceptance.v3";
const CAMPAIGN_RUNTIME_ATTACHMENT_REPORT_SCHEMA: &str =
    "crucible.cli.campaign-runtime-attachment.v1";
const MAX_CAMPAIGN_SELECTOR_SCAN_ITEMS: u32 = 4_096;
const MAX_CAMPAIGN_SELECTOR_PREDICATES: usize = 16;
const MAX_CAMPAIGN_GROUP_VALUE_BYTES: usize = 128 * 1024;
pub(crate) const MAX_CAMPAIGN_PAGE_FOLLOW_PAGES: u32 = 256;
pub(crate) const MAX_CAMPAIGN_PAGE_AGGREGATE_ENTRIES: usize = 65_536;
const MAX_CAMPAIGN_PAGE_AGGREGATE_RESPONSE_BYTES: u64 = 128 * 1024 * 1024;

#[derive(Serialize)]
struct CampaignHeadReport {
    schema: &'static str,
    operation: &'static str,
    campaign: String,
    snapshot: String,
    lineage: String,
    policy: String,
    state: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    advanced: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    semantic: Option<CampaignSemanticStatusReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    operational: Option<CampaignOperationalStatusReport>,
}

#[derive(Serialize)]
struct CampaignSemanticStatusReport {
    latent_or_open_continuations: u64,
    ready_continuations: u64,
    waiting_for_feedback_continuations: u64,
    open_continuations: u64,
    exhausted_continuations: u64,
    closed_continuations: u64,
    admitted_attempts: u64,
    stored_graph_nodes: u64,
    continuation_records_scanned: u64,
    continuation_bytes_scanned: u64,
}

#[derive(Serialize)]
#[serde(tag = "availability", rename_all = "kebab-case")]
enum CampaignOperationalStatusReport {
    Unavailable,
    Observed {
        daemon_epoch: String,
        inventory_generation: String,
        preparing_worlds: u64,
        running_worlds: u64,
        checkpointing_worlds: u64,
        publishing_worlds: u64,
        canceling_worlds: u64,
        paused_worlds: u64,
        retained_checkpoint_roots: u64,
        materialized_checkpoints: u64,
    },
}

#[derive(Serialize)]
struct CampaignListReport {
    schema: &'static str,
    operation: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    start_after: Option<String>,
    page_limit: u32,
    page_budget: u32,
    pages_scanned: u32,
    response_bytes: u64,
    complete: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    next_after: Option<String>,
    entries: Vec<CampaignListReportEntry>,
}

#[derive(Serialize)]
struct CampaignListReportEntry {
    campaign: String,
    snapshot: String,
    lineage: String,
    policy: String,
    state: &'static str,
}

#[derive(Serialize)]
struct CampaignMutationReport {
    schema: &'static str,
    operation: &'static str,
    campaign: String,
    command: String,
    prior_snapshot: String,
    new_snapshot: String,
    replayed: bool,
}

#[derive(Serialize)]
struct CampaignRuntimeAttachmentReport {
    schema: &'static str,
    operation: &'static str,
    campaign: String,
    request_digest: String,
    disposition: &'static str,
    attached_runtime_count: u32,
}

#[derive(Serialize)]
struct CampaignPageReport {
    schema: &'static str,
    operation: &'static str,
    campaign: String,
    snapshot: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    start_after: Option<String>,
    page_limit: u32,
    page_budget: u32,
    pages_scanned: u32,
    response_bytes: u64,
    complete: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    next_after: Option<String>,
    entries: Vec<CampaignPageEntry>,
}

struct CampaignPageBatch<C> {
    entries: Vec<CampaignPageEntry>,
    next_after: Option<C>,
    response_bytes: usize,
}

struct CampaignPageAggregation {
    start_after: Option<String>,
    pages_scanned: u32,
    response_bytes: u64,
    complete: bool,
    next_after: Option<String>,
    entries: Vec<CampaignPageEntry>,
}

#[derive(Serialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
enum CampaignPageEntry {
    Graph {
        key: String,
        object: String,
    },
    Choice {
        opportunity: String,
    },
    Frontier {
        request: String,
        branch_point: String,
        state: &'static str,
        #[serde(skip_serializing_if = "Option::is_none")]
        completed_visits: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        required_visits: Option<u64>,
    },
    Finding {
        finding: String,
        cluster: String,
        finding_kind: &'static str,
        fingerprint: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        property: Option<String>,
        failure_class: String,
        observation: String,
        occurrences: u32,
        reproduction: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        minimized: Option<String>,
    },
}

enum PreparedCampaignCommand {
    Create(CreateCampaignRequest),
    CreateAndStart(CreateCampaignRequest, CampaignCommandId),
    Derive(DeriveCampaignRequest),
    Branch(SubmitCampaignBranchRequest),
    Attach(AttachCampaignRuntimeRequest),
    Savepoint(crucible_campaign::CampaignSavepointRequest),
}

#[derive(Serialize)]
struct CampaignCreateStartReport {
    command: String,
    prior_snapshot: String,
    new_snapshot: String,
    replayed: bool,
}

#[derive(Serialize)]
#[serde(tag = "operation", rename_all = "kebab-case")]
enum CampaignAcceptanceReport {
    Create {
        schema: &'static str,
        campaign: String,
        snapshot: String,
        lineage: String,
        active_policy: String,
        replayed: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        start: Option<CampaignCreateStartReport>,
    },
    Derive {
        schema: &'static str,
        source_campaign: String,
        source_snapshot: String,
        campaign: String,
        new_snapshot: String,
        active_policy: String,
        replayed: bool,
    },
    Branch {
        schema: &'static str,
        campaign: String,
        request: String,
        prior_snapshot: String,
        new_snapshot: String,
        #[serde(flatten)]
        summary: CampaignBranchAcceptanceSummaryReport,
        replayed: bool,
    },
}

#[derive(Clone, Copy)]
struct CampaignMutationBasisRef<'a> {
    name: &'a str,
    expected: &'a str,
    command: &'a str,
}

struct ParsedCampaignBranchBasis {
    campaign: CampaignName,
    expected: CampaignSnapshotId,
    command: Option<CampaignCommandId>,
    branch_point: BranchPointId,
    parent: ConfigurationArtifactId,
    opportunity: ChoiceOpportunityId,
    domain: ChoiceDomainId,
    stop: StopCondition,
}

struct ParsedCampaignBranchCommonBasis {
    campaign: CampaignName,
    expected: CampaignSnapshotId,
    command: Option<CampaignCommandId>,
    branch_point: BranchPointId,
    parent: ConfigurationArtifactId,
    stop: StopCondition,
}

enum CampaignChoiceSelector {
    Name(String),
    Declaration(SelectableId),
    Tag(String),
}

fn try_run_offline_campaign_command(
    cli: &Cli,
    command: &CampaignCommand,
) -> Result<bool, CliError> {
    let format = cli.output_format();
    match command {
        CampaignCommand::Fixture(fixture) => {
            let rendered = match &fixture.fixture {
                CampaignFixtureCommand::WorkedNetwork(worked) => {
                    let qemu_build = match (&worked.qemu, &worked.plugin) {
                        (Some(qemu), Some(plugin)) => Some(
                            crucible_daemon::packaged_qemu_identity::authenticated_qemu_build_id(
                                qemu, plugin,
                            )
                            .map_err(|error| {
                                usage_error(format!(
                                    "invalid worked-network QEMU artifacts: {error}"
                                ))
                            })?,
                        ),
                        (None, None) => None,
                        _ => {
                            return Err(usage_error(
                                "worked-network QEMU and plugin must be supplied together",
                            ));
                        }
                    };
                    let report = generate_worked_network_fixture(
                        &worked.output,
                        worked.kernel.as_deref(),
                        worked.root_image.as_deref(),
                        qemu_build.as_deref(),
                    )?;
                    render_worked_network_fixture(&report, format)
                }
            };
            print_rendered(rendered)?;
        }
        CampaignCommand::ValidateImport(validate) => {
            let report = validate_campaign_import_manifests(&validate.manifests)?;
            print_rendered(render_campaign_import_validation(&report, format))?;
        }
        CampaignCommand::Validate(validate) if validate.policy.is_some() => {
            if let Some(policy) = validate.policy.as_deref() {
                let report = validate_campaign_policy_file(policy)?;
                print_rendered(render_campaign_validation(&report, format))?;
            }
        }
        CampaignCommand::Scenario(scenario) => {
            let CampaignScenarioCommand::Compile(compile) = &scenario.command;
            let report = compile_campaign_scenario(&compile.input, &compile.output)?;
            print_rendered(render_campaign_scenario_compilation(&report, format))?;
        }
        CampaignCommand::Configuration(configuration) => {
            let CampaignConfigurationCommand::Compile(compile) = &configuration.command;
            let report = compile_campaign_configuration(
                &compile.scenario,
                &compile.schedule,
                &compile.output,
            )?;
            print_rendered(render_campaign_configuration_compilation(&report, format))?;
        }
        CampaignCommand::Schedule(schedule) => {
            let CampaignScheduleCommand::Compile(compile) = &schedule.command;
            let report = compile_campaign_schedule(&compile.input, &compile.output)?;
            print_rendered(render_campaign_schedule_compilation(&report, format))?;
        }
        CampaignCommand::Policy(policy) => {
            let CampaignPolicyCommand::Compile(compile) = &policy.command;
            let report = compile_campaign_policy(
                &compile.input,
                compile.scenario.as_deref(),
                &compile.output,
            )?;
            print_rendered(render_campaign_policy_compilation(&report, format))?;
        }
        CampaignCommand::Lineage(lineage) => {
            let CampaignLineageCommand::Compile(compile) = &lineage.command;
            let report = compile_campaign_lineage(&compile.input, &compile.output)?;
            print_rendered(render_campaign_lineage_compilation(&report, format))?;
        }
        CampaignCommand::Archive(archive) => {
            print_rendered(run_campaign_archive(archive, format))?;
        }
        CampaignCommand::FindingBundle(bundle) => match &bundle.command {
            CampaignFindingBundleCommand::Export(export) => {
                print_rendered(export_finding_bundle(export, format))?;
            }
            CampaignFindingBundleCommand::Verify(verify) => {
                print_rendered(verify_exported_finding(cli, verify, format))?;
            }
            CampaignFindingBundleCommand::Midpoint(midpoint) => {
                run_finding_bundle_midpoint(cli, midpoint)?;
            }
            CampaignFindingBundleCommand::ForkWrite(fork) => {
                run_finding_bundle_fork_write(cli, fork)?;
            }
            CampaignFindingBundleCommand::Branch(branch) => {
                print_rendered(run_finding_bundle_branch(cli, branch, format))?;
            }
        },
        _ => return Ok(false),
    }
    Ok(true)
}

fn run_campaign_debug_command(
    cli: &Cli,
    service: &LoopbackCampaignService,
    principal: CampaignPrincipal,
    debug: &CampaignDebugArgs,
) -> Result<(), CliError> {
    debug.formal_oracle.validate_static()?;
    debug
        .formal_oracle
        .reject_for_remote_daemon("campaign debug")?;
    let campaign = CampaignName::new(&debug.name)
        .map_err(|error| usage_error(format!("invalid campaign name: {error}")))?;
    let snapshot = CampaignSnapshotId::parse(&debug.snapshot)
        .map_err(|error| usage_error(format!("invalid campaign snapshot: {error}")))?;
    let finding = crucible_campaign::FindingId::parse(&debug.finding)
        .map_err(|error| usage_error(format!("invalid finding identity: {error}")))?;
    let request = crucible_daemon::OpenCampaignDebugSessionRequest::new(
        principal, campaign, snapshot, finding,
    )
    .map_err(|error| usage_error(format!("campaign debug request is invalid: {error}")))?;
    let response = service
        .open_campaign_debug_session(&request)
        .map_err(|error| {
            backend_error(format!("campaign debug session allocation failed: {error}"))
        })?;
    response
        .validate_for(&request)
        .map_err(|error| backend_error(format!("campaign debug response failed: {error}")))?;
    let session = response.session();
    let session_ref = format!(
        "{}:{}:{}",
        session.id.value,
        session.epoch,
        session.seed.to_hex()
    );
    if debug.writable && !cli.quiet {
        println!(
            "campaign-debug-source\tcheckpoint={}\tconfiguration={}\trole={:?}\tread_only=true\tsession={session_ref}",
            response.checkpoint().to_text(),
            response.configuration().to_hex(),
            response.role(),
        );
    }
    if debug.writable {
        let fork_args = DebugArgs {
            target: None,
            session: Some(session_ref.clone()),
            at: None,
            at_event: None,
            at_failure: false,
            at_checkpoint: None,
            node: Some(debug.node.clone()),
            gdb_listen: None,
            read_only: false,
            allow_mutate: true,
            checkpoint_stride: None,
            record_transcript: None,
            guest_idle_timeout: None,
            max_transcript_bytes: None,
            startup_timeout: None,
            formal_oracle: debug.formal_oracle.clone(),
            guest_assets: GuestAssetArgs::default(),
            verb: Some(DebugVerbArgs::ForkDebug),
        };
        let fork_plan = plan_debug_invocation(cli, &fork_args)?;
        run_remote_debug_relay(cli, &fork_plan)?;
    }
    if !cli.quiet {
        let provenance = if debug.writable {
            "\tprovenance=campaign-finding"
        } else {
            ""
        };
        println!(
            "campaign-debug\tcheckpoint={}\tconfiguration={}\trole={:?}\tread_only={}{provenance}\tsession={session_ref}",
            response.checkpoint().to_text(),
            response.configuration().to_hex(),
            response.role(),
            !debug.writable,
        );
    }
    let relay_args = DebugArgs {
        target: None,
        session: Some(session_ref),
        at: None,
        at_event: None,
        at_failure: false,
        at_checkpoint: None,
        node: Some(debug.node.clone()),
        gdb_listen: Some(debug.gdb_listen.clone()),
        read_only: !debug.writable,
        allow_mutate: debug.writable,
        checkpoint_stride: None,
        record_transcript: None,
        guest_idle_timeout: None,
        max_transcript_bytes: None,
        startup_timeout: None,
        formal_oracle: debug.formal_oracle.clone(),
        guest_assets: GuestAssetArgs::default(),
        verb: Some(DebugVerbArgs::AttachGdb),
    };
    let plan = plan_debug_invocation(cli, &relay_args)?;
    run_remote_debug_relay(cli, &plan)
}

pub(crate) fn resolve_campaign_loopback_timeouts(
    command: &CampaignCommand,
    limits: CampaignClientLimits,
) -> Result<crucible_daemon::LoopbackCampaignTimeouts, CliError> {
    let default_timeouts = if matches!(command, CampaignCommand::Debug(_)) {
        // Opening a multi-VM exact debug session spawns QEMU and restores full
        // guest RAM and disk checkpoints before responding, which can exceed
        // the 30-second control-plane loopback default.
        crucible_daemon::LoopbackCampaignTimeouts::new(
            std::time::Duration::from_secs(600),
            std::time::Duration::from_secs(30),
        )
        .map_err(|error| backend_error(format!("campaign transport setup failed: {error}")))?
    } else {
        crucible_daemon::LoopbackCampaignTimeouts::default()
    };
    let read = limits.rpc_read_timeout.unwrap_or(default_timeouts.read());
    let write = limits.rpc_write_timeout.unwrap_or(default_timeouts.write());
    crucible_daemon::LoopbackCampaignTimeouts::new(read, write)
        .map_err(|error| usage_error(format!("invalid campaign RPC timeout: {error}")))
}

pub(super) fn run_campaign_invocation(cli: &Cli, args: &CampaignArgs) -> Result<(), CliError> {
    let client_limits = args.client_limits()?;
    if try_run_offline_campaign_command(cli, &args.command)? {
        return Ok(());
    }

    let socket = args
        .socket
        .as_ref()
        .ok_or_else(|| usage_error("connected campaign commands require --socket <path>"))?;
    let principal = args.principal.as_ref().ok_or_else(|| {
        usage_error("connected campaign commands require --principal <principal>")
    })?;
    let principal = CampaignPrincipal::new(principal.clone())
        .map_err(|error| usage_error(format!("invalid campaign principal: {error}")))?;
    let timeouts = resolve_campaign_loopback_timeouts(&args.command, client_limits)?;
    let mut prepared =
        prepare_campaign_command_with_limits(&args.command, &principal, client_limits)?;
    let stream = UnixStream::connect(socket).map_err(|error| {
        CliError::Io(io::Error::new(
            error.kind(),
            format!(
                "could not connect to campaign service at {}: {error}",
                socket.display()
            ),
        ))
    })?;
    let service = LoopbackCampaignService::with_timeouts(stream, timeouts)
        .map_err(|error| backend_error(format!("campaign transport setup failed: {error}")))?;

    let format = cli.output_format();
    match &args.command {
        CampaignCommand::Attach(_) => {
            let Some(PreparedCampaignCommand::Attach(request)) = prepared.take() else {
                return Err(backend_error(
                    "campaign runtime attachment was not prepared before connection",
                ));
            };
            let response = service.attach_campaign_runtime(&request).map_err(|error| {
                backend_error(format!("campaign runtime attachment failed: {error}"))
            })?;
            let report = CampaignRuntimeAttachmentReport {
                schema: CAMPAIGN_RUNTIME_ATTACHMENT_REPORT_SCHEMA,
                operation: "attach-runtime",
                campaign: response.campaign().as_str().to_owned(),
                request_digest: response.request_digest().to_hex(),
                disposition: match response.disposition() {
                    CampaignRuntimeAttachmentDisposition::Attached => "attached",
                    CampaignRuntimeAttachmentDisposition::Replayed => "replayed",
                },
                attached_runtime_count: response.attached_runtime_count(),
            };
            return print_rendered(render_campaign_runtime_attachment(&report, format));
        }
        CampaignCommand::CaptureAttempt(_)
        | CampaignCommand::CaptureStatus(_)
        | CampaignCommand::SelectCapture(_) => {
            let Some(PreparedCampaignCommand::Savepoint(request)) = prepared.take() else {
                return Err(backend_error("campaign savepoint request was not prepared"));
            };
            let client = CampaignClient::new(service);
            let report = query_campaign_savepoint(&client, &request)?;
            return print_rendered(render_campaign_savepoint(&report, format));
        }
        CampaignCommand::Triage(triage) => {
            let client = CampaignClient::new(service);
            let report = run_campaign_triage_invocation(cli, triage, &client, principal)?;
            emit_triage_report(cli, &report);
            return Ok(());
        }
        CampaignCommand::Debug(debug) => {
            return run_campaign_debug_command(cli, &service, principal, debug);
        }
        _ => {}
    }

    let client = CampaignClient::new(service);
    let rendered = match &args.command {
        CampaignCommand::Validate(validate) => render_campaign_validation(
            &query_campaign_validation(&client, principal, validate)?,
            format,
        ),
        CampaignCommand::Create(_) | CampaignCommand::Derive(_) => {
            let prepared = prepared.ok_or_else(|| {
                backend_error("campaign acceptance command was not prepared before connection")
            })?;
            render_campaign_acceptance(&apply_campaign_acceptance(&client, prepared)?, format)
        }
        CampaignCommand::List(list) => render_campaign_list(
            &query_campaign_list_with_limits(&client, principal, list, client_limits)?,
            format,
        ),
        CampaignCommand::Branch(branch) => {
            let report = if !branch.selector.is_empty() {
                apply_campaign_selector_branch(&client, principal.clone(), branch)?
            } else if branch.all {
                apply_campaign_all_branch(&client, principal.clone(), branch)?
            } else {
                apply_campaign_direct_branch(&client, principal.clone(), branch)?
            };
            render_campaign_acceptance(&report, format)
        }
        CampaignCommand::Status(_) | CampaignCommand::Watch(_) => render_campaign_head(
            &query_campaign_head(&client, principal, &args.command)?,
            format,
        ),
        CampaignCommand::Report(_) => render_campaign_report(
            &query_campaign_report_with_limits(&client, principal, &args.command, client_limits)?,
            format,
        ),
        CampaignCommand::Snapshot(_) | CampaignCommand::Compare(_) => render_campaign_snapshot(
            &query_campaign_snapshot(&client, principal, &args.command)?,
            format,
        ),
        CampaignCommand::Explain(_) => render_campaign_explanation(
            &query_campaign_explanation(&client, principal, &args.command)?,
            format,
        ),
        CampaignCommand::ExplainFinding(_) => render_campaign_finding_explanation(
            &query_campaign_finding_explanation(&client, principal, &args.command)?,
            format,
        ),
        CampaignCommand::ExplainAttempt(_) => render_campaign_attempt_explanation(
            &query_campaign_attempt_explanation(&client, principal, &args.command)?,
            format,
        ),
        CampaignCommand::Rankings(_) => render_campaign_rankings(
            &query_campaign_rankings(&client, principal, &args.command)?,
            format,
        ),
        CampaignCommand::RequestAttempts(request) => render_campaign_request_attempts(
            &query_campaign_request_attempts_with_limits(
                &client,
                principal,
                request,
                client_limits,
            )?,
            format,
        ),
        CampaignCommand::Graph(_)
        | CampaignCommand::Choices(_)
        | CampaignCommand::Frontier(_)
        | CampaignCommand::Findings(_) => render_campaign_page(
            &query_campaign_page_with_limits(&client, principal, &args.command, client_limits)?,
            format,
        ),
        CampaignCommand::GraphObject(_)
        | CampaignCommand::ChoiceObject(_)
        | CampaignCommand::FrontierObject(_) => render_campaign_object(
            &query_campaign_object(&client, principal, &args.command)?,
            format,
        ),
        CampaignCommand::ChoiceValue(value) => render_campaign_choice_value(
            &encode_campaign_choice_value(&client, principal, value)?,
            format,
        ),
        CampaignCommand::Replay(_) => render_campaign_replay(
            &query_campaign_replay(cli, &client, principal, &args.command)?,
            format,
        ),
        CampaignCommand::Pin(_) | CampaignCommand::Unpin(_) => render_campaign_mutation(
            &apply_campaign_pin(&client, principal, &args.command)?,
            format,
        ),
        CampaignCommand::ValidateImport(_)
        | CampaignCommand::Fixture(_)
        | CampaignCommand::Scenario(_)
        | CampaignCommand::Configuration(_)
        | CampaignCommand::Schedule(_)
        | CampaignCommand::Policy(_)
        | CampaignCommand::Lineage(_)
        | CampaignCommand::Archive(_)
        | CampaignCommand::FindingBundle(_)
        | CampaignCommand::Attach(_)
        | CampaignCommand::CaptureAttempt(_)
        | CampaignCommand::CaptureStatus(_)
        | CampaignCommand::SelectCapture(_)
        | CampaignCommand::Triage(_)
        | CampaignCommand::Debug(_) => {
            return Err(backend_error(
                "non-semantic campaign command reached semantic dispatch",
            ));
        }
        _ => render_campaign_mutation(
            &apply_campaign_mutation(&client, principal, &args.command)?,
            format,
        ),
    };

    print_rendered(rendered)
}

#[path = "campaign/branch.rs"]
mod branch;
use branch::*;
#[path = "campaign/mutations.rs"]
mod mutations;
use mutations::*;
#[path = "campaign/queries.rs"]
mod queries;
use queries::*;

#[path = "campaign/render.rs"]
mod render;

use render::*;

#[cfg(test)]
#[path = "campaign/tests.rs"]
mod tests;
