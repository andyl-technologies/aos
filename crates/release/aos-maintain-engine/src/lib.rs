//! Local foreground package-maintenance controller and process-boundary renderer.

mod advisory;
mod assess;
pub mod confinement;
mod discovery;
mod dispatch;
mod git;
mod hash_refresh;
mod http;
mod inventory;
mod lifecycle;
mod materialize;
mod migrate;
mod mutation;
pub mod options;
mod plan_cmd;
mod pr_workflow;
mod readiness;
mod remote;
mod render;
mod repair;
mod signature;
mod state;
mod tui;
mod validation;
mod worktree;

pub use confinement::LinuxConfinementProvider;
pub use dispatch::run;
pub use render::render;

/// Dispatches one recognized package maintenance command using the default
/// fail-closed Linux confinement backend.
///
/// # Errors
///
/// Returns an error only when constructing an internally inconsistent
/// presentation result.
pub async fn run_default(
    cli: &options::Cli,
    args: &options::MaintainArgs,
    printer: &aos_cli_ui::output::Printer,
) -> Result<CommandCompletion> {
    run(cli, args, &LinuxConfinementProvider, printer).await
}

use std::collections::BTreeMap;
use std::io::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{Context as _, Result};
use aos_package_maintenance::identity::{OperationId, RunId};
use aos_package_maintenance::presentation::{
    CommandCompletion, CommandData, CommandDisposition, Diagnostic, DiagnosticSeverity,
    EffectClass, MaintainCommandResult, NextAction, PrimaryValue,
};
use aos_package_maintenance::workflow::{ProgressEvent, TaskStatus};
use aos_package_maintenance::{MAINTENANCE_CLI_V2, MAINTENANCE_PROGRESS_EVENT_V1};
use serde::Serialize;
use tokio::time::Instant;

use crate::options::MaintainArgs;

pub(crate) const MAX_SCAN_DIAGNOSTICS: usize = 128;

pub(crate) static LAST_STREAM_SEQUENCE: AtomicU64 = AtomicU64::new(0);

/// Emits typed per-phase [`ProgressEvent`] lines when `--jsonl` is active.
pub(crate) struct JsonlStream {
    enabled: bool,
    started: Instant,
    sequence: AtomicU64,
}

impl JsonlStream {
    pub(crate) fn new(enabled: bool) -> Self {
        LAST_STREAM_SEQUENCE.store(0, Ordering::SeqCst);
        Self {
            enabled,
            started: Instant::now(),
            sequence: AtomicU64::new(0),
        }
    }

    pub(crate) fn emit(
        &self,
        operation: &str,
        run_id: Option<&RunId>,
        status: TaskStatus,
        message: &str,
        completed: Option<u64>,
        total: Option<u64>,
    ) -> Result<()> {
        if !self.enabled {
            return Ok(());
        }
        let seq = self.sequence.fetch_add(1, Ordering::SeqCst) + 1;
        LAST_STREAM_SEQUENCE.store(seq, Ordering::SeqCst);
        let elapsed_ms = u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX);
        let event = ProgressEvent {
            schema: MAINTENANCE_PROGRESS_EVENT_V1.to_string(),
            stream_sequence: seq,
            operation: OperationId::parse(operation)?,
            run_id: run_id.cloned(),
            status,
            message: message.to_string(),
            completed,
            total,
            elapsed_ms,
        };
        event.validate()?;
        write_json(&ProgressStreamEnvelope {
            schema_version: "aos.maintain.stream/v1",
            stream_sequence: seq,
            event_type: "progress",
            event: &event,
        })
    }
}

/// Constructs the typed completion emitted after an interactive interruption.
///
/// # Errors
///
/// Returns an error only when constructing an internally inconsistent command
/// presentation contract.
pub fn interrupted(command: &str) -> Result<CommandCompletion> {
    completion(
        command,
        CommandDisposition::Interrupted,
        CommandData::default(),
        vec![diagnostic(
            "maintain.interrupted",
            DiagnosticSeverity::Warning,
            "Interrupted at a durable boundary; inspect status and resume the retained run",
        )],
        Vec::new(),
        vec![NextAction {
            label: "Inspect resumable maintenance state".to_string(),
            argv: vec![
                "aos".to_string(),
                "maintain".to_string(),
                "status".to_string(),
            ],
            reason: "completed effects and open intents remain in the durable journal".to_string(),
            prerequisites: Vec::new(),
            effect_class: EffectClass::ReadOnly,
            bound_context: None,
        }],
    )
}


fn current_store(
    args: &MaintainArgs,
) -> Result<(state::StateStore, inventory::RepositoryCoordinates)> {
    let directory = std::env::current_dir().context("resolving current directory")?;
    let coordinates = inventory::repository_coordinates(&directory)?;
    let store = state::StateStore::open(args.state_dir.as_deref(), &coordinates)?;
    Ok((store, coordinates))
}

fn require_frozen_controller(
    plan: &aos_package_maintenance::plan::PackageUpdatePlanV1,
) -> Result<()> {
    let current = inventory::controller_identity()?;
    if !current.is_compatible_with(&plan.controller) {
        anyhow::bail!(
            "the running AOS controller contract ({}) is incompatible with the immutable plan's controller ({})",
            current.version,
            plan.controller.version
        );
    }
    Ok(())
}

fn resolve_run(
    store: &state::StateStore,
    query: &str,
) -> Result<aos_package_maintenance::run::PackageUpdateRunV1> {
    if let Some(run) = store.read_run(query)? {
        return Ok(run);
    }
    let matches = store
        .list_runs()?
        .into_iter()
        .filter(|run| run.run_id.as_str().starts_with(query))
        .collect::<Vec<_>>();
    match matches.as_slice() {
        [run] => Ok(run.clone()),
        [] => anyhow::bail!("no local maintenance run matches {query}"),
        _ => anyhow::bail!("maintenance run prefix {query} is ambiguous"),
    }
}

fn run_view_completion(
    command: &str,
    store: &state::StateStore,
    run: aos_package_maintenance::run::PackageUpdateRunV1,
    stopped: Option<(CommandDisposition, &str)>,
) -> Result<CommandCompletion> {
    let events = store.read_journal(run.run_id.as_str())?;
    let state = aos_package_maintenance::workflow::verify_journal(&events)?;
    if state != run.state {
        anyhow::bail!("run projection disagrees with its verified journal");
    }
    let plan = store
        .read_plan(run.plan_id.as_str())?
        .ok_or_else(|| anyhow::anyhow!("run plan is unavailable"))?;
    let mut values = BTreeMap::from([
        ("branch".to_string(), run.branch.clone()),
        ("worktree".to_string(), run.worktree.clone()),
        ("journalEvents".to_string(), events.len().to_string()),
    ]);
    if let Some(gates) = store.read_gate_results(run.run_id.as_str(), "quick")? {
        values.insert("gatesTotal".to_string(), gates.results.len().to_string());
        values.insert(
            "gatesPassed".to_string(),
            gates
                .results
                .iter()
                .filter(|result| {
                    result.outcome == aos_package_maintenance::workflow::GateOutcome::Success
                })
                .count()
                .to_string(),
        );
        values.insert(
            "patchDigest".to_string(),
            gates.candidate_digest.to_string(),
        );
    }
    let publication = store.read_publication(run.run_id.as_str())?;
    let remote_observation = store.read_remote_observation(run.run_id.as_str())?;
    let (disposition, diagnostics) = stopped.map_or(
        (CommandDisposition::Success, Vec::new()),
        |(disposition, summary)| {
            (
                disposition,
                vec![diagnostic(
                    "maintain.run-stopped",
                    DiagnosticSeverity::Error,
                    summary,
                )],
            )
        },
    );
    CommandCompletion::new(MaintainCommandResult {
        schema_version: MAINTENANCE_CLI_V2.to_string(),
        command: command.to_string(),
        disposition,
        exit_code: disposition.exit_code(),
        run_id: Some(run.run_id.clone()),
        data: CommandData {
            values,
            plan: Some(plan),
            run: Some(run.clone()),
            publication,
            remote_observation,
            ..CommandData::default()
        },
        primary_values: vec![PrimaryValue {
            name: "runId".to_string(),
            value: run.run_id.to_string(),
        }],
        diagnostics,
        next_actions: next_actions_for_run(&run),
    })
}

pub(crate) fn next_actions_for_run(run: &aos_package_maintenance::run::PackageUpdateRunV1) -> Vec<NextAction> {
    use aos_package_maintenance::workflow::RunState;

    let (label, tail, reason, effect_class) = match run.state {
        RunState::WorktreeReady => (
            "Materialize the planned update",
            vec!["resume", run.run_id.as_str(), "--until", "materialized"],
            "download, hash, and apply only the immutable source intents",
            EffectClass::LocalMutation,
        ),
        RunState::PolicyValid => (
            "Run the planned quick gates",
            vec!["test", run.run_id.as_str(), "--quick"],
            "validate the exact retained candidate patch",
            EffectClass::LocalMutation,
        ),
        RunState::QuickGated => (
            "Review and accept the candidate",
            vec!["accept", run.run_id.as_str()],
            "acceptance requires the exact displayed patch digest",
            EffectClass::HumanDecision,
        ),
        RunState::Repairing => (
            "Inspect the retained repair proposal",
            vec!["repair", run.run_id.as_str()],
            "a retained adapter result requires a maintainer decision",
            EffectClass::ReadOnly,
        ),
        RunState::CandidateAccepted => (
            "Review and commit the candidate",
            vec!["commit", run.run_id.as_str()],
            "commit creation requires a second operation-specific confirmation",
            EffectClass::HumanDecision,
        ),
        RunState::Committed => (
            "Run the complete final gate plan",
            vec!["test", run.run_id.as_str(), "--final"],
            "final results bind the exact candidate commit",
            EffectClass::LocalMutation,
        ),
        RunState::FinalGated => (
            "Verify the candidate and prepare the pull request offline",
            vec!["prepare-pr", run.run_id.as_str()],
            "preparation cross-checks the patch, commit, and gates, then marks the run ready",
            EffectClass::LocalMutation,
        ),
        RunState::ReadyForPr => (
            "Publish the verified branch and pull request",
            vec![
                "publish-pr",
                run.run_id.as_str(),
                "--expected-remote-head",
                "absent",
            ],
            "preview and confirm pushing the exact final-gated branch and opening its PR",
            EffectClass::RemoteMutation,
        ),
        RunState::PrPublished
        | RunState::AwaitingRemoteAuthorization
        | RunState::MergeEligibleObserved => (
            "Observe pull-request checks, reviews, and merge state",
            vec!["observe-pr", run.run_id.as_str()],
            "refresh exact-head remote checks, contributor authorization, approvals, and merge state",
            EffectClass::ReadOnly,
        ),
        RunState::MergedObserved => (
            "Record release identity handoff",
            vec!["handoff", run.run_id.as_str()],
            "confirm the protected merge identity for independent release consumption",
            EffectClass::HumanDecision,
        ),
        _ => return Vec::new(),
    };
    let mut argv = vec!["aos".to_string(), "maintain".to_string()];
    argv.extend(tail.into_iter().map(str::to_string));
    vec![NextAction {
        label: label.to_string(),
        argv,
        reason: reason.to_string(),
        prerequisites: Vec::new(),
        effect_class,
        bound_context: Some(run.plan_digest.to_string()),
    }]
}

pub(crate) fn missing_object(command: &str, label: &str) -> Result<CommandCompletion> {
    completion(
        command,
        CommandDisposition::InvalidInvocation,
        CommandData::default(),
        vec![diagnostic(
            "maintain.object-not-found",
            DiagnosticSeverity::Error,
            &format!("The requested {label} does not exist in this clone's state"),
        )],
        Vec::new(),
        Vec::new(),
    )
}


pub(crate) fn completion(
    command: &str,
    disposition: CommandDisposition,
    data: CommandData,
    diagnostics: Vec<Diagnostic>,
    primary_values: Vec<PrimaryValue>,
    next_actions: Vec<NextAction>,
) -> Result<CommandCompletion> {
    CommandCompletion::new(MaintainCommandResult {
        schema_version: MAINTENANCE_CLI_V2.to_string(),
        command: command.to_string(),
        disposition,
        exit_code: disposition.exit_code(),
        run_id: None,
        data,
        primary_values,
        diagnostics,
        next_actions,
    })
}

pub(crate) fn diagnostic(code: &str, severity: DiagnosticSeverity, summary: &str) -> Diagnostic {
    Diagnostic {
        code: code.to_string(),
        severity,
        summary: summary.to_string(),
        detail: None,
        span: None,
        remediation: None,
    }
}


#[cfg(test)]
mod tests {
    use super::dispatch::{scan_completion, scan_diagnostics, snapshot_warning_banner};
    use super::lifecycle::{can_clean_run_state, parse_confirmation_response};
    use super::render::format_advisory_detail_line;
    use super::*;
    use crate::options::Cli;
    use aos_cli_ui::output::Printer;
    use aos_core::Sha256Digest;

    struct DisabledConfinement;

    impl confinement::ConfinementProvider for DisabledConfinement {
        fn detect(&self) -> Result<Box<dyn confinement::ConfinementBackend>> {
            anyhow::bail!("confinement disabled in unit test")
        }
    }

    #[tokio::test]
    async fn accepts_both_machine_formats_for_typed_invocation_diagnostics() {
        let cli = Cli {
            json: true,
            ..Cli::default()
        };
        let args = MaintainArgs {
            jsonl: true,
            ..MaintainArgs::default()
        };
        let printer = Printer::new(0, false, true);
        let completion = run(&cli, &args, &DisabledConfinement, &printer)
            .await
            .expect("output-mode conflict should produce a valid completion");

        assert_eq!(
            completion.result.disposition,
            CommandDisposition::InvalidInvocation
        );
        assert_eq!(completion.exit_code(), 2);
    }

    #[test]
    fn scan_diagnostics_are_bounded_with_an_omission_count() {
        let warnings = (0..200)
            .map(|index| format!("provider warning {index}"))
            .collect::<Vec<_>>();
        let diagnostics = scan_diagnostics(&warnings);

        assert_eq!(diagnostics.len(), MAX_SCAN_DIAGNOSTICS);
        assert_eq!(
            diagnostics.last().map(|item| item.code.as_str()),
            Some("maintain.advisory-warning-limit")
        );
        assert!(
            diagnostics
                .last()
                .is_some_and(|item| item.summary.contains("73 additional"))
        );
    }

    #[test]
    fn clean_state_policy_blocks_ready_for_pr_and_permits_post_publish_and_terminal() {
        use aos_package_maintenance::workflow::RunState;

        assert!(!can_clean_run_state(RunState::ReadyForPr));
        assert!(!can_clean_run_state(RunState::FinalGated));
        assert!(!can_clean_run_state(RunState::Committed));
        assert!(!can_clean_run_state(RunState::QuickGated));

        assert!(can_clean_run_state(RunState::PrPublished));
        assert!(can_clean_run_state(RunState::AwaitingRemoteAuthorization));
        assert!(can_clean_run_state(RunState::MergeEligibleObserved));
        assert!(can_clean_run_state(RunState::MergedObserved));
        assert!(can_clean_run_state(RunState::ReleaseHandoff));
        assert!(can_clean_run_state(RunState::Abandoned));
    }

    #[test]
    fn next_actions_guide_ready_and_published_runs_without_loops() -> Result<()> {
        use aos_package_maintenance::envelope::{GitObjectFormat, GitObjectId};
        use aos_package_maintenance::identity::PlanId;
        use aos_package_maintenance::run::PackageUpdateRunV1;
        use aos_package_maintenance::workflow::RunState;

        let make_run = |state: RunState| -> Result<PackageUpdateRunV1> {
            Ok(PackageUpdateRunV1 {
                schema: aos_package_maintenance::PACKAGE_UPDATE_RUN_V1.to_string(),
                run_id: RunId::parse("run-fixture")?,
                plan_id: PlanId::parse("plan-fixture")?,
                plan_digest: Sha256Digest::of_bytes(b"plan"),
                state,
                branch: "alice/upgrade-zlib-1-3-2".to_string(),
                worktree: "/tmp/worktree".to_string(),
                worktree_cleaned: false,
                accepted_candidate: None,
                candidate_commit: None,
                base_commit: GitObjectId {
                    algorithm: GitObjectFormat::Sha1,
                    value: "0".repeat(40),
                },
                attempt: 0,
                created_at_unix: 1,
                updated_at_unix: 1,
            })
        };

        let ready = next_actions_for_run(&make_run(RunState::ReadyForPr)?);
        assert_eq!(ready.len(), 1);
        assert_eq!(
            ready[0].argv,
            vec![
                "aos",
                "maintain",
                "publish-pr",
                "run-fixture",
                "--expected-remote-head",
                "absent"
            ]
        );

        for state in [
            RunState::PrPublished,
            RunState::AwaitingRemoteAuthorization,
            RunState::MergeEligibleObserved,
        ] {
            let actions = next_actions_for_run(&make_run(state)?);
            assert_eq!(actions.len(), 1);
            assert_eq!(
                actions[0].argv,
                vec!["aos", "maintain", "observe-pr", "run-fixture"]
            );
        }
        Ok(())
    }

    #[test]
    fn confirmation_response_parser_fails_closed_on_default_and_non_yes() {
        assert!(parse_confirmation_response("y"));
        assert!(parse_confirmation_response("Y\n"));
        assert!(parse_confirmation_response(" yes \n"));
        assert!(!parse_confirmation_response(""));
        assert!(!parse_confirmation_response("n"));
        assert!(!parse_confirmation_response("no"));
        assert!(!parse_confirmation_response("maybe"));
    }

    #[test]
    fn advisory_detail_line_includes_project_candidates_and_license_changes() {
        use aos_package_maintenance::discovery::{AdvisoryFinding, AdvisoryKind};

        let finding = AdvisoryFinding {
            component: "main".to_string(),
            provider: "repology".to_string(),
            project: "openssl".to_string(),
            kind: AdvisoryKind::LicenseChange,
            current_version: "3.4.0".to_string(),
            candidate_versions: vec!["3.4.1".to_string(), "3.5.0".to_string()],
            current_licenses: vec!["Apache-2.0".to_string()],
            candidate_licenses: vec!["GPL-3.0-only".to_string()],
        };
        let line = format_advisory_detail_line(&finding);
        assert!(line.contains("project=openssl"));
        assert!(line.contains("candidates=3.4.1,3.5.0"));
        assert!(line.contains("licenses=Apache-2.0->GPL-3.0-only"));
    }

    #[test]
    fn snapshot_warning_banner_detects_mismatch_and_staleness() -> Result<()> {
        use aos_package_maintenance::envelope::{
            ControllerIdentity, GitObjectFormat, GitObjectId, InventoryEnvelopeV1,
            RepositoryContent, TargetEvaluation,
        };
        use aos_package_maintenance::inventory::MaintenanceInventoryV1;

        let inventory = MaintenanceInventoryV1 {
            schema: aos_package_maintenance::MAINTENANCE_INVENTORY_V1.to_string(),
            units: Vec::new(),
        };
        let inv_digest = Sha256Digest::of_canonical(
            aos_package_maintenance::MAINTENANCE_INVENTORY_V1,
            &inventory,
        )?;
        let envelope = InventoryEnvelopeV1 {
            schema: aos_package_maintenance::MAINTENANCE_INVENTORY_ENVELOPE_V1.to_string(),
            canonical_remote: "https://github.com/andyl-technologies/aos".to_string(),
            repository_root: "/tmp/aos".to_string(),
            git_common_dir: "/tmp/aos/.git".to_string(),
            content: RepositoryContent::Clean {
                commit: GitObjectId {
                    algorithm: GitObjectFormat::Sha1,
                    value: "a".repeat(40),
                },
                tree: GitObjectId {
                    algorithm: GitObjectFormat::Sha1,
                    value: "b".repeat(40),
                },
            },
            target_evaluations: vec![TargetEvaluation {
                target: "x86_64-linux".to_string(),
                inventory_digest: inv_digest,
            }],
            inventory_digest: inv_digest,
            inventory,
            controller: ControllerIdentity {
                version: "0.1.0".to_string(),
                executable_digest: Sha256Digest::of_bytes(b"exe"),
                policy_digest: Sha256Digest::of_bytes(b"policy"),
            },
        };
        let env_digest = Sha256Digest::of_canonical(
            aos_package_maintenance::MAINTENANCE_INVENTORY_ENVELOPE_V1,
            &envelope,
        )?;
        let mut snapshot = aos_package_maintenance::discovery::DiscoverySnapshotV1 {
            schema: aos_package_maintenance::DISCOVERY_SNAPSHOT_V1.to_string(),
            inventory_envelope_digest: env_digest,
            observations: BTreeMap::new(),
            units: Vec::new(),
            evaluated_at_unix: 1000,
        };

        assert!(snapshot_warning_banner(None, None, 1000)?.is_some());
        assert!(snapshot_warning_banner(Some(&envelope), None, 1000)?.is_some());
        assert!(snapshot_warning_banner(Some(&envelope), Some(&snapshot), 1100)?.is_none());
        assert!(
            snapshot_warning_banner(Some(&envelope), Some(&snapshot), 1000 + 25 * 60 * 60)?
                .is_some_and(|warning| warning.contains("stale"))
        );

        snapshot.inventory_envelope_digest = Sha256Digest::of_bytes(b"other");
        assert!(
            snapshot_warning_banner(Some(&envelope), Some(&snapshot), 1100)?
                .is_some_and(|warning| warning.contains("does not match"))
        );
        Ok(())
    }

    #[test]
    fn clean_scan_with_no_updates_returns_exit_zero_and_no_change_metadata() -> Result<()> {
        use aos_package_maintenance::envelope::{
            ControllerIdentity, GitObjectFormat, GitObjectId, InventoryEnvelopeV1,
            RepositoryContent, TargetEvaluation,
        };
        use aos_package_maintenance::inventory::MaintenanceInventoryV1;

        let inventory = MaintenanceInventoryV1 {
            schema: aos_package_maintenance::MAINTENANCE_INVENTORY_V1.to_string(),
            units: Vec::new(),
        };
        let inv_digest = Sha256Digest::of_canonical(
            aos_package_maintenance::MAINTENANCE_INVENTORY_V1,
            &inventory,
        )?;
        let envelope = InventoryEnvelopeV1 {
            schema: aos_package_maintenance::MAINTENANCE_INVENTORY_ENVELOPE_V1.to_string(),
            canonical_remote: "https://github.com/andyl-technologies/aos".to_string(),
            repository_root: "/tmp/aos".to_string(),
            git_common_dir: "/tmp/aos/.git".to_string(),
            content: RepositoryContent::Clean {
                commit: GitObjectId {
                    algorithm: GitObjectFormat::Sha1,
                    value: "a".repeat(40),
                },
                tree: GitObjectId {
                    algorithm: GitObjectFormat::Sha1,
                    value: "b".repeat(40),
                },
            },
            target_evaluations: vec![TargetEvaluation {
                target: "x86_64-linux".to_string(),
                inventory_digest: inv_digest,
            }],
            inventory_digest: inv_digest,
            inventory,
            controller: ControllerIdentity {
                version: "0.1.0".to_string(),
                executable_digest: Sha256Digest::of_bytes(b"exe"),
                policy_digest: Sha256Digest::of_bytes(b"policy"),
            },
        };
        let env_digest = Sha256Digest::of_canonical(
            aos_package_maintenance::MAINTENANCE_INVENTORY_ENVELOPE_V1,
            &envelope,
        )?;
        let snapshot = aos_package_maintenance::discovery::DiscoverySnapshotV1 {
            schema: aos_package_maintenance::DISCOVERY_SNAPSHOT_V1.to_string(),
            inventory_envelope_digest: env_digest,
            observations: BTreeMap::new(),
            units: Vec::new(),
            evaluated_at_unix: 1000,
        };
        let outcome = discovery::ScanOutcome {
            snapshot,
            warnings: Vec::new(),
            advisory_newer: 0,
            advisory_vulnerable: 0,
            advisory_license_change: 0,
            repology_fallbacks: 0,
        };

        let completed = scan_completion(envelope, outcome, Sha256Digest::of_bytes(b"snap"))?;
        assert_eq!(completed.exit_code(), 0);
        assert_eq!(completed.result.disposition, CommandDisposition::Success);
        assert_eq!(completed.result.data.status.as_deref(), Some("no_change"));
        assert_eq!(completed.result.data.no_change, Some(true));
        Ok(())
    }

    #[test]
    fn jsonl_stream_disabled_is_a_clean_noop() -> Result<()> {
        let stream = JsonlStream::new(false);
        stream.emit(
            "inventory",
            None,
            TaskStatus::Running,
            "starting",
            None,
            None,
        )?;
        stream.emit(
            "discovery",
            None,
            TaskStatus::Completed,
            "done",
            Some(5),
            Some(5),
        )?;
        assert_eq!(stream.sequence.load(Ordering::SeqCst), 0);
        Ok(())
    }
}

pub(crate) fn write_json<T>(value: &T) -> Result<()>
where
    T: Serialize,
{
    let stdout = std::io::stdout();
    let mut lock = stdout.lock();
    serde_json::to_writer(&mut lock, value).context("serializing maintenance output")?;
    lock.write_all(b"\n")?;
    lock.flush()?;
    Ok(())
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct StreamEnvelope<'a> {
    pub(crate) schema_version: &'static str,
    pub(crate) stream_sequence: u64,
    #[serde(rename = "type")]
    pub(crate) event_type: &'static str,
    pub(crate) result: &'a MaintainCommandResult,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ProgressStreamEnvelope<'a> {
    schema_version: &'static str,
    stream_sequence: u64,
    #[serde(rename = "type")]
    event_type: &'static str,
    event: &'a ProgressEvent,
}
