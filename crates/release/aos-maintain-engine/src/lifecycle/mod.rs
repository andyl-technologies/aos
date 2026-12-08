//! Durable maintenance run lifecycle: execution, resume, testing, repair,
//! acceptance, commit, inspection, diff, abandonment, and worktree cleanup.
//!
//! Organizes the run-lifecycle surface into focused command modules:
//! - [`run`]: run creation, worktree preparation, materialization, quick gates, and resume.
//! - [`repair`]: local repair-adapter invocation and confirmed proposal application.
//! - [`commit`]: candidate acceptance, worktree adoption, and Git commit creation.
//! - [`clean`]: run abandonment and clean managed worktree removal.
//! - [`inspect`]: run/plan inspection, retained gate logs, and candidate diffs.

mod clean;
mod commit;
mod inspect;
mod repair;
mod run;

use std::collections::BTreeMap;
use std::io::{IsTerminal as _, Write as _};

use anyhow::{Context as _, Result};
use aos_cli_ui::output::Printer;
use aos_core::Sha256Digest;
use aos_package_maintenance::MAINTENANCE_CLI_V2;
use aos_package_maintenance::presentation::{
    CommandCompletion, CommandData, CommandDisposition, DiagnosticSeverity, EffectClass,
    MaintainCommandResult, NextAction, PrimaryValue,
};
use aos_package_maintenance::workflow::ActorClass;

use crate::options::{Cli, MaintainArgs};

use super::render::render_human;
use super::{
    JsonlStream, current_store, diagnostic, require_frozen_controller, resolve_run,
    run_view_completion, state, validation,
};

pub(super) use self::clean::{abandon_command, clean_command};
#[cfg(test)]
pub(super) use self::clean::can_clean_run_state;
pub(super) use self::commit::{accept_command, commit_command};
pub(super) use self::inspect::{diff_command, inspect_command};
pub(super) use self::repair::repair_command;
pub(super) use self::run::{resume_command, run_command};

pub(super) fn interactive_confirmation_allowed(cli: &Cli, args: &MaintainArgs) -> bool {
    !cli.json && !args.jsonl && std::io::stdin().is_terminal() && std::io::stderr().is_terminal()
}

pub(super) fn parse_confirmation_response(input: &str) -> bool {
    matches!(input.trim().to_ascii_lowercase().as_str(), "y" | "yes")
}

/// Checks whether a guarded effect is confirmed via `--confirm*` or interactive TTY prompt.
///
/// Automation and non-TTY invocations always fail closed when `provided` does
/// not match `expected`. On an interactive human TTY when `provided` is
/// omitted, renders the preview and prompts `[y/N]` on stderr/stdin.
pub(super) fn confirm_or_preview(
    cli: &Cli,
    args: &MaintainArgs,
    printer: &Printer,
    provided: Option<&str>,
    expected: &str,
    action_label: &str,
    preview: CommandCompletion,
) -> Result<Option<CommandCompletion>> {
    if provided == Some(expected) {
        return Ok(None);
    }
    if provided.is_some() || !interactive_confirmation_allowed(cli, args) {
        return Ok(Some(preview));
    }

    render_human(&preview.result, args.screen_reader, printer);
    let mut stderr = std::io::stderr().lock();
    write!(stderr, "\nConfirm {action_label} ({expected})? [y/N] ")?;
    stderr.flush()?;
    drop(stderr);

    let mut line = String::new();
    let bytes = std::io::stdin()
        .read_line(&mut line)
        .context("reading interactive confirmation response")?;
    if bytes > 0 && parse_confirmation_response(&line) {
        return Ok(None);
    }

    let mut declined = preview.result;
    declined.diagnostics = vec![diagnostic(
        "maintain.confirmation-declined",
        DiagnosticSeverity::Warning,
        "Confirmation declined; no state was modified",
    )];
    // Avoid re-rendering bulky preview bodies after we already displayed them.
    declined.data.pull_request = None;
    declined.data.patch = None;
    Ok(Some(CommandCompletion::new(declined)?))
}

pub(super) fn execute_gates_with_journal(
    store: &state::StateStore,
    plan: &aos_package_maintenance::plan::PackageUpdatePlanV1,
    run: &mut aos_package_maintenance::run::PackageUpdateRunV1,
    confinement: &dyn super::confinement::ConfinementProvider,
    printer: &Printer,
    stream: &JsonlStream,
    final_phase: bool,
) -> Result<aos_package_maintenance::run::GateResultsV1> {
    let operation = if final_phase {
        "execute-final-gates"
    } else {
        "execute-quick-gates"
    };
    let request =
        Sha256Digest::of_canonical(aos_package_maintenance::PACKAGE_UPDATE_PLAN_V1, plan)?;
    let intent = store.effect_intent(run, operation, ActorClass::Controller, request)?;
    let result = if final_phase {
        validation::final_gates(store, plan, run, confinement, printer, stream)
    } else {
        validation::quick(store, plan, run, confinement, printer, stream)
    };
    let (outcome, output) = match &result {
        Ok(record) => (
            if record.all_succeeded() {
                aos_package_maintenance::workflow::GateOutcome::Success
            } else {
                aos_package_maintenance::workflow::GateOutcome::Failure
            },
            Some(Sha256Digest::of_canonical(
                aos_package_maintenance::PACKAGE_UPDATE_GATE_RESULTS_V1,
                record,
            )?),
        ),
        Err(_) => (
            aos_package_maintenance::workflow::GateOutcome::Failure,
            None,
        ),
    };
    store.effect_result(
        run,
        operation,
        ActorClass::Controller,
        intent,
        outcome,
        output,
    )?;
    result
}

pub(super) fn test_command(
    args: &MaintainArgs,
    command: &crate::options::MaintainTestArgs,
    confinement: &dyn super::confinement::ConfinementProvider,
    printer: &Printer,
    stream: &JsonlStream,
) -> Result<CommandCompletion> {
    let (store, _) = current_store(args)?;
    let mut run = resolve_run(&store, &command.run)?;
    let plan = store
        .read_plan(run.plan_id.as_str())?
        .ok_or_else(|| anyhow::anyhow!("run plan is unavailable"))?;
    require_frozen_controller(&plan)?;
    let _operation_lease = store.acquire_operation_lease(plan.plan_id.as_str())?;
    let final_phase = if command.quick {
        false
    } else {
        command.final_gate
    };
    let results = execute_gates_with_journal(
        &store,
        &plan,
        &mut run,
        confinement,
        printer,
        stream,
        final_phase,
    );
    match results {
        Ok(results) if results.all_succeeded() => run_view_completion("test", &store, run, None),
        Ok(_) => run_view_completion(
            "test",
            &store,
            run,
            Some((
                CommandDisposition::OperationFailed,
                "One or more planned gates failed",
            )),
        ),
        Err(error) => run_view_completion(
            "test",
            &store,
            run,
            Some((CommandDisposition::ActionRequired, &format!("{error:#}"))),
        ),
    }
}

pub(super) fn stopped_run_completion(
    command: &str,
    disposition: CommandDisposition,
    _envelope: aos_package_maintenance::envelope::InventoryEnvelopeV1,
    plan: aos_package_maintenance::plan::PackageUpdatePlanV1,
    run: aos_package_maintenance::run::PackageUpdateRunV1,
    code: &str,
    summary: &str,
) -> Result<CommandCompletion> {
    let inspect_failure = code == "maintain.quick-gate-failed";
    CommandCompletion::new(MaintainCommandResult {
        schema_version: MAINTENANCE_CLI_V2.to_string(),
        command: command.to_string(),
        disposition,
        exit_code: disposition.exit_code(),
        run_id: Some(run.run_id.clone()),
        data: CommandData {
            values: BTreeMap::from([
                ("branch".to_string(), run.branch.clone()),
                ("worktree".to_string(), run.worktree.clone()),
            ]),
            plan: Some(plan),
            run: Some(run.clone()),
            ..CommandData::default()
        },
        primary_values: vec![PrimaryValue {
            name: "runId".to_string(),
            value: run.run_id.to_string(),
        }],
        diagnostics: vec![diagnostic(code, DiagnosticSeverity::Error, summary)],
        next_actions: vec![NextAction {
            label: if inspect_failure {
                "Inspect failed gates"
            } else {
                "Inspect the stopped run"
            }
            .to_string(),
            argv: if inspect_failure {
                vec![
                    "aos".to_string(),
                    "maintain".to_string(),
                    "inspect".to_string(),
                    run.run_id.to_string(),
                    "--failure".to_string(),
                ]
            } else {
                vec![
                    "aos".to_string(),
                    "maintain".to_string(),
                    "status".to_string(),
                    run.run_id.to_string(),
                ]
            },
            reason: if inspect_failure {
                "retained results identify each failed gate and its bounded log"
            } else {
                "durable state identifies the last verified boundary"
            }
            .to_string(),
            prerequisites: Vec::new(),
            effect_class: EffectClass::ReadOnly,
            bound_context: Some(run.plan_digest.to_string()),
        }],
    })
}

#[cfg(test)]
mod tests {
    use aos_package_maintenance::envelope::{
        ControllerIdentity, GitObjectFormat, GitObjectId, InventoryEnvelopeV1, RepositoryContent,
        TargetEvaluation,
    };
    use aos_package_maintenance::identity::{ComponentId, FamilyId, MemberId, PlanId, RunId, UnitId};
    use aos_package_maintenance::inventory::{
        Classification, Component, ComponentVersion, DiscoveryProvider, Lifecycle,
        MaintenanceInventoryV1, PackageProjection, ProjectionField, ReleasePolicy,
        ReleaseStrategy, RiskLevel, UnitPolicy, UpdateUnit, VersionProjection, VersionScheme,
    };
    use aos_package_maintenance::plan::{
        GateKind, GateSpec, PackageUpdatePlanV1, PackageUpdateUnitPlan,
    };
    use aos_package_maintenance::run::{
        ConfinementEvidence, GateResultsV1, Outcome, PackageUpdateRunV1,
    };
    use aos_package_maintenance::workflow::{ActorClass, GateOutcome, RunState};
    use aos_package_maintenance::{
        MAINTENANCE_INVENTORY_ENVELOPE_V1, MAINTENANCE_INVENTORY_V1,
        PACKAGE_UPDATE_GATE_RESULTS_V1, PACKAGE_UPDATE_PLAN_V1, PACKAGE_UPDATE_RUN_V1,
    };
    use tempfile::TempDir;

    use super::*;
    use crate::state::StateStore;

    fn sample_envelope() -> Result<InventoryEnvelopeV1> {
        let inventory = MaintenanceInventoryV1 {
            schema: MAINTENANCE_INVENTORY_V1.to_string(),
            units: vec![UpdateUnit {
                unit_id: UnitId::parse("zlib-1")?,
                family: FamilyId::parse("zlib")?,
                stream: "1".to_string(),
                cohort: None,
                classification: Classification::Manual,
                package: Some(PackageProjection {
                    current_version: "1.3.1".to_string(),
                    version_projection: VersionProjection::ComponentField {
                        component: ComponentId::parse("main")?,
                        field: ProjectionField::ComparisonVersion,
                    },
                }),
                components: BTreeMap::from([(
                    ComponentId::parse("main")?,
                    Component {
                        current: ComponentVersion {
                            upstream_id: "v1.3.1".to_string(),
                            comparison_version: "1.3.1".to_string(),
                        },
                        primary: Some(DiscoveryProvider::GoReleases),
                        advisors: Vec::new(),
                        release_policy: ReleasePolicy {
                            strategy: ReleaseStrategy::LatestInSeries,
                            version_scheme: VersionScheme::Semver,
                            series_major: Some(1),
                            series_minor: None,
                            allow_prerelease: false,
                            minimum_age_days: 0,
                        },
                        sources: BTreeMap::new(),
                        security: None,
                    },
                )]),
                artifacts: BTreeMap::new(),
                owner: "pkgs/compression/zlib.nix".to_string(),
                members: vec![MemberId::parse("zlib")?],
                platforms: vec!["x86_64-linux".to_string()],
                policy: UnitPolicy {
                    lifecycle: Lifecycle::Supported,
                    risk_floor: RiskLevel::Normal,
                    successor_unit: None,
                    repair_scope: Vec::new(),
                },
                reason: Some("lifecycle fixture".to_string()),
                owner_unit: None,
                owner_member: None,
                review_after: None,
            }],
        };
        let inventory_digest = Sha256Digest::of_canonical(MAINTENANCE_INVENTORY_V1, &inventory)?;
        Ok(InventoryEnvelopeV1 {
            schema: MAINTENANCE_INVENTORY_ENVELOPE_V1.to_string(),
            canonical_remote: "https://github.com/example/aos.git".to_string(),
            repository_root: "/tmp/test-repo".to_string(),
            git_common_dir: "/tmp/test-repo/.git".to_string(),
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
                inventory_digest,
            }],
            controller: ControllerIdentity {
                version: "0.1.0".to_string(),
                executable_digest: Sha256Digest::of_bytes(b"aos"),
                policy_digest: Sha256Digest::of_bytes(b"policy"),
            },
            inventory_digest,
            inventory,
        })
    }

    fn sample_plan_and_run(
        store: &StateStore,
        state: RunState,
    ) -> Result<(InventoryEnvelopeV1, PackageUpdatePlanV1, PackageUpdateRunV1)> {
        let envelope = sample_envelope()?;
        let envelope_digest =
            Sha256Digest::of_canonical(MAINTENANCE_INVENTORY_ENVELOPE_V1, &envelope)?;
        let gate = GateSpec {
            id: "eval-zlib".to_string(),
            kind: GateKind::Eval,
            argv: vec!["aos".to_string(), "test".to_string(), "eval".to_string()],
            target: None,
        };
        let plan = PackageUpdatePlanV1 {
            schema: PACKAGE_UPDATE_PLAN_V1.to_string(),
            plan_id: PlanId::parse("plan-zlib-1")?,
            cohort: None,
            units: vec![PackageUpdateUnitPlan {
                unit_id: UnitId::parse("zlib-1")?,
                current_package_version: "1.3.1".to_string(),
                target_package_version: "1.3.2".to_string(),
                component_targets: BTreeMap::from([(
                    ComponentId::parse("main")?,
                    ComponentVersion {
                        upstream_id: "v1.3.2".to_string(),
                        comparison_version: "1.3.2".to_string(),
                    },
                )]),
                semantic_mutations: Vec::new(),
                sources: Vec::new(),
                artifacts: Vec::new(),
                repair_scope: Vec::new(),
            }],
            base_commit: GitObjectId {
                algorithm: GitObjectFormat::Sha1,
                value: "a".repeat(40),
            },
            base_tree: GitObjectId {
                algorithm: GitObjectFormat::Sha1,
                value: "b".repeat(40),
            },
            inventory_envelope_digest: envelope_digest,
            discovery_snapshot_digest: Sha256Digest::of_bytes(b"snap"),
            quick_gates: vec![gate.clone()],
            final_gates: vec![gate],
            risk: RiskLevel::Low,
            expedite_reason: None,
            controller: envelope.controller.clone(),
            created_at_unix: 1_700_000_000,
            expires_at_unix: 1_700_003_600,
        };
        let plan_digest = Sha256Digest::of_canonical(PACKAGE_UPDATE_PLAN_V1, &plan)?;
        let run = PackageUpdateRunV1 {
            schema: PACKAGE_UPDATE_RUN_V1.to_string(),
            run_id: RunId::parse("run-zlib-1")?,
            plan_id: plan.plan_id.clone(),
            plan_digest,
            state,
            attempt: 1,
            branch: "alice/upgrade-zlib-1-3-2".to_string(),
            worktree: "/tmp/worktree-zlib".to_string(),
            accepted_candidate: None,
            candidate_commit: None,
            base_commit: plan.base_commit.clone(),
            worktree_cleaned: false,
            created_at_unix: 1_700_000_000,
            updated_at_unix: 1_700_000_000,
        };
        store.initialize_run(&run, &plan, &envelope)?;
        Ok((envelope, plan, run))
    }

    #[test]
    fn confirm_or_preview_fails_closed_for_json_or_mismatched_confirmation() -> Result<()> {
        let printer = Printer::new(0, true, false);
        let preview = super::super::completion(
            "clean",
            CommandDisposition::ActionRequired,
            CommandData::default(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
        )?;
        let cli_json = Cli {
            json: true,
            ..Cli::default()
        };
        let args = MaintainArgs::default();

        // Exact confirmation passes through immediately.
        let confirmed = confirm_or_preview(
            &cli_json,
            &args,
            &printer,
            Some("run-1"),
            "run-1",
            "cleanup",
            preview.clone(),
        )?;
        assert!(confirmed.is_none());

        // Mismatched confirmation returns preview without prompting.
        let mismatched = confirm_or_preview(
            &cli_json,
            &args,
            &printer,
            Some("run-other"),
            "run-1",
            "cleanup",
            preview.clone(),
        )?;
        assert!(mismatched.is_some());

        // JSON mode without confirmation fails closed and returns preview.
        let unconfirmed_json = confirm_or_preview(
            &cli_json,
            &args,
            &printer,
            None,
            "run-1",
            "cleanup",
            preview,
        )?;
        assert!(unconfirmed_json.is_some());
        Ok(())
    }

    #[test]
    fn can_clean_run_state_enforces_ready_for_pr_and_terminal_boundaries() {
        assert!(can_clean_run_state(RunState::Abandoned));
        assert!(can_clean_run_state(RunState::Superseded));
        assert!(can_clean_run_state(RunState::Failed));
        assert!(can_clean_run_state(RunState::PrPublished));
        assert!(can_clean_run_state(RunState::AwaitingRemoteAuthorization));
        assert!(can_clean_run_state(RunState::MergeEligibleObserved));
        assert!(can_clean_run_state(RunState::MergedObserved));

        assert!(!can_clean_run_state(RunState::WorktreeReady));
        assert!(!can_clean_run_state(RunState::PolicyValid));
        assert!(!can_clean_run_state(RunState::QuickGated));
        assert!(!can_clean_run_state(RunState::CandidateAccepted));
        assert!(!can_clean_run_state(RunState::Committed));
        assert!(!can_clean_run_state(RunState::ReadyForPr));
    }

    #[test]
    fn stopped_run_completion_switches_next_action_for_quick_gate_failure() -> Result<()> {
        let dir = TempDir::new()?;
        let store = StateStore::open_fixture(dir.path())?;
        let (envelope, plan, run) = sample_plan_and_run(&store, RunState::PolicyValid)?;

        let gate_fail = stopped_run_completion(
            "run",
            CommandDisposition::OperationFailed,
            envelope.clone(),
            plan.clone(),
            run.clone(),
            "maintain.quick-gate-failed",
            "Quick gate failed",
        )?;
        assert_eq!(gate_fail.result.next_actions[0].label, "Inspect failed gates");
        assert!(gate_fail.result.next_actions[0].argv.contains(&"--failure".to_string()));

        let blocked = stopped_run_completion(
            "commit",
            CommandDisposition::ActionRequired,
            envelope,
            plan,
            run,
            "maintain.commit-blocked",
            "Signing failed",
        )?;
        assert_eq!(blocked.result.next_actions[0].label, "Inspect the stopped run");
        assert!(blocked.result.next_actions[0].argv.contains(&"status".to_string()));
        Ok(())
    }

    #[test]
    fn abandon_and_inspect_helpers_operate_on_fixture_store() -> Result<()> {
        let dir = TempDir::new()?;
        let store = StateStore::open_fixture(dir.path())?;
        let (_envelope, plan, mut run) = sample_plan_and_run(&store, RunState::Observed)?;

        // Illegal state jumps are rejected fail-closed by the journal.
        assert!(
            store
                .transition(&mut run, RunState::Committed, ActorClass::Controller, 1_700_000_005)
                .is_err()
        );
        assert_eq!(run.state, RunState::Observed);

        // Abandon transitions non-terminal runs into Abandoned via the journal.
        store.transition(
            &mut run,
            RunState::Abandoned,
            ActorClass::Maintainer,
            1_700_000_010,
        )?;
        assert_eq!(run.state, RunState::Abandoned);
        assert!(run.state.is_terminal());

        let log_bytes = b"error: boom\n".to_vec();
        let gate_results = GateResultsV1 {
            schema: PACKAGE_UPDATE_GATE_RESULTS_V1.to_string(),
            run_id: run.run_id.clone(),
            plan_id: plan.plan_id.clone(),
            attempt: 1,
            phase: "quick".to_string(),
            candidate_digest: Sha256Digest::of_bytes(b"candidate"),
            confinement: ConfinementEvidence {
                backend: "aos.linux-userns-landlock/v2".to_string(),
                landlock_abi: 5,
                filesystem_policy_digest: Sha256Digest::of_bytes(b"fs"),
                resource_limits_digest: Sha256Digest::of_bytes(b"rlimit"),
                private_user_namespace: true,
                private_process_namespaces: true,
                network_isolated: true,
                worker_tree_reaped: true,
                resource_limited: true,
                nix_sandbox_verified: true,
            },
            results: vec![Outcome {
                gate_id: "eval-zlib".to_string(),
                argv: vec!["aos".to_string(), "test".to_string(), "eval".to_string()],
                outcome: GateOutcome::Failure,
                exit_code: Some(1),
                log_digest: Sha256Digest::separated("aos.package-update-gate-log/v1", &log_bytes),
                log_bytes: u64::try_from(log_bytes.len())?,
                elapsed_ms: 42,
            }],
            completed_at_unix: 1_700_000_015,
        };
        store.write_gate_results(&gate_results, &[("eval-zlib".to_string(), log_bytes.clone())])?;

        let read_back = store
            .read_gate_results(run.run_id.as_str(), "quick")?
            .expect("quick gate results persisted");
        assert!(!read_back.all_succeeded());
        assert_eq!(
            store.read_gate_log(run.run_id.as_str(), "quick", "eval-zlib")?,
            log_bytes
        );
        Ok(())
    }
}
