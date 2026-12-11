//! Run execution and resume lifecycle handlers.
//!
//! Creates or attaches to an isolated maintenance worktree, confirms immutable
//! plans before mutating disk, materializes candidate updates, and executes
//! quick validation gates up to the requested `--until` boundary.

use std::collections::BTreeMap;

use anyhow::{Context as _, Result};
use aos_cli_ui::output::Printer;
use aos_core::Sha256Digest;
use aos_package_maintenance::MAINTENANCE_CLI_V2;
use aos_package_maintenance::presentation::{
    CommandCompletion, CommandData, CommandDisposition, DiagnosticSeverity, EffectClass,
    MaintainCommandResult, NextAction, PrimaryValue,
};
use aos_package_maintenance::workflow::{ActorClass, TaskStatus};

use crate::options::{Cli, MaintainArgs};

use super::super::plan_cmd::{missing_plan_input, plan_command};
use super::super::render::{run_state_name, run_until_name};
use super::super::{
    JsonlStream, completion, current_store, diagnostic, inventory, materialize, resolve_run,
    run_view_completion, state, worktree,
};
use super::{confirm_or_preview, execute_gates_with_journal, stopped_run_completion};

pub(crate) async fn resume_command(
    cli: &Cli,
    args: &MaintainArgs,
    command: &crate::options::MaintainResumeArgs,
    confinement: &dyn crate::confinement::ConfinementProvider,
    printer: &Printer,
    stream: &JsonlStream,
) -> Result<CommandCompletion> {
    let (store, _) = current_store(args)?;
    let run = resolve_run(&store, &command.run)?;
    if run.state.is_terminal() {
        return run_view_completion(
            "resume",
            &store,
            run,
            Some((
                CommandDisposition::ActionRequired,
                "Terminal runs cannot be resumed",
            )),
        );
    }
    let resumed_state = run_state_name(run.state).to_string();
    let resumed_run = run.run_id.clone();
    let mut completion = run_command(
        cli,
        args,
        &crate::options::MaintainRunArgs {
            unit: None,
            campaign: None,
            plan: Some(run.plan_id.to_string()),
            confirm_plan: None,
            until: command.until,
            worktree: Some(std::path::PathBuf::from(run.worktree)),
        },
        confinement,
        printer,
        stream,
    )
    .await?;
    completion.result.command = "resume".to_string();
    completion
        .result
        .data
        .values
        .insert("resumedFrom".to_string(), resumed_state);
    completion.result.primary_values.push(PrimaryValue {
        name: "resumedRunId".to_string(),
        value: resumed_run.to_string(),
    });
    CommandCompletion::new(completion.result)
}

pub(crate) async fn run_command(
    cli: &Cli,
    args: &MaintainArgs,
    command: &crate::options::MaintainRunArgs,
    confinement: &dyn crate::confinement::ConfinementProvider,
    printer: &Printer,
    stream: &JsonlStream,
) -> Result<CommandCompletion> {
    let directory = std::env::current_dir().context("resolving current directory")?;
    let coordinates = inventory::repository_coordinates(&directory)?;
    let store = state::StateStore::open(args.state_dir.as_deref(), &coordinates)?;
    let plan = if let Some(plan_id) = &command.plan {
        match store.read_plan(plan_id)? {
            Some(plan) => plan,
            None => {
                return completion(
                    "run",
                    CommandDisposition::InvalidInvocation,
                    CommandData::default(),
                    vec![diagnostic(
                        "maintain.plan-not-found",
                        DiagnosticSeverity::Error,
                        "The requested immutable plan does not exist in this clone's state",
                    )],
                    Vec::new(),
                    Vec::new(),
                );
            }
        }
    } else {
        let planned = plan_command(
            args,
            &crate::options::MaintainPlanArgs {
                unit: command.unit.clone(),
                campaign: command.campaign.clone(),
                target: None,
                component: Vec::new(),
                expedite: false,
                reason: None,
            },
        )?;
        let Some(plan) = planned.result.data.plan.clone() else {
            let mut result = planned.result;
            result.command = "run".to_string();
            return CommandCompletion::new(result);
        };
        plan
    };
    let _operation_lease = store.acquire_operation_lease(plan.plan_id.as_str())?;

    let now = state::now_unix()?;
    let existing_run = store
        .list_runs()?
        .into_iter()
        .find(|run| run.plan_id == plan.plan_id);
    let plan_has_run = existing_run.is_some();
    let plan_digest =
        Sha256Digest::of_canonical(aos_package_maintenance::PACKAGE_UPDATE_PLAN_V1, &plan)?;
    let plan_digest_text = plan_digest.to_string();
    if !plan_has_run && command.confirm_plan.as_deref() != Some(plan_digest_text.as_str()) {
        let preview = completion(
            "run",
            CommandDisposition::ActionRequired,
            CommandData {
                plan: Some(plan.clone()),
                ..CommandData::default()
            },
            vec![diagnostic(
                "maintain.plan-confirmation-required",
                DiagnosticSeverity::Warning,
                "Review the immutable plan and confirm its exact digest before creating a worktree",
            )],
            Vec::new(),
            vec![NextAction {
                label: "Confirm and execute this immutable plan".to_string(),
                argv: vec![
                    "aos".to_string(),
                    "maintain".to_string(),
                    "run".to_string(),
                    "--plan".to_string(),
                    plan.plan_id.to_string(),
                    "--confirm-plan".to_string(),
                    plan_digest.to_string(),
                    "--until".to_string(),
                    run_until_name(command.until).to_string(),
                ],
                reason: "the confirmation binds the complete candidate, mutation, and gate plan"
                    .to_string(),
                prerequisites: vec!["inspect the semantic plan and gate matrix".to_string()],
                effect_class: EffectClass::HumanDecision,
                bound_context: Some(plan_digest.to_string()),
            }],
        )?;
        if let Some(stopped) = confirm_or_preview(
            cli,
            args,
            printer,
            command.confirm_plan.as_deref(),
            &plan_digest_text,
            "executing immutable update plan",
            preview,
        )? {
            return Ok(stopped);
        }
    }
    if now >= plan.expires_at_unix && !plan_has_run {
        let mut argv = vec![
            "aos".to_string(),
            "maintain".to_string(),
            "plan".to_string(),
        ];
        if let Some(cohort) = &plan.cohort {
            argv.extend(["--campaign".to_string(), cohort.to_string()]);
        } else if let Ok(unit) = plan.single_unit() {
            argv.push(unit.unit_id.to_string());
        }
        return completion(
            "run",
            CommandDisposition::Stale,
            CommandData::default(),
            vec![diagnostic(
                "maintain.plan-expired",
                DiagnosticSeverity::Error,
                "The immutable plan expired before execution began",
            )],
            Vec::new(),
            vec![NextAction {
                label: "Create a fresh plan".to_string(),
                argv,
                reason: "execution cannot extend or reinterpret an expired plan".to_string(),
                prerequisites: vec!["fresh discovery evidence".to_string()],
                effect_class: EffectClass::ReadOnly,
                bound_context: Some(plan.plan_id.to_string()),
            }],
        );
    }

    let Some(envelope) =
        store.read_plan_inventory(existing_run.as_ref().map(|run| run.run_id.as_str()), &plan)?
    else {
        return missing_plan_input("inventory", CommandDisposition::Stale);
    };
    let envelope_digest = Sha256Digest::of_canonical(
        aos_package_maintenance::MAINTENANCE_INVENTORY_ENVELOPE_V1,
        &envelope,
    )?;
    let current_controller = inventory::controller_identity()?;
    if envelope_digest != plan.inventory_envelope_digest
        || !envelope.controller.is_compatible_with(&plan.controller)
        || !current_controller.is_compatible_with(&plan.controller)
    {
        return completion(
            "run",
            CommandDisposition::Stale,
            CommandData::default(),
            vec![diagnostic(
                "maintain.plan-controller-mismatch",
                DiagnosticSeverity::Error,
                "Cached inventory or controller contract version no longer matches the immutable plan",
            )],
            Vec::new(),
            Vec::new(),
        );
    }

    stream.emit(
        "worktree",
        existing_run.as_ref().map(|run| &run.run_id),
        TaskStatus::Running,
        "Preparing isolated maintenance worktree",
        None,
        None,
    )?;
    let mut run = match worktree::ensure(
        &store,
        &coordinates.root,
        &plan,
        &envelope,
        command.worktree.as_deref(),
        args.branch_prefix.as_deref(),
    ) {
        Ok(run) => {
            stream.emit(
                "worktree",
                Some(&run.run_id),
                TaskStatus::Completed,
                &format!("Worktree ready on branch {}", run.branch),
                None,
                None,
            )?;
            run
        }
        Err(error) => {
            return completion(
                "run",
                CommandDisposition::ActionRequired,
                CommandData::default(),
                vec![diagnostic(
                    "maintain.worktree-reconciliation-required",
                    DiagnosticSeverity::Error,
                    &format!("{error:#}"),
                )],
                Vec::new(),
                Vec::new(),
            );
        }
    };

    let mut values = BTreeMap::from([
        ("branch".to_string(), run.branch.clone()),
        ("worktree".to_string(), run.worktree.clone()),
        ("repositoryState".to_string(), "clean".to_string()),
    ]);
    if command.until != crate::options::MaintainRunUntil::WorktreeReady {
        let request =
            Sha256Digest::of_canonical(aos_package_maintenance::PACKAGE_UPDATE_PLAN_V1, &plan)?;
        let intent = store.effect_intent(
            &run,
            "materialize-candidate",
            ActorClass::Controller,
            request,
        )?;
        let materialized = materialize::execute(
            &materialize::MaterializeContext {
                store: &store,
                plan: &plan,
                confinement,
                verbose: cli.verbose,
                quiet: cli.quiet,
                printer,
                stream,
            },
            &mut run,
        )
        .await;
        let (outcome, output) = match &materialized {
            Ok(record) => (
                aos_package_maintenance::workflow::GateOutcome::Success,
                Some(Sha256Digest::of_canonical(
                    aos_package_maintenance::PACKAGE_UPDATE_MATERIALIZATION_V1,
                    record,
                )?),
            ),
            Err(_) => (
                aos_package_maintenance::workflow::GateOutcome::Failure,
                None,
            ),
        };
        store.effect_result(
            &run,
            "materialize-candidate",
            ActorClass::Controller,
            intent,
            outcome,
            output,
        )?;
        let materialization = match materialized {
            Ok(record) => record,
            Err(error) => {
                return stopped_run_completion(
                    "run",
                    CommandDisposition::ActionRequired,
                    envelope,
                    plan,
                    run,
                    "maintain.materialization-blocked",
                    &format!("{error:#}"),
                );
            }
        };
        values.insert(
            "patchDigest".to_string(),
            materialization.patch_digest.to_string(),
        );
        values.insert(
            "downloadBytes".to_string(),
            materialization
                .sources
                .iter()
                .map(|source| source.bytes)
                .sum::<u64>()
                .to_string(),
        );
    }

    if command.until == crate::options::MaintainRunUntil::QuickGated {
        let gates = match execute_gates_with_journal(
            &store,
            &plan,
            &mut run,
            confinement,
            printer,
            stream,
            false,
        ) {
            Ok(gates) => gates,
            Err(error) => {
                return stopped_run_completion(
                    "run",
                    CommandDisposition::ActionRequired,
                    envelope,
                    plan,
                    run,
                    "maintain.quick-gates-blocked",
                    &format!("{error:#}"),
                );
            }
        };
        let passed = gates
            .results
            .iter()
            .filter(|result| {
                result.outcome == aos_package_maintenance::workflow::GateOutcome::Success
            })
            .count();
        values.insert("gatesPassed".to_string(), passed.to_string());
        values.insert("gatesTotal".to_string(), gates.results.len().to_string());
        if !gates.all_succeeded() {
            return stopped_run_completion(
                "run",
                CommandDisposition::OperationFailed,
                envelope,
                plan,
                run,
                "maintain.quick-gate-failed",
                "One or more planned quick gates failed; retained logs are available for inspection",
            );
        }
    }

    let plan_digest =
        Sha256Digest::of_canonical(aos_package_maintenance::PACKAGE_UPDATE_PLAN_V1, &plan)?;
    let result = MaintainCommandResult {
        schema_version: MAINTENANCE_CLI_V2.to_string(),
        command: "run".to_string(),
        disposition: CommandDisposition::Success,
        exit_code: CommandDisposition::Success.exit_code(),
        run_id: Some(run.run_id.clone()),
        data: CommandData {
            values,
            plan: Some(plan),
            run: Some(run.clone()),
            ..CommandData::default()
        },
        primary_values: vec![PrimaryValue {
            name: "runId".to_string(),
            value: run.run_id.to_string(),
        }],
        diagnostics: Vec::new(),
        next_actions: vec![NextAction {
            label: "Inspect the isolated update worktree".to_string(),
            argv: vec![
                "aos".to_string(),
                "maintain".to_string(),
                "status".to_string(),
                run.run_id.to_string(),
            ],
            reason: format!(
                "the run reached {} at the requested {:?} boundary",
                run_state_name(run.state),
                command.until
            ),
            prerequisites: Vec::new(),
            effect_class: EffectClass::ReadOnly,
            bound_context: Some(plan_digest.to_string()),
        }],
    };
    CommandCompletion::new(result)
}
