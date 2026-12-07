//! Durable maintenance run lifecycle: execution, resume, testing, repair,
//! acceptance, commit, inspection, diff, abandonment, and worktree cleanup.

use std::collections::BTreeMap;
use std::io::{IsTerminal as _, Write as _};

use anyhow::{Context as _, Result};
use aos_cli_ui::output::Printer;
use aos_core::Sha256Digest;
use aos_package_maintenance::MAINTENANCE_CLI_V2;
use aos_package_maintenance::presentation::{
    CommandCompletion, CommandData, CommandDisposition, DiagnosticSeverity, EffectClass,
    GateLogView, MaintainCommandResult, NextAction, PrimaryValue,
};
use aos_package_maintenance::workflow::{ActorClass, TaskStatus};

use crate::options::{Cli, MaintainArgs};

use super::plan_cmd::{missing_plan_input, plan_command};
use super::render::{agent_result_disposition_name, render_human, run_state_name, run_until_name};
use super::{
    JsonlStream, completion, current_store, diagnostic, git, inventory, materialize,
    missing_object, repair, require_frozen_controller, resolve_run, run_view_completion, state,
    validation, worktree,
};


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

pub(super) fn accept_command(
    cli: &Cli,
    args: &MaintainArgs,
    command: &crate::options::MaintainAcceptArgs,
    confinement: &dyn super::confinement::ConfinementProvider,
    printer: &Printer,
) -> Result<CommandCompletion> {
    let (store, _) = current_store(args)?;
    let mut run = resolve_run(&store, &command.run)?;
    let plan = store
        .read_plan(run.plan_id.as_str())?
        .ok_or_else(|| anyhow::anyhow!("run plan is unavailable"))?;
    require_frozen_controller(&plan)?;
    let _operation_lease = store.acquire_operation_lease(plan.plan_id.as_str())?;
    if command.adopt_worktree {
        return adopt_worktree(
            cli,
            args,
            &store,
            run,
            command.confirm.as_deref(),
            confinement,
            printer,
        );
    }
    if run.state == aos_package_maintenance::workflow::RunState::CandidateAccepted {
        return run_view_completion("accept", &store, run, None);
    }
    if run.state != aos_package_maintenance::workflow::RunState::QuickGated {
        return run_view_completion(
            "accept",
            &store,
            run,
            Some((
                CommandDisposition::ActionRequired,
                "Only an exact quick-gated candidate can be accepted",
            )),
        );
    }
    let digest = git::candidate_digest(&store, &run)?;
    let digest_text = digest.to_string();
    if command.confirm.as_deref() != Some(digest_text.as_str()) {
        let mut preview = run_view_completion(
            "accept",
            &store,
            run.clone(),
            Some((
                CommandDisposition::ActionRequired,
                "Review the candidate diff and confirm its exact patch digest",
            )),
        )?;
        preview.result.next_actions = vec![NextAction {
            label: "Accept this exact candidate".to_string(),
            argv: vec![
                "aos".to_string(),
                "maintain".to_string(),
                "accept".to_string(),
                run.run_id.to_string(),
                "--confirm".to_string(),
                digest.to_string(),
            ],
            reason: "acceptance binds the reviewed patch and does not create a commit".to_string(),
            prerequisites: vec!["review `aos maintain diff` output".to_string()],
            effect_class: EffectClass::HumanDecision,
            bound_context: Some(digest.to_string()),
        }];
        let preview = CommandCompletion::new(preview.result)?;
        if let Some(stopped) = confirm_or_preview(
            cli,
            args,
            printer,
            command.confirm.as_deref(),
            &digest_text,
            "candidate acceptance",
            preview,
        )? {
            return Ok(stopped);
        }
    }
    run.accepted_candidate = Some(digest);
    run.updated_at_unix = state::now_unix()?;
    store.write_run(&run)?;
    store.transition(
        &mut run,
        aos_package_maintenance::workflow::RunState::CandidateAccepted,
        aos_package_maintenance::workflow::ActorClass::Maintainer,
        state::now_unix()?,
    )?;
    run_view_completion("accept", &store, run, None)
}

fn adopt_worktree(
    cli: &Cli,
    args: &MaintainArgs,
    store: &state::StateStore,
    mut run: aos_package_maintenance::run::PackageUpdateRunV1,
    confirmation: Option<&str>,
    confinement: &dyn super::confinement::ConfinementProvider,
    printer: &Printer,
) -> Result<CommandCompletion> {
    use aos_package_maintenance::run::{AttemptOrigin, RepairAttemptV1};
    use aos_package_maintenance::workflow::{ActorClass, RunState};

    if !matches!(
        run.state,
        RunState::PolicyValid | RunState::Repairing | RunState::QuickGated
    ) {
        return run_view_completion(
            "accept",
            store,
            run,
            Some((
                CommandDisposition::ActionRequired,
                "Worktree adoption requires a policy-valid, repairing, or quick-gated candidate",
            )),
        );
    }
    let plan = store
        .read_plan(run.plan_id.as_str())?
        .ok_or_else(|| anyhow::anyhow!("run plan is unavailable"))?;
    require_frozen_controller(&plan)?;
    let (patch, changed_paths) = materialize::adopt_candidate(
        std::path::Path::new(&run.worktree),
        &plan,
        confinement,
        cli.verbose,
        cli.quiet,
    )?;
    let retained = store
        .read_patch(run.run_id.as_str())?
        .ok_or_else(|| anyhow::anyhow!("run has no retained candidate"))?;
    if patch == retained {
        return run_view_completion(
            "accept",
            store,
            run,
            Some((
                CommandDisposition::NoChange,
                "The worktree has no edits to adopt",
            )),
        );
    }
    let candidate_digest = aos_core::Sha256Digest::separated("aos.package-update-patch/v1", &patch);
    let candidate_digest_text = candidate_digest.to_string();
    if confirmation != Some(candidate_digest_text.as_str()) {
        let mut preview = run_view_completion(
            "accept",
            store,
            run.clone(),
            Some((
                CommandDisposition::ActionRequired,
                "Review the changed worktree and confirm its exact candidate digest",
            )),
        )?;
        preview.result.next_actions = vec![NextAction {
            label: "Adopt these maintainer edits".to_string(),
            argv: vec![
                "aos".to_string(),
                "maintain".to_string(),
                "accept".to_string(),
                run.run_id.to_string(),
                "--adopt-worktree".to_string(),
                "--confirm".to_string(),
                candidate_digest.to_string(),
            ],
            reason: "adoption creates a new human attempt and invalidates prior gates".to_string(),
            prerequisites: vec!["review `aos maintain diff --patch` output".to_string()],
            effect_class: EffectClass::HumanDecision,
            bound_context: Some(candidate_digest.to_string()),
        }];
        let preview = CommandCompletion::new(preview.result)?;
        if let Some(stopped) = confirm_or_preview(
            cli,
            args,
            printer,
            confirmation,
            &candidate_digest_text,
            "worktree adoption",
            preview,
        )? {
            return Ok(stopped);
        }
    }
    let attempt = run
        .attempt
        .checked_add(1)
        .ok_or_else(|| anyhow::anyhow!("candidate attempt counter overflow"))?;
    let record = RepairAttemptV1 {
        schema: aos_package_maintenance::PACKAGE_UPDATE_REPAIR_ATTEMPT_V1.to_string(),
        run_id: run.run_id.clone(),
        plan_id: run.plan_id.clone(),
        attempt,
        parent_attempt: run.attempt,
        origin: AttemptOrigin::Maintainer,
        task_digest: None,
        result_digest: None,
        proposal_digest: candidate_digest,
        candidate_digest,
        changed_paths,
        completed_at_unix: state::now_unix()?,
    };
    record.validate()?;
    store.write_repair_attempt(&run, &record, &patch)?;
    if run.state != RunState::Repairing {
        store.transition(
            &mut run,
            RunState::Repairing,
            ActorClass::Maintainer,
            state::now_unix()?,
        )?;
    }
    run.attempt = attempt;
    run.accepted_candidate = None;
    run.candidate_commit = None;
    run.updated_at_unix = state::now_unix()?;
    store.write_run(&run)?;
    store.transition(
        &mut run,
        RunState::PolicyValid,
        ActorClass::Maintainer,
        state::now_unix()?,
    )?;
    let mut completion = run_view_completion("accept", store, run, None)?;
    completion.result.data.repair_attempt = Some(record);
    CommandCompletion::new(completion.result)
}

pub(super) fn commit_command(
    cli: &Cli,
    args: &MaintainArgs,
    command: &crate::options::MaintainCommitArgs,
    printer: &Printer,
) -> Result<CommandCompletion> {
    let (store, _) = current_store(args)?;
    let mut run = resolve_run(&store, &command.run)?;
    if run.state == aos_package_maintenance::workflow::RunState::Committed {
        return run_view_completion("commit", &store, run, None);
    }
    if run.state != aos_package_maintenance::workflow::RunState::CandidateAccepted {
        return run_view_completion(
            "commit",
            &store,
            run,
            Some((
                CommandDisposition::ActionRequired,
                "The exact candidate must be accepted before commit",
            )),
        );
    }
    if command.confirm.as_deref() != Some(run.run_id.as_str()) {
        let mut preview = run_view_completion(
            "commit",
            &store,
            run.clone(),
            Some((
                CommandDisposition::ActionRequired,
                "Review the commit effect and repeat the run ID with --confirm",
            )),
        )?;
        preview.result.next_actions = vec![NextAction {
            label: "Commit with maintainer Git identity".to_string(),
            argv: vec![
                "aos".to_string(),
                "maintain".to_string(),
                "commit".to_string(),
                run.run_id.to_string(),
                "--confirm".to_string(),
                run.run_id.to_string(),
            ],
            reason: "Git hooks are disabled; configured identity and signing policy are retained"
                .to_string(),
            prerequisites: vec!["accepted exact candidate".to_string()],
            effect_class: EffectClass::HumanDecision,
            bound_context: run.accepted_candidate.map(|digest| digest.to_string()),
        }];
        let preview = CommandCompletion::new(preview.result)?;
        if let Some(stopped) = confirm_or_preview(
            cli,
            args,
            printer,
            command.confirm.as_deref(),
            run.run_id.as_str(),
            "creating local Git commit",
            preview,
        )? {
            return Ok(stopped);
        }
    }
    let plan = store
        .read_plan(run.plan_id.as_str())?
        .ok_or_else(|| anyhow::anyhow!("run plan is unavailable"))?;
    require_frozen_controller(&plan)?;
    let _operation_lease = store.acquire_operation_lease(plan.plan_id.as_str())?;
    let request = run
        .accepted_candidate
        .ok_or_else(|| anyhow::anyhow!("accepted candidate digest is unavailable"))?;
    let intent = store.effect_intent(&run, "commit-candidate", ActorClass::Maintainer, request)?;
    let committed = git::commit_candidate(&store, &plan, &mut run);
    let (outcome, output) = match &committed {
        Ok(commit) => (
            aos_package_maintenance::workflow::GateOutcome::Success,
            Some(Sha256Digest::separated(
                "aos.package-update-commit/v1",
                commit.value.as_bytes(),
            )),
        ),
        Err(_) => (
            aos_package_maintenance::workflow::GateOutcome::Failure,
            None,
        ),
    };
    store.effect_result(
        &run,
        "commit-candidate",
        ActorClass::Maintainer,
        intent,
        outcome,
        output,
    )?;
    match committed {
        Ok(commit) => {
            let mut completion = run_view_completion("commit", &store, run, None)?;
            completion.result.primary_values.push(PrimaryValue {
                name: "candidateCommit".to_string(),
                value: commit.value,
            });
            CommandCompletion::new(completion.result)
        }
        Err(error) => stopped_run_completion(
            "commit",
            CommandDisposition::ActionRequired,
            store
                .read_plan_inventory(Some(run.run_id.as_str()), &plan)?
                .ok_or_else(|| anyhow::anyhow!("run inventory is unavailable"))?,
            plan,
            run,
            "maintain.commit-blocked",
            &format!("{error:#}"),
        ),
    }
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

pub(super) async fn repair_command(
    cli: &Cli,
    args: &MaintainArgs,
    command: &crate::options::MaintainRepairArgs,
    confinement: &dyn super::confinement::ConfinementProvider,
    printer: &Printer,
    stream: &JsonlStream,
) -> Result<CommandCompletion> {
    use crate::options::MaintainAgentMode;
    use aos_package_maintenance::agent::AgentResultDisposition;
    use aos_package_maintenance::workflow::{ActorClass, RunState};

    let (store, _) = current_store(args)?;
    let mut run = resolve_run(&store, &command.run)?;
    let plan = store
        .read_plan(run.plan_id.as_str())?
        .ok_or_else(|| anyhow::anyhow!("run plan is unavailable"))?;
    require_frozen_controller(&plan)?;
    let _operation_lease = store.acquire_operation_lease(plan.plan_id.as_str())?;

    if let Some(confirmation) = command.confirm.as_deref() {
        let Some(proposal) = repair::pending(&store, &run)? else {
            return run_view_completion(
                "repair",
                &store,
                run,
                Some((
                    CommandDisposition::ActionRequired,
                    "No retained repair proposal is awaiting confirmation",
                )),
            );
        };
        let request = proposal
            .proposal_digest
            .ok_or_else(|| anyhow::anyhow!("repair proposal digest is unavailable"))?;
        let intent = store.effect_intent(&run, "accept-repair", ActorClass::Maintainer, request)?;
        let accepted = repair::accept(
            &store,
            &plan,
            &mut run,
            &proposal,
            confirmation,
            confinement,
            cli.verbose,
            cli.quiet,
        );
        let (outcome, output) = match &accepted {
            Ok(attempt) => (
                aos_package_maintenance::workflow::GateOutcome::Success,
                Some(Sha256Digest::of_canonical(
                    aos_package_maintenance::PACKAGE_UPDATE_REPAIR_ATTEMPT_V1,
                    attempt,
                )?),
            ),
            Err(_) => (
                aos_package_maintenance::workflow::GateOutcome::Failure,
                None,
            ),
        };
        store.effect_result(
            &run,
            "accept-repair",
            ActorClass::Maintainer,
            intent,
            outcome,
            output,
        )?;
        let attempt = match accepted {
            Ok(attempt) => attempt,
            Err(error) => {
                return run_view_completion(
                    "repair",
                    &store,
                    run,
                    Some((CommandDisposition::ActionRequired, &format!("{error:#}"))),
                );
            }
        };
        let gates = execute_gates_with_journal(&store, &plan, &mut run, confinement, printer, stream, false);
        let failure = match gates {
            Ok(results) if results.all_succeeded() => None,
            Ok(_) => Some((
                CommandDisposition::OperationFailed,
                "The repaired candidate still fails one or more quick gates".to_string(),
            )),
            Err(error) => Some((
                CommandDisposition::ActionRequired,
                format!("The repaired candidate could not complete quick validation: {error:#}"),
            )),
        };
        let mut completion = run_view_completion(
            "repair",
            &store,
            run,
            failure
                .as_ref()
                .map(|(disposition, message)| (*disposition, message.as_str())),
        )?;
        completion.result.primary_values.push(PrimaryValue {
            name: "attempt".to_string(),
            value: attempt.attempt.to_string(),
        });
        completion.result.primary_values.push(PrimaryValue {
            name: "candidateDigest".to_string(),
            value: attempt.candidate_digest.to_string(),
        });
        completion.result.data.agent_task = Some(proposal.task);
        completion.result.data.agent_result = Some(proposal.result);
        completion.result.data.repair_attempt = Some(attempt);
        return CommandCompletion::new(completion.result);
    }

    let proposal = if let Some(proposal) = repair::pending(&store, &run)? {
        proposal
    } else if command.agent == MaintainAgentMode::None {
        let mut completion = run_view_completion(
            "repair",
            &store,
            run,
            Some((
                CommandDisposition::ActionRequired,
                "Agent repair is disabled; inspect the failed gate and repair the retained worktree manually",
            )),
        )?;
        completion.result.next_actions = vec![NextAction {
            label: "Inspect the current run and failed gate".to_string(),
            argv: vec![
                "aos".to_string(),
                "maintain".to_string(),
                "inspect".to_string(),
                command.run.clone(),
            ],
            reason: "--agent none never invokes an adapter or changes the candidate".to_string(),
            prerequisites: vec!["resolve the reported package failure".to_string()],
            effect_class: EffectClass::ReadOnly,
            bound_context: Some(plan.plan_id.to_string()),
        }];
        return CommandCompletion::new(completion.result);
    } else {
        let adapter = command
            .adapter
            .as_deref()
            .ok_or_else(|| anyhow::anyhow!("--agent local requires --adapter PATH"))?;
        let request =
            Sha256Digest::of_canonical(aos_package_maintenance::PACKAGE_UPDATE_PLAN_V1, &plan)?;
        let intent = store.effect_intent(
            &run,
            "invoke-repair-adapter",
            ActorClass::Controller,
            request,
        )?;
        let proposed = repair::propose(&store, &plan, &run, adapter, confinement).await;
        let (outcome, output) = match &proposed {
            Ok(proposal) => (
                aos_package_maintenance::workflow::GateOutcome::Success,
                Some(Sha256Digest::of_canonical(
                    aos_package_maintenance::PACKAGE_UPDATE_AGENT_RESULT_V1,
                    &proposal.result,
                )?),
            ),
            Err(_) => (
                aos_package_maintenance::workflow::GateOutcome::Failure,
                None,
            ),
        };
        store.effect_result(
            &run,
            "invoke-repair-adapter",
            ActorClass::Controller,
            intent,
            outcome,
            output,
        )?;
        match proposed {
            Ok(proposal) => proposal,
            Err(error) => {
                return run_view_completion(
                    "repair",
                    &store,
                    run,
                    Some((CommandDisposition::ActionRequired, &format!("{error:#}"))),
                );
            }
        }
    };

    if run.state == RunState::PolicyValid {
        store.transition(
            &mut run,
            RunState::Repairing,
            ActorClass::Controller,
            state::now_unix()?,
        )?;
    }
    let disposition = match proposal.result.disposition {
        AgentResultDisposition::ProposedPatch
        | AgentResultDisposition::ScopeRequired
        | AgentResultDisposition::MaintainerQuestion => CommandDisposition::ActionRequired,
        AgentResultDisposition::NoProposal => CommandDisposition::OperationFailed,
    };
    let mut completion = run_view_completion(
        "repair",
        &store,
        run.clone(),
        Some((disposition, proposal.result.explanation.as_str())),
    )?;
    let task_digest = aos_core::Sha256Digest::of_canonical(
        aos_package_maintenance::PACKAGE_UPDATE_AGENT_TASK_V1,
        &proposal.task,
    )?;
    completion.result.data.values.insert(
        "agentResult".to_string(),
        agent_result_disposition_name(proposal.result.disposition).to_string(),
    );
    completion
        .result
        .data
        .values
        .insert("taskDigest".to_string(), task_digest.to_string());
    completion.result.data.patch = proposal.result.patch.clone();
    completion.result.data.agent_task = Some(proposal.task.clone());
    completion.result.data.agent_result = Some(proposal.result.clone());
    if let Some(digest) = proposal.proposal_digest {
        completion.result.primary_values.push(PrimaryValue {
            name: "proposalDigest".to_string(),
            value: digest.to_string(),
        });
        completion.result.next_actions = vec![NextAction {
            label: "Apply this exact repair proposal".to_string(),
            argv: vec![
                "aos".to_string(),
                "maintain".to_string(),
                "repair".to_string(),
                run.run_id.to_string(),
                "--confirm".to_string(),
                digest.to_string(),
            ],
            reason: "the adapter is terminated; confirmation enters the trusted mutation gateway"
                .to_string(),
            prerequisites: vec!["review the complete retained patch".to_string()],
            effect_class: EffectClass::HumanDecision,
            bound_context: Some(digest.to_string()),
        }];
    }
    CommandCompletion::new(completion.result)
}


pub(super) async fn resume_command(
    cli: &Cli,
    args: &MaintainArgs,
    command: &crate::options::MaintainResumeArgs,
    confinement: &dyn super::confinement::ConfinementProvider,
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

pub(super) fn inspect_command(
    args: &MaintainArgs,
    command: &crate::options::MaintainInspectArgs,
) -> Result<CommandCompletion> {
    let (store, _) = current_store(args)?;
    if let Some(plan_id) = &command.plan {
        let Some(plan) = store.read_plan(plan_id)? else {
            return missing_object("inspect", "immutable plan");
        };
        return completion(
            "inspect",
            CommandDisposition::Success,
            CommandData {
                plan: Some(plan),
                ..CommandData::default()
            },
            Vec::new(),
            Vec::new(),
            Vec::new(),
        );
    }
    let query = command
        .run
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("inspect requires a run or plan"))?;
    let run = resolve_run(&store, query)?;
    let mut gate_results = Vec::new();
    for phase in ["quick", "final"] {
        if let Some(results) = store.read_gate_results(run.run_id.as_str(), phase)? {
            gate_results.push(results);
        }
    }
    let selected_log = command.log.as_ref().or(command.log_file.as_ref());
    let gate_log = if let Some(gate_id) = selected_log {
        let phase = gate_results
            .iter()
            .rev()
            .find(|results| {
                results
                    .results
                    .iter()
                    .any(|result| result.gate_id == *gate_id)
            })
            .map(|results| results.phase.as_str())
            .ok_or_else(|| anyhow::anyhow!("selected gate has no retained execution"))?;
        if command.log_file.is_some() {
            store.read_gate_log(run.run_id.as_str(), phase, gate_id)?;
            let path = store.gate_log_path(run.run_id.as_str(), phase, gate_id)?;
            Some(GateLogView {
                phase: phase.to_string(),
                gate_id: gate_id.clone(),
                path: Some(
                    path.to_str()
                        .ok_or_else(|| anyhow::anyhow!("retained gate-log path is not UTF-8"))?
                        .to_string(),
                ),
                contents: None,
            })
        } else {
            let bytes = store.read_gate_log(run.run_id.as_str(), phase, gate_id)?;
            Some(GateLogView {
                phase: phase.to_string(),
                gate_id: gate_id.clone(),
                path: None,
                contents: Some(String::from_utf8_lossy(&bytes).into_owned()),
            })
        }
    } else {
        None
    };
    if command.failure {
        gate_results.retain(|results| {
            results.results.iter().any(|result| {
                result.outcome != aos_package_maintenance::workflow::GateOutcome::Success
            })
        });
    }
    let mut completion = run_view_completion("inspect", &store, run, None)?;
    completion.result.data.gate_results = gate_results;
    completion.result.data.gate_log = gate_log;
    if let Some(log) = &completion.result.data.gate_log
        && let Some(path) = &log.path
    {
        completion.result.primary_values = vec![PrimaryValue {
            name: "gateLogPath".to_string(),
            value: path.clone(),
        }];
    }
    if command.failure {
        completion
            .result
            .data
            .values
            .insert("inspectionFocus".to_string(), "failure".to_string());
    }
    CommandCompletion::new(completion.result)
}

pub(super) fn diff_command(
    args: &MaintainArgs,
    command: &crate::options::MaintainDiffArgs,
) -> Result<CommandCompletion> {
    let (store, _) = current_store(args)?;
    let run = resolve_run(&store, &command.run)?;
    let Some(bytes) = store.read_patch(run.run_id.as_str())? else {
        return run_view_completion(
            "diff",
            &store,
            run,
            Some((
                CommandDisposition::ActionRequired,
                "This run has no retained candidate patch yet",
            )),
        );
    };
    let current = materialize::worktree_patch(std::path::Path::new(&run.worktree))?;
    let (bytes, source) = if current.is_empty() || current == bytes {
        (bytes, "retained")
    } else {
        (current, "worktree")
    };
    let patch_digest = aos_core::Sha256Digest::separated("aos.package-update-patch/v1", &bytes);
    let patch = String::from_utf8(bytes).context("candidate patch is not UTF-8")?;
    let plan = store
        .read_plan(run.plan_id.as_str())?
        .ok_or_else(|| anyhow::anyhow!("run plan is unavailable"))?;
    completion(
        "diff",
        CommandDisposition::Success,
        CommandData {
            values: BTreeMap::from([
                ("patchDigest".to_string(), patch_digest.to_string()),
                ("patchSource".to_string(), source.to_string()),
            ]),
            plan: Some(plan),
            run: Some(run),
            patch: (!command.semantic).then_some(patch),
            ..CommandData::default()
        },
        Vec::new(),
        Vec::new(),
        Vec::new(),
    )
}

pub(super) fn abandon_command(
    args: &MaintainArgs,
    command: &crate::options::MaintainRunIdentityArgs,
) -> Result<CommandCompletion> {
    let (store, _) = current_store(args)?;
    let mut run = resolve_run(&store, &command.run)?;
    let _operation_lease = store.acquire_operation_lease(run.plan_id.as_str())?;
    if !run.state.is_terminal() {
        store.transition(
            &mut run,
            aos_package_maintenance::workflow::RunState::Abandoned,
            aos_package_maintenance::workflow::ActorClass::Maintainer,
            state::now_unix()?,
        )?;
    }
    run_view_completion("abandon", &store, run, None)
}

pub(super) fn can_clean_run_state(state: aos_package_maintenance::workflow::RunState) -> bool {
    use aos_package_maintenance::workflow::RunState;

    state.is_terminal()
        || matches!(
            state,
            RunState::PrPublished
                | RunState::AwaitingRemoteAuthorization
                | RunState::MergeEligibleObserved
                | RunState::MergedObserved
        )
}

pub(super) fn clean_command(
    cli: &Cli,
    args: &MaintainArgs,
    command: &crate::options::MaintainCleanArgs,
    printer: &Printer,
) -> Result<CommandCompletion> {
    let (store, coordinates) = current_store(args)?;
    let mut run = resolve_run(&store, &command.run)?;
    let _operation_lease = store.acquire_operation_lease(run.plan_id.as_str())?;
    if run.worktree_cleaned {
        return run_view_completion("clean", &store, run, None);
    }
    if !can_clean_run_state(run.state) {
        let message = if run.state == aos_package_maintenance::workflow::RunState::ReadyForPr {
            "A ready-for-pr run cannot be cleaned before publishing; run `publish-pr` or `abandon` first"
        } else {
            "Only published, merged, or terminal runs can be cleaned"
        };
        return run_view_completion(
            "clean",
            &store,
            run,
            Some((CommandDisposition::ActionRequired, message)),
        );
    }
    if command.confirm.as_deref() != Some(run.run_id.as_str()) {
        let mut preview = run_view_completion(
            "clean",
            &store,
            run.clone(),
            Some((
                CommandDisposition::ActionRequired,
                "Review the exact target and repeat its run ID with --confirm",
            )),
        )?;
        preview.result.next_actions = vec![NextAction {
            label: "Remove the clean managed worktree".to_string(),
            argv: vec![
                "aos".to_string(),
                "maintain".to_string(),
                "clean".to_string(),
                run.run_id.to_string(),
                "--confirm".to_string(),
                run.run_id.to_string(),
            ],
            reason: "cleanup retains the branch and durable evidence".to_string(),
            prerequisites: vec!["clean managed worktree".to_string()],
            effect_class: EffectClass::HumanDecision,
            bound_context: Some(run.plan_digest.to_string()),
        }];
        let preview = CommandCompletion::new(preview.result)?;
        if let Some(stopped) = confirm_or_preview(
            cli,
            args,
            printer,
            command.confirm.as_deref(),
            run.run_id.as_str(),
            "removing managed worktree",
            preview,
        )? {
            return Ok(stopped);
        }
    }
    let status = std::process::Command::new("git")
        .arg("-C")
        .arg(&run.worktree)
        .args(["status", "--porcelain=v2", "-z"])
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        .output()
        .context("checking cleanup worktree")?;
    if !status.status.success() || !status.stdout.is_empty() {
        return run_view_completion(
            "clean",
            &store,
            run,
            Some((
                CommandDisposition::ActionRequired,
                "The managed worktree has uncommitted changes and was not removed",
            )),
        );
    }
    let removed = std::process::Command::new("git")
        .arg("-C")
        .arg(coordinates.root)
        .args(["worktree", "remove"])
        .arg(&run.worktree)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        .output()
        .context("removing managed maintenance worktree")?;
    if !removed.status.success() {
        let stderr = String::from_utf8_lossy(&removed.stderr);
        anyhow::bail!(
            "Git refused to remove the managed worktree: {}",
            stderr.trim().chars().take(2048).collect::<String>()
        );
    }
    run.worktree_cleaned = true;
    run.updated_at_unix = state::now_unix()?;
    store.write_run(&run)?;
    run_view_completion("clean", &store, run, None)
}


pub(super) async fn run_command(
    cli: &Cli,
    args: &MaintainArgs,
    command: &crate::options::MaintainRunArgs,
    confinement: &dyn super::confinement::ConfinementProvider,
    printer: &Printer,
    stream: &JsonlStream,
) -> Result<CommandCompletion> {
    use aos_core::Sha256Digest;
    use aos_package_maintenance::presentation::MaintainCommandResult;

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
            &store,
            &plan,
            &mut run,
            confinement,
            cli.verbose,
            cli.quiet,
            printer,
            stream,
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
        let gates =
            match execute_gates_with_journal(&store, &plan, &mut run, confinement, printer, stream, false) {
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
