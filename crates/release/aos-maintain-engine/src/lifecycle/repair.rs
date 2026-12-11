//! Repair-adapter proposal and confirmed repair application handlers.
//!
//! Mediates between untrusted repair adapters and the trusted mutation gateway:
//! proposals are stored for human review before `--confirm` applies the exact
//! patch digest and re-runs quick validation gates.

use anyhow::Result;
use aos_cli_ui::output::Printer;
use aos_core::Sha256Digest;
use aos_package_maintenance::agent::AgentResultDisposition;
use aos_package_maintenance::presentation::{
    CommandCompletion, CommandDisposition, EffectClass, NextAction, PrimaryValue,
};
use aos_package_maintenance::workflow::{ActorClass, RunState};

use crate::options::{Cli, MaintainAgentMode, MaintainArgs};

use super::super::render::agent_result_disposition_name;
use super::super::{
    JsonlStream, current_store, repair, require_frozen_controller, resolve_run,
    run_view_completion, state,
};
use super::execute_gates_with_journal;

pub(crate) async fn repair_command(
    cli: &Cli,
    args: &MaintainArgs,
    command: &crate::options::MaintainRepairArgs,
    confinement: &dyn crate::confinement::ConfinementProvider,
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

    if let Some(confirmation) = command.confirm.as_deref() {
        return confirm_pending_repair(
            RepairConfirmContext {
                cli,
                store: &store,
                plan: &plan,
                confinement,
                printer,
                stream,
            },
            &mut run,
            confirmation,
        );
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
        match propose_with_journal(&store, &plan, &run, adapter, confinement).await? {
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
    let task_digest = Sha256Digest::of_canonical(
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

struct RepairConfirmContext<'a> {
    cli: &'a Cli,
    store: &'a state::StateStore,
    plan: &'a aos_package_maintenance::plan::PackageUpdatePlanV1,
    confinement: &'a dyn crate::confinement::ConfinementProvider,
    printer: &'a Printer,
    stream: &'a JsonlStream,
}

fn confirm_pending_repair(
    ctx: RepairConfirmContext<'_>,
    run: &mut aos_package_maintenance::run::PackageUpdateRunV1,
    confirmation: &str,
) -> Result<CommandCompletion> {
    let RepairConfirmContext {
        cli,
        store,
        plan,
        confinement,
        printer,
        stream,
    } = ctx;
    let Some(proposal) = repair::pending(store, run)? else {
        return run_view_completion(
            "repair",
            store,
            run.clone(),
            Some((
                CommandDisposition::ActionRequired,
                "No retained repair proposal is awaiting confirmation",
            )),
        );
    };
    let request = proposal
        .proposal_digest
        .ok_or_else(|| anyhow::anyhow!("repair proposal digest is unavailable"))?;
    let intent = store.effect_intent(run, "accept-repair", ActorClass::Maintainer, request)?;
    let accepted = repair::accept(
        &repair::AcceptRepairRequest {
            store,
            plan,
            proposal: &proposal,
            confirmation,
            confinement,
            verbose: cli.verbose,
            quiet: cli.quiet,
        },
        run,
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
        run,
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
                store,
                run.clone(),
                Some((CommandDisposition::ActionRequired, &format!("{error:#}"))),
            );
        }
    };
    let gates = execute_gates_with_journal(store, plan, run, confinement, printer, stream, false);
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
        store,
        run.clone(),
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
    CommandCompletion::new(completion.result)
}

async fn propose_with_journal(
    store: &state::StateStore,
    plan: &aos_package_maintenance::plan::PackageUpdatePlanV1,
    run: &aos_package_maintenance::run::PackageUpdateRunV1,
    adapter: &std::path::Path,
    confinement: &dyn crate::confinement::ConfinementProvider,
) -> Result<Result<repair::Proposal>> {
    let request =
        Sha256Digest::of_canonical(aos_package_maintenance::PACKAGE_UPDATE_PLAN_V1, plan)?;
    let intent = store.effect_intent(
        run,
        "invoke-repair-adapter",
        ActorClass::Controller,
        request,
    )?;
    let proposed = repair::propose(store, plan, run, adapter, confinement).await;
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
        run,
        "invoke-repair-adapter",
        ActorClass::Controller,
        intent,
        outcome,
        output,
    )?;
    Ok(proposed)
}
