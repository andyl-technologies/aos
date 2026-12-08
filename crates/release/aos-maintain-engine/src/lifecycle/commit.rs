//! Candidate acceptance, maintainer worktree adoption, and local Git commit handlers.
//!
//! Enforces digest-bound human confirmation before accepting a quick-gated
//! candidate, adopting manual worktree edits as a new attempt, or recording a
//! local Git commit.

use anyhow::Result;
use aos_cli_ui::output::Printer;
use aos_core::Sha256Digest;
use aos_package_maintenance::presentation::{
    CommandCompletion, CommandDisposition, EffectClass, NextAction, PrimaryValue,
};
use aos_package_maintenance::run::{AttemptOrigin, RepairAttemptV1};
use aos_package_maintenance::workflow::{ActorClass, RunState};

use crate::options::{Cli, MaintainArgs};

use super::super::{
    current_store, git, materialize, require_frozen_controller, resolve_run, run_view_completion,
    state,
};
use super::{confirm_or_preview, stopped_run_completion};

pub(crate) fn accept_command(
    cli: &Cli,
    args: &MaintainArgs,
    command: &crate::options::MaintainAcceptArgs,
    confinement: &dyn crate::confinement::ConfinementProvider,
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
    if run.state == RunState::CandidateAccepted {
        return run_view_completion("accept", &store, run, None);
    }
    if run.state != RunState::QuickGated {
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
        RunState::CandidateAccepted,
        ActorClass::Maintainer,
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
    confinement: &dyn crate::confinement::ConfinementProvider,
    printer: &Printer,
) -> Result<CommandCompletion> {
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
    let candidate_digest = Sha256Digest::separated("aos.package-update-patch/v1", &patch);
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

pub(crate) fn commit_command(
    cli: &Cli,
    args: &MaintainArgs,
    command: &crate::options::MaintainCommitArgs,
    printer: &Printer,
) -> Result<CommandCompletion> {
    let (store, _) = current_store(args)?;
    let mut run = resolve_run(&store, &command.run)?;
    if run.state == RunState::Committed {
        return run_view_completion("commit", &store, run, None);
    }
    if run.state != RunState::CandidateAccepted {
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
