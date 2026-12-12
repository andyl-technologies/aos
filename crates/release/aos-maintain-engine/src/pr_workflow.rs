//! Pull-request preparation, publication, remote observation, and release handoff.

use anyhow::Result;
use aos_cli_ui::output::Printer;
use aos_core::Sha256Digest;
use aos_package_maintenance::presentation::{
    CommandCompletion, CommandDisposition, EffectClass, NextAction, PrimaryValue, PullRequestDraft,
};
use aos_package_maintenance::workflow::ActorClass;

use crate::options::{Cli, MaintainArgs};

use super::lifecycle::confirm_or_preview;
use super::render::risk_name;
use super::{
    current_store, inventory, readiness, remote, require_frozen_controller, resolve_run,
    run_view_completion, state,
};

pub(super) fn prepare_pr_command(
    args: &MaintainArgs,
    command: &crate::options::MaintainRunIdentityArgs,
) -> Result<CommandCompletion> {
    let (store, coordinates) = current_store(args)?;
    let mut run = resolve_run(&store, &command.run)?;
    let plan = store
        .read_plan(run.plan_id.as_str())?
        .ok_or_else(|| anyhow::anyhow!("run plan is unavailable"))?;

    // Only the final-gated -> ready-for-pr transition writes local state; it
    // runs under the frozen controller and the plan's operation lease like
    // every other controller transition.
    let _operation_lease = if run.state == aos_package_maintenance::workflow::RunState::FinalGated {
        require_frozen_controller(&plan)?;
        Some(store.acquire_operation_lease(plan.plan_id.as_str())?)
    } else {
        None
    };
    let candidate = match readiness::mark_ready(&store, &plan, &mut run) {
        Ok(candidate) => candidate,
        Err(error) => {
            return run_view_completion(
                "prepare-pr",
                &store,
                run,
                Some((CommandDisposition::ActionRequired, &format!("{error:#}"))),
            );
        }
    };

    let draft = pull_request_draft(&coordinates, &plan, &run, &candidate)?;
    let mut completion = run_view_completion("prepare-pr", &store, run, None)?;
    completion.result.data.pull_request = Some(draft);
    completion.result.primary_values.push(PrimaryValue {
        name: "gateResultsDigest".to_string(),
        value: candidate.gate_results_digest.to_string(),
    });
    CommandCompletion::new(completion.result)
}

/// Renders the exact pull-request text and identities for a verified candidate.
///
/// The draft depends only on the plan, run, verified check results, and the
/// repository's default branch, so `prepare-pr` and `publish-pr` render
/// identical drafts for one candidate.
fn pull_request_draft(
    coordinates: &inventory::RepositoryCoordinates,
    plan: &aos_package_maintenance::plan::PackageUpdatePlanV1,
    run: &aos_package_maintenance::run::PackageUpdateRunV1,
    candidate: &readiness::CompletedCandidate,
) -> Result<PullRequestDraft> {
    let gate_results_digest = candidate.gate_results_digest;
    let head = run
        .candidate_commit
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("candidate commit is unavailable"))?;
    let base_branch = remote::default_branch(coordinates)?;
    let changes = plan
        .units
        .iter()
        .map(|unit| {
            format!(
                "- `{}`: `{}` -> `{}`",
                unit.unit_id, unit.current_package_version, unit.target_package_version
            )
        })
        .collect::<Vec<_>>()
        .join("\n");
    let title = if let Ok(unit) = plan.single_unit() {
        format!(
            "pkg: update {} to {}",
            unit.unit_id, unit.target_package_version
        )
    } else {
        format!(
            "pkg: update {} cohort",
            plan.cohort
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("campaign has no cohort identity"))?
        )
    };
    let expedite_line = plan
        .expedite_reason
        .as_deref()
        .map(|reason| format!("- Expedited (`minimumAgeDays` bypassed): {reason}\n"))
        .unwrap_or_default();
    let body = format!(
        "## Package update\n\n{changes}\n\n- Units: {}\n- Components: {}\n- Risk: `{}`\n{expedite_line}- Sources: {} resolved and hashed\n- Deterministic attempts: 1\n- Accepted repair attempts: {}\n- Quick gates: {}/{} passed\n- Final gates: {}/{} passed\n- Candidate commit: `{}`\n- Final gate results: `{}`\n\n## Review\n\n- [ ] Review the package and source changes\n- [ ] Confirm required package-owner or specialist review\n- [ ] Confirm remote contributor authorization and protected checks\n",
        plan.units.len(),
        plan.units
            .iter()
            .map(|unit| unit.component_targets.len())
            .sum::<usize>(),
        risk_name(plan.risk),
        candidate.materialization.sources.len(),
        run.attempt,
        candidate.quick_gates.results.len(),
        candidate.quick_gates.results.len(),
        candidate.final_gates.results.len(),
        candidate.final_gates.results.len(),
        head.value,
        gate_results_digest,
    );
    Ok(PullRequestDraft {
        branch: run.branch.clone(),
        base_branch,
        title,
        body,
        head: head.value.clone(),
        gate_results_digest,
    })
}

pub(super) fn parse_expected_remote_head(
    run: &aos_package_maintenance::run::PackageUpdateRunV1,
    value: &str,
) -> Result<Option<String>> {
    if value == "absent" {
        return Ok(None);
    }
    let object = aos_package_maintenance::envelope::GitObjectId {
        algorithm: run.base_commit.algorithm,
        value: value.to_string(),
    };
    object.validate()?;
    Ok(Some(object.value))
}

pub(super) async fn publish_pr_command(
    cli: &Cli,
    args: &MaintainArgs,
    command: &crate::options::MaintainPublishPrArgs,
    printer: &Printer,
) -> Result<CommandCompletion> {
    let (store, coordinates) = current_store(args)?;
    let mut run = resolve_run(&store, &command.run)?;
    let plan = store
        .read_plan(run.plan_id.as_str())?
        .ok_or_else(|| anyhow::anyhow!("run plan is unavailable"))?;
    require_frozen_controller(&plan)?;
    let _operation_lease = store.acquire_operation_lease(plan.plan_id.as_str())?;
    if !matches!(
        run.state,
        aos_package_maintenance::workflow::RunState::ReadyForPr
            | aos_package_maintenance::workflow::RunState::PrPublished
            | aos_package_maintenance::workflow::RunState::AwaitingRemoteAuthorization
    ) {
        return run_view_completion(
            "publish-pr",
            &store,
            run,
            Some((
                CommandDisposition::ActionRequired,
                "Only a candidate prepared with `prepare-pr` may be published",
            )),
        );
    }
    let candidate = readiness::completed_candidate(&store, &plan.plan_id, &run)?;
    let draft = pull_request_draft(&coordinates, &plan, &run, &candidate)?;
    if let Some(publication) = store.read_publication(run.run_id.as_str())? {
        verify_retained_publication(&publication, &draft)?;
        return finalize_published_pr(&store, &mut run, draft, publication);
    }

    let expected = parse_expected_remote_head(&run, &command.expected_remote_head)?;
    let request_digest = remote::publication_request_digest(
        &coordinates,
        &run,
        &draft,
        expected.as_deref(),
        &command.token_env,
    )?;
    let request_digest_text = request_digest.to_string();
    if command.confirm.as_deref() != Some(request_digest_text.as_str()) {
        let preview = build_publish_preview(&store, &run, &draft, command, &request_digest_text)?;
        if let Some(stopped) = confirm_or_preview(
            cli,
            args,
            printer,
            command.confirm.as_deref(),
            &request_digest_text,
            "publishing branch and pull request",
            preview,
        )? {
            return Ok(stopped);
        }
    }

    let published = execute_and_record_publish(
        &store,
        &coordinates,
        &run,
        &draft,
        expected.as_deref(),
        &command.token_env,
        request_digest,
    )
    .await?;
    let publication = match published {
        Ok(publication) => publication,
        Err(error) => {
            return run_view_completion(
                "publish-pr",
                &store,
                run,
                Some((CommandDisposition::OperationFailed, &format!("{error:#}"))),
            );
        }
    };
    if store.read_publication(run.run_id.as_str())?.is_none() {
        store.write_publication(&publication, draft.gate_results_digest)?;
    }
    finalize_published_pr(&store, &mut run, draft, publication)
}

fn verify_retained_publication(
    publication: &aos_package_maintenance::remote::PullRequestPublicationV2,
    draft: &PullRequestDraft,
) -> Result<()> {
    if publication.head.value != draft.head
        || publication.branch != draft.branch
        || publication.base_branch != draft.base_branch
        || publication.gate_results_digest != draft.gate_results_digest
    {
        anyhow::bail!("retained publication disagrees with the current exact candidate");
    }
    Ok(())
}

fn build_publish_preview(
    store: &state::StateStore,
    run: &aos_package_maintenance::run::PackageUpdateRunV1,
    draft: &PullRequestDraft,
    command: &crate::options::MaintainPublishPrArgs,
    request_digest_text: &str,
) -> Result<CommandCompletion> {
    let mut preview = run_view_completion(
        "publish-pr",
        store,
        run.clone(),
        Some((
            CommandDisposition::ActionRequired,
            "Review and confirm the exact remote branch and pull-request effect",
        )),
    )?;
    preview.result.data.pull_request = Some(draft.clone());
    preview.result.primary_values.push(PrimaryValue {
        name: "publicationRequestDigest".to_string(),
        value: request_digest_text.to_string(),
    });
    preview.result.next_actions = vec![NextAction {
        label: "Publish this exact branch and pull request".to_string(),
        argv: vec![
            "aos".to_string(),
            "maintain".to_string(),
            "publish-pr".to_string(),
            run.run_id.to_string(),
            "--expected-remote-head".to_string(),
            command.expected_remote_head.clone(),
            "--token-env".to_string(),
            command.token_env.clone(),
            "--confirm".to_string(),
            request_digest_text.to_string(),
        ],
        reason: "the confirmation binds the remote, ref, expected prior head, candidate, evidence, and PR text".to_string(),
        prerequisites: vec![format!(
            "load a GitHub token with branch-write and pull-request access into {}",
            command.token_env
        )],
        effect_class: EffectClass::RemoteMutation,
        bound_context: Some(request_digest_text.to_string()),
    }];
    CommandCompletion::new(preview.result)
}

async fn execute_and_record_publish(
    store: &state::StateStore,
    coordinates: &inventory::RepositoryCoordinates,
    run: &aos_package_maintenance::run::PackageUpdateRunV1,
    draft: &PullRequestDraft,
    expected: Option<&str>,
    token_env: &str,
    request_digest: Sha256Digest,
) -> Result<Result<aos_package_maintenance::remote::PullRequestPublicationV2>> {
    let intent = store.effect_intent(
        run,
        "publish-pull-request",
        ActorClass::Maintainer,
        request_digest,
    )?;
    let published = remote::publish(coordinates, run, draft, expected, token_env).await;
    let (outcome, output) = match &published {
        Ok(publication) => (
            aos_package_maintenance::workflow::GateOutcome::Success,
            Some(Sha256Digest::of_canonical(
                aos_package_maintenance::PACKAGE_UPDATE_PR_PUBLICATION_V2,
                publication,
            )?),
        ),
        Err(_) => (
            aos_package_maintenance::workflow::GateOutcome::Failure,
            None,
        ),
    };
    store.effect_result(
        run,
        "publish-pull-request",
        ActorClass::Maintainer,
        intent,
        outcome,
        output,
    )?;
    Ok(published)
}

fn finalize_published_pr(
    store: &state::StateStore,
    run: &mut aos_package_maintenance::run::PackageUpdateRunV1,
    draft: PullRequestDraft,
    publication: aos_package_maintenance::remote::PullRequestPublicationV2,
) -> Result<CommandCompletion> {
    advance_published_state(store, run)?;
    let mut completion = run_view_completion("publish-pr", store, run.clone(), None)?;
    completion.result.data.pull_request = Some(draft);
    completion.result.data.publication = Some(publication.clone());
    completion.result.primary_values.push(PrimaryValue {
        name: "pullRequestUrl".to_string(),
        value: publication.pull_request_url,
    });
    CommandCompletion::new(completion.result)
}

fn advance_published_state(
    store: &state::StateStore,
    run: &mut aos_package_maintenance::run::PackageUpdateRunV1,
) -> Result<()> {
    if run.state == aos_package_maintenance::workflow::RunState::ReadyForPr {
        store.transition(
            run,
            aos_package_maintenance::workflow::RunState::PrPublished,
            aos_package_maintenance::workflow::ActorClass::Maintainer,
            state::now_unix()?,
        )?;
    }
    if run.state == aos_package_maintenance::workflow::RunState::PrPublished {
        store.transition(
            run,
            aos_package_maintenance::workflow::RunState::AwaitingRemoteAuthorization,
            aos_package_maintenance::workflow::ActorClass::Controller,
            state::now_unix()?,
        )?;
    }
    Ok(())
}

pub(super) async fn observe_pr_command(
    args: &MaintainArgs,
    command: &crate::options::MaintainObservePrArgs,
) -> Result<CommandCompletion> {
    let (store, coordinates) = current_store(args)?;
    let mut run = resolve_run(&store, &command.run)?;
    let plan = store
        .read_plan(run.plan_id.as_str())?
        .ok_or_else(|| anyhow::anyhow!("run plan is unavailable"))?;
    require_frozen_controller(&plan)?;
    let _operation_lease = store.acquire_operation_lease(plan.plan_id.as_str())?;
    if !matches!(
        run.state,
        aos_package_maintenance::workflow::RunState::AwaitingRemoteAuthorization
            | aos_package_maintenance::workflow::RunState::MergeEligibleObserved
            | aos_package_maintenance::workflow::RunState::MergedObserved
            | aos_package_maintenance::workflow::RunState::ReleaseHandoff
    ) {
        return run_view_completion(
            "observe-pr",
            &store,
            run,
            Some((
                CommandDisposition::ActionRequired,
                "Publish the exact candidate before observing remote authorization",
            )),
        );
    }
    let publication = store
        .read_publication(run.run_id.as_str())?
        .ok_or_else(|| anyhow::anyhow!("run publication is unavailable"))?;
    let authorization_check = remote::resolve_authorization_check(
        &coordinates.root,
        command.authorization_check.as_deref(),
    )?;
    let observation =
        match remote::observe(&publication, &authorization_check, &command.token_env).await {
            Ok(observation) => observation,
            Err(error) => {
                return run_view_completion(
                    "observe-pr",
                    &store,
                    run,
                    Some((CommandDisposition::OperationFailed, &format!("{error:#}"))),
                );
            }
        };
    store.write_remote_observation(&observation)?;
    if run.state == aos_package_maintenance::workflow::RunState::AwaitingRemoteAuthorization
        && observation.is_qualified_merge()
    {
        store.transition(
            &mut run,
            aos_package_maintenance::workflow::RunState::MergedObserved,
            aos_package_maintenance::workflow::ActorClass::RemoteObservation,
            state::now_unix()?,
        )?;
    } else if run.state == aos_package_maintenance::workflow::RunState::AwaitingRemoteAuthorization
        && observation.is_merge_eligible()
    {
        store.transition(
            &mut run,
            aos_package_maintenance::workflow::RunState::MergeEligibleObserved,
            aos_package_maintenance::workflow::ActorClass::RemoteObservation,
            state::now_unix()?,
        )?;
    }
    if run.state == aos_package_maintenance::workflow::RunState::MergeEligibleObserved
        && observation.merged
    {
        store.transition(
            &mut run,
            aos_package_maintenance::workflow::RunState::MergedObserved,
            aos_package_maintenance::workflow::ActorClass::RemoteObservation,
            state::now_unix()?,
        )?;
    }
    let waiting_message = if observation.mergeable_computing {
        format!(
            "GitHub is still computing pull-request mergeability (`mergeable: null`); re-run `aos maintain observe-pr {}` shortly",
            run.run_id
        )
    } else if !observation.mergeable && !observation.merged {
        "Pull request is currently reported not mergeable by GitHub; check conflicts or base branch state"
            .to_string()
    } else {
        "The exact head is still waiting for authorization, successful checks, and approval"
            .to_string()
    };
    let disposition = if observation.is_merge_eligible() || observation.is_qualified_merge() {
        None
    } else {
        Some((CommandDisposition::ActionRequired, waiting_message.as_str()))
    };
    let mut completion = run_view_completion("observe-pr", &store, run, disposition)?;
    completion.result.data.values.insert(
        "mergeable".to_string(),
        observation.mergeability_status().to_string(),
    );
    completion
        .result
        .data
        .values
        .insert("authorizationCheck".to_string(), authorization_check);
    completion.result.data.publication = Some(publication);
    completion.result.data.remote_observation = Some(observation);
    CommandCompletion::new(completion.result)
}

pub(super) fn handoff_command(
    cli: &Cli,
    args: &MaintainArgs,
    command: &crate::options::MaintainHandoffArgs,
    printer: &Printer,
) -> Result<CommandCompletion> {
    let (store, _) = current_store(args)?;
    let mut run = resolve_run(&store, &command.run)?;
    let plan = store
        .read_plan(run.plan_id.as_str())?
        .ok_or_else(|| anyhow::anyhow!("run plan is unavailable"))?;
    require_frozen_controller(&plan)?;
    let _operation_lease = store.acquire_operation_lease(plan.plan_id.as_str())?;
    if run.state == aos_package_maintenance::workflow::RunState::ReleaseHandoff {
        return run_view_completion("handoff", &store, run, None);
    }
    if run.state != aos_package_maintenance::workflow::RunState::MergedObserved {
        return run_view_completion(
            "handoff",
            &store,
            run,
            Some((
                CommandDisposition::ActionRequired,
                "A protected exact merge must be observed before release handoff",
            )),
        );
    }
    let observation = store
        .read_remote_observation(run.run_id.as_str())?
        .ok_or_else(|| anyhow::anyhow!("merged run has no remote observation"))?;
    let merge_commit = observation
        .merge_commit
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("merged observation has no merge commit"))?
        .value
        .clone();
    if command.confirm.as_deref() != Some(merge_commit.as_str()) {
        let mut preview = run_view_completion(
            "handoff",
            &store,
            run.clone(),
            Some((
                CommandDisposition::ActionRequired,
                "Confirm the exact observed protected merge commit for release handoff",
            )),
        )?;
        preview.result.data.remote_observation = Some(observation);
        preview.result.next_actions = vec![NextAction {
            label: "Record release identity handoff".to_string(),
            argv: vec![
                "aos".to_string(),
                "maintain".to_string(),
                "handoff".to_string(),
                run.run_id.to_string(),
                "--confirm".to_string(),
                merge_commit.clone(),
            ],
            reason: "this records identity for the independent release workflow; it does not publish artifacts".to_string(),
            prerequisites: vec!["review the exact protected merge identity".to_string()],
            effect_class: EffectClass::HumanDecision,
            bound_context: Some(merge_commit.clone()),
        }];
        let preview = CommandCompletion::new(preview.result)?;
        if let Some(stopped) = confirm_or_preview(
            cli,
            args,
            printer,
            command.confirm.as_deref(),
            &merge_commit,
            "recording release handoff",
            preview,
        )? {
            return Ok(stopped);
        }
    }
    store.transition(
        &mut run,
        aos_package_maintenance::workflow::RunState::ReleaseHandoff,
        aos_package_maintenance::workflow::ActorClass::Maintainer,
        state::now_unix()?,
    )?;
    run_view_completion("handoff", &store, run, None)
}
