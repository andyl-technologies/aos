//! `aos maintain release run`: unified 6-stage resumable release driver.
//!
//! Executes the canonical release pipeline end-to-end across six durable
//! stages backed by `<work>/state.sqlite` and one exported
//! `<work>/journal.jsonl`:
//!
//! ```text
//! plan -> build -> sign -> publish -> verify -> promote
//! ```
//!
//! On interruption (`SIGKILL`, network fault, or operator wait gate),
//! rerunning `aos maintain release run` automatically cleans up orphaned
//! `.tmp-*` staging directories, reloads settled item checkpoints from
//! `<work>/state.sqlite`, and resumes without re-signing or re-uploading
//! already-settled artifacts.

use std::time::SystemTime;

use anyhow::{Context as _, Result, bail};
use aos_cli_ui::output::Printer;
use aos_nix::NixRunner;
use aos_release_format::digest::Sha256Digest;
use aos_release_format::plan::PlannedDestination;

use super::super::config::MaintainerConfig;
use super::super::tooling::ToolingEnvironment;
use super::planner::{self, Next, Options, Step};
use super::state_db::{CheckpointStatus, ItemCheckpoint, ReleaseStage, StageStatus, StateDb};
use super::steps::{self, Driver};
use super::{Session, advance, emergency, halt, new, observe, print_waiting, revert, status};
use crate::options::{ReleaseNewArgs, ReleaseRunArgs};

/// Upper bound on steps executed per destination in one `run` invocation.
const MAX_STEPS_PER_DESTINATION: usize = 512;

/// Executes the 6-stage resumable release state machine end-to-end.
///
/// When `--version` is given and no frozen plan exists yet, executes Stage 1
/// (`plan`) first; otherwise automatically resumes the active release (or
/// `--work`) from `<work>/state.sqlite`.
///
/// # Errors
///
/// Returns an error if tooling closure validation fails, planning or any stage
/// step fails, a destination is halted, or ledger persistence fails.
pub(super) async fn run(args: &ReleaseRunArgs, nix: &NixRunner, printer: &Printer) -> Result<()> {
    ToolingEnvironment::require()?;

    let explicit_tier = args
        .tier
        .as_deref()
        .map(str::parse::<aos_release_format::registry::RegistryTier>)
        .transpose()?;

    // Stage 1: Plan (when starting a new release via --version or a prepared
    // `revert --prepare-only` work directory).
    let mut effective_work = args.work.clone();
    let bootstrap_plan = if let Some(version) = &args.version {
        let (_, config) = MaintainerConfig::load_with_tier(args.config.as_deref(), explicit_tier)?;
        let registry = args
            .registry
            .clone()
            .unwrap_or_else(|| config.registry.clone());
        let parsed = aos_release_format::version::ReleaseVersion::parse(version)?;
        let id = args
            .release_id
            .clone()
            .unwrap_or_else(|| parsed.release_id().to_string());
        let resolved_work = effective_work
            .clone()
            .unwrap_or_else(|| config.work_root.join(&id));
        effective_work = Some(resolved_work.clone());
        Some((registry, version.clone(), Some(id), resolved_work))
    } else if let Some(work_dir) = &args.work
        && !work_dir.join("plan.json").is_file()
        && work_dir.join("revert.json").is_file()
    {
        let record = revert::read_revert_record(&work_dir.join("revert.json"))?;
        let registry = args.registry.clone().unwrap_or(record.registry);
        Some((
            registry,
            record.target_version,
            Some(record.target_release_id),
            work_dir.clone(),
        ))
    } else {
        None
    };

    if let Some((registry, version, release_id, resolved_work)) = bootstrap_plan
        && !resolved_work.join("plan.json").is_file()
    {
        printer.info("Stage 1/6 [plan]: freezing release plan...");
        new::run(
            &ReleaseNewArgs {
                registry,
                tier: args.tier.clone(),
                hub: args.hub.clone(),
                version,
                release_id,
                images: args.images.clone(),
                packages_only: args.packages_only,
                branch_prefix: args.branch_prefix.clone(),
                override_dir: args.override_dir.clone(),
                first_release: args.first_release,
                source_registry: args.source_registry.clone(),
                request_only: false,
                work: Some(resolved_work),
                config: args.config.clone(),
            },
            nix,
            printer,
        )
        .await?;
    }

    let mut session = Session::open_with_hub_and_tier(
        args.config.as_deref(),
        effective_work.as_deref(),
        args.hub.as_deref(),
        explicit_tier,
    )?;
    session.direct_upload = args.direct_upload.options();
    session.read_back_policy = advance::read_back_policy(args.verify_all_objects);
    session.no_delta_reuse = args.no_delta_reuse;

    let cleaned = session.work.cleanup_orphaned_staging()?;
    if cleaned > 0 {
        printer.info(&format!(
            "Cleaned {cleaned} orphaned .tmp-* staging director(y/ies) before resuming"
        ));
    }

    let plan_digest = Sha256Digest::of_bytes(&session.plan_bytes);
    let mut db = StateDb::open_or_init(
        &session.work.state_db(),
        &session.plan,
        plan_digest,
        &session.index.created_at,
    )?;

    // Sync any pre-existing legacy journal into state.sqlite + single journal.jsonl.
    if let Some((_, existing_journal)) = session.work.latest_journal(&session.plan)? {
        db.ingest_and_export_journal(
            &session.plan,
            &existing_journal.entries,
            &session.work.journal(),
        )?;
        session
            .work
            .record_latest_journal(&session.work.journal())?;
    }

    advance::warn_on_config_drift(&session, printer)?;
    if let Some(directory) = &args.override_dir
        && session.plan.profile_overrides.is_empty()
    {
        advance::refreeze_with_override(&session, directory, nix, printer)?;
        session = Session::open_with_hub_and_tier(
            args.config.as_deref(),
            effective_work.as_deref(),
            args.hub.as_deref(),
            explicit_tier,
        )?;
        session.direct_upload = args.direct_upload.options();
        session.read_back_policy = advance::read_back_policy(args.verify_all_objects);
        session.no_delta_reuse = args.no_delta_reuse;
        let updated_digest = Sha256Digest::of_bytes(&session.plan_bytes);
        db = StateDb::open_or_init(
            &session.work.state_db(),
            &session.plan,
            updated_digest,
            &session.index.created_at,
        )?;
    }

    let targets: Vec<PlannedDestination> = match &args.to {
        Some(name) => vec![session.destination(name)?.clone()],
        None => status::ordered(&session.plan.destinations)
            .into_iter()
            .cloned()
            .collect(),
    };
    if targets.is_empty() {
        bail!("release plan contains no destinations to run");
    }

    if args.emergency_override {
        let reason = args
            .emergency_reason
            .as_deref()
            .context("--emergency-override requires --emergency-reason")?;
        let justification = args
            .emergency_justification
            .as_deref()
            .context("--emergency-override requires --emergency-justification")?;
        let override_target = match args.to.as_deref() {
            Some(name) => name,
            None if targets.len() == 1 => targets[0].name.as_str(),
            None => {
                let names = targets
                    .iter()
                    .map(|dest| dest.name.as_str())
                    .collect::<Vec<_>>()
                    .join(", ");
                bail!(
                    "--emergency-override requires --to <destination> when the release plan has \
                     multiple destinations ({names})"
                );
            }
        };
        // Drop db handle briefly while emergency::record_for_session commits cleanly.
        drop(db);
        emergency::record_for_session(
            &session,
            override_target,
            reason,
            justification,
            args.yes,
            printer,
        )?;
        db = StateDb::open_or_init(
            &session.work.state_db(),
            &session.plan,
            Sha256Digest::of_bytes(&session.plan_bytes),
            &session.index.created_at,
        )?;
    }

    let driver = Driver {
        session: &session,
        nix: Some(nix),
        printer,
    };

    for destination in &targets {
        if let Some(ring) = args.ring
            && (ring == 0 || usize::from(ring) > destination.rings.len())
        {
            bail!(
                "{} has rings 1..={}; --ring {ring} is outside the plan",
                destination.name,
                destination.rings.len()
            );
        }
        if args.stop_after_upload {
            let prior_state = session
                .work
                .latest_journal(&session.plan)?
                .and_then(|(_, journal)| journal.summary.state_of(&destination.name));
            advance::require_unpublished_upload_target(prior_state, &destination.name)?;
        }

        let outcome = drive_destination(
            &driver,
            &mut db,
            destination,
            DriveOptions {
                accept_transaction: args.accept_transaction,
                ring: args.ring,
                stop_after_upload: args.stop_after_upload,
                stage_revision: args.stage_revision,
            },
        )
        .await?;

        match outcome {
            DriveOutcome::Done(message) => {
                printer.success(&message);
            }
            DriveOutcome::Waiting(instruction) => {
                print_waiting(printer, &instruction);
                return Ok(());
            }
            DriveOutcome::UploadedCandidate => {
                return Ok(());
            }
        }
    }

    Ok(())
}

/// Per-destination execution options shared by `run` and `advance`.
#[derive(Clone, Copy, Debug)]
pub(super) struct DriveOptions {
    pub(super) accept_transaction: bool,
    pub(super) ring: Option<u16>,
    pub(super) stop_after_upload: bool,
    pub(super) stage_revision: Option<u64>,
}

/// Outcome of driving one destination until completion or a human gate.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) enum DriveOutcome {
    /// Destination completed (or reached `--ring N`).
    Done(String),
    /// Human intervention, review, signature share, soak window, or halt gate.
    Waiting(String),
    /// Stopped after immutable upload (`--stop-after-upload`).
    UploadedCandidate,
}

/// Drives one destination through the 6-stage state machine while recording
/// atomic stage transitions, resumable item checkpoints, and the single
/// exported `<work>/journal.jsonl` in `<work>/state.sqlite`.
///
/// # Errors
///
/// Returns an error if any leaf step fails, state fails to progress across
/// iterations, or SQLite ledger persistence fails.
pub(super) async fn drive_destination(
    driver: &Driver<'_>,
    db: &mut StateDb,
    destination: &PlannedDestination,
    drive: DriveOptions,
) -> Result<DriveOutcome> {
    let session = driver.session;
    let printer = driver.printer;
    let plan_digest = Sha256Digest::of_bytes(&session.plan_bytes).to_string();

    let mut previous: Option<Step> = None;
    for _ in 0..MAX_STEPS_PER_DESTINATION {
        let observation = observe::release(session)?;
        if let Some((_, journal)) = &observation.journal {
            db.ingest_and_export_journal(&session.plan, &journal.entries, &session.work.journal())?;
            session
                .work
                .record_latest_journal(&session.work.journal())?;
        }

        let facts = observe::destination(session, &observation, destination)?;
        let options = Options {
            accept_transaction: drive.accept_transaction,
            ring_limit: drive.ring,
            allow_uploaded_candidate: drive.stop_after_upload,
            now: SystemTime::now(),
        };

        match planner::next(&observation.release, &facts, &options)? {
            Next::Run(Step::Publish) if drive.stop_after_upload => {
                let item_key = checkpoint_key(&Step::Publish, &destination.name);
                db.record_stage_transition(
                    ReleaseStage::Publish,
                    Some(&destination.name),
                    StageStatus::InProgress,
                    &plan_digest,
                    "upload immutable candidate",
                    &steps::now(),
                )?;
                db.upsert_checkpoint(&ItemCheckpoint {
                    stage: ReleaseStage::Publish,
                    item_key: &item_key,
                    status: CheckpointStatus::InProgress,
                    input_digest: &plan_digest,
                    output_digest: None,
                    detail: "uploading immutable candidate",
                    updated_at: &steps::now(),
                })?;
                steps::publish_destination(
                    session,
                    destination,
                    &observation,
                    true,
                    drive.stage_revision,
                    printer,
                )
                .await?;
                db.upsert_checkpoint(&ItemCheckpoint {
                    stage: ReleaseStage::Publish,
                    item_key: &item_key,
                    status: CheckpointStatus::Settled,
                    input_digest: &plan_digest,
                    output_digest: None,
                    detail: "uploaded immutable candidate",
                    updated_at: &steps::now(),
                })?;
                db.record_stage_transition(
                    ReleaseStage::Publish,
                    Some(&destination.name),
                    StageStatus::Waiting,
                    &plan_digest,
                    "uploaded candidate awaiting explicit publish",
                    &steps::now(),
                )?;
                printer.success(&format!(
                    "{} is fully uploaded and unreleased; run aos maintain release publish --to {} --work {}",
                    destination.name,
                    destination.name,
                    session.work.root().display()
                ));
                return Ok(DriveOutcome::UploadedCandidate);
            }
            Next::Run(step) => {
                let stage = ReleaseStage::for_step(&step);
                let label = step.describe(&destination.name);
                let item_key = checkpoint_key(&step, &destination.name);
                let dest_scope = destination_scope(stage, &destination.name);

                if previous.as_ref() == Some(&step) {
                    bail!(
                        "{label} completed without changing the release state; inspect the work directory"
                    );
                }

                if db.is_checkpoint_settled(stage, &item_key, &plan_digest)? {
                    printer.warning(&format!(
                        "Checkpoint {item_key} in stage [{stage}] was previously settled, \
                         but durable outputs are missing; re-running {label}"
                    ));
                }

                db.record_stage_transition(
                    stage,
                    dest_scope,
                    StageStatus::InProgress,
                    &plan_digest,
                    &label,
                    &steps::now(),
                )?;
                db.upsert_checkpoint(&ItemCheckpoint {
                    stage,
                    item_key: &item_key,
                    status: CheckpointStatus::InProgress,
                    input_digest: &plan_digest,
                    output_digest: None,
                    detail: &label,
                    updated_at: &steps::now(),
                })?;

                let execution = if let Step::FinalizeImages(targets) = &step {
                    let registry_chain =
                        planner::overlap_registry_steps(&observation.release, &options);
                    if !registry_chain.is_empty() {
                        let chain_labels = registry_chain
                            .iter()
                            .map(|item| item.describe(&destination.name))
                            .collect::<Vec<_>>()
                            .join(" -> ");
                        printer.info(&format!(
                            "Stage [{stage}]: running {label} concurrently with {chain_labels}"
                        ));
                        driver
                            .execute_images_with_registry_chain(
                                targets,
                                &registry_chain,
                                destination,
                                &observation,
                            )
                            .await
                    } else {
                        printer.info(&format!("Stage [{stage}]: running {label}"));
                        driver.execute(&step, destination, &observation).await
                    }
                } else {
                    printer.info(&format!("Stage [{stage}]: running {label}"));
                    driver.execute(&step, destination, &observation).await
                };

                match execution {
                    Ok(()) => {
                        sync_step_journal(session, db, &step, &destination.name)?;
                        let settled_at = steps::now();
                        db.upsert_checkpoint(&ItemCheckpoint {
                            stage,
                            item_key: &item_key,
                            status: CheckpointStatus::Settled,
                            input_digest: &plan_digest,
                            output_digest: None,
                            detail: &label,
                            updated_at: &settled_at,
                        })?;
                        db.record_stage_transition(
                            stage,
                            dest_scope,
                            StageStatus::Completed,
                            &plan_digest,
                            &label,
                            &settled_at,
                        )?;
                        previous = Some(step);
                    }
                    Err(error) => {
                        let failed_at = steps::now();
                        let detail = format!("{error:#}");
                        let _ = db.upsert_checkpoint(&ItemCheckpoint {
                            stage,
                            item_key: &item_key,
                            status: CheckpointStatus::Failed,
                            input_digest: &plan_digest,
                            output_digest: None,
                            detail: &detail,
                            updated_at: &failed_at,
                        });
                        let _ = db.record_stage_transition(
                            stage,
                            dest_scope,
                            StageStatus::Failed,
                            &plan_digest,
                            &detail,
                            &failed_at,
                        );
                        return Err(error.context(advance::failure_context(
                            session,
                            &destination.name,
                            &step,
                            &label,
                        )));
                    }
                }
            }
            Next::Wait(instruction) => {
                let status = if facts.halt_blocker.is_some() {
                    StageStatus::Halted
                } else {
                    StageStatus::Waiting
                };
                let stage = if facts.state.is_some() {
                    ReleaseStage::Promote
                } else if observation.release.global.is_none() {
                    ReleaseStage::Build
                } else if !observation.release.verified {
                    ReleaseStage::Sign
                } else {
                    ReleaseStage::Publish
                };
                db.record_stage_transition(
                    stage,
                    Some(&destination.name),
                    status,
                    &plan_digest,
                    &instruction,
                    &steps::now(),
                )?;
                return Ok(DriveOutcome::Waiting(instruction));
            }
            Next::Done(message) => {
                db.record_stage_transition(
                    ReleaseStage::Promote,
                    Some(&destination.name),
                    StageStatus::Completed,
                    &plan_digest,
                    &message,
                    &steps::now(),
                )?;
                return Ok(DriveOutcome::Done(message));
            }
        }
    }

    bail!(
        "release run executed {MAX_STEPS_PER_DESTINATION} steps for {} without reaching a stopping point",
        destination.name
    )
}

/// Ingests any successor journal emitted by `step` into `<work>/state.sqlite`
/// and atomically exports `<work>/journal.jsonl`.
pub(super) fn sync_step_journal(
    session: &Session,
    db: &mut StateDb,
    step: &Step,
    destination: &str,
) -> Result<()> {
    let emitted = match step {
        Step::Build => Some(session.work.build_journal()),
        Step::Finalize => Some(session.work.finalized_journal()),
        Step::Publish => Some(
            session
                .work
                .published(destination)
                .join("release-journal.jsonl"),
        ),
        Step::AdvanceRing(ring) => Some(
            session
                .work
                .ring(destination, *ring)
                .join("release-journal.jsonl"),
        ),
        Step::Complete => Some(
            session
                .work
                .completion(destination)
                .join("release-journal.jsonl"),
        ),
        _ => None,
    };
    if let Some(path) = emitted
        && path.is_file()
    {
        let journal = super::super::journal::Journal::read(&path, "step release journal")?;
        db.ingest_and_export_journal(&session.plan, &journal.entries, &session.work.journal())?;
        session
            .work
            .record_latest_journal(&session.work.journal())?;
        flush_pending_audit_entries(session, db)?;
    }
    Ok(())
}

/// Appends any pre-build recorded `emergency_overrides` or `destination_halts`
/// from `<work>/state.sqlite` onto the canonical release journal once a real
/// post-build journal exists, keeping `<work>/state.sqlite` and
/// `<work>/journal.jsonl` strictly hash-chained and verified.
fn flush_pending_audit_entries(session: &Session, db: &mut StateDb) -> Result<()> {
    let Some(current) = db.load_journal(&session.plan)? else {
        return Ok(());
    };
    if current.summary.is_failed() {
        return Ok(());
    }

    let mut entries = current.entries;
    let mut changed = false;

    for item in db.all_emergency_overrides()? {
        let op_id = format!("emergency-override:{}", item.override_digest);
        let already_recorded = entries
            .iter()
            .any(|entry| entry.operation_ids.iter().any(|op| op == &op_id));
        if already_recorded {
            continue;
        }
        let digest = Sha256Digest::parse(&item.override_digest)?;
        entries = emergency::append_override_journal_entry(
            &entries,
            &item.destination,
            digest,
            &item.recorded_at,
        )?;
        changed = true;
    }

    for item in db.all_active_halts()? {
        let op_id = format!("rollout-halt:{}", item.halt_digest);
        let already_recorded = entries
            .iter()
            .any(|entry| entry.operation_ids.iter().any(|op| op == &op_id));
        if already_recorded {
            continue;
        }
        let digest = Sha256Digest::parse(&item.halt_digest)?;
        entries = halt::append_halt_journal_entry(
            &entries,
            &item.destination,
            digest,
            &item.recorded_at,
        )?;
        changed = true;
    }

    if changed {
        db.ingest_and_export_journal(&session.plan, &entries, &session.work.journal())?;
        session
            .work
            .record_latest_journal(&session.work.journal())?;
    }
    Ok(())
}

/// Returns a deterministic item checkpoint key for `(step, destination)`.
pub(super) fn checkpoint_key(step: &Step, destination: &str) -> String {
    match step {
        Step::Build => "build".to_owned(),
        Step::FinalizeImages(targets) => {
            let names = targets
                .iter()
                .map(|t| format!("{}:{}", t.system_variant, t.platform))
                .collect::<Vec<_>>()
                .join(",");
            format!("images:{names}")
        }
        Step::FinalizeContainers(targets) => {
            let names = targets
                .iter()
                .map(|t| format!("{}/{}", t.repository, t.image))
                .collect::<Vec<_>>()
                .join(",");
            format!("containers:{names}")
        }
        Step::PrepareContainer => "container:prepare".to_owned(),
        Step::PrepareRegistry => "registry:prepare".to_owned(),
        Step::AcceptTransaction => "registry:accept".to_owned(),
        Step::FinalizeRegistry => "registry:finalize".to_owned(),
        Step::FinalizeCache => "cache:finalize".to_owned(),
        Step::GenerateAdvisoryDisposition => "advisory:disposition".to_owned(),
        Step::Assemble => "bundle:assemble".to_owned(),
        Step::PrepareFinalizeSigning => "bundle:prepare-signing".to_owned(),
        Step::Finalize => "bundle:finalize".to_owned(),
        Step::Verify => "bundle:verify".to_owned(),
        Step::Retire(phase) => format!("qualify:{destination}:{}:retire", phase.directory_name()),
        Step::Collect(phase) => format!("qualify:{destination}:{}:collect", phase.directory_name()),
        Step::Admit(phase) => format!("qualify:{destination}:{}:admit", phase.directory_name()),
        Step::Record => format!("surface:{destination}:record"),
        Step::PrepareTufSigning => format!("surface:{destination}:tuf-prepare"),
        Step::PrepareTufSnapshotSigning => format!("surface:{destination}:tuf-snapshot-prepare"),
        Step::Tuf => format!("surface:{destination}:tuf"),
        Step::PrepareTimestampSigning => format!("surface:{destination}:timestamp-prepare"),
        Step::RefreshTimestamp => format!("surface:{destination}:timestamp-refresh"),
        Step::RetireTimestamp => format!("surface:{destination}:timestamp-retire"),
        Step::ComposeSurface => format!("surface:{destination}:compose"),
        Step::Publish => format!("publish:{destination}"),
        Step::PublishTimestamp => format!("surface:{destination}:timestamp-publish"),
        Step::AdvanceRing(ring) => format!("promote:{destination}:ring-{ring}"),
        Step::Complete => format!("promote:{destination}:complete"),
    }
}

const fn destination_scope(stage: ReleaseStage, destination: &str) -> Option<&str> {
    match stage {
        ReleaseStage::Plan | ReleaseStage::Build | ReleaseStage::Sign => None,
        ReleaseStage::Publish | ReleaseStage::Verify | ReleaseStage::Promote => Some(destination),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_workflow_step_maps_to_canonical_six_stage_pipeline_and_stable_checkpoint_key() {
        assert_eq!(ReleaseStage::for_step(&Step::Build), ReleaseStage::Build);
        assert_eq!(
            ReleaseStage::for_step(&Step::FinalizeCache),
            ReleaseStage::Sign
        );
        assert_eq!(ReleaseStage::for_step(&Step::Finalize), ReleaseStage::Sign);
        assert_eq!(
            ReleaseStage::for_step(&Step::Publish),
            ReleaseStage::Publish
        );
        assert_eq!(ReleaseStage::for_step(&Step::Verify), ReleaseStage::Verify);
        assert_eq!(
            ReleaseStage::for_step(&Step::AdvanceRing(1)),
            ReleaseStage::Promote
        );
        assert_eq!(
            ReleaseStage::for_step(&Step::Complete),
            ReleaseStage::Promote
        );
        assert_eq!(
            checkpoint_key(&Step::AdvanceRing(2), "production/stable"),
            "promote:production/stable:ring-2"
        );
        assert_eq!(
            checkpoint_key(&Step::Publish, "staging/edge"),
            "publish:staging/edge"
        );
    }
}
