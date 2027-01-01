//! `aos maintain release step publish`: place a finalized bundle on one destination.
//!
//! One command serves staging and production destinations on Hub and static
//! surfaces. Before any upload it verifies the bundle, its build-phase
//! observations, and the journal (`finalized`, with every `after` surface
//! role already published). A production destination additionally requires
//! the staging publication receipt, the destination's signed staging-phase
//! qualification (`--evidence`), and fresh fitness attestations.
//!
//! A composed surface given with `--surface` is admitted only after its TUF
//! chain verifies against independently trusted root keys and binds this
//! manifest; the published surface then holds exactly the projected bundle
//! plus those verified additions (TUF metadata, public manifest, and the
//! release record the delegated role authorizes).
//!
//! The bundle is projected into the machine surface layout, uploaded through
//! the destination's [`SurfaceClient`](super::surface), read back
//! anonymously, and receipted. A surface that already holds this release for
//! another destination (candidate then stable on one production surface) is
//! verified by read-back instead of a second upload and serves its existing
//! receipt. The output is the destination's `receipt.json` and a successor
//! `release-journal.jsonl` with a `published` entry.

mod continuity;
mod overlay;
mod stage;

use anyhow::{Context as _, Result, bail};
use aos_cli_ui::output::Printer;
use aos_registry_authoring::registry::hub_publication::inventory::publication_from_root;
use aos_registry_format::staging::{StageRecord, StageRevision, StageState};
use aos_release_coordinator::readback::{ReadBackPolicy, SurfaceObject};
use aos_release_coordinator::surface_layout::{self, Overlay, ProjectedSurface};
use aos_release_format::canonical;
use aos_release_format::plan::PlannedDestination;
use aos_release_format::receipt::PublicationReceipt;
use aos_release_format::state::ReleaseState;

use self::continuity::{ProductionContinuity, production_continuity};
use self::overlay::verify_overlay;
pub(super) use self::stage::inspect_staged_upload;
use self::stage::{
    candidate_revision, materialize_container_graph, materialize_container_stage,
    optional_container_stage, persist_stage_file, persist_stage_record,
};
use super::access::{self, SignerNeed};
use super::capture;
use super::journal::{self, Journal, Transition};
use super::surface::{
    ContainerGraphUpload, Promotion, PublicationRequest, SignedReceipt, SurfaceClient, key_map,
    verify_publication_receipt,
};
use super::verify::{VerifiedBundle, verified_bundle};
use crate::options::ReleasePublishArgs;

/// Verifies, publishes, reads back, and receipts one destination.
pub(super) async fn run(args: &ReleasePublishArgs, printer: &Printer) -> Result<()> {
    let bundle = verified_bundle(&args.bundle, &args.trusted_keys)?;
    let plan = &bundle.plan;
    let destination = plan.destination(&args.to)?;
    let manifest_digest = bundle.summary.manifest_digest;

    let journal = Journal::read(&args.journal, "release journal")?;
    journal.require_release(plan, manifest_digest)?;
    journal.summary.can_publish(plan, &destination.name)?;

    let requires_staging = plan.destination_requires_staging(destination)?;
    let continuity = if !requires_staging {
        if args.predecessor_receipt.is_some() || !args.evidence.is_empty() {
            bail!(
                "{} takes no predecessor receipt or staging qualification evidence",
                destination.name
            );
        }
        None
    } else {
        Some(production_continuity(args, &bundle, destination, &journal)?)
    };
    super::fitness_gate::require_fitness(
        plan,
        destination,
        &args.fitness,
        args.config.as_deref(),
        &bundle.manifest_keys,
    )?;

    let client = access::connect_with_direct_upload_and_hub(
        plan,
        destination.surface,
        args.token.as_deref(),
        args.config.as_deref(),
        args.hub.as_deref(),
        SignerNeed::Receipts,
        args.direct_upload.options(),
    )
    .await?;
    let receipt_keys = key_map(&args.receipt_keys)?;
    client.verify_identity().await?;

    // A surface already holding this release is verified, not rewritten, so
    // a composed overlay (newer TUF metadata) is not part of that check.
    let reused = journal
        .summary
        .surface_holds_publication(destination.surface);
    let (projection, projected) = materialize_projected_surface(args, &bundle, reused)?;
    let (_stage_lock, stage) = prepare_staging_context(
        args,
        projected.root(),
        &projection,
        &bundle,
        client.as_ref(),
    )
    .await?;
    // When publishing directly without a prior staged upload, still materialize
    // any signed OCI container graph so HubSurface::publish_surface can upload
    // it before committing and indexing the registry surface.
    let container = if reused || stage.is_some() {
        None
    } else {
        let graph = optional_container_stage(args, &bundle)?;
        if let Some(graph) = &graph {
            materialize_container_graph(
                projected.root(),
                &projection,
                &bundle.plan.version,
                graph,
            )?;
        }
        graph
    };

    if args.stage_only {
        let revision = stage.as_ref().context("candidate revision is absent")?;
        return run_stage_only(
            args,
            client.as_ref(),
            &projected,
            &bundle,
            destination,
            revision,
            printer,
        )
        .await;
    }

    let receipt = execute_publication(PublicationExecution {
        args,
        client: client.as_ref(),
        projected: &projected,
        bundle: &bundle,
        destination,
        continuity: continuity.as_ref(),
        stage: stage.as_ref(),
        container: container.as_ref(),
        reused,
        printer,
    })
    .await?;
    let view = verify_publication_receipt(plan, destination, &receipt, &receipt_keys)?;
    require_receipt_binds(&view, &bundle, &journal, continuity.as_ref(), reused)?;

    persist_publication_outputs(
        args,
        destination,
        &journal,
        continuity.as_ref(),
        &receipt,
        &view,
        reused,
    )
    .await?;
    emit_publish_result(args, &bundle, destination, &receipt, &view, reused, printer);
    Ok(())
}

fn materialize_projected_surface(
    args: &ReleasePublishArgs,
    bundle: &VerifiedBundle,
    reused: bool,
) -> Result<(surface_layout::SurfaceLayout, ProjectedSurface)> {
    let composed = match args.surface.as_deref() {
        Some(surface) if !reused => Some((surface, verify_overlay(args, surface, bundle)?)),
        _ => None,
    };
    let overlay = composed
        .as_ref()
        .map(|(root, additions)| Overlay { root, additions });
    let projection = surface_layout::plan_surface_layout(&args.bundle, &bundle.manifest.payload)?;
    let projected = surface_layout::materialize(
        &args.bundle,
        &bundle.captured.files,
        &projection,
        &bundle.captured.manifest_bytes,
        overlay.as_ref(),
    )?;
    Ok((projection, projected))
}

async fn prepare_staging_context(
    args: &ReleasePublishArgs,
    projected_root: &std::path::Path,
    projection: &surface_layout::SurfaceLayout,
    bundle: &VerifiedBundle,
    client: &dyn SurfaceClient,
) -> Result<(Option<std::fs::File>, Option<StageRevision>)> {
    if !(args.stage_only || args.staged_upload.is_some()) {
        return Ok((None, None));
    }
    materialize_container_stage(args, projected_root, projection, bundle)?;
    let output = args
        .staged_upload
        .as_deref()
        .unwrap_or(&args.output)
        .to_path_buf();
    let lock = tokio::task::spawn_blocking(move || -> Result<std::fs::File> {
        std::fs::create_dir_all(&output)?;
        let lock = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(output.join(".stage.lock"))?;
        lock.try_lock()
            .context("another process is updating or finalizing this candidate")?;
        Ok(lock)
    })
    .await
    .context("joining stage lock task")??;
    let revision = candidate_revision(args, projected_root, bundle, client).await?;
    Ok((Some(lock), Some(revision)))
}

struct PublicationExecution<'a> {
    args: &'a ReleasePublishArgs,
    client: &'a dyn SurfaceClient,
    projected: &'a ProjectedSurface,
    bundle: &'a VerifiedBundle,
    destination: &'a PlannedDestination,
    continuity: Option<&'a ProductionContinuity>,
    stage: Option<&'a StageRevision>,
    container: Option<&'a aos_registry_format::staging::StageContainerGraph>,
    reused: bool,
    printer: &'a Printer,
}

async fn execute_publication(exec: PublicationExecution<'_>) -> Result<SignedReceipt> {
    let PublicationExecution {
        args,
        client,
        projected,
        bundle,
        destination,
        continuity,
        stage,
        container,
        reused,
        printer,
    } = exec;

    if let (Some(revision), Some(output)) = (stage, args.staged_upload.as_deref()) {
        persist_stage_record_async(
            output.to_path_buf(),
            StageRecord {
                revision: revision.clone(),
                state: StageState::Releasing,
                released_version: None,
            },
        )
        .await?;
    }
    let policy = read_back_policy(args.verify_all_objects);
    let receipt = if reused {
        verify_existing_publication(client, projected, bundle, policy, printer).await?
    } else {
        publish_new(
            client,
            projected,
            bundle,
            destination,
            continuity,
            stage,
            container,
            policy,
            printer,
        )
        .await?
    };
    client.verify_identity().await?;
    if let (Some(revision), Some(output)) = (stage, args.staged_upload.as_deref()) {
        persist_stage_record_async(
            output.to_path_buf(),
            StageRecord {
                revision: revision.clone(),
                state: StageState::Released,
                released_version: Some(revision.release_id.clone()),
            },
        )
        .await?;
    }
    Ok(receipt)
}

async fn persist_publication_outputs(
    args: &ReleasePublishArgs,
    destination: &PlannedDestination,
    journal: &Journal,
    continuity: Option<&ProductionContinuity>,
    receipt: &SignedReceipt,
    view: &PublicationReceipt,
    reused: bool,
) -> Result<()> {
    let mut evidence = vec![receipt.digest];
    if let Some(continuity) = continuity {
        evidence.extend(
            continuity
                .qualifications
                .iter()
                .map(|admitted| admitted.digest),
        );
    }
    let successor = journal::append(
        &journal.entries,
        Transition {
            new_state: ReleaseState::Published,
            destination: Some(&destination.name),
            operation_ids: vec![view.operation_id.clone()],
            evidence,
            recorded_at: if reused {
                journal::now_utc()
            } else {
                view.committed_at.clone()
            },
        },
    )?;
    let output_dir = args.output.clone();
    let receipt_bytes = receipt.bytes.clone();
    tokio::task::spawn_blocking(move || {
        journal::persist_tree(
            &output_dir,
            &[
                ("receipt.json", &receipt_bytes),
                ("release-journal.jsonl", &successor),
            ],
            "publication",
        )
    })
    .await
    .context("joining publication persistence task")?
}

fn emit_publish_result(
    args: &ReleasePublishArgs,
    bundle: &VerifiedBundle,
    destination: &PlannedDestination,
    receipt: &SignedReceipt,
    view: &PublicationReceipt,
    reused: bool,
    printer: &Printer,
) {
    if printer.json_if_active(&serde_json::json!({
        "schema_version": "aos.release.publish-result/v1",
        "destination": destination.name,
        "release_id": bundle.plan.release_id,
        "bundle_digest": bundle.bundle_digest,
        "surface_kind": view.surface_kind,
        "surface_identity": view.surface_identity,
        "operation_id": view.operation_id,
        "receipt_digest": receipt.digest,
        "reused_publication": reused,
        "output": args.output,
    })) {
        return;
    }
    printer.success(&format!(
        "Published and publicly verified {} to {} as {}{}",
        bundle.plan.release_id,
        destination.name,
        view.operation_id,
        if reused {
            " (existing publication)"
        } else {
            ""
        }
    ));
}

async fn run_stage_only(
    args: &ReleasePublishArgs,
    client: &dyn SurfaceClient,
    projected: &ProjectedSurface,
    bundle: &VerifiedBundle,
    destination: &PlannedDestination,
    revision: &StageRevision,
    printer: &Printer,
) -> Result<()> {
    persist_stage_record_async(
        args.output.clone(),
        StageRecord {
            revision: revision.clone(),
            state: StageState::Draft,
            released_version: None,
        },
    )
    .await?;
    let staged = client
        .stage_surface(projected.root(), revision, printer)
        .await?;
    let report = client
        .read_back(
            &staged.publication.objects,
            read_back_policy(args.verify_all_objects),
        )
        .await?;
    log_read_back_summary(printer, report);
    client.verify_identity().await?;
    persist_stage_record_async(args.output.clone(), staged.record.clone()).await?;
    let result = serde_json::json!({
        "schema_version": "aos.registry-staged-upload/v1",
        "destination": destination.name,
        "release_id": bundle.plan.release_id,
        "bundle_digest": bundle.bundle_digest,
        "manifest_digest": bundle.summary.manifest_digest,
        "operation_id": staged.publication.operation_id,
        "stage": staged.record,
    });
    let output_dir = args.output.clone();
    let journal_path = args.journal.clone();
    let result_bytes = canonical::to_vec(&result)?;
    tokio::task::spawn_blocking(move || -> Result<()> {
        persist_stage_file(&output_dir.join("staged-upload.json"), &result_bytes)?;
        let prior_journal = capture::control_file(&journal_path, "release journal")?;
        persist_stage_file(&output_dir.join("release-journal.jsonl"), &prior_journal)
    })
    .await
    .context("joining staged upload persistence task")??;
    if !printer.json_if_active(&result) {
        printer.success(&format!(
            "Uploaded and verified candidate {} revision {} to {}",
            revision.id, revision.revision, destination.name
        ));
    }
    Ok(())
}

async fn persist_stage_record_async(output: std::path::PathBuf, record: StageRecord) -> Result<()> {
    tokio::task::spawn_blocking(move || persist_stage_record(&output, &record))
        .await
        .context("joining stage record persistence task")?
}

/// Uploads a new publication, reads it back, and obtains its receipt.
#[allow(clippy::too_many_arguments)]
async fn publish_new(
    client: &dyn SurfaceClient,
    projected: &ProjectedSurface,
    bundle: &VerifiedBundle,
    destination: &PlannedDestination,
    continuity: Option<&ProductionContinuity>,
    stage: Option<&StageRevision>,
    container: Option<&aos_registry_format::staging::StageContainerGraph>,
    policy: ReadBackPolicy,
    printer: &Printer,
) -> Result<SignedReceipt> {
    let plan = &bundle.plan;
    let publication = match stage {
        Some(revision) => {
            client
                .finalize_stage(
                    projected.root(),
                    revision,
                    &plan.registry_base_commit,
                    printer,
                )
                .await?
        }
        None => {
            client
                .publish_surface(
                    projected.root(),
                    &plan.registry_base_commit,
                    container.map(|graph| ContainerGraphUpload {
                        graph,
                        release_id: &plan.version,
                    }),
                    printer,
                )
                .await?
        }
    };
    client.verify_identity().await?;
    let report = client.read_back(&publication.objects, policy).await?;
    log_read_back_summary(printer, report);

    let promotion = continuity
        .map(|continuity| {
            let first = continuity
                .qualifications
                .first()
                .context("production publication lacks admitted qualification")?;
            Ok::<_, anyhow::Error>(Promotion {
                staging_receipt: &continuity.staging_receipt,
                qualification_payload: &first.payload,
                signed_qualification: &first.signed,
            })
        })
        .transpose()?;
    let receipt = client
        .receipt(&PublicationRequest {
            plan,
            destination,
            bundle_digest: bundle.bundle_digest,
            manifest_digest: bundle.summary.manifest_digest,
            publication: &publication,
            promotion,
        })
        .await?;

    // The receipt consumers fetch anonymously must be the committed one.
    let public = client.published_receipt(bundle.bundle_digest).await?;
    if public != receipt {
        bail!("anonymous receipt read-back differs from the committed receipt");
    }
    Ok(receipt)
}

/// Verifies a publication another destination already placed on this surface.
///
/// Immutable projected objects and the manifest are verified according to
/// `policy`; mutable pointers may legitimately have moved since and are not
/// compared.
async fn verify_existing_publication(
    client: &dyn SurfaceClient,
    projected: &ProjectedSurface,
    bundle: &VerifiedBundle,
    policy: ReadBackPolicy,
    printer: &Printer,
) -> Result<SignedReceipt> {
    let projected_root = projected.root().to_path_buf();
    let registry = bundle.plan.registry.clone();
    let pinned =
        tokio::task::spawn_blocking(move || publication_from_root(&projected_root, &registry))
            .await
            .context("joining existing publication inventory task")??;
    let objects = pinned
        .request
        .objects
        .iter()
        .filter(|object| object.kind != "mutable_pointer")
        .map(|object| {
            Ok(SurfaceObject {
                path: object.path.clone(),
                sha256: object.sha256.clone(),
                byte_size: u64::try_from(object.byte_size)?,
                mutable: false,
                media_type: object.media_type.clone(),
            })
        })
        .collect::<Result<Vec<_>>>()?;
    let report = client.read_back(&objects, policy).await?;
    log_read_back_summary(printer, report);
    client.published_receipt(bundle.bundle_digest).await
}

fn read_back_policy(verify_all_objects: bool) -> ReadBackPolicy {
    if verify_all_objects {
        ReadBackPolicy::Exhaustive
    } else {
        ReadBackPolicy::Sampled
    }
}

fn log_read_back_summary(
    printer: &Printer,
    report: aos_release_coordinator::readback::ReadBackReport,
) {
    printer.info(&format!(
        "Public read-back verified {}/{} surface objects ({} byte-range probe(s))",
        report.verified_objects, report.total_objects, report.range_probed_objects
    ));
}

/// Requires the receipt to bind this bundle and its staging continuity.
fn require_receipt_binds(
    view: &PublicationReceipt,
    bundle: &VerifiedBundle,
    journal: &Journal,
    continuity: Option<&ProductionContinuity>,
    reused: bool,
) -> Result<()> {
    if view.release_id != bundle.plan.release_id
        || view.manifest_digest != bundle.summary.manifest_digest
        || view.bundle_digest != bundle.bundle_digest
    {
        bail!("publication receipt does not bind the exact release bundle");
    }
    match (continuity, view.predecessor_receipt_digest) {
        (None, None) => Ok(()),
        (Some(continuity), Some(predecessor)) if !reused => {
            if predecessor != continuity.staging_receipt.digest {
                bail!("production receipt names a different staging publication");
            }
            Ok(())
        }
        // A reused production publication was admitted with a staging
        // receipt that this journal already recorded.
        (Some(_), Some(predecessor)) if journal.contains_evidence(predecessor) => Ok(()),
        _ => bail!("publication receipt continuity differs from the destination's role"),
    }
}
