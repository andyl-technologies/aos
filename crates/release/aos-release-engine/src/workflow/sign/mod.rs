//! `aos maintain release sign`: asynchronous multi-party threshold signing.
//!
//! Distributed threshold signers on separate machines or HSMs cannot all be
//! invoked synchronously from one coordinator host. This module implements the
//! porcelain workflow around canonical [`SigningRequestV1`] and
//! [`aos_release_format::multiparty::SignatureShareV1`] envelopes:
//!
//! - `status` inspects every pending signing request in the work directory
//!   (`finalized/signing/` and `publish/<slug>/signing/`) and reports collected
//!   and remaining threshold share counts.
//! - `prepare` writes the next pending signing request(s) into the work
//!   directory without invoking the signer.
//! - `contribute` runs on a co-signer's own machine: it inspects a request,
//!   prompts `[y/N]` on an interactive terminal unless `--yes` is passed,
//!   invokes the local external signer for one eligible key, verifies the
//!   signature locally, and writes `share-<key_id>.json` without clobbering.
//! - `collect` validates and atomically installs co-signer share file(s) into
//!   the matching work-directory signing slot using no-clobber installation.

mod slots;
mod tally;

use std::path::PathBuf;

use anyhow::{Context as _, Result, bail};
use aos_cli_ui::output::Printer;
use aos_release_coordinator::config::{MaintainerConfig, RoleKey, SigningMode};
use aos_release_coordinator::signer::ExternalSigner;
use aos_release_format::digest::Sha256Digest;
use aos_release_format::multiparty::{SigningRequestV1, ThresholdArtifactKind};
use aos_release_format::signing::TrustedEd25519Key;
use aos_release_format::state::ReleaseState;

use super::super::{capture, sign_share};
use super::observe;
use super::steps::Driver;
use super::{Session, confirm_action, status};
use crate::options::{
    ReleaseSignCommand, ReleaseSignContributeArgs, ReleaseSignPrepareArgs, ReleaseWorkArgs,
};

use slots::run_collect;
use tally::collect_status_entries;
pub(super) use tally::{observe_request_dir, signing_facts};

/// Dispatches `aos maintain release sign <subcommand>`.
///
/// # Errors
///
/// Returns an error when the selected signing subcommand fails.
pub(super) async fn run(command: &ReleaseSignCommand, printer: &Printer) -> Result<()> {
    match command {
        ReleaseSignCommand::Status(args) => run_status(args, printer),
        ReleaseSignCommand::Prepare(args) => run_prepare(args, printer).await,
        ReleaseSignCommand::Contribute(args) => run_contribute(args, printer).await,
        ReleaseSignCommand::Collect(args) => run_collect(args, printer),
    }
}

fn run_status(args: &ReleaseWorkArgs, printer: &Printer) -> Result<()> {
    let session = Session::open_read_only(args.config.as_deref(), args.work.as_deref())?;
    let observation = observe::release(&session)?;
    let entries = collect_status_entries(&session, &observation)?;
    let mode = match session.config.effective_signing_mode() {
        SigningMode::Local => "local",
        SigningMode::Multiparty => "multiparty",
    };

    if printer.json_if_active(&serde_json::json!({
        "schema_version": "aos.release.sign-status/v1",
        "release_id": session.plan.release_id,
        "signing_mode": mode,
        "requests": entries,
    })) {
        return Ok(());
    }

    printer.plain(&format!("Release: {}", session.plan.release_id));
    printer.plain(&format!("Signing mode: {mode}"));
    if entries.is_empty() {
        printer.plain("Pending signing requests: none");
        return Ok(());
    }
    for entry in &entries {
        let scope = entry
            .destination
            .as_deref()
            .map_or_else(|| "release".to_owned(), str::to_owned);
        let state = if entry.completed {
            "completed".to_owned()
        } else if entry.ready {
            "ready to assemble".to_owned()
        } else {
            format!("{} more share(s) needed", entry.remaining)
        };
        printer.plain(&format!(
            "  {} [{}]: {}/{} shares ({state}) — {}",
            entry.artifact_kind, scope, entry.collected, entry.threshold, entry.request_path
        ));
        if !entry.collected_key_ids.is_empty() {
            printer.plain(&format!(
                "    collected: {}",
                entry.collected_key_ids.join(", ")
            ));
        }
        let missing_keys: Vec<&str> = entry
            .eligible_key_ids
            .iter()
            .filter(|id| !entry.collected_key_ids.contains(id))
            .map(String::as_str)
            .collect();
        if !missing_keys.is_empty() && !entry.completed {
            printer.plain(&format!(
                "    eligible remaining: {}",
                missing_keys.join(", ")
            ));
        }
    }
    Ok(())
}

async fn run_prepare(args: &ReleaseSignPrepareArgs, printer: &Printer) -> Result<()> {
    let session = Session::open(args.config.as_deref(), args.work.as_deref())?;
    let observation = observe::release(&session)?;
    let driver = Driver {
        session: &session,
        nix: None,
        printer,
    };

    // Manifest finalization signing request: runs when the bundle is assembled
    // but not yet finalized and no destination filter was passed.
    if args.to.is_none()
        && observation.release.global == Some(ReleaseState::Built)
        && observation.release.assembled
    {
        if session.work.finalized_signing_request().is_file() {
            let tally = observe_request_dir(
                &session.config,
                &session.work.finalized_signing(),
                ThresholdArtifactKind::ReleaseManifest,
            )?
            .context("finalized/signing/signing-request.json disappeared")?;
            let remaining =
                usize::from(tally.request.threshold).saturating_sub(tally.verified_shares.len());
            printer.info(&format!(
                "Manifest signing request already exists at {} ({}/{} shares collected; {remaining} remaining)",
                session.work.relative(&tally.request_path),
                tally.verified_shares.len(),
                tally.request.threshold
            ));
            return Ok(());
        }
        return driver.prepare_finalize_signing().await;
    }

    let destination = match args.to.as_deref() {
        Some(to) => session.destination(to)?.clone(),
        None => {
            if observation.release.global == Some(ReleaseState::Built) {
                bail!(
                    "release is not assembled yet; run aos maintain release advance to build and assemble first"
                );
            }
            status::ordered(&session.plan.destinations)
                .into_iter()
                .find(|candidate| {
                    observe::destination(&session, &observation, candidate)
                        .ok()
                        .and_then(|facts| facts.surface_metadata)
                        .is_some_and(|meta| !meta.tuf || meta.timestamp_expires.is_none())
                })
                .cloned()
                .context(
                    "no pending manifest, TUF, or timestamp signing request to prepare; pass --to <destination> explicitly",
                )?
        }
    };

    let facts = observe::destination(&session, &observation, &destination)?;
    let Some(metadata) = facts.surface_metadata else {
        bail!(
            "{} reuses an existing surface publication and needs no TUF or timestamp signing",
            destination.name
        );
    };
    if let Some(missing) = metadata.missing_config {
        bail!(
            "configure {missing} in the maintainer configuration before preparing TUF signing for {}",
            destination.name
        );
    }

    if !metadata.tuf {
        if !metadata.tuf_targets_signing.prepared || !metadata.tuf_delegated_signing.prepared {
            return driver.prepare_tuf_signing(&destination).await;
        }
        if metadata.tuf_targets_signing.collected_shares < metadata.tuf_targets_signing.threshold
            || metadata.tuf_delegated_signing.collected_shares
                < metadata.tuf_delegated_signing.threshold
        {
            bail!(
                "targets ({}/{}) and delegated ({}/{}) signature shares must reach threshold \
                 before preparing the snapshot signing request",
                metadata.tuf_targets_signing.collected_shares,
                metadata.tuf_targets_signing.threshold,
                metadata.tuf_delegated_signing.collected_shares,
                metadata.tuf_delegated_signing.threshold
            );
        }
        if !metadata.tuf_snapshot_signing.prepared {
            return driver.prepare_tuf_snapshot_signing(&destination).await;
        }
        printer.info(&format!(
            "All TUF signing requests for {} are already prepared under {}",
            destination.name,
            session
                .work
                .relative(&session.work.destination_signing(&destination.name))
        ));
        return Ok(());
    }

    if metadata.timestamp_expires.is_none() {
        if metadata.timestamp_signing.prepared {
            printer.info(&format!(
                "Timestamp signing request for {} already exists at {}",
                destination.name,
                session
                    .work
                    .relative(&session.work.timestamp_signing_request(&destination.name))
            ));
            return Ok(());
        }
        return driver.prepare_timestamp_signing(&destination).await;
    }

    printer.info(&format!(
        "No pending TUF or timestamp signing requests to prepare for {}",
        destination.name
    ));
    Ok(())
}

async fn run_contribute(args: &ReleaseSignContributeArgs, printer: &Printer) -> Result<()> {
    let request = sign_share::read_canonical_request(&args.request)?;
    let request_digest = request.digest()?;
    let (_, config) = MaintainerConfig::load(args.config.as_deref())?;
    if config.registry != request.registry {
        bail!(
            "signing request belongs to registry {}, not configured {}",
            request.registry,
            config.registry
        );
    }

    let key = select_contributor_key(&config, &request, args.key_id.as_deref())?;
    let output_path = args
        .output
        .clone()
        .unwrap_or_else(|| PathBuf::from(format!("share-{}.json", key.key_id)));

    let lines = request_summary(&request, request_digest, &key.key_id);
    if args.dry_run {
        if printer.json_if_active(&serde_json::json!({
            "schema_version": "aos.release.sign-contribute/v1",
            "release_id": request.release_id,
            "registry": request.registry,
            "artifact_kind": request.artifact_kind,
            "role": request.role,
            "destination": request.destination,
            "plan_digest": request.plan_digest,
            "payload_digest": request.payload_digest,
            "request_digest": request_digest,
            "key_id": key.key_id,
            "dry_run": true,
            "signed": false,
            "output": serde_json::Value::Null,
        })) {
            return Ok(());
        }
        for line in &lines {
            printer.plain(line);
        }
        printer.info(&format!(
            "Dry run: would sign {} for {} as {} to {}; nothing was signed",
            request.artifact_kind,
            request.release_id,
            key.key_id,
            output_path.display()
        ));
        return Ok(());
    }

    if output_path.exists() {
        bail!(
            "signature share output already exists: {}",
            output_path.display()
        );
    }

    for line in &lines {
        printer.plain(line);
    }
    confirm_action(
        &format!(
            "Sign {} for {} as {}?",
            request.artifact_kind, request.release_id, key.key_id
        ),
        args.yes,
        "sign threshold share",
    )?;

    let public_bytes = capture::control_file(&key.public_key, "co-signer public key")?;
    let trusted_key = TrustedEd25519Key::from_encoded(&key.key_id, &public_bytes)?;
    let signer = ExternalSigner::configured(&config.signer)?;
    let share = sign_share::sign_request_share(
        &request,
        &key.key_id,
        &trusted_key,
        &key.verification_identity,
        &signer,
    )
    .await?;

    sign_share::write_new_canonical(&output_path, &share, "signature share")?;

    if printer.json_if_active(&serde_json::json!({
        "schema_version": "aos.release.sign-contribute/v1",
        "release_id": request.release_id,
        "registry": request.registry,
        "artifact_kind": request.artifact_kind,
        "role": request.role,
        "destination": request.destination,
        "plan_digest": request.plan_digest,
        "payload_digest": request.payload_digest,
        "request_digest": request_digest,
        "key_id": share.key_id,
        "provider_operation_id": share.signer_response.provider_operation_id,
        "dry_run": false,
        "signed": true,
        "output": output_path,
    })) {
        return Ok(());
    }
    printer.success(&format!(
        "Signed {} for {} as {}; wrote {}",
        request.artifact_kind,
        request.release_id,
        share.key_id,
        output_path.display()
    ));
    Ok(())
}

fn select_contributor_key(
    config: &MaintainerConfig,
    request: &SigningRequestV1,
    explicit: Option<&str>,
) -> Result<RoleKey> {
    let configured = config.role_keys(request.role)?;
    if let Some(key_id) = explicit {
        if !request.eligible_key_ids.iter().any(|id| id == key_id) {
            bail!(
                "key {key_id} is not eligible for {} (eligible: {})",
                request.artifact_kind,
                request.eligible_key_ids.join(", ")
            );
        }
        return configured
            .keys
            .into_iter()
            .find(|key| key.key_id == key_id)
            .with_context(|| {
                format!(
                    "key {key_id} is not configured under [signer.roles] for {:?}",
                    request.role
                )
            });
    }

    if let Some(reviewer) = &config.reviewer
        && request
            .eligible_key_ids
            .iter()
            .any(|id| id == &reviewer.key_id)
        && let Some(matched) = configured
            .keys
            .iter()
            .find(|key| key.key_id == reviewer.key_id)
    {
        return Ok(matched.clone());
    }

    let matching: Vec<RoleKey> = configured
        .keys
        .into_iter()
        .filter(|key| request.eligible_key_ids.iter().any(|id| id == &key.key_id))
        .collect();
    match matching.as_slice() {
        [only] => Ok(only.clone()),
        [] => bail!(
            "no configured key for {:?} matches eligible keys ({})",
            request.role,
            request.eligible_key_ids.join(", ")
        ),
        many => {
            let names: Vec<&str> = many.iter().map(|key| key.key_id.as_str()).collect();
            bail!(
                "multiple eligible keys are configured ({}); pass --key-id <ID> to choose one",
                names.join(", ")
            );
        }
    }
}

fn request_summary(
    request: &SigningRequestV1,
    request_digest: Sha256Digest,
    key_id: &str,
) -> Vec<String> {
    let mut lines = vec![
        format!("Release: {}", request.release_id),
        format!("Registry: {}", request.registry),
        format!("Artifact: {}", request.artifact_kind),
        format!("Role: {:?}", request.role),
    ];
    if let Some(destination) = &request.destination {
        lines.push(format!("Destination: {destination}"));
    }
    lines.push(format!("Plan digest: {}", request.plan_digest));
    lines.push(format!("Payload digest: {}", request.payload_digest));
    lines.push(format!("Request digest: {request_digest}"));
    lines.push(format!(
        "Threshold: {} of {} ({})",
        request.threshold,
        request.eligible_key_ids.len(),
        request.eligible_key_ids.join(", ")
    ));
    lines.push(format!("Signing as: {key_id}"));
    lines
}

#[cfg(test)]
#[path = "../sign_tests/mod.rs"]
mod tests;
