//! `aos maintain release sign`: asynchronous multi-party threshold signing.
//!
//! Distributed threshold signers on separate machines or HSMs cannot all be
//! invoked synchronously from one coordinator host. This module implements the
//! porcelain workflow around canonical [`SigningRequestV1`] and
//! [`SignatureShareV1`] envelopes:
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

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, bail};
use aos_cli_ui::output::Printer;
use aos_release_coordinator::config::{MaintainerConfig, RoleKey, SigningMode};
use aos_release_coordinator::signer::ExternalSigner;
use aos_release_format::canonical;
use aos_release_format::digest::Sha256Digest;
use aos_release_format::multiparty::{
    SignatureShareV1, SigningRequestV1, ThresholdArtifactKind, verify_share,
};
use aos_release_format::signing::{SignerRole, TrustedEd25519Key};
use aos_release_format::state::ReleaseState;
use serde::Serialize;

use super::super::{capture, sign_share};
use super::observe;
use super::planner::ThresholdSigningFacts;
use super::steps::Driver;
use super::workdir::{self, WorkDir};
use super::{Session, confirm_action, status};
use crate::options::{
    ReleaseSignCollectArgs, ReleaseSignCommand, ReleaseSignContributeArgs, ReleaseSignPrepareArgs,
    ReleaseWorkArgs,
};

/// Verified signature shares discovered beside one prepared signing request.
#[derive(Debug)]
pub(super) struct ShareTally {
    /// Validated canonical request on disk.
    pub(super) request: SigningRequestV1,
    /// Exact SHA-256 of the canonical request.
    pub(super) request_digest: Sha256Digest,
    /// Work-directory path of the request file.
    pub(super) request_path: PathBuf,
    /// Distinct verified `(key_id, share_path)` pairs in ascending `key_id` order.
    pub(super) verified_shares: Vec<(String, PathBuf)>,
}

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

/// Inspects a single signing directory for a prepared request and its valid shares.
///
/// Returns `Ok(None)` when the request file for `kind` does not exist yet.
/// Shares that fail verification or belong to another request are ignored
/// during read-only tallying; `sign collect` and the leaf step commands reject
/// any invalid share fail-closed.
///
/// # Errors
///
/// Returns an error when the request file exists but is malformed, or when the
/// signing directory cannot be read.
pub(super) fn observe_request_dir(
    config: &MaintainerConfig,
    directory: &Path,
    kind: ThresholdArtifactKind,
) -> Result<Option<ShareTally>> {
    let request_path = directory.join(kind.request_filename());
    if !request_path.is_file() {
        return Ok(None);
    }
    let request = sign_share::read_canonical_request(&request_path)?;
    if request.artifact_kind != kind {
        bail!(
            "{} carries artifact kind {}, expected {kind}",
            request_path.display(),
            request.artifact_kind
        );
    }
    let request_digest = request.digest()?;

    let mut verified_shares = Vec::new();
    if let Ok((trusted_keys, identities)) = role_keys_and_identities(config, request.role) {
        let key_map: BTreeMap<&str, &TrustedEd25519Key> = trusted_keys
            .iter()
            .map(|key| (key.key_id.as_str(), key))
            .collect();
        let mut seen = BTreeSet::new();
        for path in observe::files_matching(directory, kind.share_prefix(), ".json")? {
            let Ok(share) = sign_share::read_canonical_share(&path) else {
                continue;
            };
            let Some(trusted_key) = key_map.get(share.key_id.as_str()) else {
                continue;
            };
            let Some(identity) = identities.get(&share.key_id) else {
                continue;
            };
            if verify_share(&request, &share, trusted_key, identity).is_ok()
                && seen.insert(share.key_id.clone())
            {
                verified_shares.push((share.key_id, path));
            }
        }
    }
    verified_shares.sort_by(|left, right| left.0.cmp(&right.0));

    Ok(Some(ShareTally {
        request,
        request_digest,
        request_path,
        verified_shares,
    }))
}

/// Computes planner [`ThresholdSigningFacts`] for one signing request slot.
///
/// # Errors
///
/// Returns an error when an existing request file is unreadable or malformed.
pub(super) fn signing_facts(
    config: &MaintainerConfig,
    directory: &Path,
    kind: ThresholdArtifactKind,
    default_threshold: u16,
    multiparty_configured: bool,
) -> Result<ThresholdSigningFacts> {
    match observe_request_dir(config, directory, kind)? {
        Some(tally) => Ok(ThresholdSigningFacts {
            multiparty: true,
            prepared: true,
            collected_shares: u16::try_from(tally.verified_shares.len())?,
            threshold: tally.request.threshold,
        }),
        None => Ok(ThresholdSigningFacts {
            multiparty: multiparty_configured,
            prepared: false,
            collected_shares: 0,
            threshold: default_threshold,
        }),
    }
}

/// Loads all configured Ed25519 public keys and pinned identities for `role`.
///
/// # Errors
///
/// Returns an error when the role is absent from `config` or any public key
/// file cannot be read or decoded.
pub(super) fn role_keys_and_identities(
    config: &MaintainerConfig,
    role: SignerRole,
) -> Result<(Vec<TrustedEd25519Key>, BTreeMap<String, String>)> {
    let role_keys = config.role_keys(role)?;
    let mut trusted = Vec::with_capacity(role_keys.keys.len());
    let mut identities = BTreeMap::new();
    for key in role_keys.keys {
        let bytes = capture::control_file(&key.public_key, "configured signer public key")?;
        trusted.push(TrustedEd25519Key::from_encoded(&key.key_id, &bytes)?);
        identities.insert(key.key_id, key.verification_identity);
    }
    Ok((trusted, identities))
}

#[derive(Serialize)]
struct SignStatusEntry {
    artifact_kind: ThresholdArtifactKind,
    role: SignerRole,
    #[serde(skip_serializing_if = "Option::is_none")]
    destination: Option<String>,
    request_path: String,
    request_digest: Sha256Digest,
    payload_digest: Sha256Digest,
    threshold: u16,
    collected: usize,
    remaining: usize,
    collected_key_ids: Vec<String>,
    eligible_key_ids: Vec<String>,
    ready: bool,
    completed: bool,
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

fn collect_status_entries(
    session: &Session,
    observation: &observe::Observation,
) -> Result<Vec<SignStatusEntry>> {
    let work = &session.work;
    let mut entries = Vec::new();
    let finalized = matches!(
        observation.release.global,
        Some(
            ReleaseState::Finalized
                | ReleaseState::Published
                | ReleaseState::Rolling
                | ReleaseState::Complete
        )
    );

    if let Some(tally) = observe_request_dir(
        &session.config,
        &work.finalized_signing(),
        ThresholdArtifactKind::ReleaseManifest,
    )? {
        entries.push(entry_from_tally(work, tally, None, finalized));
    }

    for destination in status::ordered(&session.plan.destinations) {
        let name = destination.name.as_str();
        let tuf_done = work.tuf_metadata(name).is_dir();
        for kind in [
            ThresholdArtifactKind::TufTargets,
            ThresholdArtifactKind::TufDelegated,
            ThresholdArtifactKind::TufSnapshot,
        ] {
            if let Some(tally) =
                observe_request_dir(&session.config, &work.destination_signing(name), kind)?
            {
                entries.push(entry_from_tally(
                    work,
                    tally,
                    Some(name.to_owned()),
                    tuf_done,
                ));
            }
        }
        let ts_done = work.refreshed_timestamp(name).is_file();
        if let Some(tally) = observe_request_dir(
            &session.config,
            &work.timestamp_signing(name),
            ThresholdArtifactKind::TufTimestamp,
        )? {
            entries.push(entry_from_tally(
                work,
                tally,
                Some(name.to_owned()),
                ts_done,
            ));
        }
    }
    Ok(entries)
}

fn entry_from_tally(
    work: &WorkDir,
    tally: ShareTally,
    destination: Option<String>,
    completed: bool,
) -> SignStatusEntry {
    let collected = tally.verified_shares.len();
    let threshold = usize::from(tally.request.threshold);
    let remaining = threshold.saturating_sub(collected);
    SignStatusEntry {
        artifact_kind: tally.request.artifact_kind,
        role: tally.request.role,
        destination,
        request_path: work.relative(&tally.request_path),
        request_digest: tally.request_digest,
        payload_digest: tally.request.payload_digest,
        threshold: tally.request.threshold,
        collected,
        remaining,
        collected_key_ids: tally
            .verified_shares
            .into_iter()
            .map(|(key_id, _)| key_id)
            .collect(),
        eligible_key_ids: tally.request.eligible_key_ids,
        ready: remaining == 0,
        completed,
    }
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

struct PendingSlot {
    request: SigningRequestV1,
    request_digest: Sha256Digest,
    directory: PathBuf,
    destination: Option<String>,
}

fn discover_pending_slots(session: &Session) -> Result<Vec<PendingSlot>> {
    let work = &session.work;
    let mut slots = Vec::new();

    let mut try_add = |directory: PathBuf,
                       kind: ThresholdArtifactKind,
                       destination: Option<String>|
     -> Result<()> {
        let path = directory.join(kind.request_filename());
        if !path.is_file() {
            return Ok(());
        }
        let request = sign_share::read_canonical_request(&path)?;
        if request.artifact_kind != kind {
            bail!(
                "{} carries unexpected artifact kind {}",
                path.display(),
                request.artifact_kind
            );
        }
        let request_digest = request.digest()?;
        slots.push(PendingSlot {
            request,
            request_digest,
            directory,
            destination,
        });
        Ok(())
    };

    try_add(
        work.finalized_signing(),
        ThresholdArtifactKind::ReleaseManifest,
        None,
    )?;
    for destination in status::ordered(&session.plan.destinations) {
        let name = destination.name.as_str();
        for kind in [
            ThresholdArtifactKind::TufTargets,
            ThresholdArtifactKind::TufDelegated,
            ThresholdArtifactKind::TufSnapshot,
        ] {
            try_add(work.destination_signing(name), kind, Some(name.to_owned()))?;
        }
        try_add(
            work.timestamp_signing(name),
            ThresholdArtifactKind::TufTimestamp,
            Some(name.to_owned()),
        )?;
    }

    Ok(slots)
}

fn run_collect(args: &ReleaseSignCollectArgs, printer: &Printer) -> Result<()> {
    let session = Session::open(args.config.as_deref(), args.work.as_deref())?;
    let slots = discover_pending_slots(&session)?;
    if slots.is_empty() {
        bail!(
            "no pending signing requests exist in {}; run aos maintain release sign prepare first",
            session.work.root().display()
        );
    }

    let mut staged_installs: Vec<(usize, SignatureShareV1, PathBuf)> = Vec::new();
    let mut planned_targets = BTreeSet::new();

    for source in &args.shares {
        let share = sign_share::read_canonical_share(source)
            .with_context(|| format!("reading signature share {}", source.display()))?;
        let slot_index = slots
            .iter()
            .position(|slot| {
                slot.request_digest == share.request_digest
                    && slot.request.artifact_kind == share.artifact_kind
            })
            .with_context(|| {
                format!(
                    "signature share {} (kind {}, request {}) matches no pending signing request in {}",
                    source.display(),
                    share.artifact_kind,
                    share.request_digest,
                    session.work.root().display()
                )
            })?;
        let slot = &slots[slot_index];
        let (trusted_keys, identities) =
            role_keys_and_identities(&session.config, slot.request.role)?;
        let trusted_key = trusted_keys
            .iter()
            .find(|key| key.key_id == share.key_id)
            .with_context(|| {
                format!(
                    "key {} in {} is not configured under [signer.roles] for {:?}",
                    share.key_id,
                    source.display(),
                    slot.request.role
                )
            })?;
        let expected_identity = identities.get(&share.key_id).with_context(|| {
            format!(
                "key {} lacks a pinned verification identity in maintainer configuration",
                share.key_id
            )
        })?;
        verify_share(&slot.request, &share, trusted_key, expected_identity)?;

        let destination_path = slot
            .directory
            .join(slot.request.artifact_kind.share_filename(&share.key_id));
        if !planned_targets.insert(destination_path.clone()) {
            bail!(
                "duplicate signature share for key {} on {} in --share arguments",
                share.key_id,
                slot.request.artifact_kind
            );
        }
        if destination_path.exists() {
            bail!(
                "signature share for key {} is already installed at {}; refusing to overwrite",
                share.key_id,
                session.work.relative(&destination_path)
            );
        }
        staged_installs.push((slot_index, share, destination_path));
    }

    let mut installed_records = Vec::with_capacity(staged_installs.len());
    let mut touched_slots = BTreeSet::new();
    for (slot_index, share, target_path) in staged_installs {
        let bytes = canonical::to_vec(&share)?;
        workdir::write_new_file(&target_path, &bytes)?;
        touched_slots.insert(slot_index);
        installed_records.push(serde_json::json!({
            "artifact_kind": share.artifact_kind,
            "key_id": share.key_id,
            "request_digest": share.request_digest,
            "installed_to": session.work.relative(&target_path),
        }));
    }

    let mut progress = Vec::new();
    for slot_index in touched_slots {
        let slot = &slots[slot_index];
        let tally =
            observe_request_dir(&session.config, &slot.directory, slot.request.artifact_kind)?
                .context("pending signing request disappeared during collect")?;
        let collected = tally.verified_shares.len();
        let threshold = usize::from(slot.request.threshold);
        let remaining = threshold.saturating_sub(collected);
        progress.push(serde_json::json!({
            "artifact_kind": slot.request.artifact_kind,
            "destination": slot.destination,
            "collected": collected,
            "threshold": slot.request.threshold,
            "remaining": remaining,
            "ready": remaining == 0,
        }));
        let scope = slot
            .destination
            .as_deref()
            .map_or_else(|| "release".to_owned(), str::to_owned);
        if remaining == 0 {
            printer.success(&format!(
                "{} [{}]: threshold met ({collected}/{threshold}); run aos maintain release advance to continue",
                slot.request.artifact_kind, scope
            ));
        } else {
            printer.info(&format!(
                "{} [{}]: {collected}/{threshold} shares collected ({remaining} more needed)",
                slot.request.artifact_kind, scope
            ));
        }
    }

    if printer.json_if_active(&serde_json::json!({
        "schema_version": "aos.release.sign-collect/v1",
        "release_id": session.plan.release_id,
        "installed": installed_records,
        "progress": progress,
    })) {
        return Ok(());
    }
    Ok(())
}

#[cfg(test)]
#[path = "sign_tests.rs"]
mod tests;
