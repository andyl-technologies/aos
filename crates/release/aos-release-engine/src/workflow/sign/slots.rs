//! Pending signing slot discovery and atomic share collection (`sign collect`).
//!
//! Discovers prepared request slots across `finalized/signing/` and per-destination
//! signing directories, validates incoming co-signer share files against pinned
//! role keys and identities, and installs them without clobbering existing shares.

use std::collections::BTreeSet;
use std::path::PathBuf;

use anyhow::{Context as _, Result, bail};
use aos_cli_ui::output::Printer;
use aos_release_format::canonical;
use aos_release_format::digest::Sha256Digest;
use aos_release_format::multiparty::{
    SignatureShareV1, SigningRequestV1, ThresholdArtifactKind, verify_share,
};

use super::super::super::sign_share;
use super::super::workdir;
use super::super::{Session, status};
use super::tally::{observe_request_dir, role_keys_and_identities};
use crate::options::ReleaseSignCollectArgs;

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

pub(super) fn run_collect(args: &ReleaseSignCollectArgs, printer: &Printer) -> Result<()> {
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
