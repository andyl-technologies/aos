//! Read-only share tallying, key loading, and sign status collection.
//!
//! Scans work-directory signing slots for prepared [`SigningRequestV1`] files
//! and verified [`SignatureShareV1`] files, computes [`ThresholdSigningFacts`]
//! for the workflow planner, and builds structured status entries.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use anyhow::{Result, bail};
use aos_release_coordinator::config::MaintainerConfig;
use aos_release_format::digest::Sha256Digest;
use aos_release_format::multiparty::{SigningRequestV1, ThresholdArtifactKind, verify_share};
use aos_release_format::signing::{SignerRole, TrustedEd25519Key};
use aos_release_format::state::ReleaseState;
use serde::Serialize;

use super::super::super::{capture, sign_share};
use super::super::observe;
use super::super::planner::ThresholdSigningFacts;
use super::super::workdir::WorkDir;
use super::super::{Session, status};

/// Verified signature shares discovered beside one prepared signing request.
#[derive(Debug)]
pub(in super::super) struct ShareTally {
    /// Validated canonical request on disk.
    pub(in super::super) request: SigningRequestV1,
    /// Exact SHA-256 of the canonical request.
    pub(in super::super) request_digest: Sha256Digest,
    /// Work-directory path of the request file.
    pub(in super::super) request_path: PathBuf,
    /// Distinct verified `(key_id, share_path)` pairs in ascending `key_id` order.
    pub(in super::super) verified_shares: Vec<(String, PathBuf)>,
}

/// Summary of one prepared signing request and its collected share counts.
#[derive(Serialize)]
pub(super) struct SignStatusEntry {
    pub(super) artifact_kind: ThresholdArtifactKind,
    pub(super) role: SignerRole,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) destination: Option<String>,
    pub(super) request_path: String,
    pub(super) request_digest: Sha256Digest,
    pub(super) payload_digest: Sha256Digest,
    pub(super) threshold: u16,
    pub(super) collected: usize,
    pub(super) remaining: usize,
    pub(super) collected_key_ids: Vec<String>,
    pub(super) eligible_key_ids: Vec<String>,
    pub(super) ready: bool,
    pub(super) completed: bool,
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
pub(in super::super) fn observe_request_dir(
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
pub(in super::super) fn signing_facts(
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
pub(in super::super) fn role_keys_and_identities(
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

pub(super) fn collect_status_entries(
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
