//! Surface TUF state derivation and destination metadata observation facts.
//!
//! Computes the next immutable TUF metadata and timestamp versions from
//! anonymously read-back surface bytes and observes signing and freshness
//! facts for the release workflow planner.

use anyhow::{Context as _, Result, bail};
use aos_release_format::canonical;
use aos_release_format::digest::Sha256Digest;
use aos_release_format::multiparty::ThresholdArtifactKind;
use aos_release_format::plan::{PlannedDestination, ReleaseClass, ReleasePlan, SurfaceRole};
use aos_release_format::signing::SignerRole;
use aos_release_format::tuf::{SnapshotMetadataV1, TimestampMetadataV1, TufEnvelopeV1, TufRole};
use serde::{Deserialize, Serialize};

use super::super::super::config::{MaintainerConfig, SigningMode};
use super::super::super::sign_share;
use super::super::Session;
use super::super::observe::Observation;
use super::super::planner::SurfaceMetadataFacts;
use super::super::sign;
use super::{SURFACE_TUF_STATE, parse_timestamp};

/// TUF state a surface served when its next metadata versions were chosen.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(in super::super) struct SurfaceTufState {
    /// Exact schema identifier.
    pub(in super::super) schema_version: String,
    /// Destination that publishes the surface's metadata.
    pub(in super::super) destination: String,
    /// Planned surface identity.
    pub(in super::super) surface_identity: String,
    /// Version of the served timestamp, or zero when the surface serves none.
    pub(in super::super) timestamp_version: u64,
    /// Version of the snapshot the served timestamp names, or zero.
    pub(in super::super) snapshot_version: u64,
    /// Highest non-root metadata version the served snapshot describes, or
    /// zero, raised past any abandoned versions the surface already serves.
    pub(in super::super) metadata_version: u64,
}

impl SurfaceTufState {
    /// Derives the state from a surface's served timestamp and snapshot bytes.
    ///
    /// Only versions are taken from the served bytes; the snapshot must be
    /// exactly the one the timestamp describes. `step timestamp refresh`
    /// verifies the served timestamp's signatures before it is continued.
    ///
    /// # Errors
    /// Returns an error for noncanonical or malformed metadata, a foreign
    /// registry, or a snapshot that is missing or differs from the
    /// timestamp's description.
    pub(in super::super) fn from_served(
        registry: &str,
        destination: &str,
        surface_identity: &str,
        timestamp: Option<&[u8]>,
        snapshot: Option<&[u8]>,
    ) -> Result<Self> {
        let mut state = Self {
            schema_version: SURFACE_TUF_STATE.to_owned(),
            destination: destination.to_owned(),
            surface_identity: surface_identity.to_owned(),
            timestamp_version: 0,
            snapshot_version: 0,
            metadata_version: 0,
        };
        let Some(timestamp) = timestamp else {
            return Ok(state);
        };

        let timestamp = parse_timestamp(timestamp, "served TUF timestamp")?;
        let snapshot = snapshot.context("surface serves a timestamp without its snapshot")?;
        let description = &timestamp.signed.snapshot;
        if Sha256Digest::of_bytes(snapshot) != description.sha256
            || u64::try_from(snapshot.len())? != description.length
        {
            bail!("served TUF snapshot differs from the served timestamp's description");
        }
        canonical::require_canonical(snapshot, "served TUF snapshot")?;
        let snapshot: TufEnvelopeV1<SnapshotMetadataV1> =
            canonical::from_slice(snapshot, "served TUF snapshot")?;
        if timestamp.signed.registry != registry || snapshot.signed.registry != registry {
            bail!("surface serves TUF metadata for a different registry");
        }
        if snapshot.signed.version != description.version {
            bail!("served TUF snapshot version differs from the timestamp's description");
        }

        state.timestamp_version = timestamp.signed.version;
        state.snapshot_version = snapshot.signed.version;
        // Root versions follow root rotation, not releases; every other role
        // must advance past what the surface already serves.
        state.metadata_version = snapshot
            .signed
            .metadata
            .iter()
            .filter(|described| !described.path.ends_with(".root.json"))
            .map(|described| described.version)
            .chain([snapshot.signed.version])
            .max()
            .unwrap_or(snapshot.signed.version);
        Ok(state)
    }

    /// Returns the version of the release's targets, delegated, and snapshot metadata.
    ///
    /// # Errors
    /// Returns an error when the version would overflow.
    pub(in super::super) fn next_metadata_version(&self) -> Result<u64> {
        self.metadata_version
            .checked_add(1)
            .context("surface TUF metadata version overflowed")
    }
}

/// Returns the version the next timestamp takes after `previous`, or 1 for none.
///
/// # Errors
/// Returns an error for a malformed previous timestamp or version overflow.
pub(in super::super) fn next_timestamp_version(previous: Option<&[u8]>) -> Result<u64> {
    let Some(previous) = previous else {
        return Ok(1);
    };
    parse_timestamp(previous, "served TUF timestamp")?
        .signed
        .version
        .checked_add(1)
        .context("TUF timestamp version overflowed")
}

/// Observes the surface-metadata facts of one destination.
///
/// An unpublished destination publishes its surface's metadata unless the
/// surface already holds this release (another destination published it
/// there). A published destination owns metadata exactly when its TUF set
/// exists.
///
/// # Errors
/// Returns an error for an unreadable refreshed timestamp.
pub(in super::super) fn facts(
    session: &Session,
    observation: &Observation,
    destination: &PlannedDestination,
) -> Result<Option<SurfaceMetadataFacts>> {
    let work = &session.work;
    let name = destination.name.as_str();
    let owns = match observation.state_of(name) {
        None => !observation.journal.as_ref().is_some_and(|(_, journal)| {
            journal
                .summary
                .surface_holds_publication(destination.surface)
        }),
        Some(_) => work.tuf_metadata(name).is_dir(),
    };
    if !owns {
        return Ok(None);
    }

    let refreshed = work.refreshed_timestamp(name);
    let timestamp_expires = if refreshed.is_file() {
        let bytes =
            super::super::super::capture::control_file(&refreshed, "refreshed TUF timestamp")?;
        let timestamp = parse_timestamp(&bytes, "refreshed TUF timestamp")?;
        Some(super::super::observe::parse_time(
            &timestamp.signed.expires,
        )?)
    } else {
        None
    };

    let multiparty = session.config.effective_signing_mode() == SigningMode::Multiparty;
    let delegated_role = TufRole::for_release(session.plan.release_class).signer_role();
    let tuf_signing_dir = work.destination_signing(name);
    let tuf_targets_signing = sign::signing_facts(
        &session.config,
        &tuf_signing_dir,
        ThresholdArtifactKind::TufTargets,
        role_threshold(&session.plan, SignerRole::TufTargets),
        multiparty,
    )?;
    let tuf_delegated_signing = sign::signing_facts(
        &session.config,
        &tuf_signing_dir,
        ThresholdArtifactKind::TufDelegated,
        role_threshold(&session.plan, delegated_role),
        multiparty,
    )?;
    let tuf_snapshot_signing = sign::signing_facts(
        &session.config,
        &tuf_signing_dir,
        ThresholdArtifactKind::TufSnapshot,
        role_threshold(&session.plan, SignerRole::TufSnapshot),
        multiparty,
    )?;
    let ts_signing_dir = work.timestamp_signing(name);
    let timestamp_signing = sign::signing_facts(
        &session.config,
        &ts_signing_dir,
        ThresholdArtifactKind::TufTimestamp,
        role_threshold(&session.plan, SignerRole::TufTimestamp),
        multiparty,
    )?;
    let pending_timestamp_expires = if timestamp_expires.is_none() && timestamp_signing.prepared {
        let request = sign_share::read_canonical_request(&work.timestamp_signing_request(name))?;
        let payload = request.decode_payload()?;
        let pending: TimestampMetadataV1 =
            canonical::from_slice(&payload, "pending TUF timestamp payload")?;
        Some(super::super::observe::parse_time(&pending.expires)?)
    } else {
        None
    };

    Ok(Some(SurfaceMetadataFacts {
        record_required: destination.surface == SurfaceRole::Production,
        record: work.release_record(name).is_file(),
        tuf: work.tuf_metadata(name).is_dir(),
        multiparty,
        tuf_targets_signing,
        tuf_delegated_signing,
        tuf_snapshot_signing,
        timestamp_signing,
        pending_timestamp_expires,
        timestamp_expires,
        composed: work.composed_surface(name).is_dir() && work.surface_overlay(name).is_dir(),
        timestamp_published: work
            .timestamp_publication(name)
            .join("publication-evidence.json")
            .is_file(),
        missing_config: missing_config(&session.config, session.plan.release_class),
    }))
}

fn role_threshold(plan: &ReleasePlan, role: SignerRole) -> u16 {
    plan.signers
        .iter()
        .find(|requirement| requirement.role == role)
        .map_or(1, |requirement| requirement.threshold)
}

/// Names the first maintainer-configuration key the TUF steps need but lack.
///
/// The steps need `[tuf]` for the root and its independent trust, and the
/// targets, release-class, snapshot, and timestamp signer roles.
pub(in super::super) fn missing_config(
    config: &MaintainerConfig,
    class: ReleaseClass,
) -> Option<String> {
    if config.tuf.is_none() {
        return Some("[tuf] (root, trusted_root_keys, trusted_root_threshold)".to_owned());
    }
    [
        SignerRole::TufTargets,
        TufRole::for_release(class).signer_role(),
        SignerRole::TufSnapshot,
        SignerRole::TufTimestamp,
    ]
    .into_iter()
    .find(|role| config.role_keys(*role).is_err())
    .map(|role| format!("[signer.roles.{}]", role_name(role)))
}

/// Returns a signer role's public spelling, such as `tuf-snapshot`.
fn role_name(role: SignerRole) -> String {
    serde_json::to_value(role)
        .ok()
        .and_then(|value| value.as_str().map(str::to_owned))
        .unwrap_or_else(|| format!("{role:?}"))
}
