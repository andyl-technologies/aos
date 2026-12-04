//! Timestamp freshness, continuity, and snapshot-binding verification.

use anyhow::{Context as _, Result, bail};

use super::metadata::{
    RootMetadataV1, SnapshotMetadataV1, TimestampMetadataV1, TufEnvelopeV1,
    TufMetadataDescriptionV1, TufRole, metadata_description,
};
use super::verify::{
    parse_utc, policy, root_keys, root_policies, validate_root, verify_declared_identities,
    verify_envelope,
};


/// Verifies a fresh timestamp over an exact already-authorized snapshot.
///
/// # Errors
///
/// Returns an error for wrong role policy, expiry, rollback, signature failure,
/// or a snapshot version, length, path, or digest mismatch.
pub fn verify_timestamp(
    timestamp: &TufEnvelopeV1<TimestampMetadataV1>,
    root: &RootMetadataV1,
    snapshot: &TufEnvelopeV1<SnapshotMetadataV1>,
    previous_version: Option<u64>,
    now: std::time::SystemTime,
) -> Result<()> {
    validate_root(root)?;
    if timestamp.signed.registry != root.registry || snapshot.signed.registry != root.registry {
        bail!("TUF timestamp chain crosses registry trust domains");
    }
    validate_timestamp_freshness(&timestamp.signed, now)?;
    let keys = root_keys(root)?;
    let policies = root_policies(root)?;
    verify_envelope(
        timestamp,
        policy(&policies, TufRole::Timestamp)?,
        &keys,
        now,
    )?;
    verify_declared_identities(timestamp, root)?;
    if previous_version.is_some_and(|version| timestamp.signed.version <= version) {
        bail!("TUF timestamp version did not increase");
    }
    let expected = metadata_description(
        format!("{}.snapshot.json", snapshot.signed.version),
        snapshot.signed.version,
        snapshot,
    )?;
    if timestamp.signed.snapshot != expected {
        bail!("TUF timestamp does not name the exact authorized snapshot");
    }
    Ok(())
}

/// Verifies a prior timestamp for monotonic refresh even after its expiry.
///
/// This is [`verify_prior_timestamp_for_continuity`] in
/// [`TimestampContinuity::SameSnapshot`] mode. The prior envelope is checked
/// at its own issuance instant, including its signature threshold, 48-hour
/// validity window, and exact snapshot binding. This permits recovery from an
/// expired freshness pointer without permitting rollback or authorizing a
/// different snapshot.
///
/// # Errors
///
/// Returns an error for malformed time, signature or role-policy failure, or
/// when the prior timestamp does not name `snapshot` exactly.
pub fn verify_prior_timestamp_for_refresh(
    timestamp: &TufEnvelopeV1<TimestampMetadataV1>,
    root: &RootMetadataV1,
    snapshot: &TufEnvelopeV1<SnapshotMetadataV1>,
) -> Result<()> {
    verify_prior_timestamp_for_continuity(
        timestamp,
        root,
        snapshot,
        TimestampContinuity::SameSnapshot,
    )
}

/// How a new timestamp continues the timestamp a surface currently serves.
///
/// The mode is selected by [`TimestampContinuity::between`] from the prior
/// timestamp and the snapshot the new timestamp will name; callers never
/// choose it freely.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TimestampContinuity {
    /// Freshness renewal: the prior timestamp names exactly this snapshot.
    SameSnapshot,
    /// Release succession: the prior timestamp names a snapshot with a lower
    /// version, and the new timestamp moves the surface forward to this one.
    NewSnapshot,
}

impl TimestampContinuity {
    /// Selects the continuity mode of a timestamp over `snapshot`.
    ///
    /// # Errors
    ///
    /// Returns an error when the prior timestamp names a snapshot whose
    /// version is not lower than `snapshot`'s without naming `snapshot`
    /// exactly (a snapshot rollback or a conflicting snapshot at the same
    /// version), or when `snapshot` cannot be canonically described.
    pub fn between(
        previous: &TimestampMetadataV1,
        snapshot: &TufEnvelopeV1<SnapshotMetadataV1>,
    ) -> Result<Self> {
        if previous.snapshot == snapshot_description(snapshot)? {
            return Ok(Self::SameSnapshot);
        }
        if snapshot.signed.version > previous.snapshot.version {
            return Ok(Self::NewSnapshot);
        }
        bail!(
            "TUF snapshot version {} does not advance past the prior timestamp's snapshot {}",
            snapshot.signed.version,
            previous.snapshot.version
        )
    }
}

/// Verifies a prior timestamp as the continuity anchor for a new timestamp.
///
/// The prior envelope is checked at its own issuance instant, including its
/// registry, signature threshold under the trusted root's timestamp policy,
/// and 48-hour validity window, so an expired pointer can still anchor a
/// monotonic successor. `mode` then fixes what it must name:
///
/// - [`TimestampContinuity::SameSnapshot`]: exactly `snapshot`;
/// - [`TimestampContinuity::NewSnapshot`]: a snapshot whose version is lower
///   than `snapshot`'s.
///
/// # Errors
///
/// Returns an error for malformed time, a registry mismatch, signature or
/// role-policy failure, or a snapshot binding that violates `mode`.
pub fn verify_prior_timestamp_for_continuity(
    timestamp: &TufEnvelopeV1<TimestampMetadataV1>,
    root: &RootMetadataV1,
    snapshot: &TufEnvelopeV1<SnapshotMetadataV1>,
    mode: TimestampContinuity,
) -> Result<()> {
    let issued = parse_utc(&timestamp.signed.issued_at, "TUF timestamp issuance")?;
    validate_root(root)?;
    if timestamp.signed.registry != root.registry || snapshot.signed.registry != root.registry {
        bail!("prior TUF timestamp chain crosses registry trust domains");
    }
    validate_timestamp_freshness(&timestamp.signed, issued)?;
    let keys = root_keys(root)?;
    let policies = root_policies(root)?;
    verify_envelope(
        timestamp,
        policy(&policies, TufRole::Timestamp)?,
        &keys,
        issued,
    )?;
    verify_declared_identities(timestamp, root)?;
    require_snapshot_binding(&timestamp.signed, snapshot, mode)
}

/// Verifies that `next` is the exact successor of `previous` over `snapshot`.
///
/// In both modes the version increases by exactly one and `next` names
/// `snapshot` exactly. [`TimestampContinuity::NewSnapshot`] additionally
/// requires `next` to be issued no earlier than `previous` and `snapshot`'s
/// version to exceed the prior snapshot's version.
///
/// # Errors
///
/// Returns an error for a skipped or repeated version, a registry mismatch,
/// a malformed or regressing issuance time, or a snapshot binding that
/// violates `mode`.
pub fn verify_timestamp_succession(
    previous: &TimestampMetadataV1,
    next: &TimestampMetadataV1,
    snapshot: &TufEnvelopeV1<SnapshotMetadataV1>,
    mode: TimestampContinuity,
) -> Result<()> {
    if next.registry != previous.registry {
        bail!("TUF timestamp succession crosses registry trust domains");
    }
    if Some(next.version) != previous.version.checked_add(1) {
        bail!("TUF timestamp version must increase by exactly one");
    }
    if next.snapshot != snapshot_description(snapshot)? {
        bail!("TUF timestamp does not name the exact authorized snapshot");
    }
    require_snapshot_binding(previous, snapshot, mode)?;
    if mode == TimestampContinuity::NewSnapshot
        && parse_utc(&next.issued_at, "TUF timestamp issuance")?
            < parse_utc(&previous.issued_at, "prior TUF timestamp issuance")?
    {
        bail!("TUF timestamp for a new snapshot is issued before its predecessor");
    }
    Ok(())
}

/// Requires the prior timestamp's snapshot binding that `mode` demands.
pub(super) fn require_snapshot_binding(
    previous: &TimestampMetadataV1,
    snapshot: &TufEnvelopeV1<SnapshotMetadataV1>,
    mode: TimestampContinuity,
) -> Result<()> {
    match mode {
        TimestampContinuity::SameSnapshot => {
            if previous.snapshot != snapshot_description(snapshot)? {
                bail!("prior TUF timestamp does not name the exact snapshot");
            }
        }
        TimestampContinuity::NewSnapshot => {
            if snapshot.signed.version <= previous.snapshot.version {
                bail!(
                    "TUF snapshot version {} does not exceed the prior snapshot version {}",
                    snapshot.signed.version,
                    previous.snapshot.version
                );
            }
        }
    }
    Ok(())
}

/// Returns the canonical timestamp description of one snapshot envelope.
fn snapshot_description(
    snapshot: &TufEnvelopeV1<SnapshotMetadataV1>,
) -> Result<TufMetadataDescriptionV1> {
    metadata_description(
        format!("{}.snapshot.json", snapshot.signed.version),
        snapshot.signed.version,
        snapshot,
    )
}


pub(super) fn validate_timestamp_freshness(
    timestamp: &TimestampMetadataV1,
    now: std::time::SystemTime,
) -> Result<()> {
    if !timestamp.issued_at.ends_with('Z') || !timestamp.expires.ends_with('Z') {
        bail!("TUF timestamp times must be RFC 3339 UTC");
    }
    let issued = humantime::parse_rfc3339(&timestamp.issued_at)
        .context("parsing TUF timestamp issuance time")?;
    let expiry =
        humantime::parse_rfc3339(&timestamp.expires).context("parsing TUF timestamp expiry")?;
    if issued > now
        || expiry <= issued
        || expiry.duration_since(issued)? > std::time::Duration::from_secs(48 * 60 * 60)
    {
        bail!("TUF timestamp exceeds its 48-hour freshness policy");
    }
    Ok(())
}

