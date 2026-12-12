//! Local epoch-lease floors, clock bounds, and verifier admission checks.

use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};

use super::wire::{contains, digest, key, prefix};
use super::{
    EpochLeasePayload, EpochLeaseVerifier, LeaseCohort, LeaseEffect, LeaseInteger,
    LeaseTimingProfile,
};
use crate::storage_authority::CreatePhysicalStorageAuthority;
use crate::storage_authority::StorageAuthorityAdmissionState;
use crate::storage_authority::canonical_digest;
use crate::storage_authority::control::StorageAuthorityPublication;

/// Trusted adapter observation with an explicitly qualified uncertainty bound.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LeaseClock {
    /// Observed Unix seconds; the adapter must detect clock rollback.
    pub observed_at: i64,
    /// Qualified absolute uncertainty, in seconds.
    pub uncertainty: i64,
}

impl LeaseClock {
    pub(super) fn bounds(
        self,
        profile: &LeaseTimingProfile,
        floor: LeaseInteger,
    ) -> Result<(i64, i64)> {
        profile.validate()?;
        ensure!(
            self.observed_at >= floor.get()
                && self.uncertainty >= 0
                && self.uncertainty <= profile.maximum_clock_uncertainty.get(),
            "unqualified or rolled-back clock"
        );
        let lower = self
            .observed_at
            .checked_sub(self.uncertainty)
            .ok_or_else(|| anyhow::anyhow!("clock underflow"))?;
        let upper = self
            .observed_at
            .checked_add(self.uncertainty)
            .ok_or_else(|| anyhow::anyhow!("clock overflow"))?;
        ensure!(lower >= 0, "indeterminate negative clock bound");
        Ok((lower, upper))
    }
}

/// Durable per-object epoch/time floors and maximum observed issuance witness.
///
/// Concurrent authentic tokens remain reusable within one admitted epoch. The
/// sequence witness detects forks at the retained maximum, not every forgotten
/// lower sequence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EpochLeaseFloor {
    /// Permanent authority creation facts.
    pub authority: CreatePhysicalStorageAuthority,
    /// Configured immutable executor.
    pub executor_identity: String,
    /// Exact permanent full physical key selecting this guard.
    pub full_key: String,
    /// Largest observed epoch, zero only for a freshly qualified guard.
    pub generation: LeaseInteger,
    /// Admission digest, absent only before observing an epoch.
    pub admission_digest: Option<String>,
    /// Entire-publication digest, absent only before observing an epoch.
    pub publication_digest: Option<String>,
    /// Largest observed authority-wide sequence, not a same-epoch token cutoff.
    pub lease_sequence: LeaseInteger,
    /// Exact payload digest at the maximum; lower-token digests are not retained.
    pub payload_digest: Option<String>,
    /// Whether a trusted live denied publication forbids this epoch.
    pub denied: bool,
    /// Terminal retirement, retained even if a later token is correctly signed.
    pub retired: bool,
    /// Largest retained observed clock value.
    pub clock_floor: LeaseInteger,
}

impl EpochLeaseFloor {
    /// Initializes a newly qualified guard within an existing permanent domain.
    ///
    /// This does not prove the guard is fresh and must not reset a used guard.
    ///
    /// # Errors
    /// Returns an error for malformed permanent facts, executor, profile or time.
    pub fn initialize_fresh_guard(
        authority: CreatePhysicalStorageAuthority,
        executor: String,
        full_key: String,
        profile: &LeaseTimingProfile,
        clock: LeaseClock,
    ) -> Result<Self> {
        authority.validate()?;
        key(&executor, 255)?;
        prefix(&full_key, 1024)?;
        ensure!(
            !full_key.is_empty() && contains(&full_key, &authority.qualified_managed_prefix),
            "guard key exceeds permanent scope"
        );
        clock.bounds(profile, LeaseInteger::new(0)?)?;
        Ok(Self {
            authority,
            executor_identity: executor,
            full_key,
            generation: LeaseInteger::new(0)?,
            admission_digest: None,
            publication_digest: None,
            lease_sequence: LeaseInteger::new(0)?,
            payload_digest: None,
            denied: false,
            retired: false,
            clock_floor: LeaseInteger::new(clock.observed_at)?,
        })
    }

    fn validate(&self) -> Result<()> {
        self.authority.validate()?;
        key(&self.executor_identity, 255)?;
        prefix(&self.full_key, 1024)?;
        ensure!(
            !self.full_key.is_empty()
                && contains(&self.full_key, &self.authority.qualified_managed_prefix),
            "guard key exceeds permanent scope"
        );
        ensure!(
            self.generation.get() <= crate::storage_authority::control::MAX_AUTHORITY_GENERATION,
            "invalid floor generation"
        );
        ensure!(
            (self.generation.get() == 0) == self.admission_digest.is_none()
                && self.admission_digest.is_none() == self.publication_digest.is_none(),
            "incomplete epoch floor"
        );
        if let Some(value) = &self.admission_digest {
            digest(value)?;
        }
        if let Some(value) = &self.publication_digest {
            digest(value)?;
        }
        ensure!(
            (self.lease_sequence.get() == 0) == self.payload_digest.is_none(),
            "incomplete sequence floor"
        );
        if let Some(value) = &self.payload_digest {
            digest(value)?;
        }
        ensure!(
            self.generation.get() > 0 || self.lease_sequence.get() == 0,
            "sequence without observed epoch"
        );
        ensure!(!self.retired || self.denied, "retirement without denial");
        ensure!(
            !self.denied || self.generation.get() > 0,
            "denial without observed epoch"
        );
        Ok(())
    }

    /// Prepares a floor from an independently authenticated live denied head.
    ///
    /// This accepts no unauthenticated push event. The caller must persist the
    /// returned floor before relying on denial.
    ///
    /// # Errors
    /// Returns an error for an admitted, lower/forked or mismatched publication.
    pub fn observe_trusted_denial(
        &self,
        publication: &StorageAuthorityPublication,
        profile: &LeaseTimingProfile,
        clock: LeaseClock,
    ) -> Result<Self> {
        self.validate()?;
        publication.validate(&self.authority.guard_namespace_id, &self.executor_identity)?;
        ensure!(
            publication.authority == self.authority
                && publication.admission.state != StorageAuthorityAdmissionState::Admitted,
            "not a matching denied head"
        );
        ensure!(
            !self.retired
                || (publication.admission.state == StorageAuthorityAdmissionState::Retired
                    && publication.generation == self.generation.get()),
            "retirement is terminal"
        );
        let pub_digest = canonical_digest(publication)?;
        self.check_epoch(publication.generation, &publication.digest, &pub_digest)?;
        clock.bounds(profile, self.clock_floor)?;
        let mut next = self.clone();
        next.generation = LeaseInteger::new(publication.generation)?;
        next.admission_digest = Some(publication.digest.clone());
        next.publication_digest = Some(pub_digest);
        next.denied = true;
        next.retired = publication.admission.state == StorageAuthorityAdmissionState::Retired;
        next.clock_floor = LeaseInteger::new(clock.observed_at)?;
        Ok(next)
    }

    fn check_epoch(&self, generation: i64, admission: &str, publication: &str) -> Result<()> {
        ensure!(
            generation >= self.generation.get(),
            "lease epoch below local floor"
        );
        if generation == self.generation.get() {
            ensure!(
                self.admission_digest.as_deref() == Some(admission)
                    && self.publication_digest.as_deref() == Some(publication),
                "same-generation publication fork"
            );
        }
        Ok(())
    }
}

/// Pure validated payload and proposed durable local floor, without readiness.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedEpochLease {
    /// Authenticated exact payload.
    pub payload: EpochLeasePayload,
    /// Caller must persist this before new dispatch admission.
    pub next_floor: EpochLeaseFloor,
}

/// An exact signed lease payload authenticated against one pinned issuer key.
///
/// Authentication alone grants no dispatch authority. Callers must validate the
/// current cohort, profile, permanent floor, key, effect and clock at every
/// admission boundary.
#[derive(Debug, Clone)]
pub struct AuthenticatedEpochLease {
    payload: EpochLeasePayload,
}

impl EpochLeaseVerifier {
    /// Authenticates canonical lease bytes without admitting an operation.
    ///
    /// # Errors
    /// Returns an error for malformed, noncanonical, incorrectly signed or
    /// untrusted lease bytes. Current admission requires a subsequent call to
    /// [`AuthenticatedEpochLease::validate`].
    pub fn authenticate_lease(&self, bytes: &[u8]) -> Result<AuthenticatedEpochLease> {
        Ok(AuthenticatedEpochLease {
            payload: self.verify(bytes)?,
        })
    }

    /// Authenticates exact cohort/time/effect/key against a retained local floor.
    ///
    /// # Errors
    /// Returns an error for malformed/untrusted envelope, snapshot/profile/key/
    /// effect mismatch, stale/forked epoch, a fork at the retained maximum
    /// sequence, issuance rollback across epochs, denial or invalid time.
    #[allow(clippy::too_many_arguments)]
    pub fn validate_lease(
        &self,
        bytes: &[u8],
        expected: &LeaseCohort,
        profile: &LeaseTimingProfile,
        floor: &EpochLeaseFloor,
        full_key: &str,
        effect: LeaseEffect,
        clock: LeaseClock,
    ) -> Result<ValidatedEpochLease> {
        floor.validate()?;
        ensure!(!floor.retired, "retirement is terminal");
        expected.validate()?;
        profile.validate()?;
        self.authenticate_lease(bytes)?
            .validate(expected, profile, floor, full_key, effect, clock)
    }
}

impl AuthenticatedEpochLease {
    /// Validates current admission for the exact authenticated payload.
    ///
    /// # Errors
    /// Returns an error for snapshot/profile/key/effect mismatch, stale or forked
    /// epochs, issuance rollback, local denial, retirement or invalid time.
    pub fn validate(
        &self,
        expected: &LeaseCohort,
        profile: &LeaseTimingProfile,
        floor: &EpochLeaseFloor,
        full_key: &str,
        effect: LeaseEffect,
        clock: LeaseClock,
    ) -> Result<ValidatedEpochLease> {
        floor.validate()?;
        ensure!(!floor.retired, "retirement is terminal");
        expected.validate()?;
        profile.validate()?;
        let payload = &self.payload;
        ensure!(
            payload.cohort == *expected && payload.timing_profile == *profile,
            "immutable cohort or pinned time profile mismatch"
        );
        ensure!(
            payload.cohort.authority == floor.authority
                && payload.cohort.executor_identity == floor.executor_identity,
            "permanent floor domain mismatch"
        );
        prefix(full_key, 1024)?;
        ensure!(
            full_key == floor.full_key
                && !full_key.is_empty()
                && contains(full_key, &expected.admitted_prefix)
                && expected.allowed_effects.contains(&effect),
            "key or effect exceeds cohort scope"
        );
        floor.check_epoch(
            expected.admission_generation.get(),
            &expected.admission_digest,
            &expected.publication_digest,
        )?;
        ensure!(
            !(floor.denied && expected.admission_generation == floor.generation),
            "epoch locally denied"
        );
        let commitment = payload.digest()?;
        if expected.admission_generation > floor.generation {
            ensure!(
                payload.lease_sequence > floor.lease_sequence,
                "new epoch sequence does not advance retained maximum"
            );
        }
        if payload.lease_sequence == floor.lease_sequence {
            ensure!(
                floor.payload_digest.as_deref() == Some(commitment.as_str()),
                "same-sequence lease fork"
            );
        }
        validate_time(payload, floor.clock_floor, clock)?;

        let mut next = floor.clone();
        next.generation = expected.admission_generation;
        next.admission_digest = Some(expected.admission_digest.clone());
        next.publication_digest = Some(expected.publication_digest.clone());
        if payload.lease_sequence > floor.lease_sequence {
            next.lease_sequence = payload.lease_sequence;
            next.payload_digest = Some(commitment);
        }
        next.denied = false;
        next.clock_floor = LeaseInteger::new(clock.observed_at)?;
        Ok(ValidatedEpochLease {
            payload: payload.clone(),
            next_floor: next,
        })
    }
}

pub(super) fn validate_time(
    payload: &EpochLeasePayload,
    floor: LeaseInteger,
    clock: LeaseClock,
) -> Result<()> {
    let (_, latest) = clock.bounds(&payload.timing_profile, floor)?;
    ensure!(
        payload.issued_at.get() <= latest && latest < payload.not_after.get(),
        "lease not yet valid or expired under qualified uncertainty"
    );
    Ok(())
}
