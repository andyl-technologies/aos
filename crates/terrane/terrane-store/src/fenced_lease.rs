//! Generic monotonic `CLOCK_BOOTTIME` fencing guard ([`FencedLease`]) shared by
//! both `terrane-compact` and `terrane-gc`.
//!
//! # Fencing invariants
//!
//! 1. **Pre-RPC sampling**: `boot_before = clock.boottime_secs()` is ALWAYS
//!    sampled *before* issuing the store RPC that acquires or renews the lease
//!    and reads `store_now`, so any network latency or GC pause shrinks the
//!    local fencing window rather than extending it past lease expiry.
//! 2. **Half-window proactive renewal**: [`FencedLease::needs_renewal`] triggers
//!    once half of the safe fencing window (`(term_secs - margin_secs) / 2`)
//!    has elapsed.
//! 3. **Fail-closed UUID check**: [`FencedLease::verify_store_uuid`] re-reads
//!    `STORE` and aborts immediately with [`FencedLeaseError::StoreUuidRotated`]
//!    if the backing bucket was replaced or reinitialized.

use std::future::Future;

use bytes::Bytes;
use terrane_format::keys::StoreKey;
use terrane_format::records::StoreRecord;
use thiserror::Error;

use crate::backend::{ObjectStore, TypedStore};
use crate::clock::Clock;
use crate::error::StoreError;
use crate::model::SwapOutcome;

/// Failure returned by [`FencedLease`] validation, UUID verification, or renewal.
#[derive(Debug, Error)]
pub enum FencedLeaseError {
    /// Lease timing bounds (`margin_secs > 0 && term_secs > margin_secs`) were invalid.
    #[error("invalid lease timing: {reason}")]
    InvalidTiming {
        /// Diagnostic detail.
        reason: &'static str,
    },

    /// Monotonic `CLOCK_BOOTTIME` reached or exceeded the safe fencing deadline.
    #[error(
        "lease fencing deadline expired (boottime={now_boottime}, deadline={deadline_boottime})"
    )]
    FencingExpired {
        /// Current observed `CLOCK_BOOTTIME` seconds.
        now_boottime: u64,
        /// Hard fencing deadline in `CLOCK_BOOTTIME` seconds.
        deadline_boottime: u64,
    },

    /// Conditional `SWAP` on the lease object returned [`SwapOutcome::Mismatch`].
    #[error("lease was lost to a concurrent holder (CAS mismatch)")]
    LeaseLost,

    /// The `STORE` record disappeared while the lease was held.
    #[error("STORE record is absent while verifying store UUID")]
    MissingStoreRecord,

    /// The `STORE` UUID changed while the lease was held (bucket replaced/reinitialized).
    #[error("STORE UUID rotated while lease was held")]
    StoreUuidRotated {
        /// UUID observed when the lease was acquired.
        expected: [u8; 16],
        /// UUID observed during verification.
        observed: [u8; 16],
    },

    /// Underlying store or format error.
    #[error(transparent)]
    Store(#[from] StoreError),
}

/// Validated lease duration and `CLOCK_BOOTTIME` safety margin.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LeaseTiming {
    /// Full lease term in seconds written into the lease record (`expires_at = store_now + term_secs`).
    pub term_secs: u64,
    /// Safety margin in seconds subtracted from `term_secs` to bound local `CLOCK_BOOTTIME` execution.
    pub margin_secs: u64,
}

impl LeaseTiming {
    /// Constructs validated [`LeaseTiming`], requiring `margin_secs > 0` and
    /// `term_secs > margin_secs`.
    ///
    /// # Errors
    ///
    /// Returns [`FencedLeaseError::InvalidTiming`] if bounds are invalid.
    pub const fn new(term_secs: u64, margin_secs: u64) -> Result<Self, FencedLeaseError> {
        if margin_secs == 0 {
            return Err(FencedLeaseError::InvalidTiming {
                reason: "lease margin_secs must be strictly positive",
            });
        }
        if term_secs <= margin_secs {
            return Err(FencedLeaseError::InvalidTiming {
                reason: "lease term_secs must strictly exceed margin_secs",
            });
        }
        Ok(Self {
            term_secs,
            margin_secs,
        })
    }

    /// Safe local execution window (`term_secs - margin_secs`).
    #[must_use]
    pub const fn fencing_window_secs(self) -> u64 {
        self.term_secs.saturating_sub(self.margin_secs)
    }

    /// Half-window threshold (`fencing_window_secs() / 2`) triggering proactive
    /// renewal once remaining time falls at or below this bound.
    #[must_use]
    pub const fn renewal_lead_secs(self) -> u64 {
        self.fencing_window_secs() / 2
    }
}

/// Samples `clock.boottime_secs()` strictly **before** polling `rpc`, returning
/// `(boot_before, output)` so callers can construct a [`FencedLease`] whose
/// deadline conservatively accounts for RPC round-trip latency.
pub async fn sample_boottime_before_rpc<Fut, T, E>(
    clock: &dyn Clock,
    rpc: Fut,
) -> Result<(u64, T), E>
where
    Fut: Future<Output = Result<T, E>>,
{
    let boot_before = clock.boottime_secs();
    let result = rpc.await?;
    Ok((boot_before, result))
}

/// Active lease guarded by a monotonic `CLOCK_BOOTTIME` fencing deadline and
/// pinned `STORE` UUID, reusable across both `terrane-compact` (`CompactLease`)
/// and `terrane-gc` (`Lease`).
#[derive(Debug, Clone)]
pub struct FencedLease<L> {
    store_record: StoreRecord,
    lease: L,
    etag: String,
    lease_key: String,
    acquired_boottime: u64,
    fencing_deadline_boottime: u64,
    store_now: u64,
    timing: LeaseTiming,
}

impl<L> FencedLease<L> {
    /// Constructs a [`FencedLease`] from an acquired lease record, using
    /// `boot_before` sampled **before** the acquisition RPC.
    #[must_use]
    pub fn from_acquisition(
        store_record: StoreRecord,
        lease: L,
        etag: String,
        lease_key: String,
        boot_before: u64,
        store_now: u64,
        timing: LeaseTiming,
    ) -> Self {
        let fencing_deadline_boottime = boot_before.saturating_add(timing.fencing_window_secs());
        Self {
            store_record,
            lease,
            etag,
            lease_key,
            acquired_boottime: boot_before,
            fencing_deadline_boottime,
            store_now,
            timing,
        }
    }

    /// Returns the pinned [`StoreRecord`] observed when the lease was acquired.
    #[must_use]
    pub const fn store_record(&self) -> &StoreRecord {
        &self.store_record
    }

    /// Returns the current lease payload `L`.
    #[must_use]
    pub const fn lease(&self) -> &L {
        &self.lease
    }

    /// Returns the current entity tag of the lease object in the store.
    #[must_use]
    pub fn etag(&self) -> &str {
        &self.etag
    }

    /// Returns the rendered store key holding the lease object.
    #[must_use]
    pub fn lease_key(&self) -> &str {
        &self.lease_key
    }

    /// Returns the `CLOCK_BOOTTIME` value sampled prior to the last acquisition/renewal RPC.
    #[must_use]
    pub const fn acquired_boottime(&self) -> u64 {
        self.acquired_boottime
    }

    /// Returns the hard `CLOCK_BOOTTIME` deadline after which mutations are forbidden.
    #[must_use]
    pub const fn fencing_deadline_boottime(&self) -> u64 {
        self.fencing_deadline_boottime
    }

    /// Returns the most recent store clock observed on acquisition or renewal.
    #[must_use]
    pub const fn store_now(&self) -> u64 {
        self.store_now
    }

    /// Returns the configured [`LeaseTiming`].
    #[must_use]
    pub const fn timing(&self) -> LeaseTiming {
        self.timing
    }

    /// Returns `Ok(())` strictly while `clock.boottime_secs() < self.fencing_deadline_boottime`.
    ///
    /// # Errors
    ///
    /// Returns [`FencedLeaseError::FencingExpired`] once the monotonic fencing
    /// deadline has been reached.
    pub fn ensure_fenced(&self, clock: &dyn Clock) -> Result<(), FencedLeaseError> {
        let now = clock.boottime_secs();
        if now >= self.fencing_deadline_boottime {
            return Err(FencedLeaseError::FencingExpired {
                now_boottime: now,
                deadline_boottime: self.fencing_deadline_boottime,
            });
        }
        Ok(())
    }

    /// Returns `true` once half of the safe fencing window has elapsed (or the
    /// deadline has already been reached), signaling callers to renew proactively.
    #[must_use]
    pub fn needs_renewal(&self, clock: &dyn Clock) -> bool {
        let now = clock.boottime_secs();
        let remaining = self.fencing_deadline_boottime.saturating_sub(now);
        remaining <= self.timing.renewal_lead_secs()
    }

    /// Re-reads `STORE` from `store`, verifies its UUID still matches
    /// `self.store_record.uuid`, and returns the fresh `store_now` timestamp.
    ///
    /// # Errors
    ///
    /// Returns [`FencedLeaseError::MissingStoreRecord`],
    /// [`FencedLeaseError::StoreUuidRotated`], or [`FencedLeaseError::Store`].
    pub async fn verify_store_uuid<B: ObjectStore>(
        &self,
        store: &TypedStore<B>,
    ) -> Result<u64, FencedLeaseError> {
        let Some(res) = store.get(&StoreKey::Store).await? else {
            return Err(FencedLeaseError::MissingStoreRecord);
        };
        let observed = StoreRecord::decode(&res.value).map_err(StoreError::Format)?;
        if observed.uuid != self.store_record.uuid {
            return Err(FencedLeaseError::StoreUuidRotated {
                expected: self.store_record.uuid,
                observed: observed.uuid,
            });
        }
        Ok(res.store_now)
    }

    /// Checks fencing and, if half the fencing window has elapsed
    /// ([`Self::needs_renewal`]), verifies `STORE` UUID and conditionally swaps
    /// the lease object with the renewed payload produced by `build_renewed`.
    ///
    /// Always samples `boot_before = clock.boottime_secs()` **before** issuing
    /// the `STORE` read and `SWAP` RPCs. Returns `Ok(true)` if the lease was
    /// renewed and `Ok(false)` if still well within its fencing window.
    ///
    /// # Errors
    ///
    /// Returns [`FencedLeaseError`] if fencing already expired, `STORE` UUID
    /// rotated, `build_renewed` failed, or conditional `SWAP` returned
    /// [`SwapOutcome::Mismatch`].
    pub async fn check_or_renew<B, F>(
        &mut self,
        store: &TypedStore<B>,
        clock: &dyn Clock,
        build_renewed: F,
    ) -> Result<bool, FencedLeaseError>
    where
        B: ObjectStore,
        F: FnOnce(&L, u64) -> Result<(L, Bytes), FencedLeaseError>,
    {
        self.ensure_fenced(clock)?;
        if !self.needs_renewal(clock) {
            return Ok(false);
        }

        // Sample `CLOCK_BOOTTIME` strictly BEFORE issuing the network RPCs.
        let boot_before = clock.boottime_secs();
        let store_now = self.verify_store_uuid(store).await?;
        self.ensure_fenced(clock)?;

        let (next_lease, encoded) = build_renewed(&self.lease, store_now)?;
        match store
            .backend()
            .swap(&self.lease_key, &self.etag, encoded)
            .await?
        {
            SwapOutcome::Swapped {
                etag,
                store_now: swap_now,
            } => {
                self.lease = next_lease;
                self.etag = etag;
                self.store_now = swap_now;
                self.acquired_boottime = boot_before;
                self.fencing_deadline_boottime =
                    boot_before.saturating_add(self.timing.fencing_window_secs());
                Ok(true)
            }
            SwapOutcome::Mismatch => Err(FencedLeaseError::LeaseLost),
        }
    }
}

#[cfg(all(test, feature = "memory"))]
mod tests {
    use std::sync::Arc;

    use terrane_format::records::StoreRecord;

    use super::*;
    use crate::clock::{CounterNonceSource, ManualClock};
    use crate::memory::MemoryBucket;
    use crate::model::CreateOutcome;

    #[tokio::test]
    async fn fenced_lease_pre_rpc_sampling_half_window_renewal_and_uuid_rotation() {
        let clock = Arc::new(ManualClock::new(100, 10_000));
        let bucket = MemoryBucket::with_clock(10_000, 0);
        let nonces = CounterNonceSource::default();
        let Ok(store) = TypedStore::open(bucket, &nonces).await else {
            panic!("open typed store");
        };

        let store_rec = StoreRecord::new([0x11; 16]);
        let Ok(store_bytes) = store_rec.encode() else {
            panic!("encode STORE");
        };
        assert!(matches!(
            store
                .create(&StoreKey::Store, Bytes::from(store_bytes))
                .await,
            Ok(CreateOutcome::Created { .. })
        ));

        let lease_key = "gc/lease".to_owned();
        let Ok(CreateOutcome::Created { etag, store_now }) = store
            .backend()
            .create(&lease_key, Bytes::from_static(b"epoch-1"))
            .await
        else {
            panic!("create lease");
        };

        let Ok(timing) = LeaseTiming::new(120, 30) else {
            panic!("timing");
        };
        // Safe fencing window = 90s; half-window renewal lead = 45s.
        assert_eq!(timing.fencing_window_secs(), 90);
        assert_eq!(timing.renewal_lead_secs(), 45);

        let mut guard = FencedLease::from_acquisition(
            store_rec,
            1u64,
            etag,
            lease_key.clone(),
            clock.boottime_secs(),
            store_now,
            timing,
        );
        assert_eq!(guard.fencing_deadline_boottime(), 190);
        assert!(guard.ensure_fenced(clock.as_ref()).is_ok());
        assert!(!guard.needs_renewal(clock.as_ref()));

        // Advancing 44s stays below half-window -> check_or_renew is a no-op (returns false).
        clock.advance(44);
        assert_eq!(
            guard
                .check_or_renew(&store, clock.as_ref(), |epoch, _now| Ok((
                    epoch + 1,
                    Bytes::from_static(b"epoch-2")
                )))
                .await
                .ok(),
            Some(false)
        );

        // Advancing 1 more second (total 45s, remaining 45s <= 45s) triggers renewal!
        clock.advance(1);
        assert!(guard.needs_renewal(clock.as_ref()));
        assert_eq!(
            guard
                .check_or_renew(&store, clock.as_ref(), |epoch, _now| Ok((
                    epoch + 1,
                    Bytes::from_static(b"epoch-2")
                )))
                .await
                .ok(),
            Some(true)
        );
        assert_eq!(*guard.lease(), 2);
        // Deadline updated from pre-RPC boot_before (145) + 90 = 235.
        assert_eq!(guard.fencing_deadline_boottime(), 235);

        // Concurrent holder steals lease -> CAS mismatch returns LeaseLost.
        let Ok(SwapOutcome::Swapped { .. }) = store
            .backend()
            .swap(&lease_key, guard.etag(), Bytes::from_static(b"stolen"))
            .await
        else {
            panic!("steal lease");
        };
        clock.advance(50);
        assert!(matches!(
            guard
                .check_or_renew(&store, clock.as_ref(), |epoch, _now| Ok((
                    epoch + 1,
                    Bytes::from_static(b"epoch-3")
                )))
                .await,
            Err(FencedLeaseError::LeaseLost)
        ));

        // STORE UUID rotation fails closed immediately.
        let rotated = StoreRecord::new([0x99; 16]);
        let Ok(rot_bytes) = rotated.encode() else {
            panic!("encode rotated");
        };
        let _ = store.backend().delete("STORE").await;
        assert!(matches!(
            store
                .backend()
                .create("STORE", Bytes::from(rot_bytes))
                .await,
            Ok(CreateOutcome::Created { .. })
        ));
        assert!(matches!(
            guard.verify_store_uuid(&store).await,
            Err(FencedLeaseError::StoreUuidRotated { .. })
        ));

        // Advancing past fencing_deadline_boottime returns FencingExpired.
        clock.advance(50);
        assert!(matches!(
            guard.ensure_fenced(clock.as_ref()),
            Err(FencedLeaseError::FencingExpired { .. })
        ));
    }
}
