//! Closed configured runtime bounds and separate foreground and queue eligibility.
//!
//! A reference names independently reviewed evidence; its fields cannot prove
//! measurement, cancellation, provider privacy, settlement or readiness.
//!
//! ```text
//! version=1, qualificationDigest=<sha256>, maximumObjectBytes=<decimal string>,
//! maximumVerificationSeconds=<decimal string>, maximumParallelObjects=<decimal string>,
//! settlementReserveSeconds=<decimal string>,
//! maximumParallelProviderRequests=<decimal string>,
//! cacheDestinationPolicy=retained_original_baseline
//! ```

use anyhow::{ensure, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use super::{valid_direct_digest, WireInteger, MAX_DIRECT_OBJECT_BYTES};

/// Computes the deterministic runtime qualification digest for declarative
/// managed R2 direct-upload bounds shared by Worker and Native.
#[must_use]
pub fn direct_runtime_qualification_digest(
    maximum_object_bytes: u64,
    maximum_verification_seconds: u64,
    settlement_reserve_seconds: u64,
    maximum_parallel_objects: u64,
    maximum_parallel_provider_requests: u64,
) -> String {
    hex::encode(Sha256::digest(
        format!(
            "aos.direct-runtime.v1:{maximum_object_bytes}:{maximum_verification_seconds}:{settlement_reserve_seconds}:{maximum_parallel_objects}:{maximum_parallel_provider_requests}",
        )
        .as_bytes(),
    ))
}

/// Mandatory original-baseline policy for every new cache destination mutation.
///
/// Naming this policy proves no retained reservation or Native permission.
/// Actual dispatch enforces the original baseline and fixed foreground cutoff;
/// exact historical terminal receipts remain free of provider I/O.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DirectCacheDestinationPolicy {
    /// Requires the original retained baseline and permission before new mutation.
    RetainedOriginalBaseline,
}

/// Independently reviewed runtime reference with explicit configured ceilings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DirectRuntimeQualification {
    /// Closed foreground reference version, currently one.
    pub version: u32,
    /// Exact independently reviewed artifact/API/capacity evidence commitment.
    pub qualification_digest: String,
    /// Maximum source size; the protocol ceiling alone cannot qualify this limit.
    pub maximum_object_bytes: WireInteger,
    /// Maximum verification duration within the selected execution budget.
    pub maximum_verification_seconds: WireInteger,
    /// Positive protected control/settlement reserve, never a guessed default.
    pub settlement_reserve_seconds: WireInteger,
    /// Maximum simultaneous objects in the participating Worker isolate.
    pub maximum_parallel_objects: WireInteger,
    /// Maximum simultaneous provider requests in the participating Worker isolate.
    pub maximum_parallel_provider_requests: WireInteger,
    /// Required cache destination dispatch policy, with no bypass or default.
    pub cache_destination_policy: DirectCacheDestinationPolicy,
}

impl DirectRuntimeQualification {
    /// Checks closed version, commitment, protocol size and configured concurrency.
    ///
    /// This structural check does not establish actual runtime qualification.
    ///
    /// # Errors
    /// Returns a value-free error for an unknown version or malformed bounds.
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.version == 1
                && valid_direct_digest(&self.qualification_digest)
                && (1..=MAX_DIRECT_OBJECT_BYTES).contains(&self.maximum_object_bytes.get())
                && self.maximum_verification_seconds.get() > 0
                && self.settlement_reserve_seconds.get() > 0
                && (1..=32).contains(&self.maximum_parallel_objects.get())
                && (1..=32).contains(&self.maximum_parallel_provider_requests.get())
                && self.cache_destination_policy
                    == DirectCacheDestinationPolicy::RetainedOriginalBaseline,
            "invalid direct runtime qualification reference"
        );
        Ok(())
    }

    /// Checks verification against the actual remaining original foreground window.
    ///
    /// The adapter supplies qualified uncertainty; the reserve comes from this
    /// exact retained protected reference. No default reserve or larger read
    /// window is inferred. New private authorization cannot extend the invocation.
    ///
    /// # Errors
    /// Returns a value-free error for invalid inputs, subtraction underflow or
    /// a verification ceiling that exceeds the conservative remainder.
    pub fn validate_foreground_window(
        &self,
        actual_remaining_seconds: u64,
        qualified_uncertainty: u64,
    ) -> Result<()> {
        self.validate()?;
        ensure!(
            (1..=30).contains(&actual_remaining_seconds)
                && (1..30).contains(&qualified_uncertainty),
            "invalid direct runtime foreground policy"
        );
        let available = actual_remaining_seconds
            .checked_sub(qualified_uncertainty)
            .and_then(|remaining| remaining.checked_sub(self.settlement_reserve_seconds.get()));
        ensure!(
            available.is_some_and(|seconds| self.maximum_verification_seconds.get() <= seconds),
            "direct runtime verification exceeds foreground budget"
        );
        Ok(())
    }

    /// Checks verification and settlement within a queue consumer's remaining window.
    ///
    /// [Queue consumers](https://developers.cloudflare.com/queues/platform/limits/)
    /// have a separate 900-second wall time ceiling. Accepting
    /// this window never extends an HTTP invocation's foreground deadline.
    ///
    /// # Errors
    /// Returns an error for invalid inputs or when verification, uncertainty and
    /// the explicit settlement reserve exceed the supplied remaining window.
    pub fn validate_queue_window(
        &self,
        actual_remaining_seconds: u64,
        qualified_uncertainty: u64,
    ) -> Result<()> {
        self.validate()?;
        ensure!(
            (1..=900).contains(&actual_remaining_seconds)
                && (1..30).contains(&qualified_uncertainty),
            "invalid direct runtime queue policy"
        );
        let available = actual_remaining_seconds
            .checked_sub(qualified_uncertainty)
            .and_then(|remaining| remaining.checked_sub(self.settlement_reserve_seconds.get()));
        ensure!(
            available.is_some_and(|seconds| self.maximum_verification_seconds.get() <= seconds),
            "direct runtime verification exceeds queue budget"
        );
        Ok(())
    }
}

/// Returns the largest share of a participating-isolate pool that bulk work may hold.
///
/// Bulk content verification streams large immutable objects and can hold one
/// slot for most of a queue invocation. Foreground requests and metadata
/// verification have short fixed windows, so bulk work may hold at most half
/// of the pool, rounded up, and never its final slot. The same rule bounds
/// verification object slots (`maximumParallelObjects`) and provider request
/// slots (`maximumParallelProviderRequests`).
///
/// Pools of two and three keep the earlier "all but one" limit:
///
/// ```text
/// maximum:  1  2  3  4  5  6  8  10  12  32
/// bulk:     0  1  2  2  3  3  4   5   6  16
/// ```
pub const fn direct_bulk_class_limit(maximum: u64) -> u64 {
    let half = maximum / 2;
    let reserved = if half > 1 { half } else { 1 };
    maximum.saturating_sub(reserved)
}

#[cfg(test)]
mod tests {
    use super::{direct_bulk_class_limit, direct_runtime_qualification_digest};

    #[test]
    fn runtime_qualification_digest_is_deterministic_and_domain_separated() {
        let digest = direct_runtime_qualification_digest(5 * 1024 * 1024 * 1024, 15, 5, 4, 8);
        assert_eq!(digest.len(), 64);
        assert_eq!(
            digest,
            direct_runtime_qualification_digest(5 * 1024 * 1024 * 1024, 15, 5, 4, 8)
        );
        assert_ne!(
            digest,
            direct_runtime_qualification_digest(5 * 1024 * 1024 * 1024, 15, 5, 4, 9)
        );
    }

    #[test]
    fn bulk_share_keeps_small_pools_and_reserves_half_of_larger_pools() {
        let limits = [1, 2, 3, 4, 5, 6, 8, 10, 12, 32].map(direct_bulk_class_limit);

        assert_eq!(limits, [0, 1, 2, 2, 3, 3, 4, 5, 6, 16]);
        assert_eq!(direct_bulk_class_limit(0), 0);
    }

    #[test]
    fn bulk_never_takes_more_than_half_rounded_up_or_the_final_slot() {
        for maximum in 1..=32 {
            let bulk = direct_bulk_class_limit(maximum);

            assert!(bulk < maximum);
            assert!(bulk <= maximum.div_ceil(2));
        }
    }
}
