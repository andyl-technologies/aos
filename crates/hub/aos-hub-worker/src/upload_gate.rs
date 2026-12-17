//! Non-waking, lease-expiring, byte-budgeted permit gate for bounded concurrent
//! Worker uploads.
//!
//! Cloudflare Workers (`workerd`) isolates each request inside its own
//! `IoContext`. Storing another request's [`std::task::Waker`] in a shared
//! `thread_local!` semaphore and invoking `wake()` when a different request
//! drops its permit crosses `IoContext` boundaries and triggers runtime error
//! 1101. In addition, if `workerd` cancels a request at the JS/Wasm boundary
//! without running Rust destructors, an ordinary reference-counted permit would
//! leak permanently for the lifetime of the warm isolate.
//!
//! [`UploadGate`] avoids both failure modes while preventing small uploads from
//! starving behind a small flat concurrency slot cap:
//! - [`UploadGate::try_acquire`] is synchronous and never stores or invokes
//!   `Waker`s. Callers that observe saturation sleep solely within their own
//!   `IoContext` using `worker::Delay`.
//! - Every granted [`UploadPermit`] carries a monotonic token ID, its reserved
//!   byte count, and an expiry deadline. Each [`UploadGate::try_acquire`] call
//!   reclaims expired leases before checking both the active-lease cap and the
//!   aggregate byte budget, so aborted requests cannot permanently wedge an
//!   isolate.

use std::cell::RefCell;
use std::rc::Rc;

struct ActiveLease {
    id: u64,
    reserved_bytes: usize,
    expires_at_ms: u64,
}

struct GateState {
    max_bytes: usize,
    max_active: usize,
    min_reservation_bytes: usize,
    next_id: u64,
    active: Vec<ActiveLease>,
}

/// Single-threaded, non-waking, lease-expiring permit table for one isolate.
#[derive(Clone)]
pub(crate) struct UploadGate {
    state: Rc<RefCell<GateState>>,
}

/// Guard holding one active upload lease identified by its monotonic lease ID.
///
/// Dropping the guard releases only its own lease entry and never wakes another
/// request or task.
pub(crate) struct UploadPermit {
    state: Rc<RefCell<GateState>>,
    id: u64,
}

impl UploadGate {
    /// Creates a gate admitting at most `max_active` simultaneous upload bodies
    /// whose total reserved bytes do not exceed `max_bytes`.
    ///
    /// Requests smaller than `min_reservation_bytes` still reserve at least
    /// `min_reservation_bytes` (clamped to `max_bytes`) so tiny or zero-byte
    /// bodies remain accounted for conservatively.
    pub(crate) fn new(max_bytes: usize, max_active: usize, min_reservation_bytes: usize) -> Self {
        let max_bytes = max_bytes.max(1);
        let max_active = max_active.max(1);
        let min_reservation_bytes = min_reservation_bytes.max(1).min(max_bytes);
        Self {
            state: Rc::new(RefCell::new(GateState {
                max_bytes,
                max_active,
                min_reservation_bytes,
                next_id: 1,
                active: Vec::with_capacity(max_active),
            })),
        }
    }

    /// Reclaims any expired leases as of `now_ms` and tries to reserve
    /// `requested_bytes` (floored to `min_reservation_bytes`) for
    /// `lease_ttl_ms` milliseconds.
    ///
    /// Returns `None` if `requested_bytes` exceeds `max_bytes`, if `max_active`
    /// unexpired leases are already held, or if admitting the reservation would
    /// exceed `max_bytes`.
    pub(crate) fn try_acquire(
        &self,
        requested_bytes: usize,
        now_ms: u64,
        lease_ttl_ms: u64,
    ) -> Option<UploadPermit> {
        let mut state = self.state.borrow_mut();
        state.active.retain(|lease| lease.expires_at_ms > now_ms);

        if requested_bytes > state.max_bytes {
            return None;
        }

        let reserved_bytes = requested_bytes.max(state.min_reservation_bytes);
        let active_bytes = state.active.iter().fold(0_usize, |total, lease| {
            total.saturating_add(lease.reserved_bytes)
        });

        if state.active.len() >= state.max_active
            || active_bytes.saturating_add(reserved_bytes) > state.max_bytes
        {
            return None;
        }

        let id = state.next_id;
        state.next_id = state.next_id.wrapping_add(1);
        let expires_at_ms = now_ms.saturating_add(lease_ttl_ms.max(1));
        state.active.push(ActiveLease {
            id,
            reserved_bytes,
            expires_at_ms,
        });

        Some(UploadPermit {
            state: Rc::clone(&self.state),
            id,
        })
    }

    /// Returns the number of unexpired leases at `now_ms`.
    #[cfg(test)]
    pub(crate) fn active_count(&self, now_ms: u64) -> usize {
        self.state
            .borrow()
            .active
            .iter()
            .filter(|lease| lease.expires_at_ms > now_ms)
            .count()
    }

    /// Returns the total reserved bytes across all unexpired leases at `now_ms`.
    #[cfg(test)]
    pub(crate) fn active_bytes(&self, now_ms: u64) -> usize {
        self.state
            .borrow()
            .active
            .iter()
            .filter(|lease| lease.expires_at_ms > now_ms)
            .fold(0_usize, |total, lease| {
                total.saturating_add(lease.reserved_bytes)
            })
    }
}

impl Drop for UploadPermit {
    fn drop(&mut self) {
        let mut state = self.state.borrow_mut();
        state.active.retain(|lease| lease.id != self.id);
    }
}

/// Computes a bounded stepped backoff with integer jitter (`25..=100` ms).
///
/// Waiting requests sleep inside their own `IoContext` for this interval before
/// retrying [`UploadGate::try_acquire`], avoiding lockstep polling bursts.
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
pub(crate) fn retry_delay_ms(attempt: usize, jitter_sample: u64) -> u64 {
    const BASE_STEPS_MS: [u64; 4] = [25, 45, 65, 80];
    let base = BASE_STEPS_MS[attempt.min(BASE_STEPS_MS.len() - 1)];
    let jitter = jitter_sample % 21;
    (base + jitter).min(100)
}

/// Parses a `Content-Length` header value into a bounded byte reservation.
///
/// Returns `max_bytes` when the header is absent or malformed so callers
/// reserve conservatively up to their bounded body limit. Valid values larger
/// than `max_bytes` are clamped to `max_bytes` so the subsequent bounded body
/// reader can return `413 Payload Too Large` without rejecting the permit.
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
pub(crate) fn reservation_bytes_from_content_length(
    content_length: Option<&str>,
    max_bytes: usize,
) -> usize {
    content_length
        .and_then(|value| value.trim().parse::<u64>().ok())
        .map_or(max_bytes, |length| {
            usize::try_from(length).unwrap_or(usize::MAX).min(max_bytes)
        })
}

#[cfg(test)]
mod tests {
    use super::{UploadGate, reservation_bytes_from_content_length, retry_delay_ms};

    const KIB: usize = 1024;
    const MIB: usize = 1024 * 1024;
    const DEFAULT_MAX_BYTES: usize = 64 * MIB;
    const DEFAULT_MAX_ACTIVE: usize = 32;
    const DEFAULT_MIN_RESERVATION: usize = 64 * KIB;

    #[test]
    fn bounded_acquire_release_and_saturation_return_none_without_wakers() {
        let gate = UploadGate::new(DEFAULT_MAX_BYTES, 2, DEFAULT_MIN_RESERVATION);

        let p1 = gate.try_acquire(128 * KIB, 1_000, 60_000).unwrap();
        let p2 = gate.try_acquire(256 * KIB, 1_010, 60_000).unwrap();
        assert_eq!(gate.active_count(1_010), 2);
        assert_eq!(gate.active_bytes(1_010), 384 * KIB);
        assert!(gate.try_acquire(64 * KIB, 1_020, 60_000).is_none());

        drop(p1);
        assert_eq!(gate.active_count(1_020), 1);
        assert_eq!(gate.active_bytes(1_020), 256 * KIB);

        let p3 = gate.try_acquire(64 * KIB, 1_020, 60_000).unwrap();
        assert_eq!(gate.active_bytes(1_020), 320 * KIB);
        assert!(gate.try_acquire(64 * KIB, 1_020, 60_000).is_none());

        drop(p2);
        drop(p3);
        assert_eq!(gate.active_count(1_020), 0);
        assert_eq!(gate.active_bytes(1_020), 0);

        let _a = gate.try_acquire(64 * KIB, 1_030, 60_000).unwrap();
        let _b = gate.try_acquire(64 * KIB, 1_030, 60_000).unwrap();
        assert!(gate.try_acquire(64 * KIB, 1_030, 60_000).is_none());
    }

    #[test]
    fn thirty_two_concurrent_small_uploads_acquire_without_starvation() {
        let gate = UploadGate::new(
            DEFAULT_MAX_BYTES,
            DEFAULT_MAX_ACTIVE,
            DEFAULT_MIN_RESERVATION,
        );

        let mut permits = Vec::with_capacity(DEFAULT_MAX_ACTIVE);
        let mut expected_bytes = 0_usize;
        for index in 0..DEFAULT_MAX_ACTIVE {
            // Mix tiny (0 B, 1 KiB) and medium-small (up to 512 KiB) uploads.
            let requested = match index % 4 {
                0 => 0,
                1 => KIB,
                2 => 128 * KIB,
                _ => 512 * KIB,
            };
            expected_bytes += requested.max(DEFAULT_MIN_RESERVATION);
            let permit = gate
                .try_acquire(requested, 1_000 + index as u64, 90_000)
                .unwrap_or_else(|| {
                    panic!("small upload {index} ({requested} B) should be admitted")
                });
            permits.push(permit);
        }

        assert_eq!(gate.active_count(1_100), DEFAULT_MAX_ACTIVE);
        assert_eq!(gate.active_bytes(1_100), expected_bytes);
        assert!(expected_bytes < DEFAULT_MAX_BYTES);

        // A 33rd upload is blocked by `max_active` even though byte budget remains.
        assert!(gate.try_acquire(KIB, 1_100, 90_000).is_none());

        permits.pop();
        let replacement = gate.try_acquire(KIB, 1_100, 90_000).unwrap();
        assert_eq!(gate.active_count(1_100), DEFAULT_MAX_ACTIVE);

        drop(replacement);
        drop(permits);
        assert_eq!(gate.active_count(1_100), 0);
        assert_eq!(gate.active_bytes(1_100), 0);
    }

    #[test]
    fn four_sixteen_mib_uploads_saturate_byte_budget_until_release_or_expiry() {
        let gate = UploadGate::new(
            DEFAULT_MAX_BYTES,
            DEFAULT_MAX_ACTIVE,
            DEFAULT_MIN_RESERVATION,
        );

        let p1 = gate.try_acquire(16 * MIB, 10_000, 90_000).unwrap();
        let p2 = gate.try_acquire(16 * MIB, 11_000, 90_000).unwrap();
        let p3 = gate.try_acquire(16 * MIB, 12_000, 90_000).unwrap();
        let p4 = gate.try_acquire(16 * MIB, 13_000, 90_000).unwrap();

        assert_eq!(gate.active_count(13_000), 4);
        assert_eq!(gate.active_bytes(13_000), 64 * MIB);

        // A 5th 16 MiB upload and even a tiny upload are blocked while full.
        assert!(gate.try_acquire(16 * MIB, 14_000, 90_000).is_none());
        assert!(gate.try_acquire(KIB, 14_000, 90_000).is_none());

        // Dropping one 16 MiB permit frees its bytes for a 5th 16 MiB upload.
        drop(p1);
        assert_eq!(gate.active_count(14_000), 3);
        assert_eq!(gate.active_bytes(14_000), 48 * MIB);

        let p5 = gate.try_acquire(16 * MIB, 14_000, 90_000).unwrap();
        assert_eq!(gate.active_count(14_000), 4);
        assert_eq!(gate.active_bytes(14_000), 64 * MIB);
        assert!(gate.try_acquire(16 * MIB, 14_000, 90_000).is_none());

        // Leak p2 so it can only be reclaimed via expiry at 11_000 + 90_000 = 101_000.
        std::mem::forget(p2);
        assert!(gate.try_acquire(16 * MIB, 100_999, 90_000).is_none());

        let p6 = gate.try_acquire(16 * MIB, 101_000, 90_000).unwrap();
        assert_eq!(gate.active_count(101_000), 4);
        assert_eq!(gate.active_bytes(101_000), 64 * MIB);

        drop(p3);
        drop(p4);
        drop(p5);
        drop(p6);
        assert_eq!(gate.active_count(101_000), 0);
        assert_eq!(gate.active_bytes(101_000), 0);
    }

    #[test]
    fn small_uploads_coexist_with_large_uploads_within_byte_budget() {
        let gate = UploadGate::new(
            DEFAULT_MAX_BYTES,
            DEFAULT_MAX_ACTIVE,
            DEFAULT_MIN_RESERVATION,
        );

        let large_a = gate.try_acquire(20 * MIB, 1_000, 90_000).unwrap();
        let large_b = gate.try_acquire(20 * MIB, 1_000, 90_000).unwrap();
        let large_c = gate.try_acquire(20 * MIB, 1_000, 90_000).unwrap();
        assert_eq!(gate.active_bytes(1_000), 60 * MIB);

        // Another 20 MiB upload exceeds the remaining 4 MiB headroom.
        assert!(gate.try_acquire(20 * MIB, 1_000, 90_000).is_none());

        // Multiple small uploads still fit in the remaining 4 MiB headroom.
        let small_one = gate.try_acquire(512 * KIB, 1_000, 90_000).unwrap();
        let small_two = gate.try_acquire(500, 1_000, 90_000).unwrap();
        let small_three = gate.try_acquire(2 * MIB, 1_000, 90_000).unwrap();
        assert_eq!(gate.active_count(1_000), 6);
        assert_eq!(
            gate.active_bytes(1_000),
            60 * MIB + 512 * KIB + DEFAULT_MIN_RESERVATION + 2 * MIB
        );

        // An upload exceeding the remaining headroom (< 1.5 MiB) is blocked,
        // while a 1 MiB upload still fits.
        assert!(gate.try_acquire(2 * MIB, 1_000, 90_000).is_none());
        let small_four = gate.try_acquire(MIB, 1_000, 90_000).unwrap();
        assert_eq!(gate.active_count(1_000), 7);

        drop((
            large_a,
            large_b,
            large_c,
            small_one,
            small_two,
            small_three,
            small_four,
        ));
        assert_eq!(gate.active_count(1_000), 0);
        assert_eq!(gate.active_bytes(1_000), 0);
    }

    #[test]
    fn forgotten_permits_reclaim_both_slots_and_reserved_bytes_on_expiry() {
        let gate = UploadGate::new(32 * MIB, 2, DEFAULT_MIN_RESERVATION);

        let leaked_first = gate.try_acquire(16 * MIB, 10_000, 60_000).unwrap();
        let leaked_second = gate.try_acquire(16 * MIB, 15_000, 60_000).unwrap();
        std::mem::forget(leaked_first);
        std::mem::forget(leaked_second);

        // Before either lease expires, both slots and all 32 MiB remain reserved.
        assert_eq!(gate.active_count(69_999), 2);
        assert_eq!(gate.active_bytes(69_999), 32 * MIB);
        assert!(gate.try_acquire(64 * KIB, 69_999, 60_000).is_none());

        // At the first lease's expiry (70_000), one slot and 16 MiB are reclaimed.
        let replacement_one = gate.try_acquire(16 * MIB, 70_000, 60_000).unwrap();
        assert_eq!(gate.active_count(70_000), 2);
        assert_eq!(gate.active_bytes(70_000), 32 * MIB);
        assert!(gate.try_acquire(64 * KIB, 74_999, 60_000).is_none());

        // At the second lease's expiry (75_000), the second slot and 16 MiB are reclaimed.
        let replacement_two = gate.try_acquire(16 * MIB, 75_000, 60_000).unwrap();
        assert_eq!(gate.active_count(75_000), 2);
        assert_eq!(gate.active_bytes(75_000), 32 * MIB);
        assert!(gate.try_acquire(64 * KIB, 75_000, 60_000).is_none());

        drop(replacement_one);
        drop(replacement_two);
        assert_eq!(gate.active_count(75_000), 0);
        assert_eq!(gate.active_bytes(75_000), 0);
    }

    #[test]
    fn late_drop_after_reclamation_does_not_release_a_newer_permit() {
        let gate = UploadGate::new(32 * MIB, 2, DEFAULT_MIN_RESERVATION);

        let slow_permit = gate.try_acquire(16 * MIB, 1_000, 5_000).unwrap();
        let _held = gate.try_acquire(16 * MIB, 2_000, 60_000).unwrap();
        assert!(gate.try_acquire(64 * KIB, 5_999, 60_000).is_none());

        // `slow_permit` expires at 6_000 and its slot and bytes are claimed by `newer`.
        let newer = gate.try_acquire(16 * MIB, 6_000, 60_000).unwrap();
        assert!(gate.try_acquire(64 * KIB, 6_000, 60_000).is_none());

        // When `slow_permit` eventually drops, it must not evict `newer` or `_held`.
        drop(slow_permit);
        assert_eq!(gate.active_count(6_000), 2);
        assert_eq!(gate.active_bytes(6_000), 32 * MIB);
        assert!(gate.try_acquire(64 * KIB, 6_000, 60_000).is_none());

        drop(newer);
        assert_eq!(gate.active_count(6_000), 1);
        assert_eq!(gate.active_bytes(6_000), 16 * MIB);
    }

    #[test]
    fn oversized_request_exceeding_max_bytes_is_rejected_cleanly() {
        let gate = UploadGate::new(
            DEFAULT_MAX_BYTES,
            DEFAULT_MAX_ACTIVE,
            DEFAULT_MIN_RESERVATION,
        );
        assert!(
            gate.try_acquire(DEFAULT_MAX_BYTES + 1, 1_000, 90_000)
                .is_none()
        );
        assert_eq!(gate.active_count(1_000), 0);
        assert_eq!(gate.active_bytes(1_000), 0);

        // An exact-budget request still succeeds when the gate is empty.
        let full = gate.try_acquire(DEFAULT_MAX_BYTES, 1_000, 90_000).unwrap();
        assert_eq!(gate.active_count(1_000), 1);
        assert_eq!(gate.active_bytes(1_000), DEFAULT_MAX_BYTES);
        drop(full);
    }

    #[test]
    fn retry_delay_stays_within_bounded_jitter_window() {
        for attempt in 0..8 {
            for sample in 0..32_u64 {
                let delay = retry_delay_ms(attempt, sample);
                assert!((25..=100).contains(&delay), "delay={delay}");
            }
        }
        assert_eq!(retry_delay_ms(0, 0), 25);
        assert_eq!(retry_delay_ms(0, 20), 45);
        assert_eq!(retry_delay_ms(3, 0), 80);
        assert_eq!(retry_delay_ms(3, 20), 100);
    }

    #[test]
    fn content_length_reservation_parses_caps_and_falls_back_cleanly() {
        let max_bytes = 8 * MIB;
        assert_eq!(
            reservation_bytes_from_content_length(Some("0"), max_bytes),
            0
        );
        assert_eq!(
            reservation_bytes_from_content_length(Some(" 4096 "), max_bytes),
            4096
        );
        assert_eq!(
            reservation_bytes_from_content_length(Some("16777216"), max_bytes),
            max_bytes
        );
        assert_eq!(
            reservation_bytes_from_content_length(Some("18446744073709551615"), max_bytes),
            max_bytes
        );
        assert_eq!(
            reservation_bytes_from_content_length(Some("not-a-number"), max_bytes),
            max_bytes
        );
        assert_eq!(
            reservation_bytes_from_content_length(Some("-5"), max_bytes),
            max_bytes
        );
        assert_eq!(
            reservation_bytes_from_content_length(None, max_bytes),
            max_bytes
        );
    }
}
