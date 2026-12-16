//! Non-waking, lease-expiring permit gate for bounded concurrent Worker uploads.
//!
//! Cloudflare Workers (`workerd`) isolates each request inside its own
//! `IoContext`. Storing another request's [`std::task::Waker`] in a shared
//! `thread_local!` semaphore and invoking `wake()` when a different request
//! drops its permit crosses `IoContext` boundaries and triggers runtime error
//! 1101. In addition, if `workerd` cancels a request at the JS/Wasm boundary
//! without running Rust destructors, an ordinary reference-counted permit would
//! leak permanently for the lifetime of the warm isolate.
//!
//! [`UploadGate`] avoids both failure modes:
//! - [`UploadGate::try_acquire`] is synchronous and never stores or invokes
//!   `Waker`s. Callers that observe saturation sleep solely within their own
//!   `IoContext` using `worker::Delay`.
//! - Every granted [`UploadPermit`] carries a monotonic token ID and an expiry
//!   deadline. Each [`UploadGate::try_acquire`] call reclaims expired leases
//!   before checking capacity, so aborted requests cannot permanently wedge an
//!   isolate.

use std::cell::RefCell;
use std::rc::Rc;

struct ActiveLease {
    id: u64,
    expires_at_ms: u64,
}

struct GateState {
    capacity: usize,
    next_id: u64,
    active: Vec<ActiveLease>,
}

/// Single-threaded, non-waking, lease-expiring permit table for one isolate.
#[derive(Clone)]
pub(crate) struct UploadGate {
    state: Rc<RefCell<GateState>>,
}

/// Guard holding one active upload slot identified by its monotonic lease ID.
///
/// Dropping the guard releases only its own lease entry and never wakes another
/// request or task.
pub(crate) struct UploadPermit {
    state: Rc<RefCell<GateState>>,
    id: u64,
}

impl UploadGate {
    /// Creates a gate admitting at most `capacity` simultaneous upload bodies.
    pub(crate) fn new(capacity: usize) -> Self {
        let capacity = capacity.max(1);
        Self {
            state: Rc::new(RefCell::new(GateState {
                capacity,
                next_id: 1,
                active: Vec::with_capacity(capacity),
            })),
        }
    }

    /// Reclaims any expired leases as of `now_ms` and tries to claim one slot
    /// valid for `lease_ttl_ms` milliseconds.
    ///
    /// Returns `None` when all slots are held by unexpired leases.
    pub(crate) fn try_acquire(&self, now_ms: u64, lease_ttl_ms: u64) -> Option<UploadPermit> {
        let mut state = self.state.borrow_mut();
        state.active.retain(|lease| lease.expires_at_ms > now_ms);

        if state.active.len() >= state.capacity {
            return None;
        }

        let id = state.next_id;
        state.next_id = state.next_id.wrapping_add(1);
        let expires_at_ms = now_ms.saturating_add(lease_ttl_ms.max(1));
        state.active.push(ActiveLease { id, expires_at_ms });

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

#[cfg(test)]
mod tests {
    use super::{UploadGate, retry_delay_ms};

    #[test]
    fn bounded_acquire_release_and_saturation_return_none_without_wakers() {
        let gate = UploadGate::new(2);

        let p1 = gate.try_acquire(1_000, 60_000).unwrap();
        let p2 = gate.try_acquire(1_010, 60_000).unwrap();
        assert_eq!(gate.active_count(1_010), 2);
        assert!(gate.try_acquire(1_020, 60_000).is_none());

        drop(p1);
        assert_eq!(gate.active_count(1_020), 1);

        let p3 = gate.try_acquire(1_020, 60_000).unwrap();
        assert!(gate.try_acquire(1_020, 60_000).is_none());

        drop(p2);
        drop(p3);
        assert_eq!(gate.active_count(1_020), 0);

        let _a = gate.try_acquire(1_030, 60_000).unwrap();
        let _b = gate.try_acquire(1_030, 60_000).unwrap();
        assert!(gate.try_acquire(1_030, 60_000).is_none());
    }

    #[test]
    fn forgotten_permits_are_reclaimed_when_their_lease_expires() {
        let gate = UploadGate::new(2);

        let leaked_first = gate.try_acquire(10_000, 60_000).unwrap();
        let leaked_second = gate.try_acquire(15_000, 60_000).unwrap();
        std::mem::forget(leaked_first);
        std::mem::forget(leaked_second);

        // Before either lease expires, the gate remains saturated.
        assert!(gate.try_acquire(69_999, 60_000).is_none());

        // At the first lease's expiry (70_000), exactly one slot is reclaimed.
        let replacement_one = gate.try_acquire(70_000, 60_000).unwrap();
        assert!(gate.try_acquire(74_999, 60_000).is_none());

        // At the second lease's expiry (75_000), the second slot is reclaimed.
        let replacement_two = gate.try_acquire(75_000, 60_000).unwrap();
        assert!(gate.try_acquire(75_000, 60_000).is_none());

        drop(replacement_one);
        drop(replacement_two);
        assert_eq!(gate.active_count(75_000), 0);
    }

    #[test]
    fn late_drop_after_reclamation_does_not_release_a_newer_permit() {
        let gate = UploadGate::new(2);

        let slow_permit = gate.try_acquire(1_000, 5_000).unwrap();
        let _held = gate.try_acquire(2_000, 60_000).unwrap();
        assert!(gate.try_acquire(5_999, 60_000).is_none());

        // `slow_permit` expires at 6_000 and its slot is claimed by `newer`.
        let newer = gate.try_acquire(6_000, 60_000).unwrap();
        assert!(gate.try_acquire(6_000, 60_000).is_none());

        // When `slow_permit` eventually drops, it must not evict `newer` or `_held`.
        drop(slow_permit);
        assert_eq!(gate.active_count(6_000), 2);
        assert!(gate.try_acquire(6_000, 60_000).is_none());

        drop(newer);
        assert_eq!(gate.active_count(6_000), 1);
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
}
