//! Wakes serialized Worker requests promptly while retaining runtime I/O.
//!
//! Workerd needs a runtime event while a request waits on isolate-local state.
//! A pending timer supplies that event; the mutex still wakes the request as
//! soon as its owner releases it. Timer ticks never grant a permit.

use std::{future::Future, sync::Arc};

use futures_util::{future::Either, lock::Mutex, lock::OwnedMutexGuard};

/// Maximum interval (seconds) between schema-identity drift re-checks inside a
/// long-lived Worker Durable Object activation (`LIFE-4`, matching native
/// `serve_cmd`).
pub(crate) const WORKER_SCHEMA_DRIFT_RECHECK_SECS: i64 = 30;

/// Action required by [`SchemaDriftRecheckTracker::check_at`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SchemaCheckAction {
    /// First activation (or after a prior failure): run full schema migration
    /// and window admission.
    Migrate,
    /// Schema was already verified within [`WORKER_SCHEMA_DRIFT_RECHECK_SECS`].
    Fresh,
    /// More than [`WORKER_SCHEMA_DRIFT_RECHECK_SECS`] elapsed (or the clock
    /// stepped backwards): re-verify schema identity and
    /// `minimum_serving_generation` before serving.
    RecheckDrift,
}

/// Tracks initial migration and bounded periodic schema-drift re-verification
/// for a Worker `HubDb` Durable Object activation (`LIFE-4`).
#[derive(Debug, Default)]
pub(crate) struct SchemaDriftRecheckTracker {
    last_verified_at: Option<i64>,
}

impl SchemaDriftRecheckTracker {
    /// Decides whether the caller must migrate, re-check schema drift, or may
    /// serve immediately at Unix timestamp `now`.
    #[must_use]
    pub(crate) fn check_at(&self, now: i64) -> SchemaCheckAction {
        let Some(last) = self.last_verified_at else {
            return SchemaCheckAction::Migrate;
        };
        if now < last || now.saturating_sub(last) >= WORKER_SCHEMA_DRIFT_RECHECK_SECS {
            SchemaCheckAction::RecheckDrift
        } else {
            SchemaCheckAction::Fresh
        }
    }

    /// Records a successful migration or drift re-check at `now`.
    pub(crate) fn mark_verified(&mut self, now: i64) {
        self.last_verified_at = Some(now);
    }

    /// Clears the verified timestamp so subsequent requests stay failed-closed
    /// until schema admission succeeds again.
    pub(crate) fn invalidate(&mut self) {
        self.last_verified_at = None;
    }
}

/// Acquires one gate with runtime timers keeping a contended request alive.
#[cfg(target_arch = "wasm32")]
pub(crate) async fn acquire(
    gate: Arc<Mutex<()>>,
    interval: std::time::Duration,
) -> OwnedMutexGuard<()> {
    acquire_with_ticks(gate, || worker::Delay::from(interval)).await
}

async fn acquire_with_ticks<T: Future<Output = ()>>(
    gate: Arc<Mutex<()>>,
    mut tick: impl FnMut() -> T,
) -> OwnedMutexGuard<()> {
    if let Some(permit) = gate.try_lock_owned() {
        return permit;
    }

    // Retain the registered lock future across timer ticks. Polling only
    // try_lock after each timer would delay every contended binding lookup.
    let mut pending = Box::pin(gate.lock_owned());
    loop {
        match futures_util::future::select(pending, Box::pin(tick())).await {
            Either::Left((permit, _)) => return permit,
            Either::Right(((), next)) => pending = next,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{
        cell::Cell,
        sync::atomic::{AtomicUsize, Ordering},
        task::{Context, Poll},
    };

    use futures_util::{future, task::ArcWake};

    use super::*;

    #[derive(Default)]
    struct WakeCount(AtomicUsize);

    impl ArcWake for WakeCount {
        fn wake_by_ref(this: &Arc<Self>) {
            this.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[test]
    fn release_wakes_the_waiter_without_waiting_for_a_timer() {
        let gate = Arc::new(Mutex::new(()));
        let held = gate.try_lock_owned().unwrap();
        let wake = Arc::new(WakeCount::default());
        let waker = futures_util::task::waker(Arc::clone(&wake));
        let mut context = Context::from_waker(&waker);
        let mut waiting = Box::pin(acquire_with_ticks(Arc::clone(&gate), future::pending));

        assert!(waiting.as_mut().poll(&mut context).is_pending());
        assert_eq!(wake.0.load(Ordering::SeqCst), 0);

        drop(held);

        assert!(wake.0.load(Ordering::SeqCst) > 0);
        let Poll::Ready(permit) = waiting.as_mut().poll(&mut context) else {
            panic!("a released gate must not wait for its pending timer");
        };
        assert!(gate.try_lock_owned().is_none());
        drop(permit);
        assert!(gate.try_lock_owned().is_some());
    }

    #[test]
    fn timer_ticks_keep_waiting_for_the_original_gate() {
        let gate = Arc::new(Mutex::new(()));
        let held = gate.try_lock_owned().unwrap();
        let ticks = Cell::new(0);
        let mut waiting = Box::pin(acquire_with_ticks(Arc::clone(&gate), || {
            let index = ticks.get();
            ticks.set(index + 1);
            if index == 0 {
                Either::Left(future::ready(()))
            } else {
                Either::Right(future::pending())
            }
        }));
        let waker = futures_util::task::noop_waker();
        let mut context = Context::from_waker(&waker);

        assert!(waiting.as_mut().poll(&mut context).is_pending());
        assert_eq!(ticks.get(), 2);
        assert!(gate.try_lock_owned().is_none());

        drop(held);

        assert!(waiting.as_mut().poll(&mut context).is_ready());
        assert_eq!(ticks.get(), 2);
    }

    #[test]
    fn cancelling_a_waiter_does_not_retain_a_permit() {
        let gate = Arc::new(Mutex::new(()));
        let held = gate.try_lock_owned().unwrap();
        let mut waiting = Box::pin(acquire_with_ticks(Arc::clone(&gate), future::pending));
        let waker = futures_util::task::noop_waker();
        let mut context = Context::from_waker(&waker);
        assert!(waiting.as_mut().poll(&mut context).is_pending());

        drop(waiting);
        drop(held);

        assert!(gate.try_lock_owned().is_some());
    }

    #[test]
    fn an_uncontended_gate_needs_no_timer() {
        let gate = Arc::new(Mutex::new(()));
        let ticks = Cell::new(0);
        let mut waiting = Box::pin(acquire_with_ticks(Arc::clone(&gate), || {
            ticks.set(ticks.get() + 1);
            future::pending::<()>()
        }));
        let waker = futures_util::task::noop_waker();
        let mut context = Context::from_waker(&waker);

        let Poll::Ready(permit) = waiting.as_mut().poll(&mut context) else {
            panic!("an uncontended gate must be ready");
        };
        assert!(gate.try_lock_owned().is_none());
        assert_eq!(ticks.get(), 0);
        drop(permit);
        assert!(gate.try_lock_owned().is_some());
    }

    #[test]
    fn schema_drift_recheck_tracker_enforces_30s_bound_and_fails_closed_on_drift() {
        let mut tracker = SchemaDriftRecheckTracker::default();
        assert_eq!(tracker.check_at(1_000), SchemaCheckAction::Migrate);

        tracker.mark_verified(1_000);
        assert_eq!(tracker.check_at(1_000), SchemaCheckAction::Fresh);
        assert_eq!(tracker.check_at(1_029), SchemaCheckAction::Fresh);
        assert_eq!(tracker.check_at(1_030), SchemaCheckAction::RecheckDrift);
        // Clock stepping backwards forces conservative re-check.
        assert_eq!(tracker.check_at(999), SchemaCheckAction::RecheckDrift);

        // Drift detection invalidates cached state so future calls fail closed
        // until re-admitted.
        tracker.invalidate();
        assert_eq!(tracker.check_at(1_031), SchemaCheckAction::Migrate);
    }
}
