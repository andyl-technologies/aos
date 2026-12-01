//! Admission accounting for one provider pool.
//!
//! Occupancy is `active`: every reserved slot, collected or not. A grant is
//! reserved by the admission pass and becomes a held permit only when its
//! waiter polls again, so the two can diverge. These counters let observation
//! builds compare reserved capacity with the holds that actually used it.
//!
//! Emulated-fleet builds print one cumulative snapshot at most once a second.
//! Rates and averages come from differences between two snapshots:
//!
//! ```text
//! direct_provider_pool at_millis=N active=N uncollected=N
//!   waiters_foreground=N waiters_bulk=N waiters_metadata=N
//!   active_slot_millis=N uncollected_slot_millis=N grants=N collections=N
//!   collect_millis=N abandoned=N blocked_by_count=N blocked_by_class=N
//!   polls=N timer_fires=N timer_late_millis=N
//! ```

use std::cell::Cell;

/// Cumulative admission and occupancy counters for one pool generation.
#[derive(Default)]
pub(super) struct Stats {
    // Time-weighted occupancy integrals since the pool was created.
    last_change: Cell<u64>,
    active_slot_millis: Cell<u64>,
    uncollected_slot_millis: Cell<u64>,

    // Slots reserved for granted waiters that have not polled since.
    uncollected: Cell<u32>,

    grants: Cell<u64>,
    collections: Cell<u64>,
    collect_millis: Cell<u64>,
    abandoned: Cell<u64>,

    // Admission passes that left free capacity unused while waiters remained,
    // by the reason the best remaining waiter did not fit.
    blocked_by_count: Cell<u64>,
    blocked_by_class: Cell<u64>,

    // Pending waiter polls and the runtime timers that drove them.
    polls: Cell<u64>,
    timer_fires: Cell<u64>,
    timer_late_millis: Cell<u64>,

    #[cfg_attr(not(all(feature = "do-e2e", target_arch = "wasm32")), allow(dead_code))]
    last_report: Cell<u64>,
}

/// Why an admission pass left free capacity to a waiter that could not use it.
pub(super) enum Blocked {
    /// The waiter needs more slots than the pool has free.
    Count,
    /// The waiter's class already holds its share of the pool.
    Class,
}

impl Stats {
    /// Accumulates occupancy up to `now` before `active` or `uncollected` change.
    pub(super) fn advance(&self, now: u64, active: u32) {
        let elapsed = now.saturating_sub(self.last_change.get());
        self.last_change.set(now.max(self.last_change.get()));
        add(&self.active_slot_millis, elapsed * u64::from(active));
        add(
            &self.uncollected_slot_millis,
            elapsed * u64::from(self.uncollected.get()),
        );
    }

    /// Counts a reservation made for a waiter that has not collected it yet.
    pub(super) fn granted(&self, count: u32) {
        self.uncollected.set(self.uncollected.get() + count);
        add(&self.grants, 1);
    }

    /// Counts a waiter that turned its reservation into a held permit.
    pub(super) fn collected(&self, count: u32, waited_millis: u64) {
        self.uncollected
            .set(self.uncollected.get().saturating_sub(count));
        add(&self.collections, 1);
        add(&self.collect_millis, waited_millis);
    }

    /// Counts a granted waiter that was dropped before collecting its slots.
    pub(super) fn abandoned(&self, count: u32) {
        self.uncollected
            .set(self.uncollected.get().saturating_sub(count));
        add(&self.abandoned, 1);
    }

    /// Counts an admission pass that ended with unused free capacity.
    pub(super) fn blocked(&self, reason: Blocked) {
        match reason {
            Blocked::Count => add(&self.blocked_by_count, 1),
            Blocked::Class => add(&self.blocked_by_class, 1),
        }
    }

    /// Counts one waiter poll that did not complete.
    pub(super) fn polled(&self) {
        add(&self.polls, 1);
    }

    /// Counts one fired runtime timer and how late it fired.
    #[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
    pub(super) fn timer(&self, late_millis: u64) {
        add(&self.timer_fires, 1);
        add(&self.timer_late_millis, late_millis);
    }

    /// Returns the slots currently reserved for uncollected grants.
    #[cfg(test)]
    pub(super) fn uncollected(&self) -> u32 {
        self.uncollected.get()
    }

    /// Returns the number of grants dropped before collection.
    #[cfg(test)]
    pub(super) fn abandoned_grants(&self) -> u64 {
        self.abandoned.get()
    }

    /// Returns admission passes blocked by request size and by class share.
    #[cfg(test)]
    pub(super) fn blocked_passes(&self) -> (u64, u64) {
        (self.blocked_by_count.get(), self.blocked_by_class.get())
    }

    /// Prints one cumulative snapshot when a second has passed since the last.
    #[cfg(all(feature = "do-e2e", target_arch = "wasm32"))]
    pub(super) fn report(&self, now: u64, active: u32, waiters: [usize; 3]) {
        if now.saturating_sub(self.last_report.get()) < 1000 {
            return;
        }
        self.last_report.set(now);
        self.advance(now, active);
        worker::console_log!(
            "direct_provider_pool at_millis={} active={} uncollected={} \
             waiters_foreground={} waiters_bulk={} waiters_metadata={} \
             active_slot_millis={} uncollected_slot_millis={} grants={} collections={} \
             collect_millis={} abandoned={} blocked_by_count={} blocked_by_class={} \
             polls={} timer_fires={} timer_late_millis={}",
            now,
            active,
            self.uncollected.get(),
            waiters[0],
            waiters[1],
            waiters[2],
            self.active_slot_millis.get(),
            self.uncollected_slot_millis.get(),
            self.grants.get(),
            self.collections.get(),
            self.collect_millis.get(),
            self.abandoned.get(),
            self.blocked_by_count.get(),
            self.blocked_by_class.get(),
            self.polls.get(),
            self.timer_fires.get(),
            self.timer_late_millis.get(),
        );
    }
}

fn add(counter: &Cell<u64>, value: u64) {
    counter.set(counter.get().saturating_add(value));
}
