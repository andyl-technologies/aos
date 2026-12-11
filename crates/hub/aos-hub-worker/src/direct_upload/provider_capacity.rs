//! Shared bounded native SDK request capacity, including live response streams.
//!
//! A copy reserves both source and destination before starting its GET. This
//! prevents readers from occupying every slot while waiting for upload slots.
//!
//! Admission runs whenever occupancy or membership changes. A release, a
//! canceled waiter or a new waiter grants waiters in class rotation, cutoff
//! and FIFO order. A granted waiter collects its slots on its next poll.
//!
//! # Waiter timers
//!
//! Wasm waiters poll on timers they own, because a release can run in another
//! Durable Object's I/O context. A Rust waker, or a timer or `waitUntil` task
//! the releaser starts, would resume the waiter in the releaser's context and
//! its provider I/O would fail there. workerd's
//! `handle_cross_request_promise_resolution` flag does route a promise's
//! settlement back to the request that created it, but a wakeup through it
//! reaches the Rust task through the shared `wasm-bindgen` executor. Under
//! sustained local overload such wakeups resumed tasks in another request's
//! context after about two minutes, they arrived later than the waiters' own
//! timers, and the isolate completed fewer requests; the pool does not use
//! them.
//!
//! Only waiters that one admission pass could reach poll every few
//! milliseconds. A waiter further back polls once per queue position beyond
//! that window, up to a ceiling and its request cutoff, so a deep queue does
//! not add a short timer per waiter to the busy event loop.
//!
//! Grants are not provider requests; only collected permits count against the
//! maximum. Under load a waiter's timer fires tens of milliseconds late on the
//! isolate's busy event loop, and a slot reserved for one specific waiter
//! stays idle until that waiter polls. Admission therefore grants a standby
//! window of waiters beyond the free slots. Free room goes to granted waiters
//! in grant order, but a grant that leaves room unclaimed for one collection
//! turn yields it to the next granted waiter that polls, and keeps its grant.

use std::{
    cell::{Cell, RefCell},
    rc::{Rc, Weak},
    task::{Poll, Waker},
};

use anyhow::{ensure, Result};

/// One-use transfers of actual reserved source capacity within the same pool.
pub(crate) mod transfer;

/// Source-bound common capacity shared by independently authenticated roles.
pub(crate) mod policy;

/// Admission accounting that compares reserved capacity with collected holds.
mod stats;

use stats::{Blocked, Stats};

/// Distinguishes queue read capacity from bounded foreground SDK work.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Class {
    Foreground,
    Bulk,
    Metadata,
}

impl Class {
    fn index(self) -> usize {
        match self {
            Self::Foreground => 0,
            Self::Bulk => 1,
            Self::Metadata => 2,
        }
    }

    /// Names the class in observation-build timing labels.
    #[cfg_attr(not(all(feature = "do-e2e", target_arch = "wasm32")), allow(dead_code))]
    fn label(self) -> &'static str {
        match self {
            Self::Foreground => "foreground",
            Self::Bulk => "bulk",
            Self::Metadata => "metadata",
        }
    }
}

/// Applies the shared bulk share rule to one participating-isolate pool size.
///
/// Long bulk streams may hold at most half of the pool, rounded up, so short
/// foreground and metadata requests keep the rest within their fixed windows.
pub(crate) fn bulk_limit(maximum: u32) -> u32 {
    let limit = aos_hub_db::direct_upload::direct_bulk_class_limit(u64::from(maximum));

    // The shared rule never exceeds its input; refuse bulk work otherwise.
    u32::try_from(limit).unwrap_or(0)
}

/// Re-poll interval for a waiter that a single admission pass could grant.
#[cfg(any(target_arch = "wasm32", test))]
const ADMISSIBLE_POLL: std::time::Duration = std::time::Duration::from_millis(5);

/// Re-poll interval per queue position a waiter is beyond one admission pass.
///
/// Each such position must first be collected by a waiter ahead of it, and a
/// saturated pool collects about one permit every few tens of milliseconds.
#[cfg(any(target_arch = "wasm32", test))]
const QUEUED_POLL: std::time::Duration = std::time::Duration::from_millis(25);

/// Longest re-poll interval of a queued waiter.
///
/// A queued waiter re-runs its admission checks, such as its request's
/// cancellation, at least this often; its request cutoff bounds it as well.
#[cfg(any(target_arch = "wasm32", test))]
const MAX_QUEUED_POLL: std::time::Duration = std::time::Duration::from_millis(500);

/// Bounds registered waiters, including grants not yet collected.
const MAX_WAITERS: usize = 256;

/// Milliseconds an earlier grant has free room to itself before a later
/// granted waiter may collect that room first.
const COLLECTION_TURN_MILLIS: u64 = 5;

struct Waiter {
    id: u64,
    class: Class,
    count: u32,
    // Unix second at which the waiting request's fixed window closes. Within
    // a class, the request closest to its cutoff is admitted first.
    deadline: u64,
    // Set when an admission pass grants this waiter. The waiting invocation
    // collects its slots on its own next poll that finds room for them.
    granted: Rc<Cell<bool>>,
    // Runtime millisecond at which the grant was made.
    granted_at: Cell<u64>,
    // Admission order among grants; earlier grants claim free room first.
    grant_order: Cell<u64>,
    waker: Rc<RefCell<Option<Waker>>>,
}

struct Pool {
    generation: String,
    maximum: u32,
    // Slots held by collected permits: the actual provider request bound.
    active: Cell<u32>,
    by_class: [Cell<u32>; 3],
    // Slots granted to waiters that have not collected them yet.
    granted: Cell<u32>,
    granted_by_class: [Cell<u32>; 3],
    next_grant: Cell<u64>,
    // Runtime millisecond since which the pool has had free room.
    room_since: Cell<Option<u64>>,
    waiters: RefCell<Vec<Waiter>>,
    next_waiter: Cell<u64>,
    last_class: Cell<Option<usize>>,
    peak: Cell<u32>,
    metadata_under_bulk: Cell<u64>,
    dispatches: Cell<u64>,
    interval_peaks: RefCell<Vec<Weak<Cell<u32>>>>,
    stats: Stats,
    #[cfg(test)]
    clock: Cell<u64>,
}

impl Pool {
    fn new(maximum: u32) -> Self {
        Self {
            generation: uuid::Uuid::new_v4().to_string(),
            maximum,
            active: Cell::new(0),
            by_class: std::array::from_fn(|_| Cell::new(0)),
            granted: Cell::new(0),
            granted_by_class: std::array::from_fn(|_| Cell::new(0)),
            next_grant: Cell::new(0),
            room_since: Cell::new(Some(0)),
            waiters: RefCell::new(Vec::new()),
            next_waiter: Cell::new(0),
            last_class: Cell::new(None),
            peak: Cell::new(0),
            metadata_under_bulk: Cell::new(0),
            dispatches: Cell::new(0),
            interval_peaks: RefCell::new(Vec::new()),
            stats: Stats::default(),
            #[cfg(test)]
            clock: Cell::new(0),
        }
    }

    /// Reads the runtime clock, or the test clock in native unit tests.
    fn now(&self) -> u64 {
        #[cfg(test)]
        return self.clock.get();

        #[cfg(not(test))]
        super::observation::now_millis()
    }

    /// Bounds grants made beyond the free slots.
    ///
    /// Half a pool of ready standby waiters lets a freed slot be collected by
    /// whichever granted waiter's timer fires first, while admission order
    /// still decides which few waiters may compete for it.
    fn standby(&self) -> u32 {
        self.maximum.div_ceil(2)
    }

    fn class_limit(&self, class: Class) -> u32 {
        match class {
            Class::Bulk => bulk_limit(self.maximum),
            Class::Foreground | Class::Metadata => self.maximum,
        }
    }

    /// Returns the slots a permit of `class` could collect right now.
    fn available(&self, class: Class) -> u32 {
        let aggregate = self.maximum.saturating_sub(self.active.get());
        let class = self
            .class_limit(class)
            .saturating_sub(self.by_class[class.index()].get());
        aggregate.min(class)
    }

    /// Returns the slots admission may still grant to a waiter of `class`.
    ///
    /// Bulk streams hold slots for seconds, so a late collection costs them
    /// little; their grants stay within the bulk share without standby.
    fn grantable(&self, class: Class) -> u32 {
        let index = class.index();
        let reserved = self.active.get() + self.granted.get();
        let aggregate = (self.maximum + self.standby()).saturating_sub(reserved);
        let limit = match class {
            Class::Bulk => self.class_limit(class),
            Class::Foreground | Class::Metadata => self.class_limit(class) + self.standby(),
        };
        let class =
            limit.saturating_sub(self.by_class[index].get() + self.granted_by_class[index].get());
        aggregate.min(class)
    }

    /// Orders waiters by class turn after the last admission, then by the
    /// earliest request cutoff, then FIFO.
    ///
    /// A request that must pass several provider acquisitions inside one fixed
    /// window (a Complete's reservation, copies and closure) was admitted
    /// earlier than fresh staging work. Serving it first keeps its remaining
    /// acquisitions inside its window instead of queueing each one behind
    /// every newer request.
    fn priority(&self, waiter: &Waiter) -> (usize, u64, u64) {
        let class_turn = self
            .last_class
            .get()
            .map_or(0, |last| (waiter.class.index() + 3 - last - 1) % 3);
        (class_turn, waiter.deadline, waiter.id)
    }

    /// Counts one collected permit in occupancy and every live observation.
    fn reserve(&self, class: Class, count: u32) {
        self.active.set(self.active.get() + count);
        self.peak.set(self.peak.get().max(self.active.get()));
        for peak in self
            .interval_peaks
            .borrow()
            .iter()
            .filter_map(Weak::upgrade)
        {
            peak.set(peak.get().max(self.active.get()));
        }
        if class == Class::Metadata && self.by_class[Class::Bulk.index()].get() > 0 {
            self.metadata_under_bulk
                .set(self.metadata_under_bulk.get().saturating_add(1));
        }
        let active = &self.by_class[class.index()];
        active.set(active.get() + count);
        if self.active.get() >= self.maximum {
            self.room_since.set(None);
        }
    }

    /// Accumulates occupancy statistics up to `now` before a count changes.
    fn account(&self, now: u64) {
        let free = self.maximum.saturating_sub(self.active.get());
        self.stats
            .advance(now, self.active.get(), free.min(self.granted.get()));
    }

    /// Returns collected capacity, then admits waiters into the freed room.
    fn release(&self, class: Class, count: u32) {
        let now = self.now();
        self.account(now);
        self.active.set(self.active.get().saturating_sub(count));
        let active = &self.by_class[class.index()];
        active.set(active.get().saturating_sub(count));
        if self.room_since.get().is_none() {
            self.room_since.set(Some(now));
        }
        self.admit();
    }

    /// Removes an uncollected grant's slots from the grant budget.
    fn withdraw(&self, class: Class, count: u32) {
        self.account(self.now());
        self.granted.set(self.granted.get().saturating_sub(count));
        let granted = &self.granted_by_class[class.index()];
        granted.set(granted.get().saturating_sub(count));
    }

    /// Grants every waiter that fits the grant budget in one pass.
    ///
    /// Each grant advances the class turn exactly as consecutive individual
    /// admissions would, and cutoff then FIFO order holds within each class.
    /// A large foreground fanout therefore cannot multiply a metadata
    /// delivery's wait by the number of upload tasks. Requests that cannot fit
    /// are skipped, so a bulk pair cannot block the reserved single slot.
    fn admit(&self) {
        let now = self.now();
        let mut wakers = Vec::new();
        {
            let waiters = self.waiters.borrow();
            while let Some(waiter) = waiters
                .iter()
                .filter(|waiter| {
                    !waiter.granted.get() && self.grantable(waiter.class) >= waiter.count
                })
                .min_by_key(|waiter| self.priority(waiter))
            {
                self.last_class.set(Some(waiter.class.index()));
                self.next_grant.set(self.next_grant.get() + 1);
                waiter.grant_order.set(self.next_grant.get());
                waiter.granted.set(true);
                waiter.granted_at.set(now);

                self.account(now);
                self.granted.set(self.granted.get() + waiter.count);
                let granted = &self.granted_by_class[waiter.class.index()];
                granted.set(granted.get() + waiter.count);
                self.stats.granted(waiter.count);
            }

            // After a release, any granted waiter may now be able to collect.
            wakers.extend(
                waiters
                    .iter()
                    .filter(|waiter| waiter.granted.get())
                    .filter_map(|waiter| waiter.waker.borrow().clone()),
            );
            self.record_blocked(&waiters);
        }
        self.report(now);
        wake(wakers);
    }

    /// Decides whether one granted waiter may collect its slots now.
    ///
    /// Granted waiters that precede this one claim free room first: within a
    /// class the earlier cutoff, across classes the earlier grant. A claim
    /// lasts one collection turn after both the grant and the room exist, and
    /// only while its slots fit. A waiter that has not polled by then yields
    /// the room to later granted waiters, so a waiter delayed on the event
    /// loop cannot keep a free slot idle; it keeps its grant and claims the
    /// next room first.
    fn may_collect(&self, id: u64) -> bool {
        let waiters = self.waiters.borrow();
        let Some(current) = waiters.iter().find(|waiter| waiter.id == id) else {
            return false;
        };
        if !current.granted.get() || self.available(current.class) < current.count {
            return false;
        }

        let now = self.now();
        let room_since = self.room_since.get().unwrap_or(now);
        let claimed: u32 = waiters
            .iter()
            .filter(|waiter| {
                waiter.granted.get()
                    && precedes(waiter, current)
                    && self.available(waiter.class) >= waiter.count
                    && now.saturating_sub(waiter.granted_at.get().max(room_since))
                        < COLLECTION_TURN_MILLIS
            })
            .map(|waiter| waiter.count)
            .sum();
        self.maximum.saturating_sub(self.active.get()) >= claimed + current.count
    }

    /// Records why free capacity stayed unused after an admission pass.
    ///
    /// Room is unused when no granted waiter fits it: the best remaining
    /// waiter needs more slots than are free, or its class share is full.
    fn record_blocked(&self, waiters: &[Waiter]) {
        let free = self.maximum.saturating_sub(self.active.get());
        let collectable = waiters
            .iter()
            .any(|waiter| waiter.granted.get() && self.available(waiter.class) >= waiter.count);
        if free == 0 || collectable {
            return;
        }
        let Some(head) = waiters.iter().min_by_key(|waiter| self.priority(waiter)) else {
            return;
        };
        self.stats.blocked(if free >= head.count {
            Blocked::Class
        } else {
            Blocked::Count
        });
    }

    /// Prints the cumulative admission snapshot in observation builds.
    fn report(&self, now: u64) {
        #[cfg(all(feature = "do-e2e", target_arch = "wasm32"))]
        {
            let mut waiters = [0; 3];
            for waiter in self.waiters.borrow().iter() {
                waiters[waiter.class.index()] += 1;
            }
            self.account(now);
            self.stats
                .report(now, self.active.get(), self.standby(), waiters);
        }
        #[cfg(not(all(feature = "do-e2e", target_arch = "wasm32")))]
        let _ = now;
    }

    /// Chooses how soon one waiting invocation re-polls its own runtime timer.
    ///
    /// One admission pass grants at most a full pool and its standby, and
    /// grants within a class follow cutoff and FIFO order. A waiter behind
    /// that many same-class waiters cannot be granted before some of them
    /// leave. It polls once per [`QUEUED_POLL`] for each position it is
    /// beyond that window, so only the waiters admission could reach soon
    /// keep the isolate's event loop busy. [`MAX_QUEUED_POLL`] and the
    /// request cutoff bound the interval.
    #[cfg(any(target_arch = "wasm32", test))]
    fn poll_interval(&self, id: u64, class: Class) -> std::time::Duration {
        let waiters = self.waiters.borrow();
        let Some(current) = waiters.iter().find(|waiter| waiter.id == id) else {
            return ADMISSIBLE_POLL;
        };
        let order = (current.deadline, current.id);
        let ahead = waiters
            .iter()
            .filter(|waiter| waiter.class == class && (waiter.deadline, waiter.id) < order)
            .count();
        let window = (self.maximum + self.standby()) as usize;
        if current.granted.get() || ahead < window {
            return ADMISSIBLE_POLL;
        }

        let beyond = u32::try_from(ahead - window + 1).unwrap_or(u32::MAX);
        let queued = QUEUED_POLL.saturating_mul(beyond).min(MAX_QUEUED_POLL);
        match self.until_cutoff(current.deadline) {
            Some(remaining) => queued.min(remaining),
            None => queued,
        }
    }

    /// Returns the runtime time left before a Unix-second request cutoff.
    ///
    /// Returns `None` without a cutoff or once it has passed; the waiter's
    /// check has then already observed it.
    #[cfg(any(target_arch = "wasm32", test))]
    fn until_cutoff(&self, deadline: u64) -> Option<std::time::Duration> {
        let cutoff = deadline.checked_mul(1000)?;
        let remaining = cutoff.checked_sub(self.now()).filter(|left| *left > 0)?;
        Some(std::time::Duration::from_millis(remaining))
    }

    /// Moves a granted waiter's slots from its grant into a held permit.
    fn collect(&self, id: u64, class: Class, count: u32) {
        let granted_at = {
            let mut waiters = self.waiters.borrow_mut();
            let index = waiters.iter().position(|waiter| waiter.id == id);
            index.map(|index| waiters.remove(index).granted_at.get())
        };
        let now = self.now();
        let waited = now.saturating_sub(granted_at.unwrap_or(now));
        self.withdraw(class, count);
        self.stats.collected(count, waited);
        self.reserve(class, count);

        #[cfg(all(feature = "do-e2e", target_arch = "wasm32"))]
        worker::console_log!(
            "direct_stage_timing phase=provider_{}_collect elapsed_millis={} success=true",
            class.label(),
            waited
        );
        #[cfg(not(all(feature = "do-e2e", target_arch = "wasm32")))]
        let _ = class;
    }
}

/// Orders two granted waiters' claims on free room.
fn precedes(earlier: &Waiter, later: &Waiter) -> bool {
    if earlier.class == later.class {
        (earlier.deadline, earlier.id) < (later.deadline, later.id)
    } else {
        earlier.grant_order.get() < later.grant_order.get()
    }
}

/// Resumes granted waiters on native executors.
fn wake(wakers: Vec<Waker>) {
    // Another Durable Object may release this isolate-wide pool. A Wasm waker
    // would resume its waiter in that object's I/O context. Each Wasm waiter
    // instead collects its grant on the runtime timer it owns; native
    // executors retain ordinary immediate wakeups.
    if cfg!(target_arch = "wasm32") {
        return;
    }
    for waker in wakers {
        waker.wake();
    }
}

thread_local! {
    static POOL: RefCell<Rc<Pool>> = RefCell::new(Rc::new(Pool::new(2)));
    static ISOLATE: String = uuid::Uuid::new_v4().to_string();
}

/// Actual participating-isolate pool counters, without a global deployment claim.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Observation {
    pub(crate) isolate_id: String,
    pub(crate) maximum: u32,
    pub(crate) active: u32,
    pub(crate) bulk_active: u32,
    pub(crate) metadata_active: u32,
    pub(crate) peak_active: u32,
    pub(crate) metadata_admissions_during_bulk: u64,
    pub(crate) dispatches: u64,
}

pub(crate) fn observation() -> Observation {
    POOL.with(|current| {
        let pool = current.borrow();
        pool_observation(&pool)
    })
}

fn pool_observation(pool: &Pool) -> Observation {
    Observation {
        isolate_id: ISOLATE.with(Clone::clone),
        maximum: pool.maximum,
        active: pool.active.get(),
        bulk_active: pool.by_class[Class::Bulk.index()].get(),
        metadata_active: pool.by_class[Class::Metadata.index()].get(),
        peak_active: pool.peak.get(),
        metadata_admissions_during_bulk: pool.metadata_under_bulk.get(),
        dispatches: pool.dispatches.get(),
    }
}

/// Measures aggregate provider occupancy during one delivery's actual interval.
pub(crate) struct Interval {
    pool: Rc<Pool>,
    peak: Rc<Cell<u32>>,
}

impl Interval {
    pub(crate) fn finish(self) -> Observation {
        let mut observed = pool_observation(&self.pool);
        observed.peak_active = self.peak.get();
        observed
    }
}

pub(crate) fn observe_interval() -> Result<Interval> {
    let pool = POOL.with(|current| Rc::clone(&current.borrow()));
    let peak = Rc::new(Cell::new(pool.active.get()));
    {
        let mut intervals = pool.interval_peaks.borrow_mut();
        intervals.retain(|interval| interval.strong_count() > 0);
        ensure!(
            intervals.len() < 128,
            "provider observation interval bound reached"
        );
        intervals.push(Rc::downgrade(&peak));
    }
    Ok(Interval { pool, peak })
}

/// Counts actual provider SDK/Fetch invocation attempts before acknowledgement.
pub(crate) fn record_dispatch() {
    POOL.with(|current| {
        let pool = current.borrow();
        pool.dispatches.set(pool.dispatches.get().saturating_add(1));
    });
}

/// Keeps actual provider requests reserved until metadata or streams settle.
pub(crate) struct Permit {
    pool: Rc<Pool>,
    count: u32,
    class: Class,
    // Emulated-fleet builds report how long each reservation stays occupied,
    // including work done under the slot before and after the provider Fetch.
    acquired_millis: u64,
}

pub(crate) fn configure(maximum: u32) -> Result<()> {
    ensure!(
        (1..=32).contains(&maximum),
        "direct provider capacity invalid"
    );
    POOL.with(|current| {
        let mut current = current.borrow_mut();
        if current.maximum == maximum {
            return Ok(());
        }
        ensure!(
            current.active.get() == 0
                && current.waiters.borrow().is_empty()
                && current
                    .interval_peaks
                    .borrow()
                    .iter()
                    .all(|peak| peak.strong_count() == 0),
            "direct accepted provider capacity changed during work"
        );
        *current = Rc::new(Pool::new(maximum));
        Ok(())
    })
}

#[cfg(test)]
pub(crate) async fn acquire(count: u32) -> Result<Permit> {
    acquire_checked(count, &|| Ok(())).await
}

pub(crate) async fn acquire_checked<F: Fn() -> Result<()>>(
    count: u32,
    check: &F,
) -> Result<Permit> {
    acquire_class_checked(count, Class::Foreground, check).await
}

pub(crate) async fn acquire_class(count: u32, class: Class) -> Result<Permit> {
    acquire_class_checked(count, class, &|| Ok(())).await
}

pub(crate) async fn acquire_class_checked<F: Fn() -> Result<()>>(
    count: u32,
    class: Class,
    check: &F,
) -> Result<Permit> {
    acquire_class_until(count, class, u64::MAX, check).await
}

/// Reserves capacity for a request whose fixed window closes at `deadline`.
///
/// Within one class, waiters closer to their cutoff are admitted first;
/// callers without a cutoff pass `u64::MAX` and keep FIFO order among
/// themselves.
///
/// # Errors
/// Returns the `check` error, an over-capacity request or a full wait list.
pub(crate) async fn acquire_class_until<F: Fn() -> Result<()>>(
    count: u32,
    class: Class,
    deadline: u64,
    check: &F,
) -> Result<Permit> {
    let pool = POOL.with(|current| Rc::clone(&current.borrow()));
    // Bulk holds at most its bounded share and never the final slot. Metadata
    // and short foreground work share the rest without an unbounded priority.
    let class_limit = pool.class_limit(class);
    ensure!(
        count > 0 && count <= class_limit,
        "direct provider operation exceeds accepted capacity"
    );
    let id = pool
        .next_waiter
        .get()
        .checked_add(1)
        .ok_or_else(|| anyhow::anyhow!("direct provider waiter identity exhausted"))?;
    pool.next_waiter.set(id);
    let _registration = Registration {
        pool: Rc::clone(&pool),
        id,
    };
    let waker = Rc::new(RefCell::new(None::<Waker>));
    let granted = Rc::new(Cell::new(false));
    let registered = Cell::new(false);
    let pending = futures_util::future::poll_fn(|context| {
        if let Err(error) = check() {
            // Dropping the registration returns any uncollected grant.
            return Poll::Ready(Err(error));
        }

        if !registered.get() {
            registered.set(true);
            pool.waiters.borrow_mut().push(Waiter {
                id,
                class,
                count,
                deadline,
                granted: Rc::clone(&granted),
                granted_at: Cell::new(0),
                grant_order: Cell::new(0),
                waker: Rc::clone(&waker),
            });
            pool.admit();
            if !granted.get() && pool.waiters.borrow().len() > MAX_WAITERS {
                return Poll::Ready(Err(anyhow::anyhow!(
                    "direct provider capacity wait bound reached"
                )));
            }
        }

        if granted.get() && pool.may_collect(id) {
            // Leaving the waiter list moves the granted slots to the permit.
            pool.collect(id, class, count);
            return Poll::Ready(Ok(Permit {
                pool: Rc::clone(&pool),
                count,
                class,
                acquired_millis: super::observation::now_millis(),
            }));
        }
        pool.stats.polled();

        if !waker
            .borrow()
            .as_ref()
            .is_some_and(|waker| waker.will_wake(context.waker()))
        {
            *waker.borrow_mut() = Some(context.waker().clone());
        }
        Poll::Pending
    });

    #[cfg(not(target_arch = "wasm32"))]
    return pending.await;

    #[cfg(target_arch = "wasm32")]
    {
        let phase = match class {
            Class::Foreground => super::observation::TimingPhase::ProviderForegroundCapacity,
            Class::Bulk => super::observation::TimingPhase::ProviderBulkCapacity,
            Class::Metadata => super::observation::TimingPhase::ProviderMetadataCapacity,
        };
        let pending = poll_with_runtime_cadence(
            pending,
            || pool.poll_interval(id, class),
            |interval| {
                let pool = Rc::clone(&pool);
                let started = super::observation::now_millis();
                async move {
                    worker::Delay::from(interval).await;
                    let scheduled = u64::try_from(interval.as_millis()).unwrap_or(u64::MAX);
                    let late = super::observation::now_millis()
                        .saturating_sub(started)
                        .saturating_sub(scheduled);
                    pool.stats.timer(late);
                }
            },
        );
        super::observation::timed(phase, pending).await
    }
}

#[cfg(any(target_arch = "wasm32", test))]
/// Re-polls pending work in its runtime context when a foreign wakeup is missed.
pub(crate) async fn poll_with_runtime_ticks<F, T>(
    pending: F,
    tick: impl FnMut(std::time::Duration) -> T,
) -> F::Output
where
    F: std::future::Future,
    T: std::future::Future<Output = ()>,
{
    // Runtime I/O keeps the wait in its original context. A missed foreign
    // wakeup must not leave capacity idle or an already completed response
    // holding its provider slot for tens of milliseconds.
    poll_with_runtime_cadence(pending, || ADMISSIBLE_POLL, tick).await
}

#[cfg(any(target_arch = "wasm32", test))]
/// Re-polls pending work on its own timers, choosing each interval before it starts.
pub(crate) async fn poll_with_runtime_cadence<F, T>(
    pending: F,
    mut interval: impl FnMut() -> std::time::Duration,
    mut tick: impl FnMut(std::time::Duration) -> T,
) -> F::Output
where
    F: std::future::Future,
    T: std::future::Future<Output = ()>,
{
    let mut pending = Box::pin(pending);
    loop {
        let timer = Box::pin(tick(interval()));
        match futures_util::future::select(pending, timer).await {
            futures_util::future::Either::Left((result, _)) => return result,
            futures_util::future::Either::Right((_, next)) => pending = next,
        }
    }
}

struct Registration {
    pool: Rc<Pool>,
    id: u64,
}

impl Drop for Registration {
    fn drop(&mut self) {
        let removed = {
            let mut waiters = self.pool.waiters.borrow_mut();
            waiters
                .iter()
                .position(|waiter| waiter.id == self.id)
                .map(|index| waiters.remove(index))
        };

        // A canceled or refused waiter may own a grant it never collected.
        // Returning it to the grant budget admits the next waiter at once.
        if let Some(waiter) = removed.filter(|waiter| waiter.granted.get()) {
            self.pool.withdraw(waiter.class, waiter.count);
            self.pool.stats.abandoned(waiter.count);
            #[cfg(all(feature = "do-e2e", target_arch = "wasm32"))]
            worker::console_log!(
                "direct_stage_timing phase=provider_{}_abandoned elapsed_millis={} success=true",
                waiter.class.label(),
                self.pool.now().saturating_sub(waiter.granted_at.get())
            );
            self.pool.admit();
        }
    }
}

impl Drop for Permit {
    fn drop(&mut self) {
        #[cfg(all(feature = "do-e2e", target_arch = "wasm32"))]
        worker::console_log!(
            "direct_stage_timing phase=provider_{}_hold elapsed_millis={} success=true",
            self.class.label(),
            super::observation::now_millis().saturating_sub(self.acquired_millis)
        );
        self.pool.release(self.class, self.count);
    }
}

#[cfg(test)]
mod tests {
    use std::{future::Future as _, task::Context};

    use super::*;

    #[tokio::test(start_paused = true)]
    async fn runtime_tick_reuses_released_capacity_without_a_foreign_context_wakeup() {
        use std::time::Duration;

        configure(3).unwrap();
        let occupied = acquire_class(3, Class::Foreground).await.unwrap();
        let mut acquisition = Box::pin(acquire_class(1, Class::Metadata));
        let without_foreign_wakeup = futures_util::future::poll_fn(|_| {
            let waker = futures_util::task::noop_waker();
            acquisition.as_mut().poll(&mut Context::from_waker(&waker))
        });
        let waiting = poll_with_runtime_ticks(without_foreign_wakeup, tokio::time::sleep);
        let release = async {
            tokio::time::sleep(Duration::from_millis(1)).await;
            drop(occupied);
        };

        // Only the waiter's own timer can resume it after the foreign release.
        // A short metadata operation should not lose its remaining request
        // window while the entire provider pool is already idle.
        let (permit, ()) = tokio::select! {
            biased;
            _ = tokio::time::sleep(Duration::from_millis(25)) => {
                panic!("idle capacity was not reused within the metadata request window");
            }
            result = futures_util::future::join(waiting, release) => result,
        };
        let permit = permit.unwrap();

        assert_eq!(observation().active, 1);
        assert_eq!(observation().peak_active, 3);
        drop(permit);
        assert_eq!(observation().active, 0);
        configure(2).unwrap();
    }

    #[tokio::test]
    async fn metadata_borrows_idle_capacity_without_exceeding_the_same_total() {
        configure(4).unwrap();
        let all_metadata = acquire_class(4, Class::Metadata).await.unwrap();
        let mut excess = Box::pin(acquire_class(1, Class::Metadata));
        let waker = futures_util::task::noop_waker();
        let mut context = Context::from_waker(&waker);

        assert!(excess.as_mut().poll(&mut context).is_pending());
        drop(all_metadata);
        drop(excess.await.unwrap());
        configure(2).unwrap();
    }

    #[tokio::test]
    async fn the_waiter_closest_to_its_cutoff_is_admitted_first() {
        configure(1).unwrap();
        let occupied = acquire_class(1, Class::Foreground).await.unwrap();
        let mut fresh = Box::pin(acquire_class_until(1, Class::Foreground, 200, &|| Ok(())));
        let mut older = Box::pin(acquire_class_until(1, Class::Foreground, 100, &|| Ok(())));
        let waker = futures_util::task::noop_waker();
        let mut context = Context::from_waker(&waker);

        // The fresh request registers first; FIFO alone would admit it.
        assert!(fresh.as_mut().poll(&mut context).is_pending());
        assert!(older.as_mut().poll(&mut context).is_pending());
        drop(occupied);

        assert!(fresh.as_mut().poll(&mut context).is_pending());
        let Poll::Ready(admitted) = older.as_mut().poll(&mut context) else {
            panic!("the request closest to its cutoff was not admitted first");
        };
        drop(admitted.unwrap());
        drop(fresh.await.unwrap());
        configure(2).unwrap();
    }

    #[tokio::test]
    async fn metadata_has_a_provider_slot_while_bulk_streams_hold_their_permits() {
        configure(3).unwrap();
        let bulk = acquire_class(2, Class::Bulk).await.unwrap();
        let mut excess_bulk = Box::pin(acquire_class(1, Class::Bulk));
        let waker = futures_util::task::noop_waker();
        let mut context = Context::from_waker(&waker);

        assert!(excess_bulk.as_mut().poll(&mut context).is_pending());
        let metadata = acquire_class(1, Class::Metadata).await.unwrap();
        assert!(excess_bulk.as_mut().poll(&mut context).is_pending());
        drop(metadata);
        assert!(excess_bulk.as_mut().poll(&mut context).is_pending());
        drop(bulk);
        drop(excess_bulk.await.unwrap());
        configure(2).unwrap();
    }

    #[tokio::test]
    async fn new_metadata_cannot_bypass_a_queued_stage_creation() {
        configure(3).unwrap();
        let occupied = acquire_class(2, Class::Metadata).await.unwrap();
        let last = acquire_class(1, Class::Metadata).await.unwrap();
        let mut creation = Box::pin(acquire_class(1, Class::Foreground));
        let mut metadata = Box::pin(acquire_class(1, Class::Metadata));
        let waker = futures_util::task::noop_waker();
        let mut context = Context::from_waker(&waker);

        assert!(creation.as_mut().poll(&mut context).is_pending());
        assert!(metadata.as_mut().poll(&mut context).is_pending());

        // One free slot goes to the creation's class turn, not the newer
        // metadata request of the class that was admitted last.
        drop(last);
        assert!(metadata.as_mut().poll(&mut context).is_pending());
        let creation = creation.await.unwrap();

        drop(occupied);
        let metadata = metadata.await.unwrap();
        assert_eq!(observation().active, 2);

        drop(metadata);
        drop(creation);
        configure(2).unwrap();
    }

    #[tokio::test]
    async fn metadata_keeps_its_place_ahead_of_new_foreground_work() {
        configure(3).unwrap();
        let occupied = acquire_class(2, Class::Foreground).await.unwrap();
        let last = acquire_class(1, Class::Foreground).await.unwrap();
        let mut metadata = Box::pin(acquire_class(1, Class::Metadata));
        let mut creation = Box::pin(acquire_class(1, Class::Foreground));
        let waker = futures_util::task::noop_waker();
        let mut context = Context::from_waker(&waker);

        assert!(metadata.as_mut().poll(&mut context).is_pending());
        assert!(creation.as_mut().poll(&mut context).is_pending());

        drop(last);
        assert!(creation.as_mut().poll(&mut context).is_pending());
        let metadata = metadata.await.unwrap();

        drop(occupied);
        let creation = creation.await.unwrap();
        assert_eq!(observation().active, 2);

        drop(creation);
        drop(metadata);
        configure(2).unwrap();
    }

    #[tokio::test]
    async fn metadata_progress_is_bounded_under_a_foreground_fanout() {
        configure(3).unwrap();
        let occupied = acquire_class(3, Class::Foreground).await.unwrap();
        let mut foreground = (0..64)
            .map(|_| Box::pin(acquire_class(1, Class::Foreground)))
            .collect::<Vec<_>>();
        let mut metadata = Box::pin(acquire_class(1, Class::Metadata));
        let waker = futures_util::task::noop_waker();
        let mut context = Context::from_waker(&waker);

        for request in &mut foreground {
            assert!(request.as_mut().poll(&mut context).is_pending());
        }
        assert!(metadata.as_mut().poll(&mut context).is_pending());
        drop(occupied);

        // A queue consumer must receive a turn without waiting for all 64
        // independently admitted foreground uploads to cross the provider.
        let metadata = match metadata.as_mut().poll(&mut context) {
            Poll::Ready(Ok(permit)) => permit,
            _ => panic!("foreground fanout delayed the metadata class"),
        };
        // The same release pass also granted uploads; they occupy slots only
        // once they collect them.
        assert_eq!(observation().active, 1);
        assert_eq!(observation().metadata_active, 1);

        drop(metadata);
        drop(foreground);
        assert_eq!(observation().active, 0);
        configure(2).unwrap();
    }

    #[tokio::test]
    async fn one_release_admits_every_waiter_that_fits_before_they_poll() {
        configure(4).unwrap();
        let occupied = acquire_class(4, Class::Foreground).await.unwrap();
        let mut waiting = (0..6)
            .map(|_| Box::pin(acquire_class(1, Class::Foreground)))
            .collect::<Vec<_>>();
        let waker = futures_util::task::noop_waker();
        let mut context = Context::from_waker(&waker);
        for request in &mut waiting {
            assert!(request.as_mut().poll(&mut context).is_pending());
        }

        // No waiter polls between the release and this observation. The four
        // oldest waiters hold grants for the freed slots, and the next two
        // hold standby grants; none of them occupies a slot before it polls.
        drop(occupied);
        let pool = POOL.with(|current| Rc::clone(&current.borrow()));
        assert_eq!(observation().active, 0);
        assert_eq!(pool.granted.get(), 6);

        let mut permits = Vec::new();
        for request in waiting.iter_mut().take(4) {
            match request.as_mut().poll(&mut context) {
                Poll::Ready(Ok(permit)) => permits.push(permit),
                _ => panic!("a granted waiter did not collect its reservation"),
            }
        }
        for request in waiting.iter_mut().skip(4) {
            assert!(request.as_mut().poll(&mut context).is_pending());
        }
        assert_eq!(observation().active, 4);

        drop(pool);
        drop(permits);
        drop(waiting);
        assert_eq!(observation().active, 0);
        configure(2).unwrap();
    }

    #[tokio::test]
    async fn canceled_grant_returns_its_slot_to_the_next_waiter() {
        configure(2).unwrap();
        let occupied = acquire_class(2, Class::Foreground).await.unwrap();
        let mut canceled = Box::pin(acquire_class(1, Class::Foreground));
        let mut next = Box::pin(acquire_class(1, Class::Foreground));
        let mut last = Box::pin(acquire_class(1, Class::Foreground));
        let waker = futures_util::task::noop_waker();
        let mut context = Context::from_waker(&waker);
        for request in [&mut canceled, &mut next, &mut last] {
            assert!(request.as_mut().poll(&mut context).is_pending());
        }
        drop(occupied);
        let pool = POOL.with(|current| Rc::clone(&current.borrow()));
        assert_eq!(pool.granted.get(), 3);

        // The canceled waiter never collected its grant. Its grant leaves
        // the budget instead of staying reserved for an absent waiter.
        drop(canceled);
        assert_eq!(pool.granted.get(), 2);
        drop(pool);
        let next = next.await.unwrap();
        let last = last.await.unwrap();

        drop(next);
        drop(last);
        assert_eq!(observation().active, 0);
        configure(2).unwrap();
    }

    #[tokio::test]
    async fn a_dropped_granted_waiter_is_counted_and_returns_its_reservation() {
        configure(2).unwrap();
        let occupied = acquire_class(2, Class::Foreground).await.unwrap();
        let mut abandoned = Box::pin(acquire_class(2, Class::Foreground));
        let waker = futures_util::task::noop_waker();
        let mut context = Context::from_waker(&waker);
        assert!(abandoned.as_mut().poll(&mut context).is_pending());

        // The release grants both slots to the waiter before it polls.
        drop(occupied);
        let pool = POOL.with(|current| Rc::clone(&current.borrow()));
        assert_eq!(observation().active, 0);
        assert_eq!(pool.stats.uncollected(), 2);

        // Dropping it uncollected must not leave its grant in the budget.
        drop(abandoned);
        assert_eq!(pool.granted.get(), 0);
        assert_eq!(pool.stats.uncollected(), 0);
        assert_eq!(pool.stats.abandoned_grants(), 1);

        drop(pool);
        configure(2).unwrap();
    }

    #[tokio::test]
    async fn a_two_slot_head_does_not_idle_a_slot_a_later_waiter_fits() {
        configure(3).unwrap();
        let first = acquire_class(1, Class::Foreground).await.unwrap();
        let second = acquire_class(1, Class::Foreground).await.unwrap();
        let mut copy = Box::pin(acquire_class_until(2, Class::Foreground, 100, &|| Ok(())));
        let mut single = Box::pin(acquire_class_until(1, Class::Foreground, 200, &|| Ok(())));
        let waker = futures_util::task::noop_waker();
        let mut context = Context::from_waker(&waker);
        assert!(copy.as_mut().poll(&mut context).is_pending());

        // One free slot cannot hold the copy that is first by cutoff, so the
        // single request behind it uses that slot instead of leaving it idle.
        let Poll::Ready(single) = single.as_mut().poll(&mut context) else {
            panic!("a fitting waiter waited behind a larger head request");
        };
        let single = single.unwrap();
        assert_eq!(observation().active, 3);

        drop(first);
        let pool = POOL.with(|current| Rc::clone(&current.borrow()));
        let (by_count, _) = pool.stats.blocked_passes();
        assert!(by_count >= 1);
        assert!(copy.as_mut().poll(&mut context).is_pending());
        drop(second);
        drop(copy.await.unwrap());

        drop(single);
        drop(pool);
        assert_eq!(observation().active, 0);
        configure(2).unwrap();
    }

    #[tokio::test]
    async fn a_late_granted_waiter_yields_free_room_after_its_collection_turn() {
        configure(2).unwrap();
        let first = acquire_class(1, Class::Foreground).await.unwrap();
        let second = acquire_class(1, Class::Foreground).await.unwrap();
        let mut late = Box::pin(acquire_class(1, Class::Foreground));
        let mut prompt = Box::pin(acquire_class(1, Class::Foreground));
        let waker = futures_util::task::noop_waker();
        let mut context = Context::from_waker(&waker);
        assert!(late.as_mut().poll(&mut context).is_pending());
        assert!(prompt.as_mut().poll(&mut context).is_pending());
        let pool = POOL.with(|current| Rc::clone(&current.borrow()));

        // The freed slot belongs to the earlier grant for one turn.
        drop(first);
        assert_eq!(pool.granted.get(), 2);
        assert!(prompt.as_mut().poll(&mut context).is_pending());

        // Its waiter's timer has not fired since. The slot must not stay idle
        // while another granted waiter polls.
        pool.clock.set(COLLECTION_TURN_MILLIS);
        let Poll::Ready(prompt) = prompt.as_mut().poll(&mut context) else {
            panic!("a late granted waiter kept a free slot idle");
        };
        let prompt = prompt.unwrap();
        assert_eq!(observation().active, 2);

        // The late waiter keeps its grant and collects the next free slot.
        assert!(late.as_mut().poll(&mut context).is_pending());
        drop(second);
        let late = late.await.unwrap();
        assert_eq!(observation().active, 2);

        drop(late);
        drop(prompt);
        drop(pool);
        assert_eq!(observation().active, 0);
        configure(2).unwrap();
    }

    #[tokio::test]
    async fn waiters_beyond_one_admission_pass_poll_less_often() {
        configure(2).unwrap();
        let occupied = acquire_class(2, Class::Foreground).await.unwrap();
        let mut waiting = (0..6)
            .map(|_| Box::pin(acquire_class(1, Class::Foreground)))
            .collect::<Vec<_>>();
        let mut metadata = Box::pin(acquire_class(1, Class::Metadata));
        let waker = futures_util::task::noop_waker();
        let mut context = Context::from_waker(&waker);
        for request in &mut waiting {
            assert!(request.as_mut().poll(&mut context).is_pending());
        }
        assert!(metadata.as_mut().poll(&mut context).is_pending());

        let pool = POOL.with(|current| Rc::clone(&current.borrow()));
        let ids = pool
            .waiters
            .borrow()
            .iter()
            .map(|waiter| (waiter.id, waiter.class))
            .collect::<Vec<_>>();
        let intervals = ids
            .iter()
            .map(|(id, class)| pool.poll_interval(*id, *class))
            .collect::<Vec<_>>();

        // From the fourth foreground waiter on, a full pool and its standby
        // are ahead; each further position adds one queued interval. The
        // metadata head keeps the short interval of its own class.
        assert_eq!(
            intervals,
            [
                ADMISSIBLE_POLL,
                ADMISSIBLE_POLL,
                ADMISSIBLE_POLL,
                QUEUED_POLL,
                QUEUED_POLL * 2,
                QUEUED_POLL * 3,
                ADMISSIBLE_POLL
            ]
        );

        drop(pool);
        drop(occupied);
        drop(metadata);
        drop(waiting);
        assert_eq!(observation().active, 0);
        configure(2).unwrap();
    }

    #[tokio::test]
    async fn queued_intervals_are_bounded_by_a_ceiling_and_the_request_cutoff() {
        configure(1).unwrap();
        let occupied = acquire_class(1, Class::Foreground).await.unwrap();
        let mut ahead = (0..40)
            .map(|_| Box::pin(acquire_class_until(1, Class::Foreground, 10, &|| Ok(()))))
            .collect::<Vec<_>>();
        let mut deep = Box::pin(acquire_class_until(1, Class::Foreground, 60, &|| Ok(())));
        let waker = futures_util::task::noop_waker();
        let mut context = Context::from_waker(&waker);
        for request in &mut ahead {
            assert!(request.as_mut().poll(&mut context).is_pending());
        }
        assert!(deep.as_mut().poll(&mut context).is_pending());

        let pool = POOL.with(|current| Rc::clone(&current.borrow()));
        let deep_id = pool.next_waiter.get();
        let interval = || pool.poll_interval(deep_id, Class::Foreground);

        // Forty waiters ahead would mean a two-second interval; the ceiling
        // keeps the waiter's own checks running.
        assert_eq!(interval(), MAX_QUEUED_POLL);

        // Near its cutoff the waiter wakes when the window closes. Once the
        // cutoff has passed, its check has seen it and the ceiling applies.
        pool.clock.set(59_900);
        assert_eq!(interval(), std::time::Duration::from_millis(100));
        pool.clock.set(60_000);
        assert_eq!(interval(), MAX_QUEUED_POLL);

        pool.clock.set(0);
        drop(pool);
        drop(deep);
        drop(ahead);
        drop(occupied);
        assert_eq!(observation().active, 0);
        configure(2).unwrap();
    }

    #[tokio::test]
    async fn copy_reserves_source_and_upload_together_and_wakes_after_stream_drop() {
        configure(2).unwrap();
        let reader = acquire(1).await.unwrap();
        let mut copy = Box::pin(acquire(2));
        let waker = futures_util::task::noop_waker();
        let mut context = Context::from_waker(&waker);

        assert!(copy.as_mut().poll(&mut context).is_pending());
        assert!(configure(3).is_err());
        drop(reader);
        let copy = copy.await.unwrap();

        let mut extra = Box::pin(acquire(1));
        assert!(extra.as_mut().poll(&mut context).is_pending());
        drop(copy);
        let reader = extra.await.unwrap();
        drop(reader);
        configure(1).unwrap();
        assert!(acquire(2).await.is_err());
    }

    #[tokio::test]
    async fn bulk_streams_leave_half_of_a_larger_pool_to_foreground_work() {
        configure(8).unwrap();
        let bulk = acquire_class(4, Class::Bulk).await.unwrap();
        let mut excess_bulk = Box::pin(acquire_class(1, Class::Bulk));
        let waker = futures_util::task::noop_waker();
        let mut context = Context::from_waker(&waker);

        // Four long verification reads already hold the bulk share. A fifth
        // waits even though the aggregate pool still has four free slots.
        assert!(excess_bulk.as_mut().poll(&mut context).is_pending());
        assert!(acquire_class(5, Class::Bulk).await.is_err());

        // Stage creation, Reserve and Promote copies keep every other slot.
        let foreground = acquire_class(4, Class::Foreground).await.unwrap();
        assert_eq!(observation().active, 8);
        assert_eq!(observation().bulk_active, 4);
        assert!(excess_bulk.as_mut().poll(&mut context).is_pending());

        drop(foreground);
        assert!(excess_bulk.as_mut().poll(&mut context).is_pending());
        drop(bulk);
        drop(excess_bulk.await.unwrap());
        assert_eq!(observation().active, 0);
        configure(2).unwrap();
    }

    #[test]
    fn bulk_share_matches_the_accepted_queue_rule() {
        let limits = [1, 2, 3, 4, 8, 12, 32].map(bulk_limit);

        assert_eq!(limits, [0, 1, 2, 2, 4, 6, 16]);
    }

    #[tokio::test]
    async fn delivery_peak_excludes_prior_work_and_includes_actual_overlap() {
        configure(3).unwrap();
        drop(acquire(3).await.unwrap());
        assert_eq!(observation().peak_active, 3);

        let first = observe_interval().unwrap();
        let one = acquire_class(1, Class::Metadata).await.unwrap();
        let second = observe_interval().unwrap();
        let two = acquire_class(1, Class::Metadata).await.unwrap();
        assert!(configure(4).is_err());
        drop(two);
        drop(one);

        assert_eq!(first.finish().peak_active, 2);
        assert_eq!(second.finish().peak_active, 2);
        assert_eq!(observe_interval().unwrap().finish().peak_active, 0);
        configure(2).unwrap();
    }
}
