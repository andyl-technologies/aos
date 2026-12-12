//! S3-FIFO eviction policy with pinned-queue fallback and covered-entry preference
//! (`Terrane.Host.Evict`).
//!
//! Every resident entry lives in either the `probation` queue (new entries,
//! target 10% of capacity) or the `main` queue (promoted on second access).
//! When every entry in the preferred queue is pinned, [`scan`] falls back to
//! the other queue so a fully-pinned queue can never starve eviction.

use crate::cache::{CacheOp, CacheState, apply_cache};

/// One resident entry as tracked by the S3-FIFO eviction policy
/// (`Terrane.Host.Evict.Item`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueueItem<K> {
    /// The entry's content key.
    pub key: K,
    /// Quota charge in bytes.
    pub size: u64,
    /// Whether this entry was accessed since its bit was last cleared.
    pub accessed: bool,
}

/// The two S3-FIFO eviction queues (`Terrane.Host.Evict.Queues`).
///
/// The head of each vector (index 0) is the oldest entry and the next to be
/// examined; entries join at the tail.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Queues<K> {
    /// Configured cache byte capacity.
    pub capacity: u64,
    /// Entries not yet read a second time.
    pub probation: Vec<QueueItem<K>>,
    /// Promoted entries.
    pub main: Vec<QueueItem<K>>,
}

/// Sums the byte charges of a slice of queue items.
#[must_use]
pub fn items_bytes<K>(items: &[QueueItem<K>]) -> u64 {
    items
        .iter()
        .fold(0u64, |acc, item| acc.saturating_add(item.size))
}

/// Returns whether `items` contains at least one entry that is not pinned.
#[must_use]
pub fn has_unpinned<K, P>(pinned: &P, items: &[QueueItem<K>]) -> bool
where
    P: Fn(&K) -> bool,
{
    items.iter().any(|i| !pinned(&i.key))
}

impl<K> Queues<K> {
    /// Creates empty S3-FIFO queues for `capacity` bytes.
    #[must_use]
    pub const fn empty(capacity: u64) -> Self {
        Self {
            capacity,
            probation: Vec::new(),
            main: Vec::new(),
        }
    }

    /// Total bytes across both probation and main queues.
    #[must_use]
    pub fn bytes(&self) -> u64 {
        items_bytes(&self.probation) + items_bytes(&self.main)
    }

    /// Target byte budget for the probation queue (`capacity / 10`).
    #[must_use]
    pub const fn probation_target(&self) -> u64 {
        self.capacity / 10
    }

    /// Whether the probation queue is preferred when both queues have unpinned
    /// entries: probation exceeds its target, or main is empty.
    #[must_use]
    pub fn from_probation(&self) -> bool {
        self.probation_target() < items_bytes(&self.probation) || self.main.is_empty()
    }

    /// Whether [`scan`] examines probation rather than main, falling back to
    /// the other queue whenever every entry in the preferred queue is pinned.
    #[must_use]
    pub fn pick_probation<P>(&self, pinned: &P) -> bool
    where
        P: Fn(&K) -> bool,
    {
        if self.from_probation() {
            has_unpinned(pinned, &self.probation) || self.main.is_empty()
        } else {
            !has_unpinned(pinned, &self.main) && !self.probation.is_empty()
        }
    }

    /// Appends a newly admitted entry to the tail of probation with `accessed = false`
    /// in place without cloning either queue.
    pub fn insert_in_place(&mut self, key: K, size: u64) {
        self.probation.push(QueueItem {
            key,
            size,
            accessed: false,
        });
    }

    /// Appends a newly admitted entry to the tail of probation with `accessed = false`.
    #[must_use]
    pub fn insert(mut self, key: K, size: u64) -> Self {
        self.insert_in_place(key, size);
        self
    }
}

impl<K: Eq> Queues<K> {
    /// Marks `key` as accessed in place without cloning or moving either queue.
    pub fn access_in_place(&mut self, key: &K) {
        for item in &mut self.probation {
            if &item.key == key {
                item.accessed = true;
            }
        }
        for item in &mut self.main {
            if &item.key == key {
                item.accessed = true;
            }
        }
    }

    /// Marks `key` as accessed in place without moving it.
    #[must_use]
    pub fn access(mut self, key: &K) -> Self {
        self.access_in_place(key);
        self
    }

    /// Removes `key` from both queues in place without cloning either queue.
    pub fn forget_in_place(&mut self, key: &K) {
        self.probation.retain(|i| &i.key != key);
        self.main.retain(|i| &i.key != key);
    }

    /// Removes `key` from both queues (when deleted or quarantined).
    #[must_use]
    pub fn forget(mut self, key: &K) -> Self {
        self.forget_in_place(key);
        self
    }
}

/// Outcome of examining a single queue head (`Terrane.Host.Evict.Outcome`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome<K> {
    /// Entry was selected as an eviction victim and removed from its queue.
    Evicted(QueueItem<K>),
    /// Entry was promoted from the probation head to the tail of main.
    Promoted(QueueItem<K>),
    /// Entry was rotated back to the tail of its own queue.
    Kept(QueueItem<K>),
}

impl<K> Outcome<K> {
    /// Returns the evicted victim if this outcome evicted one.
    #[must_use]
    pub fn victim(&self) -> Option<&QueueItem<K>> {
        match self {
            Self::Evicted(item) => Some(item),
            Self::Promoted(_) | Self::Kept(_) => None,
        }
    }
}

/// Examines the head of the probation queue (`Terrane.Host.Evict.scanProbation`).
#[must_use]
pub fn scan_probation<K: Clone, P>(pinned: &P, q: &Queues<K>) -> Option<(Outcome<K>, Queues<K>)>
where
    P: Fn(&K) -> bool,
{
    let (head, rest) = q.probation.split_first()?;
    let mut next = Queues {
        capacity: q.capacity,
        probation: rest.to_vec(),
        main: q.main.clone(),
    };
    if pinned(&head.key) {
        next.probation.push(head.clone());
        Some((Outcome::Kept(head.clone()), next))
    } else if head.accessed {
        let mut promoted = head.clone();
        promoted.accessed = false;
        next.main.push(promoted);
        Some((Outcome::Promoted(head.clone()), next))
    } else {
        Some((Outcome::Evicted(head.clone()), next))
    }
}

/// Examines the head of the main queue (`Terrane.Host.Evict.scanMain`).
#[must_use]
pub fn scan_main<K: Clone, P>(pinned: &P, q: &Queues<K>) -> Option<(Outcome<K>, Queues<K>)>
where
    P: Fn(&K) -> bool,
{
    let (head, rest) = q.main.split_first()?;
    let mut next = Queues {
        capacity: q.capacity,
        probation: q.probation.clone(),
        main: rest.to_vec(),
    };
    if pinned(&head.key) {
        next.main.push(head.clone());
        Some((Outcome::Kept(head.clone()), next))
    } else if head.accessed {
        let mut second_chance = head.clone();
        second_chance.accessed = false;
        next.main.push(second_chance);
        Some((Outcome::Kept(head.clone()), next))
    } else {
        Some((Outcome::Evicted(head.clone()), next))
    }
}

/// Examines one queue head according to [`Queues::pick_probation`], falling
/// back to the other queue when the preferred queue is empty or 100% pinned
/// (`Terrane.Host.Evict.scan`).
#[must_use]
pub fn scan<K: Clone, P>(pinned: &P, q: &Queues<K>) -> Option<(Outcome<K>, Queues<K>)>
where
    P: Fn(&K) -> bool,
{
    if q.pick_probation(pinned) {
        scan_probation(pinned, q).or_else(|| scan_main(pinned, q))
    } else {
        scan_main(pinned, q).or_else(|| scan_probation(pinned, q))
    }
}

/// Result of an eviction plan (`Terrane.Host.Evict.Plan`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan<K> {
    /// Ordered eviction victims.
    pub victims: Vec<QueueItem<K>>,
    /// Updated queues with victims removed and surviving entries rotated/promoted.
    pub queues: Queues<K>,
    /// Number of queue heads examined across all passes.
    pub examined: usize,
    /// Whether `items_bytes(&victims) >= need`.
    pub satisfied: bool,
}

/// Chooses eviction victims holding at least `need` bytes while examining at
/// most `limit` queue heads (`Terrane.Host.Evict.plan`).
#[must_use]
pub fn plan<K: Clone, P>(pinned: P, limit: usize, mut queues: Queues<K>, mut need: u64) -> Plan<K>
where
    P: Fn(&K) -> bool,
{
    let mut victims = Vec::new();
    let mut examined = 0usize;

    while examined < limit && need > 0 {
        let Some((outcome, next_queues)) = scan(&pinned, &queues) else {
            return Plan {
                victims,
                queues,
                examined,
                satisfied: false,
            };
        };
        queues = next_queues;
        examined += 1;
        if let Outcome::Evicted(victim) = outcome {
            need = need.saturating_sub(victim.size);
            victims.push(victim);
        }
    }

    Plan {
        victims,
        queues,
        examined,
        satisfied: need == 0,
    }
}

/// Scans up to `window` leading items in a queue, taking covered, unpinned
/// entries first until `need` bytes are collected (`Terrane.Host.Evict.coveredFirst`).
#[must_use]
pub fn covered_first<K: Clone, P, C>(
    pinned: &P,
    covered: &C,
    window: usize,
    items: &[QueueItem<K>],
    mut need: u64,
) -> (Vec<QueueItem<K>>, Vec<QueueItem<K>>, usize)
where
    P: Fn(&K) -> bool,
    C: Fn(&K) -> bool,
{
    let mut victims = Vec::new();
    let mut remaining = Vec::with_capacity(items.len());
    let mut examined = 0usize;

    let mut idx = 0usize;
    while idx < items.len() && examined < window && need > 0 {
        let item = &items[idx];
        examined += 1;
        if covered(&item.key) && !pinned(&item.key) {
            need = need.saturating_sub(item.size);
            victims.push(item.clone());
        } else {
            remaining.push(item.clone());
        }
        idx += 1;
    }

    remaining.extend_from_slice(&items[idx..]);
    (victims, remaining, examined)
}

/// Eviction plan that takes covered, unpinned entries before ordinary S3-FIFO
/// victims, sharing one `limit` examination budget across all passes
/// (`Terrane.Host.Evict.planPreferring`).
#[must_use]
pub fn plan_preferring<K: Clone, P, C>(
    pinned: P,
    covered: C,
    limit: usize,
    queues: Queues<K>,
    need: u64,
) -> Plan<K>
where
    P: Fn(&K) -> bool,
    C: Fn(&K) -> bool,
{
    let covered_budget = limit / 2;
    let (prob_victims, prob_rest, prob_examined) =
        covered_first(&pinned, &covered, covered_budget, &queues.probation, need);
    let need_after_prob = need.saturating_sub(items_bytes(&prob_victims));
    let rem_covered = covered_budget.saturating_sub(prob_examined);

    let (main_victims, main_rest, main_examined) = covered_first(
        &pinned,
        &covered,
        rem_covered,
        &queues.main,
        need_after_prob,
    );
    let need_after_main = need_after_prob.saturating_sub(items_bytes(&main_victims));
    let rem_total = limit
        .saturating_sub(prob_examined)
        .saturating_sub(main_examined);

    let ordinary = plan(
        pinned,
        rem_total,
        Queues {
            capacity: queues.capacity,
            probation: prob_rest,
            main: main_rest,
        },
        need_after_main,
    );

    let mut victims =
        Vec::with_capacity(prob_victims.len() + main_victims.len() + ordinary.victims.len());
    victims.extend(prob_victims);
    victims.extend(main_victims);
    victims.extend(ordinary.victims);

    Plan {
        victims,
        queues: ordinary.queues,
        examined: prob_examined + main_examined + ordinary.examined,
        satisfied: ordinary.satisfied,
    }
}

/// Deletes one key via retire + unlink; skips refused steps (`Terrane.Host.Evict.evictOne`).
#[must_use]
pub fn evict_one<K, F>(measure: &F, state: CacheState<K>, key: &K) -> CacheState<K>
where
    K: Clone + Eq,
    F: Fn(&[u8]) -> K,
{
    let Some(retired) = apply_cache(measure, &state, &CacheOp::Retire { key: key.clone() }) else {
        return state;
    };
    apply_cache(measure, &retired, &CacheOp::Unlink { key: key.clone() }).unwrap_or(retired)
}

/// Deletes a plan's victims in order (`Terrane.Host.Evict.evict`).
#[must_use]
pub fn evict<K, F>(measure: &F, mut state: CacheState<K>, victims: &[QueueItem<K>]) -> CacheState<K>
where
    K: Clone + Eq,
    F: Fn(&[u8]) -> K,
{
    for victim in victims {
        state = evict_one(measure, state, &victim.key);
    }
    state
}

/// Reserves `amount` bytes under `id`, evicting unpinned resident entries via
/// S3-FIFO within `scan_limit` if necessary (`Terrane.Host.Evict.reserveEvicting`).
///
/// Returns `None` with nothing changed if the bounded eviction plan cannot free
/// enough space or the reservation id is already in use.
#[must_use]
pub fn reserve_evicting<K, F>(
    measure: &F,
    scan_limit: usize,
    state: &CacheState<K>,
    queues: &Queues<K>,
    id: u64,
    amount: u64,
) -> Option<(CacheState<K>, Queues<K>)>
where
    K: Clone + Eq,
    F: Fn(&[u8]) -> K,
{
    let need = state
        .ledger
        .total()
        .saturating_add(amount)
        .saturating_sub(state.limit);
    let p = plan(|k| state.pinned(k), scan_limit, queues.clone(), need);
    if !p.satisfied {
        return None;
    }
    let evicted = evict(measure, state.clone(), &p.victims);
    let reserved = apply_cache(measure, &evicted, &CacheOp::Reserve { id, amount })?;
    Some((reserved, p.queues))
}
