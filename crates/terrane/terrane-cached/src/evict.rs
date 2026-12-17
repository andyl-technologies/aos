//! `O(1)` indexed S3-FIFO eviction engine matching `terrane_host_model::evict`.
//!
//! Replaces the pure conformance model's `Vec`-based queues (which copy and
//! shift elements in `O(N)` time on every access, removal, and scan step) with
//! an arena-backed doubly-linked list indexed by a `HashMap<K, usize>`.
//!
//! Every hot-path mutation (`insert_in_place`, `access_in_place`,
//! `forget_in_place`, and single-head S3-FIFO rotations/promotions/evictions)
//! runs in `O(1)` time without cloning either queue. Differential unit tests
//! verify exact behavioral equivalence against
//! [`terrane_host_model::evict::Queues`].

#[allow(clippy::disallowed_types)]
use std::collections::HashMap;
use std::hash::{BuildHasher, Hash, Hasher};

use terrane_host_model::evict::QueueItem;

/// Fixed-seed 64-bit FNV-1a hasher providing deterministic `O(1)` hash-table
/// lookups without OS-randomized `RandomState` seeds.
#[derive(Debug, Default, Clone, Copy)]
struct FnvBuildHasher;

struct FnvHasher(u64);

impl Hasher for FnvHasher {
    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.0 ^= u64::from(b);
            self.0 = self.0.wrapping_mul(0x0000_0100_0000_01B3);
        }
    }

    fn finish(&self) -> u64 {
        self.0
    }
}

impl BuildHasher for FnvBuildHasher {
    type Hasher = FnvHasher;

    fn build_hasher(&self) -> Self::Hasher {
        FnvHasher(0xCBF2_9CE4_8422_2325)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum QueueKind {
    Probation,
    Main,
}

#[derive(Debug, Clone)]
struct Node<K> {
    key: K,
    size: u64,
    accessed: bool,
    queue: QueueKind,
    prev: Option<usize>,
    next: Option<usize>,
}

#[derive(Debug, Default, Clone, Copy)]
struct List {
    head: Option<usize>,
    tail: Option<usize>,
    len: usize,
    bytes: u64,
}

/// Outcome of an in-place eviction plan on [`IndexedQueues`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvictionPlan<K> {
    /// Ordered eviction victims removed from the queues.
    pub victims: Vec<QueueItem<K>>,
    /// Number of queue entries examined across covered and S3-FIFO passes.
    pub examined: usize,
    /// Whether `victims` cover at least the requested `need` bytes.
    pub satisfied: bool,
}

/// Mutable `O(1)` indexed S3-FIFO eviction queues (`probation` and `main`).
///
/// The head of each list is the oldest entry and the next to be examined;
/// newly admitted and rotated entries join at the tail.
#[derive(Debug, Clone)]
pub struct IndexedQueues<K> {
    capacity: u64,
    nodes: Vec<Option<Node<K>>>,
    free: Vec<usize>,
    #[allow(clippy::disallowed_types)]
    index: HashMap<K, usize, FnvBuildHasher>,
    probation: List,
    main: List,
}

impl<K> IndexedQueues<K>
where
    K: Eq + Hash + Clone,
{
    /// Creates empty indexed S3-FIFO queues with byte `capacity`.
    #[must_use]
    pub fn empty(capacity: u64) -> Self {
        Self {
            capacity,
            nodes: Vec::new(),
            free: Vec::new(),
            #[allow(clippy::disallowed_types)]
            index: HashMap::with_hasher(FnvBuildHasher),
            probation: List::default(),
            main: List::default(),
        }
    }

    /// Configured cache byte capacity.
    #[must_use]
    pub const fn capacity(&self) -> u64 {
        self.capacity
    }

    /// Total number of resident entries tracked across both queues.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.probation.len + self.main.len
    }

    /// Returns `true` when both queues are empty.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Total bytes tracked across both `probation` and `main`.
    #[must_use]
    pub const fn bytes(&self) -> u64 {
        self.probation.bytes.saturating_add(self.main.bytes)
    }

    /// Total bytes tracked in `probation`.
    #[must_use]
    pub const fn probation_bytes(&self) -> u64 {
        self.probation.bytes
    }

    /// Total bytes tracked in `main`.
    #[must_use]
    pub const fn main_bytes(&self) -> u64 {
        self.main.bytes
    }

    /// Target byte budget for the probation queue (`capacity / 10`).
    #[must_use]
    pub const fn probation_target(&self) -> u64 {
        self.capacity / 10
    }

    /// Whether `key` is currently tracked in either queue.
    #[must_use]
    pub fn contains(&self, key: &K) -> bool {
        self.index.contains_key(key)
    }

    /// Appends a newly admitted entry to the tail of `probation` with
    /// `accessed = false` in `O(1)` time.
    ///
    /// If `key` already exists, its previous node is removed first so the
    /// index remains 1-to-1 with live arena nodes.
    pub fn insert_in_place(&mut self, key: K, size: u64) {
        if self.index.contains_key(&key) {
            self.forget_in_place(&key);
        }
        let id = self.alloc_node(Node {
            key: key.clone(),
            size,
            accessed: false,
            queue: QueueKind::Probation,
            prev: None,
            next: None,
        });
        self.index.insert(key, id);
        self.push_tail(QueueKind::Probation, id);
    }

    /// Marks `key` as accessed in `O(1)` time without moving it.
    pub fn access_in_place(&mut self, key: &K) {
        if let Some(&id) = self.index.get(key)
            && let Some(node) = self.nodes[id].as_mut()
        {
            node.accessed = true;
        }
    }

    /// Removes `key` from whichever queue contains it in `O(1)` time.
    pub fn forget_in_place(&mut self, key: &K) {
        if let Some(id) = self.index.remove(key) {
            let _ = self.remove_node(id);
        }
    }

    /// Returns snapshots of `(probation, main)` queue items in head-to-tail
    /// order (intended for diagnostics and differential testing).
    #[must_use]
    pub fn snapshot_queues(&self) -> (Vec<QueueItem<K>>, Vec<QueueItem<K>>) {
        (
            self.collect_list(self.probation),
            self.collect_list(self.main),
        )
    }

    /// Runs an in-place S3-FIFO eviction plan that prefers covered, unpinned
    /// entries before ordinary S3-FIFO victims, sharing one `limit`
    /// examination budget across all passes (`Terrane.Host.Evict.planPreferring`).
    ///
    /// All `accessed`-bit clears, promotions, and rotations are persisted in
    /// place on `self`. If `!plan.satisfied`, callers that decline to evict
    /// partial victims should re-insert `plan.victims` via
    /// [`Self::reinsert_victims`] so the queues stay synchronized with resident
    /// entries while retaining all `accessed`-bit progress.
    pub fn plan_preferring_in_place<P, C>(
        &mut self,
        pinned: P,
        covered: C,
        limit: usize,
        need: u64,
    ) -> EvictionPlan<K>
    where
        P: Fn(&K) -> bool,
        C: Fn(&K) -> bool,
    {
        let covered_budget = limit / 2;
        let (mut victims, prob_bytes, prob_examined) = self.take_covered_from(
            QueueKind::Probation,
            &pinned,
            &covered,
            covered_budget,
            need,
        );
        let need_after_prob = need.saturating_sub(prob_bytes);
        let rem_covered = covered_budget.saturating_sub(prob_examined);

        let (main_victims, main_bytes, main_examined) = self.take_covered_from(
            QueueKind::Main,
            &pinned,
            &covered,
            rem_covered,
            need_after_prob,
        );
        victims.extend(main_victims);
        let need_after_main = need_after_prob.saturating_sub(main_bytes);
        let covered_examined = prob_examined + main_examined;

        if need_after_main == 0 {
            return EvictionPlan {
                victims,
                examined: covered_examined,
                satisfied: true,
            };
        }

        let rem_budget = limit.saturating_sub(covered_examined);
        let rest = self.plan_in_place(pinned, rem_budget, need_after_main);
        victims.extend(rest.victims);
        EvictionPlan {
            victims,
            examined: covered_examined + rest.examined,
            satisfied: rest.satisfied,
        }
    }

    /// Runs an in-place S3-FIFO eviction plan without the covered-entry pass
    /// (`Terrane.Host.Evict.plan`).
    pub fn plan_in_place<P>(&mut self, pinned: P, limit: usize, mut need: u64) -> EvictionPlan<K>
    where
        P: Fn(&K) -> bool,
    {
        let mut victims = Vec::new();
        let mut examined = 0usize;
        // Lazily populated unpinned counts so `pick_probation` stays O(1) even
        // when the preferred queue head is pinned.
        let mut prob_unpinned: Option<usize> = None;
        let mut main_unpinned: Option<usize> = None;

        while examined < limit && need > 0 {
            if self.is_empty() {
                return EvictionPlan {
                    victims,
                    examined,
                    satisfied: false,
                };
            }

            let pick_prob =
                self.pick_probation_cached(&pinned, &mut prob_unpinned, &mut main_unpinned);
            let evicted = if pick_prob {
                self.scan_probation_in_place(&pinned, &mut prob_unpinned, &mut main_unpinned)
                    .or_else(|| self.scan_main_in_place(&pinned, &mut main_unpinned))
            } else {
                self.scan_main_in_place(&pinned, &mut main_unpinned)
                    .or_else(|| {
                        self.scan_probation_in_place(
                            &pinned,
                            &mut prob_unpinned,
                            &mut main_unpinned,
                        )
                    })
            };

            let Some(maybe_victim) = evicted else {
                return EvictionPlan {
                    victims,
                    examined,
                    satisfied: false,
                };
            };
            examined += 1;
            if let Some(victim) = maybe_victim {
                need = need.saturating_sub(victim.size);
                victims.push(victim);
            }
        }

        EvictionPlan {
            victims,
            examined,
            satisfied: need == 0,
        }
    }

    /// Re-inserts un-evicted victims back into the tail of `probation` with
    /// `accessed = false` (used when an unsatisfied partial plan is aborted so
    /// queue membership remains consistent while keeping all `accessed`-bit
    /// clears and rotations made during the scan).
    pub fn reinsert_victims(&mut self, victims: Vec<QueueItem<K>>) {
        for victim in victims {
            self.insert_in_place(victim.key, victim.size);
        }
    }

    fn prefers_probation(&self) -> bool {
        self.probation_target() < self.probation.bytes || self.main.len == 0
    }

    fn list_has_unpinned<P>(&self, list: List, cached: &mut Option<usize>, pinned: &P) -> bool
    where
        P: Fn(&K) -> bool,
    {
        if let Some(count) = *cached {
            return count > 0;
        }
        let Some(head_id) = list.head else {
            *cached = Some(0);
            return false;
        };
        if let Some(head) = self.nodes[head_id].as_ref()
            && !pinned(&head.key)
        {
            return true;
        }
        // Head is pinned: compute the exact unpinned count once for this plan pass.
        let mut count = 0usize;
        let mut cur = list.head;
        while let Some(id) = cur {
            if let Some(node) = self.nodes[id].as_ref() {
                if !pinned(&node.key) {
                    count += 1;
                }
                cur = node.next;
            } else {
                break;
            }
        }
        *cached = Some(count);
        count > 0
    }

    fn pick_probation_cached<P>(
        &self,
        pinned: &P,
        prob_unpinned: &mut Option<usize>,
        main_unpinned: &mut Option<usize>,
    ) -> bool
    where
        P: Fn(&K) -> bool,
    {
        if self.prefers_probation() {
            self.list_has_unpinned(self.probation, prob_unpinned, pinned) || self.main.len == 0
        } else {
            !self.list_has_unpinned(self.main, main_unpinned, pinned) && self.probation.len > 0
        }
    }

    fn take_covered_from<P, C>(
        &mut self,
        kind: QueueKind,
        pinned: &P,
        covered: &C,
        window: usize,
        mut need: u64,
    ) -> (Vec<QueueItem<K>>, u64, usize)
    where
        P: Fn(&K) -> bool,
        C: Fn(&K) -> bool,
    {
        let mut victims = Vec::new();
        let mut reclaimed = 0u64;
        let mut examined = 0usize;

        let mut cur = self.list(kind).head;
        while let Some(id) = cur {
            if examined >= window || need == 0 {
                break;
            }
            let (next_id, take) = match self.nodes[id].as_ref() {
                Some(node) => (node.next, covered(&node.key) && !pinned(&node.key)),
                None => break,
            };
            examined += 1;
            if take && let Some(removed) = self.remove_node(id) {
                self.index.remove(&removed.key);
                need = need.saturating_sub(removed.size);
                reclaimed = reclaimed.saturating_add(removed.size);
                victims.push(QueueItem {
                    key: removed.key,
                    size: removed.size,
                    accessed: removed.accessed,
                });
            }
            cur = next_id;
        }

        (victims, reclaimed, examined)
    }

    /// Examines the head of `probation`. Returns `None` if probation is empty,
    /// `Some(None)` if kept/promoted, or `Some(Some(victim))` if evicted.
    fn scan_probation_in_place<P>(
        &mut self,
        pinned: &P,
        prob_unpinned: &mut Option<usize>,
        main_unpinned: &mut Option<usize>,
    ) -> Option<Option<QueueItem<K>>>
    where
        P: Fn(&K) -> bool,
    {
        let head_id = self.probation.head?;
        let is_pinned = self.nodes[head_id]
            .as_ref()
            .is_some_and(|node| pinned(&node.key));
        let was_accessed = self.nodes[head_id]
            .as_ref()
            .is_some_and(|node| node.accessed);

        if is_pinned {
            self.unlink_only(QueueKind::Probation, head_id);
            self.push_tail(QueueKind::Probation, head_id);
            Some(None)
        } else if was_accessed {
            self.unlink_only(QueueKind::Probation, head_id);
            if let Some(node) = self.nodes[head_id].as_mut() {
                node.accessed = false;
                node.queue = QueueKind::Main;
            }
            self.push_tail(QueueKind::Main, head_id);
            if let Some(c) = prob_unpinned.as_mut() {
                *c = c.saturating_sub(1);
            }
            if let Some(c) = main_unpinned.as_mut() {
                *c = c.saturating_add(1);
            }
            Some(None)
        } else {
            let removed = self.remove_node(head_id)?;
            self.index.remove(&removed.key);
            if let Some(c) = prob_unpinned.as_mut() {
                *c = c.saturating_sub(1);
            }
            Some(Some(QueueItem {
                key: removed.key,
                size: removed.size,
                accessed: removed.accessed,
            }))
        }
    }

    /// Examines the head of `main`. Returns `None` if main is empty,
    /// `Some(None)` if rotated, or `Some(Some(victim))` if evicted.
    fn scan_main_in_place<P>(
        &mut self,
        pinned: &P,
        main_unpinned: &mut Option<usize>,
    ) -> Option<Option<QueueItem<K>>>
    where
        P: Fn(&K) -> bool,
    {
        let head_id = self.main.head?;
        let is_pinned = self.nodes[head_id]
            .as_ref()
            .is_some_and(|node| pinned(&node.key));
        let was_accessed = self.nodes[head_id]
            .as_ref()
            .is_some_and(|node| node.accessed);

        if is_pinned {
            self.unlink_only(QueueKind::Main, head_id);
            self.push_tail(QueueKind::Main, head_id);
            Some(None)
        } else if was_accessed {
            self.unlink_only(QueueKind::Main, head_id);
            if let Some(node) = self.nodes[head_id].as_mut() {
                node.accessed = false;
            }
            self.push_tail(QueueKind::Main, head_id);
            Some(None)
        } else {
            let removed = self.remove_node(head_id)?;
            self.index.remove(&removed.key);
            if let Some(c) = main_unpinned.as_mut() {
                *c = c.saturating_sub(1);
            }
            Some(Some(QueueItem {
                key: removed.key,
                size: removed.size,
                accessed: removed.accessed,
            }))
        }
    }

    const fn list(&self, kind: QueueKind) -> List {
        match kind {
            QueueKind::Probation => self.probation,
            QueueKind::Main => self.main,
        }
    }

    fn list_mut(&mut self, kind: QueueKind) -> &mut List {
        match kind {
            QueueKind::Probation => &mut self.probation,
            QueueKind::Main => &mut self.main,
        }
    }

    fn alloc_node(&mut self, node: Node<K>) -> usize {
        if let Some(id) = self.free.pop() {
            self.nodes[id] = Some(node);
            id
        } else {
            let id = self.nodes.len();
            self.nodes.push(Some(node));
            id
        }
    }

    fn push_tail(&mut self, kind: QueueKind, id: usize) {
        let size = self.nodes[id].as_ref().map_or(0, |n| n.size);
        let old_tail = self.list(kind).tail;
        if let Some(node) = self.nodes[id].as_mut() {
            node.queue = kind;
            node.prev = old_tail;
            node.next = None;
        }
        if let Some(tail_id) = old_tail {
            if let Some(tail_node) = self.nodes[tail_id].as_mut() {
                tail_node.next = Some(id);
            }
        } else {
            self.list_mut(kind).head = Some(id);
        }
        let list = self.list_mut(kind);
        list.tail = Some(id);
        list.len += 1;
        list.bytes = list.bytes.saturating_add(size);
    }

    fn unlink_only(&mut self, kind: QueueKind, id: usize) {
        let (prev, next, size) = match self.nodes[id].as_ref() {
            Some(node) => (node.prev, node.next, node.size),
            None => return,
        };
        if let Some(prev_id) = prev {
            if let Some(prev_node) = self.nodes[prev_id].as_mut() {
                prev_node.next = next;
            }
        } else {
            self.list_mut(kind).head = next;
        }
        if let Some(next_id) = next {
            if let Some(next_node) = self.nodes[next_id].as_mut() {
                next_node.prev = prev;
            }
        } else {
            self.list_mut(kind).tail = prev;
        }
        if let Some(node) = self.nodes[id].as_mut() {
            node.prev = None;
            node.next = None;
        }
        let list = self.list_mut(kind);
        list.len = list.len.saturating_sub(1);
        list.bytes = list.bytes.saturating_sub(size);
    }

    fn remove_node(&mut self, id: usize) -> Option<Node<K>> {
        let kind = self.nodes[id].as_ref()?.queue;
        self.unlink_only(kind, id);
        let removed = self.nodes[id].take();
        self.free.push(id);
        removed
    }

    fn collect_list(&self, list: List) -> Vec<QueueItem<K>> {
        let mut out = Vec::with_capacity(list.len);
        let mut cur = list.head;
        while let Some(id) = cur {
            let Some(node) = self.nodes[id].as_ref() else {
                break;
            };
            out.push(QueueItem {
                key: node.key.clone(),
                size: node.size,
                accessed: node.accessed,
            });
            cur = node.next;
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use terrane_host_model::evict::{Queues, plan_preferring};

    use super::*;

    struct XorShift64(u64);

    impl XorShift64 {
        fn next(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.0 = x;
            x
        }
    }

    #[test]
    fn indexed_queues_matches_model_oracle_across_randomized_traces() {
        for seed in 1u64..=24 {
            let mut rng = XorShift64(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
            let capacity = 4096 * ((rng.next() % 32) + 8);
            let mut model = Queues::<u64>::empty(capacity);
            let mut indexed = IndexedQueues::<u64>::empty(capacity);
            let mut resident: BTreeSet<u64> = BTreeSet::new();
            let mut next_key = 1u64;

            for _step in 0..250 {
                let op = rng.next() % 10;
                match op {
                    0..=3 => {
                        let key = next_key;
                        next_key += 1;
                        let size = 4096 * ((rng.next() % 4) + 1);
                        model.insert_in_place(key, size);
                        indexed.insert_in_place(key, size);
                        resident.insert(key);
                    }
                    4..=5 => {
                        if !resident.is_empty() {
                            let idx = (rng.next() as usize) % resident.len();
                            if let Some(&key) = resident.iter().nth(idx) {
                                model.access_in_place(&key);
                                indexed.access_in_place(&key);
                            }
                        }
                    }
                    6 => {
                        if !resident.is_empty() {
                            let idx = (rng.next() as usize) % resident.len();
                            if let Some(&key) = resident.iter().nth(idx) {
                                model.forget_in_place(&key);
                                indexed.forget_in_place(&key);
                                resident.remove(&key);
                            }
                        }
                    }
                    _ => {
                        let mut pinned = BTreeSet::new();
                        let mut covered = BTreeSet::new();
                        for &key in &resident {
                            if rng.next().is_multiple_of(4) {
                                pinned.insert(key);
                            }
                            if rng.next().is_multiple_of(5) {
                                covered.insert(key);
                            }
                        }
                        let limit = ((rng.next() % 40) + 1) as usize;
                        let need = 4096 * ((rng.next() % 8) + 1);

                        let model_plan = plan_preferring(
                            |k| pinned.contains(k),
                            |k| covered.contains(k),
                            limit,
                            model.clone(),
                            need,
                        );
                        let indexed_plan = indexed.plan_preferring_in_place(
                            |k| pinned.contains(k),
                            |k| covered.contains(k),
                            limit,
                            need,
                        );

                        assert_eq!(
                            indexed_plan.victims, model_plan.victims,
                            "seed={seed}: victims diverged"
                        );
                        assert_eq!(
                            indexed_plan.examined, model_plan.examined,
                            "seed={seed}: examined count diverged"
                        );
                        assert_eq!(
                            indexed_plan.satisfied, model_plan.satisfied,
                            "seed={seed}: satisfied flag diverged"
                        );
                        model = model_plan.queues;
                        for v in &indexed_plan.victims {
                            resident.remove(&v.key);
                        }
                    }
                }

                let (prob, main) = indexed.snapshot_queues();
                assert_eq!(prob, model.probation, "seed={seed}: probation diverged");
                assert_eq!(main, model.main, "seed={seed}: main diverged");
                assert_eq!(
                    indexed.bytes(),
                    model.bytes(),
                    "seed={seed}: bytes diverged"
                );
                assert_eq!(
                    indexed.len(),
                    model.probation.len() + model.main.len(),
                    "seed={seed}: len diverged"
                );
            }
        }
    }

    #[test]
    fn partial_progress_persists_accessed_clears_across_tiny_scan_budgets() {
        let mut q = IndexedQueues::<u64>::empty(4096 * 10);
        for key in 1..=10 {
            q.insert_in_place(key, 4096);
            q.access_in_place(&key);
        }

        // First call with tiny budget (limit = 4) cannot evict because every
        // entry has `accessed = true`, so it promotes entries and clears their
        // `accessed` bits in place.
        let plan1 = q.plan_preferring_in_place(|_| false, |_| false, 4, 4096);
        assert!(!plan1.satisfied);
        assert!(plan1.victims.is_empty());

        // Subsequent calls converge instead of livelocking because `accessed`
        // bits cleared in prior calls were persisted.
        let mut converged = false;
        for _ in 0..10 {
            let plan = q.plan_preferring_in_place(|_| false, |_| false, 4, 4096);
            if plan.satisfied {
                converged = true;
                break;
            }
            q.reinsert_victims(plan.victims);
        }
        assert!(converged, "eviction must converge across bounded scans");
    }
}
