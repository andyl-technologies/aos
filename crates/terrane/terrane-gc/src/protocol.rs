//! Pure garbage-collection protocol state, timing constants, events, and
//! transitions (`Terrane.Collect.Protocol`).
//!
//! Mirrors `formal/terrane/Terrane/Collect/Protocol.lean` exactly:
//! - [`Timing`]: `window = 21600`, `grace = 86400`, `delay = 28800`,
//!   `skew = 300`, `list_lag = 3600`, [`Timing::is_valid`], and
//!   [`Timing::mark_budget`] (`= 3300s` = 55 minutes).
//! - [`RefState::replace`]: retains abandoned head commits for `delay`,
//!   deduplicated by commit ID (keeping only the latest timestamp).
//! - [`apply`]: deterministic state transition function for every [`Event`].

use std::collections::{BTreeMap, BTreeSet};

/// Protocol timing constants in seconds of the store's clock
/// (`Terrane.Collect.Timing`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timing {
    /// `C`: commit window (maximum age of a writer session's ref swap).
    pub window: u64,
    /// `G`: grace window (minimum age of a pack before it may be tombstoned).
    pub grace: u64,
    /// `D`: delay between a pack's tombstone and the mark that may license its
    /// deletion; also how long refs retain abandoned commits as GC roots.
    pub delay: u64,
    /// Maximum clock skew by which a writer's clock may lag the store's clock.
    pub skew: u64,
    /// Maximum time a newly created key can be absent from `LIST`.
    pub list_lag: u64,
}

impl Timing {
    /// Deployed production constants (`Terrane.Collect.Timing.standard`):
    /// 6 h window, 24 h grace, 8 h delay, 300 s skew, 1 h listLag.
    #[must_use]
    pub const fn standard() -> Self {
        Self {
            window: 6 * 3_600,
            grace: 24 * 3_600,
            delay: 8 * 3_600,
            skew: 300,
            list_lag: 3_600,
        }
    }

    /// Returns whether the safety and liveness inequalities hold
    /// (`Terrane.Collect.Timing.Valid`):
    ///
    /// 1. `window + skew + list_lag < delay`
    /// 2. `window + skew <= grace`
    #[must_use]
    pub const fn is_valid(&self) -> bool {
        let Some(ws) = self.window.checked_add(self.skew) else {
            return false;
        };
        let Some(wsl) = ws.checked_add(self.list_lag) else {
            return false;
        };
        wsl < self.delay && ws <= self.grace
    }

    /// Returns the strict Phase 1 (Ref Snapshot) duration budget for Mark:
    /// `delay - (window + skew + list_lag)` (`Terrane.Collect.Timing.markBudget`).
    ///
    /// Under [`Timing::standard`], this equals `3_300` seconds (55 minutes).
    #[must_use]
    pub const fn mark_budget(&self) -> u64 {
        let used = self
            .window
            .saturating_add(self.skew)
            .saturating_add(self.list_lag);
        self.delay.saturating_sub(used)
    }
}

impl Default for Timing {
    fn default() -> Self {
        Self::standard()
    }
}

/// One pack as modeled by the collector protocol (`Terrane.Store.Pack`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackRecord<I, A> {
    /// Pack identifier.
    pub id: I,
    /// Objects stored inside the pack.
    pub members: Vec<A>,
    /// Pack birth time (`max(pack.mtime, idx.mtime)`).
    pub born: u64,
    /// Store clock timestamp of the pack's tombstone, if tombstoned.
    pub tombstone: Option<u64>,
}

/// One ref as seen by the collector protocol (`Terrane.Collect.Ref`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefState<R, A> {
    /// Ref name.
    pub name: R,
    /// Store time at which the ref key was originally created (preserved across swaps/deletes).
    pub created: u64,
    /// Current commit head, or `None` for a deleted ref.
    pub head: Option<A>,
    /// Abandoned commits retained as GC roots, each paired with its retirement timestamp.
    pub retired: Vec<(A, u64)>,
}

impl<R: Clone, A: Eq + Clone> RefState<R, A> {
    /// Returns the commits this ref anchors as GC roots at `time`
    /// (`Terrane.Collect.Ref.values`): its current `head` plus every `retired`
    /// entry where `time < at + tm.delay`.
    #[must_use]
    pub fn values(&self, tm: &Timing, time: u64) -> Vec<A> {
        let mut out = Vec::with_capacity(1 + self.retired.len());
        if let Some(head) = &self.head {
            out.push(head.clone());
        }
        for (commit, at) in &self.retired {
            if time < at.saturating_add(tm.delay) {
                out.push(commit.clone());
            }
        }
        out
    }

    /// Returns the ref after updating its head to `head` at `now`
    /// (`Terrane.Collect.Ref.replace`).
    ///
    /// Drops expired retired entries (`now >= at + tm.delay`). Unless `descends`
    /// is `true`, prepends `(old_head, now)` and deduplicates by commit ID so
    /// each commit appears at most once with its latest timestamp.
    #[must_use]
    pub fn replace(&self, tm: &Timing, now: u64, head: Option<A>, descends: bool) -> Self {
        let kept: Vec<(A, u64)> = self
            .retired
            .iter()
            .filter(|(_, at)| now < at.saturating_add(tm.delay))
            .cloned()
            .collect();

        let retired = match &self.head {
            Some(old) if !descends => {
                let mut next = Vec::with_capacity(1 + kept.len());
                next.push((old.clone(), now));
                for entry in kept {
                    if &entry.0 != old {
                        next.push(entry);
                    }
                }
                next
            }
            _ => kept,
        };

        Self {
            name: self.name.clone(),
            created: self.created,
            head,
            retired,
        }
    }
}

/// Open writer session tracked by the protocol (`Terrane.Collect.Writer`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WriterSession<A> {
    /// Store time of the session's first answer.
    pub first: u64,
    /// Objects the store has confirmed resolvable during this session.
    pub known: Vec<A>,
    /// Commits this session has read from refs.
    pub seen: Vec<A>,
}

/// Collector mark snapshot (`Terrane.Collect.Mark`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MarkSnapshot<A> {
    /// Store time at which the mark was taken.
    pub taken: u64,
    /// Reachable objects discovered by the mark.
    pub live: Vec<A>,
}

/// Complete protocol state (`Terrane.Collect.State`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CollectState<I, A, R, W: Ord> {
    /// Packs currently in the store.
    pub packs: Vec<PackRecord<I, A>>,
    /// Refs currently in the store.
    pub refs: Vec<RefState<R, A>>,
    /// Open writer sessions keyed by writer ID.
    pub writers: BTreeMap<W, WriterSession<A>>,
    /// Current collector lease epoch.
    pub lease: u64,
    /// Active lease holder's latest mark snapshot, if any.
    pub mark: Option<MarkSnapshot<A>>,
    /// Authoritative store clock in seconds.
    pub now: u64,
}

impl<I, A, R, W: Ord> Default for CollectState<I, A, R, W> {
    fn default() -> Self {
        Self {
            packs: Vec::new(),
            refs: Vec::new(),
            writers: BTreeMap::new(),
            lease: 0,
            mark: None,
            now: 0,
        }
    }
}

/// One step of a protocol participant (`Terrane.Collect.Event`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event<I, A, R, W> {
    /// A writer asks `has` for `object` and is told yes.
    Has {
        /// Writer session identifier.
        writer: W,
        /// Queried object identifier.
        object: A,
    },
    /// A writer reads `ref_name` and observes `commit`.
    Read {
        /// Writer session identifier.
        writer: W,
        /// Target ref name.
        ref_name: R,
        /// Observed commit identifier.
        commit: A,
    },
    /// A writer uploads `pack` holding `members`.
    Upload {
        /// Writer session identifier.
        writer: W,
        /// Uploaded pack identifier.
        pack: I,
        /// Objects contained in `pack`.
        members: Vec<A>,
    },
    /// A writer compare-and-swaps `ref_name` from `expect` to `commit`.
    Commit {
        /// Writer session identifier.
        writer: W,
        /// Target ref name.
        ref_name: R,
        /// Expected prior ref head (`None` for creation).
        expect: Option<A>,
        /// New commit identifier.
        commit: A,
        /// Claim that `commit` reaches `expect` (so `expect` need not be retired).
        descends: bool,
    },
    /// A writer abandons its session.
    Abandon {
        /// Writer session identifier.
        writer: W,
    },
    /// A ref is deleted (retaining its prior head in `retired`).
    Unref {
        /// Deleted ref name.
        ref_name: R,
    },
    /// The collector records a mark holding `live`.
    Mark {
        /// Lease epoch presented by the collector.
        epoch: u64,
        /// Live object set discovered by the mark.
        live: Vec<A>,
    },
    /// The collector tombstones `pack`.
    Tombstone {
        /// Lease epoch presented by the collector.
        epoch: u64,
        /// Target pack identifier.
        pack: I,
    },
    /// The collector removes the tombstone from `pack`.
    Restore {
        /// Lease epoch presented by the collector.
        epoch: u64,
        /// Target pack identifier.
        pack: I,
    },
    /// The collector deletes `pack`.
    Delete {
        /// Lease epoch presented by the collector.
        epoch: u64,
        /// Target pack identifier.
        pack: I,
    },
    /// The collector writes a new compacted `pack` copying readable `members`.
    Compact {
        /// Lease epoch presented by the collector.
        epoch: u64,
        /// New compacted pack identifier.
        pack: I,
        /// Live objects copied into the new pack.
        members: Vec<A>,
    },
    /// A new collector takes over the lease (`lease += 1`, clearing `mark`).
    Takeover,
    /// Store time advances by `elapsed` seconds.
    Tick {
        /// Seconds elapsed.
        elapsed: u64,
    },
}

/// Replay input (`Terrane.Collect.Input`): either an explicit [`Event`] or a
/// shorthand completed from the current state (`MarkAll`, `ReadRef`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Input<I, A, R, W> {
    /// Explicit protocol event.
    Event(Event<I, A, R, W>),
    /// Model-computed mark over every ref (current and active retired values).
    MarkAll {
        /// Lease epoch presented by the collector.
        epoch: u64,
    },
    /// Read whatever commit `ref_name` currently holds.
    ReadRef {
        /// Writer session identifier.
        writer: W,
        /// Target ref name.
        ref_name: R,
    },
}

/// Exact reason a protocol step was refused (`Terrane.Collect.Refusal`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Refusal {
    /// `has`: no non-tombstoned pack holds the object.
    NotResolvable,
    /// `readRef`: no ref of this name holds a commit.
    NoSuchRef,
    /// `commit`: writer has no open session.
    NoSession,
    /// `commit`: session exceeded `window + skew`.
    WindowExpired,
    /// `read` or `commit`: ref does not hold the named value.
    RefMoved,
    /// `commit`: `descends = true` claimed, but new commit does not reach `expect`.
    NotDescendant,
    /// `commit`: an object reachable from the new commit lacks evidence.
    ClosureMissing,
    /// Graph walk exceeded fuel bound.
    OutOfFuel,
    /// Collector step named an epoch different from `state.lease`.
    StaleLease,
    /// `mark`: omits an object reachable from a listed ref.
    IncompleteMark,
    /// `tombstone` or `delete`: lease holder has no mark.
    NoMark,
    /// No pack with this identifier exists.
    NoSuchPack,
    /// `tombstone`: pack is already tombstoned.
    AlreadyTombstoned,
    /// `tombstone`: pack is younger than `grace`.
    TooYoung,
    /// `tombstone` or `delete`: pack alone holds a marked object.
    MemberNeeded,
    /// `delete`: pack has no tombstone.
    NotTombstoned,
    /// `delete`: mark was taken less than `delay` after the tombstone.
    WaitNotOver,
    /// `compact`: a pack with the target identifier already exists.
    PackExists,
    /// `compact`: a source object to copy is not readable in any pack.
    SourceMissing,
}

impl Refusal {
    /// Returns the exact camelCase specification name emitted in conformance
    /// vectors (`Reference.Storage.Collect.refusalName`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotResolvable => "notResolvable",
            Self::NoSuchRef => "noSuchRef",
            Self::NoSession => "noSession",
            Self::WindowExpired => "windowExpired",
            Self::RefMoved => "refMoved",
            Self::NotDescendant => "notDescendant",
            Self::ClosureMissing => "closureMissing",
            Self::OutOfFuel => "outOfFuel",
            Self::StaleLease => "staleLease",
            Self::IncompleteMark => "incompleteMark",
            Self::NoMark => "noMark",
            Self::NoSuchPack => "noSuchPack",
            Self::AlreadyTombstoned => "alreadyTombstoned",
            Self::TooYoung => "tooYoung",
            Self::MemberNeeded => "memberNeeded",
            Self::NotTombstoned => "notTombstoned",
            Self::WaitNotOver => "waitNotOver",
            Self::PackExists => "packExists",
            Self::SourceMissing => "sourceMissing",
        }
    }
}

/// Returns whether some existing pack holds `object` (`Terrane.Store.Readable`).
#[must_use]
pub fn readable<I, A: PartialEq>(packs: &[PackRecord<I, A>], object: &A) -> bool {
    packs.iter().any(|p| p.members.contains(object))
}

/// Returns whether some existing non-tombstoned pack holds `object`
/// (`Terrane.Store.Resolvable`).
#[must_use]
pub fn resolvable<I, A: PartialEq>(packs: &[PackRecord<I, A>], object: &A) -> bool {
    packs
        .iter()
        .any(|p| p.tombstone.is_none() && p.members.contains(object))
}

/// Returns whether `pack` is spare under `live` (`Terrane.Collect.Spare`):
/// every live member of `pack` is also held by a different non-tombstoned pack.
#[must_use]
pub fn is_spare<I: PartialEq, A: PartialEq>(
    packs: &[PackRecord<I, A>],
    pack_id: &I,
    live: &[A],
    pack: &PackRecord<I, A>,
) -> bool {
    pack.members.iter().all(|o| {
        !live.contains(o)
            || packs
                .iter()
                .any(|q| q.id != *pack_id && q.tombstone.is_none() && q.members.contains(o))
    })
}

/// Returns whether `pack`'s tombstone has waited at least `delay` before
/// `mark.taken` (`Terrane.Collect.waited`).
#[must_use]
pub fn waited<I, A>(tm: &Timing, mark: &MarkSnapshot<A>, pack: &PackRecord<I, A>) -> bool {
    pack.tombstone
        .is_some_and(|time| time.saturating_add(tm.delay) <= mark.taken)
}

/// Returns whether an upload may remove `pack`'s tombstone
/// (`Terrane.Collect.young`): either no tombstone exists, or
/// `now + tm.skew < tombstone + tm.delay`.
#[must_use]
pub fn is_young<I, A>(tm: &Timing, now: u64, pack: &PackRecord<I, A>) -> bool {
    match pack.tombstone {
        None => true,
        Some(time) => now.saturating_add(tm.skew) < time.saturating_add(tm.delay),
    }
}

/// Returns whether `refs` satisfies `Terrane.Collect.Expects` for `(ref_name, expect)`.
#[must_use]
pub fn expects_ref<R: PartialEq, A: PartialEq>(
    refs: &[RefState<R, A>],
    ref_name: &R,
    expect: Option<&A>,
) -> bool {
    let all_match = refs
        .iter()
        .filter(|x| x.name == *ref_name)
        .all(|x| x.head.as_ref() == expect);
    let exists_if_some = expect.is_none() || refs.iter().any(|x| x.name == *ref_name);
    all_match && exists_if_some
}

fn note_session<A: Clone>(
    now: u64,
    objects: Vec<A>,
    commits: Vec<A>,
    prev: Option<&WriterSession<A>>,
) -> WriterSession<A> {
    let (first, prev_known, prev_seen) = match prev {
        Some(s) => (s.first, s.known.as_slice(), s.seen.as_slice()),
        None => (now, &[][..], &[][..]),
    };
    let mut known = objects;
    known.extend_from_slice(prev_known);
    let mut seen = commits;
    seen.extend_from_slice(prev_seen);
    WriterSession { first, known, seen }
}

fn add_pack<I: Eq + Clone, A: Clone, R, W: Ord>(
    tm: &Timing,
    state: &mut CollectState<I, A, R, W>,
    pack_id: I,
    members: Vec<A>,
) {
    if state.packs.iter().any(|p| p.id == pack_id) {
        let now = state.now;
        for p in &mut state.packs {
            if p.id == pack_id && is_young(tm, now, p) {
                p.tombstone = None;
            }
        }
    } else {
        state.packs.push(PackRecord {
            id: pack_id,
            members,
            born: state.now,
            tombstone: None,
        });
    }
}

fn set_head<I, A: Eq + Clone, R: Eq + Clone, W: Ord>(
    tm: &Timing,
    state: &mut CollectState<I, A, R, W>,
    ref_name: R,
    head: Option<A>,
    descends: bool,
) {
    let now = state.now;
    if state.refs.iter().any(|x| x.name == ref_name) {
        for x in &mut state.refs {
            if x.name == ref_name {
                *x = x.replace(tm, now, head.clone(), descends);
            }
        }
    } else if let Some(c) = head {
        state.refs.push(RefState {
            name: ref_name,
            created: now,
            head: Some(c),
            retired: Vec::new(),
        });
    }
}

/// Applies one protocol [`Event`] to `state` (`Terrane.Collect.apply`).
#[must_use]
pub fn apply<I: Eq + Clone, A: Eq + Clone, R: Eq + Clone, W: Ord + Clone>(
    tm: &Timing,
    state: &CollectState<I, A, R, W>,
    event: &Event<I, A, R, W>,
) -> CollectState<I, A, R, W> {
    let mut next = state.clone();
    match event {
        Event::Has { writer, object } => {
            let updated = note_session(
                next.now,
                vec![object.clone()],
                Vec::new(),
                next.writers.get(writer),
            );
            next.writers.insert(writer.clone(), updated);
        }
        Event::Read { writer, commit, .. } => {
            let updated = note_session(
                next.now,
                Vec::new(),
                vec![commit.clone()],
                next.writers.get(writer),
            );
            next.writers.insert(writer.clone(), updated);
        }
        Event::Upload {
            writer,
            pack,
            members,
        } => {
            add_pack(tm, &mut next, pack.clone(), members.clone());
            let resolved: Vec<A> = members
                .iter()
                .filter(|o| resolvable(&next.packs, o))
                .cloned()
                .collect();
            let updated = note_session(next.now, resolved, Vec::new(), next.writers.get(writer));
            next.writers.insert(writer.clone(), updated);
        }
        Event::Commit {
            ref_name,
            commit,
            descends,
            ..
        } => {
            set_head(
                tm,
                &mut next,
                ref_name.clone(),
                Some(commit.clone()),
                *descends,
            );
        }
        Event::Abandon { writer } => {
            next.writers.remove(writer);
        }
        Event::Unref { ref_name } => {
            set_head(tm, &mut next, ref_name.clone(), None, false);
        }
        Event::Mark { live, .. } => {
            next.mark = Some(MarkSnapshot {
                taken: next.now,
                live: live.clone(),
            });
        }
        Event::Tombstone { pack, .. } => {
            let now = next.now;
            for p in &mut next.packs {
                if p.id == *pack {
                    p.tombstone = Some(now);
                }
            }
        }
        Event::Restore { pack, .. } => {
            for p in &mut next.packs {
                if p.id == *pack {
                    p.tombstone = None;
                }
            }
        }
        Event::Delete { pack, .. } => {
            next.packs.retain(|p| p.id != *pack);
        }
        Event::Compact { pack, members, .. } => {
            next.packs.push(PackRecord {
                id: pack.clone(),
                members: members.clone(),
                born: next.now,
                tombstone: None,
            });
        }
        Event::Takeover => {
            next.lease = next.lease.saturating_add(1);
            next.mark = None;
        }
        Event::Tick { elapsed } => {
            next.now = next.now.saturating_add(*elapsed);
        }
    }
    next
}

/// Lists every resolvable object in pack order with first-occurrence
/// deduplication (matching `(resolvableSet final.packs).eraseDups`).
#[must_use]
pub fn resolvable_objects<I, A: Ord + Clone>(packs: &[PackRecord<I, A>]) -> Vec<A> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for p in packs {
        if p.tombstone.is_none() {
            for member in &p.members {
                if seen.insert(member.clone()) {
                    out.push(member.clone());
                }
            }
        }
    }
    out
}

/// Lists every readable object in pack order with first-occurrence
/// deduplication (matching `(final.packs.flatMap Pack.members).eraseDups`).
#[must_use]
pub fn readable_objects<I, A: Ord + Clone>(packs: &[PackRecord<I, A>]) -> Vec<A> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for p in packs {
        for member in &p.members {
            if seen.insert(member.clone()) {
                out.push(member.clone());
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn standard_timing_is_valid_and_has_3300s_mark_budget() {
        let tm = Timing::standard();
        assert!(tm.is_valid());
        assert_eq!(tm.window, 21_600);
        assert_eq!(tm.grace, 86_400);
        assert_eq!(tm.delay, 28_800);
        assert_eq!(tm.skew, 300);
        assert_eq!(tm.list_lag, 3_600);
        assert_eq!(tm.mark_budget(), 3_300);

        let bad = Timing {
            delay: 25_000,
            ..tm
        };
        assert!(!bad.is_valid());
    }

    #[test]
    fn ref_replace_deduplicates_retired_by_commit_id() {
        let tm = Timing {
            window: 10,
            grace: 100,
            delay: 20,
            skew: 2,
            list_lag: 5,
        };
        let r0 = RefState {
            name: "heads/main",
            created: 0,
            head: Some("c1"),
            retired: Vec::new(),
        };
        let r1 = r0.replace(&tm, 200, Some("c2"), false);
        assert_eq!(r1.retired, vec![("c1", 200)]);
        let r2 = r1.replace(&tm, 205, Some("c1"), false);
        assert_eq!(r2.retired, vec![("c2", 205), ("c1", 200)]);
        let r3 = r2.replace(&tm, 210, Some("c2"), false);
        // `c1` appears once with the latest timestamp 210!
        assert_eq!(r3.retired, vec![("c1", 210), ("c2", 205)]);
    }
}
