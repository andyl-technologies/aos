//! Pure formal model of crash-safe commit publication (`Terrane.Publish`).
//!
//! Mirrors `formal/terrane/Terrane/Publish.lean`:
//! - [`plan`]: splits missing objects into data (chunks) and metadata packs,
//!   omitting empty packs.
//! - [`procedure`]: emits `putPack -> putIndex` for each planned pack, followed
//!   by a single terminal `swapRef`.
//! - [`accepts`]: verifies the expected ref head and full reachability closure.
//! - [`apply`] / [`run`]: idempotent pack/index uploads and closure-gated swap.
//! - [`residue`]: packs containing no object reachable from any ref.
//! - [`crash_safe`]: replays any prefix `effects[..k]` and verifies the
//!   closure invariant (`Terrane.Publish.crash_safe`).

use std::collections::{BTreeMap, BTreeSet, VecDeque};

/// Directed object reference graph (`Terrane.Store.Graph`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ObjectGraph<A: Ord> {
    edges: BTreeMap<A, Vec<A>>,
}

impl<A: Ord> ObjectGraph<A> {
    /// Creates an empty graph.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            edges: BTreeMap::new(),
        }
    }

    /// Inserts the direct references of `id`.
    pub fn insert(&mut self, id: A, refs: Vec<A>) {
        self.edges.insert(id, refs);
    }

    /// Returns the direct references of `id`, or an empty slice if unknown.
    #[must_use]
    pub fn refs_of(&self, id: &A) -> &[A] {
        self.edges.get(id).map_or(&[], Vec::as_slice)
    }

    /// Computes the exact reachable closure from `roots` in O(V + E) time using
    /// a `BTreeSet` visited set.
    #[must_use]
    pub fn closure_bfs(&self, roots: &[A]) -> BTreeSet<A>
    where
        A: Clone,
    {
        let mut visited = BTreeSet::new();
        let mut queue = VecDeque::new();
        for root in roots {
            if visited.insert(root.clone()) {
                queue.push_back(root.clone());
            }
        }
        while let Some(node) = queue.pop_front() {
            for next in self.refs_of(&node) {
                if visited.insert(next.clone()) {
                    queue.push_back(next.clone());
                }
            }
        }
        visited
    }
}

/// One request emitted by a publishing writer (`Terrane.Publish.Effect`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Effect<A, R> {
    /// Upload the pack holding `members`.
    PutPack(Vec<A>),
    /// Upload the index of the pack holding `members`.
    PutIndex(Vec<A>),
    /// Compare-and-swap ref `r` from `expect` to `commit`.
    SwapRef {
        /// Target ref name.
        r: R,
        /// Expected prior head (`None` for ref creation).
        expect: Option<A>,
        /// New commit identifier.
        commit: A,
    },
}

/// Store state as seen by a publishing writer (`Terrane.Publish.State`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublishState<A, R: Ord> {
    /// Uploaded packs, each identified by its member list.
    pub packs: Vec<Vec<A>>,
    /// Uploaded pack indexes, each naming its pack by member list.
    pub indexes: Vec<Vec<A>>,
    /// Current commit pointed to by each ref.
    pub refs: BTreeMap<R, A>,
}

impl<A, R: Ord> Default for PublishState<A, R> {
    fn default() -> Self {
        Self {
            packs: Vec::new(),
            indexes: Vec::new(),
            refs: BTreeMap::new(),
        }
    }
}

/// High-level pure publication plan bundling planned packs and ordered effects.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublishPlan<A, R> {
    /// Non-empty planned packs (data pack first if present, metadata pack second if present).
    pub packs: Vec<Vec<A>>,
    /// Ordered effects: `PutPack`, `PutIndex` for each pack, then `SwapRef`.
    pub effects: Vec<Effect<A, R>>,
}

impl<A: Clone, R: Clone> PublishPlan<A, R> {
    /// Builds a [`PublishPlan`] from `objects`, `is_data`, `present`, and swap target.
    #[must_use]
    pub fn build<F, P>(
        is_data: F,
        present: P,
        objects: &[A],
        r: R,
        expect: Option<A>,
        commit: A,
    ) -> Self
    where
        F: Fn(&A) -> bool,
        P: Fn(&A) -> bool,
    {
        let packs = plan(&is_data, &present, objects);
        let effects = procedure(&is_data, &present, objects, r, expect, commit);
        Self { packs, effects }
    }
}

/// Returns whether `state` resolves `object`: both a pack and its index exist
/// and include `object` (`Terrane.Publish.Held`).
#[must_use]
pub fn held<A: PartialEq, R: Ord>(state: &PublishState<A, R>, object: &A) -> bool {
    state
        .indexes
        .iter()
        .any(|members| state.packs.contains(members) && members.contains(object))
}

/// Returns whether every object reachable from every ref in `state` is [`held`]
/// (`Terrane.Publish.Closed`).
#[must_use]
pub fn is_closed<A: Ord + Clone, R: Ord>(
    graph: &ObjectGraph<A>,
    state: &PublishState<A, R>,
) -> bool {
    for commit in state.refs.values() {
        let reached = graph.closure_bfs(std::slice::from_ref(commit));
        if !reached.iter().all(|obj| held(state, obj)) {
            return false;
        }
    }
    true
}

/// Decides whether the gateway accepts swapping `r` from `expect` to `commit`
/// (`Terrane.Publish.accepts`).
#[must_use]
pub fn accepts<A: Ord + Clone, R: Ord>(
    graph: &ObjectGraph<A>,
    state: &PublishState<A, R>,
    r: &R,
    expect: Option<&A>,
    commit: &A,
) -> bool {
    if state.refs.get(r) != expect {
        return false;
    }
    let reached = graph.closure_bfs(std::slice::from_ref(commit));
    reached.iter().all(|obj| held(state, obj))
}

/// Applies one [`Effect`] to `state` (`Terrane.Publish.apply`).
#[must_use]
pub fn apply<A: Ord + Clone, R: Ord + Clone>(
    graph: &ObjectGraph<A>,
    state: &PublishState<A, R>,
    effect: &Effect<A, R>,
) -> PublishState<A, R> {
    let mut next = state.clone();
    match effect {
        Effect::PutPack(members) => {
            if !next.packs.contains(members) {
                next.packs.push(members.clone());
            }
        }
        Effect::PutIndex(members) => {
            if !next.indexes.contains(members) {
                next.indexes.push(members.clone());
            }
        }
        Effect::SwapRef { r, expect, commit } => {
            if accepts(graph, &next, r, expect.as_ref(), commit) {
                next.refs.insert(r.clone(), commit.clone());
            }
        }
    }
    next
}

/// Applies a sequence of [`Effect`]s in order (`Terrane.Publish.run`).
#[must_use]
pub fn run<A: Ord + Clone, R: Ord + Clone>(
    graph: &ObjectGraph<A>,
    state: &PublishState<A, R>,
    effects: &[Effect<A, R>],
) -> PublishState<A, R> {
    effects
        .iter()
        .fold(state.clone(), |acc, effect| apply(graph, &acc, effect))
}

/// Plans the packs of one commit (`Terrane.Publish.plan`): filters out objects
/// the store already resolves (`present`), separates data (chunks) from
/// metadata, and omits empty packs.
#[must_use]
pub fn plan<A: Clone, F, P>(is_data: F, present: P, objects: &[A]) -> Vec<Vec<A>>
where
    F: Fn(&A) -> bool,
    P: Fn(&A) -> bool,
{
    let missing: Vec<A> = objects.iter().filter(|o| !present(o)).cloned().collect();
    let data: Vec<A> = missing.iter().filter(|o| is_data(o)).cloned().collect();
    let meta: Vec<A> = missing.iter().filter(|o| !is_data(o)).cloned().collect();
    let mut packs = Vec::new();
    if !data.is_empty() {
        packs.push(data);
    }
    if !meta.is_empty() {
        packs.push(meta);
    }
    packs
}

/// Emits the complete publication procedure (`Terrane.Publish.procedure`):
/// `PutPack` then `PutIndex` for each planned pack, followed by `SwapRef`.
#[must_use]
pub fn procedure<A: Clone, R: Clone, F, P>(
    is_data: F,
    present: P,
    objects: &[A],
    r: R,
    expect: Option<A>,
    commit: A,
) -> Vec<Effect<A, R>>
where
    F: Fn(&A) -> bool,
    P: Fn(&A) -> bool,
{
    let planned = plan(is_data, present, objects);
    let mut effects = Vec::with_capacity(planned.len() * 2 + 1);
    for members in planned {
        effects.push(Effect::PutPack(members.clone()));
        effects.push(Effect::PutIndex(members));
    }
    effects.push(Effect::SwapRef { r, expect, commit });
    effects
}

/// Returns the packs in `state` none of whose members appear in `reached`
/// (`Terrane.Publish.residue`).
#[must_use]
pub fn residue<A: Ord + Clone, R: Ord>(
    state: &PublishState<A, R>,
    reached: &BTreeSet<A>,
) -> Vec<Vec<A>> {
    state
        .packs
        .iter()
        .filter(|members| members.iter().all(|o| !reached.contains(o)))
        .cloned()
        .collect()
}

/// Replays a crash after `prefix_len` effects (`effects[..prefix_len]`) and
/// checks the `Terrane.Publish.crash_safe` invariant: closure holds and every
/// ref is either unchanged or equal to the published commit on `r`.
#[must_use]
pub fn crash_safe<A: Ord + Clone, R: Ord + Clone>(
    graph: &ObjectGraph<A>,
    initial: &PublishState<A, R>,
    effects: &[Effect<A, R>],
    prefix_len: usize,
    published_ref: &R,
    published_commit: &A,
) -> (PublishState<A, R>, bool) {
    let clamped = prefix_len.min(effects.len());
    let crashed = run(graph, initial, &effects[..clamped]);
    let refs_ok = crashed.refs.iter().all(|(r, c)| {
        initial.refs.get(r) == Some(c) || (r == published_ref && c == published_commit)
    }) && initial
        .refs
        .iter()
        .all(|(r, c)| crashed.refs.get(r) == Some(c) || r == published_ref);
    let ok = is_closed(graph, &crashed) && refs_ok;
    (crashed, ok)
}
