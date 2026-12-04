//! Exact step checker, O(V + E) graph closure, and protocol replayer
//! (`Terrane.Collect.Check`).
//!
//! Cheap preconditions (`StaleLease`, `WindowExpired`, `RefMoved`, `NoSession`)
//! are checked before walking the object graph, while preserving exact
//! `Terrane.Collect.Check.check` refusal semantics on every finite graph.

use std::collections::{BTreeSet, VecDeque};

pub use terrane_publish::ObjectGraph;

use crate::protocol::{
    CollectState, Event, Input, Refusal, Timing, apply, expects_ref, is_spare, readable,
    resolvable, waited,
};

/// Computes the exact set of objects reachable from `roots` in `graph` in
/// O(V + E) time using a `BTreeSet` visited set and BFS queue.
#[must_use]
pub fn closure_bfs<A: Ord + Clone>(graph: &ObjectGraph<A>, roots: &[A]) -> BTreeSet<A> {
    let mut visited = BTreeSet::new();
    let mut queue = VecDeque::new();
    for root in roots {
        if visited.insert(root.clone()) {
            queue.push_back(root.clone());
        }
    }
    while let Some(node) = queue.pop_front() {
        for next in graph.refs_of(&node) {
            if visited.insert(next.clone()) {
                queue.push_back(next.clone());
            }
        }
    }
    visited
}

/// Returns the root commits a mark must walk: current and active retired
/// values of every ref old enough to appear in `LIST` (`created + list_lag <= now`)
/// (`Terrane.Collect.listedRoots`).
#[must_use]
pub fn listed_roots<I, A: Eq + Clone, R: Clone, W: Ord>(
    tm: &Timing,
    state: &CollectState<I, A, R, W>,
) -> Vec<A> {
    let mut roots = Vec::new();
    for r in &state.refs {
        if r.created.saturating_add(tm.list_lag) <= state.now {
            roots.extend(r.values(tm, state.now));
        }
    }
    roots
}

/// Decides whether `event` is allowed in `state` (`Terrane.Collect.check`).
///
/// Returns `None` if accepted or `Some(Refusal)` with the first applicable
/// refusal reason. Cheap preconditions (`StaleLease`, `WindowExpired`,
/// `RefMoved`, `NoSession`) are evaluated before graph traversals.
#[must_use]
pub fn check<I: Eq, A: Ord + Clone, R: Eq + Clone, W: Ord>(
    tm: &Timing,
    graph: &ObjectGraph<A>,
    state: &CollectState<I, A, R, W>,
    event: &Event<I, A, R, W>,
) -> Option<Refusal> {
    match event {
        Event::Has { object, .. } => {
            if resolvable(&state.packs, object) {
                None
            } else {
                Some(Refusal::NotResolvable)
            }
        }
        Event::Read {
            ref_name, commit, ..
        } => {
            let matches = state
                .refs
                .iter()
                .any(|x| x.name == *ref_name && x.head.as_ref() == Some(commit));
            if matches {
                None
            } else {
                Some(Refusal::RefMoved)
            }
        }
        Event::Upload { .. }
        | Event::Abandon { .. }
        | Event::Unref { .. }
        | Event::Takeover
        | Event::Tick { .. } => None,
        Event::Commit {
            writer,
            ref_name,
            expect,
            commit,
            descends,
        } => {
            let Some(session) = state.writers.get(writer) else {
                return Some(Refusal::NoSession);
            };
            // Cheap checks first before O(V + E) graph closures.
            let deadline = session
                .first
                .saturating_add(tm.window)
                .saturating_add(tm.skew);
            if state.now > deadline {
                return Some(Refusal::WindowExpired);
            }
            if !expects_ref(&state.refs, ref_name, expect.as_ref()) {
                return Some(Refusal::RefMoved);
            }

            let fresh = closure_bfs(graph, std::slice::from_ref(commit));
            if *descends
                && let Some(old) = expect
                && !fresh.contains(old)
            {
                return Some(Refusal::NotDescendant);
            }

            let known: BTreeSet<A> = session.known.iter().cloned().collect();
            let kept = match expect {
                Some(old) => closure_bfs(graph, std::slice::from_ref(old)),
                None => BTreeSet::new(),
            };
            let seen_closure = closure_bfs(graph, &session.seen);

            let covered = fresh
                .iter()
                .all(|o| known.contains(o) || kept.contains(o) || seen_closure.contains(o));
            if covered {
                None
            } else {
                Some(Refusal::ClosureMissing)
            }
        }
        Event::Mark { epoch, live } => {
            // Check StaleLease before walking the object graph.
            if *epoch != state.lease {
                return Some(Refusal::StaleLease);
            }
            let roots = listed_roots(tm, state);
            let reached = closure_bfs(graph, &roots);
            let live_set: BTreeSet<&A> = live.iter().collect();
            if reached.iter().all(|o| live_set.contains(o)) {
                None
            } else {
                Some(Refusal::IncompleteMark)
            }
        }
        Event::Tombstone { epoch, pack } => {
            if *epoch != state.lease {
                return Some(Refusal::StaleLease);
            }
            let Some(mark) = &state.mark else {
                return Some(Refusal::NoMark);
            };
            if !state.packs.iter().any(|p| p.id == *pack) {
                return Some(Refusal::NoSuchPack);
            }
            if !state
                .packs
                .iter()
                .filter(|p| p.id == *pack)
                .all(|p| p.tombstone.is_none())
            {
                return Some(Refusal::AlreadyTombstoned);
            }
            if !state
                .packs
                .iter()
                .filter(|p| p.id == *pack)
                .all(|p| p.born.saturating_add(tm.grace) < state.now)
            {
                return Some(Refusal::TooYoung);
            }
            let all_spare = state
                .packs
                .iter()
                .filter(|p| p.id == *pack)
                .all(|p| is_spare(&state.packs, pack, &mark.live, p));
            if all_spare {
                None
            } else {
                Some(Refusal::MemberNeeded)
            }
        }
        Event::Restore { epoch, .. } => {
            if *epoch == state.lease {
                None
            } else {
                Some(Refusal::StaleLease)
            }
        }
        Event::Delete { epoch, pack } => {
            if *epoch != state.lease {
                return Some(Refusal::StaleLease);
            }
            let Some(mark) = &state.mark else {
                return Some(Refusal::NoMark);
            };
            if !state.packs.iter().any(|p| p.id == *pack) {
                return Some(Refusal::NoSuchPack);
            }
            if !state
                .packs
                .iter()
                .filter(|p| p.id == *pack)
                .all(|p| p.tombstone.is_some())
            {
                return Some(Refusal::NotTombstoned);
            }
            if !state
                .packs
                .iter()
                .filter(|p| p.id == *pack)
                .all(|p| waited(tm, mark, p))
            {
                return Some(Refusal::WaitNotOver);
            }
            let live_set: BTreeSet<&A> = mark.live.iter().collect();
            let doomed = state.packs.iter().filter(|p| p.id == *pack).all(|p| {
                p.members
                    .iter()
                    .all(|o| !live_set.contains(o) || resolvable(&state.packs, o))
            });
            if doomed {
                None
            } else {
                Some(Refusal::MemberNeeded)
            }
        }
        Event::Compact {
            epoch,
            pack,
            members,
        } => {
            if *epoch != state.lease {
                return Some(Refusal::StaleLease);
            }
            if state.packs.iter().any(|p| p.id == *pack) {
                return Some(Refusal::PackExists);
            }
            if !members.iter().all(|o| readable(&state.packs, o)) {
                return Some(Refusal::SourceMissing);
            }
            None
        }
    }
}

/// Completes a replay [`Input`] into a concrete [`Event`] in `state`
/// (`Terrane.Collect.Input.event?`).
///
/// # Errors
///
/// Returns [`Refusal::NoSuchRef`] if `Input::ReadRef` targets an absent or
/// deleted ref.
pub fn resolve_input<I: Clone, A: Ord + Clone, R: Eq + Clone, W: Ord + Clone>(
    tm: &Timing,
    graph: &ObjectGraph<A>,
    state: &CollectState<I, A, R, W>,
    input: &Input<I, A, R, W>,
) -> Result<Event<I, A, R, W>, Refusal> {
    match input {
        Input::Event(e) => Ok(e.clone()),
        Input::MarkAll { epoch } => {
            let mut all_roots = Vec::new();
            for r in &state.refs {
                all_roots.extend(r.values(tm, state.now));
            }
            let live: Vec<A> = closure_bfs(graph, &all_roots).into_iter().collect();
            Ok(Event::Mark {
                epoch: *epoch,
                live,
            })
        }
        Input::ReadRef { writer, ref_name } => {
            let found = state
                .refs
                .iter()
                .filter(|x| x.name == *ref_name)
                .find_map(|x| x.head.clone());
            match found {
                Some(commit) => Ok(Event::Read {
                    writer: writer.clone(),
                    ref_name: ref_name.clone(),
                    commit,
                }),
                None => Err(Refusal::NoSuchRef),
            }
        }
    }
}

/// Replays `inputs` in order from `initial` (`Terrane.Collect.replay`).
///
/// Refused inputs report their [`Refusal`] and leave state unchanged while
/// subsequent inputs continue running.
#[must_use]
pub fn replay<I: Eq + Clone, A: Ord + Clone, R: Eq + Clone, W: Ord + Clone>(
    tm: &Timing,
    graph: &ObjectGraph<A>,
    initial: &CollectState<I, A, R, W>,
    inputs: &[Input<I, A, R, W>],
) -> (Vec<Option<Refusal>>, CollectState<I, A, R, W>) {
    let mut state = initial.clone();
    let mut verdicts = Vec::with_capacity(inputs.len());

    for input in inputs {
        match resolve_input(tm, graph, &state, input) {
            Err(why) => verdicts.push(Some(why)),
            Ok(event) => match check(tm, graph, &state, &event) {
                None => {
                    state = apply(tm, &state, &event);
                    verdicts.push(None);
                }
                Some(why) => verdicts.push(Some(why)),
            },
        }
    }

    (verdicts, state)
}
