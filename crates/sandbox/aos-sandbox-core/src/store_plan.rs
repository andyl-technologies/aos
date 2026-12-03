//! Dependency-ordered Nix store closure and mount/GC-root reconciliation planner.
//!
//! Mirrors `Sandbox.Store.Closure`, `Sandbox.Store.Reconcile`, and
//! `Sandbox.Store.Update`. Mounts always run dependency-first and unmounts
//! referrer-first; reference cycles between distinct paths fail closed.

use std::collections::BTreeMap;

/// Reference graph mapping each store path to its direct references.
#[derive(Debug, Clone, Default)]
pub struct StoreGraph {
    refs: BTreeMap<String, Vec<String>>,
}

impl StoreGraph {
    /// Builds a graph from `(path, refs)` entries (later entries win on duplicate keys).
    #[must_use]
    pub fn from_entries(entries: impl IntoIterator<Item = (String, Vec<String>)>) -> Self {
        let mut refs = BTreeMap::new();
        for (path, deps) in entries {
            refs.insert(path, deps);
        }
        Self { refs }
    }

    /// Direct references of `path` (empty if absent from the graph).
    #[must_use]
    pub fn refs(&self, path: &str) -> &[String] {
        self.refs.get(path).map_or(&[], Vec::as_slice)
    }

    /// Safe iteration fuel above the total number of named paths in the graph.
    #[must_use]
    pub fn default_fuel(&self, desired: &[String]) -> usize {
        self.refs
            .values()
            .fold(desired.len() + 1, |n, deps| n + 1 + deps.len())
    }
}

/// Returns elements of `a` absent from `b`, preserving `a`'s order.
#[must_use]
pub fn diff(a: &[String], b: &[String]) -> Vec<String> {
    a.iter()
        .filter(|p| !b.iter().any(|q| q == *p))
        .cloned()
        .collect()
}

/// Deduplicates `items`, keeping each element's last occurrence (matching `Sandbox.Store.dedup`).
#[must_use]
pub fn dedup_last(items: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for (idx, item) in items.iter().enumerate() {
        if !items[idx + 1..].iter().any(|later| later == item) {
            out.push(item.clone());
        }
    }
    out
}

/// Returns whether every reference of every member of `set` is also in `set`.
#[must_use]
pub fn is_closed(graph: &StoreGraph, set: &[String]) -> bool {
    set.iter()
        .all(|p| graph.refs(p).iter().all(|q| set.iter().any(|m| m == q)))
}

/// Computes the transitive closure of `roots` within `fuel` expansion rounds.
#[must_use]
pub fn closure(graph: &StoreGraph, roots: &[String], fuel: usize) -> Option<Vec<String>> {
    let mut current = roots.to_vec();
    for _ in 0..fuel {
        if is_closed(graph, &current) {
            return Some(dedup_last(&current));
        }
        let all_refs: Vec<String> = current
            .iter()
            .flat_map(|p| graph.refs(p).iter().cloned())
            .collect();
        let added = diff(&all_refs, &current);
        current.extend(added);
    }
    None
}

/// Single mount-set change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MountChange {
    /// Bind-mount store path into staging directory.
    Mount(String),
    /// Unmount store path from staging directory.
    Unmount(String),
}

/// Returns whether mounting `path` keeps `mounted` closed under references.
#[must_use]
pub fn can_mount(graph: &StoreGraph, mounted: &[String], path: &str) -> bool {
    graph
        .refs(path)
        .iter()
        .all(|q| q == path || mounted.iter().any(|m| m == q))
}

/// Returns whether unmounting `path` keeps `mounted` closed under references.
#[must_use]
pub fn can_unmount(graph: &StoreGraph, mounted: &[String], path: &str) -> bool {
    mounted
        .iter()
        .all(|q| q == path || !graph.refs(q).iter().any(|r| r == path))
}

fn plan_mounts(
    graph: &StoreGraph,
    mounted: &[String],
    pending: &[String],
) -> Option<Vec<MountChange>> {
    let mut current = mounted.to_vec();
    let mut rest = pending.to_vec();
    let mut changes = Vec::with_capacity(pending.len());

    while !rest.is_empty() {
        let next_path = rest
            .iter()
            .find(|p| can_mount(graph, &current, p))
            .cloned()?;
        if !current.iter().any(|m| m == &next_path) {
            current.push(next_path.clone());
        }
        rest.retain(|q| q != &next_path);
        changes.push(MountChange::Mount(next_path));
    }

    Some(changes)
}

fn plan_unmounts(
    graph: &StoreGraph,
    mounted: &[String],
    pending: &[String],
) -> Option<Vec<MountChange>> {
    let mut current = mounted.to_vec();
    let mut rest = pending.to_vec();
    let mut changes = Vec::with_capacity(pending.len());

    while !rest.is_empty() {
        let next_path = rest
            .iter()
            .find(|p| can_unmount(graph, &current, p))
            .cloned()?;
        current.retain(|q| q != &next_path);
        rest.retain(|q| q != &next_path);
        changes.push(MountChange::Unmount(next_path));
    }

    Some(changes)
}

/// Plans dependency-ordered mounts followed by referrer-first unmounts.
///
/// Fails closed (`None`) if a reference cycle prevents a closed transition.
#[must_use]
pub fn plan(graph: &StoreGraph, mounted: &[String], target: &[String]) -> Option<Vec<MountChange>> {
    let to_mount = diff(target, mounted);
    let mounts = plan_mounts(graph, mounted, &to_mount)?;

    let mut after_mounts = mounted.to_vec();
    for change in &mounts {
        if let MountChange::Mount(p) = change
            && !after_mounts.iter().any(|m| m == p)
        {
            after_mounts.push(p.clone());
        }
    }

    let to_unmount = diff(mounted, target);
    let unmounts = plan_unmounts(graph, &after_mounts, &to_unmount)?;

    let mut all = mounts;
    all.extend(unmounts);
    Some(all)
}

/// Full store update action executed by `aos-sbx-store`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoreAction {
    /// Realize and register a GC root atomically through the Nix daemon.
    AddRoot(String),
    /// Bind-mount store path read-only in staging directory.
    Mount(String),
    /// Unmount store path from staging directory.
    Unmount(String),
    /// Remove GC root symlink.
    DropRoot(String),
}

impl StoreAction {
    /// Canonical operation name (`addRoot`, `mount`, `unmount`, `dropRoot`).
    #[must_use]
    pub const fn op_name(&self) -> &'static str {
        match self {
            Self::AddRoot(_) => "addRoot",
            Self::Mount(_) => "mount",
            Self::Unmount(_) => "unmount",
            Self::DropRoot(_) => "dropRoot",
        }
    }

    /// Store path targeted by this action.
    #[must_use]
    pub fn path(&self) -> &str {
        match self {
            Self::AddRoot(p) | Self::Mount(p) | Self::Unmount(p) | Self::DropRoot(p) => p,
        }
    }
}

/// Computes the complete GC-safe store update procedure:
/// 1. `addRoot` for newly desired roots;
/// 2. dependency-ordered `mount` and referrer-first `unmount`;
/// 3. `dropRoot` for obsolete roots.
#[must_use]
pub fn procedure(
    graph: &StoreGraph,
    roots: &[String],
    mounted: &[String],
    desired: &[String],
    target: &[String],
) -> Option<Vec<StoreAction>> {
    let changes = plan(graph, mounted, target)?;
    let mut actions = Vec::new();

    for root in diff(desired, roots) {
        actions.push(StoreAction::AddRoot(root));
    }
    for change in changes {
        match change {
            MountChange::Mount(p) => actions.push(StoreAction::Mount(p)),
            MountChange::Unmount(p) => actions.push(StoreAction::Unmount(p)),
        }
    }
    for root in diff(roots, desired) {
        actions.push(StoreAction::DropRoot(root));
    }

    Some(actions)
}
