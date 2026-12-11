//! Trust selectors and O(V + E) commit-graph evaluation (`Terrane.Trust`).
//!
//! Every entry carries a full blame [`Origin`] consisting of both its
//! introducing commit (`introduced`) and every merge commit (`carried_by`) that
//! carried its value through a second-or-later parent. Checking both — along
//! with a per-commit `holds` predicate verifying that the trusted fold commit
//! itself actually holds the entry — prevents both untrusted merge rollback
//! attacks and reverted-branch resurrection attacks.

use std::collections::{BTreeMap, BTreeSet};

use terrane_core::base::Digest;

/// Trait for signer keys accepted by [`Selector`], enabling empty-key rejection.
pub trait TrustKey: Clone + Ord {
    /// Returns whether this key is empty (representing an unstored or unsigned commit).
    fn is_empty_key(&self) -> bool;
}

impl TrustKey for Vec<u8> {
    fn is_empty_key(&self) -> bool {
        self.is_empty()
    }
}

impl TrustKey for String {
    fn is_empty_key(&self) -> bool {
        self.is_empty()
    }
}

/// Blame provenance of one tree entry (`Terrane.Trust.Origin`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Origin<D = Digest> {
    /// Commit that first introduced the entry's current value along the walked lineage.
    pub introduced: D,
    /// Merge commits that carried the value through a second-or-later parent, newest first.
    pub carried_by: Vec<D>,
}

impl<D> Origin<D> {
    /// Constructs provenance for an entry with no carrying merges
    /// (`Terrane.Trust.Origin.direct`).
    #[must_use]
    pub const fn direct(commit: D) -> Self {
        Self {
            introduced: commit,
            carried_by: Vec::new(),
        }
    }
}

/// Trust condition evaluated against an entry's [`Origin`] (`Terrane.Trust.Selector`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Selector<K = Vec<u8>> {
    /// Admit every entry unconditionally.
    Any,
    /// Require the introducing commit and every carrying merge to be signed by one of `keys`.
    IntroducedBy(Vec<K>),
    /// Require the introducing commit to be folded in by `keys` at a fold commit
    /// holding the entry (or signed directly by `keys` on `baseline`'s
    /// first-parent line), and every carrying merge to be signed or folded in
    /// by `keys`.
    AcceptedBy {
        /// Trusted signer keys.
        keys: Vec<K>,
        /// Optional baseline ref path whose first-parent line accepts direct commits.
        baseline: Option<Vec<Vec<u8>>>,
    },
}

impl<K: TrustKey> Selector<K> {
    /// Returns whether this selector contains no empty keys
    /// (`Terrane.Trust.Selector.validKeys`).
    #[must_use]
    pub fn has_valid_keys(&self) -> bool {
        match self {
            Self::Any => true,
            Self::IntroducedBy(keys) | Self::AcceptedBy { keys, .. } => {
                keys.iter().all(|key| !key.is_empty_key())
            }
        }
    }

    /// Returns a copy of this selector with any empty keys stripped
    /// (`Terrane.Trust.Selector.stripEmpty`).
    #[must_use]
    pub fn strip_empty(&self) -> Self {
        match self {
            Self::Any => Self::Any,
            Self::IntroducedBy(keys) => Self::IntroducedBy(
                keys.iter()
                    .filter(|key| !key.is_empty_key())
                    .cloned()
                    .collect(),
            ),
            Self::AcceptedBy { keys, baseline } => Self::AcceptedBy {
                keys: keys
                    .iter()
                    .filter(|key| !key.is_empty_key())
                    .cloned()
                    .collect(),
                baseline: baseline.clone(),
            },
        }
    }
}

/// Commit graph entry storing a commit's signer key and ordered parents.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustCommit<D = Digest, K = Vec<u8>> {
    /// Signer key of the commit.
    pub signer: K,
    /// Ordered parent commits (first parent is the branch line; later parents are folded work).
    pub parents: Vec<D>,
}

/// Commit graph as read by trust evaluation (`Terrane.Trust.History`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustHistory<D = Digest, K = Vec<u8>> {
    commits: BTreeMap<D, TrustCommit<D, K>>,
}

impl<D: Ord, K> Default for TrustHistory<D, K> {
    fn default() -> Self {
        Self::new()
    }
}

impl<D: Ord, K> TrustHistory<D, K> {
    /// Creates an empty trust history.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            commits: BTreeMap::new(),
        }
    }

    /// Inserts a commit's signer key and ordered parents.
    pub fn insert(&mut self, id: D, signer: K, parents: Vec<D>) {
        self.commits.insert(id, TrustCommit { signer, parents });
    }

    /// Returns the signer key of `commit`, if present.
    #[must_use]
    pub fn signer(&self, commit: &D) -> Option<&K> {
        self.commits.get(commit).map(|entry| &entry.signer)
    }

    /// Returns the ordered parents of `commit`, or an empty slice if absent.
    #[must_use]
    pub fn parents(&self, commit: &D) -> &[D] {
        self.commits
            .get(commit)
            .map_or(&[], |entry| entry.parents.as_slice())
    }
}

/// Precomputed acceptance sets for evaluating a [`Selector`] at one head.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CompiledSelector<D = Digest, K = Vec<u8>> {
    /// Every entry passes.
    Any,
    /// Every commit in `origin` must be signed by a key in `keys`.
    IntroducedBy {
        /// Non-empty trusted keys.
        keys: BTreeSet<K>,
    },
    /// Precomputed trusted fold witnesses and baseline-direct commit set for `acceptedBy`.
    AcceptedBy {
        /// Non-empty trusted keys.
        keys: BTreeSet<K>,
        /// Trusted fold commits reachable from `head`, each paired with the set
        /// of commits reachable from its second-or-later parents.
        folds: BTreeMap<D, BTreeSet<D>>,
        /// Commits on `baseline`'s first-parent line signed directly by a key in `keys`.
        direct: BTreeSet<D>,
    },
}

impl<D: Clone + Ord, K: TrustKey> CompiledSelector<D, K> {
    /// Returns whether `origin` passes this compiled selector against `history`
    /// with per-commit tree-presence predicate `holds`
    /// (`Terrane.Trust.Selector.admits`).
    ///
    /// A trusted fold commit `fold` vouches for a commit `c` on one of its
    /// second-or-later parents only when `holds(fold)` is `true`, blocking
    /// reverted-fold resurrection attacks.
    #[must_use]
    pub fn admits_with_holds<H>(
        &self,
        history: &TrustHistory<D, K>,
        origin: &Origin<D>,
        holds: H,
    ) -> bool
    where
        H: Fn(&D) -> bool,
    {
        match self {
            Self::Any => true,
            Self::IntroducedBy { keys } => {
                let is_trusted = |commit: &D| -> bool {
                    history
                        .signer(commit)
                        .is_some_and(|signer| !signer.is_empty_key() && keys.contains(signer))
                };
                is_trusted(&origin.introduced) && origin.carried_by.iter().all(is_trusted)
            }
            Self::AcceptedBy {
                keys,
                folds,
                direct,
            } => {
                let is_folded = |commit: &D| -> bool {
                    folds.iter().any(|(fold, side_ancestors)| {
                        side_ancestors.contains(commit) && holds(fold)
                    })
                };
                let intro_ok = is_folded(&origin.introduced) || direct.contains(&origin.introduced);
                if !intro_ok {
                    return false;
                }
                origin.carried_by.iter().all(|merge| {
                    is_folded(merge)
                        || history
                            .signer(merge)
                            .is_some_and(|signer| !signer.is_empty_key() && keys.contains(signer))
                })
            }
        }
    }

    /// Returns whether `origin` passes this compiled selector assuming every
    /// trusted fold commit holds the entry (`holds = |_| true`).
    ///
    /// Prefer [`Self::admits_with_holds`] whenever tree contents are available.
    #[must_use]
    pub fn admits(&self, history: &TrustHistory<D, K>, origin: &Origin<D>) -> bool {
        self.admits_with_holds(history, origin, |_| true)
    }
}

impl<D: Clone + Ord, K: TrustKey> TrustHistory<D, K> {
    /// Returns all commits reachable from `start` (including `start`) in O(V + E) time.
    #[must_use]
    pub fn reachable_from(&self, start: &D) -> BTreeSet<D> {
        let mut visited = BTreeSet::new();
        let mut stack = vec![start.clone()];
        while let Some(current) = stack.pop() {
            if !visited.insert(current.clone()) {
                continue;
            }
            for parent in self.parents(&current) {
                if !visited.contains(parent) {
                    stack.push(parent.clone());
                }
            }
        }
        visited
    }

    /// Returns whether `target` is `start` or an ancestor of `start`
    /// (`Terrane.Trust.reaches`).
    #[must_use]
    pub fn reaches(&self, start: &D, target: &D) -> bool {
        if start == target {
            return true;
        }
        let mut visited = BTreeSet::new();
        let mut stack = vec![start.clone()];
        while let Some(current) = stack.pop() {
            if !visited.insert(current.clone()) {
                continue;
            }
            for parent in self.parents(&current) {
                if parent == target {
                    return true;
                }
                if !visited.contains(parent) {
                    stack.push(parent.clone());
                }
            }
        }
        false
    }

    /// Returns whether `commit` lies on the first-parent line of `baseline_head`
    /// (`Terrane.Trust.onFirstLine`).
    #[must_use]
    pub fn on_first_line(&self, baseline_head: &D, commit: &D) -> bool {
        let mut visited = BTreeSet::new();
        let mut current = baseline_head.clone();
        while visited.insert(current.clone()) {
            if &current == commit {
                return true;
            }
            let Some(first_parent) = self.parents(&current).first() else {
                break;
            };
            current = first_parent.clone();
        }
        false
    }

    /// Precomputes acceptance structures for `selector` at `head`.
    ///
    /// Empty keys are automatically stripped before compiling.
    #[must_use]
    pub fn compile_selector<R>(
        &self,
        selector: &Selector<K>,
        resolve: R,
        head: &D,
    ) -> CompiledSelector<D, K>
    where
        R: Fn(&[Vec<u8>]) -> Option<D>,
    {
        match selector.strip_empty() {
            Selector::Any => CompiledSelector::Any,
            Selector::IntroducedBy(keys) => CompiledSelector::IntroducedBy {
                keys: keys.into_iter().collect(),
            },
            Selector::AcceptedBy { keys, baseline } => {
                let key_set: BTreeSet<K> = keys.into_iter().collect();

                // 1. For every trusted commit reachable from `head` that has at
                //    least one side parent (`parents[1..]`), record the exact
                //    set of commits reachable from its side parents so `holds`
                //    can be checked per fold commit.
                let head_ancestors = self.reachable_from(head);
                let mut folds = BTreeMap::new();
                for commit in &head_ancestors {
                    let is_trusted_fold = self
                        .signer(commit)
                        .is_some_and(|signer| !signer.is_empty_key() && key_set.contains(signer));
                    if !is_trusted_fold {
                        continue;
                    }
                    let sides = self.parents(commit);
                    if sides.len() <= 1 {
                        continue;
                    }
                    let mut side_ancestors = BTreeSet::new();
                    let mut stack: Vec<D> = sides[1..].to_vec();
                    while let Some(current) = stack.pop() {
                        if !side_ancestors.insert(current.clone()) {
                            continue;
                        }
                        for parent in self.parents(&current) {
                            if !side_ancestors.contains(parent) {
                                stack.push(parent.clone());
                            }
                        }
                    }
                    folds.insert(commit.clone(), side_ancestors);
                }

                // 2. Collect commits directly signed by `key_set` on the
                //    first-parent line of `baseline`, if resolved.
                let mut direct = BTreeSet::new();
                if let Some(baseline_head) = baseline.as_deref().and_then(resolve) {
                    let mut visited = BTreeSet::new();
                    let mut current = baseline_head;
                    while visited.insert(current.clone()) {
                        if self
                            .signer(&current)
                            .is_some_and(|s| !s.is_empty_key() && key_set.contains(s))
                        {
                            direct.insert(current.clone());
                        }
                        let Some(first_parent) = self.parents(&current).first() else {
                            break;
                        };
                        current = first_parent.clone();
                    }
                }

                CompiledSelector::AcceptedBy {
                    keys: key_set,
                    folds,
                    direct,
                }
            }
        }
    }

    /// Evaluates `selector` on a single `origin` at `head` with `holds`
    /// (`Terrane.Trust.Selector.admits`).
    #[must_use]
    pub fn admits_with_holds<R, H>(
        &self,
        selector: &Selector<K>,
        resolve: R,
        head: &D,
        holds: H,
        origin: &Origin<D>,
    ) -> bool
    where
        R: Fn(&[Vec<u8>]) -> Option<D>,
        H: Fn(&D) -> bool,
    {
        let compiled = self.compile_selector(selector, resolve, head);
        compiled.admits_with_holds(self, origin, holds)
    }

    /// Evaluates `selector` on a single `origin` at `head` assuming `holds = |_| true`.
    #[must_use]
    pub fn admits<R>(
        &self,
        selector: &Selector<K>,
        resolve: R,
        head: &D,
        origin: &Origin<D>,
    ) -> bool
    where
        R: Fn(&[Vec<u8>]) -> Option<D>,
    {
        self.admits_with_holds(selector, resolve, head, |_| true, origin)
    }
}

/// Filters a directory listing by trust provenance, preserving order
/// (`Terrane.Trust.viewItems`).
#[must_use]
pub fn view_items<Name, Entry, D, P, O>(
    passes: P,
    origin_of: O,
    items: Vec<(Name, Entry)>,
) -> Vec<(Name, Entry)>
where
    P: Fn(&Origin<D>) -> bool,
    O: Fn(&Name) -> Option<Origin<D>>,
{
    items
        .into_iter()
        .filter(|(name, _)| origin_of(name).is_some_and(|origin| passes(&origin)))
        .collect()
}
