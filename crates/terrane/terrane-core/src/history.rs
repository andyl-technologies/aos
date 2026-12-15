//! Acyclic commit history, O(V + E) ancestry and merge-base algorithms, folding, and blame
//! (`Terrane.History`).
//!
//! A [`History`] enforces acyclicity structurally by accepting a commit only
//! when its ID is unused and all parent IDs are already present. Ancestry
//! walks and merge-base queries use visited sets to run in O(V + E) time even
//! on dense diamond DAGs.

use std::collections::{BTreeMap, BTreeSet};

use crate::base::Digest;

/// A commit record (`Terrane.History.Commit`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Commit<T, D = Digest> {
    /// Root tree recorded by this commit.
    pub tree: T,
    /// Ordered parent commit IDs (none for root, one for normal commit, `[target, fork]` for fold).
    pub parents: Vec<D>,
    /// Subject of the token that authored the commit.
    pub author: String,
    /// Committer-stated Unix timestamp in seconds.
    pub time: u64,
    /// Free-form commit message.
    pub message: String,
    /// Identifier of the authorization token held by the committer.
    pub token: D,
    /// Public key bytes that signed the commit.
    pub signer: Vec<u8>,
    /// Signature bytes over all other commit fields.
    pub signature: Vec<u8>,
}

/// Classification of the merge-base set between two commits (`Terrane.History.mergeBase?`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MergeBaseResult<D = Digest> {
    /// The two commits share no common ancestor.
    None,
    /// There is a single unique maximal common ancestor.
    Unique(D),
    /// Multiple incomparable maximal common ancestors exist (criss-cross history).
    Ambiguous(Vec<D>),
}

/// Result of folding a fork into a target (`Terrane.History.Folded`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Folded<T, D = Digest> {
    /// Unique merge base used for the three-way merge.
    pub base: D,
    /// Merged root tree.
    pub tree: T,
    /// Parents for the new fold commit: `[target, fork]`.
    pub parents: Vec<D>,
}

/// Failure returned by [`History::fold`] (`Terrane.History.FoldError`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FoldError<E, D = Digest> {
    /// Target and fork share no common ancestor.
    Unrelated,
    /// Target and fork have multiple maximal common ancestors.
    Ambiguous(Vec<D>),
    /// Target, fork, or the merge base is missing from the commit store.
    Unknown,
    /// The three-way tree merge reported a conflict.
    Conflict(E),
}

/// Provenance answer for a single path at a head commit (`Terrane.History.Blame`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Blame<D = Digest> {
    /// Ancestor commit (or head) that introduced the value (none of its parents hold it).
    pub introduced: D,
    /// Merges along the walked lineage that carried the value via a second or later parent, newest first.
    pub carried_by: Vec<D>,
}

/// Acyclic commit store mapping commit IDs to [`Commit`] records (`Terrane.History.History`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct History<T, D = Digest> {
    commits: BTreeMap<D, Commit<T, D>>,
}

impl<T, D: Ord> Default for History<T, D> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T, D: Ord> History<T, D> {
    /// Creates an empty commit history.
    #[must_use]
    pub fn new() -> Self {
        Self {
            commits: BTreeMap::new(),
        }
    }

    /// Returns the number of stored commits.
    #[must_use]
    pub fn len(&self) -> usize {
        self.commits.len()
    }

    /// Returns whether no commits are stored.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.commits.is_empty()
    }

    /// Looks up a stored commit by ID.
    #[must_use]
    pub fn get(&self, id: &D) -> Option<&Commit<T, D>> {
        self.commits.get(id)
    }

    /// Returns whether `id` is present in the store.
    #[must_use]
    pub fn contains(&self, id: &D) -> bool {
        self.commits.contains_key(id)
    }

    /// Returns whether `commit` can be added under `id` (`Terrane.History.Addable`):
    /// `id` must be unused and every listed parent must already be stored.
    #[must_use]
    pub fn is_addable(&self, id: &D, commit: &Commit<T, D>) -> bool {
        !self.commits.contains_key(id)
            && commit.parents.iter().all(|p| self.commits.contains_key(p))
    }

    /// Inserts `commit` under `id` if it satisfies [`Self::is_addable`].
    ///
    /// # Errors
    ///
    /// Returns `Err(id)` if `id` is already stored or any parent is missing.
    pub fn add(&mut self, id: D, commit: Commit<T, D>) -> Result<(), D> {
        if !self.is_addable(&id, &commit) {
            return Err(id);
        }
        self.commits.insert(id, commit);
        Ok(())
    }

    /// Builds a history by inserting commits in order (`Terrane.History.build`).
    ///
    /// # Errors
    ///
    /// Returns `Err(id)` naming the first commit that duplicates an existing ID
    /// or references a parent not yet stored.
    pub fn build<I>(commits: I) -> Result<Self, D>
    where
        I: IntoIterator<Item = (D, Commit<T, D>)>,
    {
        let mut history = Self::new();
        for (id, commit) in commits {
            history.add(id, commit)?;
        }
        Ok(history)
    }
}

impl<T, D: Clone + Ord> History<T, D> {
    /// Returns `start` and all of its ancestors in O(V + E) time using a visited set
    /// (`Terrane.History.ancestors`).
    #[must_use]
    pub fn ancestors(&self, start: &D) -> BTreeSet<D> {
        let mut visited = BTreeSet::new();
        let mut stack = Vec::new();

        visited.insert(start.clone());
        stack.push(start.clone());

        while let Some(current) = stack.pop() {
            if let Some(commit) = self.commits.get(&current) {
                for parent in &commit.parents {
                    if visited.insert(parent.clone()) {
                        stack.push(parent.clone());
                    }
                }
            }
        }

        visited
    }

    /// Returns whether `ancestor` is `descendant` or an ancestor of `descendant`
    /// in O(V + E) time (`Terrane.History.Reaches`).
    #[must_use]
    pub fn reaches(&self, ancestor: &D, descendant: &D) -> bool {
        if ancestor == descendant {
            return true;
        }

        let mut visited = BTreeSet::new();
        let mut stack = Vec::new();
        visited.insert(descendant.clone());
        stack.push(descendant.clone());

        while let Some(current) = stack.pop() {
            if let Some(commit) = self.commits.get(&current) {
                for parent in &commit.parents {
                    if parent == ancestor {
                        return true;
                    }
                    if visited.insert(parent.clone()) {
                        stack.push(parent.clone());
                    }
                }
            }
        }

        false
    }

    /// Returns whether `new` descends from `old` (`old` reaches `new`)
    /// (`Terrane.History.descends` / `Terrane.History.fastForward`).
    #[must_use]
    pub fn descends(&self, old: &D, new: &D) -> bool {
        self.reaches(old, new)
    }

    /// Computes all maximal common ancestors of `a` and `b` in O(V + E) time
    /// (`Terrane.History.mergeBases`).
    ///
    /// Because `History` is acyclic and any parent of a common ancestor is
    /// itself a common ancestor, a common ancestor is non-maximal if and only
    /// if it appears as a direct parent of another common ancestor.
    #[must_use]
    pub fn merge_bases(&self, a: &D, b: &D) -> Vec<D> {
        let ancestors_a = self.ancestors(a);
        let ancestors_b = self.ancestors(b);

        let common: BTreeSet<D> = ancestors_a.intersection(&ancestors_b).cloned().collect();
        let mut non_maximal = BTreeSet::new();

        for id in &common {
            if let Some(commit) = self.commits.get(id) {
                for parent in &commit.parents {
                    non_maximal.insert(parent.clone());
                }
            }
        }

        common.difference(&non_maximal).cloned().collect()
    }

    /// Classifies the merge-base set of `a` and `b` as none, unique, or ambiguous
    /// (`Terrane.History.mergeBase?`).
    #[must_use]
    pub fn merge_base(&self, a: &D, b: &D) -> MergeBaseResult<D> {
        let mut bases = self.merge_bases(a, b);
        match bases.len() {
            0 => MergeBaseResult::None,
            1 => {
                // `bases.len() == 1` guarantees `pop()` returns `Some`.
                if let Some(base) = bases.pop() {
                    MergeBaseResult::Unique(base)
                } else {
                    MergeBaseResult::None
                }
            }
            _ => MergeBaseResult::Ambiguous(bases),
        }
    }

    /// Folds `fork` onto `target` using `merge_fn(base, target, fork)`
    /// (`Terrane.History.fold`).
    ///
    /// # Errors
    ///
    /// Returns [`FoldError::Unrelated`] if there is no merge base,
    /// [`FoldError::Ambiguous`] if multiple merge bases exist,
    /// [`FoldError::Unknown`] if any commit is absent, or
    /// [`FoldError::Conflict`] if `merge_fn` fails.
    pub fn fold<E, F>(
        &self,
        merge_fn: F,
        target: &D,
        fork: &D,
    ) -> Result<Folded<T, D>, FoldError<E, D>>
    where
        F: FnOnce(&T, &T, &T) -> Result<T, E>,
    {
        match self.merge_base(target, fork) {
            MergeBaseResult::None => Err(FoldError::Unrelated),
            MergeBaseResult::Ambiguous(bases) => Err(FoldError::Ambiguous(bases)),
            MergeBaseResult::Unique(base) => {
                let (Some(base_commit), Some(target_commit), Some(fork_commit)) = (
                    self.commits.get(&base),
                    self.commits.get(target),
                    self.commits.get(fork),
                ) else {
                    return Err(FoldError::Unknown);
                };

                match merge_fn(&base_commit.tree, &target_commit.tree, &fork_commit.tree) {
                    Ok(tree) => Ok(Folded {
                        base,
                        tree,
                        parents: vec![target.clone(), fork.clone()],
                    }),
                    Err(detail) => Err(FoldError::Conflict(detail)),
                }
            }
        }
    }

    fn blame_from<V, F>(
        &self,
        entry_at: &F,
        path: &[Vec<u8>],
        target_value: &V,
        fuel: usize,
        c: &D,
    ) -> Blame<D>
    where
        V: PartialEq,
        F: Fn(&T, &[Vec<u8>]) -> Option<V>,
    {
        if fuel == 0 {
            return Blame {
                introduced: c.clone(),
                carried_by: Vec::new(),
            };
        }
        let Some(commit) = self.commits.get(c) else {
            return Blame {
                introduced: c.clone(),
                carried_by: Vec::new(),
            };
        };
        let Some((first, others)) = commit.parents.split_first() else {
            return Blame {
                introduced: c.clone(),
                carried_by: Vec::new(),
            };
        };

        let holds = |id: &D| -> bool {
            self.commits
                .get(id)
                .and_then(|parent| entry_at(&parent.tree, path))
                .is_some_and(|value| value == *target_value)
        };

        if holds(first) {
            let earlier = self.blame_from(entry_at, path, target_value, fuel - 1, first);
            if others.iter().all(|q| {
                holds(q) && self.blame_from(entry_at, path, target_value, fuel - 1, q) == earlier
            }) {
                earlier
            } else {
                let mut carried_by = Vec::with_capacity(earlier.carried_by.len() + 1);
                carried_by.push(c.clone());
                carried_by.extend(earlier.carried_by);
                Blame {
                    introduced: earlier.introduced,
                    carried_by,
                }
            }
        } else if let Some(parent) = others.iter().find(|p| holds(p)) {
            let earlier = self.blame_from(entry_at, path, target_value, fuel - 1, parent);
            let mut carried_by = Vec::with_capacity(earlier.carried_by.len() + 1);
            carried_by.push(c.clone());
            carried_by.extend(earlier.carried_by);
            Blame {
                introduced: earlier.introduced,
                carried_by,
            }
        } else {
            Blame {
                introduced: c.clone(),
                carried_by: Vec::new(),
            }
        }
    }

    /// Computes blame for `path` starting at `head` (`Terrane.History.blame`).
    ///
    /// Returns `None` if `head` is absent or `entry_at` returns `None` at `head`.
    /// Follows the first parent whenever it holds the same value; otherwise
    /// follows the first later parent holding the value and records the merge
    /// commit in `carried_by` (newest first).
    #[must_use]
    pub fn blame<V, F>(&self, entry_at: F, head: &D, path: &[Vec<u8>]) -> Option<Blame<D>>
    where
        V: PartialEq,
        F: Fn(&T, &[Vec<u8>]) -> Option<V>,
    {
        let target_value = self
            .commits
            .get(head)
            .and_then(|commit| entry_at(&commit.tree, path))?;

        Some(self.blame_from(&entry_at, path, &target_value, self.commits.len(), head))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn commit(tree: u32, parents: Vec<u32>) -> Commit<u32, u32> {
        Commit {
            tree,
            parents,
            author: String::new(),
            time: 0,
            message: String::new(),
            token: 0,
            signer: Vec::new(),
            signature: Vec::new(),
        }
    }

    #[test]
    fn criss_cross_merge_bases_and_fold() {
        let Ok(history) = History::build([
            (1, commit(1, vec![])),
            (2, commit(2, vec![1])),
            (3, commit(3, vec![1])),
            (4, commit(4, vec![2, 3])),
            (5, commit(5, vec![3, 2])),
        ]) else {
            panic!("build history");
        };

        assert_eq!(history.merge_bases(&4, &5), vec![2, 3]);
        assert_eq!(
            history.merge_base(&4, &5),
            MergeBaseResult::Ambiguous(vec![2, 3])
        );
        assert!(!history.descends(&4, &5));
        assert!(history.descends(&1, &5));

        let fold_result: Result<Folded<u32, u32>, FoldError<(), u32>> =
            history.fold(|_, _, _| Ok(99), &4, &5);
        assert_eq!(fold_result, Err(FoldError::Ambiguous(vec![2, 3])));
    }
}
