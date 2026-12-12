//! Verified commit stores, path-level blame, entry-presence fold checks, and
//! bottom-up filtered tree views (`Terrane.Trust.View`).
//!
//! [`VerifiedCommitStore`] and [`verified_store`] verify every commit's
//! canonical ID, signature via [`SignatureScheme`], non-empty signer key, and
//! entire reachable ancestry before exposing the commit graph to trust
//! selectors. [`tree_view`] pairs [`blame_origin`] with [`holds_at`] so a
//! trusted fold commit vouches only for entries actually present in its own
//! tree. [`view_tree`] filters a canonical [`Node`] bottom up in a single pass,
//! preserving raw UTF-8 path bytes verbatim.

use std::collections::{BTreeMap, BTreeSet};

use terrane_core::base::Digest;
use terrane_core::history::{Commit, History};
use terrane_core::tree::Node;
use terrane_format::commit::{SignatureScheme, StoredCommit, commit_id, verify_commit};

use crate::error::TrustError;
use crate::trust::{Origin, Selector, TrustHistory};

/// Commit store that enforces cryptographic signature verification and
/// non-empty signer keys on every inserted commit (`Terrane.Trust.Verified`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedCommitStore<T, D = Digest> {
    history: History<T, D>,
}

impl<T, D: Ord> Default for VerifiedCommitStore<T, D> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T, D: Ord> VerifiedCommitStore<T, D> {
    /// Creates an empty verified commit store.
    #[must_use]
    pub fn new() -> Self {
        Self {
            history: History::new(),
        }
    }

    /// Returns a read-only view of the underlying verified commit [`History`].
    #[must_use]
    pub const fn history(&self) -> &History<T, D> {
        &self.history
    }

    /// Returns the number of verified commits stored.
    #[must_use]
    pub fn len(&self) -> usize {
        self.history.len()
    }

    /// Returns whether no commits are stored.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.history.is_empty()
    }

    /// Looks up a verified commit by ID.
    #[must_use]
    pub fn get(&self, id: &D) -> Option<&Commit<T, D>> {
        self.history.get(id)
    }
}

impl<T> VerifiedCommitStore<T, Digest> {
    /// Verifies `commit`'s canonical commit ID and signature using `scheme`
    /// (projecting `commit.tree` with `tree_id`) and inserts it under `id` if
    /// valid and addable.
    ///
    /// # Errors
    ///
    /// Returns [`TrustError::EmptySigner`] if `commit.signer` is empty,
    /// [`TrustError::CommitIdMismatch`] if `commit_id(&wire)` does not equal
    /// `id`, [`TrustError::InvalidSignature`] if `verify_commit` returns
    /// `false`, [`TrustError::Format`] if preimage encoding fails, or
    /// [`TrustError::InvalidHistoryEntry`] if `id` is already present or any
    /// parent is missing.
    pub fn insert_verified<S, F>(
        &mut self,
        scheme: &S,
        tree_id: F,
        id: Digest,
        commit: Commit<T, Digest>,
    ) -> Result<(), TrustError>
    where
        S: SignatureScheme,
        F: FnOnce(&T) -> Result<Digest, TrustError>,
    {
        if commit.signer.is_empty() {
            return Err(TrustError::EmptySigner);
        }
        let wire_tree = tree_id(&commit.tree)?;
        let wire = StoredCommit {
            tree: wire_tree,
            parents: commit.parents.clone(),
            author: commit.author.clone(),
            time: commit.time,
            message: commit.message.clone(),
            token: commit.token,
            signer: commit.signer.clone(),
            signature: commit.signature.clone(),
        };
        if commit_id(&wire)? != id {
            return Err(TrustError::CommitIdMismatch);
        }
        if !verify_commit(scheme, &wire)? {
            return Err(TrustError::InvalidSignature);
        }
        self.history
            .add(id, commit)
            .map_err(|_| TrustError::InvalidHistoryEntry)
    }

    /// Builds a [`TrustHistory`] over the verified commits reachable from `head`.
    #[must_use]
    pub fn trust_history_for(&self, head: &Digest) -> TrustHistory<Digest, Vec<u8>> {
        trust_history_from_ancestors(&self.history, head)
    }
}

impl VerifiedCommitStore<Digest, Digest> {
    /// Verifies and inserts a wire-level [`StoredCommit`].
    ///
    /// # Errors
    ///
    /// Returns [`TrustError`] if the signer is empty, the signature is invalid,
    /// or the history rejects the commit.
    pub fn insert_stored<S: SignatureScheme>(
        &mut self,
        scheme: &S,
        id: Digest,
        commit: StoredCommit,
    ) -> Result<(), TrustError> {
        self.insert_verified(scheme, |tree| Ok(*tree), id, commit)
    }
}

/// Returns whether a single raw commit stored at `id` has a non-empty signer,
/// hashes to `id`, is wire-representable, and verifies under `scheme`
/// (`Terrane.Trust.commitVerified`).
#[must_use]
pub fn commit_verified<T, S, F>(
    scheme: &S,
    tree_id: &F,
    id: &Digest,
    commit: &Commit<T, Digest>,
) -> bool
where
    S: SignatureScheme,
    F: Fn(&T) -> Result<Digest, TrustError>,
{
    if commit.signer.is_empty() {
        return false;
    }
    let Ok(wire_tree) = tree_id(&commit.tree) else {
        return false;
    };
    let wire = StoredCommit {
        tree: wire_tree,
        parents: commit.parents.clone(),
        author: commit.author.clone(),
        time: commit.time,
        message: commit.message.clone(),
        token: commit.token,
        signer: commit.signer.clone(),
        signature: commit.signature.clone(),
    };
    commit_id(&wire).is_ok_and(|computed| computed == *id)
        && verify_commit(scheme, &wire).unwrap_or(false)
}

/// Memoized DFS computing the exact minimum verification depth (`1`-based:
/// `1` for a root commit, `1 + max(parent_depths)` for a commit with parents),
/// returning `None` if `id` or any reachable ancestor is missing, fails
/// [`commit_verified`], lies on a cycle, or has depth exceeding `max_depth`.
fn min_verified_depth<T, S, F>(
    scheme: &S,
    tree_id: &F,
    raw: &BTreeMap<Digest, Commit<T, Digest>>,
    max_depth: usize,
    id: &Digest,
    visiting: &mut BTreeSet<Digest>,
    memo: &mut BTreeMap<Digest, Option<usize>>,
) -> Option<usize>
where
    S: SignatureScheme,
    F: Fn(&T) -> Result<Digest, TrustError>,
{
    if max_depth == 0 {
        return None;
    }
    if let Some(&cached) = memo.get(id) {
        return cached.filter(|&d| d <= max_depth);
    }
    if !visiting.insert(*id) {
        return None;
    }

    let result = (|| {
        let commit = raw.get(id)?;
        if !commit_verified(scheme, tree_id, id, commit) {
            return None;
        }
        let mut max_parent = 0usize;
        for parent in &commit.parents {
            let pd = min_verified_depth(
                scheme,
                tree_id,
                raw,
                max_depth.saturating_sub(1),
                parent,
                visiting,
                memo,
            )?;
            max_parent = max_parent.max(pd);
        }
        let depth = max_parent.checked_add(1)?;
        (depth <= max_depth).then_some(depth)
    })();

    visiting.remove(id);
    // Cache only results that are independent of remaining call-site depth
    // (a valid exact depth, or a failure observed at the top-level budget).
    if let Some(d) = result {
        memo.insert(*id, Some(d));
    }
    result
}

/// Returns whether `id` and every ancestor reachable from `id` within `fuel`
/// steps exist in `raw` and pass [`commit_verified`]
/// (`Terrane.Trust.allAncestorsVerified`).
///
/// Exhausting `fuel` (`0`) fails closed (`false`), rejecting cyclic or overly
/// deep graphs.
#[must_use]
pub fn all_ancestors_verified<T, S, F>(
    scheme: &S,
    tree_id: &F,
    raw: &BTreeMap<Digest, Commit<T, Digest>>,
    fuel: usize,
    id: &Digest,
) -> bool
where
    S: SignatureScheme,
    F: Fn(&T) -> Result<Digest, TrustError>,
{
    let mut visiting = BTreeSet::new();
    let mut memo = BTreeMap::new();
    min_verified_depth(scheme, tree_id, raw, fuel, id, &mut visiting, &mut memo).is_some()
}

/// Filters a raw commit map to keep only commits whose signer is non-empty,
/// whose wire ID matches their slot, whose signature verifies under `scheme`,
/// and whose entire ancestry within `fuel` steps also verifies
/// (`Terrane.Trust.verifiedStore`).
#[must_use]
pub fn verified_store<T: Clone, S, F>(
    scheme: &S,
    tree_id: F,
    raw: &BTreeMap<Digest, Commit<T, Digest>>,
    fuel: usize,
) -> VerifiedCommitStore<T, Digest>
where
    S: SignatureScheme,
    F: Fn(&T) -> Result<Digest, TrustError>,
{
    // Compute verified commits and their exact minimum verification depth in
    // one memoized O(V + E) pass so parents are always inserted before children.
    let mut memo: BTreeMap<Digest, Option<usize>> = BTreeMap::new();
    let mut visiting: BTreeSet<Digest> = BTreeSet::new();
    let mut ranked: Vec<(usize, Digest)> = Vec::new();
    for id in raw.keys() {
        let depth = min_verified_depth(scheme, &tree_id, raw, fuel, id, &mut visiting, &mut memo);
        if let Some(d) = depth {
            ranked.push((d, *id));
        } else {
            memo.insert(*id, None);
        }
    }
    ranked.sort();

    let mut store = VerifiedCommitStore::new();
    for (_, id) in ranked {
        if let Some(commit) = raw.get(&id) {
            let _ = store.history.add(id, commit.clone());
        }
    }
    store
}

/// Projects the ancestors of `head` in `history` into a [`TrustHistory`]
/// (`Terrane.Trust.ofStore`).
#[must_use]
pub fn trust_history_from_ancestors<T, D: Clone + Ord>(
    history: &History<T, D>,
    head: &D,
) -> TrustHistory<D, Vec<u8>> {
    let mut out = TrustHistory::new();
    for id in history.ancestors(head) {
        if let Some(commit) = history.get(&id) {
            out.insert(id, commit.signer.clone(), commit.parents.clone());
        }
    }
    out
}

/// Strips a directory node's children so blame compares directories by kind
/// alone (`Terrane.Trust.shallow`).
#[must_use]
pub fn shallow(node: &Node) -> Node {
    match node {
        Node::Dir(_) => Node::Dir(Vec::new()),
        leaf => leaf.clone(),
    }
}

/// Returns the shallow node at `path` within `root` (`Terrane.Trust.entryAt`).
#[must_use]
pub fn entry_at(root: &Node, path: &[Vec<u8>]) -> Option<Node> {
    root.lookup(path).map(shallow)
}

/// Returns whether commit `fold`'s tree holds the exact same shallow entry at
/// `path` as `head`'s tree (`Terrane.Trust.holdsAt`).
#[must_use]
pub fn holds_at<D: Clone + Ord>(
    history: &History<Node, D>,
    head: &D,
    path: &[Vec<u8>],
    fold: &D,
) -> bool {
    let fold_val = history.get(fold).and_then(|c| entry_at(&c.tree, path));
    let head_val = history.get(head).and_then(|c| entry_at(&c.tree, path));
    fold_val == head_val
}

/// Computes the full blame provenance ([`Origin`]) of `path` at `head`
/// (`Terrane.Trust.origin`).
///
/// Each parent check performs an O(depth) `entry_at(&parent.tree, path)`
/// lookup rather than comparing full trees.
#[must_use]
pub fn blame_origin<D: Clone + Ord>(
    history: &History<Node, D>,
    head: &D,
    path: &[Vec<u8>],
) -> Option<Origin<D>> {
    let head_commit = history.get(head)?;
    let target_value = entry_at(&head_commit.tree, path)?;

    let mut current = head.clone();
    let mut carried_by = Vec::new();
    let mut visited = BTreeSet::new();
    visited.insert(current.clone());

    while let Some(commit) = history.get(&current) {
        let Some((first, others)) = commit.parents.split_first() else {
            break;
        };

        let holds = |id: &D| -> bool {
            history
                .get(id)
                .and_then(|parent| entry_at(&parent.tree, path))
                .is_some_and(|val| val == target_value)
        };

        if holds(first) && visited.insert(first.clone()) {
            current = first.clone();
            continue;
        }

        if let Some(parent) = others.iter().find(|p| holds(p))
            && visited.insert(parent.clone())
        {
            carried_by.push(current);
            current = parent.clone();
            continue;
        }

        break;
    }

    Some(Origin {
        introduced: current,
        carried_by,
    })
}

/// Computes blame origins for every path in `head`'s tree by traversing the
/// tree and evaluating [`blame_origin`] at each path.
#[must_use]
pub fn blame_tree_origins<D: Clone + Ord>(
    history: &History<Node, D>,
    head: &D,
) -> BTreeMap<Vec<Vec<u8>>, Origin<D>> {
    let mut out = BTreeMap::new();
    let Some(commit) = history.get(head) else {
        return out;
    };
    let mut path = Vec::new();
    collect_path_origins(history, head, &commit.tree, &mut path, &mut out);
    out
}

fn collect_path_origins<D: Clone + Ord>(
    history: &History<Node, D>,
    head: &D,
    node: &Node,
    path: &mut Vec<Vec<u8>>,
    out: &mut BTreeMap<Vec<Vec<u8>>, Origin<D>>,
) {
    if let Some(origin) = blame_origin(history, head, path) {
        out.insert(path.clone(), origin);
    }
    if let Node::Dir(entries) = node {
        for (name, child) in entries {
            path.push(name.clone());
            collect_path_origins(history, head, child, path, out);
            path.pop();
        }
    }
}

/// Bottom-up node filter evaluating each directory's children once
/// (`Terrane.Trust.filterNode`).
///
/// Files and symlinks are retained if and only if `keep(path)` is `true`.
/// Directories are retained if `keep(path)` is `true` OR at least one child
/// beneath them is retained.
#[must_use]
pub fn filter_node<F>(keep: &F, path: &mut Vec<Vec<u8>>, node: &Node) -> Option<Node>
where
    F: Fn(&[Vec<u8>]) -> bool,
{
    match node {
        Node::Dir(entries) => {
            // Single evaluation of `filter_entries` per directory avoids O(2^depth) blowup.
            let kept = filter_entries(keep, path, entries);
            if kept.is_empty() && !keep(path) {
                None
            } else {
                Some(Node::Dir(kept))
            }
        }
        Node::File {
            executable,
            size,
            content,
        } => {
            if keep(path) {
                Some(Node::File {
                    executable: *executable,
                    size: *size,
                    content: *content,
                })
            } else {
                None
            }
        }
        Node::Symlink(target) => {
            if keep(path) {
                Some(Node::Symlink(target.clone()))
            } else {
                None
            }
        }
    }
}

/// Filters directory entries in canonical order (`Terrane.Trust.filterEntries`).
#[must_use]
pub fn filter_entries<F>(
    keep: &F,
    path: &mut Vec<Vec<u8>>,
    entries: &[(Vec<u8>, Node)],
) -> Vec<(Vec<u8>, Node)>
where
    F: Fn(&[Vec<u8>]) -> bool,
{
    let mut kept = Vec::new();
    for (name, child) in entries {
        path.push(name.clone());
        let shown = filter_node(keep, path, child);
        path.pop();
        if let Some(node) = shown {
            kept.push((name.clone(), node));
        }
    }
    kept
}

/// Computes the filtered canonical tree view (`Terrane.Trust.viewTree`).
///
/// The root is always present: if nothing passes, returns an empty directory.
#[must_use]
pub fn view_tree<F>(keep: F, root: &Node) -> Node
where
    F: Fn(&[Vec<u8>]) -> bool,
{
    let mut path = Vec::new();
    filter_node(&keep, &mut path, root).unwrap_or_else(|| Node::Dir(Vec::new()))
}

/// Computes the trust-filtered tree view of commit `head` from a
/// [`VerifiedCommitStore`] (`Terrane.Trust.treeView`).
///
/// Evaluates [`holds_at`] per path so a trusted fold commit vouches only for
/// entries actually present in its own tree.
#[must_use]
pub fn tree_view<R>(
    store: &VerifiedCommitStore<Node, Digest>,
    resolve: R,
    selector: &Selector<Vec<u8>>,
    head: &Digest,
) -> Option<Node>
where
    R: Fn(&[Vec<u8>]) -> Option<Digest>,
{
    let commit = store.get(head)?;
    let cleaned = selector.strip_empty();
    if matches!(cleaned, Selector::Any) {
        return Some(commit.tree.clone());
    }

    let trust_history = store.trust_history_for(head);
    let compiled = trust_history.compile_selector(&cleaned, resolve, head);
    Some(view_tree(
        |path| {
            blame_origin(store.history(), head, path).is_some_and(|origin| {
                compiled.admits_with_holds(&trust_history, &origin, |fold| {
                    holds_at(store.history(), head, path, fold)
                })
            })
        },
        &commit.tree,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use terrane_core::base::ContentRef;
    use terrane_format::commit::{Ed25519StrictScheme, sign_commit};
    use terrane_format::tree_id::root_id;

    fn file_node(byte: u8) -> Node {
        Node::File {
            executable: false,
            size: 1,
            content: ContentRef::Inline(Digest::new([byte; 32])),
        }
    }

    fn make_signed_commit(
        secret: &[u8; 32],
        tree: Node,
        parents: Vec<Digest>,
    ) -> (Digest, Commit<Node, Digest>) {
        let scheme = Ed25519StrictScheme;
        let Ok(tree_digest) = root_id(&tree) else {
            panic!("root_id");
        };
        let unsigned = StoredCommit {
            tree: tree_digest,
            parents: parents.clone(),
            author: "author".to_owned(),
            time: 100,
            message: "msg".to_owned(),
            token: Digest::new([0xAA; 32]),
            signer: Vec::new(),
            signature: Vec::new(),
        };
        let Ok(signed_wire) = sign_commit(&scheme, secret, &unsigned) else {
            panic!("sign_commit");
        };
        let Ok(id) = terrane_format::commit::commit_id(&signed_wire) else {
            panic!("commit_id");
        };
        let commit = Commit {
            tree,
            parents,
            author: signed_wire.author,
            time: signed_wire.time,
            message: signed_wire.message,
            token: signed_wire.token,
            signer: signed_wire.signer,
            signature: signed_wire.signature,
        };
        (id, commit)
    }

    #[test]
    fn verified_store_rejects_forged_commits_and_untrusted_rollback() {
        let scheme = Ed25519StrictScheme;
        let alice = [0x11u8; 32];
        let mallory = [0x99u8; 32];
        let Ok(alice_pk) = scheme.public_key(&alice) else {
            panic!("alice pk");
        };

        let t1_tree = Node::Dir(vec![
            (b"README".to_vec(), file_node(1)),
            (b"vuln".to_vec(), file_node(3)),
        ]);
        let (t1_id, t1) = make_signed_commit(&alice, t1_tree, vec![]);

        let t2_tree = Node::Dir(vec![
            (b"README".to_vec(), file_node(1)),
            (b"safe".to_vec(), file_node(2)),
        ]);
        let (t2_id, t2) = make_signed_commit(&alice, t2_tree, vec![t1_id]);

        // Untrusted merge by Mallory resurrecting `vuln` from t1 past t2.
        let u_tree = Node::Dir(vec![
            (b"README".to_vec(), file_node(1)),
            (b"safe".to_vec(), file_node(2)),
            (b"vuln".to_vec(), file_node(3)),
        ]);
        let (u_id, u) = make_signed_commit(&mallory, u_tree, vec![t2_id, t1_id]);

        let mut store = VerifiedCommitStore::new();
        assert_eq!(
            store.insert_verified(&scheme, |n| Ok(root_id(n)?), t1_id, t1.clone()),
            Ok(())
        );
        assert_eq!(
            store.insert_verified(&scheme, |n| Ok(root_id(n)?), t2_id, t2.clone()),
            Ok(())
        );

        // Forged signer key on u fails verification (and mismatched commit ID fails first).
        let mut forged = u.clone();
        forged.signer = alice_pk.clone();
        assert_eq!(
            store.insert_verified(&scheme, |n| Ok(root_id(n)?), u_id, forged.clone()),
            Err(TrustError::CommitIdMismatch)
        );
        let Ok(forged_wire_tree) = root_id(&forged.tree) else {
            panic!("forged tree id");
        };
        let Ok(forged_id) = commit_id(&StoredCommit {
            tree: forged_wire_tree,
            parents: forged.parents.clone(),
            author: forged.author.clone(),
            time: forged.time,
            message: forged.message.clone(),
            token: forged.token,
            signer: forged.signer.clone(),
            signature: forged.signature.clone(),
        }) else {
            panic!("forged commit_id");
        };
        assert_eq!(
            store.insert_verified(&scheme, |n| Ok(root_id(n)?), forged_id, forged.clone()),
            Err(TrustError::InvalidSignature)
        );

        // `verified_store` filters forged commits out cleanly.
        let mut raw = BTreeMap::new();
        raw.insert(t1_id, t1);
        raw.insert(t2_id, t2);
        raw.insert(forged_id, forged);
        let filtered = verified_store(&scheme, |n| Ok(root_id(n)?), &raw, 8);
        assert!(filtered.get(&t1_id).is_some());
        assert!(filtered.get(&t2_id).is_some());
        assert!(filtered.get(&forged_id).is_none());

        assert_eq!(
            store.insert_verified(&scheme, |n| Ok(root_id(n)?), u_id, u),
            Ok(())
        );

        let selector = Selector::AcceptedBy {
            keys: vec![alice_pk, Vec::new()], // empty key is stripped
            baseline: Some(vec![b"heads".to_vec(), b"main".to_vec()]),
        };
        let resolve = |path: &[Vec<u8>]| {
            if path == [b"heads".to_vec(), b"main".to_vec()] {
                Some(t2_id)
            } else {
                None
            }
        };

        let Some(shown) = tree_view(&store, resolve, &selector, &u_id) else {
            panic!("tree_view");
        };
        assert!(shown.is_canonical());
        assert!(shown.lookup(&[b"README".to_vec()]).is_some());
        assert!(shown.lookup(&[b"safe".to_vec()]).is_some());
        assert!(shown.lookup(&[b"vuln".to_vec()]).is_none());
    }
}
