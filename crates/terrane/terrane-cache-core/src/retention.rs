//! Generic ranked retention sweeps, reclaimability, rebase-safe parentless
//! history-cut commit planning, and optimistic CAS write coalescing
//! (`Terrane.Cache.Retention`).

use std::collections::VecDeque;

use terrane_core::base::{ContentRef, Digest};
use terrane_core::history::{Commit, History};
use terrane_core::refs::{RefName, RefOutcome, RefRecord, RefTarget, RefWrite, retired_after};
use terrane_core::tree::Node;
use terrane_format::tree_id::root_id as tree_root_id;
use thiserror::Error;

use crate::layout::CacheContents;
use crate::side::{EntryPath, record_use};

/// Issues `delete(key)` for each key in order, skipping any refused delete
/// (`Terrane.Cache.Retention.sweep`).
///
/// Returns `(removed_keys, resulting_tree)`.
pub fn sweep<K, O, E, FA, FD>(
    mut apply: FA,
    mut delete: FD,
    keys: &[K],
    tree: &Node,
) -> (Vec<K>, Node)
where
    K: Clone,
    FA: FnMut(O, &Node) -> Result<Node, E>,
    FD: FnMut(&K) -> O,
{
    let mut removed = Vec::new();
    let mut current = tree.clone();

    for key in keys {
        if let Ok(next) = apply(delete(key), &current) {
            removed.push(key.clone());
            current = next;
        }
    }

    (removed, current)
}

/// Retains a cache tree by filtering `candidates` with `expired` and sweeping
/// them in order (`Terrane.Cache.Retention.retain`).
pub fn retain<K, O, E, FA, FD, FE>(
    apply: FA,
    delete: FD,
    mut expired: FE,
    candidates: &[K],
    tree: &Node,
) -> (Vec<K>, Node)
where
    K: Clone,
    FA: FnMut(O, &Node) -> Result<Node, E>,
    FD: FnMut(&K) -> O,
    FE: FnMut(&K) -> bool,
{
    let to_sweep: Vec<K> = candidates
        .iter()
        .filter(|key| expired(key))
        .cloned()
        .collect();
    sweep(apply, delete, &to_sweep, tree)
}

/// Surface contract required by ranked retention (`Terrane.Cache.Retention.Forgets`).
pub trait Forgets<C: CacheContents + ?Sized> {
    /// Entry key type enumerated and swept by retention.
    type Key: Clone + Eq;
    /// Surface write operation type.
    type Op;
    /// Surface refusal error type.
    type Error;

    /// Returns the delete operation for `key`.
    fn delete_op(&self, key: &Self::Key) -> Self::Op;

    /// Returns the sweep rank of `key` in `tree` (lower ranks are swept first).
    fn rank(&self, contents: &C, tree: &Node, key: &Self::Key) -> usize;

    /// Enumerates all candidate keys in `tree` in non-decreasing rank order.
    fn candidates(&self, contents: &C, tree: &Node) -> Vec<Self::Key>;

    /// Returns the canonical side-file path of `key`.
    fn entry_path(&self, key: &Self::Key) -> EntryPath;

    /// Applies `op` to `tree`.
    ///
    /// # Errors
    ///
    /// Returns [`Self::Error`] if the surface refuses the delete.
    fn apply(&self, contents: &mut C, op: Self::Op, tree: &Node) -> Result<Node, Self::Error>;
}

/// Returns whether any regular file in `tree` references `content`
/// (`Terrane.Cache.Retention.Holds`).
#[must_use]
pub fn holds(tree: &Node, content: &ContentRef) -> bool {
    let mut stack = vec![tree];
    while let Some(node) = stack.pop() {
        match node {
            Node::File { content: found, .. } => {
                if found == content {
                    return true;
                }
            }
            Node::Dir(entries) => {
                for (_, child) in entries {
                    stack.push(child);
                }
            }
            Node::Symlink(_) => {}
        }
    }
    false
}

/// Returns whether `content` is reclaimable across `roots` in `history`
/// (`Terrane.Cache.Retention.Reclaimable`).
///
/// A content reference is reclaimable iff no commit reachable from any commit
/// in `roots` has a tree holding `content`.
#[must_use]
pub fn is_reclaimable(history: &History<Node>, roots: &[Digest], content: &ContentRef) -> bool {
    for root in roots {
        for commit_id in history.ancestors(root) {
            if let Some(commit) = history.get(&commit_id)
                && holds(&commit.tree, content)
            {
                return false;
            }
        }
    }
    true
}

/// Failure returned by retention planning, rebasing, or CAS write coalescing.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum RetentionError {
    /// `.terrane/used` was present and corrupt; retention aborted fail-closed.
    #[error("corrupt .terrane/used side file; aborting fail-closed")]
    CorruptSideFile,

    /// The ref was absent when a retention history cut required an existing head.
    #[error("target ref is absent")]
    MissingRef,

    /// The target ref's current record was fenced, invalid, or had a bad name.
    #[error("ref compare-and-swap rejected with {0:?}")]
    RefRejected(RefOutcome),

    /// Optimistic CAS retry limit was exhausted under contention.
    #[error("exceeded maximum CAS retries ({attempts})")]
    RetriesExhausted {
        /// Number of CAS attempts performed.
        attempts: usize,
    },

    /// Failed to compute the Merkle tree digest required to sign a commit.
    #[error("failed to encode tree root digest: {0}")]
    TreeEncoding(String),
}

fn sign_node_commit<S>(commit: &mut Commit<Node>, sign: &S) -> Result<(), RetentionError>
where
    S: Fn(&Commit<Digest>) -> Vec<u8>,
{
    let tree_digest =
        tree_root_id(&commit.tree).map_err(|err| RetentionError::TreeEncoding(err.to_string()))?;
    let digest_commit = Commit {
        tree: tree_digest,
        parents: commit.parents.clone(),
        author: commit.author.clone(),
        time: commit.time,
        message: commit.message.clone(),
        token: commit.token,
        signer: commit.signer.clone(),
        signature: Vec::new(),
    };
    commit.signature = sign(&digest_commit);
    Ok(())
}

/// A concurrent surface write or use-mark batch observed while rebasing a
/// parentless retention commit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConcurrentWrite<Op> {
    /// A surface mutation that arrived after the retention base head.
    SurfaceOp(Op),
    /// A batch of use marks recorded after the retention base head.
    UseMarks(Vec<(EntryPath, u64)>),
}

/// Planned parentless retention commit and its compare-and-swap ref write.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParentlessRetentionPlan<K> {
    /// Expected head record before the history cut.
    pub expected: RefRecord,
    /// Parentless root commit (`parents.is_empty()`).
    pub commit: Commit<Node>,
    /// Content-addressed commit identifier computed by the caller's commit hasher.
    pub commit_id: Digest,
    /// Compare-and-swap ref write with `descends: false` so the replaced head
    /// is properly recorded in `retired`.
    pub ref_write: RefWrite,
    /// Entry keys removed by the sweep.
    pub removed: Vec<K>,
    /// Number of concurrent operations replayed onto the squashed tree during
    /// rebasing.
    pub rebased_ops: usize,
}

/// Builds a parentless history-cut commit and non-descending [`RefWrite`] for
/// `squashed_tree` against `expected`.
///
/// The commit always has `parents = []` so earlier cache history becomes
/// unreachable once `expected`'s replaced head leaves the ref's `retired` list
/// (`Terrane.Cache.Retention.cut_reclaims`).
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn plan_parentless_retention<K, H>(
    ref_name: RefName,
    expected: RefRecord,
    squashed_tree: Node,
    removed: Vec<K>,
    author: String,
    message: String,
    token: Digest,
    signer: Vec<u8>,
    signature: Vec<u8>,
    now: u64,
    retire_delay: u64,
    fence: Option<u64>,
    hash_commit: H,
) -> ParentlessRetentionPlan<K>
where
    H: FnOnce(&Commit<Node>) -> Digest,
{
    let commit = Commit {
        tree: squashed_tree,
        parents: Vec::new(),
        author,
        time: now,
        message,
        token,
        signer,
        signature,
    };
    let commit_id = hash_commit(&commit);

    let provisional = RefWrite {
        name: ref_name.clone(),
        expected: Some(expected.clone()),
        new: RefRecord {
            target: RefTarget::Commit(commit_id),
            seq: expected.seq.saturating_add(1),
            epoch: expected.epoch,
            retired: Vec::new(),
        },
        fence,
        descends: false,
        now,
    };
    let retired = retired_after(retire_delay, Some(&expected), &provisional);

    let ref_write = RefWrite {
        name: ref_name,
        expected: Some(expected.clone()),
        new: RefRecord {
            target: RefTarget::Commit(commit_id),
            seq: expected.seq.saturating_add(1),
            epoch: expected.epoch,
            retired,
        },
        fence,
        descends: false,
        now,
    };

    ParentlessRetentionPlan {
        expected,
        commit,
        commit_id,
        ref_write,
        removed,
        rebased_ops: 0,
    }
}

/// Rebases a parentless retention plan onto a newer head record by replaying
/// `concurrent_writes` onto the squashed tree, re-signing the updated commit
/// via `sign`, and re-targeting the parentless [`RefWrite`].
///
/// Surface operations that succeed are folded into the squashed tree; refused
/// operations (e.g., an eviction of an already-swept key or duplicate key) are
/// safely skipped. Use-mark batches are merged via [`record_use`], failing
/// closed with [`RetentionError::CorruptSideFile`] if `.terrane/used` is
/// unreadable. `sign` is invoked after `plan.commit.tree`, `parents`, and
/// `time` are finalized so the rebased commit carries a cryptographically valid
/// signature over the new tree root digest.
///
/// # Errors
///
/// Returns [`RetentionError::CorruptSideFile`] if replaying a concurrent
/// use-mark batch encounters a corrupt `.terrane/used`, or
/// [`RetentionError::TreeEncoding`] if hashing the rebased tree fails.
#[allow(clippy::too_many_arguments)]
pub fn rebase_parentless_retention<K, Op, E, C, FA, S, H>(
    mut plan: ParentlessRetentionPlan<K>,
    current_head: RefRecord,
    concurrent_writes: &[ConcurrentWrite<Op>],
    contents: &mut C,
    mut apply_op: FA,
    now: u64,
    retire_delay: u64,
    sign: S,
    hash_commit: H,
) -> Result<ParentlessRetentionPlan<K>, RetentionError>
where
    C: CacheContents + ?Sized,
    FA: FnMut(&mut C, &Op, &Node) -> Result<Node, E>,
    S: Fn(&Commit<Digest>) -> Vec<u8>,
    H: FnOnce(&Commit<Node>) -> Digest,
{
    let mut rebased_tree = plan.commit.tree.clone();
    let mut rebased_ops = plan.rebased_ops;

    for write in concurrent_writes {
        match write {
            ConcurrentWrite::SurfaceOp(op) => {
                if let Ok(next) = apply_op(contents, op, &rebased_tree) {
                    rebased_tree = next;
                    rebased_ops += 1;
                }
            }
            ConcurrentWrite::UseMarks(batch) => {
                if !batch.is_empty() {
                    rebased_tree = record_use(contents, &rebased_tree, batch)
                        .ok_or(RetentionError::CorruptSideFile)?;
                    rebased_ops += 1;
                }
            }
        }
    }

    plan.commit.tree = rebased_tree;
    plan.commit.parents.clear();
    plan.commit.time = now;
    sign_node_commit(&mut plan.commit, &sign)?;
    let commit_id = hash_commit(&plan.commit);

    let provisional = RefWrite {
        name: plan.ref_write.name.clone(),
        expected: Some(current_head.clone()),
        new: RefRecord {
            target: RefTarget::Commit(commit_id),
            seq: current_head.seq.saturating_add(1),
            epoch: current_head.epoch,
            retired: Vec::new(),
        },
        fence: plan.ref_write.fence,
        descends: false,
        now,
    };
    let retired = retired_after(retire_delay, Some(&current_head), &provisional);

    plan.expected = current_head.clone();
    plan.commit_id = commit_id;
    plan.rebased_ops = rebased_ops;
    plan.ref_write = RefWrite {
        name: plan.ref_write.name,
        expected: Some(current_head.clone()),
        new: RefRecord {
            target: RefTarget::Commit(commit_id),
            seq: current_head.seq.saturating_add(1),
            epoch: current_head.epoch,
            retired,
        },
        fence: plan.ref_write.fence,
        descends: false,
        now,
    };

    Ok(plan)
}

/// Abstract compare-and-swap ref backend used by [`run_rebase_safe_retention`]
/// and [`CasWriteCoalescer`].
pub trait CasRefBackend<Op> {
    /// Returns the current ref record, its root tree, and any concurrent writes
    /// committed since `since_seq` (when `since_seq` is `Some`).
    fn read_head(
        &self,
        name: &RefName,
        since_seq: Option<u64>,
    ) -> Option<(RefRecord, Node, Vec<ConcurrentWrite<Op>>)>;

    /// Attempts to store `commit` under `commit_id` and atomically apply
    /// `ref_write`, returning the [`RefOutcome`].
    fn cas_commit(
        &mut self,
        commit_id: Digest,
        commit: Commit<Node>,
        write: RefWrite,
    ) -> RefOutcome;
}

/// Outcome of a committed parentless retention run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetentionOutcome<K> {
    /// Identifier of the published parentless retention commit.
    pub commit_id: Digest,
    /// Final committed ref record.
    pub record: RefRecord,
    /// Final published tree.
    pub tree: Node,
    /// Keys swept by retention.
    pub removed: Vec<K>,
    /// Number of CAS attempts taken before succeeding.
    pub attempts: usize,
    /// Total number of concurrent writes rebased onto the squashed tree.
    pub rebased_ops: usize,
}

/// Executes a rebase-safe parentless retention commit against `backend`.
///
/// 1. Reads the current head and runs `build_squashed(tree)` (returning `None`
///    on corrupt `.terrane/used`, aborting fail-closed).
/// 2. Signs and plans a parentless commit (`parents = []`) and non-descending
///    CAS write.
/// 3. On [`RefOutcome::Conflict`], re-reads the updated head and all concurrent
///    writes committed since the previous sequence number, replays them onto
///    the squashed tree via [`rebase_parentless_retention`] (re-signing the new
///    commit with `sign`), and retries CAS up to `max_retries`.
///
/// # Errors
///
/// Returns [`RetentionError`] if the ref is missing, `.terrane/used` is
/// corrupt, tree encoding fails, the CAS is rejected for a non-conflict reason,
/// or retries are exhausted.
#[allow(clippy::too_many_arguments)]
pub fn run_rebase_safe_retention<K, Op, E, C, B, FS, FA, S, H>(
    backend: &mut B,
    contents: &mut C,
    ref_name: RefName,
    author: String,
    message: String,
    token: Digest,
    signer: Vec<u8>,
    now: u64,
    retire_delay: u64,
    fence: Option<u64>,
    max_retries: usize,
    mut build_squashed: FS,
    mut apply_op: FA,
    sign: S,
    mut hash_commit: H,
) -> Result<RetentionOutcome<K>, RetentionError>
where
    C: CacheContents + ?Sized,
    B: CasRefBackend<Op>,
    FS: FnMut(&mut C, &Node) -> Option<(Vec<K>, Node)>,
    FA: FnMut(&mut C, &Op, &Node) -> Result<Node, E>,
    S: Fn(&Commit<Digest>) -> Vec<u8>,
    H: FnMut(&Commit<Node>) -> Digest,
{
    let (initial_record, initial_tree, _) = backend
        .read_head(&ref_name, None)
        .ok_or(RetentionError::MissingRef)?;
    let (removed, squashed_tree) =
        build_squashed(contents, &initial_tree).ok_or(RetentionError::CorruptSideFile)?;

    let initial_tree_digest = tree_root_id(&squashed_tree)
        .map_err(|err| RetentionError::TreeEncoding(err.to_string()))?;
    let initial_digest_commit = Commit {
        tree: initial_tree_digest,
        parents: Vec::new(),
        author: author.clone(),
        time: now,
        message: message.clone(),
        token,
        signer: signer.clone(),
        signature: Vec::new(),
    };
    let signature = sign(&initial_digest_commit);

    let mut plan = plan_parentless_retention(
        ref_name.clone(),
        initial_record,
        squashed_tree,
        removed,
        author,
        message,
        token,
        signer,
        signature,
        now,
        retire_delay,
        fence,
        &mut hash_commit,
    );

    let limit = max_retries.max(1);
    for attempt in 1..=limit {
        let outcome =
            backend.cas_commit(plan.commit_id, plan.commit.clone(), plan.ref_write.clone());
        match outcome {
            RefOutcome::Written => {
                return Ok(RetentionOutcome {
                    commit_id: plan.commit_id,
                    record: plan.ref_write.new,
                    tree: plan.commit.tree,
                    removed: plan.removed,
                    attempts: attempt,
                    rebased_ops: plan.rebased_ops,
                });
            }
            RefOutcome::Conflict => {
                if attempt == limit {
                    return Err(RetentionError::RetriesExhausted { attempts: attempt });
                }
                let last_seq = plan.expected.seq;
                let (next_record, _next_tree, concurrent) = backend
                    .read_head(&ref_name, Some(last_seq))
                    .ok_or(RetentionError::MissingRef)?;
                plan = rebase_parentless_retention(
                    plan,
                    next_record,
                    &concurrent,
                    contents,
                    &mut apply_op,
                    now,
                    retire_delay,
                    &sign,
                    &mut hash_commit,
                )?;
            }
            other => return Err(RetentionError::RefRejected(other)),
        }
    }

    Err(RetentionError::RetriesExhausted { attempts: limit })
}

/// Summary of one flushed batch from [`CasWriteCoalescer`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoalescedFlush<E> {
    /// Per-operation outcome in submission order (`Ok(())` if applied, `Err(e)`
    /// if the surface refused that operation).
    pub op_results: Vec<Result<(), E>>,
    /// Number of coalesced use-mark entries committed in the batch.
    pub use_marks_applied: usize,
    /// Resulting commit identifier if a ref CAS commit was performed (`None`
    /// when nothing mutated the tree).
    pub commit_id: Option<Digest>,
    /// Final committed ref record when a commit occurred.
    pub record: Option<RefRecord>,
    /// Number of CAS attempts executed.
    pub attempts: usize,
}

/// Batches concurrent surface writes and `.terrane/used` use marks into single
/// optimistic compare-and-swap commits with conflict retry.
///
/// Operations queued via [`Self::enqueue`] and use marks queued via
/// [`Self::enqueue_use_marks`] are drained in FIFO order up to `max_batch_size`
/// and committed together on one commit. If another writer advances the ref
/// first (`RefOutcome::Conflict`), the coalescer re-reads the new head,
/// re-applies the batch, and retries up to `max_retries`.
#[derive(Debug, Clone)]
pub struct CasWriteCoalescer<Op> {
    pending_ops: VecDeque<Op>,
    pending_marks: Vec<(EntryPath, u64)>,
    max_batch_size: usize,
    max_retries: usize,
}

impl<Op> CasWriteCoalescer<Op> {
    /// Creates a coalescer with the given batch limit and CAS retry budget.
    #[must_use]
    pub fn new(max_batch_size: usize, max_retries: usize) -> Self {
        Self {
            pending_ops: VecDeque::new(),
            pending_marks: Vec::new(),
            max_batch_size: max_batch_size.max(1),
            max_retries: max_retries.max(1),
        }
    }

    /// Enqueues a surface write operation for the next coalesced commit.
    pub fn enqueue(&mut self, op: Op) {
        self.pending_ops.push_back(op);
    }

    /// Enqueues a batch of `.terrane/used` `(path, timestamp)` marks.
    pub fn enqueue_use_marks(&mut self, marks: impl IntoIterator<Item = (EntryPath, u64)>) {
        self.pending_marks.extend(marks);
    }

    /// Returns the number of queued surface write operations.
    #[must_use]
    pub fn pending_ops_len(&self) -> usize {
        self.pending_ops.len()
    }

    /// Returns the number of queued use marks.
    #[must_use]
    pub fn pending_marks_len(&self) -> usize {
        self.pending_marks.len()
    }

    /// Commits up to `max_batch_size` queued writes plus all queued use marks
    /// atomically via optimistic CAS against `backend`, draining them **only**
    /// after the CAS write succeeds (or when every op in the batch is
    /// deterministically refused with no marks).
    ///
    /// On [`RefOutcome::Conflict`], the coalescer re-reads the latest head,
    /// re-applies the batch, re-signs the commit via `sign` after `next_tree`
    /// and `parents` are constructed, and retries up to `max_retries`. On any
    /// error (`CorruptSideFile`, `RefRejected`, `RetriesExhausted`,
    /// `TreeEncoding`), all pending operations and use marks remain intact in
    /// the queue so writes are never silently dropped.
    ///
    /// # Errors
    ///
    /// Returns [`RetentionError::CorruptSideFile`] if `.terrane/used` is
    /// corrupt when applying use marks, [`RetentionError::TreeEncoding`] if
    /// hashing the resulting tree fails, [`RetentionError::RefRejected`] on a
    /// non-conflict CAS failure, or [`RetentionError::RetriesExhausted`] if
    /// conflicts persist past `max_retries`.
    #[allow(clippy::too_many_arguments)]
    pub fn flush<E, C, B, FA, S, H>(
        &mut self,
        backend: &mut B,
        contents: &mut C,
        ref_name: RefName,
        author: String,
        message: String,
        token: Digest,
        signer: Vec<u8>,
        now: u64,
        retire_delay: u64,
        fence: Option<u64>,
        mut apply_op: FA,
        sign: S,
        mut hash_commit: H,
    ) -> Result<CoalescedFlush<E>, RetentionError>
    where
        C: CacheContents + ?Sized,
        B: CasRefBackend<Op>,
        FA: FnMut(&mut C, &Op, &Node) -> Result<Node, E>,
        S: Fn(&Commit<Digest>) -> Vec<u8>,
        H: FnMut(&Commit<Node>) -> Digest,
    {
        let batch_len = self.pending_ops.len().min(self.max_batch_size);
        let marks_len = self.pending_marks.len();

        if batch_len == 0 && marks_len == 0 {
            return Ok(CoalescedFlush {
                op_results: Vec::new(),
                use_marks_applied: 0,
                commit_id: None,
                record: None,
                attempts: 0,
            });
        }

        for attempt in 1..=self.max_retries {
            let head = backend.read_head(&ref_name, None);
            let (expected_record, base_tree, parents) = match head {
                Some((rec, tree, _)) => {
                    let parents = match rec.target {
                        RefTarget::Commit(id) => vec![id],
                        RefTarget::Deleted => Vec::new(),
                    };
                    (Some(rec), tree, parents)
                }
                None => (None, Node::empty_dir(), Vec::new()),
            };

            let mut next_tree = base_tree.clone();
            let mut results = Vec::with_capacity(batch_len);
            let mut any_accepted = false;

            for op in self.pending_ops.iter().take(batch_len) {
                match apply_op(contents, op, &next_tree) {
                    Ok(updated) => {
                        next_tree = updated;
                        results.push(Ok(()));
                        any_accepted = true;
                    }
                    Err(err) => results.push(Err(err)),
                }
            }

            if marks_len > 0 {
                next_tree = record_use(contents, &next_tree, &self.pending_marks[..marks_len])
                    .ok_or(RetentionError::CorruptSideFile)?;
                any_accepted = true;
            }

            if !any_accepted {
                // Every op in the batch was deterministically refused and there
                // were no marks to persist; drain the refused batch so callers
                // observe each error once.
                self.pending_ops.drain(..batch_len);
                return Ok(CoalescedFlush {
                    op_results: results,
                    use_marks_applied: 0,
                    commit_id: None,
                    record: expected_record,
                    attempts: attempt,
                });
            }

            let mut commit = Commit {
                tree: next_tree,
                parents: parents.clone(),
                author: author.clone(),
                time: now,
                message: message.clone(),
                token,
                signer: signer.clone(),
                signature: Vec::new(),
            };
            sign_node_commit(&mut commit, &sign)?;
            let commit_id = hash_commit(&commit);

            let (next_seq, next_epoch) = match &expected_record {
                Some(old) => (old.seq.saturating_add(1), old.epoch),
                None => (1, 0),
            };
            let descends = !parents.is_empty();

            let provisional = RefWrite {
                name: ref_name.clone(),
                expected: expected_record.clone(),
                new: RefRecord {
                    target: RefTarget::Commit(commit_id),
                    seq: next_seq,
                    epoch: next_epoch,
                    retired: Vec::new(),
                },
                fence,
                descends,
                now,
            };
            let retired = retired_after(retire_delay, expected_record.as_ref(), &provisional);
            let ref_write = RefWrite {
                name: ref_name.clone(),
                expected: expected_record,
                new: RefRecord {
                    target: RefTarget::Commit(commit_id),
                    seq: next_seq,
                    epoch: next_epoch,
                    retired,
                },
                fence,
                descends,
                now,
            };

            match backend.cas_commit(commit_id, commit, ref_write.clone()) {
                RefOutcome::Written => {
                    self.pending_ops.drain(..batch_len);
                    self.pending_marks.drain(..marks_len);
                    return Ok(CoalescedFlush {
                        op_results: results,
                        use_marks_applied: marks_len,
                        commit_id: Some(commit_id),
                        record: Some(ref_write.new),
                        attempts: attempt,
                    });
                }
                RefOutcome::Conflict => {
                    if attempt == self.max_retries {
                        return Err(RetentionError::RetriesExhausted { attempts: attempt });
                    }
                }
                other => return Err(RetentionError::RefRejected(other)),
            }
        }

        Err(RetentionError::RetriesExhausted {
            attempts: self.max_retries,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use terrane_core::base::Kind;
    use terrane_core::ident::object_id;
    use terrane_core::refs::check as check_ref_write;
    use terrane_format::commit::{
        Ed25519StrictScheme, SignatureScheme, sign_commit, verify_commit,
    };

    use super::*;
    use crate::layout::{InMemoryContents, file_at, set_entry};
    use crate::side::{SIDE_DIR, USED_FILE, side_of, used_at};

    fn test_signer_secret() -> [u8; 32] {
        [0x42u8; 32]
    }

    fn test_signer_public() -> Vec<u8> {
        let Ok(pk) = Ed25519StrictScheme.public_key(&test_signer_secret()) else {
            panic!("valid ed25519 secret");
        };
        pk
    }

    fn sign_test_commit(commit: &Commit<Digest>) -> Vec<u8> {
        let Ok(signed) = sign_commit(&Ed25519StrictScheme, &test_signer_secret(), commit) else {
            panic!("sign_commit must succeed");
        };
        signed.signature
    }

    fn verify_node_commit_signature(commit: &Commit<Node>) -> bool {
        let Ok(tree_digest) = tree_root_id(&commit.tree) else {
            return false;
        };
        let digest_commit = Commit {
            tree: tree_digest,
            parents: commit.parents.clone(),
            author: commit.author.clone(),
            time: commit.time,
            message: commit.message.clone(),
            token: commit.token,
            signer: commit.signer.clone(),
            signature: commit.signature.clone(),
        };
        verify_commit(&Ed25519StrictScheme, &digest_commit).unwrap_or(false)
    }

    #[derive(Clone)]
    struct TestOp {
        key: Vec<u8>,
        value: Vec<u8>,
    }

    struct MockBackend {
        retire_delay: u64,
        refs: BTreeMap<RefName, RefRecord>,
        commits: BTreeMap<Digest, Commit<Node>>,
        log: Vec<(u64, ConcurrentWrite<TestOp>)>,
        inject_conflict_once: Option<(RefName, TestOp)>,
    }

    impl MockBackend {
        fn new() -> Self {
            Self {
                retire_delay: 3600,
                refs: BTreeMap::new(),
                commits: BTreeMap::new(),
                log: Vec::new(),
                inject_conflict_once: None,
            }
        }

        fn apply_direct(
            &mut self,
            contents: &mut InMemoryContents,
            name: &RefName,
            op: TestOp,
            now: u64,
        ) {
            let (expected, base_tree, parents) = match self.refs.get(name).cloned() {
                Some(rec) => {
                    let tree = match rec.target {
                        RefTarget::Commit(id) => self
                            .commits
                            .get(&id)
                            .map(|c| c.tree.clone())
                            .unwrap_or_else(Node::empty_dir),
                        RefTarget::Deleted => Node::empty_dir(),
                    };
                    let parents = match rec.target {
                        RefTarget::Commit(id) => vec![id],
                        RefTarget::Deleted => Vec::new(),
                    };
                    (Some(rec), tree, parents)
                }
                None => (None, Node::empty_dir(), Vec::new()),
            };

            let next_tree = set_entry(&base_tree, b"data", &op.key, contents.file(&op.value));
            let commit = Commit {
                tree: next_tree,
                parents: parents.clone(),
                author: "concurrent".to_owned(),
                time: now,
                message: "concurrent write".to_owned(),
                token: Digest::ZERO,
                signer: Vec::new(),
                signature: Vec::new(),
            };
            let id = hash_test_commit(&commit);
            let seq = expected.as_ref().map_or(1, |r| r.seq + 1);
            let record = RefRecord {
                target: RefTarget::Commit(id),
                seq,
                epoch: 0,
                retired: Vec::new(),
            };
            self.commits.insert(id, commit);
            self.refs.insert(name.clone(), record);
            self.log.push((seq, ConcurrentWrite::SurfaceOp(op)));
        }
    }

    fn hash_test_commit(commit: &Commit<Node>) -> Digest {
        let mut buf = format!(
            "{}:{}:{}:{:?}",
            commit.author,
            commit.time,
            commit.parents.len(),
            commit.tree
        )
        .into_bytes();
        buf.extend_from_slice(commit.message.as_bytes());
        object_id(Kind::Commit, &buf)
    }

    impl CasRefBackend<TestOp> for MockBackend {
        fn read_head(
            &self,
            name: &RefName,
            since_seq: Option<u64>,
        ) -> Option<(RefRecord, Node, Vec<ConcurrentWrite<TestOp>>)> {
            let record = self.refs.get(name)?.clone();
            let tree = match record.target {
                RefTarget::Commit(id) => self.commits.get(&id)?.tree.clone(),
                RefTarget::Deleted => Node::empty_dir(),
            };
            let since = since_seq.unwrap_or(u64::MAX);
            let concurrent = self
                .log
                .iter()
                .filter(|(seq, _)| *seq > since)
                .map(|(_, w)| w.clone())
                .collect();
            Some((record, tree, concurrent))
        }

        fn cas_commit(
            &mut self,
            commit_id: Digest,
            commit: Commit<Node>,
            write: RefWrite,
        ) -> RefOutcome {
            if let Some((ref_name, injected)) = self.inject_conflict_once.take() {
                let mut temp_contents = InMemoryContents::new();
                // Populate temp_contents by directly inserting the injected write's bytes;
                // tests that inspect injected bytes share a content store via the closure below.
                self.apply_direct(&mut temp_contents, &ref_name, injected, write.now);
            }

            let current = self.refs.get(&write.name);
            let outcome = check_ref_write(self.retire_delay, current, &write);
            if outcome == RefOutcome::Written {
                self.commits.insert(commit_id, commit);
                self.refs.insert(write.name.clone(), write.new);
            }
            outcome
        }
    }

    #[test]
    fn cas_write_coalescer_batches_and_retries_on_conflict() {
        let Ok(ref_name) = RefName::parse("heads/cache") else {
            panic!("valid ref name");
        };
        let mut contents = InMemoryContents::new();
        let mut backend = MockBackend::new();
        backend.apply_direct(
            &mut contents,
            &ref_name,
            TestOp {
                key: b"k0".to_vec(),
                value: b"v0".to_vec(),
            },
            10,
        );

        // Inject one concurrent writer right before the first CAS attempt.
        backend.inject_conflict_once = Some((
            ref_name.clone(),
            TestOp {
                key: b"concurrent".to_vec(),
                value: b"cval".to_vec(),
            },
        ));
        let _ = contents.write(b"cval");

        let mut coalescer = CasWriteCoalescer::new(8, 4);
        coalescer.enqueue(TestOp {
            key: b"k1".to_vec(),
            value: b"v1".to_vec(),
        });
        coalescer.enqueue(TestOp {
            key: b"k2".to_vec(),
            value: b"v2".to_vec(),
        });
        coalescer.enqueue_use_marks([(vec![b"data".to_vec(), b"k0".to_vec()], 50)]);

        let Ok(flush) = coalescer.flush(
            &mut backend,
            &mut contents,
            ref_name.clone(),
            "gateway".to_owned(),
            "coalesced batch".to_owned(),
            Digest::ZERO,
            test_signer_public(),
            60,
            3600,
            None,
            |store, op, tree| {
                Ok::<Node, ()>(set_entry(tree, b"data", &op.key, store.file(&op.value)))
            },
            sign_test_commit,
            hash_test_commit,
        ) else {
            panic!("coalesced flush must succeed after retry");
        };

        assert_eq!(flush.attempts, 2);
        assert_eq!(flush.op_results, vec![Ok(()), Ok(())]);
        assert_eq!(flush.use_marks_applied, 1);
        assert_eq!(coalescer.pending_ops_len(), 0);
        assert_eq!(coalescer.pending_marks_len(), 0);
        if let Some(cid) = flush.commit_id
            && let Some(commit) = backend.commits.get(&cid)
        {
            assert!(
                verify_node_commit_signature(commit),
                "coalesced commit signature must verify over final tree and parents"
            );
        } else {
            panic!("coalesced commit must exist");
        }

        let Some((rec, tree, _)) = backend.read_head(&ref_name, None) else {
            panic!("head must exist");
        };
        assert_eq!(rec.seq, 3);
        assert_eq!(
            file_at(&contents, &tree, &[b"data".as_slice(), b"k1"]),
            Some(b"v1".to_vec())
        );
        assert_eq!(
            file_at(&contents, &tree, &[b"data".as_slice(), b"k2"]),
            Some(b"v2".to_vec())
        );
        assert_eq!(
            file_at(&contents, &tree, &[b"data".as_slice(), b"concurrent"]),
            Some(b"cval".to_vec())
        );
        let Some(side) = side_of(&contents, &tree) else {
            panic!("side file must decode");
        };
        assert_eq!(used_at(&side, &[b"data".to_vec(), b"k0".to_vec()]), 50);
    }

    #[test]
    fn cas_write_coalescer_preserves_pending_queues_on_failure() {
        struct FailingBackend {
            outcome: RefOutcome,
            corrupt_side: bool,
            corrupt_tree: Node,
        }

        impl CasRefBackend<TestOp> for FailingBackend {
            fn read_head(
                &self,
                _name: &RefName,
                _since_seq: Option<u64>,
            ) -> Option<(RefRecord, Node, Vec<ConcurrentWrite<TestOp>>)> {
                let tree = if self.corrupt_side {
                    self.corrupt_tree.clone()
                } else {
                    Node::empty_dir()
                };
                Some((
                    RefRecord {
                        target: RefTarget::Commit(Digest::ZERO),
                        seq: 1,
                        epoch: 0,
                        retired: Vec::new(),
                    },
                    tree,
                    Vec::new(),
                ))
            }

            fn cas_commit(
                &mut self,
                _commit_id: Digest,
                _commit: Commit<Node>,
                _write: RefWrite,
            ) -> RefOutcome {
                self.outcome
            }
        }

        let Ok(ref_name) = RefName::parse("heads/cache") else {
            panic!("valid ref name");
        };
        let mut contents = InMemoryContents::new();
        let corrupt_tree = set_entry(
            &Node::empty_dir(),
            SIDE_DIR,
            USED_FILE,
            contents.file(b"corrupt\n"),
        );

        let mut coalescer = CasWriteCoalescer::new(8, 2);
        coalescer.enqueue(TestOp {
            key: b"k1".to_vec(),
            value: b"v1".to_vec(),
        });
        coalescer.enqueue_use_marks([(vec![b"data".to_vec(), b"k1".to_vec()], 100)]);

        // 1. RetriesExhausted preserves both pending queues.
        let mut conflict_backend = FailingBackend {
            outcome: RefOutcome::Conflict,
            corrupt_side: false,
            corrupt_tree: corrupt_tree.clone(),
        };
        let res = coalescer.flush(
            &mut conflict_backend,
            &mut contents,
            ref_name.clone(),
            "gateway".to_owned(),
            "batch".to_owned(),
            Digest::ZERO,
            test_signer_public(),
            100,
            3600,
            None,
            |store, op, tree| {
                Ok::<Node, ()>(set_entry(tree, b"data", &op.key, store.file(&op.value)))
            },
            sign_test_commit,
            hash_test_commit,
        );
        assert_eq!(res, Err(RetentionError::RetriesExhausted { attempts: 2 }));
        assert_eq!(coalescer.pending_ops_len(), 1);
        assert_eq!(coalescer.pending_marks_len(), 1);

        // 2. RefRejected preserves both pending queues.
        let mut fenced_backend = FailingBackend {
            outcome: RefOutcome::Fenced,
            corrupt_side: false,
            corrupt_tree: corrupt_tree.clone(),
        };
        let res = coalescer.flush(
            &mut fenced_backend,
            &mut contents,
            ref_name.clone(),
            "gateway".to_owned(),
            "batch".to_owned(),
            Digest::ZERO,
            test_signer_public(),
            100,
            3600,
            None,
            |store, op, tree| {
                Ok::<Node, ()>(set_entry(tree, b"data", &op.key, store.file(&op.value)))
            },
            sign_test_commit,
            hash_test_commit,
        );
        assert_eq!(res, Err(RetentionError::RefRejected(RefOutcome::Fenced)));
        assert_eq!(coalescer.pending_ops_len(), 1);
        assert_eq!(coalescer.pending_marks_len(), 1);

        // 3. CorruptSideFile preserves both pending queues.
        let mut corrupt_backend = FailingBackend {
            outcome: RefOutcome::Written,
            corrupt_side: true,
            corrupt_tree,
        };
        let res = coalescer.flush(
            &mut corrupt_backend,
            &mut contents,
            ref_name,
            "gateway".to_owned(),
            "batch".to_owned(),
            Digest::ZERO,
            test_signer_public(),
            100,
            3600,
            None,
            |store, op, tree| {
                Ok::<Node, ()>(set_entry(tree, b"data", &op.key, store.file(&op.value)))
            },
            sign_test_commit,
            hash_test_commit,
        );
        assert_eq!(res, Err(RetentionError::CorruptSideFile));
        assert_eq!(coalescer.pending_ops_len(), 1);
        assert_eq!(coalescer.pending_marks_len(), 1);
    }

    #[test]
    fn rebase_safe_parentless_retention_preserves_concurrent_additions() {
        let Ok(ref_name) = RefName::parse("heads/cache") else {
            panic!("valid ref name");
        };
        let mut contents = InMemoryContents::new();
        let mut backend = MockBackend::new();
        backend.apply_direct(
            &mut contents,
            &ref_name,
            TestOp {
                key: b"old".to_vec(),
                value: b"expired".to_vec(),
            },
            10,
        );

        // Concurrent addition arrives while retention is computing its parentless cut.
        backend.inject_conflict_once = Some((
            ref_name.clone(),
            TestOp {
                key: b"fresh".to_vec(),
                value: b"keep-me".to_vec(),
            },
        ));
        let _ = contents.write(b"keep-me");

        let Ok(outcome) = run_rebase_safe_retention(
            &mut backend,
            &mut contents,
            ref_name.clone(),
            "retention".to_owned(),
            "parentless cut".to_owned(),
            Digest::ZERO,
            test_signer_public(),
            1000,
            3600,
            None,
            4,
            |_store, _tree| {
                // Sweep removes `old`, producing an empty tree before rebasing.
                Some((vec![b"old".to_vec()], Node::empty_dir()))
            },
            |store, op, tree| {
                Ok::<Node, ()>(set_entry(tree, b"data", &op.key, store.file(&op.value)))
            },
            sign_test_commit,
            hash_test_commit,
        ) else {
            panic!("rebase-safe retention must succeed");
        };

        assert_eq!(outcome.attempts, 2);
        assert_eq!(outcome.rebased_ops, 1);
        assert_eq!(outcome.removed, vec![b"old".to_vec()]);
        // Published commit is parentless, carries a valid Ed25519 signature over the
        // rebased tree, and retires the replaced head.
        let Some(commit) = backend.commits.get(&outcome.commit_id) else {
            panic!("published commit must exist");
        };
        assert!(commit.parents.is_empty());
        assert!(
            verify_node_commit_signature(commit),
            "rebased parentless retention commit signature must verify"
        );
        assert_eq!(outcome.record.retired.len(), 1);
        // `old` is gone, while concurrent `fresh` was preserved by rebasing.
        assert_eq!(
            file_at(&contents, &outcome.tree, &[b"data".as_slice(), b"old"]),
            None
        );
        assert_eq!(
            file_at(&contents, &outcome.tree, &[b"data".as_slice(), b"fresh"]),
            Some(b"keep-me".to_vec())
        );
    }
}
