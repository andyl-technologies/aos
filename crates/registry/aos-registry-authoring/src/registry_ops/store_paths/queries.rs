//! Batched, memoized Nix store metadata for registry authoring.
//!
//! Registry publication inspects the complete runtime closure of every root it
//! publishes. The closures of one release overlap heavily, and the metadata of
//! a valid store path is immutable, so [`StoreQueries`] loads each path's
//! validity record once and answers every later question from memory.
//!
//! Records come from `nix-store --dump-db`, which prints Nix's stable
//! validity-registration format for each requested path:
//!
//! ```text
//! /nix/store/<hash>-<name>        store path
//! <64 lowercase hex digits>       SHA-256 NAR hash
//! <decimal>                       NAR size
//! /nix/store/<hash>-<name>.drv    deriver, or an empty line
//! <decimal>                       reference count
//! /nix/store/<hash>-<name>        one line per reference
//! ```
//!
//! Content addresses from `nix store make-content-addressed` are memoized
//! the same way. The command rewrites the complete closure of its arguments
//! but reports a rewrite only for each argument, and a rewrite is a pure
//! function of a path's bytes and its closure. One invocation over many roots
//! therefore reports, for each root, exactly what an invocation for that root
//! alone would, while rewriting shared closure members once rather than once
//! per root. Batches split roots into overlap-aware groups that run
//! concurrently.
//!
//! Every answer is derived from complete, validated records. A missing,
//! malformed, or incomplete record fails the query instead of producing a
//! plausible but partial closure.

mod validity;

use super::{ClosureMemberNar, StorePathInfo, extract_hash, make_content_addressed};
use anyhow::{Context, Result, bail};
use aos_cli_ui::output::Printer;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::num::NonZeroUsize;
use std::sync::{RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::thread;

pub(in crate::registry_ops) use validity::PathRecord;
use validity::{closure_of, direct_reference_hashes, dump_records_concurrently};
#[cfg(test)]
use validity::{nix32_nar_hash, parse_validity_registrations};

/// Upper bound on concurrent store subprocesses started by one batch.
///
/// Content addressing holds one complete NAR in memory per process, so the
/// bound protects memory on very wide machines as well as the Nix daemon.
const MAX_STORE_WORKERS: usize = 16;

/// Root arguments passed to one content-addressing invocation, keeping argument
/// lists far below the kernel's `ARG_MAX`.
const ROOTS_PER_INVOCATION: usize = 4096;

/// Memoized store metadata shared by every entry of one authoring run.
///
/// The cache never expires entries: it is meant to live for one command, over
/// which a valid store path's metadata cannot change. Once preloaded, all
/// lookup methods serve concurrent workers under a shared read lock without
/// taking an exclusive lock.
#[derive(Debug, Default)]
pub(crate) struct StoreQueries {
    state: RwLock<QueryState>,
}

#[derive(Debug, Default)]
struct QueryState {
    /// Records keyed by full store path. Every loaded record's references are
    /// also loaded, so any key is the root of a complete closure.
    records: HashMap<String, PathRecord>,
    /// Content-addressed hash of each rewritten root, keyed by the root's
    /// input-addressed hash: exactly what Nix reports for that root alone.
    content_addresses: HashMap<String, String>,
}

impl StoreQueries {
    /// Creates an empty cache.
    #[must_use]
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Creates a cache from already complete records, for tests.
    #[cfg(test)]
    fn from_parts(
        records: HashMap<String, PathRecord>,
        content_addresses: HashMap<String, String>,
    ) -> Self {
        Self {
            state: RwLock::new(QueryState {
                records,
                content_addresses,
            }),
        }
    }

    /// Acquires a shared read lock over the memoized store metadata.
    fn read_state(&self) -> RwLockReadGuard<'_, QueryState> {
        self.state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Acquires an exclusive write lock over the memoized store metadata.
    ///
    /// A panic while holding the lock cannot leave a partial record behind,
    /// because records are only inserted after a whole batch validates.
    fn write_state(&self) -> RwLockWriteGuard<'_, QueryState> {
        self.state
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Loads the complete runtime closures of `roots` with batched queries.
    ///
    /// Already loaded paths cost nothing and return under a shared read lock
    /// without blocking other workers. Missing paths are read breadth-first
    /// with concurrent `nix-store --dump-db` invocations, one round per level
    /// of not yet loaded references, so a closure costs as many rounds as it
    /// is deep rather than one query per member.
    ///
    /// # Errors
    ///
    /// Returns an error when a root is not the canonical path of a valid
    /// store object, a query fails, or a returned record is malformed.
    pub(in crate::registry_ops) fn load_closures(&self, roots: &[&str]) -> Result<()> {
        let mut frontier = {
            let state = self.read_state();
            roots
                .iter()
                .copied()
                .filter(|root| !state.records.contains_key(*root))
                .map(str::to_string)
                .collect::<BTreeSet<_>>()
        };
        if frontier.is_empty() {
            return Ok(());
        }

        // Records join the shared cache only once their closures are
        // complete, so a failed round never leaves a partial closure behind.
        let mut loaded = HashMap::new();
        while !frontier.is_empty() {
            let requested = frontier.into_iter().collect::<Vec<_>>();
            let records = dump_records_concurrently(&requested)?;

            let state = self.read_state();
            frontier = records
                .values()
                .flat_map(|record| &record.references)
                .filter(|reference| {
                    !state.records.contains_key(*reference)
                        && !loaded.contains_key(*reference)
                        && !records.contains_key(*reference)
                })
                .cloned()
                .collect();
            drop(state);
            loaded.extend(records);
        }

        self.write_state().records.extend(loaded);
        Ok(())
    }

    /// Returns the validity record of one store path.
    ///
    /// # Errors
    ///
    /// Returns an error when the path's closure cannot be loaded.
    pub(in crate::registry_ops) fn record(&self, path: &str) -> Result<PathRecord> {
        if let Some(record) = self.read_state().records.get(path).cloned() {
            return Ok(record);
        }
        self.load_closures(&[path])?;
        self.read_state()
            .records
            .get(path)
            .cloned()
            .with_context(|| format!("no store metadata loaded for {path}"))
    }

    /// Returns every member of `root`'s runtime closure, sorted by path.
    ///
    /// # Errors
    ///
    /// Returns an error when the closure cannot be loaded.
    pub(in crate::registry_ops) fn closure(&self, root: &str) -> Result<Vec<String>> {
        {
            let state = self.read_state();
            if state.records.contains_key(root) {
                return Ok(closure_of(&state.records, root)?
                    .into_iter()
                    .map(str::to_string)
                    .collect());
            }
        }
        self.load_closures(&[root])?;
        let state = self.read_state();
        Ok(closure_of(&state.records, root)?
            .into_iter()
            .map(str::to_string)
            .collect())
    }

    /// Returns the same metadata as a sequence of `nix-store --query` calls.
    ///
    /// `references` holds direct reference hashes without a self-reference;
    /// `closure_size` sums the NAR sizes of the complete runtime closure.
    ///
    /// # Errors
    ///
    /// Returns an error when the closure cannot be loaded or its size
    /// overflows.
    pub(in crate::registry_ops) fn introspect(&self, store_path: &str) -> Result<StorePathInfo> {
        if !self.read_state().records.contains_key(store_path) {
            self.load_closures(&[store_path])?;
        }
        let state = self.read_state();
        let record = state
            .records
            .get(store_path)
            .with_context(|| format!("no store metadata loaded for {store_path}"))?;

        let mut closure_size = 0_u64;
        for member in closure_of(&state.records, store_path)? {
            let size = state
                .records
                .get(member)
                .map(|member| member.nar_size)
                .with_context(|| format!("no store metadata loaded for {member}"))?;
            closure_size = closure_size
                .checked_add(size)
                .with_context(|| format!("closure size overflow for {store_path}"))?;
        }

        Ok(StorePathInfo {
            path: store_path.to_string(),
            nar_hash: record.nar_hash.clone(),
            nar_size: record.nar_size,
            references: direct_reference_hashes(&state.records, store_path)?,
            closure_size,
        })
    }

    /// Returns each closure member's hash with its direct dependency hashes.
    ///
    /// Members are sorted by store path; dependencies omit self-references
    /// and follow `nix-store --query --references` order.
    ///
    /// # Errors
    ///
    /// Returns an error when the closure cannot be loaded.
    pub(in crate::registry_ops) fn closure_edges(
        &self,
        root: &str,
    ) -> Result<Vec<(String, Vec<String>)>> {
        if !self.read_state().records.contains_key(root) {
            self.load_closures(&[root])?;
        }
        let state = self.read_state();
        closure_of(&state.records, root)?
            .into_iter()
            .map(|member| {
                Ok((
                    extract_hash(member).to_string(),
                    direct_reference_hashes(&state.records, member)?,
                ))
            })
            .collect()
    }

    /// Returns NAR metadata for every closure member, sorted by store path.
    ///
    /// # Errors
    ///
    /// Returns an error when the closure cannot be loaded.
    pub(in crate::registry_ops) fn closure_nars(
        &self,
        root: &str,
    ) -> Result<Vec<ClosureMemberNar>> {
        if !self.read_state().records.contains_key(root) {
            self.load_closures(&[root])?;
        }
        let state = self.read_state();
        closure_of(&state.records, root)?
            .into_iter()
            .map(|member| {
                let record = state
                    .records
                    .get(member)
                    .with_context(|| format!("no store metadata loaded for {member}"))?;
                Ok(ClosureMemberNar {
                    path: member.to_string(),
                    nar_hash: record.nar_hash.clone(),
                    nar_size: record.nar_size,
                })
            })
            .collect()
    }

    /// Content-addresses the closures of `roots` with concurrent batches.
    ///
    /// Roots are split into at most [`MAX_STORE_WORKERS`] groups that share
    /// as much of their closures as possible. A group whose invocation fails,
    /// or does not report exactly one rewrite per requested root, is reported
    /// and left unremembered, so [`Self::content_addresses`] retries each of
    /// its roots individually with the established per-root warning.
    ///
    /// # Errors
    ///
    /// Returns an error when closures cannot be loaded, or when two batches
    /// disagree about one root's content address.
    pub(in crate::registry_ops) fn load_content_addresses(
        &self,
        roots: &[&str],
        printer: &Printer,
    ) -> Result<()> {
        self.load_closures(roots)?;
        let (groups, pending) = {
            let state = self.read_state();
            let pending = roots
                .iter()
                .copied()
                .filter(|root| !state.content_addresses.contains_key(extract_hash(root)))
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect::<Vec<_>>();
            let groups = partition_by_shared_closure(&state.records, &pending, store_workers())?;
            (groups, pending.len())
        };
        if pending == 0 {
            return Ok(());
        }

        let results = run_concurrently(&groups, |group| make_content_addressed_batch(group));

        let mut state = self.write_state();
        for (group, result) in groups.iter().zip(results) {
            match result {
                Ok(rewrites) => merge_rewrites(&mut state.content_addresses, rewrites)?,
                Err(error) => printer.warning(&format!(
                    "batched content addressing failed for {} root(s); retrying each \
                     root separately ({error:#})",
                    group.len()
                )),
            }
        }
        Ok(())
    }

    /// Returns the content-address rewrites Nix reports for `root` alone.
    ///
    /// A root rewritten by [`Self::load_content_addresses`] is answered from
    /// memory under a shared read lock. Otherwise this runs
    /// `nix store make-content-addressed` for `root` and returns its report
    /// unchanged.
    ///
    /// # Errors
    ///
    /// Returns an error when the per-root invocation fails.
    pub(in crate::registry_ops) fn content_addresses(
        &self,
        root: &str,
    ) -> Result<HashMap<String, String>> {
        let root_hash = extract_hash(root);
        if let Some(ca) = self.read_state().content_addresses.get(root_hash) {
            return Ok(HashMap::from([(root_hash.to_string(), ca.clone())]));
        }

        let rewrites = make_content_addressed(root)?;
        if let Some(ca) = rewrites.get(root_hash)
            && rewrites.len() == 1
        {
            self.write_state()
                .content_addresses
                .insert(root_hash.to_string(), ca.clone());
        }
        Ok(rewrites)
    }
}

/// Returns the bounded store-subprocess worker count for this machine.
fn store_workers() -> usize {
    thread::available_parallelism()
        .map_or(1, NonZeroUsize::get)
        .clamp(1, MAX_STORE_WORKERS)
}

/// Splits `roots` into at most `groups` groups that share closure members.
///
/// Larger closures are placed first. Each root joins the group whose load,
/// counted in NAR bytes that the group must rewrite, grows least with it; this
/// keeps shared dependencies together while still balancing the heaviest
/// groups. Equal choices resolve to the earlier group, so the partition is
/// deterministic.
fn partition_by_shared_closure<'a>(
    records: &HashMap<String, PathRecord>,
    roots: &[&'a str],
    groups: usize,
) -> Result<Vec<Vec<&'a str>>> {
    let mut closures = roots
        .iter()
        .map(|root| {
            let members = closure_of(records, root)?;
            let bytes = members
                .iter()
                .filter_map(|member| records.get(*member))
                .fold(0_u64, |total, record| total.saturating_add(record.nar_size));
            Ok((*root, members, bytes))
        })
        .collect::<Result<Vec<_>>>()?;
    closures.sort_by(|left, right| right.2.cmp(&left.2).then_with(|| left.0.cmp(right.0)));

    let group_count = groups.clamp(1, roots.len().max(1));
    let mut members = vec![HashSet::<&str>::new(); group_count];
    let mut loads = vec![0_u64; group_count];
    let mut assigned = vec![Vec::new(); group_count];

    for (root, closure, _) in closures {
        let mut best: Option<(u64, usize, u64)> = None;
        for (index, group) in members.iter().enumerate() {
            let added = closure
                .iter()
                .filter(|member| !group.contains(**member))
                .filter_map(|member| records.get(*member))
                .fold(0_u64, |total, record| total.saturating_add(record.nar_size));
            let load = loads[index].saturating_add(added);
            if best.is_none_or(|(best_load, _, _)| load < best_load) {
                best = Some((load, index, added));
            }
        }
        let Some((_, index, added)) = best else {
            continue;
        };
        members[index].extend(closure);
        loads[index] = loads[index].saturating_add(added);
        assigned[index].push(root);
    }

    Ok(assigned
        .into_iter()
        .filter(|group| !group.is_empty())
        .collect())
}

/// Runs `nix store make-content-addressed` once over several roots.
///
/// Fails unless Nix reports exactly one rewrite for each requested root, the
/// shape a per-root invocation reports, so a batch can never attribute a
/// rewrite that a per-root invocation would not.
fn make_content_addressed_batch(roots: &[&str]) -> Result<HashMap<String, String>> {
    let mut rewrites = HashMap::new();
    for chunk in roots.chunks(ROOTS_PER_INVOCATION) {
        merge_rewrites(&mut rewrites, super::make_content_addressed_paths(chunk)?)?;
    }
    require_rewrite_per_root(roots, &rewrites)?;
    Ok(rewrites)
}

/// Requires `rewrites` to hold exactly one entry for each of `roots`.
fn require_rewrite_per_root(roots: &[&str], rewrites: &HashMap<String, String>) -> Result<()> {
    let requested = roots
        .iter()
        .map(|root| extract_hash(root))
        .collect::<HashSet<_>>();
    if rewrites.len() != requested.len()
        || !rewrites
            .keys()
            .all(|hash| requested.contains(hash.as_str()))
    {
        bail!(
            "nix store make-content-addressed reported {} rewrite(s) for {} requested root(s)",
            rewrites.len(),
            requested.len()
        );
    }
    Ok(())
}

/// Adds `rewrites` to `known`, refusing any disagreement.
fn merge_rewrites(
    known: &mut HashMap<String, String>,
    rewrites: HashMap<String, String>,
) -> Result<()> {
    for (ia, ca) in rewrites {
        match known.get(&ia) {
            Some(existing) if existing != &ca => bail!(
                "content addressing produced both {existing} and {ca} for store path hash {ia}"
            ),
            Some(_) => {}
            None => {
                known.insert(ia, ca);
            }
        }
    }
    Ok(())
}

/// Applies `task` to every item on bounded scoped threads, in item order.
fn run_concurrently<T, R, F>(items: &[T], task: F) -> Vec<R>
where
    T: Sync,
    R: Send,
    F: Fn(&T) -> R + Sync,
{
    let workers = store_workers().min(items.len());
    if workers <= 1 {
        return items.iter().map(&task).collect();
    }

    // Workers claim item indexes from a shared counter and report results by
    // index, so completion order never leaks into the returned order.
    let next = std::sync::atomic::AtomicUsize::new(0);
    let mut results = thread::scope(|scope| {
        let handles = (0..workers)
            .map(|_| {
                scope.spawn(|| {
                    let mut completed = Vec::new();
                    loop {
                        let index = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        let Some(item) = items.get(index) else {
                            break completed;
                        };
                        completed.push((index, task(item)));
                    }
                })
            })
            .collect::<Vec<_>>();
        handles
            .into_iter()
            .flat_map(|handle| match handle.join() {
                Ok(completed) => completed,
                Err(panic) => std::panic::resume_unwind(panic),
            })
            .collect::<Vec<_>>()
    });
    results.sort_by_key(|(index, _)| *index);
    results.into_iter().map(|(_, result)| result).collect()
}

#[cfg(test)]
mod tests;
