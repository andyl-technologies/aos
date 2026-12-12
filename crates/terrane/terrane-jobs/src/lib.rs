//! Sharded resumable tree-job planning, canonical CBOR cursor records,
//! crash/resume execution, and fold-back merging (`Terrane.Jobs`).
//!
//! # Module map
//!
//! - [`pack_cache`]: shared local disk cache for verified HTTP gateway packs
//!   and atomic file writes (`GatewayPackCache`, `atomic_write_bytes`).
//! - [`credentials`]: mode-`0600` `O_NOFOLLOW` token bundle and seed key
//!   loading (`JobCredentials`).
//! - [`runner`]: store-backed resumable shard execution (`run_shard`),
//!   fold-back merging (`fold_job`), and job status inspection.
//!
//! # Cursor record format
//!
//! ```text
//! cursorRecord = [job, shard, totalShards, baseCommit, cursor]
//! job          = text          valid UTF-8 protocol name (`valid_utf8_name`)
//! shard        = uint          zero-based shard index (`< totalShards`)
//! totalShards  = uint          total shard count (`0 < totalShards < 2^64`)
//! baseCommit   = bytes (32)    pinned base commit digest
//! cursor       = uint          keys fully processed in this shard (`< 2^64`)
//! ```

#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![deny(rustdoc::broken_intra_doc_links)]

use terrane_authz::TokenSignatureScheme;
use terrane_catalog::{
    EntryKind, RecallSet, RouterEnv, ScopedLabel, Selector, Snapshot, Tier, Timestamp, Variant,
    active_tier_tombstones, check_freshness, classify_empty_tier, effective_recalls,
    freshness_policy_allowed, is_recalled, select_tiered, sort_tiers_desc, variant_better,
};
use terrane_cbor::{CborError, CborValue, decode as cbor_decode, encode as cbor_encode};
use terrane_core::base::{Digest, valid_utf8_name};
use terrane_format::commit::SignatureScheme;
use thiserror::Error;

pub mod credentials;
pub mod pack_cache;
pub mod runner;
mod store;

/// Error returned when encoding, decoding, or stepping a tree job.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum JobError {
    /// Underlying canonical CBOR codec error.
    #[error("CBOR error: {0}")]
    Cbor(#[from] CborError),

    /// Underlying gateway pack cache error.
    #[error("pack cache error: {0}")]
    PackCache(#[from] pack_cache::PackCacheError),

    /// Cursor record failed layout or well-formedness validation.
    #[error("invalid cursor record: {0}")]
    InvalidCursor(&'static str),

    /// Shard step violated the state-machine precondition.
    #[error("invalid shard step: {0}")]
    InvalidStep(&'static str),
}

/// Splits `keys` into `n` contiguous shards whose sizes differ by at most one
/// (`Terrane.Jobs.shards`).
///
/// The first shard takes `ceil(len / n)` keys, the next takes
/// `ceil(remaining / (n - 1))`, and so on. When `n == 0`, returns an empty list.
/// When there are fewer keys than shards, trailing shards are empty.
#[must_use]
pub fn shards<K: Clone>(n: usize, keys: &[K]) -> Vec<Vec<K>> {
    let mut out = Vec::with_capacity(n);
    let mut rest = keys;
    for rem_shards in (1..=n).rev() {
        let size = rest.len().div_ceil(rem_shards);
        let (head, tail) = rest.split_at(size);
        out.push(head.to_vec());
        rest = tail;
    }
    out
}

/// Returns the first and last keys of a non-empty shard, or `None` if empty
/// (`Terrane.Jobs.bounds`).
#[must_use]
pub fn bounds<K>(shard: &[K]) -> Option<(&K, &K)> {
    Some((shard.first()?, shard.last()?))
}

/// Plans a job over byte-string keys: returns [`shards`] when `n > 0` and
/// `keys` are strictly ascending in unsigned byte order, or `None` otherwise
/// (`Terrane.Jobs.plan`).
#[must_use]
pub fn plan(n: usize, keys: &[Vec<u8>]) -> Option<Vec<Vec<Vec<u8>>>> {
    if n == 0 {
        return None;
    }
    if !keys.windows(2).all(|pair| pair[0] < pair[1]) {
        return None;
    }
    Some(shards(n, keys))
}

/// Durable progress of one shard plus the worker's in-memory `applied` bit
/// (`Terrane.Jobs.Progress`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Progress<R> {
    /// Count of keys fully processed and durably recorded.
    pub cursor: usize,
    /// Whether the currently running worker has applied the key at `cursor`
    /// since its last start (lost on crash).
    pub applied: bool,
    /// Durable accumulated shard result.
    pub result: R,
}

impl<R> Progress<R> {
    /// Initializes a shard before any work on its forked `initial` result
    /// (`Terrane.Jobs.start`).
    #[must_use]
    pub const fn start(initial: R) -> Self {
        Self {
            cursor: 0,
            applied: false,
            result: initial,
        }
    }

    /// Returns whether every key in a shard of length `total_keys` has been
    /// processed and recorded.
    #[must_use]
    pub const fn is_finished(&self, total_keys: usize) -> bool {
        self.cursor == total_keys
    }
}

/// One transition of a shard worker (`Terrane.Jobs.Step`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// Apply the idempotent per-key function to the key at `cursor`.
    Process,
    /// Durably record `cursor + 1` after `Process` succeeded.
    Record,
    /// Crash and resume from the last recorded `cursor` (losing `applied`).
    Crash,
}

/// Applies one [`Step`] to `progress` over `keys` using per-key function `f`
/// (`Terrane.Jobs.Step`).
///
/// # Errors
///
/// Returns [`JobError::InvalidStep`] if `Process` is called at/past the end of
/// `keys` or `Record` is called when `applied` is `false`.
pub fn apply_step<K, R, F>(
    keys: &[K],
    progress: Progress<R>,
    step: Step,
    f: F,
) -> Result<Progress<R>, JobError>
where
    F: FnOnce(&K, R) -> R,
{
    match step {
        Step::Process => {
            let Some(key) = keys.get(progress.cursor) else {
                return Err(JobError::InvalidStep("cursor is past the end of the shard"));
            };
            let result = f(key, progress.result);
            Ok(Progress {
                cursor: progress.cursor,
                applied: true,
                result,
            })
        }
        Step::Record => {
            if !progress.applied {
                return Err(JobError::InvalidStep(
                    "cannot record cursor before processing current key",
                ));
            }
            Ok(Progress {
                cursor: progress.cursor + 1,
                applied: false,
                result: progress.result,
            })
        }
        Step::Crash => Ok(Progress {
            cursor: progress.cursor,
            applied: false,
            result: progress.result,
        }),
    }
}

/// Runs a shard to completion from its current `progress` cursor without crashes,
/// invoking `f` for each remaining key and advancing `cursor` after each key.
pub fn run_to_completion<K, R, F>(keys: &[K], mut progress: Progress<R>, mut f: F) -> Progress<R>
where
    F: FnMut(&K, R) -> R,
{
    while progress.cursor < keys.len() {
        if let Some(key) = keys.get(progress.cursor) {
            let next_result = f(key, progress.result);
            progress = Progress {
                cursor: progress.cursor + 1,
                applied: false,
                result: next_result,
            };
        }
    }
    progress
}

/// Computes the uninterrupted result of processing every key once in order
/// (`Terrane.Jobs.uninterrupted`).
#[must_use]
pub fn uninterrupted<K, R, F>(keys: &[K], initial: R, mut f: F) -> R
where
    F: FnMut(&K, R) -> R,
{
    keys.iter().fold(initial, |acc, key| f(key, acc))
}

/// Folds finished shard trees into `target` one after another against the common
/// fork `base`, returning `None` if any three-way merge reports a conflict
/// (`Terrane.Jobs.foldAll`).
#[must_use]
pub fn fold_all<T, M>(base: &T, mut target: T, results: &[T], mut merge: M) -> Option<T>
where
    M: FnMut(&T, &T, &T) -> Option<T>,
{
    for shard in results {
        target = merge(base, &target, shard)?;
    }
    Some(target)
}

/// Catalog namespace for tree-job shard cursors in the unified WAL + L1 multimap
/// (`Terrane.Jobs.jobsNamespace`).
pub const JOBS_NAMESPACE: &[u8] = b"jobs";

/// Maximum byte length of a job name (`230` bytes), ensuring that
/// [`job_writer_id`] (`"job-" ++ job ++ "-" ++ <20 digits>`, +25 bytes) stays
/// within the 255-byte `valid_writer_name` limit (`Terrane.Jobs.maxJobNameBytes`).
pub const MAX_JOB_NAME_BYTES: usize = 230;

/// Canonical multimap key for `(job, shard)` under `ns = "jobs"`:
/// `<job>/<20-digit-shard>` (`Terrane.Jobs.jobKey`).
#[must_use]
pub fn job_key(job: &[u8], shard: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(job.len() + 21);
    out.extend_from_slice(job);
    out.push(b'/');
    out.extend_from_slice(format!("{shard:020}").as_bytes());
    out
}

/// Per-shard WAL writer inbox identifier `<domain>/wal/<writer>/`:
/// `job-<job>-<20-digit-shard>` (`Terrane.Jobs.jobWriterId`).
#[must_use]
pub fn job_writer_id(job: &[u8], shard: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(job.len() + 25);
    out.extend_from_slice(b"job-");
    out.extend_from_slice(job);
    out.push(b'-');
    out.extend_from_slice(format!("{shard:020}").as_bytes());
    out
}

/// Durable cursor record stored under `ns = "jobs"` (`Terrane.Jobs.CursorRecord`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CursorRecord {
    /// Valid UTF-8 protocol name of the job (`valid_utf8_name`, `<= MAX_JOB_NAME_BYTES`).
    pub job: Vec<u8>,
    /// Zero-based shard index (`shard < total_shards`).
    pub shard: u64,
    /// Total number of shards in the job (`0 < total_shards`).
    pub total_shards: u64,
    /// Pinned 32-byte base commit digest whose tree fixes the shard partition.
    pub base_commit: Digest,
    /// Number of keys in this shard fully processed so far.
    pub cursor: u64,
}

impl CursorRecord {
    /// Returns whether this cursor record is well-formed and canonically
    /// representable (`Terrane.Jobs.CursorRecord.wellFormed`).
    #[must_use]
    pub fn is_well_formed(&self) -> bool {
        valid_utf8_name(&self.job)
            && self.job.len() <= MAX_JOB_NAME_BYTES
            && self.shard < self.total_shards
    }
}

/// Encodes a well-formed [`CursorRecord`] into canonical CBOR bytes
/// (`Terrane.Jobs.encodeCursor`).
///
/// # Errors
///
/// Returns [`JobError::InvalidCursor`] if `record` is not well-formed, or
/// [`JobError::Cbor`] if CBOR encoding fails.
pub fn encode_cursor(record: &CursorRecord) -> Result<Vec<u8>, JobError> {
    if !record.is_well_formed() {
        return Err(JobError::InvalidCursor(
            "cursor record failed well-formedness check",
        ));
    }
    let value = CborValue::Array(vec![
        CborValue::Text(record.job.clone()),
        CborValue::Uint(record.shard),
        CborValue::Uint(record.total_shards),
        CborValue::Bytes(record.base_commit.as_bytes().to_vec()),
        CborValue::Uint(record.cursor),
    ]);
    Ok(cbor_encode(&value)?)
}

/// Decodes a [`CursorRecord`] from canonical CBOR bytes
/// (`Terrane.Jobs.decodeCursor`).
///
/// # Errors
///
/// Returns [`JobError::Cbor`] on malformed/non-canonical CBOR or
/// [`JobError::InvalidCursor`] on layout or well-formedness violations.
pub fn decode_cursor(bytes: &[u8]) -> Result<CursorRecord, JobError> {
    let value = cbor_decode(bytes)?;
    let items = value
        .as_array()
        .ok_or(JobError::InvalidCursor("expected 5-element CBOR array"))?;
    if items.len() != 5 {
        return Err(JobError::InvalidCursor("expected 5-element CBOR array"));
    }

    let job = items[0]
        .as_text_bytes()
        .ok_or(JobError::InvalidCursor("job must be a CBOR text string"))?
        .to_vec();
    let shard = items[1]
        .as_uint()
        .ok_or(JobError::InvalidCursor("shard must be a CBOR uint"))?;
    let total_shards = items[2]
        .as_uint()
        .ok_or(JobError::InvalidCursor("totalShards must be a CBOR uint"))?;
    let commit_bytes = items[3]
        .as_bytes()
        .ok_or(JobError::InvalidCursor("baseCommit must be CBOR bytes"))?;
    let base_commit = Digest::try_from(commit_bytes)
        .map_err(|_| JobError::InvalidCursor("baseCommit must be 32 bytes"))?;
    let cursor = items[4]
        .as_uint()
        .ok_or(JobError::InvalidCursor("cursor must be a CBOR uint"))?;

    let record = CursorRecord {
        job,
        shard,
        total_shards,
        base_commit,
        cursor,
    };
    if !record.is_well_formed() {
        return Err(JobError::InvalidCursor(
            "decoded cursor record failed well-formedness check",
        ));
    }
    Ok(record)
}

/// A tree job pinned to one immutable base commit and its sorted key snapshot
/// (`Terrane.Jobs.PinnedJob`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinnedJob<K> {
    /// Job name bytes.
    pub job: Vec<u8>,
    /// Pinned base commit digest.
    pub base_commit: Digest,
    /// Total number of shards (`> 0`).
    pub total_shards: usize,
    /// Strictly ascending key snapshot read from `base_commit`.
    pub keys: Vec<K>,
}

impl<K: Clone> PinnedJob<K> {
    /// Computes the deterministic shard partition (`Terrane.Jobs.PinnedJob.parts`).
    #[must_use]
    pub fn parts(&self) -> Vec<Vec<K>> {
        shards(self.total_shards, &self.keys)
    }

    /// Returns the keys assigned to zero-based shard `index`, or `None` if out
    /// of range (`Terrane.Jobs.PinnedJob.shardKeys`).
    #[must_use]
    pub fn shard_keys(&self, index: usize) -> Option<Vec<K>> {
        self.parts().into_iter().nth(index)
    }

    /// Returns whether `record` belongs to this pinned job and names a valid
    /// cursor position within its shard (`Terrane.Jobs.PinnedJob.matchesCursor`).
    #[must_use]
    pub fn matches_cursor(&self, record: &CursorRecord) -> bool {
        if record.job != self.job
            || record.base_commit != self.base_commit
            || record.total_shards != self.total_shards as u64
        {
            return false;
        }
        let Ok(shard_idx) = usize::try_from(record.shard) else {
            return false;
        };
        let Some(keys) = self.shard_keys(shard_idx) else {
            return false;
        };
        record.cursor <= keys.len() as u64
    }
}

fn pick_max_cursor(records: &[CursorRecord]) -> Option<CursorRecord> {
    let mut best: Option<&CursorRecord> = None;
    for r in records.iter().rev() {
        best = match best {
            None => Some(r),
            Some(cur) if cur.cursor < r.cursor => Some(r),
            Some(cur) => Some(cur),
        };
    }
    best.cloned()
}

#[allow(clippy::too_many_arguments)]
fn resolve_shard_cursor_in_tier<'a>(
    recalls: &RecallSet,
    required_local: &[ScopedLabel],
    tier: &Tier,
    key_variants: &'a [Variant],
    job: &[u8],
    shard: u64,
    expected_base_commit: Digest,
    expected_total_shards: u64,
    max_cursor: u64,
) -> (Vec<&'a Variant>, Vec<CursorRecord>) {
    let tier_all: Vec<&Variant> = key_variants
        .iter()
        .filter(|v| v.satisfies_tier(required_local, tier))
        .collect();
    let tier_tombs = active_tier_tombstones(required_local, recalls, tier, key_variants);
    let mut records = Vec::new();
    for v in &tier_all {
        if !is_recalled(recalls, v)
            && v.kind == EntryKind::Live
            && !tier_tombs.iter().any(|tomb| variant_better(tomb, v))
            && let Ok(r) = decode_cursor(&v.metadata)
            && r.job == job
            && r.shard == shard
            && r.base_commit == expected_base_commit
            && r.total_shards == expected_total_shards
            && r.cursor <= max_cursor
        {
            records.push(r);
        }
    }
    (tier_all, records)
}

/// Authoritative tier-scoped shard cursor resolution over `ns = "jobs"`
/// (`Terrane.Jobs.resolveShardCursor`).
///
/// Enforces freshness against `env`/`snap`/`ts`, merges `snap.recalls` with
/// uncompacted `extra_recalls`, evaluates tiers strictly in descending priority
/// order (honoring `allow_fallback_on_miss`, `allow_fallback_on_recall`, and
/// tombstone deletion barriers), and validates `(job, shard, expected_base_commit,
/// expected_total_shards, cursor <= max_cursor)`.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn resolve_shard_cursor<S: SignatureScheme, A: TokenSignatureScheme>(
    env: &RouterEnv<'_, S, A>,
    snap: &Snapshot,
    ts: Option<&Timestamp>,
    sel: &Selector,
    variants: &[Variant],
    job: &[u8],
    shard: u64,
    expected_base_commit: Digest,
    expected_total_shards: u64,
    max_cursor: u64,
    extra_recalls: &RecallSet,
) -> Option<CursorRecord> {
    if !freshness_policy_allowed(env.min_freshness, sel.freshness) {
        return None;
    }
    if !check_freshness(
        env.sig_scheme,
        env.snapshot_keys,
        env.ts_keys,
        env.catalog_id,
        &env.domain,
        sel.freshness,
        sel.local_floor_seq,
        env.now,
        snap,
        ts,
    ) {
        return None;
    }

    let target_key = job_key(job, shard);
    let key_variants: Vec<Variant> = variants
        .iter()
        .filter(|v| v.ns == JOBS_NAMESPACE && v.key == target_key)
        .cloned()
        .collect();
    let recalls = effective_recalls(snap, extra_recalls);
    let tiers = sort_tiers_desc(&sel.tiers);

    select_tiered(
        |tier| {
            let (tier_all, records) = resolve_shard_cursor_in_tier(
                &recalls,
                &sel.required_local,
                tier,
                &key_variants,
                job,
                shard,
                expected_base_commit,
                expected_total_shards,
                max_cursor,
            );
            match pick_max_cursor(&records) {
                Some(win) => terrane_catalog::TierOutcome::Selected(win),
                None => {
                    let tier_tombs =
                        active_tier_tombstones(&sel.required_local, &recalls, tier, &key_variants);
                    let had_recalled = tier_all.iter().any(|v| is_recalled(&recalls, v));
                    classify_empty_tier(!tier_tombs.is_empty(), had_recalled)
                }
            }
        },
        &tiers,
    )
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    #[test]
    fn cursor_record_canonical_cbor_round_trip() {
        let record = CursorRecord {
            job: b"reindex".to_vec(),
            shard: 2,
            total_shards: 8,
            base_commit: Digest::from([0xAB; 32]),
            cursor: 42,
        };
        let Ok(encoded) = encode_cursor(&record) else {
            panic!("encode should succeed");
        };
        let Ok(decoded) = decode_cursor(&encoded) else {
            panic!("decode should succeed");
        };
        assert_eq!(decoded, record);

        // shard >= total_shards is rejected.
        let invalid = CursorRecord { shard: 8, ..record };
        assert!(encode_cursor(&invalid).is_err());
    }

    #[test]
    fn crash_resume_with_idempotent_fn_matches_uninterrupted_and_fold_all() {
        let keys: Vec<String> = (0..6).map(|i| format!("k{i}")).collect();
        let job = PinnedJob {
            job: b"transform".to_vec(),
            base_commit: Digest::from([0x22; 32]),
            total_shards: 2,
            keys: keys.clone(),
        };
        let Some(shard0) = job.shard_keys(0) else {
            panic!("shard 0");
        };
        assert_eq!(shard0, vec!["k0", "k1", "k2"]);

        let f = |key: &String, mut map: BTreeMap<String, String>| {
            map.insert(key.clone(), format!("done:{key}"));
            map
        };

        // Simulate crash between Process and Record on k0, then re-process and finish.
        let p = Progress::start(BTreeMap::new());
        let Ok(p) = apply_step(&shard0, p, Step::Process, f) else {
            panic!("process k0");
        };
        let Ok(p) = apply_step(&shard0, p, Step::Crash, f) else {
            panic!("crash");
        };
        assert_eq!(p.cursor, 0);
        assert!(!p.applied);
        let final_p = run_to_completion(&shard0, p, f);
        assert_eq!(final_p.cursor, shard0.len());
        assert_eq!(final_p.result, uninterrupted(&shard0, BTreeMap::new(), f));

        // Fold two disjoint shards into a target with an unrelated concurrent edit.
        let Some(shard1) = job.shard_keys(1) else {
            panic!("shard 1");
        };
        let base: BTreeMap<String, String> = BTreeMap::new();
        let mut target = base.clone();
        target.insert("concurrent".to_owned(), "keep".to_owned());
        let r0 = uninterrupted(&shard0, base.clone(), f);
        let r1 = uninterrupted(&shard1, base.clone(), f);

        let merged = fold_all(&base, target, &[r0, r1], |b, ours, theirs| {
            let mut out = ours.clone();
            for (k, v) in theirs {
                if b.get(k) != Some(v) {
                    if ours.get(k) != b.get(k) && ours.get(k) != Some(v) {
                        return None;
                    }
                    out.insert(k.clone(), v.clone());
                }
            }
            Some(out)
        });
        assert!(merged.is_some());
        if let Some(m) = merged {
            assert_eq!(m.get("concurrent").map(String::as_str), Some("keep"));
            assert_eq!(m.get("k0").map(String::as_str), Some("done:k0"));
            assert_eq!(m.get("k5").map(String::as_str), Some("done:k5"));
        }
    }
}
