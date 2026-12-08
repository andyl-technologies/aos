//! Store-backed resumable shard execution and fold-back engine for `terrane-job`.
//!
//! Persists canonical CBOR [`CursorRecord`] checkpoints inside signed commits
//! published to `jobs/<job>/<shard>`, auto-resumes after verifying
//! [`PinnedJob::matches_cursor`], checkpoints partial progress even if a child
//! command fails mid-shard, and folds completed shard trees back into a target
//! ref via [`fold_all`].

use std::process::Command;

use terrane_core::algebra::{MergePolicy, merge as merge_trees};
use terrane_core::base::Digest;
use terrane_core::ident::format_digest;
use terrane_core::refs::{RefName, RefRecord, RefTarget};
use terrane_core::tree::Node;
use terrane_format::domain::Domain;
use terrane_format::ref_record::decode_ref_record;
use terrane_store::clock::{Clock, SystemClock};
use thiserror::Error;

pub use crate::credentials::JobCredentials;
pub use crate::pack_cache::{GatewayPackCache, PackCacheError, PackCacheErrorKind};
pub use crate::store::JobStore;
use crate::store::{
    build_signed_commit_bodies, collect_tree_keys, insert_cursor_into_tree, load_commit_tree,
    read_cursor_from_tree, strip_cursor_dir,
};
use crate::{CursorRecord, PinnedJob, Progress, encode_cursor, fold_all};

/// Directory inside a shard tree holding the durable CBOR cursor file.
pub const CURSOR_DIR: &[u8] = b".terrane";

/// File name inside [`.terrane`](CURSOR_DIR) holding the encoded [`CursorRecord`].
pub const CURSOR_FILE: &[u8] = b"cursor";

/// Errors returned while running or folding a store-backed Terrane job.
#[derive(Debug, Error)]
pub enum RunnerError {
    /// Invalid CLI arguments or configuration.
    #[error("{0}")]
    Usage(String),

    /// Store, network, or I/O failure.
    #[error("{0}")]
    Unavailable(String),

    /// Requested commit, ref, or object was not found.
    #[error("{0}")]
    NotFound(String),

    /// Cursor mismatch, merge conflict, or CAS ref conflict.
    #[error("{0}")]
    Conflict(String),

    /// Corrupt commit, tree, pack, or cursor record.
    #[error("{0}")]
    Corrupt(String),

    /// Child worker command exited with a non-zero status after checkpointing progress.
    #[error("worker command failed for key `{key}` (saved cursor {saved_cursor})")]
    WorkerFailed {
        /// Key whose worker invocation failed.
        key: String,
        /// Cursor durably saved before exiting.
        saved_cursor: usize,
    },
}

impl From<PackCacheError> for RunnerError {
    fn from(err: PackCacheError) -> Self {
        match err.kind {
            PackCacheErrorKind::Corrupt => Self::Corrupt(err.message),
            PackCacheErrorKind::Unavailable => Self::Unavailable(err.message),
        }
    }
}

/// Parameters for executing one shard of a store-backed job.
#[derive(Debug, Clone)]
pub struct ShardRunRequest {
    /// Store URL (`file://`, `s3://`, `gs://`, `https://`, or `http://`), or `None` for local-only mode.
    pub store_url: Option<String>,
    /// Disclosure domain.
    pub domain: Domain,
    /// Job name (`valid_utf8_name`).
    pub job: String,
    /// Pinned base commit digest.
    pub base_commit: Digest,
    /// Total shard count (`> 0`).
    pub total_shards: usize,
    /// Zero-based shard index (`< total_shards`).
    pub shard: usize,
    /// Explicit minimum cursor override.
    pub resume_cursor: Option<usize>,
    /// Explicit key snapshot; when empty and `store_url` is set, keys are loaded from `base_commit`'s tree.
    pub keys: Vec<String>,
    /// Optional child worker command invoked per key.
    pub command: Vec<String>,
}

/// Result summary returned after executing one shard.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShardRunOutcome {
    /// Job name.
    pub job: String,
    /// Pinned base commit.
    pub base_commit: Digest,
    /// Shard index.
    pub shard: usize,
    /// Total shard count.
    pub total_shards: usize,
    /// Final durable cursor.
    pub cursor: usize,
    /// Total keys assigned to this shard.
    pub shard_len: usize,
    /// Number of keys newly processed in this invocation.
    pub processed: usize,
    /// Canonical CBOR bytes of the final [`CursorRecord`].
    pub cursor_cbor: Vec<u8>,
    /// Published shard commit digest, if persisted to a store.
    pub commit_id: Option<Digest>,
}

/// Runs one shard of a pinned job, auto-resuming from `jobs/<job>/<shard>`,
/// checkpointing progress even on mid-shard worker failure, and persisting a
/// signed cursor commit to `jobs/<job>/<shard>`.
///
/// # Errors
///
/// Returns [`RunnerError`] on store failure, cursor mismatch, or child failure.
pub async fn run_shard(
    req: ShardRunRequest,
    creds: &JobCredentials,
) -> Result<ShardRunOutcome, RunnerError> {
    let store = match &req.store_url {
        Some(url) => Some(JobStore::open(url, creds).await?),
        None => None,
    };

    let shard_ref = RefName::parse(&format!("jobs/{}/{}", req.job, req.shard))
        .map_err(|err| RunnerError::Usage(format!("invalid job ref: {err}")))?;

    let mut base_tree = Node::empty_dir();
    let mut keys = req.keys.clone();
    let mut existing_ref: Option<(RefRecord, Option<String>)> = None;
    let mut shard_tree: Option<Node> = None;
    let mut existing_cursor: Option<CursorRecord> = None;

    if let Some(store) = &store {
        let objects = store.load_objects(&req.domain).await?;
        if let Ok((_, loaded_base)) = load_commit_tree(&objects, &req.base_commit) {
            base_tree = loaded_base;
            if keys.is_empty() {
                keys = collect_tree_keys(&base_tree);
            }
        } else if keys.is_empty() {
            return Err(RunnerError::NotFound(format!(
                "base commit {} not found in store and no --key arguments supplied",
                format_digest(&req.base_commit)
            )));
        }

        existing_ref = store.get_ref(&req.domain, &shard_ref).await?;
        if let Some((ref_rec, _)) = &existing_ref
            && let RefTarget::Commit(head_id) = ref_rec.target
        {
            let (_, head_tree) = load_commit_tree(&objects, &head_id)?;
            existing_cursor = read_cursor_from_tree(&objects, &head_tree)?;
            shard_tree = Some(head_tree);
        }
    }

    let pinned = PinnedJob {
        job: req.job.as_bytes().to_vec(),
        base_commit: req.base_commit,
        total_shards: req.total_shards,
        keys,
    };

    let shard_keys = pinned
        .shard_keys(req.shard)
        .ok_or_else(|| RunnerError::Usage(format!("shard {} out of range", req.shard)))?;

    let mut start_cursor = req.resume_cursor.unwrap_or(0);
    if let Some(cursor_rec) = &existing_cursor {
        if !pinned.matches_cursor(cursor_rec) {
            return Err(RunnerError::Conflict(format!(
                "existing cursor on {} does not match pinned job/base/shards",
                shard_ref.render()
            )));
        }
        let persisted = usize::try_from(cursor_rec.cursor)
            .map_err(|_| RunnerError::Corrupt("cursor overflow".to_owned()))?;
        if persisted > start_cursor {
            start_cursor = persisted;
        }
    }

    if start_cursor > shard_keys.len() {
        return Err(RunnerError::Usage(format!(
            "resume cursor {start_cursor} exceeds shard length {}",
            shard_keys.len()
        )));
    }

    let mut progress = Progress {
        cursor: start_cursor,
        applied: false,
        result: 0usize,
    };

    let working_tree = shard_tree.unwrap_or(base_tree);
    let mut worker_error: Option<String> = None;

    while progress.cursor < shard_keys.len() {
        let key = &shard_keys[progress.cursor];
        if let Some((program, rest)) = req.command.split_first() {
            let status = Command::new(program)
                .args(rest)
                .env("TERRANE_JOB", &req.job)
                .env("TERRANE_BASE_COMMIT", format_digest(&req.base_commit))
                .env("TERRANE_SHARD", req.shard.to_string())
                .env("TERRANE_TOTAL_SHARDS", req.total_shards.to_string())
                .env("TERRANE_KEY", key)
                .status()
                .map_err(|err| RunnerError::Unavailable(err.to_string()))?;
            if !status.success() {
                worker_error = Some(key.clone());
                break;
            }
        }
        progress.cursor += 1;
        progress.result += 1;
    }

    let record = CursorRecord {
        job: pinned.job,
        shard: req.shard as u64,
        total_shards: req.total_shards as u64,
        base_commit: req.base_commit,
        cursor: progress.cursor as u64,
    };
    let encoded = encode_cursor(&record).map_err(|err| RunnerError::Corrupt(err.to_string()))?;

    let mut published_commit = None;
    let already_persisted_same_cursor =
        existing_cursor.is_some() && progress.cursor == start_cursor && worker_error.is_none();
    let should_persist = store.is_some()
        && !already_persisted_same_cursor
        && (existing_ref.is_none() || progress.cursor > start_cursor || worker_error.is_none());

    if should_persist && let Some(store) = &store {
        let (next_tree, cursor_bodies) = insert_cursor_into_tree(&working_tree, &encoded)?;
        let parents = match &existing_ref {
            Some((rec, _)) => match rec.target {
                RefTarget::Commit(id) => vec![id],
                RefTarget::Deleted => Vec::new(),
            },
            None => vec![req.base_commit],
        };
        let now = SystemClock.realtime_secs();
        let message = format!(
            "job {} shard {}/{} cursor {}/{}",
            req.job,
            req.shard,
            req.total_shards,
            progress.cursor,
            shard_keys.len()
        );
        let (commit_id, all_bodies) = build_signed_commit_bodies(
            &next_tree,
            parents,
            "terrane-job",
            &message,
            creds,
            now,
            cursor_bodies,
        )?;
        let _ = store
            .publish_commit(
                &req.domain,
                &shard_ref,
                existing_ref,
                commit_id,
                now,
                creds.token_id,
                all_bodies,
            )
            .await?;
        published_commit = Some(commit_id);
    }

    if let Some(failed_key) = worker_error {
        return Err(RunnerError::WorkerFailed {
            key: failed_key,
            saved_cursor: progress.cursor,
        });
    }

    Ok(ShardRunOutcome {
        job: req.job,
        base_commit: req.base_commit,
        shard: req.shard,
        total_shards: req.total_shards,
        cursor: progress.cursor,
        shard_len: shard_keys.len(),
        processed: progress.result,
        cursor_cbor: encoded,
        commit_id: published_commit,
    })
}

/// Result summary returned after folding all completed shards into a target ref.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FoldOutcome {
    /// Job name.
    pub job: String,
    /// Target ref updated by the fold commit.
    pub into_ref: RefName,
    /// Number of shards folded.
    pub total_shards: usize,
    /// Digest of the newly published fold commit.
    pub commit_id: Digest,
}

/// Folds all `total_shards` shard refs (`jobs/<job>/0..total_shards`) back into
/// `into_ref` against `base_commit` using [`fold_all`].
///
/// # Errors
///
/// Returns [`RunnerError`] if any shard is missing/incomplete, cursor metadata
/// disagrees with `base_commit`, or three-way merging reports a conflict.
pub async fn fold_job(
    store_url: &str,
    domain: &Domain,
    job: &str,
    base_commit: Digest,
    total_shards: usize,
    into_ref: &RefName,
    creds: &JobCredentials,
) -> Result<FoldOutcome, RunnerError> {
    if total_shards == 0 {
        return Err(RunnerError::Usage(
            "total_shards must be greater than zero".to_owned(),
        ));
    }

    let store = JobStore::open(store_url, creds).await?;
    let objects = store.load_objects(domain).await?;
    let (_, base_tree) = load_commit_tree(&objects, &base_commit)?;

    let pinned = PinnedJob {
        job: job.as_bytes().to_vec(),
        base_commit,
        total_shards,
        keys: collect_tree_keys(&base_tree),
    };

    let existing_target = store.get_ref(domain, into_ref).await?;
    let (target_tree, target_head) = match &existing_target {
        Some((rec, _)) => match rec.target {
            RefTarget::Commit(cid) => {
                let (_, tree) = load_commit_tree(&objects, &cid)?;
                (tree, Some(cid))
            }
            RefTarget::Deleted => (base_tree.clone(), None),
        },
        None => (base_tree.clone(), None),
    };

    let mut shard_trees = Vec::with_capacity(total_shards);
    let mut parents = vec![target_head.unwrap_or(base_commit)];

    for shard_idx in 0..total_shards {
        let shard_ref = RefName::parse(&format!("jobs/{job}/{shard_idx}"))
            .map_err(|err| RunnerError::Usage(format!("invalid shard ref: {err}")))?;
        let Some((rec, _)) = store.get_ref(domain, &shard_ref).await? else {
            return Err(RunnerError::NotFound(format!(
                "missing shard ref {}",
                shard_ref.render()
            )));
        };
        let RefTarget::Commit(shard_cid) = rec.target else {
            return Err(RunnerError::Conflict(format!(
                "shard ref {} is deleted",
                shard_ref.render()
            )));
        };
        let (_, head_tree) = load_commit_tree(&objects, &shard_cid)?;
        let Some(cursor_rec) = read_cursor_from_tree(&objects, &head_tree)? else {
            return Err(RunnerError::Corrupt(format!(
                "shard {} missing cursor record",
                shard_ref.render()
            )));
        };
        if !pinned.matches_cursor(&cursor_rec) || cursor_rec.shard != shard_idx as u64 {
            return Err(RunnerError::Conflict(format!(
                "shard {} cursor metadata does not match job/base/shards",
                shard_ref.render()
            )));
        }
        let expected_keys = pinned
            .shard_keys(shard_idx)
            .ok_or_else(|| RunnerError::Usage(format!("shard {shard_idx} out of range")))?;
        let expected_cursor = expected_keys.len() as u64;
        if cursor_rec.cursor != expected_cursor {
            return Err(RunnerError::Conflict(format!(
                "shard {} is incomplete (cursor {} != expected {})",
                shard_ref.render(),
                cursor_rec.cursor,
                expected_cursor
            )));
        }
        shard_trees.push(strip_cursor_dir(&head_tree));
        parents.push(shard_cid);
    }

    let base_clean = strip_cursor_dir(&base_tree);
    let target_clean = strip_cursor_dir(&target_tree);
    let folded = fold_all(&base_clean, target_clean, &shard_trees, |b, o, t| {
        merge_trees(MergePolicy::Fail, b, o, t).ok()
    })
    .ok_or_else(|| RunnerError::Conflict("merge conflict while folding shards".to_owned()))?;

    let now = SystemClock.realtime_secs();
    let message = format!("fold job {job} ({total_shards} shards)");
    let (commit_id, bodies) = build_signed_commit_bodies(
        &folded,
        parents,
        "terrane-job",
        &message,
        creds,
        now,
        Vec::new(),
    )?;
    let _ = store
        .publish_commit(
            domain,
            into_ref,
            existing_target,
            commit_id,
            now,
            creds.token_id,
            bodies,
        )
        .await?;

    Ok(FoldOutcome {
        job: job.to_owned(),
        into_ref: into_ref.clone(),
        total_shards,
        commit_id,
    })
}

/// Reads the persisted [`CursorRecord`] for every shard under `jobs/<job>/*`.
///
/// # Errors
///
/// Returns [`RunnerError`] if opening or reading from the store fails.
pub async fn inspect_job_status(
    store_url: &str,
    domain: &Domain,
    job: &str,
    creds: &JobCredentials,
) -> Result<Vec<(String, Option<CursorRecord>, RefRecord)>, RunnerError> {
    let store = JobStore::open(store_url, creds).await?;
    let objects = store.load_objects(domain).await?;
    let mut rows = Vec::new();

    match &store {
        JobStore::Direct(raw) => {
            let dom_str = domain
                .render()
                .map_err(|err| RunnerError::Corrupt(err.to_string()))?;
            let prefix = format!("{dom_str}/refs/jobs/{job}/");
            let entries = raw
                .list_prefix(&prefix)
                .await
                .map_err(|err| RunnerError::Unavailable(err.to_string()))?;
            for entry in entries {
                let Some(ref_str) = entry.key.strip_prefix(&format!("{dom_str}/refs/")) else {
                    continue;
                };
                if let Some(got) = raw
                    .get(&entry.key)
                    .await
                    .map_err(|err| RunnerError::Unavailable(err.to_string()))?
                    && let Ok(ref_rec) = decode_ref_record(&got.value)
                {
                    let cursor = match ref_rec.target {
                        RefTarget::Commit(cid) => load_commit_tree(&objects, &cid)
                            .ok()
                            .and_then(|(_, tree)| read_cursor_from_tree(&objects, &tree).ok())
                            .flatten(),
                        RefTarget::Deleted => None,
                    };
                    rows.push((ref_str.to_owned(), cursor, ref_rec));
                }
            }
        }
        JobStore::Gateway(client) => {
            let prefix = vec![b"jobs".to_vec(), job.as_bytes().to_vec()];
            let listed = client
                .list_refs(domain, prefix)
                .await
                .map_err(|err| RunnerError::Unavailable(err.to_string()))?;
            for (path_parts, commit_id) in listed.0 {
                let ref_str = path_parts
                    .iter()
                    .map(|p| String::from_utf8_lossy(p).into_owned())
                    .collect::<Vec<_>>()
                    .join("/");
                let cursor = load_commit_tree(&objects, &commit_id)
                    .ok()
                    .and_then(|(_, tree)| read_cursor_from_tree(&objects, &tree).ok())
                    .flatten();
                rows.push((
                    ref_str,
                    cursor,
                    RefRecord {
                        target: RefTarget::Commit(commit_id),
                        seq: 0,
                        epoch: 0,
                        retired: Vec::new(),
                    },
                ));
            }
        }
    }

    Ok(rows)
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::sync::Arc;

    use bytes::Bytes;
    use tempfile::TempDir;
    use terrane_format::manifest::store_file;
    use terrane_format::records::StoreRecord;
    use terrane_pack::{PackBody, PackCodec};
    use terrane_store::backend::ObjectStore;
    use terrane_store::fs::FsStore;

    use super::*;

    async fn seed_store_with_files(
        dir: &Path,
        creds: &JobCredentials,
        names: &[&str],
        include_used_sidecar: bool,
    ) -> (JobStore, Digest, Node) {
        let Ok(fs) = FsStore::open(dir) else {
            panic!("open fs");
        };
        let Ok(store_bytes) = (StoreRecord { uuid: [0x12; 16] }).encode() else {
            panic!("encode STORE");
        };
        let _ = fs.create("STORE", Bytes::from(store_bytes)).await;

        let mut bodies = Vec::new();
        let mut entries = Vec::new();
        for name in names {
            let payload = format!("val-{name}");
            let Ok((cref, objs)) = store_file(payload.as_bytes()) else {
                panic!("store file");
            };
            for obj in objs {
                bodies.push(PackBody {
                    kind: obj.kind,
                    id: obj.id,
                    codec: PackCodec::Raw,
                    stored: obj.body,
                });
            }
            entries.push((
                name.as_bytes().to_vec(),
                Node::File {
                    executable: false,
                    size: payload.len() as u64,
                    content: cref,
                },
            ));
        }

        if include_used_sidecar {
            let used_bytes = b"used-sidecar-bytes";
            let Ok((used_ref, used_objs)) = store_file(used_bytes) else {
                panic!("store used");
            };
            for obj in used_objs {
                bodies.push(PackBody {
                    kind: obj.kind,
                    id: obj.id,
                    codec: PackCodec::Raw,
                    stored: obj.body,
                });
            }
            entries.push((
                CURSOR_DIR.to_vec(),
                Node::Dir(vec![(
                    b"used".to_vec(),
                    Node::File {
                        executable: false,
                        size: used_bytes.len() as u64,
                        content: used_ref,
                    },
                )]),
            ));
        }

        entries.sort_by(|a, b| a.0.cmp(&b.0));
        let tree = Node::Dir(entries);
        let Ok((cid, all_bodies)) =
            build_signed_commit_bodies(&tree, Vec::new(), "test", "base", creds, 100, bodies)
        else {
            panic!("build base commit");
        };
        let store = JobStore::Direct(Arc::new(fs));
        let Ok(main_ref) = RefName::parse("heads/main") else {
            panic!("ref");
        };
        assert!(
            store
                .publish_commit(
                    &Domain::Public,
                    &main_ref,
                    None,
                    cid,
                    100,
                    creds.token_id,
                    all_bodies,
                )
                .await
                .is_ok()
        );
        (store, cid, tree)
    }

    #[tokio::test]
    async fn store_backed_shard_resume_failure_checkpoint_and_fold() {
        let Ok(tmp) = TempDir::new() else {
            panic!("tempdir");
        };
        let creds = JobCredentials {
            token: None,
            token_id: Digest::ZERO,
            signing_seed: [0x33; 32],
        };
        let (_store, base_cid, _tree) = seed_store_with_files(
            tmp.path(),
            &creds,
            &["alpha", "beta", "gamma", "delta"],
            false,
        )
        .await;
        let store_url = format!("file://{}", tmp.path().display());

        let Ok(out0) = run_shard(
            ShardRunRequest {
                store_url: Some(store_url.clone()),
                domain: Domain::Public,
                job: "reindex".to_owned(),
                base_commit: base_cid,
                total_shards: 2,
                shard: 0,
                resume_cursor: None,
                keys: Vec::new(),
                command: Vec::new(),
            },
            &creds,
        )
        .await
        else {
            panic!("shard 0 run failed");
        };
        assert_eq!(out0.shard_len, 2);
        assert_eq!(out0.cursor, 2);
        assert!(out0.commit_id.is_some());

        // Re-running shard 0 auto-resumes from cursor 2 without emitting a duplicate commit.
        let Ok(out0_again) = run_shard(
            ShardRunRequest {
                store_url: Some(store_url.clone()),
                domain: Domain::Public,
                job: "reindex".to_owned(),
                base_commit: base_cid,
                total_shards: 2,
                shard: 0,
                resume_cursor: None,
                keys: Vec::new(),
                command: Vec::new(),
            },
            &creds,
        )
        .await
        else {
            panic!("shard 0 resume failed");
        };
        assert_eq!(out0_again.processed, 0);
        assert_eq!(out0_again.cursor, 2);
        assert_eq!(out0_again.commit_id, None);

        let Ok(out1) = run_shard(
            ShardRunRequest {
                store_url: Some(store_url.clone()),
                domain: Domain::Public,
                job: "reindex".to_owned(),
                base_commit: base_cid,
                total_shards: 2,
                shard: 1,
                resume_cursor: None,
                keys: Vec::new(),
                command: Vec::new(),
            },
            &creds,
        )
        .await
        else {
            panic!("shard 1 run failed");
        };
        assert_eq!(out1.cursor, 2);

        let Ok(into_ref) = RefName::parse("heads/main") else {
            panic!("ref");
        };
        assert!(
            fold_job(
                &store_url,
                &Domain::Public,
                "reindex",
                base_cid,
                0,
                &into_ref,
                &creds,
            )
            .await
            .is_err()
        );

        let Ok(fold) = fold_job(
            &store_url,
            &Domain::Public,
            "reindex",
            base_cid,
            2,
            &into_ref,
            &creds,
        )
        .await
        else {
            panic!("fold_job failed");
        };
        assert_eq!(fold.total_shards, 2);
    }

    #[tokio::test]
    async fn fold_job_preserves_terrane_used_and_rejects_incomplete_shard() {
        let Ok(tmp) = TempDir::new() else {
            panic!("tempdir");
        };
        let creds = JobCredentials {
            token: None,
            token_id: Digest::ZERO,
            signing_seed: [0x44; 32],
        };
        let (store, base_cid, base_tree) =
            seed_store_with_files(tmp.path(), &creds, &["alpha", "beta"], true).await;
        let Ok(main_ref) = RefName::parse("heads/main") else {
            panic!("ref");
        };
        let store_url = format!("file://{}", tmp.path().display());

        // Write an incomplete shard 0 (cursor = 1, shard has 2 keys) and verify fold_job rejects it.
        let incomplete_rec = CursorRecord {
            job: b"sidecar-job".to_vec(),
            shard: 0,
            total_shards: 1,
            base_commit: base_cid,
            cursor: 1,
        };
        let Ok(incomplete_cbor) = encode_cursor(&incomplete_rec) else {
            panic!("encode cursor");
        };
        let Ok((inc_tree, inc_cursor_bodies)) =
            insert_cursor_into_tree(&base_tree, &incomplete_cbor)
        else {
            panic!("insert cursor");
        };
        let Ok((inc_cid, inc_bodies)) = build_signed_commit_bodies(
            &inc_tree,
            vec![base_cid],
            "test",
            "incomplete shard",
            &creds,
            101,
            inc_cursor_bodies,
        ) else {
            panic!("build incomplete");
        };
        let Ok(shard_ref) = RefName::parse("jobs/sidecar-job/0") else {
            panic!("shard ref");
        };
        assert!(
            store
                .publish_commit(
                    &Domain::Public,
                    &shard_ref,
                    None,
                    inc_cid,
                    101,
                    creds.token_id,
                    inc_bodies,
                )
                .await
                .is_ok()
        );

        let err = fold_job(
            &store_url,
            &Domain::Public,
            "sidecar-job",
            base_cid,
            1,
            &main_ref,
            &creds,
        )
        .await;
        assert!(
            matches!(err, Err(RunnerError::Conflict(_))),
            "expected Conflict on incomplete shard, got: {err:?}"
        );

        let Ok(done) = run_shard(
            ShardRunRequest {
                store_url: Some(store_url.clone()),
                domain: Domain::Public,
                job: "sidecar-job".to_owned(),
                base_commit: base_cid,
                total_shards: 1,
                shard: 0,
                resume_cursor: None,
                keys: Vec::new(),
                command: Vec::new(),
            },
            &creds,
        )
        .await
        else {
            panic!("finish shard");
        };
        assert_eq!(done.cursor, 2);
        assert_eq!(done.processed, 1);

        // Fold succeeds and `.terrane/used` survives while `.terrane/cursor` is stripped.
        let Ok(fold) = fold_job(
            &store_url,
            &Domain::Public,
            "sidecar-job",
            base_cid,
            1,
            &main_ref,
            &creds,
        )
        .await
        else {
            panic!("fold_job failed");
        };
        let Ok(objects) = store.load_objects(&Domain::Public).await else {
            panic!("load objects");
        };
        let Ok((_, folded_tree)) = load_commit_tree(&objects, &fold.commit_id) else {
            panic!("load folded tree");
        };
        assert!(
            folded_tree.lookup(&[CURSOR_DIR, b"used"]).is_some(),
            ".terrane/used must survive fold_job"
        );
        assert!(
            folded_tree.lookup(&[CURSOR_DIR, CURSOR_FILE]).is_none(),
            ".terrane/cursor must be stripped by fold_job"
        );
    }
}
