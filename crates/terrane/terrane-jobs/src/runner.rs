//! Store-backed resumable shard execution and fold-back engine for `terrane-job`.
//!
//! Persists canonical CBOR [`CursorRecord`] checkpoints inside signed WAL
//! segments (`ns = "jobs"` + `ns = "refs"`), auto-resumes after verifying
//! [`PinnedJob::matches_cursor`], checkpoints partial progress even if a child
//! command fails mid-shard, and folds completed shard trees back into a target
//! ref via [`fold_all`].

use std::process::Command;

use terrane_core::algebra::{MergePolicy, merge as merge_trees};
use terrane_core::base::Digest;
use terrane_core::ident::format_digest;
use terrane_core::refs::RefName;
use terrane_core::tree::Node;
use terrane_format::domain::Domain;
use terrane_store::clock::{Clock, SystemClock};
use thiserror::Error;

pub use crate::credentials::JobCredentials;
pub use crate::pack_cache::{GatewayPackCache, PackCacheError, PackCacheErrorKind};
pub use crate::store::JobStore;
use crate::store::{
    ShardCheckpoint, build_signed_commit_bodies, collect_tree_keys, load_commit_tree,
};
use crate::{
    CursorRecord, MAX_JOB_NAME_BYTES, PinnedJob, Progress, encode_cursor, fold_all, job_writer_id,
};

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

    /// Cursor mismatch, merge conflict, or WAL sequence conflict.
    #[error("{0}")]
    Conflict(String),

    /// Corrupt commit, tree, pack, WAL segment, or cursor record.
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
    /// Job name (`valid_utf8_name`, at most [`MAX_JOB_NAME_BYTES`] bytes).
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

/// Status row returned by [`inspect_job_status`] for one recorded job shard.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobShardStatus {
    /// Multimap key under `ns = "jobs"` (`<job>/<shard:020>`).
    pub key: String,
    /// Persisted [`CursorRecord`] for this shard.
    pub cursor: CursorRecord,
    /// Shard commit digest recorded with this checkpoint.
    pub commit_id: Digest,
    /// WAL segment sequence number that recorded this checkpoint.
    pub seq: u64,
}

/// Runs one shard of a pinned job, auto-resuming from `ns = "jobs"` WAL
/// checkpoints, checkpointing progress even on mid-shard worker failure, and
/// appending a signed WAL checkpoint segment (`ns = "jobs"` + `ns = "refs"`).
///
/// # Errors
///
/// Returns [`RunnerError`] on store failure, cursor mismatch, or child failure.
pub async fn run_shard(
    req: ShardRunRequest,
    creds: &JobCredentials,
) -> Result<ShardRunOutcome, RunnerError> {
    if req.job.len() > MAX_JOB_NAME_BYTES {
        return Err(RunnerError::Usage(format!(
            "job name exceeds maximum length of {MAX_JOB_NAME_BYTES} bytes"
        )));
    }

    let store = match &req.store_url {
        Some(url) => Some(JobStore::open(url, creds).await?),
        None => None,
    };

    let shard_ref = RefName::parse(&format!("jobs/{}/{}", req.job, req.shard))
        .map_err(|err| RunnerError::Usage(format!("invalid job ref: {err}")))?;

    let mut base_tree = Node::empty_dir();
    let mut keys = req.keys.clone();
    let mut existing_checkpoint: Option<ShardCheckpoint> = None;
    let mut shard_tree: Option<Node> = None;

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

        existing_checkpoint = store
            .get_shard_checkpoint(&req.domain, req.job.as_bytes(), req.shard as u64)
            .await?;
        if let Some(cp) = &existing_checkpoint {
            let (_, head_tree) = load_commit_tree(&objects, &cp.commit_id)?;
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
    if let Some(cp) = &existing_checkpoint {
        if !pinned.matches_cursor(&cp.cursor) {
            return Err(RunnerError::Conflict(format!(
                "existing cursor on {} does not match pinned job/base/shards",
                shard_ref.render()
            )));
        }
        let persisted = usize::try_from(cp.cursor.cursor)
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
        existing_checkpoint.is_some() && progress.cursor == start_cursor && worker_error.is_none();
    let should_persist = store.is_some()
        && !already_persisted_same_cursor
        && (existing_checkpoint.is_none()
            || progress.cursor > start_cursor
            || worker_error.is_none());

    if should_persist && let Some(store) = &store {
        let parents = match &existing_checkpoint {
            Some(cp) => vec![cp.commit_id],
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
            &working_tree,
            parents.clone(),
            "terrane-job",
            &message,
            creds,
            now,
            Vec::new(),
        )?;
        let writer = job_writer_id(req.job.as_bytes(), req.shard as u64);
        let _ = store
            .publish_shard_checkpoint(
                &req.domain,
                &writer,
                &shard_ref,
                &record,
                commit_id,
                parents,
                now,
                creds,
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

/// Folds all `total_shards` completed shard checkpoints back into `into_ref`
/// against `base_commit` using [`fold_all`].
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
    if job.len() > MAX_JOB_NAME_BYTES {
        return Err(RunnerError::Usage(format!(
            "job name exceeds maximum length of {MAX_JOB_NAME_BYTES} bytes"
        )));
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

    let target_head = store.get_ref_head(domain, into_ref).await?;
    let target_tree = match target_head {
        Some(cid) => {
            let (_, tree) = load_commit_tree(&objects, &cid)?;
            tree
        }
        None => base_tree.clone(),
    };

    let mut shard_trees = Vec::with_capacity(total_shards);
    let mut parents = vec![target_head.unwrap_or(base_commit)];

    for shard_idx in 0..total_shards {
        let Some(cp) = store
            .get_shard_checkpoint(domain, job.as_bytes(), shard_idx as u64)
            .await?
        else {
            return Err(RunnerError::NotFound(format!(
                "missing shard checkpoint for job {job} shard {shard_idx}"
            )));
        };
        if !pinned.matches_cursor(&cp.cursor) || cp.cursor.shard != shard_idx as u64 {
            return Err(RunnerError::Conflict(format!(
                "shard {shard_idx} cursor metadata does not match job/base/shards"
            )));
        }
        let expected_keys = pinned
            .shard_keys(shard_idx)
            .ok_or_else(|| RunnerError::Usage(format!("shard {shard_idx} out of range")))?;
        let expected_cursor = expected_keys.len() as u64;
        if cp.cursor.cursor != expected_cursor {
            return Err(RunnerError::Conflict(format!(
                "shard {shard_idx} is incomplete (cursor {} != expected {})",
                cp.cursor.cursor, expected_cursor
            )));
        }
        let (_, head_tree) = load_commit_tree(&objects, &cp.commit_id)?;
        shard_trees.push(head_tree);
        parents.push(cp.commit_id);
    }

    let folded = fold_all(&base_tree, target_tree, &shard_trees, |b, o, t| {
        merge_trees(MergePolicy::Fail, b, o, t).ok()
    })
    .ok_or_else(|| RunnerError::Conflict("merge conflict while folding shards".to_owned()))?;

    let now = SystemClock.realtime_secs();
    let message = format!("fold job {job} ({total_shards} shards)");
    let (commit_id, bodies) = build_signed_commit_bodies(
        &folded,
        parents.clone(),
        "terrane-job",
        &message,
        creds,
        now,
        Vec::new(),
    )?;
    let writer = format!("job-fold-{job}");
    let _ = store
        .publish_ref_commit(
            domain,
            writer.as_bytes(),
            into_ref,
            commit_id,
            parents,
            now,
            creds,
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

/// Reads the persisted [`CursorRecord`] for every shard under `ns = "jobs"` for `job`.
///
/// # Errors
///
/// Returns [`RunnerError`] if opening or reading from the store fails.
pub async fn inspect_job_status(
    store_url: &str,
    domain: &Domain,
    job: &str,
    creds: &JobCredentials,
) -> Result<Vec<JobShardStatus>, RunnerError> {
    let store = JobStore::open(store_url, creds).await?;
    let checkpoints = store.list_job_checkpoints(domain, job.as_bytes()).await?;
    Ok(checkpoints
        .into_iter()
        .map(|(key, cp)| JobShardStatus {
            key,
            cursor: cp.cursor,
            commit_id: cp.commit_id,
            seq: cp.seq,
        })
        .collect())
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
    ) -> Result<(JobStore, Digest, Node), Box<dyn std::error::Error>> {
        let fs = FsStore::open(dir)?;
        let store_bytes = StoreRecord::new([0x12; 16]).encode()?;
        let _ = fs.create("STORE", Bytes::from(store_bytes)).await?;

        let mut bodies = Vec::new();
        let mut entries = Vec::new();
        for name in names {
            let payload = format!("val-{name}");
            let (cref, objs) = store_file(payload.as_bytes())?;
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

        entries.sort_by(|a, b| a.0.cmp(&b.0));
        let tree = Node::Dir(entries);
        let (cid, all_bodies) =
            build_signed_commit_bodies(&tree, Vec::new(), "test", "base", creds, 100, bodies)?;
        let store = JobStore::Direct(Arc::new(fs));
        let main_ref = RefName::parse("heads/main")?;
        let _ = store
            .publish_ref_commit(
                &Domain::Public,
                b"seed-writer",
                &main_ref,
                cid,
                Vec::new(),
                100,
                creds,
                all_bodies,
            )
            .await?;
        Ok((store, cid, tree))
    }

    #[tokio::test]
    async fn store_backed_wal_shard_resume_and_fold() -> Result<(), Box<dyn std::error::Error>> {
        let tmp = TempDir::new()?;
        let creds = JobCredentials {
            token: None,
            token_id: Digest::ZERO,
            signing_seed: [0x33; 32],
        };
        let (_store, base_cid, _tree) =
            seed_store_with_files(tmp.path(), &creds, &["alpha", "beta", "gamma", "delta"]).await?;
        let store_url = format!("file://{}", tmp.path().display());

        let out0 = run_shard(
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
        .await?;
        assert_eq!(out0.shard_len, 2);
        assert_eq!(out0.cursor, 2);
        assert!(out0.commit_id.is_some());

        // Re-running shard 0 auto-resumes from cursor 2 without emitting a duplicate WAL segment.
        let out0_again = run_shard(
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
        .await?;
        assert_eq!(out0_again.processed, 0);
        assert_eq!(out0_again.cursor, 2);
        assert_eq!(out0_again.commit_id, None);

        let out1 = run_shard(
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
        .await?;
        assert_eq!(out1.cursor, 2);

        let status = inspect_job_status(&store_url, &Domain::Public, "reindex", &creds).await?;
        assert_eq!(status.len(), 2);

        let into_ref = RefName::parse("heads/main")?;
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

        let fold = fold_job(
            &store_url,
            &Domain::Public,
            "reindex",
            base_cid,
            2,
            &into_ref,
            &creds,
        )
        .await?;
        assert_eq!(fold.total_shards, 2);
        Ok(())
    }

    #[tokio::test]
    async fn fold_job_rejects_incomplete_wal_shard_and_keeps_tree_clean()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = TempDir::new()?;
        let creds = JobCredentials {
            token: None,
            token_id: Digest::ZERO,
            signing_seed: [0x44; 32],
        };
        let (store, base_cid, base_tree) =
            seed_store_with_files(tmp.path(), &creds, &["alpha", "beta"]).await?;
        let main_ref = RefName::parse("heads/main")?;
        let store_url = format!("file://{}", tmp.path().display());

        let incomplete_rec = CursorRecord {
            job: b"wal-job".to_vec(),
            shard: 0,
            total_shards: 1,
            base_commit: base_cid,
            cursor: 1,
        };
        let (inc_cid, inc_bodies) = build_signed_commit_bodies(
            &base_tree,
            vec![base_cid],
            "test",
            "incomplete shard",
            &creds,
            101,
            Vec::new(),
        )?;
        let shard_ref = RefName::parse("jobs/wal-job/0")?;
        let writer = job_writer_id(b"wal-job", 0);
        let _ = store
            .publish_shard_checkpoint(
                &Domain::Public,
                &writer,
                &shard_ref,
                &incomplete_rec,
                inc_cid,
                vec![base_cid],
                101,
                &creds,
                inc_bodies,
            )
            .await?;

        let err = fold_job(
            &store_url,
            &Domain::Public,
            "wal-job",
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

        let done = run_shard(
            ShardRunRequest {
                store_url: Some(store_url.clone()),
                domain: Domain::Public,
                job: "wal-job".to_owned(),
                base_commit: base_cid,
                total_shards: 1,
                shard: 0,
                resume_cursor: None,
                keys: Vec::new(),
                command: Vec::new(),
            },
            &creds,
        )
        .await?;
        assert_eq!(done.cursor, 2);
        assert_eq!(done.processed, 1);

        let fold = fold_job(
            &store_url,
            &Domain::Public,
            "wal-job",
            base_cid,
            1,
            &main_ref,
            &creds,
        )
        .await?;
        let objects = store.load_objects(&Domain::Public).await?;
        let (_, folded_tree) = load_commit_tree(&objects, &fold.commit_id)?;
        assert!(folded_tree.lookup(&[b".terrane".as_slice()]).is_none());
        Ok(())
    }
}
