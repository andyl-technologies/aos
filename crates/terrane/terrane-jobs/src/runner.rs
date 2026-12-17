//! Store-backed resumable shard execution and fold-back engine for `terrane-job`.
//!
//! Persists canonical CBOR [`CursorRecord`] checkpoints inside signed WAL
//! segments (`ns = "jobs"` + `ns = "refs"`) after every completed key,
//! auto-resumes after verifying [`PinnedJob::matches_cursor`], captures per-key
//! worker directory mutations from `TERRANE_OUTPUT_DIR` into the shard tree
//! without corrupting untouched sibling keys, and folds completed shard trees
//! back into a target ref via [`fold_all`].

use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;

use tempfile::TempDir;
use terrane_core::algebra::{MergePolicy, merge as merge_trees};
use terrane_core::base::{Digest, valid_utf8_name};
use terrane_core::ident::format_digest;
use terrane_core::refs::RefName;
use terrane_core::tree::Node;
use terrane_format::domain::Domain;
use terrane_format::manifest::store_file;
use terrane_pack::{PackBody, PackCodec};
use terrane_store::clock::{Clock, SystemClock};
use thiserror::Error;
use tokio::process::Command;

pub use crate::credentials::JobCredentials;
pub use crate::pack_cache::{GatewayPackCache, PackCacheError, PackCacheErrorKind};
pub use crate::store::{JobStore, catalog_config_from_env, validate_gateway_http_policy};
use crate::store::{ShardCheckpoint, build_signed_commit_bodies, collect_tree_keys};
use crate::{
    CursorRecord, MAX_JOB_NAME_BYTES, PinnedJob, Progress, encode_cursor, fold_all, job_writer_id,
};

/// Sentinel filename inside `TERRANE_OUTPUT_DIR` requesting removal of the
/// current `TERRANE_KEY` from the shard tree.
const DELETE_KEY_SENTINEL: &str = ".terrane-delete";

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
    /// Permit plaintext `http://` gateway URLs for non-loopback hosts.
    pub allow_insecure_http: bool,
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

fn upsert_dir_entry(tree: &mut Node, name: Vec<u8>, value: Node) -> Result<(), RunnerError> {
    let Node::Dir(entries) = tree else {
        return Err(RunnerError::Corrupt(
            "expected root tree node to be a directory".to_owned(),
        ));
    };
    match entries.binary_search_by(|(k, _)| k.as_slice().cmp(name.as_slice())) {
        Ok(idx) => entries[idx].1 = value,
        Err(idx) => entries.insert(idx, (name, value)),
    }
    Ok(())
}

fn remove_dir_entry(tree: &mut Node, name: &[u8]) {
    if let Node::Dir(entries) = tree
        && let Ok(idx) = entries.binary_search_by(|(k, _)| k.as_slice().cmp(name))
    {
        entries.remove(idx);
    }
}

fn materialize_node_to_path<'a>(
    store: &'a JobStore,
    domain: &'a Domain,
    node: &'a Node,
    dest: &'a Path,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), RunnerError>> + Send + 'a>> {
    Box::pin(async move {
        match node {
            Node::File {
                executable,
                content,
                ..
            } => {
                let bytes = store.read_content_bytes(domain, content).await?;
                fs::write(dest, &bytes).map_err(|err| RunnerError::Unavailable(err.to_string()))?;
                #[cfg(unix)]
                if *executable {
                    let _ = fs::set_permissions(dest, fs::Permissions::from_mode(0o755));
                }
            }
            Node::Dir(entries) => {
                fs::create_dir_all(dest)
                    .map_err(|err| RunnerError::Unavailable(err.to_string()))?;
                for (name, child) in entries {
                    let name_str = std::str::from_utf8(name)
                        .map_err(|_| RunnerError::Corrupt("non-UTF8 tree entry name".to_owned()))?;
                    if !valid_utf8_name(name) {
                        return Err(RunnerError::Corrupt(format!(
                            "invalid tree entry name `{name_str}`"
                        )));
                    }
                    let child_dest = dest.join(name_str);
                    materialize_node_to_path(store, domain, child, &child_dest).await?;
                }
            }
            Node::Symlink(target) => {
                #[cfg(unix)]
                {
                    use std::os::unix::ffi::OsStrExt as _;
                    let target_os = std::ffi::OsStr::from_bytes(target);
                    std::os::unix::fs::symlink(target_os, dest)
                        .map_err(|err| RunnerError::Unavailable(err.to_string()))?;
                }
                #[cfg(not(unix))]
                {
                    let _ = (target, dest);
                }
            }
        }
        Ok(())
    })
}

fn scan_output_node(path: &Path, bodies: &mut Vec<PackBody>) -> Result<Node, RunnerError> {
    let meta = fs::symlink_metadata(path)
        .map_err(|err| RunnerError::Unavailable(format!("stat worker output: {err}")))?;
    let ft = meta.file_type();
    if ft.is_symlink() {
        let target = fs::read_link(path)
            .map_err(|err| RunnerError::Unavailable(format!("readlink worker output: {err}")))?;
        #[cfg(unix)]
        let bytes = {
            use std::os::unix::ffi::OsStrExt as _;
            target.as_os_str().as_bytes().to_vec()
        };
        #[cfg(not(unix))]
        let bytes = target.to_string_lossy().as_bytes().to_vec();
        return Ok(Node::Symlink(bytes));
    }
    if ft.is_file() {
        let raw = fs::read(path)
            .map_err(|err| RunnerError::Unavailable(format!("read worker output file: {err}")))?;
        let (content, objs) = store_file(&raw)
            .map_err(|err| RunnerError::Corrupt(format!("chunk worker output file: {err}")))?;
        for obj in objs {
            bodies.push(PackBody {
                kind: obj.kind,
                id: obj.id,
                codec: PackCodec::Raw,
                stored: obj.body,
            });
        }
        #[cfg(unix)]
        let executable = (meta.permissions().mode() & 0o111) != 0;
        #[cfg(not(unix))]
        let executable = false;
        return Ok(Node::File {
            executable,
            size: raw.len() as u64,
            content,
        });
    }
    if ft.is_dir() {
        let mut entries: Vec<(Vec<u8>, Node)> = Vec::new();
        for entry in fs::read_dir(path)
            .map_err(|err| RunnerError::Unavailable(format!("read worker output dir: {err}")))?
        {
            let entry = entry.map_err(|err| {
                RunnerError::Unavailable(format!("read worker output dir entry: {err}"))
            })?;
            let name_os = entry.file_name();
            let Some(name_str) = name_os.to_str() else {
                return Err(RunnerError::Corrupt(
                    "worker output contains non-UTF8 filename".to_owned(),
                ));
            };
            if !valid_utf8_name(name_str.as_bytes()) {
                return Err(RunnerError::Corrupt(format!(
                    "worker output contains invalid filename `{name_str}`"
                )));
            }
            let child = scan_output_node(&entry.path(), bodies)?;
            entries.push((name_str.as_bytes().to_vec(), child));
        }
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        return Ok(Node::Dir(entries));
    }
    Err(RunnerError::Corrupt(format!(
        "unsupported file type in worker output at {}",
        path.display()
    )))
}

/// Captures mutations written by a worker into `out_dir` and applies them onto
/// `working_tree`, returning any new content pack bodies produced.
fn apply_worker_output_mutations(
    out_dir: &Path,
    key: &str,
    working_tree: &mut Node,
) -> Result<Vec<PackBody>, RunnerError> {
    let mut entries = Vec::new();
    for entry in fs::read_dir(out_dir)
        .map_err(|err| RunnerError::Unavailable(format!("read worker output dir: {err}")))?
    {
        let entry = entry
            .map_err(|err| RunnerError::Unavailable(format!("read worker output entry: {err}")))?;
        entries.push(entry);
    }
    entries.sort_by_key(fs::DirEntry::file_name);

    let mut bodies = Vec::new();
    let mut delete_requested = false;
    for entry in entries {
        let name_os = entry.file_name();
        let Some(name_str) = name_os.to_str() else {
            return Err(RunnerError::Corrupt(
                "worker output contains non-UTF8 entry name".to_owned(),
            ));
        };
        if name_str == DELETE_KEY_SENTINEL {
            delete_requested = true;
            continue;
        }
        if !valid_utf8_name(name_str.as_bytes()) {
            return Err(RunnerError::Corrupt(format!(
                "worker output contains invalid entry name `{name_str}`"
            )));
        }
        let node = scan_output_node(&entry.path(), &mut bodies)?;
        upsert_dir_entry(working_tree, name_str.as_bytes().to_vec(), node)?;
    }
    if delete_requested {
        remove_dir_entry(working_tree, key.as_bytes());
    }
    Ok(bodies)
}

/// Runs one shard of a pinned job, auto-resuming from `ns = "jobs"` WAL
/// checkpoints, capturing per-key worker tree mutations from
/// `TERRANE_OUTPUT_DIR`, and durably checkpointing after every completed key
/// (`ns = "jobs"` + `ns = "refs"`).
///
/// # Errors
///
/// Returns [`RunnerError`] on store failure, cursor mismatch, plaintext HTTP
/// refusal, or child failure.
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
        Some(url) => {
            let cfg = catalog_config_from_env()?;
            Some(JobStore::open_with_options(url, creds, req.allow_insecure_http, cfg).await?)
        }
        None => None,
    };

    let shard_ref = RefName::parse(&format!("jobs/{}/{}", req.job, req.shard))
        .map_err(|err| RunnerError::Usage(format!("invalid job ref: {err}")))?;

    let mut base_tree = Node::empty_dir();
    let mut keys = req.keys.clone();
    let mut existing_checkpoint: Option<ShardCheckpoint> = None;
    let mut shard_tree: Option<Node> = None;

    if let Some(store) = &store {
        match store.load_commit_tree(&req.domain, &req.base_commit).await {
            Ok((_, loaded_base)) => {
                base_tree = loaded_base;
                if keys.is_empty() {
                    keys = collect_tree_keys(&base_tree);
                }
            }
            Err(RunnerError::NotFound(_)) if !keys.is_empty() => {}
            Err(RunnerError::NotFound(_)) => {
                return Err(RunnerError::NotFound(format!(
                    "base commit {} not found in store and no --key arguments supplied",
                    format_digest(&req.base_commit)
                )));
            }
            Err(err) => return Err(err),
        }

        existing_checkpoint = store
            .get_shard_checkpoint(&req.domain, req.job.as_bytes(), req.shard as u64)
            .await?;
        if let Some(cp) = &existing_checkpoint {
            let (_, head_tree) = store.load_commit_tree(&req.domain, &cp.commit_id).await?;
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

    let mut working_tree = shard_tree.unwrap_or(base_tree);
    let mut parent_commit = existing_checkpoint
        .as_ref()
        .map_or(req.base_commit, |cp| cp.commit_id);
    let mut published_commit = None;
    let writer = job_writer_id(req.job.as_bytes(), req.shard as u64);

    // For an empty shard that has never been checkpointed, record cursor 0 once.
    if shard_keys.is_empty()
        && existing_checkpoint.is_none()
        && let Some(store) = &store
    {
        let record = CursorRecord {
            job: pinned.job.clone(),
            shard: req.shard as u64,
            total_shards: req.total_shards as u64,
            base_commit: req.base_commit,
            cursor: 0,
        };
        let now = SystemClock.realtime_secs();
        let message = format!(
            "job {} shard {}/{} cursor 0/0",
            req.job, req.shard, req.total_shards
        );
        let parents = vec![parent_commit];
        let (commit_id, all_bodies) = build_signed_commit_bodies(
            &working_tree,
            parents.clone(),
            "terrane-job",
            &message,
            creds,
            now,
            Vec::new(),
        )?;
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
        parent_commit = commit_id;
        published_commit = Some(commit_id);
    }

    while progress.cursor < shard_keys.len() {
        let key = &shard_keys[progress.cursor];
        let mut key_bodies = Vec::new();

        if let Some((program, rest)) = req.command.split_first() {
            let work_tmp = TempDir::new()
                .map_err(|err| RunnerError::Unavailable(format!("create worker tempdir: {err}")))?;
            let in_dir = work_tmp.path().join("in");
            let out_dir = work_tmp.path().join("out");
            fs::create_dir_all(&in_dir)
                .map_err(|err| RunnerError::Unavailable(format!("create worker in_dir: {err}")))?;
            fs::create_dir_all(&out_dir)
                .map_err(|err| RunnerError::Unavailable(format!("create worker out_dir: {err}")))?;

            if let Some(store) = &store
                && let Some(existing_node) = working_tree.lookup(&[key.as_bytes()])
            {
                let staged_path = in_dir.join(key);
                materialize_node_to_path(store, &req.domain, existing_node, &staged_path).await?;
            }

            let status = Command::new(program)
                .args(rest)
                .env("TERRANE_JOB", &req.job)
                .env("TERRANE_BASE_COMMIT", format_digest(&req.base_commit))
                .env("TERRANE_SHARD", req.shard.to_string())
                .env("TERRANE_TOTAL_SHARDS", req.total_shards.to_string())
                .env("TERRANE_KEY", key)
                .env("TERRANE_INPUT_DIR", &in_dir)
                .env("TERRANE_OUTPUT_DIR", &out_dir)
                .status()
                .await
                .map_err(|err| RunnerError::Unavailable(err.to_string()))?;

            if !status.success() {
                // Discard `work_tmp` without mutating `working_tree`; all
                // previous keys `0..progress.cursor` are already checkpointed.
                return Err(RunnerError::WorkerFailed {
                    key: key.clone(),
                    saved_cursor: progress.cursor,
                });
            }

            key_bodies = apply_worker_output_mutations(&out_dir, key, &mut working_tree)?;
        }

        progress.cursor += 1;
        progress.result += 1;

        // Per-key durable checkpoint: commit updated `working_tree` and advance
        // `CursorRecord` immediately so a crash or failure on subsequent keys
        // never loses completed work or corrupts sibling keys.
        if let Some(store) = &store {
            let record = CursorRecord {
                job: pinned.job.clone(),
                shard: req.shard as u64,
                total_shards: req.total_shards as u64,
                base_commit: req.base_commit,
                cursor: progress.cursor as u64,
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
            let parents = vec![parent_commit];
            let (commit_id, all_bodies) = build_signed_commit_bodies(
                &working_tree,
                parents.clone(),
                "terrane-job",
                &message,
                creds,
                now,
                key_bodies,
            )?;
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
            parent_commit = commit_id;
            published_commit = Some(commit_id);
        }
    }

    let final_record = CursorRecord {
        job: pinned.job,
        shard: req.shard as u64,
        total_shards: req.total_shards as u64,
        base_commit: req.base_commit,
        cursor: progress.cursor as u64,
    };
    let encoded =
        encode_cursor(&final_record).map_err(|err| RunnerError::Corrupt(err.to_string()))?;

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
    fold_job_with_options(
        store_url,
        domain,
        job,
        base_commit,
        total_shards,
        into_ref,
        creds,
        false,
    )
    .await
}

/// Like [`fold_job`], with explicit plaintext-HTTP opt-in for non-loopback gateways.
///
/// # Errors
///
/// Returns [`RunnerError`] if any shard is missing/incomplete, cursor metadata
/// disagrees with `base_commit`, transport policy is violated, or three-way
/// merging reports a conflict.
#[allow(clippy::too_many_arguments)]
pub async fn fold_job_with_options(
    store_url: &str,
    domain: &Domain,
    job: &str,
    base_commit: Digest,
    total_shards: usize,
    into_ref: &RefName,
    creds: &JobCredentials,
    allow_insecure_http: bool,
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

    let cfg = catalog_config_from_env()?;
    let store = JobStore::open_with_options(store_url, creds, allow_insecure_http, cfg).await?;
    let (_, base_tree) = store.load_commit_tree(domain, &base_commit).await?;

    let pinned = PinnedJob {
        job: job.as_bytes().to_vec(),
        base_commit,
        total_shards,
        keys: collect_tree_keys(&base_tree),
    };

    let target_head = store.get_ref_head(domain, into_ref).await?;
    let target_tree = match target_head {
        Some(cid) => {
            let (_, tree) = store.load_commit_tree(domain, &cid).await?;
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
        let (_, head_tree) = store.load_commit_tree(domain, &cp.commit_id).await?;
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
    inspect_job_status_with_options(store_url, domain, job, creds, false).await
}

/// Like [`inspect_job_status`], with explicit plaintext-HTTP opt-in for
/// non-loopback gateways.
///
/// # Errors
///
/// Returns [`RunnerError`] if opening or reading from the store fails or the
/// transport policy rejects a plaintext `http://` URL.
pub async fn inspect_job_status_with_options(
    store_url: &str,
    domain: &Domain,
    job: &str,
    creds: &JobCredentials,
    allow_insecure_http: bool,
) -> Result<Vec<JobShardStatus>, RunnerError> {
    let cfg = catalog_config_from_env()?;
    let store = JobStore::open_with_options(store_url, creds, allow_insecure_http, cfg).await?;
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
    use std::sync::atomic::{AtomicUsize, Ordering};

    use bytes::Bytes;
    use ed25519_dalek::SigningKey;
    use tempfile::TempDir;
    use terrane_format::manifest::store_file;
    use terrane_format::records::StoreRecord;
    use terrane_pack::{PackBody, PackCodec};
    use terrane_store::StoreError;
    use terrane_store::backend::{ByteStream, ObjectStore};
    use terrane_store::client::CatalogClientConfig;
    use terrane_store::fs::FsStore;
    use terrane_store::memory::MemoryBucket;
    use terrane_store::model::{
        CreateOutcome, GetResult, HeadResult, ListEntry, ListPage, SwapOutcome,
    };
    use url::Url;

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
        let store = JobStore::from_direct(Arc::new(fs), CatalogClientConfig::default());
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
                allow_insecure_http: false,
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
                allow_insecure_http: false,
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
                allow_insecure_http: false,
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
                allow_insecure_http: false,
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
        let (_, folded_tree) = store
            .load_commit_tree(&Domain::Public, &fold.commit_id)
            .await?;
        assert!(folded_tree.lookup(&[b".terrane".as_slice()]).is_none());
        Ok(())
    }

    #[test]
    fn plaintext_http_policy_rejects_remote_by_default_and_allows_loopback_or_opt_in() {
        let remote =
            Url::parse("http://gateway.example.com:8080").unwrap_or_else(|e| panic!("{e}"));
        assert!(matches!(
            validate_gateway_http_policy(&remote, false),
            Err(RunnerError::Usage(_))
        ));
        assert!(validate_gateway_http_policy(&remote, true).is_ok());

        for local in [
            "http://127.0.0.1:8080",
            "http://[::1]:8080",
            "http://localhost:8080",
            "https://gateway.example.com:8443",
        ] {
            let parsed = Url::parse(local).unwrap_or_else(|e| panic!("{e}"));
            assert!(
                validate_gateway_http_policy(&parsed, false).is_ok(),
                "expected {local} to be allowed by default"
            );
        }
    }

    #[tokio::test]
    async fn per_key_checkpointing_captures_tree_mutations_and_resumes_cleanly()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = TempDir::new()?;
        let creds = JobCredentials {
            token: None,
            token_id: Digest::ZERO,
            signing_seed: [0x55; 32],
        };
        let (store, base_cid, _) =
            seed_store_with_files(tmp.path(), &creds, &["alpha", "beta", "gamma", "delta"]).await?;
        let store_url = format!("file://{}", tmp.path().display());

        // Worker script: reads TERRANE_INPUT_DIR/$TERRANE_KEY, writes transformed
        // content into TERRANE_OUTPUT_DIR/$TERRANE_KEY, fails once on "beta"
        // (after writing garbage into TERRANE_OUTPUT_DIR to prove failed output
        // is discarded), and logs every key it ran into a marker file.
        let marker_dir = TempDir::new()?;
        let fail_once = marker_dir.path().join("fail-beta-once");
        let run_log = marker_dir.path().join("run.log");
        fs::write(&fail_once, b"1")?;

        let bash = std::env::var("CONFIG_SHELL")
            .ok()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "bash".to_owned());
        let script = format!(
            "printf '%s\\n' \"$TERRANE_KEY\" >> '{}'; \
             if [ \"$TERRANE_KEY\" = 'beta' ] && [ -f '{}' ]; then \
               rm -f '{}'; \
               printf 'CORRUPT-PARTIAL' > \"$TERRANE_OUTPUT_DIR/$TERRANE_KEY\"; \
               exit 1; \
             fi; \
             in_val=$(cat \"$TERRANE_INPUT_DIR/$TERRANE_KEY\"); \
             printf 'processed:%s' \"$in_val\" > \"$TERRANE_OUTPUT_DIR/$TERRANE_KEY\"",
            run_log.display(),
            fail_once.display(),
            fail_once.display(),
        );

        // Shard 0 covers ["alpha", "beta"]. Attempt 1 processes "alpha" (checkpointing
        // immediately!) then fails on "beta".
        let err = run_shard(
            ShardRunRequest {
                store_url: Some(store_url.clone()),
                domain: Domain::Public,
                job: "transform".to_owned(),
                base_commit: base_cid,
                total_shards: 2,
                shard: 0,
                resume_cursor: None,
                keys: Vec::new(),
                command: vec![bash.clone(), "-c".to_owned(), script.clone()],
                allow_insecure_http: false,
            },
            &creds,
        )
        .await;
        assert!(
            matches!(
                err,
                Err(RunnerError::WorkerFailed {
                    ref key,
                    saved_cursor: 1
                }) if key == "beta"
            ),
            "expected WorkerFailed on beta at saved_cursor=1, got: {err:?}"
        );

        // Verify "alpha" mutation was durably checkpointed and "beta" / siblings are untouched.
        let cp1 = store
            .get_shard_checkpoint(&Domain::Public, b"transform", 0)
            .await?
            .ok_or("missing checkpoint after key 0")?;
        assert_eq!(cp1.cursor.cursor, 1);
        let (_, tree1) = store
            .load_commit_tree(&Domain::Public, &cp1.commit_id)
            .await?;
        let Some(Node::File {
            content: alpha_c, ..
        }) = tree1.lookup(&[b"alpha".as_slice()])
        else {
            panic!("missing alpha in checkpoint 1");
        };
        assert_eq!(
            store.read_content_bytes(&Domain::Public, alpha_c).await?,
            b"processed:val-alpha"
        );
        let Some(Node::File {
            content: beta_c, ..
        }) = tree1.lookup(&[b"beta".as_slice()])
        else {
            panic!("missing beta in checkpoint 1");
        };
        assert_eq!(
            store.read_content_bytes(&Domain::Public, beta_c).await?,
            b"val-beta",
            "failed key output must be discarded"
        );

        // Resume shard 0 -> "alpha" is NOT re-run, "beta" succeeds!
        let out0 = run_shard(
            ShardRunRequest {
                store_url: Some(store_url.clone()),
                domain: Domain::Public,
                job: "transform".to_owned(),
                base_commit: base_cid,
                total_shards: 2,
                shard: 0,
                resume_cursor: None,
                keys: Vec::new(),
                command: vec![bash.clone(), "-c".to_owned(), script.clone()],
                allow_insecure_http: false,
            },
            &creds,
        )
        .await?;
        assert_eq!(out0.cursor, 2);
        assert_eq!(out0.processed, 1);
        let logged = fs::read_to_string(&run_log)?;
        assert_eq!(
            logged.lines().collect::<Vec<_>>(),
            vec!["alpha", "beta", "beta"]
        );

        // Run shard 1 (["gamma", "delta"]) and fold both shards into heads/main!
        let out1 = run_shard(
            ShardRunRequest {
                store_url: Some(store_url.clone()),
                domain: Domain::Public,
                job: "transform".to_owned(),
                base_commit: base_cid,
                total_shards: 2,
                shard: 1,
                resume_cursor: None,
                keys: Vec::new(),
                command: vec![bash, "-c".to_owned(), script],
                allow_insecure_http: false,
            },
            &creds,
        )
        .await?;
        assert_eq!(out1.cursor, 2);

        let main_ref = RefName::parse("heads/main")?;
        let fold = fold_job(
            &store_url,
            &Domain::Public,
            "transform",
            base_cid,
            2,
            &main_ref,
            &creds,
        )
        .await?;
        let (_, folded_tree) = store
            .load_commit_tree(&Domain::Public, &fold.commit_id)
            .await?;
        for name in ["alpha", "beta", "gamma", "delta"] {
            let Some(Node::File { content, .. }) = folded_tree.lookup(&[name.as_bytes()]) else {
                panic!("missing {name} in folded tree");
            };
            assert_eq!(
                store.read_content_bytes(&Domain::Public, content).await?,
                format!("processed:val-{name}").into_bytes()
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn direct_mode_fails_closed_on_corrupt_recalls_and_avoids_full_pack_gets()
    -> Result<(), Box<dyn std::error::Error>> {
        struct SpyBucket {
            inner: MemoryBucket,
            full_pack_gets: AtomicUsize,
            range_pack_gets: AtomicUsize,
        }

        #[async_trait::async_trait]
        impl ObjectStore for SpyBucket {
            async fn head(&self, key: &str) -> Result<Option<HeadResult>, StoreError> {
                self.inner.head(key).await
            }
            async fn get(&self, key: &str) -> Result<Option<GetResult>, StoreError> {
                if key.ends_with(".pack") {
                    self.full_pack_gets.fetch_add(1, Ordering::SeqCst);
                }
                self.inner.get(key).await
            }
            async fn get_range(
                &self,
                key: &str,
                offset: u64,
                len: u64,
            ) -> Result<Option<Bytes>, StoreError> {
                if key.ends_with(".pack") {
                    self.range_pack_gets.fetch_add(1, Ordering::SeqCst);
                }
                self.inner.get_range(key, offset, len).await
            }
            async fn get_stream(
                &self,
                key: &str,
            ) -> Result<Option<(HeadResult, ByteStream)>, StoreError> {
                self.inner.get_stream(key).await
            }
            async fn create(&self, key: &str, value: Bytes) -> Result<CreateOutcome, StoreError> {
                self.inner.create(key, value).await
            }
            async fn swap(
                &self,
                key: &str,
                expected_etag: &str,
                value: Bytes,
            ) -> Result<SwapOutcome, StoreError> {
                self.inner.swap(key, expected_etag, value).await
            }
            async fn delete(&self, key: &str) -> Result<u64, StoreError> {
                self.inner.delete(key).await
            }
            async fn list_prefix(&self, prefix: &str) -> Result<Vec<ListEntry>, StoreError> {
                self.inner.list_prefix(prefix).await
            }
            async fn list_prefix_page(
                &self,
                prefix: &str,
                cursor: Option<&str>,
                limit: usize,
            ) -> Result<ListPage, StoreError> {
                self.inner.list_prefix_page(prefix, cursor, limit).await
            }
        }

        let spy = Arc::new(SpyBucket {
            inner: MemoryBucket::with_clock(100, 0),
            full_pack_gets: AtomicUsize::new(0),
            range_pack_gets: AtomicUsize::new(0),
        });
        let store_bytes = StoreRecord::new([0x21; 16]).encode()?;
        let _ = spy.create("STORE", Bytes::from(store_bytes)).await?;

        let signing_seed = [0x77; 32];
        let issuer_pub = SigningKey::from_bytes(&signing_seed)
            .verifying_key()
            .to_bytes()
            .to_vec();
        let creds = JobCredentials {
            token: None,
            token_id: Digest::ZERO,
            signing_seed,
        };
        let cfg = CatalogClientConfig {
            issuer_keys: vec![issuer_pub],
            ..CatalogClientConfig::default()
        };
        let store = JobStore::from_direct(Arc::clone(&spy) as Arc<dyn ObjectStore>, cfg);

        let (cref, objs) = store_file(b"payload-for-demand-read")?;
        let bodies: Vec<PackBody> = objs
            .into_iter()
            .map(|o| PackBody {
                kind: o.kind,
                id: o.id,
                codec: PackCodec::Raw,
                stored: o.body,
            })
            .collect();
        let tree = Node::Dir(vec![(
            b"file.txt".to_vec(),
            Node::File {
                executable: false,
                size: 23,
                content: cref,
            },
        )]);
        let (cid, all_bodies) =
            build_signed_commit_bodies(&tree, Vec::new(), "test", "seed", &creds, 100, bodies)?;
        let main_ref = RefName::parse("heads/main")?;
        let _ = store
            .publish_ref_commit(
                &Domain::Public,
                b"seed-writer",
                &main_ref,
                cid,
                Vec::new(),
                100,
                &creds,
                all_bodies,
            )
            .await?;

        // Reading ref head and commit tree uses ONLY ranged pack reads (zero full .pack GETs!).
        assert_eq!(
            store.get_ref_head(&Domain::Public, &main_ref).await?,
            Some(cid)
        );
        let (_, loaded_tree) = store.load_commit_tree(&Domain::Public, &cid).await?;
        assert!(loaded_tree.lookup(&[b"file.txt".as_slice()]).is_some());
        assert_eq!(
            spy.full_pack_gets.load(Ordering::SeqCst),
            0,
            "Direct-mode JobStore must never download full .pack files"
        );
        assert!(spy.range_pack_gets.load(Ordering::SeqCst) > 0);

        // Injecting a corrupt recall record must fail closed with RunnerError::Corrupt.
        let _ = spy
            .create(
                "public/provenance/recalls/0000000000000000000000000000000000000000000000000000000000000001.cbor",
                Bytes::from_static(b"not-valid-cbor-recall"),
            )
            .await?;
        let err = store.get_ref_head(&Domain::Public, &main_ref).await;
        assert!(
            matches!(err, Err(RunnerError::Corrupt(_))),
            "expected fail-closed Corrupt error on corrupt recall, got: {err:?}"
        );
        Ok(())
    }
}
