//! Store-backed resumable shard execution and fold-back engine for `terrane-job`.
//!
//! Persists canonical CBOR [`CursorRecord`] checkpoints inside signed WAL
//! segments (`ns = "jobs"` + `ns = "refs"`) after every completed key via
//! `terrane-sdk`, auto-resumes after verifying [`PinnedJob::matches_cursor`],
//! streams per-key worker directory mutations from `TERRANE_OUTPUT_DIR` into
//! the shard tree without corrupting untouched sibling keys, and folds
//! completed shard trees back into a target ref via [`fold_all`].

use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;

use tempfile::TempDir;
use terrane_sdk::{
    AccessMode, CommitId, Domain, DomainClient, MergePolicy, RefName, TreeEntry, TreeNode,
    WriteSession, WriterId, merge_trees,
};
use thiserror::Error;
use tokio::process::Command;

pub use crate::credentials::JobCredentials;
pub use crate::store::{JobStore, trust_policy_from_env, validate_gateway_http_policy};
use crate::store::{
    ShardCheckpoint, collect_tree_keys, list_job_checkpoints_on, map_sdk_error,
    open_read_only_domain,
};
use crate::{
    CursorRecord, MAX_JOB_NAME_BYTES, PinnedJob, Progress, encode_cursor, fold_all, job_writer_id,
    valid_utf8_name,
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

/// Parameters for executing one shard of a store-backed job.
#[derive(Debug, Clone)]
pub struct ShardRunRequest {
    /// Store URL (`file://`, `s3://`, `gs://`, `https://`, or `http://`), or `None` for local-only mode.
    pub store_url: Option<String>,
    /// Disclosure domain.
    pub domain: Domain,
    /// Job name (`valid_utf8_name`, at most [`MAX_JOB_NAME_BYTES`] bytes).
    pub job: String,
    /// Pinned base commit identifier.
    pub base_commit: CommitId,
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
    pub base_commit: CommitId,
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
    /// Published shard commit identifier, if persisted to a store.
    pub commit_id: Option<CommitId>,
}

/// Status row returned by [`inspect_job_status`] for one recorded job shard.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobShardStatus {
    /// Multimap key under `ns = "jobs"` (`<job>/<shard:020>`).
    pub key: String,
    /// Persisted [`CursorRecord`] for this shard.
    pub cursor: CursorRecord,
    /// Shard commit identifier recorded with this checkpoint.
    pub commit_id: CommitId,
    /// Checkpoint attestation/sequence marker.
    pub seq: u64,
}

fn upsert_dir_entry(
    tree: &mut TreeNode,
    name: Vec<u8>,
    value: TreeNode,
) -> Result<(), RunnerError> {
    let TreeNode::Dir { entries } = tree else {
        return Err(RunnerError::Corrupt(
            "expected root tree node to be a directory".to_owned(),
        ));
    };
    let entry = TreeEntry::new(name.clone(), value).map_err(map_sdk_error)?;
    match entries.binary_search_by(|e| e.name.as_slice().cmp(name.as_slice())) {
        Ok(idx) => entries[idx] = entry,
        Err(idx) => entries.insert(idx, entry),
    }
    Ok(())
}

fn remove_dir_entry(tree: &mut TreeNode, name: &[u8]) {
    if let TreeNode::Dir { entries } = tree
        && let Ok(idx) = entries.binary_search_by(|e| e.name.as_slice().cmp(name))
    {
        entries.remove(idx);
    }
}

fn materialize_node_to_path<'a, M: AccessMode>(
    domain: &'a DomainClient<M>,
    node: &'a TreeNode,
    dest: &'a Path,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), RunnerError>> + Send + 'a>> {
    Box::pin(async move {
        match node {
            TreeNode::File {
                executable,
                blob_id,
                ..
            } => {
                let mut reader = domain.open_blob(*blob_id).await.map_err(map_sdk_error)?;
                let mut file = tokio::fs::File::create(dest)
                    .await
                    .map_err(|err| RunnerError::Unavailable(err.to_string()))?;
                let _ = tokio::io::copy(&mut reader, &mut file)
                    .await
                    .map_err(|err| RunnerError::Unavailable(err.to_string()))?;
                drop(file);
                #[cfg(unix)]
                if *executable {
                    let _ = fs::set_permissions(dest, fs::Permissions::from_mode(0o755));
                }
            }
            TreeNode::Dir { entries } => {
                fs::create_dir_all(dest)
                    .map_err(|err| RunnerError::Unavailable(err.to_string()))?;
                for entry in entries {
                    let name_str = entry.name_str().ok_or_else(|| {
                        RunnerError::Corrupt("non-UTF8 tree entry name".to_owned())
                    })?;
                    if !valid_utf8_name(&entry.name) {
                        return Err(RunnerError::Corrupt(format!(
                            "invalid tree entry name `{name_str}`"
                        )));
                    }
                    let child_dest = dest.join(name_str);
                    materialize_node_to_path(domain, &entry.node, &child_dest).await?;
                }
            }
            TreeNode::Symlink { target } => {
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
            _ => {
                return Err(RunnerError::Corrupt(
                    "unsupported tree node variant".to_owned(),
                ));
            }
        }
        Ok(())
    })
}

fn scan_output_node<'a>(
    path: &'a Path,
    session: &'a mut WriteSession,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<TreeNode, RunnerError>> + Send + 'a>>
{
    Box::pin(async move {
        let meta = fs::symlink_metadata(path)
            .map_err(|err| RunnerError::Unavailable(format!("stat worker output: {err}")))?;
        let ft = meta.file_type();
        if ft.is_symlink() {
            let target = fs::read_link(path).map_err(|err| {
                RunnerError::Unavailable(format!("readlink worker output: {err}"))
            })?;
            #[cfg(unix)]
            let bytes = {
                use std::os::unix::ffi::OsStrExt as _;
                target.as_os_str().as_bytes().to_vec()
            };
            #[cfg(not(unix))]
            let bytes = target.to_string_lossy().as_bytes().to_vec();
            return TreeNode::symlink(bytes)
                .map_err(|err| RunnerError::Corrupt(format!("invalid worker symlink: {err}")));
        }
        if ft.is_file() {
            let file = tokio::fs::File::open(path).await.map_err(|err| {
                RunnerError::Unavailable(format!("open worker output file: {err}"))
            })?;
            let receipt = session.put_stream(file).await.map_err(map_sdk_error)?;
            #[cfg(unix)]
            let executable = (meta.permissions().mode() & 0o111) != 0;
            #[cfg(not(unix))]
            let executable = false;
            return Ok(TreeNode::file(
                executable,
                receipt.size_bytes,
                receipt.blob_id,
            ));
        }
        if ft.is_dir() {
            let mut raw_entries = Vec::new();
            for entry in fs::read_dir(path)
                .map_err(|err| RunnerError::Unavailable(format!("read worker output dir: {err}")))?
            {
                let entry = entry.map_err(|err| {
                    RunnerError::Unavailable(format!("read worker output dir entry: {err}"))
                })?;
                raw_entries.push(entry);
            }
            raw_entries.sort_by_key(fs::DirEntry::file_name);

            let mut entries: Vec<TreeEntry> = Vec::with_capacity(raw_entries.len());
            for entry in raw_entries {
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
                let child_path = entry.path();
                let child = scan_output_node(&child_path, session).await?;
                entries.push(
                    TreeEntry::new(name_str.as_bytes().to_vec(), child)
                        .map_err(|err| RunnerError::Corrupt(err.to_string()))?,
                );
            }
            return TreeNode::dir(entries).map_err(|err| RunnerError::Corrupt(err.to_string()));
        }
        Err(RunnerError::Corrupt(format!(
            "unsupported file type in worker output at {}",
            path.display()
        )))
    })
}

/// Validates worker output filenames in local-only (`--store` omitted) mode.
fn validate_output_dir_names(out_dir: &Path) -> Result<(), RunnerError> {
    for entry in fs::read_dir(out_dir)
        .map_err(|err| RunnerError::Unavailable(format!("read worker output dir: {err}")))?
    {
        let entry = entry
            .map_err(|err| RunnerError::Unavailable(format!("read worker output entry: {err}")))?;
        let name_os = entry.file_name();
        let Some(name_str) = name_os.to_str() else {
            return Err(RunnerError::Corrupt(
                "worker output contains non-UTF8 entry name".to_owned(),
            ));
        };
        if name_str == DELETE_KEY_SENTINEL {
            continue;
        }
        if !valid_utf8_name(name_str.as_bytes()) {
            return Err(RunnerError::Corrupt(format!(
                "worker output contains invalid entry name `{name_str}`"
            )));
        }
    }
    Ok(())
}

/// Streams mutations written by a worker into `out_dir` into `session` and
/// applies them onto `working_tree`.
async fn apply_worker_output_mutations(
    out_dir: &Path,
    key: &str,
    working_tree: &mut TreeNode,
    session: &mut WriteSession,
) -> Result<(), RunnerError> {
    let mut entries = Vec::new();
    for entry in fs::read_dir(out_dir)
        .map_err(|err| RunnerError::Unavailable(format!("read worker output dir: {err}")))?
    {
        let entry = entry
            .map_err(|err| RunnerError::Unavailable(format!("read worker output entry: {err}")))?;
        entries.push(entry);
    }
    entries.sort_by_key(fs::DirEntry::file_name);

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
        let entry_path = entry.path();
        let node = scan_output_node(&entry_path, session).await?;
        upsert_dir_entry(working_tree, name_str.as_bytes().to_vec(), node)?;
    }
    if delete_requested {
        remove_dir_entry(working_tree, key.as_bytes());
    }
    Ok(())
}

/// Runs one shard of a pinned job, auto-resuming from `ns = "jobs"` WAL
/// checkpoints, streaming per-key worker tree mutations from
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
    Box::pin(run_shard_inner(req, creds)).await
}

async fn run_shard_inner(
    req: ShardRunRequest,
    creds: &JobCredentials,
) -> Result<ShardRunOutcome, RunnerError> {
    if !valid_utf8_name(req.job.as_bytes()) || req.job.len() > MAX_JOB_NAME_BYTES {
        return Err(RunnerError::Usage(format!(
            "invalid job name `{}` (must be valid UTF-8 name, at most {MAX_JOB_NAME_BYTES} bytes)",
            req.job
        )));
    }

    let writer_bytes = job_writer_id(req.job.as_bytes(), req.shard as u64);
    let writer_str = std::str::from_utf8(&writer_bytes)
        .map_err(|_| RunnerError::Usage("job writer ID is not valid UTF-8".to_owned()))?;
    let default_writer = WriterId::parse(writer_str).map_err(map_sdk_error)?;

    let store = match &req.store_url {
        Some(url) => {
            let trust = trust_policy_from_env()?;
            Some(
                JobStore::open_with_options(
                    url,
                    &req.domain,
                    &default_writer,
                    creds,
                    req.allow_insecure_http,
                    trust,
                )
                .await?,
            )
        }
        None => None,
    };

    let shard_ref = RefName::parse(&format!("jobs/{}/{}", req.job, req.shard))
        .map_err(|err| RunnerError::Usage(format!("invalid job ref: {err}")))?;

    let mut base_tree = TreeNode::empty_dir();
    let mut keys = req.keys.clone();
    let mut existing_checkpoint: Option<ShardCheckpoint> = None;
    let mut shard_tree: Option<TreeNode> = None;

    if let Some(store) = &store {
        match store.load_commit_tree(&req.domain, req.base_commit).await {
            Ok(loaded_base) => {
                base_tree = loaded_base;
                if keys.is_empty() {
                    keys = collect_tree_keys(&base_tree);
                }
            }
            Err(RunnerError::NotFound(_)) if !keys.is_empty() => {}
            Err(RunnerError::NotFound(_)) => {
                return Err(RunnerError::NotFound(format!(
                    "base commit {} not found in store and no --key arguments supplied",
                    req.base_commit
                )));
            }
            Err(err) => return Err(err),
        }

        existing_checkpoint = store
            .get_shard_checkpoint(&req.domain, req.job.as_bytes(), req.shard as u64)
            .await?;
        if let Some(cp) = &existing_checkpoint {
            let head_tree = store.load_commit_tree(&req.domain, cp.commit_id).await?;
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
                "existing cursor on {shard_ref} does not match pinned job/base/shards"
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
        let message = format!(
            "job {} shard {}/{} cursor 0/0",
            req.job, req.shard, req.total_shards
        );
        let session = store.begin_write(&req.domain)?;
        let commit_id = store
            .publish_shard_checkpoint(
                &req.domain,
                session,
                &working_tree,
                &shard_ref,
                &record,
                vec![parent_commit],
                &message,
            )
            .await?;
        parent_commit = commit_id;
        published_commit = Some(commit_id);
    }

    while progress.cursor < shard_keys.len() {
        let key = &shard_keys[progress.cursor];
        let mut staged_session: Option<WriteSession> = None;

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
                && let Some(existing_node) = working_tree.child(key.as_bytes())
            {
                let dom_client = store.domain(&req.domain);
                let staged_path = in_dir.join(key);
                materialize_node_to_path(&dom_client, existing_node, &staged_path).await?;
            }

            let status = Command::new(program)
                .args(rest)
                .env("TERRANE_JOB", &req.job)
                .env("TERRANE_BASE_COMMIT", req.base_commit.to_string())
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

            if let Some(store) = &store {
                let mut session = store.begin_write(&req.domain)?;
                apply_worker_output_mutations(&out_dir, key, &mut working_tree, &mut session)
                    .await?;
                staged_session = Some(session);
            } else {
                validate_output_dir_names(&out_dir)?;
            }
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
            let message = format!(
                "job {} shard {}/{} cursor {}/{}",
                req.job,
                req.shard,
                req.total_shards,
                progress.cursor,
                shard_keys.len()
            );
            let session = match staged_session {
                Some(s) => s,
                None => store.begin_write(&req.domain)?,
            };
            let commit_id = store
                .publish_shard_checkpoint(
                    &req.domain,
                    session,
                    &working_tree,
                    &shard_ref,
                    &record,
                    vec![parent_commit],
                    &message,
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
    /// Identifier of the newly published fold commit.
    pub commit_id: CommitId,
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
    base_commit: CommitId,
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
    base_commit: CommitId,
    total_shards: usize,
    into_ref: &RefName,
    creds: &JobCredentials,
    allow_insecure_http: bool,
) -> Result<FoldOutcome, RunnerError> {
    Box::pin(fold_job_inner(
        store_url,
        domain,
        job,
        base_commit,
        total_shards,
        into_ref,
        creds,
        allow_insecure_http,
    ))
    .await
}

#[allow(clippy::too_many_arguments)]
async fn fold_job_inner(
    store_url: &str,
    domain: &Domain,
    job: &str,
    base_commit: CommitId,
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
    if !valid_utf8_name(job.as_bytes()) || job.len() > MAX_JOB_NAME_BYTES {
        return Err(RunnerError::Usage(format!(
            "invalid job name `{job}` (must be valid UTF-8 name, at most {MAX_JOB_NAME_BYTES} bytes)"
        )));
    }

    let fold_writer = WriterId::parse(&format!("job-fold-{job}")).map_err(map_sdk_error)?;
    let trust = trust_policy_from_env()?;
    let store = JobStore::open_with_options(
        store_url,
        domain,
        &fold_writer,
        creds,
        allow_insecure_http,
        trust,
    )
    .await?;
    let base_tree = store.load_commit_tree(domain, base_commit).await?;

    let pinned = PinnedJob {
        job: job.as_bytes().to_vec(),
        base_commit,
        total_shards,
        keys: collect_tree_keys(&base_tree),
    };

    let target_head = store.get_ref_head(domain, into_ref).await?;
    let target_tree = match target_head {
        Some(cid) => store.load_commit_tree(domain, cid).await?,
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
        let head_tree = store.load_commit_tree(domain, cp.commit_id).await?;
        shard_trees.push(head_tree);
        parents.push(cp.commit_id);
    }

    let folded = fold_all(&base_tree, target_tree, &shard_trees, |b, o, t| {
        merge_trees(MergePolicy::Fail, b, o, t).ok()
    })
    .ok_or_else(|| RunnerError::Conflict("merge conflict while folding shards".to_owned()))?;

    let message = format!("fold job {job} ({total_shards} shards)");
    let commit_id = store
        .publish_ref_commit(domain, into_ref, &folded, parents, &message)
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
/// Opens the backing store strictly read-only (zero write probes on direct stores).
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
    Box::pin(inspect_job_status_inner(
        store_url,
        domain,
        job,
        creds,
        allow_insecure_http,
    ))
    .await
}

async fn inspect_job_status_inner(
    store_url: &str,
    domain: &Domain,
    job: &str,
    creds: &JobCredentials,
    allow_insecure_http: bool,
) -> Result<Vec<JobShardStatus>, RunnerError> {
    let trust = trust_policy_from_env()?;
    let ro_domain =
        open_read_only_domain(store_url, domain, creds, allow_insecure_http, trust).await?;
    let checkpoints = list_job_checkpoints_on(&ro_domain, job.as_bytes()).await?;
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

    use tempfile::TempDir;
    use terrane_sdk::{
        BlobId, DirectStoreSpec, FreshnessPolicy, SigningKey, SnapshotTrust, TrustPolicy,
    };

    use super::*;

    async fn read_blob_all(
        store: &JobStore,
        domain: &Domain,
        blob_id: BlobId,
    ) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        let bytes = store
            .domain(domain)
            .read_blob_bytes(blob_id, 16 * 1024 * 1024)
            .await?;
        Ok(bytes)
    }

    async fn seed_store_with_files(
        dir: &Path,
        creds: &JobCredentials,
        names: &[&str],
    ) -> Result<(JobStore, CommitId, TreeNode), Box<dyn std::error::Error>> {
        let _ = DirectStoreSpec::fs(dir).init_store().await?;
        let store_url = format!("file://{}", dir.display());
        let writer = WriterId::parse("seed-writer")?;
        let store = JobStore::open_with_options(
            &store_url,
            &Domain::public(),
            &writer,
            creds,
            false,
            TrustPolicy::unverified_local_dev(),
        )
        .await?;

        let src_dir = TempDir::new()?;
        for name in names {
            fs::write(src_dir.path().join(name), format!("val-{name}"))?;
        }

        let main_ref = RefName::parse("heads/main")?;
        let receipt = store
            .domain(&Domain::public())
            .commit_directory(&main_ref, src_dir.path(), "test", "base")
            .await?;
        let tree = store
            .load_commit_tree(&Domain::public(), receipt.commit_id)
            .await?;
        Ok((store, receipt.commit_id, tree))
    }

    #[tokio::test]
    async fn store_backed_wal_shard_resume_and_fold() -> Result<(), Box<dyn std::error::Error>> {
        let tmp = TempDir::new()?;
        let creds = JobCredentials::from_signing_seed([0x33; 32]);
        let (_store, base_cid, _tree) =
            seed_store_with_files(tmp.path(), &creds, &["alpha", "beta", "gamma", "delta"]).await?;
        let store_url = format!("file://{}", tmp.path().display());

        let out0 = run_shard(
            ShardRunRequest {
                store_url: Some(store_url.clone()),
                domain: Domain::public(),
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
                domain: Domain::public(),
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
                domain: Domain::public(),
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

        let status = inspect_job_status(&store_url, &Domain::public(), "reindex", &creds).await?;
        assert_eq!(status.len(), 2);

        let into_ref = RefName::parse("heads/main")?;
        assert!(
            fold_job(
                &store_url,
                &Domain::public(),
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
            &Domain::public(),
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
        let creds = JobCredentials::from_signing_seed([0x44; 32]);
        let (_seed_store, base_cid, base_tree) =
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
        let shard_ref = RefName::parse("jobs/wal-job/0")?;
        let writer_bytes = job_writer_id(b"wal-job", 0);
        let writer = WriterId::parse(std::str::from_utf8(&writer_bytes)?)?;
        let shard_store = JobStore::open_with_options(
            &store_url,
            &Domain::public(),
            &writer,
            &creds,
            false,
            TrustPolicy::unverified_local_dev(),
        )
        .await?;
        let session = shard_store.begin_write(&Domain::public())?;
        let _ = shard_store
            .publish_shard_checkpoint(
                &Domain::public(),
                session,
                &base_tree,
                &shard_ref,
                &incomplete_rec,
                vec![base_cid],
                "incomplete shard",
            )
            .await?;

        let err = fold_job(
            &store_url,
            &Domain::public(),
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
                domain: Domain::public(),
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
            &Domain::public(),
            "wal-job",
            base_cid,
            1,
            &main_ref,
            &creds,
        )
        .await?;
        let folded_tree = shard_store
            .load_commit_tree(&Domain::public(), fold.commit_id)
            .await?;
        assert!(folded_tree.child(b".terrane").is_none());
        Ok(())
    }

    #[test]
    fn plaintext_http_policy_rejects_remote_by_default_and_allows_loopback_or_opt_in() {
        let remote = "http://gateway.example.com:8080";
        assert!(matches!(
            validate_gateway_http_policy(remote, false),
            Err(RunnerError::Usage(_))
        ));
        assert!(validate_gateway_http_policy(remote, true).is_ok());

        for local in [
            "http://127.0.0.1:8080",
            "http://[::1]:8080",
            "http://localhost:8080",
            "https://gateway.example.com:8443",
        ] {
            assert!(
                validate_gateway_http_policy(local, false).is_ok(),
                "expected {local} to be allowed by default"
            );
        }
    }

    #[tokio::test]
    async fn per_key_checkpointing_captures_tree_mutations_and_resumes_cleanly()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = TempDir::new()?;
        let creds = JobCredentials::from_signing_seed([0x55; 32]);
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
                domain: Domain::public(),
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
            .get_shard_checkpoint(&Domain::public(), b"transform", 0)
            .await?
            .ok_or("missing checkpoint after key 0")?;
        assert_eq!(cp1.cursor.cursor, 1);
        let tree1 = store
            .load_commit_tree(&Domain::public(), cp1.commit_id)
            .await?;
        let Some(TreeNode::File {
            blob_id: alpha_b, ..
        }) = tree1.child(b"alpha")
        else {
            panic!("missing alpha in checkpoint 1");
        };
        assert_eq!(
            read_blob_all(&store, &Domain::public(), *alpha_b).await?,
            b"processed:val-alpha"
        );
        let Some(TreeNode::File {
            blob_id: beta_b, ..
        }) = tree1.child(b"beta")
        else {
            panic!("missing beta in checkpoint 1");
        };
        assert_eq!(
            read_blob_all(&store, &Domain::public(), *beta_b).await?,
            b"val-beta",
            "failed key output must be discarded"
        );

        // Resume shard 0 -> "alpha" is NOT re-run, "beta" succeeds!
        let out0 = run_shard(
            ShardRunRequest {
                store_url: Some(store_url.clone()),
                domain: Domain::public(),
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
                domain: Domain::public(),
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
            &Domain::public(),
            "transform",
            base_cid,
            2,
            &main_ref,
            &creds,
        )
        .await?;
        let folded_tree = store
            .load_commit_tree(&Domain::public(), fold.commit_id)
            .await?;
        for name in ["alpha", "beta", "gamma", "delta"] {
            let Some(TreeNode::File { blob_id, .. }) = folded_tree.child(name.as_bytes()) else {
                panic!("missing {name} in folded tree");
            };
            assert_eq!(
                read_blob_all(&store, &Domain::public(), *blob_id).await?,
                format!("processed:val-{name}").into_bytes()
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn direct_mode_enforces_trust_policy_and_fails_closed_on_corrupt_recalls()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = TempDir::new()?;
        let _ = DirectStoreSpec::fs(tmp.path()).init_store().await?;

        let signing_seed = [0x77; 32];
        let issuer_pk = SigningKey::from_bytes(signing_seed).public_key();
        let snap_pk = SigningKey::from_bytes([0x88; 32]).public_key();
        let creds = JobCredentials::from_signing_seed(signing_seed);

        let trust = TrustPolicy::builder(
            vec![issuer_pk],
            SnapshotTrust::DaemonlessMonotonic {
                snapshot_keys: vec![snap_pk],
            },
            FreshnessPolicy::monotonic(0),
        )
        .build()?;

        let store_url = format!("file://{}", tmp.path().display());
        let writer = WriterId::parse("seed-writer")?;
        let store = JobStore::open_with_options(
            &store_url,
            &Domain::public(),
            &writer,
            &creds,
            false,
            trust,
        )
        .await?;

        let src_dir = TempDir::new()?;
        fs::write(src_dir.path().join("file.txt"), b"payload-for-demand-read")?;
        let main_ref = RefName::parse("heads/main")?;
        let receipt = store
            .domain(&Domain::public())
            .commit_directory(&main_ref, src_dir.path(), "test", "seed")
            .await?;

        assert_eq!(
            store.get_ref_head(&Domain::public(), &main_ref).await?,
            Some(receipt.commit_id)
        );
        let loaded_tree = store
            .load_commit_tree(&Domain::public(), receipt.commit_id)
            .await?;
        assert!(loaded_tree.child(b"file.txt").is_some());

        // Injecting a corrupt recall record must fail closed with RunnerError::Corrupt.
        let recalls_dir = tmp
            .path()
            .join("objects")
            .join("d_public")
            .join("d_provenance")
            .join("d_recalls");
        fs::create_dir_all(&recalls_dir)?;
        fs::write(
            recalls_dir.join(
                "f_0000000000000000000000000000000000000000000000000000000000000001.cbor.obj",
            ),
            b"not-valid-cbor-recall",
        )?;

        let err = store.get_ref_head(&Domain::public(), &main_ref).await;
        assert!(
            matches!(err, Err(RunnerError::Corrupt(_))),
            "expected fail-closed Corrupt error on corrupt recall, got: {err:?}"
        );
        Ok(())
    }

    #[tokio::test]
    async fn worker_delete_sentinel_removes_key_and_folds_cleanly()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = TempDir::new()?;
        let creds = JobCredentials::from_signing_seed([0x66; 32]);
        let (store, base_cid, _) =
            seed_store_with_files(tmp.path(), &creds, &["keep", "remove-me"]).await?;
        let store_url = format!("file://{}", tmp.path().display());

        let bash = std::env::var("CONFIG_SHELL")
            .ok()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "bash".to_owned());
        let script = "if [ \"$TERRANE_KEY\" = 'remove-me' ]; then : > \"$TERRANE_OUTPUT_DIR/.terrane-delete\"; fi";

        let out = run_shard(
            ShardRunRequest {
                store_url: Some(store_url.clone()),
                domain: Domain::public(),
                job: "prune".to_owned(),
                base_commit: base_cid,
                total_shards: 1,
                shard: 0,
                resume_cursor: None,
                keys: Vec::new(),
                command: vec![bash, "-c".to_owned(), script.to_owned()],
                allow_insecure_http: false,
            },
            &creds,
        )
        .await?;
        assert_eq!(out.cursor, 2);

        let main_ref = RefName::parse("heads/main")?;
        let fold = fold_job(
            &store_url,
            &Domain::public(),
            "prune",
            base_cid,
            1,
            &main_ref,
            &creds,
        )
        .await?;
        let folded_tree = store
            .load_commit_tree(&Domain::public(), fold.commit_id)
            .await?;
        assert!(folded_tree.child(b"keep").is_some());
        assert!(folded_tree.child(b"remove-me").is_none());
        Ok(())
    }
}
