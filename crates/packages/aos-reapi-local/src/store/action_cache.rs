//! ActionCache persistence, output blob verification, and bounded cache pruning.

use std::fs;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use prost::Message;

use crate::proto::{ActionResult, Digest, Directory, Tree};

use super::{LocalStore, StoreError, remove_file_logged};

/// Minimum interval between background cache pruning sweeps.
const PRUNE_MIN_INTERVAL: Duration = Duration::from_secs(5);

/// Maximum size in bytes for an on-disk `ActionResult` protobuf payload read
/// via [`LocalStore::get_action_result`].
const MAX_ACTION_RESULT_BYTES: usize = 16 * 1024 * 1024;

impl LocalStore {
    /// Stores an [`ActionResult`] in the ActionCache keyed by `action_digest`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if `action_digest` is invalid or persistence fails.
    pub fn put_action_result(
        &self,
        action_digest: &Digest,
        result: &ActionResult,
    ) -> Result<(), StoreError> {
        action_digest.validate()?;
        let bytes = result.encode_to_vec();
        let path = self.ac_path(&action_digest.hash);
        self.atomic_write(&path, &bytes)?;
        if let Some(limit) = self.max_size_bytes {
            self.schedule_prune_if_over_limit(limit);
        }
        Ok(())
    }

    fn schedule_prune_if_over_limit(&self, limit: u64) {
        // Local daemon cache-prune throttle; not part of Crucible deterministic state.
        #[allow(clippy::disallowed_methods)]
        let now = Instant::now();
        {
            let Ok(last) = self.state.last_prune.lock() else {
                return;
            };
            if let Some(prev) = *last
                && now.duration_since(prev) < PRUNE_MIN_INTERVAL
            {
                return;
            }
        }
        if self
            .state
            .prune_running
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return;
        }
        if let Ok(mut last) = self.state.last_prune.lock() {
            *last = Some(now);
        }

        let store = self.clone();
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn_blocking(move || {
                if let Err(err) = store.prune_if_over_limit(limit) {
                    eprintln!("aos-reapi-local: warning: failed to prune CAS store: {err}");
                }
                store.state.prune_running.store(false, Ordering::Release);
            });
        } else {
            if let Err(err) = store.prune_if_over_limit(limit) {
                eprintln!("aos-reapi-local: warning: failed to prune CAS store: {err}");
            }
            store.state.prune_running.store(false, Ordering::Release);
        }
    }

    /// Retrieves an [`ActionResult`] only if all referenced CAS blobs still exist.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on malformed digests or I/O errors. Missing or
    /// incomplete entries return `Ok(None)`.
    pub fn get_action_result(
        &self,
        action_digest: &Digest,
    ) -> Result<Option<ActionResult>, StoreError> {
        action_digest.validate()?;
        let path = self.ac_path(&action_digest.hash);
        let Some(bytes) = aos_fs::read_regular_optional(
            &path,
            aos_fs::RegularReadOptions::nofollow(MAX_ACTION_RESULT_BYTES),
        )
        .map_err(Self::map_fs_error)?
        else {
            return Ok(None);
        };
        let Ok(result) = ActionResult::decode(bytes.as_slice()) else {
            remove_file_logged(&path, "undecodable ActionCache entry");
            return Ok(None);
        };
        if !self.verify_action_result_blobs(&result)? {
            remove_file_logged(&path, "incomplete ActionCache entry");
            return Ok(None);
        }
        Ok(Some(result))
    }

    /// Checks that every blob referenced by `result` (including output trees) exists in CAS.
    fn verify_action_result_blobs(&self, result: &ActionResult) -> Result<bool, StoreError> {
        if let Some(digest) = &result.stdout_digest
            && !self.has_blob(digest)?
        {
            return Ok(false);
        }
        if let Some(digest) = &result.stderr_digest
            && !self.has_blob(digest)?
        {
            return Ok(false);
        }
        for file in &result.output_files {
            if let Some(digest) = &file.digest
                && !self.has_blob(digest)?
            {
                return Ok(false);
            }
        }
        for dir in &result.output_directories {
            if let Some(tree_digest) = &dir.tree_digest {
                let Some(tree) = self.get_message::<Tree>(tree_digest)? else {
                    return Ok(false);
                };
                if let Some(root) = &tree.root
                    && !self.verify_directory_files(root)?
                {
                    return Ok(false);
                }
                for child in &tree.children {
                    if !self.verify_directory_files(child)? {
                        return Ok(false);
                    }
                }
            }
            if let Some(root_digest) = &dir.root_directory_digest
                && !self.has_blob(root_digest)?
            {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn verify_directory_files(&self, dir: &Directory) -> Result<bool, StoreError> {
        for file in &dir.files {
            if let Some(digest) = &file.digest
                && !self.has_blob(digest)?
            {
                return Ok(false);
            }
        }
        Ok(true)
    }

    pub(super) fn prune_if_over_limit(&self, limit: u64) -> Result<(), StoreError> {
        let mut entries = Vec::new();
        let mut total_bytes: u64 = 0;
        for bucket in ["cas", "ac"] {
            let bucket_dir = self.root.join(bucket);
            let Ok(shards) = fs::read_dir(&bucket_dir) else {
                continue;
            };
            for shard in shards.flatten() {
                let Ok(files) = fs::read_dir(shard.path()) else {
                    continue;
                };
                for file in files.flatten() {
                    let Ok(meta) = file.metadata() else {
                        continue;
                    };
                    if !meta.is_file() {
                        continue;
                    }
                    let size = meta.len();
                    let modified = meta.modified().ok();
                    total_bytes = total_bytes.saturating_add(size);
                    entries.push((modified, size, file.path()));
                }
            }
        }
        if total_bytes <= limit {
            return Ok(());
        }
        entries.sort_by_key(|a| a.0);
        for (_, size, path) in entries {
            if total_bytes <= limit {
                break;
            }
            if let Some(name) = path.file_name().and_then(|n| n.to_str())
                && self
                    .state
                    .active_digests
                    .lock()
                    .is_ok_and(|active| active.contains_key(name))
            {
                continue;
            }
            if remove_file_logged(&path, "pruned cache entry") {
                total_bytes = total_bytes.saturating_sub(size);
            }
        }
        Ok(())
    }
}
