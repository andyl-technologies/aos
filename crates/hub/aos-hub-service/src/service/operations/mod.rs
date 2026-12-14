//! Capability operations organized by responsibility.

use super::*;

mod administration;
mod caches;
mod documentation;
mod identity;
mod registries;
mod releases;
mod runtime;
mod tenancy;
mod topology;
mod webhooks;

/// Derives the non-serving storage path used to stash one previous committed
/// publication's mutable pointer bytes before overwriting them (`PUB-P2`).
pub(super) fn pointer_restore_backup_path(
    previous_publication_id: &str,
    object_key: &str,
) -> String {
    format!(".hub-pointer-restore/{previous_publication_id}/{object_key}")
}
