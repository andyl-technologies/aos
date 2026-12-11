//! Scheduled full-Mirror selection shared by Native serving and confined fixtures.
//!
//! Each pass reloads current mirror sources and runs the existing local or
//! Hybrid sync executor. Pull-through mirrors stay on their request path.
//! Per-registry errors are logged without ending the scheduling loop; callers
//! own the interval and cancellation lifetime of a pass.

use std::sync::Arc;

use crate::db::Database;
#[cfg(test)]
use aos_hub_service::maintenance::is_mirror_due as is_due;

/// Syncs every full mirror whose schedule is due.
///
/// A full mirror is *due* when it has never synced or `schedule_secs` have
/// elapsed since its last attempt. Each sync verifies the upstream surface and
/// copies it into the local binding; a verification failure is recorded and
/// logged, never fatal to the loop.
pub async fn sync_due_mirrors(
    db: &Arc<Database>,
    work: Option<&Arc<crate::storage_work::RemoteStorageWorkClient>>,
    now: i64,
) {
    let _ = aos_hub_service::maintenance::sync_due_mirrors(
        db,
        now,
        |registry, _source, lease_token| {
            let db = Arc::clone(db);
            let work = work.cloned();
            async move {
                let result = match work.as_ref() {
                    Some(work) => {
                        crate::mirror::hybrid::sync_full_mirror_with_lease(
                            &db,
                            work,
                            &registry,
                            &lease_token,
                            now,
                        )
                        .await
                    }
                    None => {
                        crate::mirror::sync_full_mirror_with_lease(
                            &db,
                            &registry,
                            &lease_token,
                            now,
                        )
                        .await
                    }
                };
                match result {
                    Ok(result) => {
                        tracing::info!(
                            slug = %registry.slug,
                            commit = %result.commit,
                            files = result.files_copied,
                            "full mirror synced"
                        );
                        Ok(())
                    }
                    Err(err) => {
                        tracing::warn!(
                            slug = %registry.slug,
                            error = %format!("{err:#}"),
                            "full mirror sync failed"
                        );
                        Err(())
                    }
                }
            }
        },
    )
    .await;
}

#[cfg(test)]
mod tests;
