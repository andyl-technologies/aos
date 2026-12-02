//! Worker-Only scheduled maintenance tasks: retention pruning, expired-org
//! purging, and due full-mirror synchronization.
//!
//! Keeps pure database maintenance (`retention_prune` + `purge_expired_orgs`)
//! decoupled from network/storage I/O (`sync_due_mirrors`) so the Worker's
//! `DispatchMaintenance` turn stays database-only while queue workers handle
//! outbound mirror fetches and surface writes.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;

use anyhow::{bail, ensure, Context as _, Result};
use aos_hub_db::db::{Database, MirrorSource, RegistryRecord, SurfaceTarget};
use aos_hub_service::fetch::OriginFetch;
use aos_hub_service::retention_prune::{RetentionPruneController, RetentionSweepOutcome};
use aos_hub_service::surface_write::SurfaceWriteProvider;
use aos_registry_format::object::{decode_loose, parse_tree, ObjectKind, Oid};
use aos_registry_format::refs::{parse_head, parse_info_refs};
use futures_util::StreamExt as _;

/// Maximum single object size fetched during one Worker mirror sync pass (16 MiB).
const MAX_MIRROR_OBJECT_BYTES: usize = 16 * 1024 * 1024;

/// Maximum loose objects walked in a single Worker mirror sync invocation so a
/// huge upstream cannot exhaust a Worker queue turn's subrequest budget.
const MAX_MIRROR_OBJECTS_PER_PASS: usize = 1_024;

/// Outcome of the database-only portion of a Worker maintenance tick.
#[derive(Debug, Default)]
pub(crate) struct DatabaseMaintenanceReport {
    /// Retention sweeper counts when the pass succeeded.
    pub(crate) retention: Option<RetentionSweepOutcome>,
    /// Slugs of expired organizations hard-purged during this tick.
    pub(crate) purged_orgs: Vec<String>,
    /// Non-fatal per-subsystem error messages logged for operator visibility.
    pub(crate) errors: Vec<String>,
}

/// Outcome of one scheduled Worker mirror-sync pass.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct MirrorSyncBatchReport {
    /// Registry IDs whose full mirror synced successfully.
    pub(crate) synced: Vec<i64>,
    /// Registry IDs whose sync attempt failed and was recorded in `mirror_sources`.
    pub(crate) failed: Vec<i64>,
}

/// Hard-deletes every soft-deleted organization whose grace window elapsed by `now`.
///
/// Mirrors `aos_hub_native::export::purge_expired_orgs`: SQL rows cascade away,
/// while errors on any single organization are logged without aborting remaining
/// purgeable organizations.
///
/// # Errors
///
/// Returns an error if listing purgeable organizations fails.
pub(crate) async fn purge_expired_orgs(db: &Database, now: i64) -> Result<Vec<String>> {
    let mut purged = Vec::new();
    for org in db.list_purgeable_orgs(now).await? {
        match db.hard_purge_org(org.id, now).await {
            Ok(true) => purged.push(org.slug),
            Ok(false) => {}
            Err(error) => {
                tracing::warn!(
                    org = %org.slug,
                    error = %format!("{error:#}"),
                    "worker maintenance: purging expired org failed"
                );
            }
        }
    }
    Ok(purged)
}

/// Runs one bounded retention-pruning pass across all expired auth and terminal
/// operational tables.
///
/// # Errors
///
/// Returns an error if any retention query fails.
pub(crate) async fn run_retention_prune(
    db: Arc<Database>,
    now: i64,
) -> Result<RetentionSweepOutcome> {
    RetentionPruneController::new(db).run_pass(now).await
}

/// Reports whether a mirror source is a scheduled full mirror due at `now`.
///
/// Pull-through mirrors are served on demand and never scheduled here.
#[must_use]
pub(crate) fn is_mirror_due(source: &MirrorSource, now: i64) -> bool {
    source.mode == "full"
        && match source.last_sync_at {
            None => true,
            Some(last) => now.saturating_sub(last) >= source.schedule_secs,
        }
}

/// Selects registry IDs for every full mirror due for synchronization at `now`.
#[must_use]
pub(crate) fn due_full_mirror_registry_ids(sources: &[(i64, MirrorSource)], now: i64) -> Vec<i64> {
    sources
        .iter()
        .filter(|(_, source)| is_mirror_due(source, now))
        .map(|(registry_id, _)| *registry_id)
        .collect()
}

/// Executes the database-only Worker maintenance tasks (`retention_prune` and
/// `purge_expired_orgs`), isolating errors so neither stalls the other.
pub(crate) async fn run_database_maintenance(
    db: Arc<Database>,
    now: i64,
) -> DatabaseMaintenanceReport {
    let mut report = DatabaseMaintenanceReport::default();

    match run_retention_prune(Arc::clone(&db), now).await {
        Ok(outcome) => report.retention = Some(outcome),
        Err(error) => {
            tracing::warn!(
                error = %format!("{error:#}"),
                "worker maintenance: retention prune failed"
            );
            report.errors.push(format!("retention_prune: {error:#}"));
        }
    }

    match purge_expired_orgs(&db, now).await {
        Ok(slugs) => report.purged_orgs = slugs,
        Err(error) => {
            tracing::warn!(
                error = %format!("{error:#}"),
                "worker maintenance: purge expired orgs failed"
            );
            report.errors.push(format!("purge_expired_orgs: {error:#}"));
        }
    }

    report
}

/// Synchronizes every due full mirror using the Worker's SSRF-guarded
/// [`OriginFetch`] and [`SurfaceWriteProvider`].
///
/// Upstream objects are verified by content-addressed SHA-256 OID before any
/// write reaches the local placement, and mutable pointers (`info/refs`,
/// `HEAD`) are written last so readers never observe dangling references.
/// Verification or transport errors leave the prior local surface untouched and
/// are recorded on `mirror_sources` via [`Database::update_mirror_sync`].
pub(crate) async fn sync_due_mirrors(
    db: &Arc<Database>,
    origin_fetch: &Arc<dyn OriginFetch>,
    surface_write: &Arc<dyn SurfaceWriteProvider>,
    now: i64,
) -> MirrorSyncBatchReport {
    let mut report = MirrorSyncBatchReport::default();
    let sources = match db.list_mirror_sources().await {
        Ok(sources) => sources,
        Err(error) => {
            tracing::warn!(
                error = %format!("{error:#}"),
                "worker maintenance: listing mirror sources failed"
            );
            return report;
        }
    };

    for registry_id in due_full_mirror_registry_ids(&sources, now) {
        let registry = match db.registry_by_id(registry_id).await {
            Ok(Some(registry)) => registry,
            Ok(None) => continue,
            Err(error) => {
                tracing::warn!(
                    registry_id,
                    error = %format!("{error:#}"),
                    "worker maintenance: loading mirror registry failed"
                );
                report.failed.push(registry_id);
                continue;
            }
        };
        let Some((_, source)) = sources.iter().find(|(id, _)| *id == registry_id) else {
            continue;
        };
        match sync_one_full_mirror(db, origin_fetch, surface_write, &registry, source, now).await {
            Ok(()) => report.synced.push(registry_id),
            Err(error) => {
                let detail = format!("{error:#}");
                tracing::warn!(
                    slug = %registry.slug,
                    error = %detail,
                    "worker maintenance: full mirror sync failed"
                );
                let _ = db
                    .update_mirror_sync(registry.id, now, "failed", Some(&detail), None)
                    .await;
                report.failed.push(registry_id);
            }
        }
    }

    report
}

async fn sync_one_full_mirror(
    db: &Arc<Database>,
    origin_fetch: &Arc<dyn OriginFetch>,
    surface_write: &Arc<dyn SurfaceWriteProvider>,
    registry: &RegistryRecord,
    source: &MirrorSource,
    now: i64,
) -> Result<()> {
    let base = source.upstream_url.trim_end_matches('/');
    aos_hub_model::url_guard::is_safe_remote_url(base)
        .context("mirror upstream URL rejected by egress guard")?;

    let head_bytes = fetch_required(origin_fetch, base, "HEAD").await?;
    let head_branch = parse_head(std::str::from_utf8(&head_bytes).context("HEAD is not UTF-8")?)
        .context("upstream HEAD is detached or malformed")?;
    let refs_bytes = fetch_required(origin_fetch, base, "info/refs").await?;
    let refs = parse_info_refs(std::str::from_utf8(&refs_bytes).context("info/refs is not UTF-8")?)
        .context("parsing upstream info/refs")?;
    let head_oid = refs
        .branches
        .get(&head_branch)
        .copied()
        .with_context(|| format!("upstream info/refs missing HEAD branch {head_branch}"))?;

    // Walk and SHA-256-verify reachable loose objects before writing anything.
    let mut verified_objects: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut visited: BTreeSet<Oid> = BTreeSet::new();
    let mut queue: VecDeque<Oid> = VecDeque::new();
    queue.push_back(head_oid);
    for oid in refs
        .branches
        .values()
        .chain(refs.tags.values())
        .chain(refs.peeled_tags.values())
    {
        queue.push_back(*oid);
    }

    while let Some(oid) = queue.pop_front() {
        if !visited.insert(oid) {
            continue;
        }
        ensure!(
            verified_objects.len() < MAX_MIRROR_OBJECTS_PER_PASS,
            "mirror object graph exceeds per-pass Worker bound ({MAX_MIRROR_OBJECTS_PER_PASS})"
        );
        let path = oid.loose_path();
        let raw = fetch_required(origin_fetch, base, &path).await?;
        let (kind, payload) = decode_loose(&raw, Some(oid))
            .with_context(|| format!("decoding and verifying {path}"))?;
        match kind {
            ObjectKind::Commit => {
                if let Ok(text) = std::str::from_utf8(&payload) {
                    for line in text.lines() {
                        if let Some(hex_oid) = line
                            .strip_prefix("tree ")
                            .or_else(|| line.strip_prefix("parent "))
                        {
                            if let Ok(child) = Oid::from_hex(hex_oid.trim()) {
                                queue.push_back(child);
                            }
                        } else if line.is_empty() {
                            break;
                        }
                    }
                }
            }
            ObjectKind::Tree => {
                if let Ok(entries) = parse_tree(&payload) {
                    for entry in entries {
                        queue.push_back(entry.oid);
                    }
                }
            }
            ObjectKind::Tag => {
                if let Ok(text) = std::str::from_utf8(&payload) {
                    if let Some(target_hex) = text
                        .lines()
                        .find_map(|line| line.strip_prefix("object "))
                        .map(str::trim)
                    {
                        if let Ok(target) = Oid::from_hex(target_hex) {
                            queue.push_back(target);
                        }
                    }
                }
            }
            ObjectKind::Blob => {}
        }
        verified_objects.insert(path, raw);
    }

    // Write immutable verified objects first, then mutable pointers last.
    let placement = db
        .reconciled_surface_writer(SurfaceTarget::Registry(registry.id))
        .await
        .context("resolving writable mirror placement")?;
    let writer = surface_write
        .placement_writer(&placement)
        .await
        .context("opening mirror surface writer")?;
    for (path, bytes) in &verified_objects {
        writer
            .write(path, bytes)
            .await
            .with_context(|| format!("writing mirror object {path}"))?;
    }
    writer
        .write("info/refs", &refs_bytes)
        .await
        .context("writing mirror info/refs")?;
    writer
        .write("HEAD", &head_bytes)
        .await
        .context("writing mirror HEAD")?;

    let frontier = Some(head_oid.to_hex());
    db.update_mirror_sync(registry.id, now, "ok", None, frontier.as_deref())
        .await
        .context("recording mirror sync completion")?;
    Ok(())
}

async fn fetch_required(
    origin_fetch: &Arc<dyn OriginFetch>,
    base_url: &str,
    rel_path: &str,
) -> Result<Vec<u8>> {
    aos_hub_model::url_guard::validate_http_surface_path(rel_path)?;
    let url = format!("{base_url}/{rel_path}");
    let Some(streamed) = origin_fetch
        .get_stream(&url, None)
        .await
        .with_context(|| format!("fetching mirror path {rel_path}"))?
    else {
        bail!("mirror upstream missing required path {rel_path}");
    };
    let mut stream = streamed.body.into_data_stream();
    let mut out = Vec::new();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.with_context(|| format!("streaming mirror path {rel_path}"))?;
        let next = out
            .len()
            .checked_add(chunk.len())
            .context("mirror object size overflow")?;
        ensure!(
            next <= MAX_MIRROR_OBJECT_BYTES,
            "mirror object {rel_path} exceeds {MAX_MIRROR_OBJECT_BYTES}-byte cap"
        );
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use aos_hub_db::db::{BindingWriteRevisionRecord, SurfacePlacementRecord};
    use aos_hub_service::fetch::StreamedRead;
    use aos_hub_service::surface_write::SurfaceWrite;
    use async_trait::async_trait;

    struct FailingOrigin;

    #[async_trait]
    impl OriginFetch for FailingOrigin {
        async fn get_stream(
            &self,
            _url: &str,
            _range: Option<(u64, u64)>,
        ) -> Result<Option<StreamedRead>> {
            Ok(None)
        }
    }

    struct UnusedWriter;

    #[async_trait]
    impl SurfaceWriteProvider for UnusedWriter {
        async fn placement_writer(
            &self,
            _placement: &SurfacePlacementRecord,
        ) -> Result<Box<dyn SurfaceWrite>> {
            panic!("writer must not be invoked when upstream verification fails");
        }

        async fn placement_writer_at_revision(
            &self,
            _placement: &SurfacePlacementRecord,
            _revision: &BindingWriteRevisionRecord,
        ) -> Result<Box<dyn SurfaceWrite>> {
            panic!("writer must not be invoked when upstream verification fails");
        }

        async fn placement_deleter(
            &self,
            _placement: &SurfacePlacementRecord,
            _expected_binding_resource_version: i64,
            _delete_credential_generation: i64,
        ) -> Result<Box<dyn SurfaceWrite>> {
            panic!("deleter must not be invoked when upstream verification fails");
        }
    }

    #[test]
    fn due_full_mirror_selection_filters_by_mode_and_schedule() {
        let mk = |mode: &str, last: Option<i64>, schedule: i64| MirrorSource {
            upstream_url: "https://upstream.example.test/org/reg".into(),
            mode: mode.into(),
            verify: true,
            schedule_secs: schedule,
            last_sync_at: last,
            last_sync_status: None,
            last_sync_error: None,
            upstream_frontier: None,
        };
        let sources = vec![
            (1, mk("full", None, 300)),
            (2, mk("full", Some(700), 300)),
            (3, mk("full", Some(850), 300)),
            (4, mk("pullthrough", None, 300)),
        ];
        assert_eq!(due_full_mirror_registry_ids(&sources, 1000), vec![1, 2]);
    }

    #[tokio::test]
    async fn database_maintenance_runs_retention_prune_and_purges_expired_orgs() {
        let db = Arc::new(Database::open_in_memory().await.unwrap());
        let now = aos_hub_model::clock::now_unix_secs() + 120;

        let expired_org = db.create_org("bye-org", "Bye Org").await.unwrap();
        let active_org = db.create_org("stay-org", "Stay Org").await.unwrap();
        // Grace period elapsed (purge_after <= now).
        db.soft_delete_org(expired_org, 0).await.unwrap();
        // Still within grace period (purge_after > now).
        db.soft_delete_org(active_org, 86_400).await.unwrap();

        let user_id = db.create_user("maint@example.test", None).await.unwrap();
        db.create_session(user_id, 1, 0).await.unwrap();

        let report = run_database_maintenance(Arc::clone(&db), now).await;
        assert!(report.errors.is_empty());
        assert_eq!(report.purged_orgs, vec!["bye-org".to_string()]);
        assert_eq!(report.retention.unwrap().tables.sessions, 1);

        assert!(db.org_by_id(expired_org).await.unwrap().is_none());
        assert!(db.org_by_id(active_org).await.unwrap().is_some());
    }

    #[tokio::test]
    async fn sync_due_mirrors_records_failure_without_writing_when_upstream_missing() {
        let db = Arc::new(Database::open_in_memory().await.unwrap());
        let org_id = db.create_org("mirror-org", "Mirror Org").await.unwrap();
        let reg_id = db
            .create_managed_registry(org_id, "", "mirrored", "public", &[], false)
            .await
            .unwrap();
        db.create_mirror_source(
            reg_id,
            "https://upstream.example.test/mirror-org/mirrored",
            "full",
            true,
            300,
        )
        .await
        .unwrap();

        let origin: Arc<dyn OriginFetch> = Arc::new(FailingOrigin);
        let writers: Arc<dyn SurfaceWriteProvider> = Arc::new(UnusedWriter);
        let outcome = sync_due_mirrors(&db, &origin, &writers, 2_000_000).await;

        assert!(outcome.synced.is_empty());
        assert_eq!(outcome.failed, vec![reg_id]);
        let recorded = db.mirror_source(reg_id).await.unwrap().unwrap();
        assert_eq!(recorded.last_sync_status.as_deref(), Some("failed"));
        assert_eq!(recorded.last_sync_at, Some(2_000_000));
    }
}
