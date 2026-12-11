//! Worker-Only scheduled maintenance tasks: retention pruning, expired-org
//! purging, and due full-mirror synchronization.
//!
//! Keeps pure database maintenance (`retention_prune` + `purge_expired_orgs`)
//! decoupled from network/storage I/O (`sync_due_mirrors`) so the Worker's
//! `DispatchMaintenance` turn stays database-only while queue workers handle
//! outbound mirror fetches and surface writes.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;

use anyhow::{Context as _, Result, bail, ensure};
use aos_hub_db::db::{Database, MirrorSource, RegistryRecord, SurfaceTarget};
use aos_hub_service::fetch::{OriginFetch, SurfaceProvider};
#[cfg(test)]
use aos_hub_service::maintenance::due_full_mirror_registry_ids;
pub(crate) use aos_hub_service::maintenance::{MirrorSyncBatchReport, purge_expired_orgs};
use aos_hub_service::oci_gc_controller::{
    OciGcControllerStats, OciGcDeletionController, OciUntrackedRepairController,
    OciUntrackedRepairControllerStats,
};
use aos_hub_service::retention_prune::{RetentionPruneController, RetentionSweepOutcome};
use aos_hub_service::surface_write::SurfaceWriteProvider;
use aos_registry_format::object::{ObjectKind, Oid, decode_loose, parse_tree};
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

/// Outcome of one Worker OCI GC and untracked-object repair pass (`OCI-8`).
#[derive(Debug, Default)]
pub(crate) struct WorkerOciGcReport {
    /// Ordinary OCI GC deletion controller pass counts when the pass succeeded.
    pub(crate) gc: Option<OciGcControllerStats>,
    /// OCI untracked-object repair controller pass counts when the pass succeeded.
    pub(crate) repair: Option<OciUntrackedRepairControllerStats>,
    /// Non-fatal per-controller error messages isolated so neither stalls the other.
    pub(crate) errors: Vec<String>,
}

/// Runs one bounded Worker OCI GC deletion pass followed by one bounded OCI
/// untracked-object repair pass (`OCI-8`), isolating errors so a transient
/// failure in one controller cannot starve the other.
pub(crate) async fn run_oci_gc_and_repair(
    db: Arc<Database>,
    surfaces: Arc<dyn SurfaceProvider>,
    writes: Arc<dyn SurfaceWriteProvider>,
    operation_id: &str,
    now: i64,
    limit: usize,
) -> WorkerOciGcReport {
    let mut report = WorkerOciGcReport::default();
    let gc_actor = format!("worker:{operation_id}");
    let repair_actor = format!("worker-oci-untracked-repair:{operation_id}");

    match OciGcDeletionController::new(Arc::clone(&db), surfaces, Arc::clone(&writes))
        .run_due(&gc_actor, now, limit)
        .await
    {
        Ok(stats) => report.gc = Some(stats),
        Err(error) => {
            tracing::warn!(
                error = %format!("{error:#}"),
                "worker maintenance: OCI GC deletion controller failed"
            );
            report.errors.push(format!("oci_gc: {error:#}"));
        }
    }

    match OciUntrackedRepairController::new(db, writes)
        .run_due(&repair_actor, now, limit)
        .await
    {
        Ok(stats) => report.repair = Some(stats),
        Err(error) => {
            tracing::warn!(
                error = %format!("{error:#}"),
                "worker maintenance: OCI untracked repair controller failed"
            );
            report
                .errors
                .push(format!("oci_untracked_repair: {error:#}"));
        }
    }

    report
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
    aos_hub_service::maintenance::sync_due_mirrors(db, now, |registry, source, lease_token| {
        let db = Arc::clone(db);
        let origin_fetch = Arc::clone(origin_fetch);
        let surface_write = Arc::clone(surface_write);
        async move {
            match sync_one_full_mirror(
                &db,
                &origin_fetch,
                &surface_write,
                &registry,
                &source,
                &lease_token,
                now,
            )
            .await
            {
                Ok(()) => Ok(()),
                Err(error) => {
                    let detail = format!("{error:#}");
                    tracing::warn!(
                        slug = %registry.slug,
                        error = %detail,
                        "worker maintenance: full mirror sync failed"
                    );
                    if db
                        .verify_publish_lease(registry.id, &lease_token, now)
                        .await
                        .unwrap_or(false)
                    {
                        let _ = db
                            .update_mirror_sync(registry.id, now, "failed", Some(&detail), None)
                            .await;
                    }
                    Err(())
                }
            }
        }
    })
    .await
}

async fn sync_one_full_mirror(
    db: &Arc<Database>,
    origin_fetch: &Arc<dyn OriginFetch>,
    surface_write: &Arc<dyn SurfaceWriteProvider>,
    registry: &RegistryRecord,
    source: &MirrorSource,
    lease_token: &str,
    now: i64,
) -> Result<()> {
    ensure!(
        db.renew_publish_lease(registry.id, lease_token, now)
            .await?,
        "mirror publish lease is not held by this worker"
    );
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
    ensure!(
        db.renew_publish_lease(registry.id, lease_token, now)
            .await?,
        "mirror publish lease was lost before writing pointers"
    );
    writer
        .write("info/refs", &refs_bytes)
        .await
        .context("writing mirror info/refs")?;
    writer
        .write("HEAD", &head_bytes)
        .await
        .context("writing mirror HEAD")?;

    ensure!(
        db.renew_publish_lease(registry.id, lease_token, now)
            .await?,
        "mirror publish lease was lost before recording sync completion"
    );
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
        let now = aos_hub_model::clock::now_unix_secs() + 600;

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

    #[tokio::test]
    async fn worker_oci_gc_and_repair_runs_both_controllers_and_expires_stalled_repair_plans() {
        use aos_hub_service::fetch::{SurfaceFetch, SurfaceListPage};
        use aos_hub_service::surface_write::{
            SurfaceDeleteOutcome, SurfaceDeletePrecondition, SurfaceWrite,
        };

        struct EmptySurface;

        #[async_trait]
        impl SurfaceFetch for EmptySurface {
            async fn fetch(&self, _path: &str) -> Result<Option<Vec<u8>>> {
                Ok(None)
            }

            async fn list_page(
                &self,
                _prefix: &str,
                _cursor: Option<&str>,
                _limit: usize,
            ) -> Result<SurfaceListPage> {
                Ok(SurfaceListPage {
                    paths: Vec::new(),
                    next_cursor: None,
                    evidence: BTreeMap::new(),
                })
            }

            fn describe(&self) -> String {
                "empty-worker-test-surface".into()
            }
        }

        #[async_trait]
        impl SurfaceWrite for EmptySurface {
            async fn write(&self, _path: &str, _bytes: &[u8]) -> Result<()> {
                Ok(())
            }

            async fn delete(&self, _path: &str) -> Result<()> {
                Ok(())
            }

            async fn delete_if_matches(
                &self,
                _path: &str,
                expected: &SurfaceDeletePrecondition,
            ) -> Result<SurfaceDeleteOutcome> {
                Ok(SurfaceDeleteOutcome::Deleted {
                    etag: expected.etag.clone(),
                    content_hash: expected.content_hash.clone(),
                    size: expected.size,
                })
            }
        }

        struct EmptyProvider;

        #[async_trait]
        impl SurfaceProvider for EmptyProvider {
            async fn placement_fetcher(
                &self,
                _placement: &SurfacePlacementRecord,
            ) -> Result<Box<dyn SurfaceFetch>> {
                Ok(Box::new(EmptySurface))
            }
        }

        #[async_trait]
        impl SurfaceWriteProvider for EmptyProvider {
            async fn placement_writer(
                &self,
                _placement: &SurfacePlacementRecord,
            ) -> Result<Box<dyn SurfaceWrite>> {
                Ok(Box::new(EmptySurface))
            }

            async fn placement_writer_at_revision(
                &self,
                _placement: &SurfacePlacementRecord,
                _revision: &BindingWriteRevisionRecord,
            ) -> Result<Box<dyn SurfaceWrite>> {
                Ok(Box::new(EmptySurface))
            }

            async fn placement_deleter(
                &self,
                _placement: &SurfacePlacementRecord,
                _expected_binding_resource_version: i64,
                _delete_credential_generation: i64,
            ) -> Result<Box<dyn SurfaceWrite>> {
                Ok(Box::new(EmptySurface))
            }

            async fn frozen_placement_deleter(
                &self,
                _access: &aos_hub_model::storage::FrozenSurfaceAccess,
            ) -> Result<Box<dyn SurfaceWrite>> {
                Ok(Box::new(EmptySurface))
            }
        }

        let db = Arc::new(Database::open_in_memory().await.unwrap());
        let org_id = db
            .create_org("oci-worker-repair", "OCI Worker Repair")
            .await
            .unwrap();
        let org = db.org_by_id(org_id).await.unwrap().unwrap();
        let registry_id = db
            .create_managed_registry(org_id, "", "oci-reg", "public", &[], false)
            .await
            .unwrap();
        let binding_id = db
            .create_topology_binding(
                Some(org_id),
                "worker-repair-binding",
                &org.stable_id,
                "registry",
                "s3",
                None,
                Some("repair-bucket"),
                Some("reg"),
                Some("https"),
                Some("dns"),
                Some(b"storage.example.invalid"),
                Some(443),
                Some("us-east-1"),
                Some("private"),
            )
            .await
            .unwrap();
        let write_cred = db
            .set_binding_credential_revision(
                binding_id,
                "write",
                "secret://worker-repair/write/v1",
                0,
                &"1".repeat(64),
                "test",
            )
            .await
            .unwrap();
        let write_cred = db
            .validate_binding_credential_revision(
                binding_id,
                "write",
                write_cred.generation,
                "valid",
                None,
                write_cred.head_resource_version,
            )
            .await
            .unwrap();
        let write_rev = db
            .create_binding_write_revision(&aos_hub_db::db::NewBindingWriteRevision {
                binding_id,
                write_credential_generation: write_cred.generation,
                writes_supported: true,
                conditional_writes_supported: true,
                revision_fingerprint: "w-rev".into(),
                capability_fingerprint: "w-cap".into(),
            })
            .await
            .unwrap();
        db.observe_binding_write_revision(binding_id, write_rev.revision, "valid", None, None)
            .await
            .unwrap();
        let ws = db.binding_write_state(binding_id).await.unwrap().unwrap();
        db.set_current_binding_write_revision(binding_id, write_rev.revision, ws.resource_version)
            .await
            .unwrap();
        let delete_cred = db
            .set_binding_credential_revision(
                binding_id,
                "delete",
                "secret://worker-repair/delete/v1",
                0,
                &"2".repeat(64),
                "test",
            )
            .await
            .unwrap();
        let delete_cred = db
            .validate_binding_credential_revision(
                binding_id,
                "delete",
                delete_cred.generation,
                "valid",
                None,
                delete_cred.head_resource_version,
            )
            .await
            .unwrap();
        let binding = db.binding(binding_id).await.unwrap().unwrap();
        let now = 1_000_i64;
        db.record_oci_conditional_delete_capability(
            &aos_hub_db::db::RecordOciConditionalDeleteCapability {
                binding_id,
                binding_write_revision: write_rev.revision,
                binding_resource_version: binding.resource_version,
                delete_credential_purpose: Some("delete".into()),
                delete_credential_generation: Some(delete_cred.generation),
                capability_fingerprint: "s3-conditional-delete".into(),
                state: "valid".into(),
                expected_resource_version: None,
                observed_at: now,
            },
        )
        .await
        .unwrap();
        let placement = db
            .create_surface_placement(&aos_hub_db::db::NewSurfacePlacementSpec {
                surface: SurfaceTarget::Registry(registry_id),
                name: "primary".into(),
                binding_id,
                prefix: "reg".into(),
                kind: "complete".into(),
                desired_state: "active".into(),
                hash_range: None,
                desired_read_enabled: true,
                read_order: 0,
                requires_conditional_writes: true,
            })
            .await
            .unwrap();
        let placement = db
            .observe_surface_placement(placement.id, "ready", "complete", 1)
            .await
            .unwrap();

        let bytes = b"worker-untracked-blob".to_vec();
        let digest = aos_oci_types::Sha256Digest::digest(&bytes);
        let key = aos_hub_db::db::oci_blob_object_key(digest);
        let etag = format!("\"{}\"", digest.encoded());

        let inv_gen = db
            .begin_oci_provider_inventory(&aos_hub_db::db::BeginOciProviderInventory {
                registry_id,
                placement_id: placement.id,
                expected_placement_resource_version: placement.resource_version,
                expected_placement_observation_version: placement.observation_version.unwrap(),
                collector_id: "worker-collector".into(),
                collector_claim_token: "claim-w1".into(),
                collector_lease_seconds: 100,
                idempotency_key: "inv-worker-repair".into(),
                now,
            })
            .await
            .unwrap();
        db.append_oci_provider_inventory_page(&aos_hub_db::db::AppendOciProviderInventoryPage {
            generation_id: inv_gen.id.clone(),
            collector_id: "worker-collector".into(),
            collector_claim_token: "claim-w1".into(),
            expected_checkpoint_ordinal: 0,
            expected_provider_cursor: None,
            next_provider_cursor: None,
            last_listed_key: Some(key.clone()),
            entries: vec![aos_hub_db::db::OciProviderInventoryEntryInput {
                provider_version: None,
                object_key: key.clone(),
                object_digest: digest,
                observed_hash: digest,
                byte_size: u64::try_from(bytes.len()).unwrap(),
                strong_etag: etag,
            }],
            now: now + 1,
            lease_seconds: 100,
        })
        .await
        .unwrap();
        db.complete_oci_provider_inventory(&aos_hub_db::db::CompleteOciProviderInventory {
            generation_id: inv_gen.id,
            collector_id: "worker-collector".into(),
            collector_claim_token: "claim-w1".into(),
            expected_checkpoint_ordinal: 1,
            observed_at: now + 1,
            now: now + 2,
        })
        .await
        .unwrap();

        let page = db
            .list_untracked_oci_provider_inventory(registry_id, None, 10)
            .await
            .unwrap();
        let entry = &page.items[0];
        let plan = db
            .plan_oci_untracked_repair(&aos_hub_db::db::PlanOciUntrackedRepair {
                registry_id,
                placement_id: entry.placement_id,
                inventory_generation_id: entry.inventory_generation_id.clone(),
                object_key: entry.object_key.clone(),
                repair_kind: aos_hub_db::db::OciUntrackedRepairKind::Delete,
                adopt_media_type: None,
                actor_id: "op".into(),
                idempotency_key: "worker-plan-repair".into(),
                expected_mutation_epoch: page.captured_mutation_epoch,
                now: now + 3,
            })
            .await
            .unwrap();
        db.apply_oci_untracked_repair(&aos_hub_db::db::ApplyOciUntrackedRepair {
            plan_id: plan.id.clone(),
            actor_id: "op".into(),
            idempotency_key: "worker-apply-repair".into(),
            confirmation_hash: plan.confirmation_hash,
            expected_resource_version: plan.resource_version,
            now: now + 4,
        })
        .await
        .unwrap();

        let surfaces: Arc<dyn SurfaceProvider> = Arc::new(EmptyProvider);
        let writes: Arc<dyn SurfaceWriteProvider> = Arc::new(EmptyProvider);
        let report =
            run_oci_gc_and_repair(Arc::clone(&db), surfaces, writes, "op-oci-1", now + 5, 25).await;
        assert!(
            report.errors.is_empty(),
            "unexpected errors: {:?}",
            report.errors
        );
        assert!(report.gc.is_some());
        let repair_stats = report.repair.expect("repair controller must run in worker");
        assert_eq!(repair_stats.claimed, 1);
        assert_eq!(repair_stats.confirmed_absent, 1);
        assert_eq!(repair_stats.failed, 0);

        let settled = db
            .oci_untracked_repair_plan_for_actor(&plan.id, "op")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(settled.state, "confirmed_absent");
    }
}
