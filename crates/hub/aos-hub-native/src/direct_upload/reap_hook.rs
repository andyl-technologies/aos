//! Production provider-cleanup hook for expired direct uploads.
//!
//! Runs after [`DirectUploadReaper`](aos_hub_service::direct_upload_reaper::DirectUploadReaper)
//! fences an overdue upload into a non-terminal abort state in SQL. Any
//! provider failure returns an error so the reaper fails closed and retries
//! cleanup before finalizing the row to `aborted`.

use std::collections::HashMap;
use std::sync::Arc;

use anyhow::{Context as _, Result, ensure};
use aos_hub_db::db::{Database, ExpiredDirectUploadSession, NativeDirectUploadRecord};
use aos_hub_db::direct_upload::{DirectPlacement, direct_staging_key};
use aos_hub_model::secret_version::SecretVersionResolver;
use aos_hub_service::direct_upload_reaper::DirectUploadReapHook;
use aos_hub_service::s3surface::S3Surface;
use aos_hub_service::storage_credential::{
    DatabaseStorageCredentialResolver, StorageCredentialResolver,
};
use aos_hub_service::surface_write::SurfaceWriteProvider;
use async_trait::async_trait;
use sha2::{Digest as _, Sha256};

use super::native::completion::{
    DEFAULT_DISPATCH_LAG_SECS, can_close_or_remove_staging, settle_native_upload_unknown_with_lag,
    staging_close_safe_at,
};
use super::native_provider::NativeS3Upload;
use super::native_state::NativeUploadState;
use super::native_targets::NativePlacementPin;
use crate::storage_work::RemoteStorageWorkClient;

/// Cleans up expired direct-upload staging uploads and staging objects on the
/// underlying storage provider before SQL expiration finalizes them to
/// `aborted`.
pub struct NativeDirectUploadReapHook {
    db: Arc<Database>,
    credentials: DatabaseStorageCredentialResolver,
    http: reqwest::Client,
    surface_writers: Option<Arc<dyn SurfaceWriteProvider>>,
    storage_work: Option<Arc<RemoteStorageWorkClient>>,
}

impl NativeDirectUploadReapHook {
    /// Builds a provider-cleanup hook sharing the Hub database, secret
    /// resolver, and hardened HTTP client.
    pub fn new(
        db: Arc<Database>,
        secrets: Arc<dyn SecretVersionResolver>,
        http: reqwest::Client,
    ) -> Self {
        let credentials = DatabaseStorageCredentialResolver::new(Arc::clone(&db), secrets);
        Self {
            db,
            credentials,
            http,
            surface_writers: None,
            storage_work: None,
        }
    }

    /// Attaches a surface-write provider for deleting materialized staging
    /// objects on deployment-managed R2 bindings.
    #[must_use]
    pub fn with_surface_writers(mut self, writers: Arc<dyn SurfaceWriteProvider>) -> Self {
        self.surface_writers = Some(writers);
        self
    }

    /// Attaches the hybrid storage-work client so expired hybrid direct-upload
    /// sessions abort open R2 multipart uploads, delete closed R2 stages,
    /// release `direct_guard` reservations, and settle their Worker DO journal
    /// before SQL finalization.
    #[must_use]
    pub fn with_storage_work(mut self, work: Arc<RemoteStorageWorkClient>) -> Self {
        self.storage_work = Some(work);
        self
    }

    /// Resolves an S3-compatible provider for cleanup without re-asserting
    /// mutable placement/binding metadata version pins.
    async fn native_provider(
        &self,
        pin: &NativePlacementPin,
        purpose: &str,
    ) -> Result<NativeS3Upload> {
        let row = self
            .db
            .surface_placement(pin.placement_id)
            .await?
            .context("expired native direct upload placement absent")?;
        ensure!(
            row.binding_id == pin.binding_id,
            "expired native direct upload placement binding changed"
        );
        let binding = self
            .db
            .binding(pin.binding_id)
            .await?
            .context("expired native direct upload binding absent")?;
        let generation = match purpose {
            "write" => pin.write_credential_generation,
            "read" => pin.read_credential_generation,
            _ => anyhow::bail!("invalid cleanup credential purpose"),
        };
        let material = self
            .credentials
            .resolve_exact(pin.binding_id, purpose, generation)
            .await?;
        let surface = S3Surface::from_binding(&binding, &row.prefix, Some(material.secret()?))?
            .context("expired native direct upload binding cannot sign S3 cleanup")?;
        Ok(NativeS3Upload::new(surface, self.http.clone()))
    }

    /// Resolves a bucket-root S3 provider for a Worker direct-upload placement
    /// where `direct_staging_key` is already bucket-relative.
    async fn direct_s3_provider(
        &self,
        placement: &DirectPlacement,
        purpose: &str,
    ) -> Result<Option<NativeS3Upload>> {
        let binding_id = i64::try_from(placement.binding_id.get())?;
        let Some(mut binding) = self.db.binding(binding_id).await? else {
            anyhow::bail!("expired direct session binding absent");
        };
        if !matches!(binding.kind.as_str(), "s3" | "r2") {
            return Ok(None);
        }
        let generation = match purpose {
            "write" => i64::try_from(placement.write_credential.generation.get())?,
            "read" => i64::try_from(placement.read_credential.generation.get())?,
            _ => anyhow::bail!("invalid cleanup credential purpose"),
        };
        let material = self
            .credentials
            .resolve_exact(binding_id, purpose, generation)
            .await?;
        // `direct_staging_key` already begins with the bucket-relative
        // `staging_prefix`, so clear `binding.object_prefix` to avoid doubling it.
        binding.object_prefix = None;
        let surface = S3Surface::from_binding(&binding, "", Some(material.secret()?))?
            .context("expired direct session binding cannot sign S3 cleanup")?;
        Ok(Some(NativeS3Upload::new(surface, self.http.clone())))
    }

    /// Scans up to `limit` `blocked_unknown` native direct uploads and drives
    /// read-back settlement for any rows past [`DEFAULT_DISPATCH_LAG_SECS`].
    ///
    /// # Errors
    ///
    /// Returns an error if listing `blocked_unknown` rows from the database
    /// fails. Individual settlement errors are logged and skipped so one bad
    /// row cannot stall other sessions.
    pub async fn settle_blocked_unknown_native_uploads(&self, now: i64, limit: u32) -> Result<u64> {
        let started = aos_hub_model::clock::Instant::now();
        let rows = self
            .db
            .list_blocked_unknown_native_direct_uploads("", limit)
            .await?;
        let mut settled = 0u64;
        for row in &rows {
            let elapsed = i64::try_from(started.elapsed().as_secs()).unwrap_or(0);
            let item_now = now.saturating_add(elapsed);
            match self.on_blocked_unknown_native_upload(row, item_now).await {
                Ok(true) => settled = settled.saturating_add(1),
                Ok(false) => {}
                Err(error) => {
                    tracing::warn!(
                        deployment_id = %row.deployment_id,
                        session_id = %row.session_id,
                        error = %format!("{error:#}"),
                        "background blocked_unknown native upload settlement failed"
                    );
                }
            }
        }
        Ok(settled)
    }
}

#[async_trait]
impl DirectUploadReapHook for NativeDirectUploadReapHook {
    async fn pre_claim_direct_session_allowed(
        &self,
        session: &ExpiredDirectUploadSession,
        now: i64,
    ) -> Result<bool> {
        let Some(work) = self.storage_work.as_ref() else {
            return Ok(true);
        };
        // Only hybrid sessions in `admitted` (Creating) can still hold an
        // unresolved `create-stage` effect that has not yet been fenced.
        if session.state != "admitted" {
            return Ok(true);
        }
        let Some(record) = self
            .db
            .direct_upload_session(&session.deployment_id, &session.session_id)
            .await?
        else {
            return Ok(true);
        };
        if record.admission.placements.is_empty() {
            return Ok(true);
        }
        let mut anchor = None;
        for placement in &record.admission.placements {
            let placement_id = i64::try_from(placement.placement_id.get())?;
            let binding_id = i64::try_from(placement.binding_id.get())?;
            let row = self
                .db
                .surface_placement(placement_id)
                .await?
                .context("expired direct session placement absent")?;
            let binding = self
                .db
                .binding(binding_id)
                .await?
                .context("expired direct session binding absent")?;
            if binding.kind == "deployment_r2" {
                anchor = Some((row, binding));
                break;
            }
            if anchor.is_none() {
                anchor = Some((row, binding));
            }
        }
        let Some((row, binding)) = anchor else {
            return Ok(true);
        };
        let status = work
            .check_direct_upload_reap_fence(&row, &binding, record.admission, now)
            .await?;
        Ok(matches!(
            status,
            aos_hub_db::storage_work::DirectUploadReapFenceStatus::Allowed
        ))
    }

    async fn on_expired_direct_session(
        &self,
        session: &ExpiredDirectUploadSession,
        now: i64,
    ) -> Result<()> {
        let _ = self
            .on_expired_direct_session_with_receipt(session, now)
            .await?;
        Ok(())
    }

    async fn on_expired_direct_session_with_receipt(
        &self,
        session: &ExpiredDirectUploadSession,
        now: i64,
    ) -> Result<Option<String>> {
        let Some(record) = self
            .db
            .direct_upload_session(&session.deployment_id, &session.session_id)
            .await?
        else {
            return Ok(None);
        };

        let abort_operation_id = record
            .abort_intent
            .as_ref()
            .map(|intent| intent.operation_id.clone())
            .unwrap_or_else(|| {
                let mut hasher = Sha256::new();
                hasher.update(b"aos.direct-upload.reap-abort.v1\0");
                hasher.update(session.deployment_id.as_bytes());
                hasher.update(b"\0");
                hasher.update(session.session_id.as_bytes());
                hex::encode(hasher.finalize())
            });

        let mut receipt_hasher = Sha256::new();
        receipt_hasher.update(b"aos.direct-upload.reap-settlement-receipt.v1\0");
        receipt_hasher.update(session.deployment_id.as_bytes());
        receipt_hasher.update(b"\0");
        receipt_hasher.update(session.session_id.as_bytes());
        receipt_hasher.update(b"\0");
        receipt_hasher.update(abort_operation_id.as_bytes());
        receipt_hasher.update(b"\0");
        receipt_hasher.update(now.to_be_bytes());

        // In hybrid deployments, settle the Worker DO journal, abort open R2
        // multipart uploads, delete closed R2 stages, and release direct_guard
        // reservations before finalizing SQL.
        let mut external_open_uploads: HashMap<u64, String> = HashMap::new();
        let mut worker_reap_performed = false;
        if let Some(work) = self.storage_work.as_ref()
            && !record.admission.placements.is_empty()
        {
            let mut anchor = None;
            for placement in &record.admission.placements {
                let placement_id = i64::try_from(placement.placement_id.get())?;
                let binding_id = i64::try_from(placement.binding_id.get())?;
                let row = self
                    .db
                    .surface_placement(placement_id)
                    .await?
                    .context("expired direct session placement absent")?;
                let binding = self
                    .db
                    .binding(binding_id)
                    .await?
                    .context("expired direct session binding absent")?;
                if binding.kind == "deployment_r2" {
                    anchor = Some((row, binding));
                    break;
                }
                if anchor.is_none() {
                    anchor = Some((row, binding));
                }
            }
            if let Some((row, binding)) = anchor {
                let open = work
                    .reap_direct_upload(
                        &row,
                        &binding,
                        record.admission.clone(),
                        abort_operation_id.clone(),
                        now,
                    )
                    .await?;
                worker_reap_performed = true;
                for (placement_id, upload_id) in open {
                    external_open_uploads.insert(placement_id, upload_id);
                }
            }
        }
        receipt_hasher.update([u8::from(worker_reap_performed)]);

        for placement in &record.admission.placements {
            let staging_key = direct_staging_key(&record.admission.session_id, placement)?;
            let binding_id = i64::try_from(placement.binding_id.get())?;
            let binding = self
                .db
                .binding(binding_id)
                .await?
                .context("expired direct session binding absent")?;

            receipt_hasher.update(b"\0placement:");
            receipt_hasher.update(placement.placement_id.get().to_be_bytes());
            receipt_hasher.update(b":");
            receipt_hasher.update(binding.kind.as_bytes());
            receipt_hasher.update(b":");
            receipt_hasher.update(staging_key.as_bytes());

            if matches!(binding.kind.as_str(), "s3" | "r2") {
                if let Some(upload_id) = external_open_uploads.get(&placement.placement_id.get()) {
                    let Some(writer) = self.direct_s3_provider(placement, "write").await? else {
                        anyhow::bail!("expired direct session S3 writer unavailable");
                    };
                    writer.abort(&staging_key, upload_id, now).await?;
                    receipt_hasher.update(b":aborted-upload:");
                    receipt_hasher.update(upload_id.as_bytes());
                }
                let Some(reader) = self.direct_s3_provider(placement, "read").await? else {
                    receipt_hasher.update(b":no-reader");
                    continue;
                };
                if let Some(object) = reader.head(&staging_key, now).await? {
                    let Some(writer) = self.direct_s3_provider(placement, "write").await? else {
                        anyhow::bail!("expired direct session S3 writer unavailable");
                    };
                    writer.delete(&staging_key, &object.etag, now).await?;
                    receipt_hasher.update(b":deleted-etag:");
                    receipt_hasher.update(object.etag.as_bytes());
                } else {
                    receipt_hasher.update(b":absent");
                }
            } else if binding.kind == "deployment_r2" && self.storage_work.is_none() {
                let placement_id = i64::try_from(placement.placement_id.get())?;
                let writers = self
                    .surface_writers
                    .as_ref()
                    .context("expired direct session deployment_r2 writer unavailable")?;
                let row = self
                    .db
                    .surface_placement(placement_id)
                    .await?
                    .context("expired direct session deployment_r2 placement absent")?;
                let delete_generation = i64::try_from(placement.write_credential.generation.get())?;
                let deleter = writers
                    .placement_deleter(&row, binding.resource_version, delete_generation)
                    .await?;
                // Direct-upload staging keys are already bucket-relative under
                // `.aos-direct-upload/`; pass them verbatim rather than
                // stripping `row.prefix` or silently skipping mismatches.
                deleter.delete(&staging_key).await?;
                receipt_hasher.update(b":deleted-r2");
            } else {
                receipt_hasher.update(b":worker-reaped");
            }
        }
        Ok(Some(hex::encode(receipt_hasher.finalize())))
    }

    async fn on_expired_native_upload(
        &self,
        upload: &NativeDirectUploadRecord,
        now: i64,
    ) -> Result<()> {
        let state: NativeUploadState = serde_json::from_str(&upload.state_json)
            .context("decoding expired native direct upload state")?;
        ensure!(
            state.pending.is_none(),
            "refusing to clean up native direct upload with an active pending write"
        );
        ensure!(
            state
                .destinations
                .iter()
                .all(|destination| destination.final_object.is_none()),
            "refusing to clean up native direct upload after final object materialization"
        );
        ensure!(
            state.destinations.len() == state.original.placements.len(),
            "expired native direct upload destination count differs"
        );
        for (pin, destination) in state.original.placements.iter().zip(&state.destinations) {
            let needs_staging_abort =
                destination.staging_upload.is_some() && destination.staging_object.is_none();
            let needs_staging_delete = destination.staging_object.is_some();
            let needs_final_abort =
                destination.final_upload.is_some() && destination.final_object.is_none();
            if !needs_staging_abort && !needs_staging_delete && !needs_final_abort {
                continue;
            }
            if (needs_staging_abort || needs_staging_delete)
                && !can_close_or_remove_staging(state.provider_refuses_late_parts, destination, now)
            {
                let safe_sweep_at = staging_close_safe_at(destination).unwrap_or(now);
                self.db
                    .record_direct_upload_staging_leak(&aos_hub_db::db::DirectUploadStagingLeak {
                        deployment_id: upload.deployment_id.clone(),
                        session_id: upload.session_id.clone(),
                        runtime_kind: "native".into(),
                        binding_id: pin.binding_id,
                        placement_id: pin.placement_id,
                        staging_path: destination.staging_path.clone(),
                        staging_upload: destination.staging_upload.clone(),
                        staging_etag: destination
                            .staging_object
                            .as_ref()
                            .map(|object| object.etag.clone()),
                        leaked_bytes: state.original.intent.byte_size.get(),
                        recorded_at: now,
                        safe_sweep_at,
                        reason: "reap_before_unqualified_staging_wait".into(),
                        swept_at: None,
                    })
                    .await?;
                if needs_final_abort {
                    let provider = self.native_provider(pin, "write").await?;
                    if let Some(upload_id) = destination.final_upload.as_deref()
                        && destination.final_object.is_none()
                    {
                        provider.abort(&state.original.path, upload_id, now).await?;
                    }
                }
                continue;
            }
            let provider = self.native_provider(pin, "write").await?;
            if let Some(upload_id) = destination.staging_upload.as_deref()
                && destination.staging_object.is_none()
            {
                provider
                    .abort(&destination.staging_path, upload_id, now)
                    .await?;
            }
            if let Some(object) = destination.staging_object.as_ref() {
                provider
                    .delete(&destination.staging_path, &object.etag, now)
                    .await?;
            }
            if let Some(upload_id) = destination.final_upload.as_deref()
                && destination.final_object.is_none()
            {
                provider.abort(&state.original.path, upload_id, now).await?;
            }
        }
        Ok(())
    }

    async fn confirm_abort_unknown_direct_session(
        &self,
        session: &ExpiredDirectUploadSession,
        now: i64,
    ) -> Result<Option<String>> {
        // Drive full provider, staging, and hybrid DO journal/guard disposal;
        // any failure fails closed so the session remains in `abort_unknown`.
        self.on_expired_direct_session(session, now).await?;
        let Some(abort_op_id) = session.existing_abort_operation_id.as_deref() else {
            return Ok(None);
        };
        let mut hasher = Sha256::new();
        hasher.update(b"aos.direct-upload.abort-unknown-confirmed.v1\0");
        hasher.update(session.deployment_id.as_bytes());
        hasher.update(b"\0");
        hasher.update(session.session_id.as_bytes());
        hasher.update(b"\0");
        hasher.update(abort_op_id.as_bytes());
        hasher.update(b"\0");
        hasher.update(session.resource_version.to_be_bytes());
        Ok(Some(hex::encode(hasher.finalize())))
    }

    async fn on_blocked_unknown_native_upload(
        &self,
        upload: &NativeDirectUploadRecord,
        now: i64,
    ) -> Result<bool> {
        let mut record = upload.clone();
        let mut state: NativeUploadState = serde_json::from_str(&record.state_json)
            .context("decoding blocked_unknown native direct upload state")?;
        settle_native_upload_unknown_with_lag(
            &self.db,
            &self.credentials,
            &self.http,
            &mut record,
            &mut state,
            DEFAULT_DISPATCH_LAG_SECS,
            now,
        )
        .await
    }

    async fn sweep_staging_leak(
        &self,
        leak: &aos_hub_db::db::DirectUploadStagingLeak,
        now: i64,
    ) -> Result<bool> {
        ensure!(
            now >= leak.safe_sweep_at,
            "staging leak sweep window has not elapsed"
        );
        let Some(row) = self.db.surface_placement(leak.placement_id).await? else {
            return Ok(false);
        };
        let Some(binding) = self.db.binding(leak.binding_id).await? else {
            return Ok(false);
        };
        if binding.kind == "deployment_r2" {
            let Some(writers) = self.surface_writers.as_ref() else {
                anyhow::bail!("staging leak deployment_r2 writer unavailable");
            };
            let deleter = writers
                .placement_deleter(&row, binding.resource_version, 1)
                .await?;
            deleter.delete(&leak.staging_path).await?;
            return Ok(true);
        }
        if matches!(binding.kind.as_str(), "s3" | "r2") {
            let Some(write_state) = self.db.binding_write_state(binding.id).await? else {
                return Ok(false);
            };
            let Some(current_rev) = write_state.current_write_revision else {
                return Ok(false);
            };
            let Some(write_rev) = self
                .db
                .binding_write_revision(binding.id, current_rev)
                .await?
            else {
                return Ok(false);
            };
            let write_gen = write_rev.write_credential_generation;
            let material = self
                .credentials
                .resolve_exact(binding.id, "write", write_gen)
                .await?;
            let prefix = if leak.runtime_kind == "hybrid" {
                ""
            } else {
                &row.prefix
            };
            let mut sweep_binding = binding.clone();
            if leak.runtime_kind == "hybrid" {
                sweep_binding.object_prefix = None;
            }
            let surface =
                S3Surface::from_binding(&sweep_binding, prefix, Some(material.secret()?))?
                    .context("staging leak S3 backend cannot sign cleanup")?;
            let provider = NativeS3Upload::new(surface, self.http.clone());
            if let Some(upload_id) = leak.staging_upload.as_deref() {
                provider.abort(&leak.staging_path, upload_id, now).await?;
            }
            if let Some(etag) = leak.staging_etag.as_deref() {
                provider.delete(&leak.staging_path, etag, now).await?;
            }
            return Ok(true);
        }
        Ok(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aos_hub_db::db::{DirectSqlOwner, NewSurfacePlacementSpec, SurfaceTarget};
    use aos_hub_db::direct_upload::*;
    use aos_hub_model::secret_version::ResolvedSecretVersion;
    use aos_hub_service::surface_write::{SurfaceWrite, SurfaceWriteProvider};
    use std::sync::Mutex;

    struct NoopSecrets;

    #[async_trait]
    impl SecretVersionResolver for NoopSecrets {
        async fn resolve(&self, _reference: &str) -> Result<ResolvedSecretVersion> {
            anyhow::bail!("unexpected secret resolution in deployment_r2 test")
        }
    }

    struct RecordingDeleter {
        deleted: Arc<Mutex<Vec<String>>>,
    }

    #[async_trait]
    impl SurfaceWrite for RecordingDeleter {
        async fn write(&self, _path: &str, _bytes: &[u8]) -> Result<()> {
            anyhow::bail!("unexpected write")
        }

        async fn delete(&self, path: &str) -> Result<()> {
            self.deleted.lock().unwrap().push(path.to_owned());
            Ok(())
        }
    }

    struct RecordingWriters {
        deleted: Arc<Mutex<Vec<String>>>,
    }

    #[async_trait]
    impl SurfaceWriteProvider for RecordingWriters {
        async fn placement_writer(
            &self,
            _placement: &aos_hub_db::db::SurfacePlacementRecord,
        ) -> Result<Box<dyn SurfaceWrite>> {
            anyhow::bail!("unexpected placement_writer")
        }

        async fn placement_writer_at_revision(
            &self,
            _placement: &aos_hub_db::db::SurfacePlacementRecord,
            _revision: &aos_hub_db::db::BindingWriteRevisionRecord,
        ) -> Result<Box<dyn SurfaceWrite>> {
            anyhow::bail!("unexpected placement_writer_at_revision")
        }

        async fn placement_deleter(
            &self,
            _placement: &aos_hub_db::db::SurfacePlacementRecord,
            _expected_binding_resource_version: i64,
            _delete_credential_generation: i64,
        ) -> Result<Box<dyn SurfaceWrite>> {
            Ok(Box::new(RecordingDeleter {
                deleted: Arc::clone(&self.deleted),
            }))
        }

        async fn frozen_placement_deleter(
            &self,
            _access: &aos_hub_model::storage::FrozenSurfaceAccess,
        ) -> Result<Box<dyn SurfaceWrite>> {
            anyhow::bail!("unexpected frozen_placement_deleter")
        }
    }

    #[tokio::test]
    async fn deployment_r2_reap_hook_deletes_staging_key_even_with_unrelated_placement_prefix() {
        let db = Arc::new(Database::open_in_memory().await.unwrap());
        let org_id = db.create_org("reap-org", "Reap Org").await.unwrap();
        let user_id = db.create_user("reap@example.test", None).await.unwrap();
        db.grant_membership("user", user_id, "instance", "owner")
            .await
            .unwrap();
        let (token_id, _) = db
            .create_token(
                aos_hub_model::domain::Principal::user(user_id),
                "instance",
                &[aos_hub_model::domain::Permission::Publish],
                None,
                None,
            )
            .await
            .unwrap();
        let incarnation = db
            .principal_incarnation(aos_hub_model::domain::Principal::user(user_id))
            .await
            .unwrap()
            .unwrap();
        let actor_slot = DirectActorSlot {
            kind: DirectActorKind::User,
            numeric_id: WireInteger::new(u64::try_from(user_id).unwrap()),
            incarnation,
        };
        let registry_id = db
            .create_managed_registry(org_id, "", "reap-reg", "private", &[], false)
            .await
            .unwrap();
        let registry = db.registry_by_id(registry_id).await.unwrap().unwrap();
        let binding = db
            .ensure_instance_default_binding("deployment_r2", None, Some("bucket"))
            .await
            .unwrap();
        db.grant_consumer_scope(
            aos_hub_db::db::GrantResource::Binding {
                id: binding.id,
                stable_id: &binding.stable_id,
            },
            &registry.owner_scope_key,
            "instance_default",
            "system:test",
            "reap-hook-test",
        )
        .await
        .unwrap();
        let placement_row = db
            .create_surface_placement(&NewSurfacePlacementSpec {
                surface: SurfaceTarget::Registry(registry_id),
                name: "primary".into(),
                binding_id: binding.id,
                prefix: "oci/my-nonmatching-prefix".into(),
                kind: "complete".into(),
                desired_state: "active".into(),
                hash_range: None,
                desired_read_enabled: true,
                read_order: 0,
                requires_conditional_writes: false,
            })
            .await
            .unwrap();
        db.observe_surface_placement(placement_row.id, "ready", "complete", 1)
            .await
            .unwrap();
        db.bind_surface_placement_write_capability(placement_row.id, 1)
            .await
            .unwrap();
        db.create_surface_write_authority(
            SurfaceTarget::Registry(registry_id),
            "reap-hook-writer",
            placement_row.id,
            placement_row.resource_version,
            placement_row.write_spec_version,
            1,
        )
        .await
        .unwrap();
        let placement_row = db
            .surface_placement(placement_row.id)
            .await
            .unwrap()
            .unwrap();

        let repo_name = aos_oci_types::RepositoryName::parse("app/image").unwrap();
        let repo = db
            .ensure_oci_repository(registry_id, &repo_name, 50)
            .await
            .unwrap();
        let digest_hex = "55".repeat(32);
        let digest = aos_oci_types::Sha256Digest::parse(&format!("sha256:{digest_hex}")).unwrap();
        let upload = db
            .begin_direct_oci_upload(&aos_hub_db::db::BeginDirectOciUpload {
                deployment_id: "deploy-1".into(),
                actor: actor_slot.clone(),
                client_operation_id: "44".repeat(32),
                registry_id,
                registry_stable_id: registry.stable_id.clone(),
                repository_id: repo.id,
                repository_name: "app/image".into(),
                expected_digest: digest,
                expected_size: 16,
                authorization_token_id: token_id,
                expires_at: 100,
                now: 50,
            })
            .await
            .unwrap();

        let credential = |purpose: &str| DirectCredentialRevision {
            purpose: purpose.into(),
            credential_id: "cred-1".into(),
            generation: WireInteger::new(1),
            secret_version_ref: "env:TEST".into(),
            credential_fingerprint: "11".repeat(32),
        };
        let placement = DirectPlacement {
            placement_id: WireInteger::new(u64::try_from(placement_row.id).unwrap()),
            placement_resource_version: WireInteger::new(
                u64::try_from(placement_row.resource_version).unwrap(),
            ),
            write_spec_version: WireInteger::new(
                u64::try_from(placement_row.write_spec_version).unwrap(),
            ),
            binding_id: WireInteger::new(u64::try_from(binding.id).unwrap()),
            binding_resource_version: WireInteger::new(
                u64::try_from(binding.resource_version).unwrap(),
            ),
            binding_write_revision: WireInteger::new(1),
            final_key: format!(
                "oci/my-nonmatching-prefix/{}",
                aos_hub_db::db::oci_blob_object_key(digest)
            ),
            staging_prefix: ".aos-direct-upload/deployment".into(),
            private_stage_policy: DirectPrivateStagePolicyRef {
                policy_id: "private-stage".into(),
                policy_digest: "22".repeat(32),
                namespace: "bucket".into(),
            },
            protected_profile_digest: "33".repeat(32),
            checksum_algorithm: DirectChecksumAlgorithm::Sha256,
            physical: DirectPhysicalContext::DeploymentR2 {
                deployment_id: "deploy-1".into(),
                bucket_namespace: "bucket".into(),
            },
            write_credential: credential("write"),
            read_credential: credential("read"),
            presign_credential: credential("presign"),
        };
        let mut admission = DirectUploadAdmission {
            session_id: "reap-session-1".into(),
            principal_id: upload.writer_id.clone(),
            actor_slot,
            intent: DirectUploadIntent {
                version: 1,
                client_operation_id: "44".repeat(32),
                target: DirectUploadTarget::OciBlob {
                    upload_id: upload.id.clone(),
                },
                expected_sha256: digest_hex,
                byte_size: WireInteger::new(16),
                part_size: WireInteger::new(MIN_DIRECT_PART_BYTES),
                dependency_phase: DirectDependencyPhase::Content,
                transfer_mode: DirectTransferMode::DirectRequired,
            },
            logical_fingerprint: String::new(),
            expires_at: WireInteger::new(100),
            placements: vec![placement.clone()],
        };
        admission.logical_fingerprint = admission.fingerprint("deploy-1").unwrap();
        let expected_staging_key = direct_staging_key(&admission.session_id, &placement).unwrap();

        db.admit_direct_upload(
            "deploy-1",
            &admission,
            &registry.scope_key,
            &DirectSqlOwner::Oci,
            52,
        )
        .await
        .unwrap();

        let expired = ExpiredDirectUploadSession {
            deployment_id: "deploy-1".into(),
            session_id: admission.session_id.clone(),
            logical_fingerprint: admission.logical_fingerprint.clone(),
            state: "abort_pending".into(),
            resource_version: 2,
            expires_at: 100,
            target_kind: "oci_blob".into(),
            cache_id: None,
            cache_ticket_id: None,
            oci_upload_id: Some(upload.id),
            existing_abort_operation_id: Some("66".repeat(32)),
            reaper_owner: None,
            reaper_lease_expires_at: None,
        };

        // Without surface_writers or storage_work, deployment_r2 cleanup MUST fail closed.
        let hook_without_writers = NativeDirectUploadReapHook::new(
            Arc::clone(&db),
            Arc::new(NoopSecrets),
            reqwest::Client::new(),
        );
        assert!(
            hook_without_writers
                .on_expired_direct_session(&expired, 500)
                .await
                .is_err()
        );

        // With surface_writers, even though row.prefix ("caches/my-nonmatching-prefix")
        // does not prefix `.aos-direct-upload/...`, the exact staging key is deleted.
        let deleted = Arc::new(Mutex::new(Vec::new()));
        let hook = NativeDirectUploadReapHook::new(
            Arc::clone(&db),
            Arc::new(NoopSecrets),
            reqwest::Client::new(),
        )
        .with_surface_writers(Arc::new(RecordingWriters {
            deleted: Arc::clone(&deleted),
        }));
        hook.on_expired_direct_session(&expired, 500).await.unwrap();
        assert_eq!(*deleted.lock().unwrap(), vec![expected_staging_key]);
    }
}
