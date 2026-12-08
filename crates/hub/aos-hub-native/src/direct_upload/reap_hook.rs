//! Production provider-cleanup hook for expired direct uploads.
//!
//! Runs after [`DirectUploadReaper`](aos_hub_service::direct_upload_reaper::DirectUploadReaper)
//! fences an overdue upload into a non-terminal abort state in SQL. Any
//! provider failure returns an error so the reaper fails closed and retries
//! cleanup before finalizing the row to `aborted`.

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

use super::native_provider::NativeS3Upload;
use super::native_state::NativeUploadState;
use super::native_targets::NativePlacementPin;

/// Cleans up expired direct-upload staging uploads and staging objects on the
/// underlying storage provider before SQL expiration finalizes them to
/// `aborted`.
pub struct NativeDirectUploadReapHook {
    db: Arc<Database>,
    credentials: DatabaseStorageCredentialResolver,
    http: reqwest::Client,
    surface_writers: Option<Arc<dyn SurfaceWriteProvider>>,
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
        }
    }

    /// Attaches a surface-write provider for deleting materialized staging
    /// objects on deployment-managed R2 bindings.
    #[must_use]
    pub fn with_surface_writers(mut self, writers: Arc<dyn SurfaceWriteProvider>) -> Self {
        self.surface_writers = Some(writers);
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
}

#[async_trait]
impl DirectUploadReapHook for NativeDirectUploadReapHook {
    async fn on_expired_direct_session(
        &self,
        session: &ExpiredDirectUploadSession,
        now: i64,
    ) -> Result<()> {
        let Some(record) = self
            .db
            .direct_upload_session(&session.deployment_id, &session.session_id)
            .await?
        else {
            return Ok(());
        };
        for placement in &record.admission.placements {
            let staging_key = direct_staging_key(&record.admission.session_id, placement)?;
            let binding_id = i64::try_from(placement.binding_id.get())?;
            let binding = self
                .db
                .binding(binding_id)
                .await?
                .context("expired direct session binding absent")?;

            if matches!(binding.kind.as_str(), "s3" | "r2") {
                let Some(reader) = self.direct_s3_provider(placement, "read").await? else {
                    continue;
                };
                if let Some(object) = reader.head(&staging_key, now).await? {
                    let Some(writer) = self.direct_s3_provider(placement, "write").await? else {
                        anyhow::bail!("expired direct session S3 writer unavailable");
                    };
                    writer.delete(&staging_key, &object.etag, now).await?;
                }
            } else if binding.kind == "deployment_r2" {
                let placement_id = i64::try_from(placement.placement_id.get())?;
                if let (Some(writers), Some(row)) = (
                    self.surface_writers.as_ref(),
                    self.db.surface_placement(placement_id).await?,
                ) {
                    let prefix = row.prefix.trim_matches('/');
                    let relative_key = if prefix.is_empty() {
                        Some(staging_key.as_str())
                    } else {
                        staging_key
                            .strip_prefix(prefix)
                            .and_then(|rest| rest.strip_prefix('/'))
                    };
                    if let Some(relative_key) = relative_key {
                        let delete_generation =
                            i64::try_from(placement.write_credential.generation.get())?;
                        let deleter = writers
                            .placement_deleter(&row, binding.resource_version, delete_generation)
                            .await?;
                        deleter.delete(relative_key).await?;
                    }
                }
            }
        }
        Ok(())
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
}
