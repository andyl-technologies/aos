//! [`HubUploadCache`] implementation for [`HttpBackend`].
//!
//! Dispatches direct-upload coordination, typed single-object admission, batch
//! upload admission, narinfo registration, and resumable multipart uploads
//! through the Hub control-plane helpers in [`super::hub`].

use std::collections::HashMap;
#[cfg(unix)]
use std::sync::Arc;

use anyhow::Result;
use async_trait::async_trait;

use crate::backend::{HubUploadCache, ObjectUploadAdmission, UploadedNarinfo};

use super::{HttpBackend, HttpMode, generic, hub};

#[async_trait]
impl HubUploadCache for HttpBackend {
    #[cfg(unix)]
    async fn direct_coordinator(
        &self,
        jobs: usize,
        bytes_per_second: u64,
    ) -> Result<Option<Arc<aos_hub_client::DirectUploadCoordinator>>> {
        self.discover_direct(jobs, bytes_per_second).await
    }

    #[cfg(unix)]
    async fn finish_direct_uploads(&self) -> Result<()> {
        if let Some(Some(coordinator)) = self.direct.get() {
            coordinator
                .finish(std::time::Duration::from_secs(3600))
                .await?;
            eprintln!("Direct upload client: {}", coordinator.diagnostic_summary());
        }
        Ok(())
    }

    async fn create_object_upload(&self, path: &str, size: u64) -> Result<Option<String>> {
        if !self.has_auth {
            return Ok(None);
        }
        let url = hub::create_object_upload(&self.transport, path, size).await?;
        self.promote_to_hub();
        Ok(url)
    }

    async fn upload_to_admitted_url(&self, url: &str, data: &[u8]) -> Result<()> {
        hub::upload_to_admitted_url(&self.transport, url, data).await
    }

    async fn create_object_uploads(
        &self,
        uploads: &[(String, u64)],
    ) -> Result<HashMap<String, ObjectUploadAdmission>> {
        if uploads.is_empty() || !self.has_auth {
            return Ok(HashMap::new());
        }
        let admitted = hub::create_object_uploads(&self.transport, uploads).await?;
        self.promote_to_hub();
        Ok(admitted)
    }

    async fn register_narinfos(&self, narinfos: &[UploadedNarinfo]) -> Result<()> {
        if narinfos.is_empty() {
            return Ok(());
        }
        match self.current_mode() {
            HttpMode::AosServer => Ok(()),
            HttpMode::Hub { .. } => hub::register_narinfos(&self.transport, narinfos).await,
            HttpMode::Generic => {
                for narinfo in narinfos {
                    generic::put_narinfo(&self.transport, &narinfo.store_hash, &narinfo.narinfo)
                        .await?;
                }
                Ok(())
            }
        }
    }

    fn supports_multipart(&self) -> bool {
        matches!(self.current_mode(), HttpMode::Hub { multipart_v1: true })
    }

    fn multipart_resume_namespace(&self) -> Option<String> {
        matches!(self.current_mode(), HttpMode::Hub { .. }).then(|| self.transport.base_url.clone())
    }

    async fn initiate_multipart(
        &self,
        nar_path: &str,
        size: u64,
        sha256: Option<&str>,
    ) -> Result<(String, u64)> {
        hub::initiate_multipart(&self.transport, nar_path, size, sha256).await
    }

    async fn upload_part(
        &self,
        nar_path: &str,
        upload_id: &str,
        part_number: u32,
        data: &[u8],
    ) -> Result<(u32, String)> {
        hub::upload_part(
            &self.transport,
            &self.multipart_part_permits,
            nar_path,
            upload_id,
            part_number,
            data,
        )
        .await
    }

    async fn complete_multipart(
        &self,
        nar_path: &str,
        upload_id: &str,
        parts: &[(u32, String)],
    ) -> Result<()> {
        hub::complete_multipart(&self.transport, nar_path, upload_id, parts).await
    }

    async fn abort_multipart(&self, nar_path: &str, upload_id: &str) -> Result<()> {
        hub::abort_multipart(&self.transport, nar_path, upload_id).await
    }
}
