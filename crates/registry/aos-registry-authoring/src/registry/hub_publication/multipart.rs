//! Multipart upload adapter and transfer progress observer for Hub publications.

use anyhow::{Context as _, Result};
use aos_hub_client::{hub_rpc as HubTopologyMethod, hub_types};
use aos_transfer::{
    MultipartAdmission, MultipartBackend, MultipartFailurePolicy, MultipartSessionState,
    MultipartSource, MultipartUploadRequest, TransferEngine, TransferEvent, TransferObserver,
};

use super::{MAX_PUBLICATION_PART_BYTES, PublicationAccess, publication_client};

struct PublicationMultipartSession {
    upload_id: String,
    part_upload_url: String,
}

struct PublicationMultipartAdapter<'a> {
    access: &'a PublicationAccess,
    publication_id: &'a str,
    object: &'a hub_types::RegistryPublicationObject,
}

#[async_trait::async_trait]
impl MultipartBackend for PublicationMultipartAdapter<'_> {
    type Session = PublicationMultipartSession;
    type Part = ();

    async fn begin(&self, size: u64) -> Result<MultipartAdmission<Self::Session>> {
        anyhow::ensure!(
            u64::try_from(self.object.byte_size)? == size,
            "publication snapshot size changed before multipart admission"
        );
        let admission: hub_types::BeginRegistryPublicationMultipartUploadResponse =
            publication_client(self.access)
                .await?
                .call_topology(
                    HubTopologyMethod::BeginRegistryPublicationMultipartUpload,
                    &hub_types::BeginRegistryPublicationMultipartUploadRequest {
                        publication_id: self.publication_id.into(),
                        object_id: self.object.object_id,
                    },
                )
                .await?;
        let state = match admission.state.as_str() {
            "active" => MultipartSessionState::Active,
            "completing" => MultipartSessionState::Completing,
            _ => anyhow::bail!("Hub returned an invalid publication multipart state"),
        };
        Ok(MultipartAdmission {
            session: PublicationMultipartSession {
                upload_id: admission.upload_id,
                part_upload_url: admission.part_upload_url,
            },
            part_size: admission.part_size,
            next_part_number: admission.next_part_number,
            state,
        })
    }

    async fn upload_part(
        &self,
        session: &Self::Session,
        part_number: u32,
        _offset: u64,
        bytes: aos_transfer::Bytes,
    ) -> Result<Self::Part> {
        let part = publication_client(self.access)
            .await?
            .upload_publication_part(
                &session.part_upload_url,
                &session.upload_id,
                part_number,
                bytes.to_vec(),
            )
            .await?;
        anyhow::ensure!(
            part.part_number == part_number,
            "Hub returned a mismatched publication multipart part number"
        );
        Ok(())
    }

    async fn complete(&self, session: &Self::Session, _parts: &[Self::Part]) -> Result<()> {
        let _: hub_types::RegistryPublicationMultipartUploadResponse =
            publication_client(self.access)
                .await?
                .complete_registry_publication_multipart_upload(
                    &hub_types::CompleteRegistryPublicationMultipartUploadRequest {
                        upload_id: session.upload_id.clone(),
                        parts: Vec::new(),
                    },
                )
                .await
                .context("completing publication multipart upload")?;
        Ok(())
    }

    async fn abort(&self, session: &Self::Session) -> Result<()> {
        let _: hub_types::RegistryPublicationMultipartUploadResponse =
            publication_client(self.access)
                .await?
                .call_topology(
                    HubTopologyMethod::AbortRegistryPublicationMultipartUpload,
                    &hub_types::AbortRegistryPublicationMultipartUploadRequest {
                        upload_id: session.upload_id.clone(),
                    },
                )
                .await?;
        Ok(())
    }
}

struct PublicationMultipartObserver<'a> {
    progress: &'a aos_cli_ui::output::TransferProgress,
    position: std::sync::atomic::AtomicU64,
}

impl PublicationMultipartObserver<'_> {
    fn advance_to(&self, position: u64) {
        let previous = self
            .position
            .swap(position, std::sync::atomic::Ordering::Relaxed);
        self.progress.inc(position.saturating_sub(previous));
    }
}

impl TransferObserver for PublicationMultipartObserver<'_> {
    fn observe(&self, event: TransferEvent<'_>) {
        match event {
            TransferEvent::Started { resumed_bytes, .. } => self.advance_to(resumed_bytes),
            TransferEvent::Progress {
                transferred_bytes, ..
            }
            | TransferEvent::Completed {
                transferred_bytes, ..
            } => self.advance_to(transferred_bytes),
            TransferEvent::Retrying { delay, error, .. } => self.progress.warning(&format!(
                "publication transfer interrupted ({error:#}); retrying in {}s",
                delay.as_secs()
            )),
            TransferEvent::Verifying { .. } | TransferEvent::Failed { .. } => {}
        }
    }
}

pub(super) async fn upload_publication_multipart(
    manager: &TransferEngine,
    access: &PublicationAccess,
    publication_id: &str,
    object: &hub_types::RegistryPublicationObject,
    file: std::fs::File,
    progress: &aos_cli_ui::output::TransferProgress,
) -> Result<()> {
    const MAX_CLIENT_PARTS: u32 = 10_000;

    let adapter = PublicationMultipartAdapter {
        access,
        publication_id,
        object,
    };
    let request = MultipartUploadRequest::new(
        format!("hub-publication:{}", object.path),
        MultipartSource::file(file),
    )
    .with_concurrency(1)
    .with_maximum_in_flight_bytes(MAX_PUBLICATION_PART_BYTES)
    .with_part_limits(1, MAX_PUBLICATION_PART_BYTES, MAX_CLIENT_PARTS)
    .with_failure_policy(MultipartFailurePolicy::Preserve);
    let observer = PublicationMultipartObserver {
        progress,
        position: std::sync::atomic::AtomicU64::new(0),
    };
    manager
        .upload_multipart_observed(request, &adapter, &observer)
        .await?;
    Ok(())
}
