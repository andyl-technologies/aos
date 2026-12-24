//! Shared descriptor-pinned Hub publication admission, transfer, and commit.
//!
//! This module organizes Hub publication across focused submodules:
//! - [`inventory`] for descriptor-pinned local inventory discovery and snapshotting;
//! - [`direct_upload`] for Direct provider staging when advertised by the Hub;
//! - [`manifest_chunking`] for parent binding and bounded manifest registration;
//! - [`multipart`] for sequential per-object multipart uploads through `aos-transfer`;
//! - [`upload`] for admission, stage coordination, bounded class concurrency, and commit.

use anyhow::Result;
use aos_cli_ui::output::Printer;
use aos_hub_client::{HubClient, hub_types};

mod direct_upload;
pub mod inventory;
mod manifest_chunking;
mod multipart;
mod upload;

#[cfg(test)]
use manifest_chunking::publication_manifest_digest;
pub use manifest_chunking::{
    begin_registry_publication_chunked, begin_registry_publication_delta_or_chunked,
};

/// Resolves direct-upload options for Hub publication while retaining renewable
/// Hub authentication when the caller did not supply a custom provider.
#[must_use]
pub fn direct_upload_options(
    access: &PublicationAccess,
    options: aos_hub_client::DirectUploadOptions,
) -> aos_hub_client::DirectUploadOptions {
    direct_upload::with_default_authentication(access, options)
}

/// Identifies a Hub and optional explicit credentials for shared publication adapters.
#[derive(Clone, Debug, Default)]
pub struct PublicationAccess {
    /// Explicit Hub origin; absent selects the active renewable profile.
    pub hub: Option<String>,
    /// Explicit bearer credential; absent resolves the current profile per request.
    pub token: Option<String>,
}

/// Bounds each part to the publication service's 8 MiB wire contract.
const MAX_PUBLICATION_PART_BYTES: u64 = 8 * 1024 * 1024;

/// Uploads and commits one exact registry surface without advancing a channel.
///
/// Release orchestration reuses this bounded publication primitive after it
/// has independently verified the destination deployment and closed bundle.
///
/// # Errors
///
/// Returns an error if request validation, credential resolution, or a hub API call fails.
pub async fn upload_registry_publication(
    access: &PublicationAccess,
    registry: &str,
    manifest: Option<&std::path::Path>,
    root: &std::path::Path,
    printer: &Printer,
) -> Result<hub_types::RegistryPublication> {
    upload::upload_registry_publication_with_commit(upload::PublicationUploadRequest {
        access,
        registry,
        manifest,
        root,
        printer,
        commit: true,
        immutable_only: false,
        stage: None,
        options: direct_upload::options(access),
    })
    .await
}

/// Uploads one exact registry surface while leaving its mutable commit to a
/// release-scoped compare-and-swap RPC.
///
/// # Errors
///
/// Returns an error if request validation, credential resolution, or a hub API call fails.
pub async fn prepare_registry_publication(
    access: &PublicationAccess,
    registry: &str,
    manifest: Option<&std::path::Path>,
    root: &std::path::Path,
    printer: &Printer,
) -> Result<hub_types::RegistryPublication> {
    upload::upload_registry_publication_with_commit(upload::PublicationUploadRequest {
        access,
        registry,
        manifest,
        root,
        printer,
        commit: false,
        immutable_only: false,
        stage: None,
        options: direct_upload::options(access),
    })
    .await
}

/// Registers, admits, and resumes an exact common candidate without exposing pointers.
///
/// The admitted publication id is attached before its first byte transfer, so
/// interrupted uploads remain visible in the shared administrative catalog.
///
/// # Errors
///
/// Returns an error for a stale revision, inconsistent inventory, admission,
/// transfer failure, or unavailable verified candidate state.
pub async fn stage_registry_candidate(
    access: &PublicationAccess,
    revision: &aos_registry_format::staging::StageRevision,
    expected_revision: u64,
    root: &std::path::Path,
    printer: &Printer,
) -> Result<hub_types::RegistryPublication> {
    revision.validate()?;
    upload::upload_registry_publication_with_commit(upload::PublicationUploadRequest {
        access,
        registry: &revision.registry,
        manifest: None,
        root,
        printer,
        commit: false,
        immutable_only: true,
        stage: Some((revision, expected_revision)),
        options: direct_upload::options(access),
    })
    .await
}

/// Uploads and commits one exact publication using explicit Direct client options.
///
/// # Errors
/// Returns an error for invalid inventory, changed admission, refused transport,
/// transfer failure, or a failed final publication barrier.
pub async fn upload_registry_publication_with_options(
    access: &PublicationAccess,
    registry: &str,
    manifest: Option<&std::path::Path>,
    root: &std::path::Path,
    printer: &Printer,
    options: aos_hub_client::DirectUploadOptions,
) -> Result<hub_types::RegistryPublication> {
    upload::upload_registry_publication_with_commit(upload::PublicationUploadRequest {
        access,
        registry,
        manifest,
        root,
        printer,
        commit: true,
        immutable_only: false,
        stage: None,
        options: direct_upload::with_default_authentication(access, options),
    })
    .await
}

/// Prepares exact publication bytes while withholding the mutable publication commit.
///
/// # Errors
/// Returns an error for invalid inventory, changed admission, refused transport,
/// transfer failure, or inconsistent verified readback.
pub async fn prepare_registry_publication_with_options(
    access: &PublicationAccess,
    registry: &str,
    manifest: Option<&std::path::Path>,
    root: &std::path::Path,
    printer: &Printer,
    options: aos_hub_client::DirectUploadOptions,
) -> Result<hub_types::RegistryPublication> {
    upload::upload_registry_publication_with_commit(upload::PublicationUploadRequest {
        access,
        registry,
        manifest,
        root,
        printer,
        commit: false,
        immutable_only: false,
        stage: None,
        options: direct_upload::with_default_authentication(access, options),
    })
    .await
}

async fn publication_client(access: &PublicationAccess) -> Result<HubClient> {
    aos_registry_client::hub_auth::hub_client(access.hub.as_deref(), access.token.as_deref()).await
}

/// Orders immutable publication objects before mutable entry-point objects.
pub fn publication_objects_in_upload_order(
    publication: &hub_types::RegistryPublication,
) -> Vec<&hub_types::RegistryPublicationObject> {
    let mut objects = publication.objects.iter().collect::<Vec<_>>();
    objects.sort_by_key(|object| object.kind == "mutable_pointer");
    objects
}

#[cfg(test)]
mod transport_tests;

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_pub_object(path: &str, kind: &str) -> hub_types::RegistryPublicationObject {
        hub_types::RegistryPublicationObject {
            object_id: 1,
            path: path.to_string(),
            sha256: "0".repeat(64),
            byte_size: 16,
            kind: kind.to_string(),
            media_type: "application/octet-stream".to_string(),
            upload_url: String::new(),
            verified: false,
            ..Default::default()
        }
    }

    #[test]
    fn publication_objects_in_upload_order_places_immutable_before_mutable_pointers() {
        let publication = hub_types::RegistryPublication {
            publication_id: "pub-1".to_string(),
            registry: "acme/main".to_string(),
            generation: "gen-1".to_string(),
            refs_digest: "r".repeat(64),
            default_commit: "c".repeat(64),
            parent_publication_id: String::new(),
            state: "draft".to_string(),
            objects: vec![
                sample_pub_object("info/refs", "mutable_pointer"),
                sample_pub_object("objects/pack/a.pack", "immutable"),
                sample_pub_object("HEAD", "mutable_pointer"),
                sample_pub_object("nar/x.nar.zst", "immutable"),
            ],
            ..Default::default()
        };

        let ordered: Vec<&str> = publication_objects_in_upload_order(&publication)
            .into_iter()
            .map(|o| o.path.as_str())
            .collect();
        assert_eq!(
            ordered,
            vec!["objects/pack/a.pack", "nar/x.nar.zst", "info/refs", "HEAD"]
        );
    }
}
