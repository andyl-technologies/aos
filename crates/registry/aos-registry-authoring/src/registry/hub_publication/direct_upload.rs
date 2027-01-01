//! Connects publication inventory to private direct staging and final barriers.
//!
//! Every independent object, including mutable narinfo leaves, stages before
//! final completion. Native derives the authenticated dependency graph; the
//! client never treats path shape or a parallel HTTP write as leaf authority.
//! After the Content barrier, small mutable pointers publish inline when
//! discovery offers it; larger pointers and inline refusals stage as before.

use std::os::fd::OwnedFd;
use std::time::Duration;

use anyhow::{Context as _, Result};
use aos_hub_client::hub_types::direct_upload::{
    DirectDependencyPhase, DirectUploadTarget, WireInteger,
};
use aos_hub_client::{
    DirectStageFile, DirectUploadCoordinator, DirectUploadOptions, DirectVerifiedObject, HubClient,
    hub_types,
};
use aos_transfer::direct_upload::{
    AdmittedSource, DirectTransferMetrics, DirectTransferSummary, SourceWaveBudget,
};

use super::PublicationAccess;
use super::inventory::open_publication_object;

mod inline;

pub(super) async fn upload_if_required(
    options: &DirectUploadOptions,
    hub: &HubClient,
    prepared: &aos_hub_client::PreparedDirectPublication,
    root: &OwnedFd,
    declared: &[hub_types::RegistryPublicationObjectInput],
    objects: &[&hub_types::RegistryPublicationObject],
    immutable_only: bool,
) -> Result<bool> {
    if prepared.publication.state == "ready" && objects.iter().all(|object| object.verified) {
        let declared: std::collections::BTreeMap<_, _> = declared
            .iter()
            .map(|input| (input.path.as_str(), input))
            .collect();
        anyhow::ensure!(
            declared.len() == objects.len(),
            "publication direct inventory count differs"
        );
        let mut seen_paths = std::collections::BTreeSet::new();
        for object in objects {
            let input = declared
                .get(object.path.as_str())
                .copied()
                .context("publication direct response introduced a path")?;
            anyhow::ensure!(
                seen_paths.insert(object.path.as_str())
                    && input.sha256 == object.sha256
                    && input.byte_size == object.byte_size
                    && input.kind == object.kind
                    && input.media_type == object.media_type,
                "publication direct response changed the exact declared object set"
            );
        }
        return Ok(true);
    }
    let coordinator = prepared.open_coordinator(hub, options).await?;
    upload_with_coordinator(
        coordinator,
        prepared,
        root,
        declared,
        objects,
        immutable_only,
    )
    .await
}

// The caller admits authenticated capabilities and local journal custody before
// this adapter receives ownership. Completion phase filtering never changes that
// admission or the full sealed publication inventory.
async fn upload_with_coordinator(
    coordinator: DirectUploadCoordinator,
    prepared: &aos_hub_client::PreparedDirectPublication,
    root: &OwnedFd,
    declared: &[hub_types::RegistryPublicationObjectInput],
    objects: &[&hub_types::RegistryPublicationObject],
    immutable_only: bool,
) -> Result<bool> {
    let publication_id = &prepared.publication.publication_id;

    let declared: std::collections::BTreeMap<_, _> = declared
        .iter()
        .map(|input| (input.path.as_str(), input))
        .collect();
    anyhow::ensure!(
        declared.len() == objects.len(),
        "publication direct inventory count differs"
    );
    let mut seen_paths = std::collections::BTreeSet::new();
    let mut seen_ids = std::collections::BTreeSet::new();
    for object in objects {
        let input = declared
            .get(object.path.as_str())
            .copied()
            .context("publication direct response introduced a path")?;
        anyhow::ensure!(
            seen_paths.insert(object.path.as_str())
                && seen_ids.insert(object.object_id)
                && object.object_id > 0
                && input.sha256 == object.sha256
                && input.byte_size == object.byte_size
                && input.kind == object.kind
                && input.media_type == object.media_type,
            "publication direct response changed the exact declared object set"
        );
    }

    // Tell the coordinator which exact `(target, sha256, byte_size)` objects
    // are already verified on the server so completion barriers do not replay
    // stale or expired local checkpoint rows from earlier interrupted runs.
    let mut verified_objects = Vec::new();
    for object in objects.iter().copied().filter(|object| object.verified) {
        let byte_size = u64::try_from(object.byte_size)
            .context("publication direct verified object size is invalid")?;
        verified_objects.push(DirectVerifiedObject {
            target: publication_target(publication_id, object)?,
            sha256: object.sha256.clone(),
            byte_size,
        });
    }
    if !verified_objects.is_empty() {
        coordinator.record_verified_objects(verified_objects)?;
    }

    let has_pending_pointers = !immutable_only
        && objects
            .iter()
            .any(|object| !object.verified && object.kind == "mutable_pointer");
    let mut staged = false;
    for mutable_pointers in [false, true] {
        if mutable_pointers && !has_pending_pointers {
            continue;
        }

        let mut selected: Vec<_> = objects
            .iter()
            .copied()
            .filter(|object| {
                !object.verified && (object.kind == "mutable_pointer") == mutable_pointers
            })
            .collect();
        if mutable_pointers {
            // Small pointers publish inline when discovery offers it; only
            // larger ones and those the inline path refuses still stage.
            selected =
                inline::publish_pointers(&coordinator, root, publication_id, &declared, selected)
                    .await?;
        }
        let mut single_part = Vec::new();
        let mut multipart = Vec::new();
        for object in selected {
            let byte_size = u64::try_from(object.byte_size)
                .context("publication direct object size is invalid")?;
            if byte_size <= coordinator.part_size_for(byte_size) {
                single_part.push(object);
            } else {
                multipart.push(object);
            }
        }
        let mut staged_class = false;

        // Multipart objects keep descriptor-budgeted waves and their serial
        // bulk lane. Single-part objects, usually nearly all of them, stream
        // through lazily admitted batches instead, so no batch waits for the
        // slowest member of a fixed wave and source hashing overlaps uploads.
        let mut pending = multipart.into_iter().peekable();
        while pending.peek().is_some() {
            let mut files = Vec::new();
            let mut budget = SourceWaveBudget::default();
            while let Some(object) = pending.peek().copied() {
                let byte_size = u64::try_from(object.byte_size)
                    .context("publication direct object size is invalid")?;
                let part_size = coordinator.part_size_for(byte_size);
                // Large descriptors do not retain whole-file body buffers. Reserve
                // the actual fixed-width part catalogue and descriptor count.
                if !budget.reserve(byte_size, part_size)? {
                    break;
                }
                files
                    .push(admit_file(root, publication_id, &declared, object, &coordinator).await?);
                pending.next();
            }
            coordinator.stage(files).await?;
            staged_class = true;
        }

        if !single_part.is_empty() {
            let prepare =
                |object| admit_file(root, publication_id, &declared, object, &coordinator);
            if mutable_pointers {
                coordinator
                    .stage_metadata_batches(single_part, prepare)
                    .await?;
            } else {
                coordinator
                    .stage_single_part_batches(single_part, prepare)
                    .await?;
            }
            staged_class = true;
        }
        staged |= staged_class;

        if staged_class && !mutable_pointers && (immutable_only || has_pending_pointers) {
            // Native admits pointers only after every immutable dependency is
            // committed. Stage verification alone cannot open that phase.
            coordinator
                .finish_staged_content(Duration::from_secs(3600))
                .await?;
        }
    }

    if staged && !immutable_only {
        coordinator.finish(Duration::from_secs(3600)).await?;
    }
    Ok(true)
}

/// Admits one exact declared source without changing its publication identity.
async fn admit_file(
    root: &OwnedFd,
    publication_id: &str,
    declared: &std::collections::BTreeMap<&str, &hub_types::RegistryPublicationObjectInput>,
    object: &hub_types::RegistryPublicationObject,
    coordinator: &DirectUploadCoordinator,
) -> Result<DirectStageFile> {
    let input = declared
        .get(object.path.as_str())
        .copied()
        .context("publication response introduced an undeclared direct object")?;
    anyhow::ensure!(
        input.sha256 == object.sha256
            && input.byte_size == object.byte_size
            && input.kind == object.kind
            && input.media_type == object.media_type,
        "publication response changed a declared direct object"
    );
    let byte_size =
        u64::try_from(object.byte_size).context("publication direct object size is invalid")?;
    let part_size = coordinator.part_size_for(byte_size);
    let path = input.path.clone();
    let source_root = root.try_clone()?;
    let file = tokio::task::spawn_blocking(move || open_publication_object(&source_root, &path))
        .await
        .context("publication source worker failed")??;
    let source = AdmittedSource::admit(file, byte_size, &object.sha256, part_size).await?;

    Ok(DirectStageFile {
        target: publication_target(publication_id, object)?,
        source,
        phase: if object.kind == "immutable" {
            DirectDependencyPhase::Content
        } else {
            DirectDependencyPhase::Visibility
        },
    })
}

/// Names one publication object by its server-assigned surface identity.
fn publication_target(
    publication_id: &str,
    object: &hub_types::RegistryPublicationObject,
) -> Result<DirectUploadTarget> {
    Ok(DirectUploadTarget::PublicationObject {
        publication_id: publication_id.to_owned(),
        surface_object_id: WireInteger::new(
            u64::try_from(object.object_id).context("publication direct object ID is invalid")?,
        ),
        path: object.path.clone(),
    })
}

/// Reports the invocation's shared counters after its terminal result or failure.
pub(super) fn report_on_completion(
    options: &DirectUploadOptions,
) -> InvocationReport<impl FnOnce(DirectTransferSummary)> {
    InvocationReport::new(options, |summary| {
        eprintln!("Direct upload client: {summary}");
    })
}

/// Retains original metrics across early errors and final publication controls.
pub(super) struct InvocationReport<F: FnOnce(DirectTransferSummary)> {
    metrics: std::sync::Arc<DirectTransferMetrics>,
    report: Option<F>,
}

impl<F: FnOnce(DirectTransferSummary)> InvocationReport<F> {
    fn new(options: &DirectUploadOptions, report: F) -> Self {
        Self {
            metrics: std::sync::Arc::clone(&options.metrics),
            report: Some(report),
        }
    }

    /// Suppresses direct diagnostics after positive Legacy policy discovery.
    pub(super) fn suppress(&mut self) {
        self.report = None;
    }
}

impl<F: FnOnce(DirectTransferSummary)> Drop for InvocationReport<F> {
    fn drop(&mut self) {
        if let Some(report) = self.report.take() {
            report(self.metrics.snapshot());
        }
    }
}

struct PublicationAuthentication(PublicationAccess);

impl std::fmt::Debug for PublicationAuthentication {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("PublicationAuthentication([redacted])")
    }
}

#[async_trait::async_trait]
impl aos_hub_client::DirectHubAuthentication for PublicationAuthentication {
    async fn authenticate(
        &self,
        canonical_hub: &str,
    ) -> Result<HubClient, aos_transfer::direct_upload::DirectClientError> {
        aos_registry_client::hub_auth::hub_client(Some(canonical_hub), self.0.token.as_deref())
            .await
            .map_err(|_| aos_transfer::direct_upload::DirectClientError::Denied)
    }
}

pub(super) fn options(access: &PublicationAccess) -> DirectUploadOptions {
    with_default_authentication(access, DirectUploadOptions::default())
}

/// Ensures explicit caller [`DirectUploadOptions`] retain renewable Hub
/// authentication when no custom credential provider was supplied.
pub(super) fn with_default_authentication(
    access: &PublicationAccess,
    mut options: DirectUploadOptions,
) -> DirectUploadOptions {
    if options.authentication.is_none() {
        options.authentication = Some(std::sync::Arc::new(PublicationAuthentication(
            access.clone(),
        )));
    }
    options
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use aos_transfer::direct_upload::DirectControlKind;

    use super::*;

    #[tokio::test]
    async fn invocation_summary_observes_terminal_commit_after_staging() {
        let options = DirectUploadOptions::default();
        let observed = Arc::new(Mutex::new(Vec::new()));
        let summaries = Arc::clone(&observed);

        let result: Result<()> = async {
            let _report = InvocationReport::new(&options, move |summary| {
                summaries.lock().unwrap().push(summary);
            });
            options
                .metrics
                .record_control_attempt(DirectControlKind::Complete);
            assert!(observed.lock().unwrap().is_empty());
            assert_eq!(
                options
                    .metrics
                    .snapshot()
                    .control_attempts(DirectControlKind::PublicationCommit),
                0
            );

            tokio::task::yield_now().await;
            options
                .metrics
                .record_control_attempt(DirectControlKind::PublicationCommit);
            assert!(observed.lock().unwrap().is_empty());
            Ok(())
        }
        .await;

        result.unwrap();
        let summaries = observed.lock().unwrap();
        assert_eq!(summaries.len(), 1);
        assert_eq!(
            summaries[0].control_attempts(DirectControlKind::Complete),
            1
        );
        assert_eq!(
            summaries[0].control_attempts(DirectControlKind::PublicationCommit),
            1
        );
        assert_eq!(
            options
                .metrics
                .snapshot()
                .control_attempts(DirectControlKind::PublicationCommit),
            1
        );
    }

    #[tokio::test]
    async fn invocation_summary_preserves_original_attempts_on_early_and_terminal_failures() {
        for failed_control in [
            DirectControlKind::ManifestBegin,
            DirectControlKind::PublicationCommit,
        ] {
            let options = DirectUploadOptions::default();
            let observed = Arc::new(Mutex::new(Vec::new()));
            let summaries = Arc::clone(&observed);

            let result: Result<()> = async {
                let _report = InvocationReport::new(&options, move |summary| {
                    summaries.lock().unwrap().push(summary);
                });
                options
                    .metrics
                    .record_control_attempt(DirectControlKind::Identity);
                tokio::task::yield_now().await;
                options.metrics.record_control_attempt(failed_control);
                anyhow::bail!("publication control was refused")
            }
            .await;

            assert!(result.is_err());
            let summaries = observed.lock().unwrap();
            assert_eq!(summaries.len(), 1);
            assert_eq!(
                summaries[0].control_attempts(DirectControlKind::Identity),
                1
            );
            assert_eq!(summaries[0].control_attempts(failed_control), 1);
            assert_eq!(summaries[0].provider_successes, 0);
            assert_eq!(summaries[0].acknowledged_payload_bytes, 0);
            assert_eq!(
                options.metrics.snapshot().control_attempts(failed_control),
                1
            );
        }
    }

    #[test]
    fn positive_legacy_policy_suppresses_direct_invocation_summary() {
        let options = DirectUploadOptions::default();
        let mut report = InvocationReport::new(&options, |_| {
            panic!("Legacy policy emitted direct upload diagnostics");
        });

        report.suppress();
        drop(report);
    }

    #[test]
    fn with_default_authentication_populates_missing_provider() {
        let access = PublicationAccess {
            hub: Some("https://hub.example".into()),
            token: Some("token".into()),
        };
        let populated = with_default_authentication(&access, DirectUploadOptions::default());
        assert!(populated.authentication.is_some());
    }

    #[tokio::test]
    async fn with_default_authentication_preserves_direct_upload_options_and_renewable_provider() {
        #[derive(Debug)]
        struct CustomAuthentication;

        #[async_trait::async_trait]
        impl aos_hub_client::DirectHubAuthentication for CustomAuthentication {
            async fn authenticate(
                &self,
                canonical_hub: &str,
            ) -> Result<HubClient, aos_transfer::direct_upload::DirectClientError> {
                HubClient::connect_with_token(canonical_hub, "custom-token")
                    .map_err(|_| aos_transfer::direct_upload::DirectClientError::Denied)
            }
        }

        let (server, captured) = aos_http::test_server::TestHttpServer::serve_sequence([
            aos_http::test_server::TestResponse::json(
                200,
                &hub_types::WhoAmIResponse {
                    deployment_id: "hub-v1".into(),
                    principal_id: "aa".repeat(32),
                    ..Default::default()
                },
            )
            .unwrap(),
        ])
        .await
        .unwrap();
        let access = PublicationAccess {
            hub: Some(server.base_url()),
            token: Some("renewable-fixture-token".into()),
        };
        let explicit = DirectUploadOptions {
            journal: Some(std::path::PathBuf::from("/tmp/direct-upload.sqlite")),
            provider_policy: Some(std::path::PathBuf::from("/tmp/provider-policy.toml")),
            authentication: None,
            ..DirectUploadOptions::default()
        };

        let resolved = with_default_authentication(&access, explicit);
        assert_eq!(
            resolved.journal.as_deref(),
            Some(std::path::Path::new("/tmp/direct-upload.sqlite"))
        );
        assert_eq!(
            resolved.provider_policy.as_deref(),
            Some(std::path::Path::new("/tmp/provider-policy.toml"))
        );
        let auth = resolved
            .authentication
            .as_ref()
            .expect("explicit direct-upload options must retain renewable authentication");
        assert_eq!(format!("{auth:?}"), "PublicationAuthentication([redacted])");

        let client = auth
            .authenticate(&server.base_url())
            .await
            .expect("renewable authentication resolves pinned Hub client");
        let whoami = client
            .call_topology(
                aos_hub_client::hub_rpc::WhoAmI,
                &hub_types::WhoAmIRequest {},
            )
            .await
            .expect("authenticated client calls pinned Hub origin");
        assert_eq!(whoami.deployment_id, "hub-v1");
        let requests = captured.await.unwrap();
        assert_eq!(requests.len(), 1);
        assert_eq!(
            requests[0].header("authorization"),
            Some("Bearer renewable-fixture-token")
        );

        let with_custom = DirectUploadOptions {
            authentication: Some(Arc::new(CustomAuthentication)),
            ..DirectUploadOptions::default()
        };
        let preserved = with_default_authentication(&access, with_custom);
        let preserved_auth = preserved
            .authentication
            .as_ref()
            .expect("custom authentication provider must be preserved");
        assert_eq!(format!("{preserved_auth:?}"), "CustomAuthentication");
    }
}

#[cfg(test)]
mod content_tests;
