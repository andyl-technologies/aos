//! Hub publication admission, stage coordination, bounded class uploads, and commit.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use anyhow::{Context as _, Result};
use aos_cli_ui::output::Printer;
use aos_hub_client::{HubClient, hub_rpc as HubTopologyMethod, hub_types};
use aos_transfer::retry::{RetryConfig, compute_retry_delay};
use aos_transfer::{TransferEngine, TransferEngineConfig};
use futures_util::stream::{self, StreamExt as _, TryStreamExt as _};

use super::direct_upload;
use super::inventory::{
    pinned_publication_from_root, publication_from_root, publication_manifest_request,
    snapshot_publication_object,
};
use super::manifest_chunking::{begin_registry_publication_chunked, bind_publication_parent};
use super::multipart::upload_publication_multipart;
use super::{
    MAX_PUBLICATION_PART_BYTES, PublicationAccess, publication_client,
    publication_objects_in_upload_order,
};

pub(super) struct PublicationUploadRequest<'a> {
    pub access: &'a PublicationAccess,
    pub registry: &'a str,
    pub manifest: Option<&'a Path>,
    pub root: &'a Path,
    pub printer: &'a Printer,
    pub commit: bool,
    pub immutable_only: bool,
    pub stage: Option<(&'a aos_registry_format::staging::StageRevision, u64)>,
    pub options: aos_hub_client::DirectUploadOptions,
}

pub(super) async fn upload_registry_publication_with_commit(
    request: PublicationUploadRequest<'_>,
) -> Result<hub_types::RegistryPublication> {
    let PublicationUploadRequest {
        access,
        registry,
        manifest,
        root,
        printer,
        commit,
        immutable_only,
        stage,
        options,
    } = request;

    // Keep invocation counters through inventory, admission and final controls.
    let mut metrics_report = direct_upload::report_on_completion(&options);
    let mut pinned = match manifest {
        Some(manifest) => {
            let manifest_request = publication_manifest_request(manifest, registry)?;
            pinned_publication_from_root(root, manifest_request)?
        }
        None => publication_from_root(root, registry)?,
    };

    let stage_client = match stage {
        Some((revision, expected_revision)) => Some(
            register_stage_candidate(access, revision, expected_revision, &pinned.request).await?,
        ),
        None => None,
    };

    let client = publication_client(access).await?;
    let discovery = aos_hub_client::discover_publication_transport(&client, &options).await?;
    let direct_required = discovery.transfer_mode()
        == hub_types::direct_upload::DirectAdvertisedTransferMode::DirectRequired;
    if !direct_required {
        metrics_report.suppress();
    }
    let prepared = if direct_required {
        Some(
            aos_hub_client::prepare_direct_publication(
                &client,
                &pinned.request,
                &options,
                &discovery,
            )
            .await?,
        )
    } else {
        None
    };
    let publication = match &prepared {
        Some(prepared) => prepared.publication.clone(),
        None => {
            bind_publication_parent(&client, &mut pinned.request).await?;
            begin_registry_publication_chunked(&client, &pinned.request).await?
        }
    };
    let publication_id = publication.publication_id.clone();

    if let (Some(stage_client), Some((revision, _))) = (&stage_client, stage) {
        attach_stage_publication_and_upload_oci(
            access,
            stage_client,
            revision,
            &publication_id,
            root,
        )
        .await?;
    }

    let result: Result<hub_types::RegistryPublication> = async {
        let declared = validate_publication_response(&publication, &pinned.request.objects)?;
        let objects = publication_objects_in_upload_order(&publication);
        let pointer_start = objects.partition_point(|object| object.kind != "mutable_pointer");
        let (immutable_objects, pointer_objects) = objects.split_at(pointer_start);

        let staged_direct = match &prepared {
            Some(prepared) => {
                direct_upload::upload_if_required(
                    &options,
                    &client,
                    prepared,
                    &pinned.root,
                    &pinned.request.objects,
                    &objects,
                    immutable_only,
                )
                .await?
            }
            None => false,
        };
        if !staged_direct {
            upload_publication_object_class(
                access,
                &publication_id,
                &pinned.root,
                &pinned.request.objects,
                immutable_objects,
                printer,
                "Uploading immutable publication objects",
            )
            .await?;
            if !immutable_only {
                upload_publication_object_class(
                    access,
                    &publication_id,
                    &pinned.root,
                    &pinned.request.objects,
                    pointer_objects,
                    printer,
                    "Uploading publication pointers",
                )
                .await?;
            }
        }

        let client = publication_client(access).await?;
        if commit {
            commit_publication(&client, prepared.as_ref(), &publication_id, &options).await
        } else {
            verify_prepared_publication(
                &client,
                &publication,
                &declared,
                stage_client.as_ref(),
                stage.map(|(revision, _)| revision),
            )
            .await
        }
    }
    .await;

    result.with_context(|| {
        format!(
            "publication {publication_id} remains resumable; rerun this exact upload or abort it explicitly"
        )
    })
}

async fn register_stage_candidate(
    access: &PublicationAccess,
    revision: &aos_registry_format::staging::StageRevision,
    expected_revision: u64,
    request: &hub_types::BeginRegistryPublicationRequest,
) -> Result<crate::registry::hub_stage::HubStageClient> {
    let origin = access
        .hub
        .as_deref()
        .context("candidate registration requires an explicit Hub origin")?;
    let stage_client = crate::registry::hub_stage::HubStageClient::connect(
        origin,
        &revision.registry,
        access.token.as_deref(),
    )
    .await?;
    let objects = request
        .objects
        .iter()
        .filter(|object| object.kind != "mutable_pointer")
        .map(|object| {
            Ok(aos_registry_format::staging::StageObject {
                path: object.path.clone(),
                sha256: format!("sha256:{}", object.sha256),
                byte_size: u64::try_from(object.byte_size)?,
                kind: "immutable".into(),
                media_type: object.media_type.clone(),
            })
        })
        .collect::<Result<Vec<_>>>()?;
    let expected = revision
        .inventory
        .iter()
        .filter(|object| !object.path.starts_with("oci/"))
        .cloned()
        .collect::<Vec<_>>();
    anyhow::ensure!(
        objects.len() == expected.len()
            && objects
                .iter()
                .zip(&expected)
                .all(|(actual, expected)| actual.path == expected.path
                    && actual.sha256 == expected.sha256
                    && actual.byte_size == expected.byte_size
                    && actual.media_type == expected.media_type),
        "candidate inventory differs from the pinned publication"
    );

    let inputs = request
        .objects
        .iter()
        .map(|object| (object.path.as_str(), object))
        .collect::<BTreeMap<_, _>>();
    for pointer in &revision.publication {
        let input = inputs
            .get(pointer.path.as_str())
            .context("candidate pointer is absent from publication inventory")?;
        use sha2::Digest as _;
        anyhow::ensure!(
            input.kind == "mutable_pointer"
                && input.byte_size == i64::try_from(pointer.bytes.len())?
                && input.sha256 == hex::encode(sha2::Sha256::digest(&pointer.bytes)),
            "candidate pointer differs from the pinned publication"
        );
    }
    let pointers = request
        .objects
        .iter()
        .filter(|object| object.kind == "mutable_pointer")
        .count();
    anyhow::ensure!(
        pointers == revision.publication.len(),
        "candidate pointer inventory is incomplete"
    );

    stage_client
        .upsert(revision, expected_revision, None)
        .await?;
    Ok(stage_client)
}

async fn attach_stage_publication_and_upload_oci(
    access: &PublicationAccess,
    stage_client: &crate::registry::hub_stage::HubStageClient,
    revision: &aos_registry_format::staging::StageRevision,
    publication_id: &str,
    root: &Path,
) -> Result<()> {
    stage_client
        .upsert(revision, revision.revision, Some(publication_id))
        .await?;
    let Some(container) = &revision.container else {
        return Ok(());
    };

    let topology = publication_client(access)
        .await?
        .call_topology(
            HubTopologyMethod::GetRegistry,
            &hub_types::GetRegistryRequest {
                slug: revision.registry.clone(),
            },
        )
        .await?;
    let registry = topology
        .registry
        .context("Hub registry topology is absent")?;
    let origin = registry.oci_distribution_origin;
    anyhow::ensure!(
        !origin.is_empty(),
        "registry has no acknowledged OCI Distribution route"
    );
    // The Hub reports the namespace the origin serves this registry
    // under; checkpoints key on the wire name the bytes travel to.
    let namespace =
        Some(registry.oci_repository_namespace.as_str()).filter(|namespace| !namespace.is_empty());
    let wire_repository =
        crate::registry::container_stage::namespaced_repository(namespace, &container.repository)?;
    let (_, token) = aos_registry_client::hub_auth::resolve_access(
        access.hub.as_deref(),
        access.token.as_deref(),
    )?;
    let state_directory = crate::registry::container_stage::container_upload_state_directory(
        &origin,
        &wire_repository,
    )?;
    crate::registry::container_stage::upload_container_stage(
        revision,
        &root.join("oci/blobs/sha256"),
        &origin,
        namespace,
        token,
        &state_directory,
    )
    .await
    .context("uploading the exact staged OCI graph")?;
    Ok(())
}

fn validate_publication_response<'a>(
    publication: &hub_types::RegistryPublication,
    declared_objects: &'a [hub_types::RegistryPublicationObjectInput],
) -> Result<BTreeMap<&'a str, &'a hub_types::RegistryPublicationObjectInput>> {
    anyhow::ensure!(
        publication.objects.len() == declared_objects.len(),
        "Hub publication response changed the declared object count"
    );
    let paths = publication
        .objects
        .iter()
        .map(|object| object.path.as_str())
        .collect::<BTreeSet<_>>();
    anyhow::ensure!(
        paths.len() == declared_objects.len(),
        "Hub publication response repeated a declared path"
    );
    let declared = declared_objects
        .iter()
        .map(|input| (input.path.as_str(), input))
        .collect::<BTreeMap<_, _>>();
    for object in &publication.objects {
        let expected = declared
            .get(object.path.as_str())
            .context("Hub publication response introduced an undeclared path")?;
        anyhow::ensure!(
            expected.sha256 == object.sha256
                && expected.byte_size == object.byte_size
                && expected.kind == object.kind
                && expected.media_type == object.media_type,
            "Hub publication response changed the identity of {}",
            object.path
        );
    }
    Ok(declared)
}

async fn commit_publication(
    client: &HubClient,
    prepared: Option<&aos_hub_client::PreparedDirectPublication>,
    publication_id: &str,
    options: &aos_hub_client::DirectUploadOptions,
) -> Result<hub_types::RegistryPublication> {
    match prepared {
        Some(prepared) => aos_hub_client::commit_direct_publication(client, prepared, options)
            .await
            .map_err(Into::into),
        None => {
            client
                .call_topology(
                    HubTopologyMethod::CommitRegistryPublication,
                    &hub_types::CommitRegistryPublicationRequest {
                        publication_id: publication_id.to_string(),
                    },
                )
                .await
        }
    }
}

async fn verify_prepared_publication(
    client: &HubClient,
    publication: &hub_types::RegistryPublication,
    declared: &BTreeMap<&str, &hub_types::RegistryPublicationObjectInput>,
    stage_client: Option<&crate::registry::hub_stage::HubStageClient>,
    revision: Option<&aos_registry_format::staging::StageRevision>,
) -> Result<hub_types::RegistryPublication> {
    let result: hub_types::RegistryPublication = client
        .call_topology(
            HubTopologyMethod::GetRegistryPublication,
            &hub_types::GetRegistryPublicationRequest {
                publication_id: publication.publication_id.clone(),
            },
        )
        .await?;
    let observed = result
        .objects
        .iter()
        .map(|object| (object.path.as_str(), object))
        .collect::<BTreeMap<_, _>>();
    anyhow::ensure!(
        result.publication_id == publication.publication_id
            && result.registry == publication.registry
            && result.generation == publication.generation
            && result.manifest_digest == publication.manifest_digest
            && result.refs_digest == publication.refs_digest
            && result.default_commit == publication.default_commit
            && result.parent_publication_id == publication.parent_publication_id,
        "Hub changed the original prepared publication"
    );
    anyhow::ensure!(
        observed.len() == declared.len()
            && result.objects.len() == declared.len()
            && declared.iter().all(|(path, expected)| {
                observed.get(path).is_some_and(|actual| {
                    actual.sha256 == expected.sha256
                        && actual.byte_size == expected.byte_size
                        && actual.kind == expected.kind
                        && actual.media_type == expected.media_type
                        && (actual.kind == "mutable_pointer" || actual.verified)
                })
            }),
        "Hub did not verify the exact complete immutable inventory"
    );
    if let (Some(stage_client), Some(revision)) = (stage_client, revision) {
        let current = stage_client
            .upsert(
                revision,
                revision.revision,
                Some(&publication.publication_id),
            )
            .await?;
        anyhow::ensure!(
            current.record.state == aos_registry_format::staging::StageState::Ready
                && current.missing_paths.is_empty(),
            "Hub candidate inventory is not ready"
        );
    }
    Ok(result)
}

/// Uploads one publication class with bounded request concurrency.
async fn upload_publication_object_class<'objects>(
    access: &PublicationAccess,
    publication_id: &str,
    root: &std::os::fd::OwnedFd,
    inputs: &[hub_types::RegistryPublicationObjectInput],
    objects: &[&'objects hub_types::RegistryPublicationObject],
    printer: &Printer,
    label: &str,
) -> Result<()> {
    const CONCURRENT_IMMUTABLE_UPLOADS: usize = 32;
    const SNAPSHOT_PERMIT_BYTES: u64 = 1024 * 1024;
    // Cloudflare Durable Objects have a 128 MiB isolate limit. A request body
    // exists in both the Worker stream and the verified Rust buffer while R2
    // accepts it, so bounding client-side snapshots to 32 MiB leaves room for
    // the router, database transport, and provider SDK. Request count is also
    // bounded independently: even tiny uploads retain a Wasm request context
    // until R2 and the publication coordinator confirm the write. The keyed
    // publication-object lookup keeps each remote-SQL response constant-sized;
    // near-limit objects naturally serialize through the byte budget.
    const SNAPSHOT_BUDGET_PERMITS: u32 = 32;
    // Each multipart object sends one part at a time, so its Hub-side body is
    // one part. Four lanes keep the accounted bytes within the snapshot budget
    // while hiding most of the per-part request latency.
    const CONCURRENT_MULTIPART_UPLOADS: usize = 4;

    let snapshot_budget = std::sync::Arc::new(tokio::sync::Semaphore::new(
        SNAPSHOT_BUDGET_PERMITS as usize,
    ));
    let multipart_budget =
        std::sync::Arc::new(tokio::sync::Semaphore::new(CONCURRENT_MULTIPART_UPLOADS));
    let total_bytes =
        objects
            .iter()
            .filter(|object| !object.verified)
            .try_fold(0_u64, |total, object| {
                let size = u64::try_from(object.byte_size)
                    .context("Hub publication response returned a negative object size")?;
                total
                    .checked_add(size)
                    .context("publication byte total overflow")
            })?;
    let progress = printer.transfer(label, total_bytes);
    let transfer_manager =
        std::sync::Arc::new(TransferEngine::new(TransferEngineConfig::default()));
    // The first pointer upload opens the durable pointer phase and each
    // placement's pointer advance, so it runs alone. Later pointers refresh
    // the same publication lease and write independent per-object evidence;
    // watermarks move only at commit, which re-verifies every object. Each
    // pointer request costs many sequential Hub database round trips, so a
    // few concurrent requests hide that latency without crowding the Hub.
    const CONCURRENT_POINTER_UPLOADS: usize = 8;
    let pointers = objects
        .iter()
        .any(|object| object.kind == "mutable_pointer");
    let request_concurrency = if pointers {
        CONCURRENT_POINTER_UPLOADS
    } else {
        CONCURRENT_IMMUTABLE_UPLOADS
    };
    let leading = if pointers {
        objects.iter().position(|object| !object.verified)
    } else {
        None
    };

    let inputs = inputs
        .iter()
        .map(|input| (input.path.as_str(), input))
        .collect::<BTreeMap<_, _>>();
    // The named lifetime keeps each upload future tied to the objects slice
    // rather than making the closure higher-ranked over its argument.
    let upload_one = |object: &'objects hub_types::RegistryPublicationObject| {
        let declared = inputs.get(object.path.as_str()).copied();
        let snapshot_budget = std::sync::Arc::clone(&snapshot_budget);
        let multipart_budget = std::sync::Arc::clone(&multipart_budget);
        let progress = &progress;
        let transfer_manager = std::sync::Arc::clone(&transfer_manager);
        async move {
            let declared =
                declared.context("Hub publication response introduced an undeclared path")?;
            anyhow::ensure!(
                declared.sha256 == object.sha256
                    && declared.byte_size == object.byte_size
                    && declared.kind == object.kind
                    && declared.media_type == object.media_type,
                "Hub publication response changed the identity of {}",
                object.path
            );
            if object.verified {
                return Ok(());
            }

            let byte_size = u64::try_from(object.byte_size)
                .context("Hub publication response returned a negative object size")?;
            // Multipart snapshots remain on disk. Reserve the one part body a
            // multipart object has in flight at the Hub; its parts are
            // sequential, and the client-side transport copy is local memory.
            let resident_bytes = if object.upload_url.is_empty() {
                byte_size.min(MAX_PUBLICATION_PART_BYTES)
            } else {
                byte_size
            };
            let snapshot_permits = u32::try_from(
                resident_bytes
                    .div_ceil(SNAPSHOT_PERMIT_BYTES)
                    .max(1)
                    .min(u64::from(SNAPSHOT_BUDGET_PERMITS)),
            )
            .context("publication snapshot permit count overflowed")?;
            // Hold the permit across snapshotting and upload so active request
            // buffers remain within the aggregate byte budget.
            let _snapshot_permit = snapshot_budget
                .acquire_many_owned(snapshot_permits)
                .await
                .context("publication snapshot budget closed unexpectedly")?;
            // Bound independent multipart objects as well as their buffers.
            // Each object's parts remain sequential for its SHA-256 state.
            let _multipart_permit = if object.upload_url.is_empty() {
                Some(
                    multipart_budget
                        .acquire_owned()
                        .await
                        .context("publication multipart budget closed unexpectedly")?,
                )
            } else {
                None
            };
            upload_declared_publication_object(
                access,
                publication_id,
                root,
                declared,
                object,
                progress,
                transfer_manager.as_ref(),
            )
            .await
        }
    };
    let result = async {
        if let Some(index) = leading {
            upload_one(objects[index]).await?;
        }
        stream::iter(
            objects
                .iter()
                .enumerate()
                .filter(|(index, _)| Some(*index) != leading)
                .map(|(_, object)| upload_one(object)),
        )
        .buffer_unordered(request_concurrency)
        .try_collect::<Vec<()>>()
        .await
    }
    .await;
    progress.finish();
    result.map(|_| ())
}

async fn upload_declared_publication_object(
    access: &PublicationAccess,
    publication_id: &str,
    root: &std::os::fd::OwnedFd,
    declared: &hub_types::RegistryPublicationObjectInput,
    object: &hub_types::RegistryPublicationObject,
    progress: &aos_cli_ui::output::TransferProgress,
    transfer_manager: &TransferEngine,
) -> Result<()> {
    if object.upload_url.is_empty() {
        let file = snapshot_publication_object(root, declared)?;
        upload_publication_multipart(
            transfer_manager,
            access,
            publication_id,
            object,
            file,
            progress,
        )
        .await
        .with_context(|| format!("uploading publication path {}", object.path))
    } else {
        upload_publication_single_object(access, root, declared, object)
            .await
            .with_context(|| format!("uploading publication path {}", object.path))?;
        progress.inc(u64::try_from(object.byte_size)?);
        Ok(())
    }
}

/// Retries transport failures without changing a declared object's bytes.
async fn upload_publication_single_object(
    access: &PublicationAccess,
    root: &std::os::fd::OwnedFd,
    declared: &hub_types::RegistryPublicationObjectInput,
    object: &hub_types::RegistryPublicationObject,
) -> Result<()> {
    let retry = RetryConfig::default();
    let mut attempt = 0;

    loop {
        // Each request owns an independent snapshot and resolves the current
        // profile, so retries neither share stream offsets nor reuse old tokens.
        let file = snapshot_publication_object(root, declared)?;
        let result = publication_client(access)
            .await?
            .upload_publication_object(&object.upload_url, file, &object.path)
            .await;

        match result {
            Ok(()) => return Ok(()),
            Err(error) => {
                attempt += 1;
                let transport_failure = error.chain().any(|cause| {
                    cause
                        .downcast_ref::<reqwest::Error>()
                        .is_some_and(|error| error.is_connect() || error.is_timeout())
                });
                if !transport_failure || attempt >= retry.max_attempts {
                    return Err(error);
                }

                // The declared object endpoint is idempotent even if the
                // previous request stored its bytes before the connection failed.
                tokio::time::sleep(compute_retry_delay(&retry, attempt - 1)).await;
            }
        }
    }
}
