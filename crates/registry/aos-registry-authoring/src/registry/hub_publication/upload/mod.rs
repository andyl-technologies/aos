//! Hub publication admission, stage coordination, bounded class uploads, and commit.

mod objects;

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use anyhow::{Context as _, Result};
use aos_cli_ui::output::Printer;
use aos_hub_client::{HubClient, hub_rpc as HubTopologyMethod, hub_types};

use super::direct_upload;
use super::inventory::{
    pinned_publication_from_root, publication_from_root, publication_manifest_request,
};
use super::manifest_chunking::{
    begin_registry_publication_delta_or_chunked, bind_publication_parent,
};
use super::{PublicationAccess, publication_client, publication_objects_in_upload_order};

use objects::upload_publication_object_class;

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
            begin_registry_publication_delta_or_chunked(&client, &pinned.request).await?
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
        let verified_count = objects.iter().filter(|object| object.verified).count();
        let remaining_count = objects.len().saturating_sub(verified_count);
        let mode_label = if prepared.is_some() {
            "direct-to-object-store"
        } else {
            "legacy worker-proxied (Hub advertised transfer_mode=legacy)"
        };
        printer.info(&format!(
            "Hub publication {publication_id}: {mode_label}; {verified_count}/{} objects already verified, {remaining_count} to upload",
            objects.len()
        ));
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
            objects::validate_worker_proxy_unverified_objects(immutable_objects)?;
            if !immutable_only {
                objects::validate_worker_proxy_unverified_objects(pointer_objects)?;
            }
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
