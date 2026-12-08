//! Verified Hub-coordinated OCI container publication lifecycle.

use std::path::Path;

use anyhow::{Context, Result, bail, ensure};
use aos_cli_ui::output::Printer;
use aos_hub_client::{HubClient, hub_rpc, hub_types};
use aos_oci::{
    PlatformSelector, PushOptions, RegistryClient, RegistryReference, VerifiedPublicationCommit,
    VerifiedPublicationHook, VerifiedPublicationRequest, VerifiedPublicationResult,
    VerifiedPublicationSession, prepare_layout,
};
use aos_oci_types::{
    ContainerRelease, ManifestReference, Sha256Digest, definition_attribute_matches_image,
    to_canonical_json,
};
use serde_json::json;
use tokio_util::sync::CancellationToken;

use crate::error::CliError;

use super::OUTPUT_SCHEMA;
use super::definition::validate_definition_name;
use super::signature::{
    read_bounded_json_file_with_limit, read_release_sidecar, validate_signature_input,
};
use super::transfer::{
    parse_mount_sources, parse_registry_reference, same_http_origin, split_registry_namespace,
    upload_state_directory,
};
use super::{cancellation_on_signal, finish_reporter, progress_reporter};

pub(super) struct PublishInput<'a> {
    pub(super) direct: &'a crate::cli::DirectUploadArgs,
    pub(super) name: &'a str,
    pub(super) reference: &'a str,
    pub(super) release_path: &'a Path,
    pub(super) release_layout: &'a Path,
    pub(super) signature_input_path: &'a Path,
    pub(super) registry: &'a str,
    pub(super) mount_from: &'a [String],
    pub(super) expected_tag_resource_version: Option<&'a str>,
    pub(super) expected_tag_digest: Option<&'a str>,
    pub(super) idempotency_key: &'a str,
    pub(super) stage_only: bool,
    pub(super) registry_stage: Option<&'a Path>,
    pub(super) registry_origin: Option<&'a str>,
    pub(super) registry_token: Option<&'a str>,
    pub(super) hub: Option<&'a str>,
    pub(super) token: Option<&'a str>,
}

pub(super) async fn publish(input: PublishInput<'_>, printer: &Printer) -> Result<()> {
    let PublishInput {
        direct,
        name,
        reference,
        release_path,
        release_layout,
        signature_input_path,
        registry,
        mount_from,
        expected_tag_resource_version,
        expected_tag_digest,
        idempotency_key,
        stage_only,
        registry_stage,
        registry_origin,
        registry_token,
        hub,
        token,
    } = input;
    validate_definition_name(name)?;
    let reference = parse_registry_reference(reference)?;
    if registry.is_empty() || registry.len() > 255 {
        return Err(CliError::invalid_argument(
            "--registry must contain 1..255 bytes",
        ));
    }
    if idempotency_key.is_empty() || idempotency_key.len() > 120 {
        return Err(CliError::invalid_argument(
            "--idempotency-key must contain 1..120 bytes",
        ));
    }
    if stage_only && registry_stage.is_none() {
        return Err(CliError::invalid_argument(
            "--stage-only requires --registry-stage with a real prepared candidate",
        ));
    }
    // A destination under the registry's own slug addresses the registry OCI
    // namespace of an instance-owned route. Distribution transfers keep the
    // full wire name; the Hub tracks the registry-local remainder.
    let (hub_repository, namespace) = split_registry_namespace(reference.repository(), registry);
    let release_bytes = read_release_sidecar(release_path)?;
    let release = ContainerRelease::from_canonical_json(&release_bytes)
        .context("validating signed container release sidecar")?;
    ensure!(
        release.identity.image == name,
        "signed release image '{}' does not match definition '{name}'",
        release.identity.image
    );
    ensure!(
        definition_attribute_matches_image(&release.nix.definition.attribute, name),
        "signed release Nix attribute '{}' does not match container definition '{name}'",
        release.nix.definition.attribute
    );
    validate_signature_input(signature_input_path, &release)?;
    let staged = registry_stage
        .map(
            |path| -> Result<aos_registry_format::staging::StageRecord> {
                let bytes = read_bounded_json_file_with_limit(
                    path,
                    "registry stage record",
                    aos_registry_format::staging::wire::MAX_DECODED_REVISION_BYTES as u64,
                )?;
                let record: aos_registry_format::staging::StageRecord =
                    serde_json::from_slice(&bytes)?;
                record.revision.validate()?;
                ensure!(
                    matches!(
                        record.state,
                        aos_registry_format::staging::StageState::Draft
                            | aos_registry_format::staging::StageState::Ready
                    ),
                    "registry stage is frozen or discarded"
                );
                ensure!(
                    record.revision.registry == registry
                        && record.revision.release_id == release.identity.release,
                    "registry stage identity differs from this signed release"
                );
                let graph =
                    aos_registry_authoring::registry::container_stage::prepare_container_stage(
                        release_layout,
                        hub_repository.as_str(),
                        &release,
                    )?;
                ensure!(
                    record.revision.container.as_ref() == Some(&graph),
                    "registry stage does not retain this exact complete OCI graph and repository"
                );
                Ok(record)
            },
        )
        .transpose()?;

    let target_tag = match reference.manifest_reference() {
        ManifestReference::Tag(tag) => Some(tag.to_string()),
        ManifestReference::Digest(digest) => {
            ensure!(
                digest == &release.oci.index.digest,
                "destination digest does not match the signed release index"
            );
            None
        }
    };
    if target_tag.is_none()
        && (expected_tag_resource_version.is_some() || expected_tag_digest.is_some())
    {
        return Err(CliError::invalid_argument(
            "tag compare-and-swap inputs require a tagged destination",
        ));
    }
    if expected_tag_digest.is_some() && expected_tag_resource_version.is_none() {
        return Err(CliError::invalid_argument(
            "--expected-tag-digest requires --expected-tag-resource-version",
        ));
    }
    let expected_tag_digest = expected_tag_digest
        .map(|raw| {
            Sha256Digest::parse(raw).map_err(|err| {
                CliError::invalid_argument(format!("invalid --expected-tag-digest: {err}"))
            })
        })
        .transpose()?;

    let mount_from = parse_mount_sources(mount_from, &reference)?;
    ensure!(
        release_layout.exists(),
        "signed release layout does not exist: {}",
        release_layout.display()
    );
    let prepared = prepare_layout(release_layout)
        .with_context(|| format!("opening signed release layout {}", release_layout.display()))?;
    let immutable_reference = RegistryReference::parse(&format!(
        "{}/{}@{}",
        reference.authority(),
        reference.repository(),
        release.oci.index.digest
    ))?;
    let default_registry_origin = immutable_reference.default_origin()?.to_string();
    let registry_origin = registry_origin.unwrap_or(&default_registry_origin);
    let control_access = if !stage_only || staged.is_some() || registry_token.is_none() {
        crate::commands::auth::prepare_hub_access(hub, token).await?;
        let (control_origin, control_token) =
            crate::commands::auth::resolve_access(hub, token)?;
        let control_token = control_token.context(
            "verified publication requires an authenticated Hub profile or explicit --token",
        )?;
        Some((control_origin, control_token))
    } else {
        None
    };
    let stage_client = if let Some(record) = &staged {
        let (control_origin, control_token) = control_access
            .as_ref()
            .context("registry stage requires authenticated Hub access")?;
        let client = aos_registry_authoring::registry::hub_stage::HubStageClient::connect(
            control_origin,
            registry,
            Some(control_token),
        )
        .await?;
        client
            .upsert(&record.revision, record.revision.revision - 1, None)
            .await?;
        Some(client)
    } else {
        None
    };
    let registry_token = match registry_token {
        Some(token) => token.to_string(),
        None => {
            let (control_origin, control_token) = control_access.as_ref().context(
                "staging requires --registry-token or same-origin authenticated Hub access",
            )?;
            publication_registry_token(registry_origin, control_origin, None, control_token)?
        }
    };
    let registry_client = RegistryClient::new(
        &immutable_reference,
        Some(registry_origin),
        Some(registry_token),
    )?;
    #[cfg(unix)]
    let registry_client = registry_client.with_direct_upload_options(direct.options());
    let cancellation = CancellationToken::new();
    let signal = cancellation_on_signal(cancellation.clone());
    let (events, reporter) = progress_reporter(
        printer,
        if staged.is_some() {
            "Staging"
        } else {
            "Publishing"
        },
    );
    let options = PushOptions {
        source: prepared.root().to_path_buf(),
        // Complete release publication is platform-independent. This field is
        // unused by push_release_graph and remains part of the generic upload
        // options only for checkpoint/progress compatibility.
        platform: PlatformSelector::native(),
        state_directory: upload_state_directory(&immutable_reference)?,
        chunk_bytes: 4 * 1024 * 1024,
        cancellation: cancellation.clone(),
        events,
    };
    let graph = if let Some(record) = &staged {
        // Capture must not precreate the checkpoint directory: the uploader
        // claims that directory by writing its repository ownership marker.
        let object_directory = options
            .state_directory
            .parent()
            .context("OCI upload-state directory lacks a parent")?
            .join("registry-stages")
            .join(
                options
                    .state_directory
                    .file_name()
                    .context("OCI upload-state directory lacks its repository key")?,
            )
            .join(&record.revision.id)
            .join("objects");
        let container = record
            .revision
            .container
            .as_ref()
            .context("registry stage container graph is absent")?;
        aos_registry_authoring::registry::container_stage::capture_layout_objects(
            prepared.root(),
            container,
            &object_directory,
        )?;
        aos_registry_authoring::registry::container_stage::upload_container_stage_with_client(
            &record.revision,
            &object_directory,
            registry_origin,
            namespace,
            &registry_client,
            &options,
            &mount_from,
        )
        .await
    } else {
        registry_client
            .push_release_graph(&immutable_reference, &options, &release, &mount_from)
            .await
    };
    drop(options);
    let report = finish_reporter(reporter).await;
    if let Err(error) = report {
        signal.abort();
        return Err(error);
    }
    let graph = match graph {
        Ok(graph) => graph,
        Err(error) => {
            signal.abort();
            return Err(error);
        }
    };

    if stage_only || staged.is_some() {
        signal.abort();
        let stage = match &stage_client {
            Some(client) => Some(
                client
                    .show(
                        &staged
                            .as_ref()
                            .context("stage record is absent")?
                            .revision
                            .id,
                    )
                    .await?,
            ),
            None => None,
        };
        let response = json!({
            "schema": OUTPUT_SCHEMA,
            "operation": "publish",
            "state": "staged",
            "name": name,
            "reference": reference.to_string(),
            "registry": registry,
            "release": release.identity.release,
            "index_digest": graph.root_index_digest,
            "object_count": graph.object_count,
            "tag_updated": false,
            "verification": "pending-control-plane-commit",
            "registry_stage": stage.as_ref().map(|stage| &stage.record),
            "missing_paths": stage.as_ref().map(|stage| &stage.missing_paths),
        });
        if !printer.json_if_active(&response) {
            printer.success(&format!(
                "Staged immutable release graph {} ({} objects); no tag was updated.",
                graph.root_index_digest, graph.object_count
            ));
        }
        return Ok(());
    }

    let (control_origin, control_token) = control_access
        .context("verified publication finalization requires authenticated Hub control access")?;
    let hub_client = HubClient::connect_with_token(&control_origin, &control_token)?;

    let target_kind = if target_tag.is_none()
        || target_tag.as_deref() == Some(release.identity.release.as_str())
    {
        "release"
    } else {
        "channel"
    };
    let request = VerifiedPublicationRequest {
        registry: registry.to_string(),
        repository: hub_repository,
        release,
        target_kind: target_kind.to_string(),
        target_tag,
        expected_tag_version: expected_tag_resource_version.map(str::to_owned),
        expected_tag_digest,
        idempotency_key: idempotency_key.to_string(),
    };
    let adapter = HubPublicationAdapter { client: hub_client };
    let publication = publish_verified(&adapter, &request, &cancellation)
        .await
        .context(
            "finalizing verified container publication; the canonical sidecar must already be committed and indexed through a signed AOS registry release",
        );
    signal.abort();
    let publication = publication?;

    ensure!(
        publication.root_index_digest == graph.root_index_digest,
        "Hub committed a different container index than the uploaded graph"
    );
    let response = json!({
        "schema": OUTPUT_SCHEMA,
        "operation": "publish",
        "name": name,
        "reference": reference.to_string(),
        "registry": registry,
        "release": request.release.identity.release,
        "publication_id": publication.publication_id,
        "resource_version": publication.resource_version,
        "verified_release_root": publication.verified_release_root,
        "index_digest": publication.root_index_digest,
        "target_tag": publication.target_tag,
        "topology_digest": publication.topology_digest,
        "required_placement_count": publication.required_placement_count,
        "source_kind": publication.source_kind,
        "object_count": graph.object_count,
        "verification": "verified",
    });
    if !printer.json_if_active(&response) {
        printer.success(&format!(
            "Published verified {} -> {}",
            publication.root_index_digest, reference
        ));
    }
    Ok(())
}


pub(super) struct HubPublicationAdapter {
    pub(super) client: HubClient,
}

impl VerifiedPublicationHook for HubPublicationAdapter {
    async fn begin(
        &self,
        request: &VerifiedPublicationRequest,
        cancellation: &CancellationToken,
    ) -> Result<VerifiedPublicationSession> {
        ensure_publication_active(cancellation)?;
        let container_release_json = to_canonical_json(&request.release)?;
        let response = self
            .client
            .call_topology(
                hub_rpc::BeginContainerPublication,
                &hub_types::BeginContainerPublicationRequest {
                    registry: request.registry.clone(),
                    repository: request.repository.to_string(),
                    container_release_json,
                    target_tag: request.target_tag.clone().unwrap_or_default(),
                    expected_tag_resource_version: request
                        .expected_tag_version
                        .clone()
                        .unwrap_or_default(),
                    expected_tag_digest: request
                        .expected_tag_digest
                        .map(|digest| digest.to_string())
                        .unwrap_or_default(),
                    idempotency_key: request.idempotency_key.clone(),
                    target_kind: request.target_kind.clone(),
                },
            )
            .await?;
        publication_session(response)
    }

    async fn get(
        &self,
        publication_id: &str,
        cancellation: &CancellationToken,
    ) -> Result<VerifiedPublicationSession> {
        ensure_publication_active(cancellation)?;
        let response = self
            .client
            .call_topology(
                hub_rpc::GetContainerPublication,
                &hub_types::GetContainerPublicationRequest {
                    publication_id: publication_id.to_string(),
                    registry: String::new(),
                },
            )
            .await?;
        publication_session(response)
    }

    async fn commit(
        &self,
        request: &VerifiedPublicationCommit,
        cancellation: &CancellationToken,
    ) -> Result<VerifiedPublicationResult> {
        ensure_publication_active(cancellation)?;
        let response = self
            .client
            .call_topology(
                hub_rpc::CommitContainerPublication,
                &hub_types::CommitContainerPublicationRequest {
                    publication_id: request.publication_id.clone(),
                    expected_resource_version: request.resource_version.clone(),
                    idempotency_key: request.idempotency_key.clone(),
                    confirmation_hash: request.confirmation_hash.to_string(),
                },
            )
            .await?;
        publication_result(response)
    }

    async fn abort(
        &self,
        publication_id: &str,
        resource_version: &str,
        idempotency_key: &str,
        cancellation: &CancellationToken,
    ) -> Result<()> {
        ensure_publication_active(cancellation)?;
        let response = self
            .client
            .call_topology(
                hub_rpc::AbortContainerPublication,
                &hub_types::AbortContainerPublicationRequest {
                    publication_id: publication_id.to_string(),
                    expected_resource_version: resource_version.to_string(),
                    idempotency_key: idempotency_key.to_string(),
                },
            )
            .await?;
        ensure!(
            response.publication_id == publication_id && response.state == "aborted",
            "Hub did not confirm the requested container publication abort"
        );
        Ok(())
    }
}

pub(super) fn publication_session(
    publication: hub_types::ContainerPublication,
) -> Result<VerifiedPublicationSession> {
    ensure!(
        !publication.publication_id.is_empty(),
        "Hub returned a container publication without an id"
    );
    ensure!(
        !publication.resource_version.is_empty(),
        "Hub returned a container publication without a resource version"
    );
    ensure!(
        !publication.state.is_empty(),
        "Hub returned a container publication without a state"
    );
    let (topology_digest, required_placement_count, source_kind) =
        publication_topology(&publication)?;
    Ok(VerifiedPublicationSession {
        publication_id: publication.publication_id,
        resource_version: publication.resource_version,
        expires_at: publication.expires_at,
        state: publication.state,
        confirmation_hash: Sha256Digest::parse(&publication.confirmation_hash)
            .context("Hub returned an invalid publication confirmation hash")?,
        topology_digest,
        required_placement_count,
        source_kind,
    })
}

pub(super) fn publication_result(
    publication: hub_types::ContainerPublication,
) -> Result<VerifiedPublicationResult> {
    ensure!(
        publication.state == "ready",
        "Hub commit returned container publication state '{}'",
        publication.state
    );
    ensure!(
        !publication.verified_release_root.is_empty(),
        "Hub ready publication omitted its verified release root"
    );
    let root_index_digest = Sha256Digest::parse(&publication.root_digest)
        .context("Hub returned an invalid root index digest")?;
    let verified_release_root = Sha256Digest::parse(&publication.verified_release_root)
        .context("Hub returned an invalid verified release root")?;
    ensure!(
        verified_release_root == root_index_digest,
        "Hub verified release root differs from its container index"
    );
    let (topology_digest, required_placement_count, source_kind) =
        publication_topology(&publication)?;
    Ok(VerifiedPublicationResult {
        publication_id: publication.publication_id,
        resource_version: publication.resource_version,
        verified_release_root,
        root_index_digest,
        target_tag: (!publication.target_tag.is_empty()).then_some(publication.target_tag),
        topology_digest,
        required_placement_count,
        source_kind,
    })
}

pub(super) fn publication_topology(
    publication: &hub_types::ContainerPublication,
) -> Result<(Sha256Digest, u64, String)> {
    let topology_digest = Sha256Digest::parse(&publication.topology_digest)
        .context("Hub returned an invalid publication topology digest")?;
    let required_placement_count = u64::try_from(publication.required_placement_count)
        .context("Hub returned a negative required placement count")?;
    ensure!(
        required_placement_count > 0,
        "Hub returned a publication without required placements"
    );
    ensure!(
        matches!(publication.source_kind.as_str(), "release" | "channel"),
        "Hub returned invalid publication source kind '{}'",
        publication.source_kind
    );
    Ok((
        topology_digest,
        required_placement_count,
        publication.source_kind.clone(),
    ))
}

pub(super) async fn publish_verified(
    hook: &impl VerifiedPublicationHook,
    request: &VerifiedPublicationRequest,
    cancellation: &CancellationToken,
) -> Result<VerifiedPublicationResult> {
    let begun = hook.begin(request, cancellation).await?;
    let current = hook
        .get(&begun.publication_id, cancellation)
        .await
        .context(
            "publication began, but its current state could not be recovered; retry with the same --idempotency-key",
        )?;
    ensure!(
        current.publication_id == begun.publication_id,
        "Hub recovered a different container publication"
    );
    ensure!(
        current.topology_digest == begun.topology_digest
            && current.required_placement_count == begun.required_placement_count
            && current.source_kind == begun.source_kind,
        "Hub changed the frozen container publication topology"
    );
    if current.confirmation_hash != begun.confirmation_hash {
        abort_confirmed_publication(hook, request, &current, cancellation).await?;
        bail!("Hub changed the frozen container publication confirmation hash");
    }
    ensure!(
        current.state != "aborted",
        "container publication is already aborted"
    );

    let commit = VerifiedPublicationCommit {
        publication_id: current.publication_id.clone(),
        resource_version: current.resource_version.clone(),
        idempotency_key: publication_retry_key(&request.idempotency_key, "commit"),
        confirmation_hash: current.confirmation_hash,
    };
    match hook.commit(&commit, cancellation).await {
        Ok(result) => validate_publication_result(request, &current, result),
        Err(commit_error) => {
            let recovered = hook
                .get(&current.publication_id, cancellation)
                .await
                .with_context(|| {
                    format!(
                        "container publication commit failed ({commit_error:#}); its outcome is ambiguous, so it was not aborted; retry with the same --idempotency-key"
                    )
                })?;
            ensure!(
                recovered.publication_id == current.publication_id,
                "Hub recovered a different container publication after commit failure"
            );
            ensure!(
                recovered.confirmation_hash == current.confirmation_hash,
                "Hub changed the frozen container publication after commit failure; the ambiguous publication was not aborted"
            );
            if recovered.state == "ready" {
                let retry = VerifiedPublicationCommit {
                    publication_id: recovered.publication_id.clone(),
                    resource_version: recovered.resource_version.clone(),
                    idempotency_key: commit.idempotency_key,
                    confirmation_hash: recovered.confirmation_hash,
                };
                return hook
                    .commit(&retry, cancellation)
                    .await
                    .and_then(|result| validate_publication_result(request, &recovered, result))
                    .with_context(|| {
                        format!(
                            "container publication committed, but result recovery failed after the initial error: {commit_error:#}"
                        )
                    });
            }
            if recovered.state != "aborted" {
                abort_confirmed_publication(hook, request, &recovered, cancellation)
                    .await
                    .with_context(|| {
                        format!(
                            "container publication commit failed ({commit_error:#}) and safe abort also failed"
                        )
                    })?;
            }
            Err(commit_error).context("container publication was not committed and is aborted")
        }
    }
}

async fn abort_confirmed_publication(
    hook: &impl VerifiedPublicationHook,
    request: &VerifiedPublicationRequest,
    session: &VerifiedPublicationSession,
    cancellation: &CancellationToken,
) -> Result<()> {
    ensure!(
        session.state != "ready",
        "refusing to abort an already committed container publication"
    );
    if session.state == "aborted" {
        return Ok(());
    }
    hook.abort(
        &session.publication_id,
        &session.resource_version,
        &publication_retry_key(&request.idempotency_key, "abort"),
        cancellation,
    )
    .await
}

fn publication_retry_key(base: &str, operation: &str) -> String {
    format!("{base}:{operation}")
}

pub(super) fn validate_publication_result(
    request: &VerifiedPublicationRequest,
    session: &VerifiedPublicationSession,
    result: VerifiedPublicationResult,
) -> Result<VerifiedPublicationResult> {
    ensure!(
        result.verified_release_root == request.release.oci.index.digest
            && result.root_index_digest == request.release.oci.index.digest,
        "Hub committed a verified release root different from the signed sidecar"
    );
    ensure!(
        result.target_tag == request.target_tag,
        "Hub committed a different target tag than requested"
    );
    ensure!(
        result.topology_digest == session.topology_digest
            && result.required_placement_count == session.required_placement_count,
        "Hub committed a different placement topology than the frozen publication"
    );
    ensure!(
        result.source_kind == request.target_kind && result.source_kind == session.source_kind,
        "Hub committed a different tag source kind than requested"
    );
    Ok(result)
}

fn ensure_publication_active(cancellation: &CancellationToken) -> Result<()> {
    ensure!(
        !cancellation.is_cancelled(),
        "container publication cancelled"
    );
    Ok(())
}


pub(super) fn publication_registry_token(
    registry_origin: &str,
    control_origin: &str,
    explicit_registry_token: Option<&str>,
    control_token: &str,
) -> Result<String> {
    if let Some(token) = explicit_registry_token {
        return Ok(token.to_string());
    }
    ensure!(
        same_http_origin(registry_origin, control_origin)?,
        "OCI Distribution origin {registry_origin} differs from Hub control origin {control_origin}; provide a separate --registry-token"
    );
    Ok(control_token.to_string())
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::sync::Mutex;

    use aos_oci_types::{
        Annotations, CONTAINER_RELEASE_SCHEMA_VERSION, ContainerNixProvenance, ContainerOciRelease,
        ContainerReferrers, ContainerReleaseIdentity, Descriptor, MediaType, NixDefinitionIdentity,
        NixOutputIdentity, Platform, RepositoryName,
    };

    use super::*;

    fn test_descriptor(media_type: MediaType, label: &str) -> Descriptor {
        Descriptor {
            media_type,
            digest: Sha256Digest::digest(label.as_bytes()),
            size: label.len() as u64,
            urls: Vec::new(),
            annotations: Annotations::new(),
            data: None,
            artifact_type: None,
            platform: None,
        }
    }

    fn test_evidence(artifact_type: MediaType, label: &str) -> Descriptor {
        Descriptor {
            artifact_type: Some(artifact_type),
            ..test_descriptor(MediaType::OciImageManifest, label)
        }
    }

    fn test_request() -> VerifiedPublicationRequest {
        let mut platform_manifest = test_descriptor(MediaType::OciImageManifest, "manifest");
        platform_manifest.platform = Some(Platform::linux_amd64());
        let release = ContainerRelease {
            schema_version: CONTAINER_RELEASE_SCHEMA_VERSION,
            media_type: MediaType::AosContainerRelease,
            identity: ContainerReleaseIdentity {
                release: "1.0.0".to_owned(),
                package: "aos".to_owned(),
                package_version: "0.1.0".to_owned(),
                image: "aos".to_owned(),
            },
            oci: ContainerOciRelease {
                index: test_descriptor(MediaType::OciImageIndex, "index"),
                platform_manifests: vec![platform_manifest],
            },
            nix: ContainerNixProvenance {
                definition: NixDefinitionIdentity {
                    attribute: "containerImages.aos".to_owned(),
                    derivation_path:
                        "/nix/store/0123456789abcdfghijklmnpqrsvwxyz-aos-container.drv".to_owned(),
                },
                output: NixOutputIdentity {
                    name: "out".to_owned(),
                    store_path: "/nix/store/0123456789abcdfghijklmnpqrsvwxyz-aos-container"
                        .to_owned(),
                },
                closure: test_evidence(MediaType::AosNixClosure, "closure"),
            },
            evidence: ContainerReferrers {
                deployment: None,
                abilities: None,
                sbom: test_evidence(MediaType::SpdxJson, "sbom"),
                source: test_evidence(MediaType::AosSourceClosure, "source"),
                license: test_evidence(MediaType::AosLicenseReport, "license"),
                provenance: test_evidence(MediaType::InTotoJson, "provenance"),
                signature: test_evidence(MediaType::DsseEnvelope, "signature"),
            },
        };
        VerifiedPublicationRequest {
            registry: "core".to_owned(),
            repository: RepositoryName::parse("aos").expect("repository"),
            release,
            target_tag: Some("stable".to_owned()),
            target_kind: "channel".to_owned(),
            expected_tag_version: None,
            expected_tag_digest: None,
            idempotency_key: "pub-1".to_owned(),
        }
    }

    fn base_proto_publication(root: &Sha256Digest) -> hub_types::ContainerPublication {
        hub_types::ContainerPublication {
            publication_id: "pub-id-1".to_owned(),
            registry: "core".to_owned(),
            repository: "aos".to_owned(),
            root_digest: root.to_string(),
            catalog_digest: Sha256Digest::digest(b"catalog").to_string(),
            state: "ready".to_owned(),
            target_tag: "stable".to_owned(),
            resource_version: "2".to_owned(),
            expires_at: 1_800_000_000,
            created_at: 1_700_000_000,
            committed_at: 1_700_000_001,
            confirmation_hash: Sha256Digest::digest(b"confirm").to_string(),
            verified_release_root: root.to_string(),
            topology_digest: Sha256Digest::digest(b"topology").to_string(),
            required_placement_count: 2,
            source_kind: "channel".to_owned(),
            ..Default::default()
        }
    }

    fn test_session(state: &str) -> VerifiedPublicationSession {
        VerifiedPublicationSession {
            publication_id: "pub-id-1".to_owned(),
            resource_version: "2".to_owned(),
            expires_at: 1_800_000_000,
            state: state.to_owned(),
            confirmation_hash: Sha256Digest::digest(b"confirm"),
            topology_digest: Sha256Digest::digest(b"topology"),
            required_placement_count: 2,
            source_kind: "channel".to_owned(),
        }
    }

    struct ScriptedHook {
        begin_result: VerifiedPublicationSession,
        get_results: Mutex<VecDeque<Result<VerifiedPublicationSession>>>,
        commit_results: Mutex<VecDeque<Result<VerifiedPublicationResult>>>,
        calls: Mutex<Vec<String>>,
    }

    impl VerifiedPublicationHook for ScriptedHook {
        async fn begin(
            &self,
            _request: &VerifiedPublicationRequest,
            _cancellation: &CancellationToken,
        ) -> Result<VerifiedPublicationSession> {
            self.calls.lock().unwrap().push("begin".to_owned());
            Ok(self.begin_result.clone())
        }

        async fn get(
            &self,
            _publication_id: &str,
            _cancellation: &CancellationToken,
        ) -> Result<VerifiedPublicationSession> {
            self.calls.lock().unwrap().push("get".to_owned());
            self.get_results
                .lock()
                .unwrap()
                .pop_front()
                .expect("scripted get result")
        }

        async fn commit(
            &self,
            _request: &VerifiedPublicationCommit,
            _cancellation: &CancellationToken,
        ) -> Result<VerifiedPublicationResult> {
            self.calls.lock().unwrap().push("commit".to_owned());
            self.commit_results
                .lock()
                .unwrap()
                .pop_front()
                .expect("scripted commit result")
        }

        async fn abort(
            &self,
            _publication_id: &str,
            _resource_version: &str,
            _idempotency_key: &str,
            _cancellation: &CancellationToken,
        ) -> Result<()> {
            self.calls.lock().unwrap().push("abort".to_owned());
            Ok(())
        }
    }

    #[test]
    fn publication_topology_session_and_result_enforce_contracts() {
        let root = Sha256Digest::digest(b"index");
        let valid = base_proto_publication(&root);
        let session = publication_session(valid.clone()).expect("valid session");
        assert_eq!(session.publication_id, "pub-id-1");
        let result = publication_result(valid.clone()).expect("valid result");
        assert_eq!(result.target_tag.as_deref(), Some("stable"));

        let mut missing_id = valid.clone();
        missing_id.publication_id.clear();
        assert!(publication_session(missing_id).is_err());

        let mut missing_rv = valid.clone();
        missing_rv.resource_version.clear();
        assert!(publication_session(missing_rv).is_err());

        let mut missing_state = valid.clone();
        missing_state.state.clear();
        assert!(publication_session(missing_state).is_err());

        let mut zero_placements = valid.clone();
        zero_placements.required_placement_count = 0;
        assert!(publication_topology(&zero_placements).is_err());

        let mut negative_placements = valid.clone();
        negative_placements.required_placement_count = -1;
        assert!(publication_topology(&negative_placements).is_err());

        let mut bad_source = valid.clone();
        bad_source.source_kind = "adhoc".to_owned();
        assert!(publication_topology(&bad_source).is_err());

        let mut not_ready = valid.clone();
        not_ready.state = "preparing".to_owned();
        assert!(publication_result(not_ready).is_err());

        let mut mismatched_root = valid.clone();
        mismatched_root.verified_release_root = Sha256Digest::digest(b"other").to_string();
        assert!(publication_result(mismatched_root).is_err());

        let mut untagged = valid;
        untagged.target_tag.clear();
        assert_eq!(publication_result(untagged).unwrap().target_tag, None);
    }

    #[test]
    fn publication_registry_token_enforces_same_origin_when_implicit() {
        assert_eq!(
            publication_registry_token(
                "https://oci.other.example",
                "https://hub.example",
                Some("explicit-tok"),
                "control-tok",
            )
            .unwrap(),
            "explicit-tok"
        );
        assert_eq!(
            publication_registry_token(
                "https://hub.example:443/v2",
                "https://hub.example/",
                None,
                "control-tok",
            )
            .unwrap(),
            "control-tok"
        );
        assert!(
            publication_registry_token(
                "https://oci.other.example",
                "https://hub.example",
                None,
                "control-tok",
            )
            .is_err()
        );
    }

    #[test]
    fn validate_publication_result_rejects_root_tag_topology_and_source_drift() {
        let request = test_request();
        let session = test_session("preparing");
        let valid = VerifiedPublicationResult {
            publication_id: session.publication_id.clone(),
            resource_version: "3".to_owned(),
            verified_release_root: request.release.oci.index.digest,
            root_index_digest: request.release.oci.index.digest,
            target_tag: request.target_tag.clone(),
            topology_digest: session.topology_digest,
            required_placement_count: session.required_placement_count,
            source_kind: "channel".to_owned(),
        };
        assert!(validate_publication_result(&request, &session, valid.clone()).is_ok());

        let mut bad_root = valid.clone();
        bad_root.verified_release_root = Sha256Digest::digest(b"wrong");
        assert!(validate_publication_result(&request, &session, bad_root).is_err());

        let mut bad_tag = valid.clone();
        bad_tag.target_tag = Some("beta".to_owned());
        assert!(validate_publication_result(&request, &session, bad_tag).is_err());

        let mut bad_topology = valid.clone();
        bad_topology.required_placement_count = 1;
        assert!(validate_publication_result(&request, &session, bad_topology).is_err());

        let mut bad_source = valid;
        bad_source.source_kind = "release".to_owned();
        assert!(validate_publication_result(&request, &session, bad_source).is_err());
    }

    #[test]
    fn ensure_publication_active_fails_when_cancelled() {
        let token = CancellationToken::new();
        assert!(ensure_publication_active(&token).is_ok());
        token.cancel();
        assert!(ensure_publication_active(&token).is_err());
    }

    #[tokio::test]
    async fn publish_verified_aborts_on_confirmation_hash_drift() {
        let mut drifted = test_session("preparing");
        drifted.confirmation_hash = Sha256Digest::digest(b"mutated");
        let hook = ScriptedHook {
            begin_result: test_session("preparing"),
            get_results: Mutex::new(VecDeque::from([Ok(drifted)])),
            commit_results: Mutex::new(VecDeque::new()),
            calls: Mutex::new(Vec::new()),
        };
        let err = publish_verified(&hook, &test_request(), &CancellationToken::new())
            .await
            .expect_err("confirmation hash drift must fail");
        assert!(err.to_string().contains("confirmation hash"));
        assert_eq!(*hook.calls.lock().unwrap(), ["begin", "get", "abort"]);
    }

    #[tokio::test]
    async fn publish_verified_recovers_when_commit_failed_after_hub_became_ready() {
        let request = test_request();
        let preparing = test_session("preparing");
        let ready = test_session("ready");
        let expected_result = VerifiedPublicationResult {
            publication_id: ready.publication_id.clone(),
            resource_version: "3".to_owned(),
            verified_release_root: request.release.oci.index.digest,
            root_index_digest: request.release.oci.index.digest,
            target_tag: request.target_tag.clone(),
            topology_digest: ready.topology_digest,
            required_placement_count: ready.required_placement_count,
            source_kind: "channel".to_owned(),
        };
        let hook = ScriptedHook {
            begin_result: preparing.clone(),
            get_results: Mutex::new(VecDeque::from([Ok(preparing), Ok(ready)])),
            commit_results: Mutex::new(VecDeque::from([
                Err(anyhow::anyhow!("transient transport drop")),
                Ok(expected_result.clone()),
            ])),
            calls: Mutex::new(Vec::new()),
        };
        let recovered = publish_verified(&hook, &request, &CancellationToken::new())
            .await
            .expect("ready publication must recover without aborting");
        assert_eq!(
            recovered.verified_release_root,
            expected_result.verified_release_root
        );
        assert_eq!(
            *hook.calls.lock().unwrap(),
            ["begin", "get", "commit", "get", "commit"]
        );
    }

    #[tokio::test]
    async fn publish_verified_rejects_already_aborted_session() {
        let hook = ScriptedHook {
            begin_result: test_session("preparing"),
            get_results: Mutex::new(VecDeque::from([Ok(test_session("aborted"))])),
            commit_results: Mutex::new(VecDeque::new()),
            calls: Mutex::new(Vec::new()),
        };
        let err = publish_verified(&hook, &test_request(), &CancellationToken::new())
            .await
            .expect_err("already aborted publication must fail");
        assert!(err.to_string().contains("already aborted"));
        assert_eq!(*hook.calls.lock().unwrap(), ["begin", "get"]);
    }
}

