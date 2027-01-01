//! Verified Hub-coordinated OCI container publication lifecycle.

mod hub_hook;
#[cfg(test)]
mod tests;

use std::path::Path;

use anyhow::{Context, Result, ensure};
use aos_cli_ui::output::Printer;
use aos_hub_client::HubClient;
use aos_oci::{
    PlatformSelector, PreparedLayout, PushOptions, RegistryClient, RegistryReference,
    ReleaseGraphPushResult, VerifiedPublicationRequest, prepare_layout,
};
use aos_oci_types::{
    ContainerRelease, ManifestReference, RepositoryName, Sha256Digest,
    definition_attribute_matches_image,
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

#[cfg(test)]
use aos_hub_client::hub_types;
#[cfg(test)]
use aos_oci::{
    VerifiedPublicationCommit, VerifiedPublicationHook, VerifiedPublicationResult,
    VerifiedPublicationSession,
};
pub(super) use hub_hook::{HubPublicationAdapter, publish_verified};
#[cfg(test)]
use hub_hook::{
    ensure_publication_active, publication_result, publication_session, publication_topology,
    validate_publication_result,
};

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

struct ValidatedPublishPlan<'a> {
    reference: RegistryReference,
    immutable_reference: RegistryReference,
    registry_origin: String,
    hub_repository: RepositoryName,
    namespace: Option<&'a str>,
    release: ContainerRelease,
    staged: Option<aos_registry_format::staging::StageRecord>,
    target_tag: Option<String>,
    expected_tag_digest: Option<Sha256Digest>,
    mount_from: Vec<RepositoryName>,
    prepared: PreparedLayout,
}

struct ResolvedPublishAccess {
    control_origin: Option<String>,
    explicit_hub_token: Option<String>,
    stage_client: Option<aos_registry_authoring::registry::hub_stage::HubStageClient>,
    registry_client: RegistryClient,
}

#[cfg(unix)]
struct HubProfileDirectAuth {
    explicit_token: Option<String>,
}

#[cfg(unix)]
impl std::fmt::Debug for HubProfileDirectAuth {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("HubProfileDirectAuth([redacted])")
    }
}

#[cfg(unix)]
#[async_trait::async_trait]
impl aos_hub_client::DirectHubAuthentication for HubProfileDirectAuth {
    async fn authenticate(
        &self,
        canonical_hub: &str,
    ) -> Result<HubClient, aos_transfer::direct_upload::DirectClientError> {
        crate::commands::auth::resolve_hub_client(
            Some(canonical_hub),
            self.explicit_token.as_deref(),
        )
        .await
        .map_err(|_| aos_transfer::direct_upload::DirectClientError::Denied)
    }
}

pub(super) async fn publish(input: PublishInput<'_>, printer: &Printer) -> Result<()> {
    let plan = validate_publish_plan(&input)?;
    let access = resolve_publish_access(&input, &plan).await?;

    let cancellation = CancellationToken::new();
    let signal = cancellation_on_signal(cancellation.clone());
    let graph =
        match upload_release_graph(&plan, &access.registry_client, &cancellation, printer).await {
            Ok(graph) => graph,
            Err(error) => {
                signal.abort();
                return Err(error);
            }
        };

    if input.stage_only || plan.staged.is_some() {
        signal.abort();
        return render_staged_publish_output(
            &input,
            &plan,
            &graph,
            access.stage_client.as_ref(),
            printer,
        )
        .await;
    }

    let result = finalize_verified_publication(
        &input,
        plan,
        &graph,
        access.control_origin.as_deref(),
        access.explicit_hub_token.as_deref(),
        &cancellation,
        printer,
    )
    .await;
    signal.abort();
    result
}

fn validate_publish_plan<'a>(input: &PublishInput<'a>) -> Result<ValidatedPublishPlan<'a>> {
    validate_definition_name(input.name)?;
    let reference = parse_registry_reference(input.reference)?;
    if input.registry.is_empty() || input.registry.len() > 255 {
        return Err(CliError::invalid_argument(
            "--registry must contain 1..255 bytes",
        ));
    }
    if input.idempotency_key.is_empty() || input.idempotency_key.len() > 120 {
        return Err(CliError::invalid_argument(
            "--idempotency-key must contain 1..120 bytes",
        ));
    }
    if input.stage_only && input.registry_stage.is_none() {
        return Err(CliError::invalid_argument(
            "--stage-only requires --registry-stage with a real prepared candidate",
        ));
    }

    // A destination under the registry's own slug addresses the registry OCI
    // namespace of an instance-owned route. Distribution transfers keep the
    // full wire name; the Hub tracks the registry-local remainder.
    let (hub_repository, namespace) =
        split_registry_namespace(reference.repository(), input.registry);
    let release_bytes = read_release_sidecar(input.release_path)?;
    let release = ContainerRelease::from_canonical_json(&release_bytes)
        .context("validating signed container release sidecar")?;
    ensure!(
        release.identity.image == input.name,
        "signed release image '{}' does not match definition '{}'",
        release.identity.image,
        input.name
    );
    ensure!(
        definition_attribute_matches_image(&release.nix.definition.attribute, input.name),
        "signed release Nix attribute '{}' does not match container definition '{}'",
        release.nix.definition.attribute,
        input.name
    );
    validate_signature_input(input.signature_input_path, &release)?;

    let staged = input
        .registry_stage
        .map(|path| {
            load_validated_stage(
                path,
                input.registry,
                input.release_layout,
                hub_repository.as_str(),
                &release,
            )
        })
        .transpose()?;

    let (target_tag, expected_tag_digest) = validate_tag_cas_inputs(
        &reference,
        &release,
        input.expected_tag_resource_version,
        input.expected_tag_digest,
    )?;

    let mount_from = parse_mount_sources(input.mount_from, &reference)?;
    ensure!(
        input.release_layout.exists(),
        "signed release layout does not exist: {}",
        input.release_layout.display()
    );
    let prepared = prepare_layout(input.release_layout).with_context(|| {
        format!(
            "opening signed release layout {}",
            input.release_layout.display()
        )
    })?;
    let immutable_reference = RegistryReference::parse(&format!(
        "{}/{}@{}",
        reference.authority(),
        reference.repository(),
        release.oci.index.digest
    ))?;
    let default_registry_origin = immutable_reference.default_origin()?.to_string();
    let registry_origin = input
        .registry_origin
        .map(str::to_owned)
        .unwrap_or(default_registry_origin);

    Ok(ValidatedPublishPlan {
        reference,
        immutable_reference,
        registry_origin,
        hub_repository,
        namespace,
        release,
        staged,
        target_tag,
        expected_tag_digest,
        mount_from,
        prepared,
    })
}

fn load_validated_stage(
    path: &Path,
    registry: &str,
    release_layout: &Path,
    hub_repository: &str,
    release: &ContainerRelease,
) -> Result<aos_registry_format::staging::StageRecord> {
    let bytes = read_bounded_json_file_with_limit(
        path,
        "registry stage record",
        aos_registry_format::staging::wire::MAX_DECODED_REVISION_BYTES as u64,
    )?;
    let record: aos_registry_format::staging::StageRecord = serde_json::from_slice(&bytes)?;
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
    let graph = aos_registry_authoring::registry::container_stage::prepare_container_stage(
        release_layout,
        hub_repository,
        release,
    )?;
    ensure!(
        record.revision.container.as_ref() == Some(&graph),
        "registry stage does not retain this exact complete OCI graph and repository"
    );
    Ok(record)
}

fn validate_tag_cas_inputs(
    reference: &RegistryReference,
    release: &ContainerRelease,
    expected_tag_resource_version: Option<&str>,
    expected_tag_digest: Option<&str>,
) -> Result<(Option<String>, Option<Sha256Digest>)> {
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
    Ok((target_tag, expected_tag_digest))
}

async fn resolve_publish_access(
    input: &PublishInput<'_>,
    plan: &ValidatedPublishPlan<'_>,
) -> Result<ResolvedPublishAccess> {
    let explicit_hub_token = crate::commands::auth::resolve_hub_token(input.token);
    let explicit_registry_token = input.registry_token.filter(|value| !value.is_empty());

    // Only prepare/refresh Hub profile credentials before OCI upload when we
    // actually need them up front (staged candidate upsert, or implicit
    // registry authentication via Hub). When the caller supplied an explicit
    // `--registry-token` / `AOS_REGISTRY_TOKEN` without a stage upsert, avoid
    // calling `prepare_hub_access` beforehand so profile refresh cannot rotate
    // a token out from under an already-captured `AOS_REGISTRY_TOKEN`.
    let needs_upfront_hub = plan.staged.is_some() || explicit_registry_token.is_none();
    let control_access = if needs_upfront_hub {
        crate::commands::auth::prepare_hub_access(input.hub, explicit_hub_token.as_deref()).await?;
        let (control_origin, control_token) =
            crate::commands::auth::resolve_access(input.hub, explicit_hub_token.as_deref())?;
        let control_token = control_token.context(
            "verified publication requires an authenticated Hub profile or explicit --token",
        )?;
        Some((control_origin, control_token))
    } else {
        None
    };

    let control_origin = match &control_access {
        Some((origin, _)) => Some(origin.clone()),
        None if !input.stage_only => input.hub.map(str::to_owned).or_else(|| {
            crate::commands::auth::list_profiles()
                .ok()
                .and_then(|inventory| inventory.active_origin)
        }),
        None => None,
    };

    let stage_client = if let Some(record) = &plan.staged {
        let (control_origin, control_token) = control_access
            .as_ref()
            .context("registry stage requires authenticated Hub access")?;
        let client = aos_registry_authoring::registry::hub_stage::HubStageClient::connect(
            control_origin,
            input.registry,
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

    let registry_client = match explicit_registry_token {
        Some(token) => RegistryClient::new(
            &plan.immutable_reference,
            Some(&plan.registry_origin),
            Some(token.to_owned()),
        )?,
        None => {
            let (control_origin, control_token) = control_access.as_ref().context(
                "staging requires --registry-token or authenticated Hub access for the registry's OCI origin",
            )?;
            let advertised_oci_origin = if same_http_origin(&plan.registry_origin, control_origin)?
            {
                None
            } else {
                let hub_client = HubClient::connect_with_token(control_origin, control_token)?;
                hub_client
                    .call_topology(
                        aos_hub_client::hub_rpc::GetRegistry,
                        &aos_hub_api::GetRegistryRequest {
                            slug: input.registry.to_owned(),
                        },
                    )
                    .await
                    .with_context(|| {
                        format!(
                            "querying Hub registry '{}' OCI Distribution origin",
                            input.registry
                        )
                    })?
                    .registry
                    .map(|registry| registry.oci_distribution_origin)
                    .filter(|origin| !origin.is_empty())
            };
            let _ = publication_registry_token(
                &plan.registry_origin,
                control_origin,
                advertised_oci_origin.as_deref(),
                None,
                control_token,
            )?;
            let provider_origin = control_origin.clone();
            let provider_explicit_token = explicit_hub_token.clone();
            RegistryClient::with_credential_provider(
                &plan.immutable_reference,
                Some(&plan.registry_origin),
                move || {
                    let origin = provider_origin.clone();
                    let explicit = provider_explicit_token.clone();
                    async move {
                        crate::commands::auth::prepare_hub_access(
                            Some(&origin),
                            explicit.as_deref(),
                        )
                        .await?;
                        let (_, token) = crate::commands::auth::resolve_access(
                            Some(&origin),
                            explicit.as_deref(),
                        )?;
                        Ok(token)
                    }
                },
            )?
        }
    };

    #[cfg(unix)]
    let registry_client = {
        let mut direct_options = input.direct.options();
        if direct_options.authentication.is_none() && control_origin.is_some() {
            direct_options.authentication = Some(std::sync::Arc::new(HubProfileDirectAuth {
                explicit_token: explicit_hub_token.clone(),
            }));
        }
        let mut client = registry_client.with_direct_upload_options(direct_options);
        if let Some(control_origin) = &control_origin {
            client = client.with_direct_control_origin(control_origin, None)?;
        }
        client
    };

    Ok(ResolvedPublishAccess {
        control_origin,
        explicit_hub_token,
        stage_client,
        registry_client,
    })
}

async fn upload_release_graph(
    plan: &ValidatedPublishPlan<'_>,
    registry_client: &RegistryClient,
    cancellation: &CancellationToken,
    printer: &Printer,
) -> Result<ReleaseGraphPushResult> {
    let (events, reporter) = progress_reporter(
        printer,
        if plan.staged.is_some() {
            "Staging"
        } else {
            "Publishing"
        },
    );
    let options = PushOptions {
        source: plan.prepared.root().to_path_buf(),
        // Complete release publication is platform-independent. This field is
        // unused by push_release_graph and remains part of the generic upload
        // options only for checkpoint/progress compatibility.
        platform: PlatformSelector::native(),
        state_directory: upload_state_directory(&plan.immutable_reference)?,
        chunk_bytes: 4 * 1024 * 1024,
        cancellation: cancellation.clone(),
        events,
    };

    let graph = if let Some(record) = &plan.staged {
        upload_staged_release_graph(plan, record, registry_client, &options).await
    } else {
        registry_client
            .push_release_graph(
                &plan.immutable_reference,
                &options,
                &plan.release,
                &plan.mount_from,
            )
            .await
    };

    drop(options);
    finish_reporter(reporter).await?;
    graph
}

async fn upload_staged_release_graph(
    plan: &ValidatedPublishPlan<'_>,
    record: &aos_registry_format::staging::StageRecord,
    registry_client: &RegistryClient,
    options: &PushOptions,
) -> Result<ReleaseGraphPushResult> {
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
        plan.prepared.root(),
        container,
        &object_directory,
    )?;
    aos_registry_authoring::registry::container_stage::upload_container_stage_with_client(
        &record.revision,
        &object_directory,
        &plan.registry_origin,
        plan.namespace,
        registry_client,
        options,
        &plan.mount_from,
    )
    .await
}

async fn render_staged_publish_output(
    input: &PublishInput<'_>,
    plan: &ValidatedPublishPlan<'_>,
    graph: &ReleaseGraphPushResult,
    stage_client: Option<&aos_registry_authoring::registry::hub_stage::HubStageClient>,
    printer: &Printer,
) -> Result<()> {
    let stage = match stage_client {
        Some(client) => Some(
            client
                .show(
                    &plan
                        .staged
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
        "name": input.name,
        "reference": plan.reference.to_string(),
        "registry": input.registry,
        "release": plan.release.identity.release,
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
    Ok(())
}

async fn finalize_verified_publication(
    input: &PublishInput<'_>,
    plan: ValidatedPublishPlan<'_>,
    graph: &ReleaseGraphPushResult,
    control_origin: Option<&str>,
    explicit_hub_token: Option<&str>,
    cancellation: &CancellationToken,
    printer: &Printer,
) -> Result<()> {
    let hub_target = control_origin.or(input.hub);
    crate::commands::auth::prepare_hub_access(hub_target, explicit_hub_token).await?;
    let (resolved_origin, control_token) =
        crate::commands::auth::resolve_access(hub_target, explicit_hub_token)?;
    let control_token = control_token
        .context("verified publication finalization requires authenticated Hub control access")?;
    let hub_client = HubClient::connect_with_token(&resolved_origin, &control_token)?;

    let target_kind = if plan.target_tag.is_none()
        || plan.target_tag.as_deref() == Some(plan.release.identity.release.as_str())
    {
        "release"
    } else {
        "channel"
    };
    let request = VerifiedPublicationRequest {
        registry: input.registry.to_string(),
        repository: plan.hub_repository,
        release: plan.release,
        target_kind: target_kind.to_string(),
        target_tag: plan.target_tag,
        expected_tag_version: input.expected_tag_resource_version.map(str::to_owned),
        expected_tag_digest: plan.expected_tag_digest,
        idempotency_key: input.idempotency_key.to_string(),
    };
    let adapter = HubPublicationAdapter { client: hub_client };
    let publication = publish_verified(&adapter, &request, cancellation)
        .await
        .context(
            "finalizing verified container publication; the canonical sidecar must already be committed and indexed through a signed AOS registry release",
        )?;

    ensure!(
        publication.root_index_digest == graph.root_index_digest,
        "Hub committed a different container index than the uploaded graph"
    );
    let response = json!({
        "schema": OUTPUT_SCHEMA,
        "operation": "publish",
        "name": input.name,
        "reference": plan.reference.to_string(),
        "registry": input.registry,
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
            publication.root_index_digest, plan.reference
        ));
    }
    Ok(())
}

pub(super) fn publication_registry_token(
    registry_origin: &str,
    control_origin: &str,
    advertised_oci_origin: Option<&str>,
    explicit_registry_token: Option<&str>,
    control_token: &str,
) -> Result<String> {
    if let Some(token) = explicit_registry_token.filter(|value| !value.is_empty()) {
        return Ok(token.to_string());
    }
    let trusted_control = same_http_origin(registry_origin, control_origin)?;
    let trusted_advertised = advertised_oci_origin
        .filter(|origin| !origin.is_empty())
        .map(|origin| same_http_origin(registry_origin, origin))
        .transpose()?
        .unwrap_or(false);
    ensure!(
        trusted_control || trusted_advertised,
        "OCI Distribution origin {registry_origin} differs from Hub control origin {control_origin}{}; provide a separate --registry-token",
        advertised_oci_origin
            .filter(|origin| !origin.is_empty())
            .map(|origin| format!(" and advertised OCI Distribution origin {origin}"))
            .unwrap_or_default()
    );
    Ok(control_token.to_string())
}
