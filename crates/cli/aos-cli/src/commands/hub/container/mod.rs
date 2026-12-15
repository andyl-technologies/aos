//! Hub OCI container administration commands.
//!
//! Container inventory, provenance, retention, and garbage collection are
//! dispatched through their own bounded Connect service rather than the broad
//! Hub topology surface.

mod gc;
mod lifecycle;
mod purge_fence;
mod repository;
mod tags;
mod untracked;

use anyhow::Result;

use aos_cli_ui::output::Printer;
use aos_hub_client::hub_rpc as Method;
use aos_hub_client::{HubClient, hub_types};

use crate::cli::{
    HubAccessArgs, HubContainerCmd, HubContainerLayerCmd, HubContainerManifestCmd,
    HubContainerPlatformCmd, HubContainerReferrerCmd,
};

use super::{container_hub_client, topology_read};

/// Runs one Hub container-administration command.
///
/// # Errors
///
/// Returns an error when command inputs are incomplete, a reviewed mutation
/// fails validation, or the Hub rejects the Connect request.
pub(crate) async fn run(printer: &Printer, command: &HubContainerCmd) -> Result<()> {
    match command {
        HubContainerCmd::Repository { command } => repository::run(printer, command).await,
        HubContainerCmd::Tag { command } => tags::run(printer, command).await,
        HubContainerCmd::Manifest { command } => manifest(printer, command).await,
        HubContainerCmd::Platform { command } => platform(printer, command).await,
        HubContainerCmd::Layer { command } => layer(printer, command).await,
        HubContainerCmd::Referrer { command } => referrer(printer, command).await,
        HubContainerCmd::Publication { command } => lifecycle::publication(printer, command).await,
        HubContainerCmd::Provenance { command } => lifecycle::provenance(printer, command).await,
        HubContainerCmd::Retention { command } => lifecycle::retention(printer, command).await,
        HubContainerCmd::Gc { command } => gc::run(printer, command).await,
        HubContainerCmd::Namespace { command } => lifecycle::namespace(printer, command).await,
    }
}

pub(super) async fn client(access: &HubAccessArgs) -> Result<HubClient> {
    container_hub_client(access).await
}

pub(super) fn apply_request(
    plan_id: &str,
    idempotency_key: &str,
    confirmation_hash: &str,
) -> hub_types::ApplyContainerMutationRequest {
    hub_types::ApplyContainerMutationRequest {
        plan_id: plan_id.into(),
        idempotency_key: idempotency_key.into(),
        confirmation_hash: confirmation_hash.into(),
    }
}

fn get_container_platform_request(
    registry: String,
    repository: String,
    root_digest: String,
    selector: &str,
    os_version: Option<&str>,
    os_features: Vec<String>,
) -> Result<hub_types::GetContainerPlatformRequest> {
    let (operating_system, architecture, variant) = parse_platform(selector)?;
    Ok(hub_types::GetContainerPlatformRequest {
        registry,
        repository,
        root_digest,
        operating_system,
        architecture,
        variant,
        os_version: os_version.unwrap_or_default().to_string(),
        os_features,
    })
}

async fn manifest(printer: &Printer, command: &HubContainerManifestCmd) -> Result<()> {
    let HubContainerManifestCmd::Show {
        access,
        registry,
        repository,
        reference,
    } = command;
    let client = client(access).await?;
    if reference.starts_with("sha256:") {
        topology_read::<_, hub_types::ContainerManifestResponse>(
            printer,
            &client,
            Method::GetContainerManifest,
            &hub_types::GetContainerManifestRequest {
                registry: registry.clone(),
                repository: repository.clone(),
                digest: reference.clone(),
            },
        )
        .await
    } else {
        topology_read::<_, hub_types::ContainerTagResolutionResponse>(
            printer,
            &client,
            Method::ResolveContainerTag,
            &hub_types::ResolveContainerTagRequest {
                registry: registry.clone(),
                repository: repository.clone(),
                tag: reference.clone(),
                operating_system: String::new(),
                architecture: String::new(),
                variant: String::new(),
                os_version: String::new(),
                os_features: Vec::new(),
            },
        )
        .await
    }
}

fn parse_platform(value: &str) -> Result<(String, String, String)> {
    let parts = value.split('/').collect::<Vec<_>>();
    anyhow::ensure!(
        matches!(parts.as_slice(), [_, _] | [_, _, _]) && parts.iter().all(|part| !part.is_empty()),
        "platform must be OS/ARCHITECTURE[/VARIANT]"
    );
    Ok((
        parts[0].into(),
        parts[1].into(),
        parts.get(2).copied().unwrap_or_default().into(),
    ))
}

async fn platform(printer: &Printer, command: &HubContainerPlatformCmd) -> Result<()> {
    match command {
        HubContainerPlatformCmd::List {
            access,
            registry,
            repository,
            reference,
            pagination,
        } => {
            let client = client(access).await?;
            topology_read::<_, hub_types::ListContainerPlatformsResponse>(
                printer,
                &client,
                Method::ListContainerPlatforms,
                &hub_types::ListContainerPlatformsRequest {
                    registry: registry.clone(),
                    repository: repository.clone(),
                    root_digest: reference.clone(),
                    page_size: pagination.page_size.unwrap_or_default(),
                    page_token: pagination.page_token.clone().unwrap_or_default(),
                },
            )
            .await
        }
        HubContainerPlatformCmd::Show {
            access,
            registry,
            repository,
            reference,
            platform,
            os_version,
            os_features,
        } => {
            let client = client(access).await?;
            topology_read::<_, hub_types::ContainerPlatformResponse>(
                printer,
                &client,
                Method::GetContainerPlatform,
                &get_container_platform_request(
                    registry.clone(),
                    repository.clone(),
                    reference.clone(),
                    platform,
                    os_version.as_deref(),
                    os_features.clone(),
                )?,
            )
            .await
        }
    }
}

async fn layer(printer: &Printer, command: &HubContainerLayerCmd) -> Result<()> {
    match command {
        HubContainerLayerCmd::List {
            access,
            registry,
            repository,
            reference,
            platform,
            os_version,
            os_features,
            pagination,
        } => {
            let client = client(access).await?;
            let manifest_digest = if let Some(platform) = platform {
                client
                    .call_topology(
                        Method::GetContainerPlatform,
                        &get_container_platform_request(
                            registry.clone(),
                            repository.clone(),
                            reference.clone(),
                            platform,
                            os_version.as_deref(),
                            os_features.clone(),
                        )?,
                    )
                    .await?
                    .platform
                    .ok_or_else(|| anyhow::anyhow!("Hub returned no container platform"))?
                    .manifest_digest
            } else {
                reference.clone()
            };
            topology_read::<_, hub_types::ListContainerLayersResponse>(
                printer,
                &client,
                Method::ListContainerLayers,
                &hub_types::ListContainerLayersRequest {
                    registry: registry.clone(),
                    repository: repository.clone(),
                    manifest_digest,
                    page_size: pagination.page_size.unwrap_or_default(),
                    page_token: pagination.page_token.clone().unwrap_or_default(),
                    root_digest: reference.clone(),
                },
            )
            .await
        }
        HubContainerLayerCmd::Show {
            access,
            registry,
            repository,
            root,
            manifest,
            digest,
        } => {
            let client = client(access).await?;
            topology_read::<_, hub_types::ContainerLayerResponse>(
                printer,
                &client,
                Method::GetContainerLayer,
                &hub_types::GetContainerLayerRequest {
                    registry: registry.clone(),
                    repository: repository.clone(),
                    manifest_digest: manifest.clone(),
                    digest: digest.clone(),
                    root_digest: root.clone(),
                },
            )
            .await
        }
    }
}

async fn referrer(printer: &Printer, command: &HubContainerReferrerCmd) -> Result<()> {
    let HubContainerReferrerCmd::List {
        access,
        registry,
        repository,
        subject,
        artifact_type,
        pagination,
    } = command;
    let client = client(access).await?;
    topology_read::<_, hub_types::ListContainerReferrersResponse>(
        printer,
        &client,
        Method::ListContainerReferrers,
        &hub_types::ListContainerReferrersRequest {
            registry: registry.clone(),
            repository: repository.clone(),
            subject_digest: subject.clone(),
            artifact_type: artifact_type.clone().unwrap_or_default(),
            page_size: pagination.page_size.unwrap_or_default(),
            page_token: pagination.page_token.clone().unwrap_or_default(),
        },
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::tags::plan_unset_container_tag_request;
    use super::untracked::repair_untracked_apply_request;
    use super::{get_container_platform_request, parse_platform};

    #[test]
    fn platform_selector_is_exact() {
        assert_eq!(
            parse_platform("linux/amd64").unwrap(),
            ("linux".into(), "amd64".into(), String::new())
        );
        assert_eq!(
            parse_platform("linux/arm64/v8").unwrap(),
            ("linux".into(), "arm64".into(), "v8".into())
        );
        assert!(parse_platform("linux").is_err());
        assert!(parse_platform("linux//v8").is_err());
        assert!(parse_platform("linux/arm64/v8/extra").is_err());
    }

    #[test]
    fn manual_tag_unset_request_preserves_both_cas_inputs() {
        let request = plan_unset_container_tag_request(
            "andyl/main".to_string(),
            "aos".to_string(),
            "manual".to_string(),
            "7".to_string(),
            "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc".to_string(),
            "unset-retry".to_string(),
        );

        assert_eq!(request.expected_resource_version, "7");
        assert_eq!(
            request.expected_digest,
            "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
        );
        assert_eq!(request.idempotency_key, "unset-retry");
    }

    #[test]
    fn complete_platform_request_preserves_ordered_oci_identity() {
        let request = get_container_platform_request(
            "andyl/main".to_string(),
            "aos".to_string(),
            "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
            "windows/amd64",
            Some("10.0.20348.2402"),
            vec!["win32k".to_string(), "containers".to_string()],
        )
        .unwrap();

        assert_eq!(request.operating_system, "windows");
        assert_eq!(request.architecture, "amd64");
        assert_eq!(request.os_version, "10.0.20348.2402");
        assert_eq!(request.os_features, ["win32k", "containers"]);
    }

    #[test]
    fn untracked_repair_apply_preserves_review_and_cas_identity() {
        let request = repair_untracked_apply_request(
            "repair-plan",
            "repair-apply-key",
            "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "1".to_string(),
        );

        assert_eq!(request.plan_id, "repair-plan");
        assert_eq!(request.idempotency_key, "repair-apply-key");
        assert_eq!(
            request.confirmation_hash,
            "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        );
        assert_eq!(request.expected_resource_version, "1");
    }
}
