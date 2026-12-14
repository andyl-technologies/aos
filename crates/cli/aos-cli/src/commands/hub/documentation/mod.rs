//! Handles hub documentation commands and their domain-specific request validation.

mod abilities;

use std::path::Path;

use crate::cli::{
    HubAccessArgs, HubDocumentationCmd, HubDocumentationReporterCmd,
    HubDocumentationReporterConfigureCmd, HubPaginationArgs,
};
use crate::commands::hub::client::hub_client;
use crate::commands::hub::mutation::{
    apply_topology_plan, topology_apply, topology_plan, topology_read,
};
use crate::commands::hub::output::print_hub_json;
use anyhow::{Context as _, Result};
use aos_cli_ui::output::{OutputMode, Printer};
use aos_core::Sha256Digest;
use aos_hub_client::{hub_rpc as HubTopologyMethod, hub_types};

use abilities::{DocumentationReportArgs, documentation_abilities, documentation_report};

/// Handles the hub documentation command family through the public API.
///
/// # Errors
///
/// Returns an error if request validation, credential resolution, or a hub API call fails.
pub(super) async fn documentation(printer: &Printer, command: &HubDocumentationCmd) -> Result<()> {
    match command {
        HubDocumentationCmd::Abilities {
            access,
            registry,
            release,
            platform,
        } => {
            documentation_abilities(
                printer,
                access,
                registry,
                release.as_deref(),
                platform.as_deref(),
            )
            .await
        }
        HubDocumentationCmd::Report {
            access,
            transaction,
            outputs,
            expected_digest,
            registry,
            release,
            package,
            version,
            platform,
            deployment,
            sequence,
            reporter_resource_version,
            valid_for_seconds,
        } => {
            documentation_report(
                printer,
                DocumentationReportArgs {
                    access,
                    transaction,
                    outputs: outputs.as_deref(),
                    expected_digest: expected_digest.as_deref(),
                    registry,
                    release: release.as_deref(),
                    package,
                    version,
                    platform,
                    deployment,
                    sequence: *sequence,
                    reporter_resource_version: *reporter_resource_version,
                    valid_for_seconds: *valid_for_seconds,
                },
            )
            .await
        }
        HubDocumentationCmd::Search {
            access,
            query,
            registry,
            kind,
            pagination,
        } => {
            documentation_search(
                printer,
                access,
                query,
                registry,
                kind.as_deref(),
                pagination,
            )
            .await
        }
        HubDocumentationCmd::Package {
            access,
            package,
            registry,
            version,
            platform,
        } => {
            let response = fetch_documentation(
                access,
                registry,
                package,
                version.as_deref(),
                platform.as_deref(),
            )
            .await?;
            print_documentation_response(printer, &response)
        }
        HubDocumentationCmd::Option {
            access,
            package,
            registry,
            version,
            platform,
            prefix,
            owner,
            option_type,
            extensible,
            pagination,
        } => {
            documentation_option(
                printer,
                DocumentationOptionArgs {
                    access,
                    package,
                    registry,
                    version: version.as_deref(),
                    platform: platform.as_deref(),
                    prefix: prefix.as_deref(),
                    owner: owner.as_deref(),
                    option_type: option_type.as_deref(),
                    extensible: *extensible,
                    pagination,
                },
            )
            .await
        }
        HubDocumentationCmd::Compare {
            access,
            package,
            registry,
            from,
            to,
            platform,
        } => documentation_compare(printer, access, package, registry, from, to, platform).await,
        HubDocumentationCmd::Fetch {
            access,
            package,
            registry,
            version,
            platform,
            output,
        } => {
            documentation_fetch(
                printer,
                access,
                package,
                registry,
                version.as_deref(),
                platform.as_deref(),
                output,
            )
            .await
        }
        HubDocumentationCmd::Open {
            access,
            package,
            registry,
            version,
            platform,
        } => {
            documentation_open(
                printer,
                access,
                package,
                registry,
                version.as_deref(),
                platform.as_deref(),
            )
            .await
        }
        HubDocumentationCmd::Reporter { command } => documentation_reporter(printer, command).await,
    }
}

async fn documentation_search(
    printer: &Printer,
    access: &HubAccessArgs,
    query: &str,
    registry: &str,
    kind: Option<&str>,
    pagination: &HubPaginationArgs,
) -> Result<()> {
    let client = hub_client(&access.hub, access.token.as_deref()).await?;
    topology_read::<_, hub_types::SearchPackageDocumentationResponse>(
        printer,
        &client,
        HubTopologyMethod::SearchPackageDocumentation,
        &hub_types::SearchPackageDocumentationRequest {
            registry: registry.to_owned(),
            query: query.to_owned(),
            kind: kind.unwrap_or_default().to_owned(),
            page_size: pagination.page_size.unwrap_or_default(),
            page_token: pagination.page_token.clone().unwrap_or_default(),
        },
    )
    .await
}

struct DocumentationOptionArgs<'a> {
    access: &'a HubAccessArgs,
    package: &'a str,
    registry: &'a str,
    version: Option<&'a str>,
    platform: Option<&'a str>,
    prefix: Option<&'a str>,
    owner: Option<&'a str>,
    option_type: Option<&'a str>,
    extensible: Option<bool>,
    pagination: &'a HubPaginationArgs,
}

async fn documentation_option(printer: &Printer, args: DocumentationOptionArgs<'_>) -> Result<()> {
    let client = hub_client(&args.access.hub, args.access.token.as_deref()).await?;
    topology_read::<_, hub_types::ListPackageOptionsResponse>(
        printer,
        &client,
        HubTopologyMethod::ListPackageOptions,
        &hub_types::ListPackageOptionsRequest {
            registry: args.registry.to_owned(),
            package: args.package.to_owned(),
            version: args.version.unwrap_or_default().to_owned(),
            platform: args.platform.unwrap_or_default().to_owned(),
            prefix: args.prefix.unwrap_or_default().to_owned(),
            owner: args.owner.unwrap_or_default().to_owned(),
            r#type: args.option_type.unwrap_or_default().to_owned(),
            extensible: args.extensible,
            page_size: args.pagination.page_size.unwrap_or_default(),
            page_token: args.pagination.page_token.clone().unwrap_or_default(),
        },
    )
    .await
}

async fn documentation_compare(
    printer: &Printer,
    access: &HubAccessArgs,
    package: &str,
    registry: &str,
    from: &str,
    to: &str,
    platform: &str,
) -> Result<()> {
    let client = hub_client(&access.hub, access.token.as_deref()).await?;
    let response: hub_types::ComparePackageDocumentationResponse = client
        .call_topology(
            HubTopologyMethod::ComparePackageDocumentation,
            &hub_types::ComparePackageDocumentationRequest {
                registry: registry.to_owned(),
                package: package.to_owned(),
                from_version: from.to_owned(),
                to_version: to.to_owned(),
                platform: platform.to_owned(),
            },
        )
        .await?;
    let comparison: aos_module_docs::runtime::NativeComparison =
        serde_json::from_slice(&response.canonical_comparison_json)
            .context("Hub returned invalid native comparison JSON")?;
    anyhow::ensure!(
        comparison.schema == "aos.module.documentation.comparison"
            && comparison.package == package
            && comparison.from_version == from
            && comparison.to_version == to
            && comparison.platform == platform,
        "Hub comparison differs from the selected native coordinates"
    );
    let comparison = serde_json::to_value(comparison)?;
    if print_hub_json(printer, "documentation_comparison", comparison.clone()) {
        return Ok(());
    }
    println!("{}", serde_json::to_string_pretty(&comparison)?);
    Ok(())
}

async fn documentation_fetch(
    printer: &Printer,
    access: &HubAccessArgs,
    package: &str,
    registry: &str,
    version: Option<&str>,
    platform: Option<&str>,
    output: &Path,
) -> Result<()> {
    let response = fetch_documentation(access, registry, package, version, platform).await?;
    verify_documentation_response(&response)?;
    let output_path = output.to_path_buf();
    let canonical_json = response.canonical_json;
    tokio::task::spawn_blocking(move || {
        aos_fs::write_atomic(
            &output_path,
            &canonical_json,
            aos_fs::AtomicWriteOptions::new().mode(0o644),
        )
        .with_context(|| format!("writing {}", output_path.display()))
    })
    .await
    .context("documentation output writer task panicked")??;
    printer.success(&format!(
        "Wrote verified documentation to {}",
        output.display()
    ));
    Ok(())
}

async fn documentation_open(
    printer: &Printer,
    access: &HubAccessArgs,
    package: &str,
    registry: &str,
    version: Option<&str>,
    platform: Option<&str>,
) -> Result<()> {
    let response = fetch_documentation(access, registry, package, version, platform).await?;
    let identity = response
        .identity
        .as_ref()
        .context("Hub omitted package documentation identity")?;
    let (origin, _) =
        crate::commands::auth::resolve_access(access.hub.as_deref(), access.token.as_deref())?;
    verify_documentation_response(&response)?;
    let mut url = documentation_browser_url(
        &origin,
        registry,
        &identity.package,
        &identity.version,
        &identity.platform,
    )?;
    url.query_pairs_mut()
        .append_pair("release", &identity.release)
        .append_pair("digest", &identity.document_sha256);
    if print_hub_json(
        printer,
        "documentation_url",
        serde_json::json!({ "url": url.as_str() }),
    ) {
        return Ok(());
    }
    println!("{url}");
    Ok(())
}

async fn documentation_reporter(
    printer: &Printer,
    command: &HubDocumentationReporterCmd,
) -> Result<()> {
    match command {
        HubDocumentationReporterCmd::Configure { command } => match command {
            HubDocumentationReporterConfigureCmd::Plan {
                request,
                registry,
                deployment,
                principal_kind,
                principal,
                enabled,
                disabled,
                if_version,
            } => {
                let expected_resource_version = if_version
                    .as_deref()
                    .filter(|v| !v.is_empty() && *v != "absent")
                    .map(|v| {
                        v.parse::<u64>()
                            .context("--if-version must be an unsigned integer")
                    })
                    .transpose()?
                    .unwrap_or_default();
                let effective_enabled = if *disabled { false } else { *enabled };
                let client =
                    hub_client(&request.access.hub, request.access.token.as_deref()).await?;
                topology_plan(
                    printer,
                    &client,
                    HubTopologyMethod::PlanConfigureAbilityDeploymentReporter,
                    &hub_types::PlanConfigureAbilityDeploymentReporterRequest {
                        registry: registry.clone(),
                        deployment: deployment.clone(),
                        principal_kind: principal_kind.clone(),
                        principal_ref: principal.clone(),
                        enabled: effective_enabled,
                        expected_resource_version,
                        idempotency_key: request.idempotency_key.clone(),
                    },
                    &request.idempotency_key,
                )
                .await
            }
            HubDocumentationReporterConfigureCmd::Apply(apply) => {
                let client = hub_client(&apply.access.hub, apply.access.token.as_deref()).await?;
                topology_apply::<_, hub_types::AbilityDeploymentReporter, _>(
                    printer,
                    &client,
                    HubTopologyMethod::ConfigureAbilityDeploymentReporter,
                    apply,
                    apply_topology_plan,
                )
                .await
            }
        },
        HubDocumentationReporterCmd::Overlay {
            access,
            registry,
            deployment,
            registry_commit,
            package,
            version,
            platform,
        } => {
            let client = hub_client(&access.hub, access.token.as_deref()).await?;
            topology_read::<_, hub_types::PackageAbilityDeploymentResponse>(
                printer,
                &client,
                HubTopologyMethod::GetPackageAbilityDeployment,
                &hub_types::GetPackageAbilityDeploymentRequest {
                    registry: registry.clone(),
                    deployment: deployment.clone(),
                    registry_commit: registry_commit.clone(),
                    package: package.clone(),
                    version: version.clone(),
                    platform: platform.clone(),
                },
            )
            .await
        }
    }
}

fn documentation_browser_url(
    origin: &str,
    registry: &str,
    package: &str,
    version: &str,
    platform: &str,
) -> Result<url::Url> {
    let registry_segments = registry.split('/').collect::<Vec<_>>();
    anyhow::ensure!(
        !registry_segments.is_empty()
            && registry_segments
                .iter()
                .all(|segment| !segment.is_empty() && *segment != "." && *segment != ".."),
        "registry refs contain non-empty canonical path segments"
    );

    let mut url = url::Url::parse(origin).context("parsing Hub URL")?;
    let mut path = url
        .path_segments_mut()
        .map_err(|_| anyhow::anyhow!("Hub URL cannot carry path segments"))?;
    path.extend(registry_segments);
    path.extend(["-", "docs", package, version, platform]);
    drop(path);

    Ok(url)
}

async fn fetch_documentation(
    access: &HubAccessArgs,
    registry: &str,
    package: &str,
    version: Option<&str>,
    platform: Option<&str>,
) -> Result<hub_types::GetPackageDocumentationResponse> {
    let response: hub_types::GetPackageDocumentationResponse =
        hub_client(&access.hub, access.token.as_deref())
            .await?
            .call_topology(
                HubTopologyMethod::GetPackageDocumentation,
                &hub_types::GetPackageDocumentationRequest {
                    registry: registry.to_string(),
                    package: package.to_string(),
                    version: version.unwrap_or_default().to_string(),
                    platform: platform.unwrap_or_default().to_string(),
                    release: String::new(),
                },
            )
            .await?;
    verify_documentation_response(&response)?;
    let identity = response
        .identity
        .as_ref()
        .context("Hub omitted package documentation identity")?;
    anyhow::ensure!(
        identity.package == package
            && version.is_none_or(|selected| selected == identity.version)
            && platform.is_none_or(|selected| selected == identity.platform),
        "Hub returned a different package documentation selection"
    );
    Ok(response)
}

fn verify_documentation_response(
    response: &hub_types::GetPackageDocumentationResponse,
) -> Result<aos_module_docs::runtime::RuntimeDocument> {
    let identity = response
        .identity
        .as_ref()
        .context("Hub omitted package documentation identity")?;
    anyhow::ensure!(
        identity.format == aos_module_docs::runtime::MODULE_DOCUMENTATION_SCHEMA
            && !identity.release.is_empty()
            && !identity.release_snapshot_id.is_empty()
            && matches!(identity.registry_commit.len(), 40 | 64)
            && identity
                .registry_commit
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit())
            && matches!(identity.verified_tag_oid.len(), 40 | 64)
            && identity
                .verified_tag_oid
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit())
            && response.canonical_json.len() as u64 == identity.document_size
            && Sha256Digest::of_bytes(&response.canonical_json)
                == Sha256Digest::parse(&identity.document_sha256)?
            && response.etag == identity.document_sha256,
        "Hub documentation identity does not match exact native bytes"
    );
    let document = aos_module_docs::runtime::RuntimeDocument::from_json(&response.canonical_json)?;
    document.verify_package_identity(&identity.package, &identity.version, &identity.platform)?;
    Ok(document)
}

fn print_documentation_response(
    printer: &Printer,
    response: &hub_types::GetPackageDocumentationResponse,
) -> Result<()> {
    let projection = verify_documentation_response(response)?;
    if printer.mode() == OutputMode::Json {
        printer.json(&serde_json::from_slice(&response.canonical_json)?);
    } else {
        print!("{}", projection.render_plain());
    }
    Ok(())
}

#[cfg(test)]
mod tests;
