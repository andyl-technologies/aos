//! Declarative Hub workflow orchestrator (`aos hub setup {plan, apply} -f <file.toml>`).
//!
//! Compiles a concise TOML specification covering an optional storage binding,
//! registry, placement, and delivery workflow into sequential reviewed Hub
//! `Plan*` / apply calls.
//!
//! # Specification format
//!
//! ```toml
//! [binding]
//! name = "primary"
//! org = "acme"                 # omit for an instance binding
//! kind = "deployment-r2"       # local-fs | s3 | r2 | deployment-r2
//! bucket_binding = "REGISTRY_BUCKET"
//!
//! [registry]
//! org = "acme"
//! name = "main"
//! visibility = "public"        # public | internal | private
//! trust_keys = []
//!
//! [placement]
//! name = "primary"
//! binding = "primary"
//! prefix = "acme/main"
//! kind = "complete"            # complete | shard | archive
//!
//! [delivery]
//! intent_file = "delivery-intent.json"
//! ```

use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result};
use aos_cli_ui::output::Printer;
use aos_hub_client::{HubClient, HubSurfaceRef, hub_rpc as HubTopologyMethod, hub_types};
use serde::{Deserialize, Serialize};

use crate::cli::HubSetupCmd;
use crate::commands::hub::client::hub_client;
use crate::commands::hub::mutation::{
    apply_registry_plan, apply_topology_plan, confirm_destructive, new_idempotency_key,
    topology_stable_id,
};
use crate::commands::hub::organization::organization_scope_key;
use crate::commands::hub::output::print_hub_json;
use crate::commands::input::read_bounded_file;

const MAX_SETUP_SPEC_BYTES: u64 = 512 * 1024;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct HubSetupSpec {
    #[serde(default)]
    binding: Option<SetupBindingSpec>,
    #[serde(default)]
    registry: Option<SetupRegistrySpec>,
    #[serde(default)]
    placement: Option<SetupPlacementSpec>,
    #[serde(default)]
    delivery: Option<SetupDeliverySpec>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct SetupBindingSpec {
    name: String,
    #[serde(default)]
    stable_id: Option<String>,
    #[serde(default)]
    org: Option<String>,
    kind: String,
    #[serde(default)]
    root: Option<String>,
    #[serde(default)]
    bucket: Option<String>,
    #[serde(default)]
    prefix: Option<String>,
    #[serde(default)]
    endpoint: Option<String>,
    #[serde(default)]
    region: Option<String>,
    #[serde(default)]
    access: Option<String>,
    #[serde(default)]
    bucket_binding: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct SetupRegistrySpec {
    org: String,
    #[serde(default)]
    project: String,
    name: String,
    #[serde(default = "default_visibility")]
    visibility: String,
    #[serde(default)]
    trust_keys: Vec<String>,
}

fn default_visibility() -> String {
    "public".to_string()
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct SetupPlacementSpec {
    #[serde(default)]
    surface: Option<String>,
    name: String,
    #[serde(default)]
    binding: Option<String>,
    prefix: String,
    #[serde(default = "default_placement_kind")]
    kind: String,
    #[serde(default = "default_desired_state")]
    desired_state: String,
    #[serde(default)]
    read_enabled: Option<bool>,
    #[serde(default)]
    read_order: i64,
}

fn default_placement_kind() -> String {
    "complete".to_string()
}

fn default_desired_state() -> String {
    "active".to_string()
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct SetupDeliverySpec {
    intent_file: PathBuf,
}

#[derive(Debug, Clone, Serialize)]
struct SetupStepOutcome {
    step: String,
    status: String,
    plan_id: Option<String>,
    confirmation_hash: Option<String>,
    detail: String,
}

/// Runs `aos hub setup {plan, apply} -f <file.toml>`.
///
/// # Errors
///
/// Returns an error if the setup file is invalid, confirmation is declined, or
/// any planned or applied Hub RPC fails.
pub(super) async fn setup(printer: &Printer, command: &HubSetupCmd) -> Result<()> {
    let (access, file, apply, yes) = match command {
        HubSetupCmd::Plan { access, file } => (access, file, false, false),
        HubSetupCmd::Apply { access, file, yes } => (access, file, true, *yes),
    };
    let spec = load_setup_spec(file)?;
    validate_setup_spec(&spec)?;
    if apply && !confirm_destructive(yes, "declarative Hub setup workflow")? {
        printer.info("declarative Hub setup cancelled");
        return Ok(());
    }

    let client = hub_client(&access.hub, access.token.as_deref()).await?;
    let base_dir = file.parent().unwrap_or_else(|| Path::new("."));
    let mut steps = Vec::new();

    if let Some(binding_spec) = &spec.binding {
        steps.push(run_binding_step(&client, binding_spec, apply).await?);
    }
    if let Some(registry_spec) = &spec.registry {
        steps.push(run_registry_step(&client, registry_spec, apply).await?);
    }
    if let Some(placement_spec) = &spec.placement {
        steps.push(run_placement_step(&client, &spec, placement_spec, apply).await?);
    }
    if let Some(delivery_spec) = &spec.delivery {
        steps.push(run_delivery_step(&client, base_dir, delivery_spec, apply).await?);
    }

    let mode = if apply { "apply" } else { "plan" };
    if print_hub_json(
        printer,
        "hub_setup",
        serde_json::json!({
            "mode": mode,
            "file": file.display().to_string(),
            "steps": steps,
        }),
    ) {
        return Ok(());
    }

    printer.header(&format!("Hub setup ({mode})"));
    for step in &steps {
        printer.plain(&format!(
            "  [{}] {}: {}",
            step.status, step.step, step.detail
        ));
    }
    Ok(())
}

fn load_setup_spec(path: &Path) -> Result<HubSetupSpec> {
    let bytes = read_bounded_file(path, MAX_SETUP_SPEC_BYTES, "hub setup specification")?;
    let text = std::str::from_utf8(&bytes)
        .with_context(|| format!("{} is not valid UTF-8", path.display()))?;
    toml::from_str(text).with_context(|| format!("parsing {}", path.display()))
}

fn validate_setup_spec(spec: &HubSetupSpec) -> Result<()> {
    anyhow::ensure!(
        spec.binding.is_some()
            || spec.registry.is_some()
            || spec.placement.is_some()
            || spec.delivery.is_some(),
        "setup specification must declare at least one of [binding], [registry], [placement], or [delivery]"
    );
    if let Some(placement) = &spec.placement {
        if placement.surface.is_none() && spec.registry.is_none() {
            anyhow::bail!("[placement] requires `surface` when [registry] is omitted");
        }
        if placement.binding.is_none() && spec.binding.is_none() {
            anyhow::bail!("[placement] requires `binding` when [binding] is omitted");
        }
    }
    Ok(())
}

fn build_binding_provider(spec: &SetupBindingSpec) -> Result<hub_types::binding_spec::Provider> {
    match spec.kind.as_str() {
        "local-fs" => Ok(hub_types::binding_spec::Provider::LocalFilesystem(
            hub_types::LocalFilesystemStorageProvider {
                root_path: spec
                    .root
                    .clone()
                    .context("[binding] kind=local-fs requires `root`")?,
            },
        )),
        "deployment-r2" => Ok(hub_types::binding_spec::Provider::DeploymentR2(
            hub_types::DeploymentR2StorageProvider {
                bucket_binding: spec
                    .bucket_binding
                    .clone()
                    .context("[binding] kind=deployment-r2 requires `bucket_binding`")?,
            },
        )),
        "s3" | "r2" => {
            let bucket = spec
                .bucket
                .clone()
                .context("[binding] kind=s3/r2 requires `bucket`")?;
            let endpoint_url = spec
                .endpoint
                .as_deref()
                .context("[binding] kind=s3/r2 requires `endpoint`")?;
            let region = spec
                .region
                .clone()
                .context("[binding] kind=s3/r2 requires `region`")?;
            let access_mode = spec
                .access
                .clone()
                .unwrap_or_else(|| "private".to_string());
            let parsed = url::Url::parse(endpoint_url).context("parsing [binding].endpoint")?;
            let host_text = parsed
                .host_str()
                .context("[binding].endpoint has no host")?;
            let ip_text = host_text
                .strip_prefix('[')
                .and_then(|value| value.strip_suffix(']'))
                .unwrap_or(host_text);
            let host = match ip_text.parse::<std::net::IpAddr>() {
                Ok(std::net::IpAddr::V4(address)) => {
                    hub_types::storage_endpoint::Host::Ipv4(address.octets().to_vec())
                }
                Ok(std::net::IpAddr::V6(address)) => {
                    hub_types::storage_endpoint::Host::Ipv6(address.octets().to_vec())
                }
                Err(_) => {
                    hub_types::storage_endpoint::Host::DnsName(host_text.to_ascii_lowercase())
                }
            };
            let endpoint = Some(hub_types::StorageEndpoint {
                scheme: parsed.scheme().to_string(),
                host: Some(host),
                port: u32::from(parsed.port_or_known_default().unwrap_or(443)),
            });
            if spec.kind == "s3" {
                Ok(hub_types::binding_spec::Provider::S3(
                    hub_types::S3StorageProvider {
                        bucket,
                        prefix: spec.prefix.clone().unwrap_or_default(),
                        endpoint,
                        signing_region: region,
                        access_mode,
                    },
                ))
            } else {
                Ok(hub_types::binding_spec::Provider::R2(
                    hub_types::R2StorageProvider {
                        bucket,
                        prefix: spec.prefix.clone().unwrap_or_default(),
                        endpoint,
                        signing_region: region,
                        access_mode,
                    },
                ))
            }
        }
        other => anyhow::bail!("unsupported [binding].kind '{other}'"),
    }
}

async fn run_binding_step(
    client: &HubClient,
    spec: &SetupBindingSpec,
    apply: bool,
) -> Result<SetupStepOutcome> {
    let owner_scope_key = organization_scope_key(client, spec.org.as_deref()).await?;
    let provider = build_binding_provider(spec)?;
    let plan_response: hub_types::TopologyPlanResponse = client
        .call_topology(
            HubTopologyMethod::PlanCreateBinding,
            &hub_types::PlanBindingMutationRequest {
                stable_id: topology_stable_id(spec.stable_id.as_deref(), "storage-binding"),
                owner_scope_key,
                spec: Some(hub_types::BindingSpec {
                    name: spec.name.clone(),
                    provider: Some(provider),
                }),
                idempotency_key: new_idempotency_key(),
                ..Default::default()
            },
        )
        .await?;
    let plan = plan_response
        .plan
        .context("Hub returned binding plan without payload")?;
    if !apply {
        return Ok(SetupStepOutcome {
            step: format!("binding:{}", spec.name),
            status: "planned".to_string(),
            plan_id: Some(plan.plan_id),
            confirmation_hash: Some(plan.confirmation_hash),
            detail: format!("kind={} ready to apply", spec.kind),
        });
    }
    let created: hub_types::BindingResponse = client
        .call_topology(
            HubTopologyMethod::CreateBinding,
            &hub_types::ApplyBindingMutationRequest {
                plan_id: plan.plan_id.clone(),
                idempotency_key: new_idempotency_key(),
                confirmation_hash: plan.confirmation_hash.clone(),
            },
        )
        .await?;
    let stable = created
        .binding
        .map(|b| b.stable_id)
        .unwrap_or_else(|| spec.name.clone());
    Ok(SetupStepOutcome {
        step: format!("binding:{}", spec.name),
        status: "applied".to_string(),
        plan_id: Some(plan.plan_id),
        confirmation_hash: Some(plan.confirmation_hash),
        detail: format!("created binding {stable}"),
    })
}

async fn run_registry_step(
    client: &HubClient,
    spec: &SetupRegistrySpec,
    apply: bool,
) -> Result<SetupStepOutcome> {
    let slug = if spec.project.is_empty() {
        format!("{}/{}", spec.org, spec.name)
    } else {
        format!("{}/{}/{}", spec.org, spec.project, spec.name)
    };
    let plan_response: hub_types::TopologyPlanResponse = client
        .call_topology(
            HubTopologyMethod::PlanCreateRegistry,
            &hub_types::PlanCreateRegistryRequest {
                org_slug: spec.org.clone(),
                project_path: spec.project.clone(),
                name: spec.name.clone(),
                visibility: spec.visibility.clone(),
                trust_keys: spec.trust_keys.clone(),
                expected_resource_version: String::new(),
                idempotency_key: new_idempotency_key(),
            },
        )
        .await?;
    let plan = plan_response
        .plan
        .context("Hub returned registry plan without payload")?;
    if !apply {
        return Ok(SetupStepOutcome {
            step: format!("registry:{slug}"),
            status: "planned".to_string(),
            plan_id: Some(plan.plan_id),
            confirmation_hash: Some(plan.confirmation_hash),
            detail: format!("visibility={} ready to apply", spec.visibility),
        });
    }
    let _created: hub_types::RegistryResponse = client
        .call_topology(
            HubTopologyMethod::CreateRegistry,
            &apply_registry_plan(&plan.plan_id, &new_idempotency_key(), &plan.confirmation_hash),
        )
        .await?;
    Ok(SetupStepOutcome {
        step: format!("registry:{slug}"),
        status: "applied".to_string(),
        plan_id: Some(plan.plan_id),
        confirmation_hash: Some(plan.confirmation_hash),
        detail: format!("created registry {slug}"),
    })
}

async fn run_placement_step(
    client: &HubClient,
    root: &HubSetupSpec,
    spec: &SetupPlacementSpec,
    apply: bool,
) -> Result<SetupStepOutcome> {
    let surface_text = match &spec.surface {
        Some(explicit) => explicit.clone(),
        None => {
            let registry = root
                .registry
                .as_ref()
                .context("[placement] requires `surface` when [registry] is omitted")?;
            if registry.project.is_empty() {
                format!("registry:{}/{}", registry.org, registry.name)
            } else {
                format!(
                    "registry:{}/{}/{}",
                    registry.org, registry.project, registry.name
                )
            }
        }
    };
    let binding_name = spec
        .binding
        .clone()
        .or_else(|| root.binding.as_ref().map(|b| b.name.clone()))
        .context("[placement] requires `binding`")?;
    let surface: HubSurfaceRef = surface_text.parse()?;
    let read_enabled = spec
        .read_enabled
        .unwrap_or_else(|| spec.kind != "archive");
    let plan_response: hub_types::TopologyPlanResponse = client
        .call_topology(
            HubTopologyMethod::PlanCreatePlacement,
            &hub_types::PlanCreatePlacementRequest {
                surface: Some(surface.to_message()),
                name: spec.name.clone(),
                binding_id: binding_name.clone(),
                prefix: spec.prefix.clone(),
                kind: spec.kind.clone(),
                desired_state: spec.desired_state.clone(),
                desired_read_enabled: Some(read_enabled),
                read_order: Some(spec.read_order),
                hash_range: None,
                requires_conditional_writes: false,
                expected_resource_version: String::new(),
                idempotency_key: new_idempotency_key(),
            },
        )
        .await?;
    let plan = plan_response
        .plan
        .context("Hub returned placement plan without payload")?;
    if !apply {
        return Ok(SetupStepOutcome {
            step: format!("placement:{surface_text}/{}", spec.name),
            status: "planned".to_string(),
            plan_id: Some(plan.plan_id),
            confirmation_hash: Some(plan.confirmation_hash),
            detail: format!("binding={binding_name} prefix={} ready to apply", spec.prefix),
        });
    }
    let _created: hub_types::PlacementResponse = client
        .call_topology(
            HubTopologyMethod::CreatePlacement,
            &apply_topology_plan(&plan.plan_id, &new_idempotency_key(), &plan.confirmation_hash),
        )
        .await?;
    Ok(SetupStepOutcome {
        step: format!("placement:{surface_text}/{}", spec.name),
        status: "applied".to_string(),
        plan_id: Some(plan.plan_id),
        confirmation_hash: Some(plan.confirmation_hash),
        detail: format!("created placement {} on {surface_text}", spec.name),
    })
}

async fn run_delivery_step(
    client: &HubClient,
    base_dir: &Path,
    spec: &SetupDeliverySpec,
    apply: bool,
) -> Result<SetupStepOutcome> {
    let intent_path = if spec.intent_file.is_absolute() {
        spec.intent_file.clone()
    } else {
        base_dir.join(&spec.intent_file)
    };
    let bytes = read_bounded_file(&intent_path, MAX_SETUP_SPEC_BYTES, "delivery intent")?;
    let intent: hub_types::DeliveryDestinationIntent =
        serde_json::from_slice(&bytes).with_context(|| {
            format!(
                "decoding DeliveryDestinationIntent from {}",
                intent_path.display()
            )
        })?;
    let plan_response: hub_types::TopologyPlanResponse = client
        .call_topology(
            HubTopologyMethod::PlanDeliveryDestination,
            &hub_types::PlanDeliveryDestinationRequest {
                intent: Some(intent),
                idempotency_key: new_idempotency_key(),
                expected_resource_version: String::new(),
            },
        )
        .await?;
    let plan = plan_response
        .plan
        .context("Hub returned delivery plan without payload")?;
    if !apply {
        return Ok(SetupStepOutcome {
            step: "delivery".to_string(),
            status: "planned".to_string(),
            plan_id: Some(plan.plan_id),
            confirmation_hash: Some(plan.confirmation_hash),
            detail: format!("intent={} ready to apply", intent_path.display()),
        });
    }
    let workflow: hub_types::DeliveryWorkflowResponse = client
        .call_topology(
            HubTopologyMethod::ApplyDeliveryDestination,
            &hub_types::ApplyDeliveryDestinationRequest {
                plan_id: plan.plan_id.clone(),
                confirmation_hash: plan.confirmation_hash.clone(),
                idempotency_key: new_idempotency_key(),
            },
        )
        .await?;
    let workflow_id = workflow
        .workflow
        .map(|w| w.workflow_id)
        .unwrap_or_else(|| "delivery-workflow".to_string());
    Ok(SetupStepOutcome {
        step: "delivery".to_string(),
        status: "applied".to_string(),
        plan_id: Some(plan.plan_id),
        confirmation_hash: Some(plan.confirmation_hash),
        detail: format!("started delivery workflow {workflow_id}"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn setup_spec_parses_and_validates_declarative_sections() {
        let toml_text = r#"
[binding]
name = "primary"
org = "acme"
kind = "deployment-r2"
bucket_binding = "REGISTRY_BUCKET"

[registry]
org = "acme"
name = "main"
visibility = "public"

[placement]
name = "primary"
prefix = "acme/main"
"#;
        let spec: HubSetupSpec = toml::from_str(toml_text).unwrap();
        validate_setup_spec(&spec).unwrap();
        assert_eq!(spec.binding.as_ref().unwrap().name, "primary");
        assert_eq!(spec.registry.as_ref().unwrap().name, "main");
        assert_eq!(spec.placement.as_ref().unwrap().kind, "complete");
    }

    #[test]
    fn empty_setup_spec_is_rejected() {
        let spec: HubSetupSpec = toml::from_str("").unwrap();
        assert!(validate_setup_spec(&spec).is_err());
    }
}
