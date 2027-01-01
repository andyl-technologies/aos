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
use sha2::{Digest as _, Sha256};

use crate::cli::HubSetupCmd;
use crate::commands::hub::client::hub_client;
use crate::commands::hub::input::camel_case_json;
use crate::commands::hub::mutation::{
    apply_registry_plan, apply_topology_plan, confirm_destructive,
};
use crate::commands::hub::organization::organization_scope_key;
use crate::commands::hub::output::print_hub_json;
use crate::commands::input::read_bounded_file;

const MAX_SETUP_SPEC_BYTES: u64 = 512 * 1024;

#[derive(Debug, Clone, Deserialize, Serialize)]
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

#[derive(Debug, Clone, Deserialize, Serialize)]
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

#[derive(Debug, Clone, Deserialize, Serialize)]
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

#[derive(Debug, Clone, Deserialize, Serialize)]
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

#[derive(Debug, Clone, Deserialize, Serialize)]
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
    let mut binding_stable_id: Option<String> = None;

    if let Some(binding_spec) = &spec.binding {
        let (outcome, stable_id) = run_binding_step(&client, binding_spec, apply).await?;
        binding_stable_id = Some(stable_id);
        steps.push(outcome);
    }
    if let Some(registry_spec) = &spec.registry {
        steps.push(run_registry_step(&client, registry_spec, apply).await?);
    }
    if let Some(placement_spec) = &spec.placement {
        steps.push(
            run_placement_step(
                &client,
                &spec,
                placement_spec,
                binding_stable_id.as_deref(),
                apply,
            )
            .await?,
        );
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
            let access_mode = spec.access.clone().unwrap_or_else(|| "private".to_string());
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

/// Derives a deterministic idempotency key from the canonical step payload so
/// retrying `aos hub setup apply` after a partial failure replays already-applied steps.
fn deterministic_setup_key(step: &str, phase: &str, payload: &impl Serialize) -> Result<String> {
    let encoded = serde_json::to_vec(payload)?;
    let mut hasher = Sha256::new();
    hasher.update(b"aos-hub-setup-v1\0");
    hasher.update(step.as_bytes());
    hasher.update(b"\0");
    hasher.update(phase.as_bytes());
    hasher.update(b"\0");
    hasher.update(&encoded);
    let digest = hex::encode(hasher.finalize());
    Ok(format!("aos-setup-{step}-{phase}-{}", &digest[..32]))
}

/// Preserves an explicit `[binding].stable_id` or derives a deterministic
/// `storage-binding:<hex>` identity from the canonical binding specification.
fn resolve_binding_stable_id(spec: &SetupBindingSpec) -> Result<String> {
    if let Some(explicit) = spec.stable_id.as_deref() {
        return Ok(explicit.to_string());
    }
    let encoded = serde_json::to_vec(spec)?;
    let mut hasher = Sha256::new();
    hasher.update(b"aos-hub-setup-binding-v1\0");
    hasher.update(&encoded);
    let digest = hex::encode(hasher.finalize());
    Ok(format!("storage-binding:{}", &digest[..32]))
}

fn registry_slug(spec: &SetupRegistrySpec) -> String {
    if spec.project.is_empty() {
        format!("{}/{}", spec.org, spec.name)
    } else {
        format!("{}/{}/{}", spec.org, spec.project, spec.name)
    }
}

fn resolve_placement_surface(root: &HubSetupSpec, spec: &SetupPlacementSpec) -> Result<String> {
    match &spec.surface {
        Some(explicit) => Ok(explicit.clone()),
        None => {
            let registry = root
                .registry
                .as_ref()
                .context("[placement] requires `surface` when [registry] is omitted")?;
            Ok(format!("registry:{}", registry_slug(registry)))
        }
    }
}

/// Resolves the binding ID for `[placement]`, preferring the created/planned
/// `[binding]` `stable_id` whenever `[placement].binding` is omitted or refers
/// to `[binding].name`.
fn resolve_placement_binding_id(
    root: &HubSetupSpec,
    spec: &SetupPlacementSpec,
    binding_stable_id: Option<&str>,
) -> Result<String> {
    match (&spec.binding, &root.binding, binding_stable_id) {
        (None, _, Some(stable_id)) => Ok(stable_id.to_string()),
        (Some(explicit), Some(root_binding), Some(stable_id)) if explicit == &root_binding.name => {
            Ok(stable_id.to_string())
        }
        (Some(explicit), Some(root_binding), None) if explicit == &root_binding.name => {
            resolve_binding_stable_id(root_binding)
        }
        (Some(explicit), _, _) => Ok(explicit.clone()),
        (None, Some(root_binding), None) => resolve_binding_stable_id(root_binding),
        (None, None, None) => anyhow::bail!("[placement] requires `binding`"),
    }
}

/// Renders a local preview for `[placement]` during `setup plan` when the
/// placement depends on a `[binding]` or `[registry]` declared in the same
/// manifest that does not exist on the Hub yet.
fn planned_placement_preview(
    root: &HubSetupSpec,
    spec: &SetupPlacementSpec,
    surface_text: &str,
    binding_id: &str,
    manifest_binding_stable_id: Option<&str>,
) -> Result<Option<SetupStepOutcome>> {
    let mut missing_prereqs = Vec::new();
    if let Some(root_binding) = &root.binding {
        let manifest_stable_id = match manifest_binding_stable_id {
            Some(id) => id.to_string(),
            None => resolve_binding_stable_id(root_binding)?,
        };
        let targets_manifest_binding = spec.binding.is_none()
            || spec.binding.as_deref() == Some(root_binding.name.as_str())
            || spec.binding.as_deref() == Some(manifest_stable_id.as_str());
        if targets_manifest_binding {
            missing_prereqs.push(format!("binding '{}'", root_binding.name));
        }
    }
    if let Some(root_registry) = &root.registry {
        let manifest_surface = format!("registry:{}", registry_slug(root_registry));
        let targets_manifest_registry = spec.surface.is_none() || surface_text == manifest_surface;
        if targets_manifest_registry {
            missing_prereqs.push(format!("registry '{}'", registry_slug(root_registry)));
        }
    }
    if missing_prereqs.is_empty() {
        return Ok(None);
    }
    Ok(Some(SetupStepOutcome {
        step: format!("placement:{surface_text}/{}", spec.name),
        status: "planned".to_string(),
        plan_id: None,
        confirmation_hash: None,
        detail: format!(
            "binding={binding_id} prefix={} kind={} (deferred until prerequisite {} created on apply)",
            spec.prefix,
            spec.kind,
            missing_prereqs.join(" and ")
        ),
    }))
}

/// Parses a `DeliveryDestinationIntent` JSON payload, normalizing `snake_case`
/// keys to ProtoJSON `lowerCamelCase` just like `aos hub delivery plan`.
fn parse_delivery_intent_bytes(bytes: &[u8]) -> Result<hub_types::DeliveryDestinationIntent> {
    let raw: serde_json::Value = serde_json::from_slice(bytes)?;
    let normalized = camel_case_json(raw)?;
    Ok(serde_json::from_value(normalized)?)
}

async fn run_binding_step(
    client: &HubClient,
    spec: &SetupBindingSpec,
    apply: bool,
) -> Result<(SetupStepOutcome, String)> {
    let owner_scope_key = organization_scope_key(client, spec.org.as_deref()).await?;
    let provider = build_binding_provider(spec)?;
    let requested_stable_id = resolve_binding_stable_id(spec)?;
    let key_input = (owner_scope_key.as_str(), requested_stable_id.as_str(), spec);
    let plan_key = deterministic_setup_key("binding", "plan", &key_input)?;
    let apply_key = deterministic_setup_key("binding", "apply", &key_input)?;
    let plan_response: hub_types::TopologyPlanResponse = client
        .call_topology(
            HubTopologyMethod::PlanCreateBinding,
            &hub_types::PlanBindingMutationRequest {
                stable_id: requested_stable_id.clone(),
                owner_scope_key,
                spec: Some(hub_types::BindingSpec {
                    name: spec.name.clone(),
                    provider: Some(provider),
                }),
                idempotency_key: plan_key,
                ..Default::default()
            },
        )
        .await?;
    let plan = plan_response
        .plan
        .context("Hub returned binding plan without payload")?;
    if !apply {
        return Ok((
            SetupStepOutcome {
                step: format!("binding:{}", spec.name),
                status: "planned".to_string(),
                plan_id: Some(plan.plan_id),
                confirmation_hash: Some(plan.confirmation_hash),
                detail: format!(
                    "stable_id={requested_stable_id} kind={} ready to apply",
                    spec.kind
                ),
            },
            requested_stable_id,
        ));
    }
    let created: hub_types::BindingResponse = client
        .call_topology(
            HubTopologyMethod::CreateBinding,
            &hub_types::ApplyBindingMutationRequest {
                plan_id: plan.plan_id.clone(),
                idempotency_key: apply_key,
                confirmation_hash: plan.confirmation_hash.clone(),
            },
        )
        .await?;
    let stable = created
        .binding
        .map(|b| b.stable_id)
        .filter(|value| !value.is_empty())
        .unwrap_or(requested_stable_id);
    Ok((
        SetupStepOutcome {
            step: format!("binding:{}", spec.name),
            status: "applied".to_string(),
            plan_id: Some(plan.plan_id),
            confirmation_hash: Some(plan.confirmation_hash),
            detail: format!("created binding {stable}"),
        },
        stable,
    ))
}

async fn run_registry_step(
    client: &HubClient,
    spec: &SetupRegistrySpec,
    apply: bool,
) -> Result<SetupStepOutcome> {
    let slug = registry_slug(spec);
    let plan_key = deterministic_setup_key("registry", "plan", spec)?;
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
                idempotency_key: plan_key,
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
    let apply_key = deterministic_setup_key("registry", "apply", spec)?;
    let _created: hub_types::RegistryResponse = client
        .call_topology(
            HubTopologyMethod::CreateRegistry,
            &apply_registry_plan(&plan.plan_id, &apply_key, &plan.confirmation_hash),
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
    created_binding_stable_id: Option<&str>,
    apply: bool,
) -> Result<SetupStepOutcome> {
    let surface_text = resolve_placement_surface(root, spec)?;
    let binding_id = resolve_placement_binding_id(root, spec, created_binding_stable_id)?;
    let surface: HubSurfaceRef = surface_text.parse()?;

    if !apply
        && let Some(preview) = planned_placement_preview(
            root,
            spec,
            &surface_text,
            &binding_id,
            created_binding_stable_id,
        )?
    {
        return Ok(preview);
    }

    let read_enabled = spec.read_enabled.unwrap_or_else(|| spec.kind != "archive");
    let key_input = (surface_text.as_str(), binding_id.as_str(), spec);
    let plan_key = deterministic_setup_key("placement", "plan", &key_input)?;
    let plan_response: hub_types::TopologyPlanResponse = client
        .call_topology(
            HubTopologyMethod::PlanCreatePlacement,
            &hub_types::PlanCreatePlacementRequest {
                surface: Some(surface.to_message()),
                name: spec.name.clone(),
                binding_id: binding_id.clone(),
                prefix: spec.prefix.clone(),
                kind: spec.kind.clone(),
                desired_state: spec.desired_state.clone(),
                desired_read_enabled: Some(read_enabled),
                read_order: Some(spec.read_order),
                hash_range: None,
                requires_conditional_writes: false,
                expected_resource_version: String::new(),
                idempotency_key: plan_key,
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
            detail: format!("binding={binding_id} prefix={} ready to apply", spec.prefix),
        });
    }
    let apply_key = deterministic_setup_key("placement", "apply", &key_input)?;
    let _created: hub_types::PlacementResponse = client
        .call_topology(
            HubTopologyMethod::CreatePlacement,
            &apply_topology_plan(&plan.plan_id, &apply_key, &plan.confirmation_hash),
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
    let intent = parse_delivery_intent_bytes(&bytes).with_context(|| {
        format!(
            "decoding DeliveryDestinationIntent from {}",
            intent_path.display()
        )
    })?;
    let plan_key = deterministic_setup_key("delivery", "plan", &intent)?;
    let plan_response: hub_types::TopologyPlanResponse = client
        .call_topology(
            HubTopologyMethod::PlanDeliveryDestination,
            &hub_types::PlanDeliveryDestinationRequest {
                intent: Some(intent.clone()),
                idempotency_key: plan_key,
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
    let apply_key = deterministic_setup_key("delivery", "apply", &intent)?;
    let workflow: hub_types::DeliveryWorkflowResponse = client
        .call_topology(
            HubTopologyMethod::ApplyDeliveryDestination,
            &hub_types::ApplyDeliveryDestinationRequest {
                plan_id: plan.plan_id.clone(),
                confirmation_hash: plan.confirmation_hash.clone(),
                idempotency_key: apply_key,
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

    #[test]
    fn placement_resolves_created_binding_stable_id_instead_of_binding_name() {
        let spec: HubSetupSpec = toml::from_str(
            r#"
[binding]
name = "primary"
org = "acme"
kind = "deployment-r2"
bucket_binding = "REGISTRY_BUCKET"

[registry]
org = "acme"
name = "main"

[placement]
name = "primary"
binding = "primary"
prefix = "acme/main"
"#,
        )
        .unwrap();
        let placement = spec.placement.as_ref().unwrap();

        // Explicit `binding = "primary"` matches `[binding].name`, so it resolves to the created stable_id.
        let resolved = resolve_placement_binding_id(
            &spec,
            placement,
            Some("storage-binding:0123456789abcdef0123456789abcdef"),
        )
        .unwrap();
        assert_eq!(resolved, "storage-binding:0123456789abcdef0123456789abcdef");

        // Omitting `[placement].binding` also resolves to the created stable_id.
        let mut omitted_binding = placement.clone();
        omitted_binding.binding = None;
        let resolved_omitted = resolve_placement_binding_id(
            &spec,
            &omitted_binding,
            Some("storage-binding:fedcba9876543210fedcba9876543210"),
        )
        .unwrap();
        assert_eq!(
            resolved_omitted,
            "storage-binding:fedcba9876543210fedcba9876543210"
        );

        // Referencing an unrelated existing binding preserves that explicit ID.
        let mut external_binding = placement.clone();
        external_binding.binding = Some("storage-binding:external-existing".to_string());
        let resolved_external = resolve_placement_binding_id(
            &spec,
            &external_binding,
            Some("storage-binding:0123456789abcdef0123456789abcdef"),
        )
        .unwrap();
        assert_eq!(resolved_external, "storage-binding:external-existing");

        // When binding_stable_id is None and placement references `[binding].name`,
        // it still resolves to the deterministic binding stable_id rather than the name.
        let resolved_deterministic = resolve_placement_binding_id(&spec, placement, None).unwrap();
        assert_eq!(
            resolved_deterministic,
            resolve_binding_stable_id(spec.binding.as_ref().unwrap()).unwrap()
        );
    }

    #[test]
    fn setup_delivery_intent_accepts_snake_case_and_camel_case_keys() {
        let snake = br#"{
          "surface": { "cache_slug": "acme/builds" },
          "owner_scope_key": "org:0123456789abcdef0123456789abcdef",
          "existing_endpoint": {
            "endpoint_id": "delivery-endpoint:builds-cdn",
            "generation": "1"
          },
          "placement_name": "primary",
          "client_base_path": "/",
          "access_policy": { "public": true },
          "capabilities": { "serves_cache": true },
          "audiences": ["nix_cache"]
        }"#;
        let parsed = parse_delivery_intent_bytes(snake).unwrap();
        assert_eq!(
            parsed.owner_scope_key,
            "org:0123456789abcdef0123456789abcdef"
        );
        assert_eq!(parsed.placement_name, "primary");

        let camel = br#"{
          "surface": { "cacheSlug": "acme/builds" },
          "ownerScopeKey": "org:0123456789abcdef0123456789abcdef",
          "existingEndpoint": {
            "endpointId": "delivery-endpoint:builds-cdn",
            "generation": "1"
          },
          "placementName": "primary",
          "clientBasePath": "/",
          "accessPolicy": { "public": true },
          "capabilities": { "servesCache": true },
          "audiences": ["nix_cache"]
        }"#;
        let parsed_camel = parse_delivery_intent_bytes(camel).unwrap();
        assert_eq!(parsed, parsed_camel);
    }

    #[test]
    fn setup_idempotency_keys_and_binding_ids_are_deterministic_across_retries() {
        let spec: HubSetupSpec = toml::from_str(
            r#"
[binding]
name = "primary"
org = "acme"
kind = "local-fs"
root = "/var/lib/aos-hub/storage"

[registry]
org = "acme"
name = "main"
visibility = "public"
"#,
        )
        .unwrap();
        let binding = spec.binding.as_ref().unwrap();
        let registry = spec.registry.as_ref().unwrap();

        let id_a = resolve_binding_stable_id(binding).unwrap();
        let id_b = resolve_binding_stable_id(binding).unwrap();
        assert_eq!(id_a, id_b);
        assert!(id_a.starts_with("storage-binding:"));

        let reg_plan_a = deterministic_setup_key("registry", "plan", registry).unwrap();
        let reg_plan_b = deterministic_setup_key("registry", "plan", registry).unwrap();
        let reg_apply = deterministic_setup_key("registry", "apply", registry).unwrap();
        assert_eq!(reg_plan_a, reg_plan_b);
        assert_ne!(reg_plan_a, reg_apply);
        assert!(reg_plan_a.len() <= 120);

        let mut modified_registry = registry.clone();
        modified_registry.visibility = "private".to_string();
        let reg_plan_modified =
            deterministic_setup_key("registry", "plan", &modified_registry).unwrap();
        assert_ne!(reg_plan_a, reg_plan_modified);
    }

    #[test]
    fn setup_plan_previews_placement_when_prerequisites_are_declared_in_same_manifest() {
        let spec: HubSetupSpec = toml::from_str(
            r#"
[binding]
name = "primary"
org = "acme"
kind = "deployment-r2"
bucket_binding = "REGISTRY_BUCKET"

[registry]
org = "acme"
name = "main"

[placement]
name = "primary"
binding = "primary"
prefix = "acme/main"
"#,
        )
        .unwrap();
        let placement = spec.placement.as_ref().unwrap();
        let surface_text = resolve_placement_surface(&spec, placement).unwrap();
        let binding_id = resolve_placement_binding_id(&spec, placement, None).unwrap();

        let preview = planned_placement_preview(&spec, placement, &surface_text, &binding_id, None)
            .unwrap()
            .expect("multi-section setup plan must preview placement instead of failing");
        assert_eq!(preview.status, "planned");
        assert!(preview.plan_id.is_none());
        assert!(preview.detail.contains("binding 'primary'"));
        assert!(preview.detail.contains("registry 'acme/main'"));

        // Standalone placement targeting pre-existing resources does not trigger local preview.
        let standalone: HubSetupSpec = toml::from_str(
            r#"
[placement]
surface = "registry:acme/existing"
name = "primary"
binding = "storage-binding:existing"
prefix = "acme/existing"
"#,
        )
        .unwrap();
        let standalone_placement = standalone.placement.as_ref().unwrap();
        assert!(
            planned_placement_preview(
                &standalone,
                standalone_placement,
                "registry:acme/existing",
                "storage-binding:existing",
                None,
            )
            .unwrap()
            .is_none()
        );

        // Declaring `[binding]` in the same manifest must NOT falsely defer a placement
        // that targets an unrelated pre-existing external binding and existing surface.
        let mixed: HubSetupSpec = toml::from_str(
            r#"
[binding]
name = "new-binding"
org = "acme"
kind = "deployment-r2"
bucket_binding = "NEW_BUCKET"

[placement]
surface = "registry:acme/existing"
name = "primary"
binding = "storage-binding:external-existing"
prefix = "acme/existing"
"#,
        )
        .unwrap();
        let mixed_placement = mixed.placement.as_ref().unwrap();
        let new_binding_id = resolve_binding_stable_id(mixed.binding.as_ref().unwrap()).unwrap();
        assert!(
            planned_placement_preview(
                &mixed,
                mixed_placement,
                "registry:acme/existing",
                "storage-binding:external-existing",
                Some(&new_binding_id),
            )
            .unwrap()
            .is_none()
        );
    }
}
