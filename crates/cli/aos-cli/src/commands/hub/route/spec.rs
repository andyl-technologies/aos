//! Hub route specification construction, merging, and update-mask helpers.

use anyhow::{Context as _, Result};
use aos_hub_client::{HubSurfaceRef, hub_types};

use crate::cli::HubRouteSpecArgs;
use crate::commands::hub::access_policy::{access_policy_args_present, build_access_policy};
use crate::commands::hub::input::parse_generation_ref;

/// Converts a qualified surface reference into the public API representation.
///
/// # Errors
///
/// Returns an error if the surface reference is invalid.
pub(in super::super) fn surface_message(value: &str) -> Result<hub_types::SurfaceRef> {
    let surface: HubSurfaceRef = value.parse()?;
    let target = match surface {
        HubSurfaceRef::Registry(slug) => hub_types::surface_ref::Target::RegistrySlug(slug),
        HubSurfaceRef::Cache(slug) => hub_types::surface_ref::Target::CacheSlug(slug),
    };
    Ok(hub_types::SurfaceRef {
        target: Some(target),
    })
}

fn hub_delivery_kind(mode: &str) -> Result<i32> {
    match mode {
        "hub-proxy" => Ok(hub_types::HubDeliveryKind::Proxy as i32),
        "hub-redirect" => Ok(hub_types::HubDeliveryKind::Redirect as i32),
        other => anyhow::bail!("unsupported Hub route mode '{other}'"),
    }
}

/// Identifies the delivery mode encoded by a route specification.
///
/// # Errors
///
/// Returns an error if the route does not encode a supported delivery mode.
pub(in super::super) fn route_mode(spec: &hub_types::RouteSpec) -> Result<&'static str> {
    match spec
        .target
        .as_ref()
        .and_then(|target| target.target.as_ref())
        .context("route requires a complete target")?
    {
        hub_types::route_target::Target::DirectGatewayPlacement(_) => Ok("direct"),
        hub_types::route_target::Target::HubPlacement(target) => {
            match hub_types::HubDeliveryKind::try_from(target.delivery_kind) {
                Ok(hub_types::HubDeliveryKind::Proxy) => Ok("hub-proxy"),
                Ok(hub_types::HubDeliveryKind::Redirect) => Ok("hub-redirect"),
                _ => anyhow::bail!("Hub placement target has no delivery kind"),
            }
        }
        hub_types::route_target::Target::HubPolicyRevision(target) => {
            match hub_types::HubDeliveryKind::try_from(target.delivery_kind) {
                Ok(hub_types::HubDeliveryKind::Proxy) => Ok("hub-proxy"),
                Ok(hub_types::HubDeliveryKind::Redirect) => Ok("hub-redirect"),
                _ => anyhow::bail!("Hub policy target has no delivery kind"),
            }
        }
    }
}

pub(super) fn route_spec(
    surface: Option<&str>,
    input: &HubRouteSpecArgs,
    require_complete: bool,
) -> Result<hub_types::RouteSpec> {
    let mode = input.mode.clone().unwrap_or_default();
    if require_complete && mode.is_empty() {
        anyhow::bail!("--mode is required");
    }
    if require_complete && mode != "direct" && input.policy.access.is_none() {
        anyhow::bail!("Hub routes require --access");
    }
    let (endpoint_id, endpoint_generation) = match (&input.endpoint, input.endpoint_generation) {
        (Some(endpoint), explicit_generation) => {
            let parsed = endpoint
                .rsplit_once('@')
                .map(|(id, generation)| {
                    Ok::<_, anyhow::Error>((id.to_string(), generation.parse::<i64>()?))
                })
                .transpose()?;
            match (parsed, explicit_generation) {
                (Some((_, _)), Some(_)) => anyhow::bail!("endpoint generation was supplied twice"),
                (Some(value), None) => value,
                (None, generation) => (
                    endpoint.clone(),
                    generation
                        .map(i64::try_from)
                        .transpose()?
                        .unwrap_or_default(),
                ),
            }
        }
        (None, Some(generation)) => (String::new(), i64::try_from(generation)?),
        (None, None) if require_complete => anyhow::bail!("--endpoint is required"),
        (None, None) => (String::new(), 0),
    };
    if (require_complete || input.endpoint_generation.is_some()) && endpoint_generation <= 0 {
        anyhow::bail!("endpoint generation must be greater than zero");
    }
    if require_complete && endpoint_id.is_empty() {
        anyhow::bail!("endpoint stable id cannot be empty");
    }
    let target = if mode == "direct" || (mode.is_empty() && input.gateway.is_some()) {
        if input.placement_policy.is_some() {
            anyhow::bail!("direct routes reject --placement-policy");
        }
        if input.base_path.is_some() {
            anyhow::bail!("direct routes derive their path and reject --base-path");
        }
        if build_access_policy(&input.policy, true)?.is_some() {
            anyhow::bail!("direct routes derive access from the gateway generation");
        }
        let (gateway_id, gateway_generation) = parse_generation_ref(
            input
                .gateway
                .as_deref()
                .context("direct routes require --gateway")?,
            "gateway",
        )?;
        Some(hub_types::route_target::Target::DirectGatewayPlacement(
            hub_types::DirectGatewayPlacementTarget {
                placement_name: input
                    .placement
                    .clone()
                    .context("direct routes require --placement")?,
                gateway_id,
                gateway_generation,
            },
        ))
    } else if let Some(placement) = input.placement.as_ref() {
        if input.gateway.is_some() {
            anyhow::bail!("Hub routes reject --gateway");
        }
        Some(hub_types::route_target::Target::HubPlacement(
            hub_types::HubPlacementTarget {
                placement_name: placement.clone(),
                delivery_kind: hub_delivery_kind(&mode)?,
            },
        ))
    } else if let Some(policy) = input.placement_policy.as_ref() {
        let (policy_name, revision) = parse_generation_ref(policy, "placement policy")?;
        Some(hub_types::route_target::Target::HubPolicyRevision(
            hub_types::HubPolicyRevisionTarget {
                policy_name,
                revision,
                delivery_kind: hub_delivery_kind(&mode)?,
            },
        ))
    } else if require_complete {
        anyhow::bail!("Hub routes require --placement or --placement-policy");
    } else {
        None
    };
    let capabilities = hub_types::RouteCapabilities {
        serves_git: input.serves.iter().any(|value| value == "git"),
        serves_cache: input.serves.iter().any(|value| value == "cache"),
        serves_web: input.serves.iter().any(|value| value == "web"),
        serves_oci: input.serves.iter().any(|value| value == "oci"),
    };
    if require_complete && input.serves.is_empty() {
        anyhow::bail!("at least one --serves capability is required");
    }
    Ok(hub_types::RouteSpec {
        surface: surface.map(surface_message).transpose()?,
        endpoint_id,
        endpoint_generation,
        base_path: if mode == "direct" {
            String::new()
        } else if require_complete {
            input.base_path.clone().unwrap_or_else(|| "/".into())
        } else {
            input.base_path.clone().unwrap_or_default()
        },
        access_policy: if input.mode.as_deref() == Some("direct") {
            None
        } else {
            build_access_policy(&input.policy, true)?
        },
        target: target.map(|target| hub_types::RouteTarget {
            target: Some(target),
        }),
        capabilities: if require_complete || !input.serves.is_empty() {
            Some(capabilities)
        } else {
            None
        },
        enabled: false,
    })
}

pub(super) fn merge_route_spec(
    mut current: hub_types::RouteSpec,
    input: &HubRouteSpecArgs,
) -> Result<hub_types::RouteSpec> {
    if input.endpoint.is_some() || input.base_path.is_some() {
        anyhow::bail!("route update preserves endpoint identity and path; use route replace");
    }
    if let Some(generation) = input.endpoint_generation {
        if generation == 0 {
            anyhow::bail!("endpoint generation must be greater than zero");
        }
        current.endpoint_generation = i64::try_from(generation)?;
    }
    if current.endpoint_id.is_empty() || current.endpoint_generation <= 0 {
        anyhow::bail!("route endpoint identity and positive generation are required");
    }

    let previous_mode = route_mode(&current)?.to_string();
    let mode = input.mode.as_deref().unwrap_or(&previous_mode).to_string();
    match mode.as_str() {
        "direct" => {
            if input.placement_policy.is_some() {
                anyhow::bail!("direct routes reject --placement-policy");
            }
            if input.policy.access.is_some() {
                anyhow::bail!("direct routes derive access and reject --access");
            }
            let switching = previous_mode != "direct";
            if switching && (input.gateway.is_none() || input.placement.is_none()) {
                anyhow::bail!("switching to direct requires both --gateway and --placement");
            }
            if input.gateway.is_some() || input.placement.is_some() {
                let existing =
                    current
                        .target
                        .as_ref()
                        .and_then(|target| match target.target.as_ref() {
                            Some(hub_types::route_target::Target::DirectGatewayPlacement(
                                target,
                            )) => Some(target),
                            _ => None,
                        });
                let (gateway_id, gateway_generation) = if let Some(gateway) =
                    input.gateway.as_deref()
                {
                    parse_generation_ref(gateway, "gateway")?
                } else {
                    let existing = existing.context("direct target update requires --gateway")?;
                    (existing.gateway_id.clone(), existing.gateway_generation)
                };
                let placement_name = input
                    .placement
                    .clone()
                    .or_else(|| existing.map(|target| target.placement_name.clone()))
                    .context("direct target update requires --placement")?;
                current.target = Some(hub_types::RouteTarget {
                    target: Some(hub_types::route_target::Target::DirectGatewayPlacement(
                        hub_types::DirectGatewayPlacementTarget {
                            placement_name,
                            gateway_id,
                            gateway_generation,
                        },
                    )),
                });
            }
            // The server resolves direct paths from gateway placement. Preserve
            // that resolved path so an update retains the route's URL identity.
            current.access_policy = None;
        }
        "hub-proxy" | "hub-redirect" => {
            if input.gateway.is_some() {
                anyhow::bail!("Hub routes reject --gateway");
            }
            let switching = previous_mode == "direct";
            if switching
                && (input.placement.is_none() && input.placement_policy.is_none()
                    || input.policy.access.is_none())
            {
                anyhow::bail!("switching from direct requires a Hub target and explicit --access");
            }
            if let Some(placement) = input.placement.as_ref() {
                current.target = Some(hub_types::RouteTarget {
                    target: Some(hub_types::route_target::Target::HubPlacement(
                        hub_types::HubPlacementTarget {
                            placement_name: placement.clone(),
                            delivery_kind: hub_delivery_kind(&mode)?,
                        },
                    )),
                });
            } else if let Some(policy) = input.placement_policy.as_ref() {
                let (policy_name, revision) = parse_generation_ref(policy, "placement policy")?;
                current.target = Some(hub_types::RouteTarget {
                    target: Some(hub_types::route_target::Target::HubPolicyRevision(
                        hub_types::HubPolicyRevisionTarget {
                            policy_name,
                            revision,
                            delivery_kind: hub_delivery_kind(&mode)?,
                        },
                    )),
                });
            }
            if input.policy.access.is_some() {
                current.access_policy = build_access_policy(&input.policy, true)?;
            }
            if current.access_policy.is_none() {
                anyhow::bail!("Hub routes require an access policy");
            }
            if switching {
                current.base_path = "/".into();
            }
            let delivery_kind = hub_delivery_kind(&mode)?;
            match current
                .target
                .as_mut()
                .and_then(|target| target.target.as_mut())
            {
                Some(hub_types::route_target::Target::HubPlacement(target)) => {
                    target.delivery_kind = delivery_kind;
                }
                Some(hub_types::route_target::Target::HubPolicyRevision(target)) => {
                    target.delivery_kind = delivery_kind;
                }
                _ => anyhow::bail!("Hub route requires a Hub target"),
            }
        }
        other => anyhow::bail!("unsupported route mode '{other}'"),
    }
    if !input.serves.is_empty() {
        current.capabilities = Some(hub_types::RouteCapabilities {
            serves_git: input.serves.iter().any(|value| value == "git"),
            serves_cache: input.serves.iter().any(|value| value == "cache"),
            serves_web: input.serves.iter().any(|value| value == "web"),
            serves_oci: input.serves.iter().any(|value| value == "oci"),
        });
    }
    let target = current
        .target
        .as_ref()
        .and_then(|target| target.target.as_ref())
        .context("route requires a complete target")?;
    match target {
        hub_types::route_target::Target::DirectGatewayPlacement(target)
            if !target.placement_name.is_empty()
                && !target.gateway_id.is_empty()
                && target.gateway_generation > 0
                && current.access_policy.is_none() => {}
        hub_types::route_target::Target::HubPlacement(target)
            if !target.placement_name.is_empty()
                && target.delivery_kind != hub_types::HubDeliveryKind::Unspecified as i32
                && current.access_policy.is_some() => {}
        hub_types::route_target::Target::HubPolicyRevision(target)
            if !target.policy_name.is_empty()
                && target.revision > 0
                && target.delivery_kind != hub_types::HubDeliveryKind::Unspecified as i32
                && current.access_policy.is_some() => {}
        _ => anyhow::bail!("route mode and target are inconsistent or incomplete"),
    }
    if current.capabilities.is_none() {
        anyhow::bail!("route requires capabilities");
    }
    Ok(current)
}

pub(super) fn route_update_mask(input: &HubRouteSpecArgs) -> Vec<String> {
    let mut mask = Vec::with_capacity(4);
    if input.endpoint_generation.is_some() {
        mask.push("spec.endpoint_generation".into());
    }
    if input.mode.is_some()
        || input.placement.is_some()
        || input.placement_policy.is_some()
        || input.gateway.is_some()
    {
        mask.push("spec.target".into());
    }
    if access_policy_args_present(&input.policy) {
        mask.push("spec.access_policy".into());
    }
    if !input.serves.is_empty() {
        mask.push("spec.capabilities".into());
    }
    mask
}
