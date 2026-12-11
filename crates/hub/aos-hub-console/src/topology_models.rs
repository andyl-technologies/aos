//! Cross-target pure request builders, validation helpers, and status-badge
//! predicates for topology and delivery console workflows.
//!
//! Keeping request construction, update-mask selection, and state evaluation in
//! this module lets both the `wasm32` browser application and native `cargo
//! test` suites verify the exact control-plane contracts without duplicating
//! logic.

/// Supported credential purposes accepted by `BindingService`.
pub(crate) const CREDENTIAL_PURPOSE_OPTIONS: &[(&str, &str)] = &[
    ("read", "Read"),
    ("write", "Write"),
    ("delete", "Delete"),
    ("list", "List"),
    ("presign", "Presign"),
];

/// Supported network-policy kinds accepted by `NetworkPolicyService`.
pub(crate) const NETWORK_POLICY_KIND_OPTIONS: &[(&str, &str)] = &[
    ("vpn", "VPN"),
    ("vpc", "Provider network / VPC"),
    ("tunnel", "Tunnel"),
    ("source_allowlist", "Source allowlist"),
    ("trusted_ingress", "Trusted ingress"),
];

/// Supported mutable desired states for placement create/update requests.
pub(crate) const PLACEMENT_MUTABLE_STATE_OPTIONS: &[(&str, &str)] =
    &[("active", "Active"), ("offline", "Offline")];

/// Supported access-class choices for route and surface request explanations.
pub(crate) const EXPLAIN_ACCESS_CLASS_OPTIONS: &[(&str, &str)] = &[
    ("web", "Web"),
    ("git", "Git"),
    ("nix_cache", "Nix cache"),
    ("oci", "OCI"),
];

const INSTANCE_BINDING_PROVIDER_OPTIONS: &[(&str, &str)] = &[
    ("s3", "S3-compatible"),
    ("r2", "Cloudflare R2 API"),
    ("deployment-r2", "Worker R2 binding"),
    ("local-fs", "Local filesystem"),
];

const ORG_BINDING_PROVIDER_OPTIONS: &[(&str, &str)] =
    &[("s3", "S3-compatible"), ("r2", "Cloudflare R2 API")];

/// Returns `state` when non-empty, or `"unknown"` when blank.
#[must_use]
pub(crate) fn display_state(state: &str) -> String {
    let trimmed = state.trim();
    if trimmed.is_empty() {
        "unknown".to_string()
    } else {
        trimmed.to_string()
    }
}

/// Computes the label and positive state for a storage binding health badge.
#[must_use]
pub(crate) fn binding_health_badge(health: Option<&aos_hub_api::BindingHealth>) -> (String, bool) {
    let raw = health.map(|value| value.state.as_str()).unwrap_or_default();
    (display_state(raw), raw == "valid")
}

/// Computes the label and positive state for a managed domain status badge.
#[must_use]
pub(crate) fn domain_observed_badge(
    observed: Option<&aos_hub_api::DomainObservedState>,
) -> (String, bool) {
    let dns = observed
        .map(|value| value.dns_state.as_str())
        .unwrap_or_default();
    let certificate = observed
        .map(|value| value.certificate_state.as_str())
        .unwrap_or_default();
    let label = format!(
        "DNS {} · TLS {}",
        display_state(dns),
        display_state(certificate)
    );
    (label, dns == "verified" && certificate == "active")
}

/// Computes the label and positive state for an endpoint observation badge.
#[must_use]
pub(crate) fn endpoint_observed_badge(
    observed: Option<&aos_hub_api::EndpointObservedState>,
) -> (String, bool) {
    let raw = observed
        .map(|value| value.state.as_str())
        .unwrap_or_default();
    let positive = observed.is_some_and(|value| {
        value.state == "healthy" && value.listener_observed && value.tls_observed
    });
    (display_state(raw), positive)
}

/// Computes the label and positive state for a placement observation badge.
#[must_use]
pub(crate) fn placement_observed_badge(
    observation: Option<&aos_hub_api::PlacementObservation>,
) -> (String, bool) {
    let raw = observation
        .map(|value| value.state.as_str())
        .unwrap_or_default();
    (display_state(raw), raw == "ready")
}

/// Computes the label and positive state for a route observation badge.
#[must_use]
pub(crate) fn route_observed_badge(
    observation: Option<&aos_hub_api::RouteObservation>,
) -> (String, bool) {
    let raw = observation
        .map(|value| value.state.as_str())
        .unwrap_or_default();
    (display_state(raw), raw == "healthy")
}

/// Computes the label and positive state for a write-authority reconciliation badge.
#[must_use]
pub(crate) fn write_authority_badge(state: &str) -> (String, bool) {
    (display_state(state), state == "ready")
}

/// Returns the storage provider choices allowed by the backend for `owner_scope_key`.
#[must_use]
pub(crate) fn binding_provider_options(
    owner_scope_key: &str,
) -> &'static [(&'static str, &'static str)] {
    if owner_scope_key == "instance" {
        INSTANCE_BINDING_PROVIDER_OPTIONS
    } else {
        ORG_BINDING_PROVIDER_OPTIONS
    }
}

/// Returns whether a binding supports secret-version credential revisions.
///
/// The control plane only accepts credential revisions for private external
/// S3 and R2 bindings.
#[must_use]
pub(crate) fn binding_supports_credentials(binding: &aos_hub_api::Binding) -> bool {
    use aos_hub_api::binding_spec::Provider;

    matches!(
        binding
            .spec
            .as_ref()
            .and_then(|spec| spec.provider.as_ref()),
        Some(Provider::S3(provider)) if provider.access_mode == "private"
    ) || matches!(
        binding
            .spec
            .as_ref()
            .and_then(|spec| spec.provider.as_ref()),
        Some(Provider::R2(provider)) if provider.access_mode == "private"
    )
}

/// Returns whether `binding` represents the singleton instance-default binding.
#[must_use]
pub(crate) fn is_instance_default_binding(binding: &aos_hub_api::Binding) -> bool {
    use aos_hub_api::binding_spec::Provider;

    if binding.owner_scope_key != "instance" {
        return false;
    }
    if binding.stable_id == "instance-default" {
        return true;
    }
    binding.spec.as_ref().is_some_and(|spec| {
        spec.name == "default"
            && matches!(
                spec.provider.as_ref(),
                Some(Provider::LocalFilesystem(_)) | Some(Provider::DeploymentR2(_))
            )
    })
}

/// Resolves a typed [`aos_hub_api::BindingRef`] for listing write revisions.
///
/// Only the actual instance-default binding maps to
/// `Target::InstanceDefault(true)` so secondary instance-owned bindings never
/// display the instance-default binding's write revisions by mistake.
#[must_use]
pub(crate) fn binding_ref(
    binding: &aos_hub_api::Binding,
    organization_slug: Option<&str>,
) -> Option<aos_hub_api::BindingRef> {
    let target = if binding.owner_scope_key == "instance" {
        if !is_instance_default_binding(binding) {
            return None;
        }
        aos_hub_api::binding_ref::Target::InstanceDefault(true)
    } else {
        let org_slug = organization_slug?.to_string();
        let name = binding.spec.as_ref()?.name.clone();
        aos_hub_api::binding_ref::Target::Organization(aos_hub_api::OrganizationBindingRef {
            org_slug,
            name,
        })
    };
    Some(aos_hub_api::BindingRef {
        target: Some(target),
    })
}

/// Builds a `PlanCreateBinding` request with an empty `update_mask`.
#[must_use]
pub(crate) fn plan_create_binding_request(
    stable_id: &str,
    owner_scope_key: &str,
    name: &str,
    provider: aos_hub_api::binding_spec::Provider,
    idempotency_key: String,
) -> aos_hub_api::PlanBindingMutationRequest {
    aos_hub_api::PlanBindingMutationRequest {
        stable_id: stable_id.trim().to_string(),
        owner_scope_key: owner_scope_key.to_string(),
        spec: Some(aos_hub_api::BindingSpec {
            name: name.trim().to_string(),
            provider: Some(provider),
        }),
        expected_resource_version: String::new(),
        idempotency_key,
        update_mask: Vec::new(),
    }
}

/// Builds a new consumer-scope grant plan request with an empty expected version.
#[must_use]
pub(crate) fn plan_new_consumer_grant_request(
    resource_kind: &str,
    resource_stable_id: &str,
    resource_generation: i64,
    consumer_scope_key: &str,
    idempotency_key: String,
) -> aos_hub_api::PlanConsumerScopeGrantRequest {
    aos_hub_api::PlanConsumerScopeGrantRequest {
        resource_kind: resource_kind.to_string(),
        resource_stable_id: resource_stable_id.to_string(),
        resource_generation,
        consumer_scope_key: consumer_scope_key.trim().to_string(),
        expected_resource_version: String::new(),
        idempotency_key,
        pin_resolutions: Vec::new(),
    }
}

/// Builds a consumer-scope grant revocation plan request carrying the grant CAS
/// and any exact live-pin resolutions.
#[must_use]
pub(crate) fn plan_revoke_consumer_grant_request(
    grant: &aos_hub_api::ConsumerScopeGrant,
    idempotency_key: String,
    pin_resolutions: Vec<aos_hub_api::PinResolution>,
) -> aos_hub_api::PlanConsumerScopeGrantRequest {
    aos_hub_api::PlanConsumerScopeGrantRequest {
        resource_kind: grant.resource_kind.clone(),
        resource_stable_id: grant.resource_stable_id.clone(),
        resource_generation: grant.resource_generation,
        consumer_scope_key: grant.consumer_scope_key.clone(),
        expected_resource_version: grant.resource_version.clone(),
        idempotency_key,
        pin_resolutions,
    }
}

/// Editable browser form state for one [`aos_hub_api::PinResolution`] entry.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct PinResolutionDraft {
    /// Exact live pin identifier being resolved.
    pub(crate) pin_id: String,
    /// Optional observed target kind (`endpoint`, `listener`, `route`, `placement`).
    pub(crate) target_kind: String,
    /// Optional observed source target stable ID.
    pub(crate) source_target_stable_id: String,
    /// Selected resolution action (`"release"`, `"move_endpoint"`, or `"replace_route"`).
    pub(crate) action: String,
    /// Allowed action strings advertised by the Hub, or empty for manual rows.
    pub(crate) allowed_actions: Vec<String>,
    /// Expected source resource version CAS for the pinned resource.
    pub(crate) expected_source_resource_version: String,
    /// Replacement endpoint or route stable ID (used by `move_endpoint` / `replace_route`).
    pub(crate) replacement_stable_id: String,
    /// Replacement endpoint or route generation number.
    pub(crate) replacement_generation: String,
    /// Replacement configuration or content digest.
    pub(crate) replacement_configuration_digest: String,
    /// Replacement target resource version CAS.
    pub(crate) replacement_expected_resource_version: String,
}

impl PinResolutionDraft {
    /// Creates an empty manual draft row defaulting to `"release"`.
    #[must_use]
    pub(crate) fn blank_manual() -> Self {
        Self {
            action: "release".to_string(),
            ..Default::default()
        }
    }

    /// Returns the action choices available for this row.
    #[must_use]
    pub(crate) fn available_actions(&self) -> Vec<&'static str> {
        if self.allowed_actions.is_empty() {
            return vec!["release", "move_endpoint", "replace_route"];
        }
        let mut actions = Vec::new();
        for action in ["release", "move_endpoint", "replace_route"] {
            if self.allowed_actions.iter().any(|allowed| allowed == action) {
                actions.push(action);
            }
        }
        if actions.is_empty() {
            vec!["release", "move_endpoint", "replace_route"]
        } else {
            actions
        }
    }
}

/// Maps proto [`aos_hub_api::PinResolutionAction`] integer values to canonical
/// browser action names.
#[must_use]
pub(crate) fn pin_resolution_action_names(allowed_actions: &[i32]) -> Vec<String> {
    let mut names = Vec::new();
    for raw in allowed_actions {
        let name = match aos_hub_api::PinResolutionAction::try_from(*raw).ok() {
            Some(aos_hub_api::PinResolutionAction::MoveEndpoint) => Some("move_endpoint"),
            Some(aos_hub_api::PinResolutionAction::ReplaceRoute) => Some("replace_route"),
            Some(aos_hub_api::PinResolutionAction::Release) => Some("release"),
            Some(aos_hub_api::PinResolutionAction::Unspecified) | None => None,
        };
        if let Some(name) = name
            && !names.iter().any(|existing| existing == name)
        {
            names.push(name.to_string());
        }
    }
    names
}

/// Builds an initial editable [`PinResolutionDraft`] from one observed live pin impact.
#[must_use]
pub(crate) fn pin_resolution_draft_from_impact(
    impact: &aos_hub_api::TopologyPinImpact,
) -> PinResolutionDraft {
    let allowed_actions = pin_resolution_action_names(&impact.allowed_actions);
    let action = if allowed_actions.iter().any(|value| value == "release") {
        "release".to_string()
    } else {
        allowed_actions
            .first()
            .cloned()
            .unwrap_or_else(|| "release".to_string())
    };
    let (replacement_stable_id, replacement_expected_resource_version) =
        if matches!(impact.target_kind.as_str(), "endpoint" | "listener") {
            (
                impact.target_stable_id.clone(),
                impact.expected_source_resource_version.clone(),
            )
        } else {
            (String::new(), String::new())
        };
    PinResolutionDraft {
        pin_id: impact.pin_id.clone(),
        target_kind: impact.target_kind.clone(),
        source_target_stable_id: impact.target_stable_id.clone(),
        action,
        allowed_actions,
        expected_source_resource_version: impact.expected_source_resource_version.clone(),
        replacement_stable_id,
        replacement_generation: String::new(),
        replacement_configuration_digest: String::new(),
        replacement_expected_resource_version,
    }
}

/// Seeds editable resolution drafts from a slice of observed live pin impacts.
#[must_use]
pub(crate) fn pin_resolution_drafts_from_impacts(
    impacts: &[aos_hub_api::TopologyPinImpact],
) -> Vec<PinResolutionDraft> {
    impacts
        .iter()
        .map(pin_resolution_draft_from_impact)
        .collect()
}

/// Merges newly observed live pin impacts into existing user drafts, preserving
/// user-edited actions and replacement fields for matching pin IDs.
#[must_use]
pub(crate) fn merge_pin_resolution_drafts_from_impacts(
    existing: &[PinResolutionDraft],
    impacts: &[aos_hub_api::TopologyPinImpact],
) -> Vec<PinResolutionDraft> {
    impacts
        .iter()
        .map(|impact| {
            let fresh = pin_resolution_draft_from_impact(impact);
            if let Some(previous) = existing
                .iter()
                .find(|draft| draft.pin_id.trim() == impact.pin_id)
            {
                let action = if fresh.allowed_actions.is_empty()
                    || fresh
                        .allowed_actions
                        .iter()
                        .any(|allowed| allowed == &previous.action)
                {
                    previous.action.clone()
                } else {
                    fresh.action.clone()
                };
                let expected_source_resource_version =
                    if previous.expected_source_resource_version.trim().is_empty() {
                        fresh.expected_source_resource_version
                    } else {
                        previous.expected_source_resource_version.clone()
                    };
                PinResolutionDraft {
                    pin_id: fresh.pin_id,
                    target_kind: fresh.target_kind,
                    source_target_stable_id: fresh.source_target_stable_id,
                    action,
                    allowed_actions: fresh.allowed_actions,
                    expected_source_resource_version,
                    replacement_stable_id: previous.replacement_stable_id.clone(),
                    replacement_generation: previous.replacement_generation.clone(),
                    replacement_configuration_digest: previous
                        .replacement_configuration_digest
                        .clone(),
                    replacement_expected_resource_version: previous
                        .replacement_expected_resource_version
                        .clone(),
                }
            } else {
                fresh
            }
        })
        .collect()
}

/// Validates editable [`PinResolutionDraft`] rows and encodes them as exact
/// [`aos_hub_api::PinResolution`] messages matching backend seal checks.
///
/// # Errors
///
/// Returns an error if any pin ID is blank or duplicated, if an action is
/// disallowed for the pin's target kind, or if required CAS versions,
/// generations, or replacement target fields are missing or invalid.
pub(crate) fn build_pin_resolutions(
    drafts: &[PinResolutionDraft],
) -> Result<Vec<aos_hub_api::PinResolution>, String> {
    use std::collections::BTreeSet;

    let mut seen_ids = BTreeSet::new();
    let mut resolutions = Vec::with_capacity(drafts.len());

    for draft in drafts {
        let pin_id = draft.pin_id.trim();
        if pin_id.is_empty() {
            return Err("Every pin resolution row requires a pin ID.".to_string());
        }
        if !seen_ids.insert(pin_id.to_string()) {
            return Err(format!("Duplicate pin resolution for '{pin_id}'."));
        }

        let source_version = draft.expected_source_resource_version.trim();
        if !source_version.parse::<i64>().is_ok_and(|value| value > 0) {
            return Err(format!(
                "Pin '{pin_id}' requires a positive expected source resource version."
            ));
        }

        let action = draft.action.trim();
        if !draft.allowed_actions.is_empty()
            && !draft
                .allowed_actions
                .iter()
                .any(|allowed| allowed == action)
        {
            return Err(format!(
                "Action '{action}' is not allowed for pin '{pin_id}'."
            ));
        }

        let resolution = match action {
            "release" => aos_hub_api::pin_resolution::Resolution::Release(
                aos_hub_api::ReleasePinResolution {
                    expected_source_resource_version: source_version.to_string(),
                },
            ),
            "move_endpoint" => {
                if !draft.target_kind.is_empty()
                    && !matches!(draft.target_kind.as_str(), "endpoint" | "listener")
                {
                    return Err(format!(
                        "Pin '{pin_id}' targets '{}' and cannot use move_endpoint.",
                        draft.target_kind
                    ));
                }
                let replacement_id = draft.replacement_stable_id.trim();
                if replacement_id.is_empty() {
                    return Err(format!(
                        "Pin '{pin_id}' requires a replacement endpoint stable ID."
                    ));
                }
                if !draft.source_target_stable_id.is_empty()
                    && replacement_id != draft.source_target_stable_id
                {
                    return Err(format!(
                        "Endpoint move for pin '{pin_id}' must target another generation of '{}'.",
                        draft.source_target_stable_id
                    ));
                }
                let replacement_generation = parse_positive_generation(
                    &draft.replacement_generation,
                    &format!("Pin '{pin_id}' replacement endpoint generation"),
                )?;
                let digest = draft.replacement_configuration_digest.trim();
                if digest.is_empty() {
                    return Err(format!(
                        "Pin '{pin_id}' requires the replacement endpoint generation digest."
                    ));
                }
                let target_version = draft.replacement_expected_resource_version.trim();
                if !target_version.parse::<i64>().is_ok_and(|value| value > 0) {
                    return Err(format!(
                        "Pin '{pin_id}' requires a positive replacement endpoint resource version."
                    ));
                }
                aos_hub_api::pin_resolution::Resolution::MoveEndpoint(
                    aos_hub_api::MoveEndpointPinResolution {
                        replacement_endpoint: Some(aos_hub_api::PinResolutionTarget {
                            resource_kind: "endpoint".to_string(),
                            resource_stable_id: replacement_id.to_string(),
                            resource_generation: replacement_generation,
                            configuration_digest: digest.to_string(),
                            expected_resource_version: target_version.to_string(),
                        }),
                        expected_source_resource_version: source_version.to_string(),
                    },
                )
            }
            "replace_route" => {
                if !draft.target_kind.is_empty() && draft.target_kind != "route" {
                    return Err(format!(
                        "Pin '{pin_id}' targets '{}' and cannot use replace_route.",
                        draft.target_kind
                    ));
                }
                let replacement_id = draft.replacement_stable_id.trim();
                if replacement_id.is_empty() {
                    return Err(format!(
                        "Pin '{pin_id}' requires a replacement route stable ID."
                    ));
                }
                if !draft.source_target_stable_id.is_empty()
                    && replacement_id == draft.source_target_stable_id
                {
                    return Err(format!(
                        "Route replacement for pin '{pin_id}' must name a different route than '{}'.",
                        draft.source_target_stable_id
                    ));
                }
                let replacement_generation = parse_positive_generation(
                    &draft.replacement_generation,
                    &format!("Pin '{pin_id}' replacement route generation"),
                )?;
                let digest = draft.replacement_configuration_digest.trim();
                if digest.is_empty() {
                    return Err(format!(
                        "Pin '{pin_id}' requires the replacement route configuration digest."
                    ));
                }
                let target_version = draft.replacement_expected_resource_version.trim();
                if !target_version.parse::<i64>().is_ok_and(|value| value > 0) {
                    return Err(format!(
                        "Pin '{pin_id}' requires a positive replacement route resource version."
                    ));
                }
                aos_hub_api::pin_resolution::Resolution::ReplaceRoute(
                    aos_hub_api::ReplaceRoutePinResolution {
                        replacement_route: Some(aos_hub_api::PinResolutionTarget {
                            resource_kind: "route".to_string(),
                            resource_stable_id: replacement_id.to_string(),
                            resource_generation: replacement_generation,
                            configuration_digest: digest.to_string(),
                            expected_resource_version: target_version.to_string(),
                        }),
                        expected_source_resource_version: source_version.to_string(),
                    },
                )
            }
            other => {
                return Err(format!(
                    "Unsupported pin resolution action '{other}' for pin '{pin_id}'."
                ));
            }
        };

        resolutions.push(aos_hub_api::PinResolution {
            pin_id: pin_id.to_string(),
            resolution: Some(resolution),
        });
    }

    Ok(resolutions)
}

/// Validates and builds a `PlanActivateNetworkPolicyRevision` or
/// `PlanRetireNetworkPolicyRevision` request.
///
/// Only `"coordinated"` activations carry `pin_resolutions`; `"overlap"`
/// activations and retirements always submit an empty resolution vector as
/// required by the backend.
///
/// # Errors
///
/// Returns an error if coordinated activation has invalid pin resolution drafts.
pub(crate) fn plan_network_policy_lifecycle_request(
    boundary_id: &str,
    revision: i64,
    activate: bool,
    activation_mode: &str,
    default_for_new_plans: bool,
    expected_resource_version: &str,
    idempotency_key: String,
    pin_resolution_drafts: &[PinResolutionDraft],
) -> Result<aos_hub_api::PlanNetworkPolicyLifecycleRequest, String> {
    let pin_resolutions = if activate && activation_mode == "coordinated" {
        build_pin_resolutions(pin_resolution_drafts)?
    } else {
        Vec::new()
    };
    Ok(aos_hub_api::PlanNetworkPolicyLifecycleRequest {
        boundary_id: boundary_id.to_string(),
        revision,
        activation_mode: if activate {
            activation_mode.to_string()
        } else {
            String::new()
        },
        default_for_new_plans: activate && default_for_new_plans,
        expected_resource_version: expected_resource_version.to_string(),
        idempotency_key,
        pin_resolutions,
    })
}

/// Extracts active explicit consumer scopes eligible for generation carry-forward.
#[must_use]
pub(crate) fn active_explicit_grant_scopes(
    grants: &[aos_hub_api::ConsumerScopeGrant],
) -> Vec<String> {
    let mut scopes = Vec::new();
    for grant in grants {
        if grant.grant_kind == "explicit"
            && grant.state == "active"
            && !scopes
                .iter()
                .any(|existing| existing == &grant.consumer_scope_key)
        {
            scopes.push(grant.consumer_scope_key.clone());
        }
    }
    scopes
}

/// Formats one live pin impact into a concise operator-facing summary.
#[must_use]
pub(crate) fn format_pin_impact_summary(impact: &aos_hub_api::TopologyPinImpact) -> String {
    let actions = impact
        .allowed_actions
        .iter()
        .filter_map(
            |raw| match aos_hub_api::PinResolutionAction::try_from(*raw).ok()? {
                aos_hub_api::PinResolutionAction::MoveEndpoint => Some("move_endpoint"),
                aos_hub_api::PinResolutionAction::ReplaceRoute => Some("replace_route"),
                aos_hub_api::PinResolutionAction::Release => Some("release"),
                aos_hub_api::PinResolutionAction::Unspecified => None,
            },
        )
        .collect::<Vec<_>>();
    let action_note = if actions.is_empty() {
        String::new()
    } else {
        format!(" · actions: {}", actions.join(", "))
    };
    format!(
        "{} {}@{} (rv {}){action_note}",
        impact.target_kind,
        impact.target_stable_id,
        impact.target_generation,
        impact.expected_source_resource_version,
    )
}

/// Returns whether a network-policy kind expects a provider `resource_id`.
#[must_use]
pub(crate) fn network_policy_kind_uses_resource_id(kind: &str) -> bool {
    matches!(kind, "vpn" | "vpc" | "tunnel")
}

/// Returns whether a network-policy kind expects a provider `listener_id`.
#[must_use]
pub(crate) fn network_policy_kind_uses_listener_id(kind: &str) -> bool {
    kind == "trusted_ingress"
}

/// Validates and builds a typed network-policy identity matching backend rules.
///
/// # Errors
///
/// Returns an error if `kind` is unsupported or required fields for that kind
/// are empty.
pub(crate) fn build_network_policy_identity(
    kind: &str,
    provider: &str,
    account: &str,
    resource_id: &str,
    listener_id: &str,
    allowlist_id: &str,
) -> Result<aos_hub_api::network_policy_identity::Identity, String> {
    use aos_hub_api::network_policy_identity::Identity;

    if kind == "source_allowlist" {
        let trimmed = allowlist_id.trim();
        if trimmed.is_empty() {
            return Err("Source allowlist identity requires an allowlist resource ID".to_string());
        }
        return Ok(Identity::SourceAllowlistId(trimmed.to_string()));
    }

    let provider = provider.trim();
    let account = account.trim();
    if provider.is_empty() || account.is_empty() {
        return Err(
            "Provider boundary identity requires provider and account or tenant".to_string(),
        );
    }

    match kind {
        "vpn" => {
            let resource_id = resource_id.trim();
            if resource_id.is_empty() {
                return Err("VPN identity requires a provider resource ID".to_string());
            }
            Ok(Identity::Vpn(aos_hub_api::ProviderResourceIdentity {
                provider: provider.to_string(),
                account_or_tenant: account.to_string(),
                resource_id: resource_id.to_string(),
            }))
        }
        "tunnel" => {
            let resource_id = resource_id.trim();
            if resource_id.is_empty() {
                return Err("Tunnel identity requires a provider resource ID".to_string());
            }
            Ok(Identity::Tunnel(aos_hub_api::ProviderResourceIdentity {
                provider: provider.to_string(),
                account_or_tenant: account.to_string(),
                resource_id: resource_id.to_string(),
            }))
        }
        "vpc" => {
            let resource_id = resource_id.trim();
            if resource_id.is_empty() {
                return Err("VPC identity requires a provider resource ID".to_string());
            }
            // Backend forbids non-empty listener_id on VPC identities.
            Ok(Identity::ProviderNetwork(
                aos_hub_api::ProviderNetworkIdentity {
                    provider: provider.to_string(),
                    account_or_tenant: account.to_string(),
                    resource_id: resource_id.to_string(),
                    listener_id: String::new(),
                },
            ))
        }
        "trusted_ingress" => {
            let listener_id = listener_id.trim();
            if listener_id.is_empty() {
                return Err("Trusted ingress identity requires a listener ID".to_string());
            }
            // Backend forbids non-empty resource_id on trusted_ingress identities.
            Ok(Identity::TrustedIngress(
                aos_hub_api::ProviderNetworkIdentity {
                    provider: provider.to_string(),
                    account_or_tenant: account.to_string(),
                    resource_id: String::new(),
                    listener_id: listener_id.to_string(),
                },
            ))
        }
        _ => Err("Unsupported network-boundary kind".to_string()),
    }
}

/// Validates required fields and builds a `PlanCreateNetworkPolicy` request.
///
/// # Errors
///
/// Returns an error if `stable_id` or `name` is empty.
pub(crate) fn plan_create_network_policy_request(
    stable_id: &str,
    owner_scope_key: &str,
    name: &str,
    kind: &str,
    identity: aos_hub_api::network_policy_identity::Identity,
    initial_revision: aos_hub_api::NetworkPolicyRevisionSpec,
    idempotency_key: String,
) -> Result<aos_hub_api::PlanNetworkPolicyMutationRequest, String> {
    let stable_id = stable_id.trim();
    if stable_id.is_empty() {
        return Err("Network policy stable ID is required".to_string());
    }
    let name = name.trim();
    if name.is_empty() {
        return Err("Network policy name is required".to_string());
    }
    Ok(aos_hub_api::PlanNetworkPolicyMutationRequest {
        stable_id: stable_id.to_string(),
        owner_scope_key: owner_scope_key.to_string(),
        name: name.to_string(),
        kind: kind.to_string(),
        identity: Some(aos_hub_api::NetworkPolicyIdentity {
            identity: Some(identity),
        }),
        initial_revision: Some(initial_revision),
        idempotency_key,
        expected_resource_version: String::new(),
    })
}

/// Validated draft for one immutable endpoint generation revision.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct EndpointRevisionDraft {
    /// Positive pinned network-policy revision number.
    pub(crate) boundary_revision: i64,
    /// Proto enum value for [`aos_hub_api::EndpointIngressKind`].
    pub(crate) ingress_kind: i32,
    /// Opaque provider listener handle.
    pub(crate) listener_ref: String,
    /// TLS configuration for HTTPS endpoints, or `None` for cleartext HTTP.
    pub(crate) tls: Option<aos_hub_api::TlsConfiguration>,
    /// Optional provider probe configuration JSON.
    pub(crate) probe_ref: String,
}

/// Validates and constructs an [`EndpointRevisionDraft`].
///
/// # Errors
///
/// Returns an error if `scheme`, `boundary_revision`, `ingress`, `listener_ref`,
/// or HTTPS TLS fields are invalid.
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_endpoint_revision(
    scheme: &str,
    boundary_revision: &str,
    ingress: &str,
    listener_ref: &str,
    tls_provider: &str,
    certificate_ref: &str,
    require_client_certificate: bool,
    probe_ref: &str,
) -> Result<EndpointRevisionDraft, String> {
    let boundary_revision = boundary_revision
        .parse::<i64>()
        .map_err(|_| "Boundary revision must be an integer".to_string())?;
    if boundary_revision <= 0 || listener_ref.trim().is_empty() {
        return Err("Boundary revision and listener reference are required".to_string());
    }
    let is_https = match scheme {
        "https" => true,
        "http" => false,
        _ => return Err("Unsupported endpoint scheme".to_string()),
    };
    if is_https && (tls_provider.trim().is_empty() || certificate_ref.trim().is_empty()) {
        return Err("HTTPS endpoints require a TLS provider and certificate reference".to_string());
    }
    let ingress_kind = match ingress {
        "hub" => aos_hub_api::EndpointIngressKind::Hub as i32,
        "external" => aos_hub_api::EndpointIngressKind::External as i32,
        "layer7" => aos_hub_api::EndpointIngressKind::Layer7 as i32,
        _ => return Err("Unsupported endpoint ingress kind".to_string()),
    };
    let tls = is_https.then(|| aos_hub_api::TlsConfiguration {
        provider: tls_provider.trim().to_string(),
        certificate_ref: certificate_ref.trim().to_string(),
        require_client_certificate,
    });
    Ok(EndpointRevisionDraft {
        boundary_revision,
        ingress_kind,
        listener_ref: listener_ref.trim().to_string(),
        tls,
        probe_ref: probe_ref.trim().to_string(),
    })
}

/// Converts a validated [`EndpointRevisionDraft`] into its protocol message.
#[must_use]
pub(crate) fn endpoint_revision_spec(
    draft: EndpointRevisionDraft,
) -> aos_hub_api::EndpointRevisionSpec {
    aos_hub_api::EndpointRevisionSpec {
        boundary_revision: draft.boundary_revision,
        ingress_kind: draft.ingress_kind,
        listener_configuration_ref: draft.listener_ref,
        tls: draft.tls,
        probe_configuration_ref: draft.probe_ref,
    }
}

/// Returns the exact leaf `update_mask` paths accepted by `PlanStageEndpointGeneration`.
///
/// Omits `revision.tls` for HTTP endpoints so the backend keeps `tls = None`.
#[must_use]
pub(crate) fn endpoint_stage_update_mask(scheme: &str) -> Vec<String> {
    let mut mask = vec![
        "revision.boundary_revision".to_string(),
        "revision.ingress_kind".to_string(),
        "revision.listener_configuration_ref".to_string(),
    ];
    if scheme == "https" {
        mask.push("revision.tls".to_string());
    }
    mask.push("revision.probe_configuration_ref".to_string());
    mask
}

/// Builds a `PlanCreateEndpoint` request with an empty `update_mask`.
#[allow(clippy::too_many_arguments)]
#[must_use]
pub(crate) fn plan_create_endpoint_request(
    stable_id: &str,
    owner_scope_key: &str,
    scheme: &str,
    host: aos_hub_api::EndpointHost,
    effective_port: u32,
    network_policy_id: &str,
    revision: EndpointRevisionDraft,
    idempotency_key: String,
) -> aos_hub_api::PlanEndpointMutationRequest {
    aos_hub_api::PlanEndpointMutationRequest {
        stable_id: stable_id.trim().to_string(),
        owner_scope_key: owner_scope_key.to_string(),
        scheme: scheme.to_string(),
        host: Some(host),
        effective_port,
        network_policy_id: network_policy_id.trim().to_string(),
        revision: Some(endpoint_revision_spec(revision)),
        carry_forward_consumer_scopes: Vec::new(),
        expected_resource_version: String::new(),
        idempotency_key,
        update_mask: Vec::new(),
    }
}

/// Builds a `PlanStageEndpointGeneration` request with exact leaf mask paths.
#[must_use]
pub(crate) fn plan_stage_endpoint_generation_request(
    endpoint_id: &str,
    scheme: &str,
    revision: EndpointRevisionDraft,
    carry_forward_consumer_scopes: Vec<String>,
    expected_resource_version: &str,
    idempotency_key: String,
) -> aos_hub_api::PlanStageEndpointGenerationRequest {
    aos_hub_api::PlanStageEndpointGenerationRequest {
        endpoint_id: endpoint_id.to_string(),
        revision: Some(endpoint_revision_spec(revision)),
        carry_forward_consumer_scopes,
        expected_resource_version: expected_resource_version.to_string(),
        idempotency_key,
        update_mask: endpoint_stage_update_mask(scheme),
    }
}

/// Computes the `update_mask` for `PlanUpdatePlacement`.
///
/// Omits `desired_state` when unchanged so editing `read_order` or
/// `desired_read_enabled` on an already-draining placement does not attempt to
/// set `desired_state` directly.
#[must_use]
pub(crate) fn placement_update_mask(current_state: &str, selected_state: &str) -> Vec<String> {
    let mut mask = Vec::with_capacity(3);
    if selected_state != current_state && matches!(selected_state, "active" | "offline") {
        mask.push("desired_state".to_string());
    }
    mask.push("desired_read_enabled".to_string());
    mask.push("read_order".to_string());
    mask
}

/// Returns the expected resource version for placement-policy create or revise.
///
/// Policy creation requires `"0"` (not `"absent"`).
#[must_use]
pub(crate) fn placement_policy_expected_resource_version(
    existing: Option<&aos_hub_api::PlacementPolicy>,
) -> String {
    existing
        .map(|policy| policy.resource_version.clone())
        .unwrap_or_else(|| "0".to_string())
}

/// Selects distinct default `(first, second)` placement names for pairwise forms.
#[must_use]
pub(crate) fn distinct_placement_pair_defaults(
    placements: &[aos_hub_api::Placement],
) -> (String, String) {
    let first = placements
        .first()
        .map(|placement| placement.name.clone())
        .unwrap_or_default();
    let second = placements
        .iter()
        .find(|placement| placement.name != first)
        .map(|placement| placement.name.clone())
        .unwrap_or_default();
    (first, second)
}

/// Unvalidated form fields for building a [`aos_hub_api::RouteSpec`].
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct RouteSpecDraft {
    /// Selected endpoint stable ID.
    pub(crate) endpoint_id: String,
    /// Selected endpoint generation string.
    pub(crate) endpoint_generation: String,
    /// Canonical base path (preserved on direct updates, omitted on direct creates).
    pub(crate) base_path: String,
    /// Route delivery mode: `"hub-proxy"`, `"hub-redirect"`, or `"direct"`.
    pub(crate) mode: String,
    /// Hub target kind: `"placement"` or `"policy"`.
    pub(crate) target_kind: String,
    /// Placement name or `policy@revision` reference.
    pub(crate) target_ref: String,
    /// Gateway `stable_id@generation` reference for direct routes.
    pub(crate) gateway_ref: String,
    /// Served protocol capability flags.
    pub(crate) capabilities: aos_hub_api::RouteCapabilities,
    /// Whether the route is enabled.
    pub(crate) enabled: bool,
}

/// Validates and builds a [`aos_hub_api::RouteSpec`].
///
/// When `preserve_direct_base_path` is true (used by `RouteUpdate`), a direct
/// route retains its existing canonical `base_path` instead of sending an empty
/// string that fails immutable-identity comparison on non-root direct routes.
///
/// # Errors
///
/// Returns an error if required route fields, generations, paths, or
/// capabilities are missing or invalid.
pub(crate) fn build_route_spec(
    surface: aos_hub_api::SurfaceRef,
    draft: &RouteSpecDraft,
    access_policy: Option<aos_hub_api::DeliveryAccessPolicy>,
    preserve_direct_base_path: bool,
) -> Result<aos_hub_api::RouteSpec, String> {
    use aos_hub_api::route_target::Target;

    let endpoint_generation =
        parse_positive_generation(&draft.endpoint_generation, "Endpoint generation")?;
    let endpoint_id = crate::formatting::required(&draft.endpoint_id, "Endpoint stable ID")?;
    if !draft.capabilities.serves_git
        && !draft.capabilities.serves_cache
        && !draft.capabilities.serves_web
        && !draft.capabilities.serves_oci
    {
        return Err("Select at least one served capability".to_string());
    }

    let (base_path, target, resolved_policy) = if draft.mode == "direct" {
        let (gateway_id, gateway_generation) = parse_generation_ref(&draft.gateway_ref, "Gateway")?;
        let base_path = if preserve_direct_base_path {
            draft.base_path.trim().to_string()
        } else {
            String::new()
        };
        (
            base_path,
            Target::DirectGatewayPlacement(aos_hub_api::DirectGatewayPlacementTarget {
                placement_name: crate::formatting::required(&draft.target_ref, "Placement")?,
                gateway_id,
                gateway_generation,
            }),
            None,
        )
    } else {
        let delivery_kind = match draft.mode.as_str() {
            "hub-proxy" => aos_hub_api::HubDeliveryKind::Proxy as i32,
            "hub-redirect" => aos_hub_api::HubDeliveryKind::Redirect as i32,
            _ => return Err("Unsupported route mode".to_string()),
        };
        let target = if draft.target_kind == "policy" {
            let (policy_name, revision) =
                parse_generation_ref(&draft.target_ref, "Placement policy")?;
            Target::HubPolicyRevision(aos_hub_api::HubPolicyRevisionTarget {
                policy_name,
                revision,
                delivery_kind,
            })
        } else {
            Target::HubPlacement(aos_hub_api::HubPlacementTarget {
                placement_name: crate::formatting::required(&draft.target_ref, "Placement")?,
                delivery_kind,
            })
        };
        let base_path = canonical_route_path(&draft.base_path, "Base path")?;
        let policy =
            access_policy.ok_or_else(|| "Access policy is required for Hub routes".to_string())?;
        (base_path, target, Some(policy))
    };

    Ok(aos_hub_api::RouteSpec {
        surface: Some(surface),
        endpoint_id,
        endpoint_generation,
        base_path,
        target: Some(aos_hub_api::RouteTarget {
            target: Some(target),
        }),
        access_policy: resolved_policy,
        capabilities: Some(draft.capabilities),
        enabled: draft.enabled,
    })
}

/// Ensures `target_ref` names an existing placement when switching to `"direct"` mode.
#[must_use]
pub(crate) fn direct_mode_placement_default(
    current_target_ref: &str,
    placements: &[aos_hub_api::Placement],
) -> String {
    if placements
        .iter()
        .any(|placement| placement.name == current_target_ref)
    {
        current_target_ref.to_string()
    } else {
        placements
            .first()
            .map(|placement| placement.name.clone())
            .unwrap_or_default()
    }
}

/// Returns whether route creation submission must be disabled.
#[must_use]
pub(crate) fn route_create_submit_disabled(
    busy: bool,
    endpoint_id: &str,
    target_ref: &str,
    mode: &str,
    gateway_ref: &str,
) -> bool {
    busy || endpoint_id.trim().is_empty()
        || target_ref.trim().is_empty()
        || (mode == "direct" && gateway_ref.trim().is_empty())
}

/// Returns whether a gateway or route delete button must be disabled.
#[must_use]
pub(crate) fn lifecycle_delete_disabled(busy: bool, enabled: bool) -> bool {
    busy || enabled
}

/// Validates delivery destination capabilities and canonical audiences.
///
/// The backend requires at least one canonical audience from `git`,
/// `nix_cache`, or `web` (OCI is not a canonical audience) and requires every
/// advertised audience to have its matching capability enabled.
///
/// # Errors
///
/// Returns a user-facing validation error if no capability is selected, no
/// canonical audience is selected, or an audience lacks its matching capability.
pub(crate) fn validate_delivery_capabilities_and_audiences(
    capabilities: &aos_hub_api::RouteCapabilities,
    advertise_git: bool,
    advertise_cache: bool,
    advertise_web: bool,
) -> Result<Vec<String>, String> {
    if !capabilities.serves_git
        && !capabilities.serves_cache
        && !capabilities.serves_web
        && !capabilities.serves_oci
    {
        return Err("Select at least one capability for this destination.".to_string());
    }

    let mut audiences = Vec::new();
    if advertise_git {
        if !capabilities.serves_git {
            return Err(
                "Enable the Git capability before making this destination canonical for Git clients."
                    .to_string(),
            );
        }
        audiences.push("git".to_string());
    }
    if advertise_cache {
        if !capabilities.serves_cache {
            return Err(
                "Enable the Nix cache capability before making this destination canonical for Nix clients."
                    .to_string(),
            );
        }
        audiences.push("nix_cache".to_string());
    }
    if advertise_web {
        if !capabilities.serves_web {
            return Err(
                "Enable the Web capability before making this destination canonical for Web clients."
                    .to_string(),
            );
        }
        audiences.push("web".to_string());
    }

    if audiences.is_empty() {
        return Err(
            "Select at least one canonical audience (Git, Nix clients, or Web clients)."
                .to_string(),
        );
    }

    Ok(audiences)
}

/// Returns whether a delivery workflow state is waiting on external verification.
#[must_use]
pub(crate) fn is_delivery_waiting_for_verification(state: &str) -> bool {
    matches!(state, "awaiting_verification" | "waiting_for_verification")
}

/// Builds the console link to the Domains verification workflow for `surface`.
#[must_use]
pub(crate) fn delivery_domains_href(surface: &aos_hub_api::SurfaceRef) -> String {
    let slug = match surface.target.as_ref() {
        Some(
            aos_hub_api::surface_ref::Target::RegistrySlug(slug)
            | aos_hub_api::surface_ref::Target::CacheSlug(slug),
        ) => slug.as_str(),
        None => "",
    };
    match slug.split_once('/') {
        Some((org_slug, _)) if !org_slug.is_empty() => format!("/-/org/{org_slug}/domains"),
        _ => "/-/instance/domains".to_string(),
    }
}

fn canonical_route_path(value: &str, field: &str) -> Result<String, String> {
    let value = value.trim();
    if !value.starts_with('/') || value.contains("//") || value.contains("..") {
        return Err(format!(
            "{field} must be an absolute canonical path without // or .."
        ));
    }
    Ok(value.to_string())
}

fn parse_generation_ref(value: &str, field: &str) -> Result<(String, i64), String> {
    let (id, generation) = value
        .trim()
        .rsplit_once('@')
        .ok_or_else(|| format!("{field} uses stable-id@generation"))?;
    let generation = parse_positive_generation(generation, field)?;
    if id.is_empty() {
        return Err(format!("{field} stable ID is required"));
    }
    Ok((id.to_string(), generation))
}

fn parse_positive_generation(value: &str, field: &str) -> Result<i64, String> {
    let generation = value
        .trim()
        .parse::<i64>()
        .map_err(|_| format!("{field} must be a positive integer"))?;
    if generation <= 0 {
        Err(format!("{field} must be a positive integer"))
    } else {
        Ok(generation)
    }
}

/// Computes the label and positive state for an instance OCI route badge.
#[must_use]
pub(crate) fn instance_oci_route_ready_badge(
    route: &aos_hub_api::InstanceOciRoute,
) -> (&'static str, bool) {
    let enabled = route.spec.as_ref().is_some_and(|spec| spec.enabled);
    if !enabled {
        ("disabled", false)
    } else if route.ready {
        ("ready", true)
    } else {
        ("not ready", false)
    }
}

/// Validates and builds the delivery access policy allowed on an instance OCI route.
///
/// The control plane accepts only `public` and `hub-auth` policies on instance
/// OCI routes.
///
/// # Errors
///
/// Returns an error if `kind` is neither `"public"` nor `"hub-auth"`.
pub(crate) fn build_instance_oci_access_policy(
    kind: &str,
    hub_principals: &str,
    hub_client_classes: &str,
    hub_allow_anonymous_metadata: bool,
) -> Result<aos_hub_api::DeliveryAccessPolicy, String> {
    use aos_hub_api::delivery_access_policy::Policy;

    let policy = match kind.trim() {
        "public" => Policy::Public(true),
        "hub-auth" => Policy::HubAuth(
            crate::formatting::HubAuthDraft {
                principals: hub_principals.to_string(),
                client_classes: hub_client_classes.to_string(),
                allow_anonymous_metadata: hub_allow_anonymous_metadata,
            }
            .into_policy(),
        ),
        _ => {
            return Err(
                "An instance OCI route access policy must be public or hub-auth".to_string(),
            );
        }
    };
    Ok(aos_hub_api::DeliveryAccessPolicy {
        policy: Some(policy),
    })
}

/// Builds a `PlanCreateInstanceOciRoute` request with empty `expected_resource_version`
/// and `update_mask`.
///
/// # Errors
///
/// Returns an error when `stable_id` or `endpoint_id` is empty, or
/// `endpoint_generation` is not a positive integer.
#[allow(clippy::too_many_arguments)]
pub(crate) fn plan_create_instance_oci_route_request(
    stable_id: &str,
    endpoint_id: &str,
    endpoint_generation: &str,
    access_policy: aos_hub_api::DeliveryAccessPolicy,
    default_registry: &str,
    enabled: bool,
    bind_existing_reservation: bool,
    idempotency_key: String,
) -> Result<aos_hub_api::PlanInstanceOciRouteMutationRequest, String> {
    let stable_id = stable_id.trim();
    if stable_id.is_empty() {
        return Err("Instance OCI route stable ID is required".to_string());
    }
    let endpoint_id = endpoint_id.trim();
    if endpoint_id.is_empty() {
        return Err("Endpoint ID is required".to_string());
    }
    let endpoint_generation =
        parse_positive_generation(endpoint_generation, "Endpoint generation")?;
    Ok(aos_hub_api::PlanInstanceOciRouteMutationRequest {
        stable_id: stable_id.to_string(),
        spec: Some(aos_hub_api::InstanceOciRouteSpec {
            endpoint_id: endpoint_id.to_string(),
            endpoint_generation,
            access_policy: Some(access_policy),
            default_registry: default_registry.trim().to_string(),
            enabled,
        }),
        expected_resource_version: String::new(),
        idempotency_key,
        update_mask: Vec::new(),
        bind_existing_reservation,
    })
}

/// Builds a `PlanUpdateInstanceOciRoute` request with an explicit mutable field mask.
///
/// Only fields that actually differ from `current` are placed in `update_mask`.
///
/// # Errors
///
/// Returns an error when the route lacks a current `resource_version`,
/// `endpoint_generation` is invalid, or no mutable fields changed.
pub(crate) fn plan_update_instance_oci_route_request(
    current: &aos_hub_api::InstanceOciRoute,
    endpoint_generation: &str,
    access_policy: aos_hub_api::DeliveryAccessPolicy,
    default_registry: &str,
    enabled: bool,
    idempotency_key: String,
) -> Result<aos_hub_api::PlanInstanceOciRouteMutationRequest, String> {
    if current.resource_version.trim().is_empty() {
        return Err("Instance OCI route resource version is missing".to_string());
    }
    let current_spec = current.spec.as_ref().cloned().unwrap_or_default();
    let desired_generation = parse_positive_generation(endpoint_generation, "Endpoint generation")?;
    let desired_default_registry = default_registry.trim().to_string();

    let mut update_mask = Vec::new();
    if desired_generation != current_spec.endpoint_generation {
        update_mask.push("spec.endpoint_generation".to_string());
    }
    if Some(&access_policy) != current_spec.access_policy.as_ref() {
        update_mask.push("spec.access_policy".to_string());
    }
    if desired_default_registry != current_spec.default_registry {
        update_mask.push("spec.default_registry".to_string());
    }
    if enabled != current_spec.enabled {
        update_mask.push("spec.enabled".to_string());
    }
    if update_mask.is_empty() {
        return Err("No instance OCI route settings changed".to_string());
    }

    Ok(aos_hub_api::PlanInstanceOciRouteMutationRequest {
        stable_id: current.stable_id.clone(),
        spec: Some(aos_hub_api::InstanceOciRouteSpec {
            endpoint_id: current_spec.endpoint_id,
            endpoint_generation: desired_generation,
            access_policy: Some(access_policy),
            default_registry: desired_default_registry,
            enabled,
        }),
        expected_resource_version: current.resource_version.clone(),
        idempotency_key,
        update_mask,
        bind_existing_reservation: false,
    })
}

/// Builds a `PlanDeleteInstanceOciRoute` request for a disabled instance OCI route.
///
/// # Errors
///
/// Returns an error when the route is still enabled or lacks a `resource_version`.
pub(crate) fn plan_delete_instance_oci_route_request(
    current: &aos_hub_api::InstanceOciRoute,
    idempotency_key: String,
) -> Result<aos_hub_api::PlanDeleteTopologyResourceRequest, String> {
    if current.spec.as_ref().is_some_and(|spec| spec.enabled) {
        return Err("Disable the instance OCI route before deleting it".to_string());
    }
    if current.resource_version.trim().is_empty() {
        return Err("Instance OCI route resource version is missing".to_string());
    }
    Ok(aos_hub_api::PlanDeleteTopologyResourceRequest {
        stable_id: current.stable_id.clone(),
        expected_resource_version: Some(current.resource_version.clone()),
        idempotency_key,
    })
}

/// Builds a `PlanConvertRouteToInstanceOciRoute` request.
///
/// # Errors
///
/// Returns an error when `route_id` is empty or `expected_resource_version` is
/// not a positive integer.
pub(crate) fn plan_convert_route_to_instance_oci_route_request(
    route_id: &str,
    expected_resource_version: &str,
    stable_id: &str,
    idempotency_key: String,
) -> Result<aos_hub_api::PlanConvertRouteToInstanceOciRouteRequest, String> {
    let route_id = route_id.trim();
    if route_id.is_empty() {
        return Err("Registry OCI route ID is required".to_string());
    }
    let version = parse_positive_generation(expected_resource_version, "Route resource version")?;
    Ok(aos_hub_api::PlanConvertRouteToInstanceOciRouteRequest {
        route_id: route_id.to_string(),
        expected_resource_version: version.to_string(),
        stable_id: stable_id.trim().to_string(),
        idempotency_key,
    })
}

/// Derives default TLS provider and certificate references from a managed domain.
#[must_use]
pub(crate) fn domain_tls_defaults(domain: &aos_hub_api::Domain) -> (String, String) {
    use aos_hub_api::certificate_configuration::Configuration;

    match domain
        .desired
        .as_ref()
        .and_then(|desired| desired.certificate_configuration.as_ref())
        .and_then(|certificate| certificate.configuration.as_ref())
    {
        Some(Configuration::HubManaged(configuration)) => {
            (configuration.issuer.clone(), domain.stable_id.clone())
        }
        Some(Configuration::External(configuration)) => (
            "external".to_string(),
            configuration.certificate_secret_ref.clone(),
        ),
        None => ("external".to_string(), domain.stable_id.clone()),
    }
}

/// Formats the actual IP origin or a managed-domain reference without inventing a hostname.
#[must_use]
pub(crate) fn endpoint_identity(endpoint: &aos_hub_api::Endpoint) -> String {
    let Some(host) = endpoint.host.as_ref().and_then(|value| value.host.as_ref()) else {
        return "Unknown endpoint host".to_string();
    };

    match host {
        aos_hub_api::endpoint_host::Host::DomainId(value) => {
            format!("Managed domain {value}")
        }
        aos_hub_api::endpoint_host::Host::Ipv4(bytes) => {
            let host = bytes
                .iter()
                .map(u8::to_string)
                .collect::<Vec<_>>()
                .join(".");
            format!("{}://{}:{}", endpoint.scheme, host, endpoint.effective_port)
        }
        aos_hub_api::endpoint_host::Host::Ipv6(bytes) => {
            match <[u8; 16]>::try_from(bytes.as_slice()) {
                Ok(bytes) => format!(
                    "{}://[{}]:{}",
                    endpoint.scheme,
                    std::net::Ipv6Addr::from(bytes),
                    endpoint.effective_port
                ),
                Err(_) => "Invalid IPv6 endpoint".to_string(),
            }
        }
    }
}

/// Extracts human-facing display rows for a storage binding provider specification.
#[must_use]
pub(crate) fn storage_provider_details(
    spec: &aos_hub_api::BindingSpec,
) -> Option<Vec<(&'static str, String)>> {
    use aos_hub_api::binding_spec::Provider;

    let details = match spec.provider.as_ref()? {
        Provider::LocalFilesystem(provider) => {
            vec![("Root path", provider.root_path.clone())]
        }
        Provider::S3(provider) => object_storage_details(
            provider.bucket.clone(),
            provider.prefix.clone(),
            provider.access_mode.clone(),
        ),
        Provider::R2(provider) => object_storage_details(
            provider.bucket.clone(),
            provider.prefix.clone(),
            provider.access_mode.clone(),
        ),
        // The Worker runtime stores the physical R2 bucket name in this field.
        // Calling it a deployment bucket prevents operators from mistaking it
        // for the Worker's JavaScript binding identifier.
        Provider::DeploymentR2(provider) => {
            vec![("Runtime attachment", provider.bucket_binding.clone())]
        }
    };
    Some(details)
}

fn object_storage_details(
    bucket: String,
    prefix: String,
    access_mode: String,
) -> Vec<(&'static str, String)> {
    let mut details = vec![("Bucket", bucket)];
    if !prefix.is_empty() {
        details.push(("Object prefix", prefix));
    }
    if !access_mode.is_empty() {
        details.push(("Access", access_mode));
    }
    details
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binding_health_badge_is_positive_for_valid_and_falls_back_to_unknown() {
        assert_eq!(binding_health_badge(None), ("unknown".to_string(), false));
        assert_eq!(
            binding_health_badge(Some(&aos_hub_api::BindingHealth {
                state: String::new(),
                ..Default::default()
            })),
            ("unknown".to_string(), false)
        );
        assert_eq!(
            binding_health_badge(Some(&aos_hub_api::BindingHealth {
                state: "healthy".to_string(),
                ..Default::default()
            })),
            ("healthy".to_string(), false)
        );
        assert_eq!(
            binding_health_badge(Some(&aos_hub_api::BindingHealth {
                state: "valid".to_string(),
                ..Default::default()
            })),
            ("valid".to_string(), true)
        );
    }

    #[test]
    fn domain_observed_badge_is_positive_for_verified_and_active() {
        assert_eq!(
            domain_observed_badge(None),
            ("DNS unknown · TLS unknown".to_string(), false)
        );
        assert_eq!(
            domain_observed_badge(Some(&aos_hub_api::DomainObservedState {
                dns_state: "verified".to_string(),
                certificate_state: "ready".to_string(),
                ..Default::default()
            })),
            ("DNS verified · TLS ready".to_string(), false)
        );
        assert_eq!(
            domain_observed_badge(Some(&aos_hub_api::DomainObservedState {
                dns_state: "verified".to_string(),
                certificate_state: "active".to_string(),
                ..Default::default()
            })),
            ("DNS verified · TLS active".to_string(), true)
        );
    }

    #[test]
    fn endpoint_observed_badge_is_positive_for_healthy_and_observed() {
        assert_eq!(
            endpoint_observed_badge(None),
            ("unknown".to_string(), false)
        );
        assert_eq!(
            endpoint_observed_badge(Some(&aos_hub_api::EndpointObservedState {
                state: "ready".to_string(),
                listener_observed: true,
                tls_observed: true,
                ..Default::default()
            })),
            ("ready".to_string(), false)
        );
        assert_eq!(
            endpoint_observed_badge(Some(&aos_hub_api::EndpointObservedState {
                state: "healthy".to_string(),
                listener_observed: true,
                tls_observed: true,
                ..Default::default()
            })),
            ("healthy".to_string(), true)
        );
        assert_eq!(
            endpoint_observed_badge(Some(&aos_hub_api::EndpointObservedState {
                state: "healthy".to_string(),
                listener_observed: true,
                tls_observed: false,
                ..Default::default()
            })),
            ("healthy".to_string(), false)
        );
    }

    #[test]
    fn placement_route_and_authority_badges_never_render_blank() {
        assert_eq!(
            placement_observed_badge(Some(&aos_hub_api::PlacementObservation::default())),
            ("unknown".to_string(), false)
        );
        assert_eq!(
            placement_observed_badge(Some(&aos_hub_api::PlacementObservation {
                state: "ready".to_string(),
                ..Default::default()
            })),
            ("ready".to_string(), true)
        );
        assert_eq!(
            route_observed_badge(Some(&aos_hub_api::RouteObservation::default())),
            ("unknown".to_string(), false)
        );
        assert_eq!(
            route_observed_badge(Some(&aos_hub_api::RouteObservation {
                state: "healthy".to_string(),
                ..Default::default()
            })),
            ("healthy".to_string(), true)
        );
        assert_eq!(write_authority_badge(""), ("unknown".to_string(), false));
        assert_eq!(write_authority_badge("ready"), ("ready".to_string(), true));
    }

    #[test]
    fn binding_create_sends_empty_update_mask_and_scopes_providers() {
        let provider = aos_hub_api::binding_spec::Provider::S3(aos_hub_api::S3StorageProvider {
            bucket: "artifacts".to_string(),
            access_mode: "private".to_string(),
            ..Default::default()
        });
        let request = plan_create_binding_request(
            " binding:primary ",
            "org:acme",
            " primary ",
            provider,
            "key-1".to_string(),
        );
        assert_eq!(request.stable_id, "binding:primary");
        assert!(request.expected_resource_version.is_empty());
        assert!(request.update_mask.is_empty());

        let org_providers: Vec<&str> = binding_provider_options("org:acme")
            .iter()
            .map(|(value, _)| *value)
            .collect();
        assert_eq!(org_providers, vec!["s3", "r2"]);

        let instance_providers: Vec<&str> = binding_provider_options("instance")
            .iter()
            .map(|(value, _)| *value)
            .collect();
        assert!(instance_providers.contains(&"local-fs"));
        assert!(instance_providers.contains(&"deployment-r2"));
    }

    #[test]
    fn binding_ref_and_credential_support_distinguish_instance_default_and_private_s3() {
        let default_binding = aos_hub_api::Binding {
            stable_id: "instance-default".to_string(),
            owner_scope_key: "instance".to_string(),
            spec: Some(aos_hub_api::BindingSpec {
                name: "default".to_string(),
                provider: Some(aos_hub_api::binding_spec::Provider::LocalFilesystem(
                    aos_hub_api::LocalFilesystemStorageProvider {
                        root_path: "/var/lib/aos-hub".to_string(),
                    },
                )),
            }),
            ..Default::default()
        };
        assert_eq!(
            binding_ref(&default_binding, None),
            Some(aos_hub_api::BindingRef {
                target: Some(aos_hub_api::binding_ref::Target::InstanceDefault(true)),
            })
        );
        assert!(!binding_supports_credentials(&default_binding));

        let secondary_instance_binding = aos_hub_api::Binding {
            stable_id: "binding:secondary".to_string(),
            owner_scope_key: "instance".to_string(),
            spec: Some(aos_hub_api::BindingSpec {
                name: "secondary".to_string(),
                provider: Some(aos_hub_api::binding_spec::Provider::S3(
                    aos_hub_api::S3StorageProvider {
                        bucket: "secondary".to_string(),
                        access_mode: "private".to_string(),
                        ..Default::default()
                    },
                )),
            }),
            ..Default::default()
        };
        assert_eq!(binding_ref(&secondary_instance_binding, None), None);
        assert!(binding_supports_credentials(&secondary_instance_binding));

        let public_r2 = aos_hub_api::Binding {
            stable_id: "binding:pub-r2".to_string(),
            owner_scope_key: "org:acme".to_string(),
            spec: Some(aos_hub_api::BindingSpec {
                name: "pub-r2".to_string(),
                provider: Some(aos_hub_api::binding_spec::Provider::R2(
                    aos_hub_api::R2StorageProvider {
                        bucket: "pub".to_string(),
                        access_mode: "public".to_string(),
                        ..Default::default()
                    },
                )),
            }),
            ..Default::default()
        };
        assert!(!binding_supports_credentials(&public_r2));
        assert_eq!(
            binding_ref(&public_r2, Some("acme")),
            Some(aos_hub_api::BindingRef {
                target: Some(aos_hub_api::binding_ref::Target::Organization(
                    aos_hub_api::OrganizationBindingRef {
                        org_slug: "acme".to_string(),
                        name: "pub-r2".to_string(),
                    }
                )),
            })
        );
    }

    #[test]
    fn new_consumer_grants_send_empty_expected_resource_version() {
        let request =
            plan_new_consumer_grant_request("endpoint", "ep:1", 2, " org:beta ", "k".to_string());
        assert!(request.expected_resource_version.is_empty());
        assert_eq!(request.consumer_scope_key, "org:beta");
        assert_eq!(request.resource_generation, 2);

        let existing = aos_hub_api::ConsumerScopeGrant {
            resource_kind: "endpoint".to_string(),
            resource_stable_id: "ep:1".to_string(),
            resource_generation: 2,
            consumer_scope_key: "org:beta".to_string(),
            resource_version: "7".to_string(),
            grant_kind: "explicit".to_string(),
            state: "active".to_string(),
            ..Default::default()
        };
        let revoke = plan_revoke_consumer_grant_request(&existing, "k2".to_string(), Vec::new());
        assert_eq!(revoke.expected_resource_version, "7");
        assert!(revoke.pin_resolutions.is_empty());
        assert_eq!(active_explicit_grant_scopes(&[existing]), vec!["org:beta"]);
    }

    #[test]
    fn pin_resolutions_seed_merge_validate_and_attach_to_grant_and_boundary_plans() {
        let ep_impact = aos_hub_api::TopologyPinImpact {
            pin_id: "pin:ep-1".to_string(),
            target_kind: "endpoint".to_string(),
            target_stable_id: "ep:edge".to_string(),
            target_generation: 1,
            configuration_digest: "sha256:old".to_string(),
            expected_source_resource_version: "4".to_string(),
            allowed_actions: vec![
                aos_hub_api::PinResolutionAction::MoveEndpoint as i32,
                aos_hub_api::PinResolutionAction::Release as i32,
            ],
        };
        let route_impact = aos_hub_api::TopologyPinImpact {
            pin_id: "pin:route-1".to_string(),
            target_kind: "route".to_string(),
            target_stable_id: "route:primary".to_string(),
            target_generation: 2,
            configuration_digest: "sha256:r1".to_string(),
            expected_source_resource_version: "9".to_string(),
            allowed_actions: vec![
                aos_hub_api::PinResolutionAction::ReplaceRoute as i32,
                aos_hub_api::PinResolutionAction::Release as i32,
            ],
        };

        let mut drafts =
            pin_resolution_drafts_from_impacts(&[ep_impact.clone(), route_impact.clone()]);
        assert_eq!(drafts.len(), 2);
        assert_eq!(drafts[0].action, "release");
        assert_eq!(drafts[0].replacement_stable_id, "ep:edge");
        assert_eq!(drafts[0].replacement_expected_resource_version, "4");
        assert_eq!(drafts[1].action, "release");

        // Switch endpoint to move_endpoint and route to replace_route.
        drafts[0].action = "move_endpoint".to_string();
        drafts[0].replacement_generation = "2".to_string();
        drafts[0].replacement_configuration_digest = "sha256:ep-gen-2".to_string();

        drafts[1].action = "replace_route".to_string();
        drafts[1].replacement_stable_id = "route:backup".to_string();
        drafts[1].replacement_generation = "3".to_string();
        drafts[1].replacement_configuration_digest = "sha256:r2".to_string();
        drafts[1].replacement_expected_resource_version = "5".to_string();

        // Merging refreshed impacts preserves existing user choices for matching pin IDs.
        let merged = merge_pin_resolution_drafts_from_impacts(&drafts, &[ep_impact, route_impact]);
        assert_eq!(merged[0].action, "move_endpoint");
        assert_eq!(merged[0].replacement_generation, "2");
        assert_eq!(merged[1].action, "replace_route");
        assert_eq!(merged[1].replacement_stable_id, "route:backup");

        let built = build_pin_resolutions(&merged).expect("valid pin resolutions");
        assert_eq!(built.len(), 2);
        assert_eq!(built[0].pin_id, "pin:ep-1");
        assert!(matches!(
            built[0].resolution,
            Some(aos_hub_api::pin_resolution::Resolution::MoveEndpoint(ref mv))
                if mv.expected_source_resource_version == "4"
                    && mv.replacement_endpoint.as_ref().is_some_and(|t| {
                        t.resource_kind == "endpoint"
                            && t.resource_stable_id == "ep:edge"
                            && t.resource_generation == 2
                    })
        ));
        assert!(matches!(
            built[1].resolution,
            Some(aos_hub_api::pin_resolution::Resolution::ReplaceRoute(ref rep))
                if rep.expected_source_resource_version == "9"
                    && rep.replacement_route.as_ref().is_some_and(|t| {
                        t.resource_kind == "route"
                            && t.resource_stable_id == "route:backup"
                            && t.resource_generation == 3
                    })
        ));

        // Duplicate pin IDs, same-route replacements, wrong endpoint stable IDs, and disallowed actions fail.
        let dup = vec![merged[0].clone(), merged[0].clone()];
        assert!(build_pin_resolutions(&dup).is_err());

        let mut same_route = merged[1].clone();
        same_route.replacement_stable_id = "route:primary".to_string();
        assert!(build_pin_resolutions(&[same_route]).is_err());

        let mut wrong_endpoint = merged[0].clone();
        wrong_endpoint.replacement_stable_id = "ep:other".to_string();
        assert!(build_pin_resolutions(&[wrong_endpoint]).is_err());

        let mut disallowed = merged[0].clone();
        disallowed.action = "replace_route".to_string();
        assert!(build_pin_resolutions(&[disallowed]).is_err());

        // Coordinated activation attaches resolutions; overlap and retire omit them.
        let coordinated = plan_network_policy_lifecycle_request(
            "boundary:corp",
            2,
            true,
            "coordinated",
            true,
            "3",
            "k-coord".to_string(),
            &merged,
        )
        .expect("coordinated lifecycle plan");
        assert_eq!(coordinated.activation_mode, "coordinated");
        assert!(coordinated.default_for_new_plans);
        assert_eq!(coordinated.pin_resolutions.len(), 2);

        let overlap = plan_network_policy_lifecycle_request(
            "boundary:corp",
            2,
            true,
            "overlap",
            true,
            "3",
            "k-overlap".to_string(),
            &merged,
        )
        .expect("overlap lifecycle plan");
        assert!(overlap.pin_resolutions.is_empty());

        let retire = plan_network_policy_lifecycle_request(
            "boundary:corp",
            1,
            false,
            "coordinated",
            true,
            "3",
            "k-retire".to_string(),
            &merged,
        )
        .expect("retire lifecycle plan");
        assert!(retire.activation_mode.is_empty());
        assert!(!retire.default_for_new_plans);
        assert!(retire.pin_resolutions.is_empty());
    }

    #[test]
    fn network_policy_kinds_and_identity_fields_match_backend_rules() {
        let kinds: Vec<&str> = NETWORK_POLICY_KIND_OPTIONS
            .iter()
            .map(|(value, _)| *value)
            .collect();
        assert!(kinds.contains(&"source_allowlist"));
        assert!(kinds.contains(&"trusted_ingress"));
        assert!(!kinds.contains(&"source-allowlist"));
        assert!(!kinds.contains(&"trusted-ingress"));

        assert!(network_policy_kind_uses_resource_id("vpc"));
        assert!(!network_policy_kind_uses_listener_id("vpc"));
        assert!(!network_policy_kind_uses_resource_id("trusted_ingress"));
        assert!(network_policy_kind_uses_listener_id("trusted_ingress"));

        let vpc =
            build_network_policy_identity("vpc", "aws", "123", "vpc-1", "should-be-omitted", "")
                .expect("vpc identity");
        assert_eq!(
            vpc,
            aos_hub_api::network_policy_identity::Identity::ProviderNetwork(
                aos_hub_api::ProviderNetworkIdentity {
                    provider: "aws".to_string(),
                    account_or_tenant: "123".to_string(),
                    resource_id: "vpc-1".to_string(),
                    listener_id: String::new(),
                }
            )
        );

        let trusted = build_network_policy_identity(
            "trusted_ingress",
            "cloudflare",
            "acct-1",
            "should-be-omitted",
            "listener-1",
            "",
        )
        .expect("trusted_ingress identity");
        assert_eq!(
            trusted,
            aos_hub_api::network_policy_identity::Identity::TrustedIngress(
                aos_hub_api::ProviderNetworkIdentity {
                    provider: "cloudflare".to_string(),
                    account_or_tenant: "acct-1".to_string(),
                    resource_id: String::new(),
                    listener_id: "listener-1".to_string(),
                }
            )
        );

        let allowlist =
            build_network_policy_identity("source_allowlist", "", "", "", "", "allowlist:corp")
                .expect("source_allowlist identity");
        assert_eq!(
            allowlist,
            aos_hub_api::network_policy_identity::Identity::SourceAllowlistId(
                "allowlist:corp".to_string()
            )
        );

        assert!(
            plan_create_network_policy_request(
                "   ",
                "instance",
                "Corp",
                "source_allowlist",
                allowlist.clone(),
                aos_hub_api::NetworkPolicyRevisionSpec::default(),
                "k".to_string(),
            )
            .is_err()
        );
        let created = plan_create_network_policy_request(
            "boundary:corp",
            "instance",
            "Corp",
            "source_allowlist",
            allowlist,
            aos_hub_api::NetworkPolicyRevisionSpec::default(),
            "k".to_string(),
        )
        .expect("valid create network policy request");
        assert_eq!(created.stable_id, "boundary:corp");
    }

    #[test]
    fn endpoint_create_stage_masks_and_http_tls_match_backend_contract() {
        let http_draft = build_endpoint_revision(
            "http",
            "2",
            "external",
            "listener:http",
            "ignored",
            "ignored",
            true,
            "",
        )
        .expect("http revision");
        assert!(http_draft.tls.is_none());
        let http_spec = endpoint_revision_spec(http_draft.clone());
        assert!(http_spec.tls.is_none());

        let create = plan_create_endpoint_request(
            "ep:http",
            "instance",
            "http",
            aos_hub_api::EndpointHost::default(),
            80,
            "boundary:public",
            http_draft.clone(),
            "k1".to_string(),
        );
        assert!(create.update_mask.is_empty());

        let stage_http = plan_stage_endpoint_generation_request(
            "ep:http",
            "http",
            http_draft,
            vec!["org:acme".to_string()],
            "3",
            "k2".to_string(),
        );
        assert_eq!(
            stage_http.update_mask,
            vec![
                "revision.boundary_revision",
                "revision.ingress_kind",
                "revision.listener_configuration_ref",
                "revision.probe_configuration_ref",
            ]
        );
        assert_eq!(stage_http.carry_forward_consumer_scopes, vec!["org:acme"]);

        let https_draft = build_endpoint_revision(
            "https",
            "2",
            "external",
            "listener:https",
            "acme",
            "cert:1",
            false,
            "",
        )
        .expect("https revision");
        assert!(https_draft.tls.is_some());
        let stage_https = plan_stage_endpoint_generation_request(
            "ep:https",
            "https",
            https_draft,
            Vec::new(),
            "4",
            "k3".to_string(),
        );
        assert_eq!(
            stage_https.update_mask,
            vec![
                "revision.boundary_revision",
                "revision.ingress_kind",
                "revision.listener_configuration_ref",
                "revision.tls",
                "revision.probe_configuration_ref",
            ]
        );
    }

    #[test]
    fn placement_update_mask_and_policy_create_version_match_backend() {
        assert_eq!(
            placement_update_mask("draining", "draining"),
            vec!["desired_read_enabled", "read_order"]
        );
        assert_eq!(
            placement_update_mask("active", "active"),
            vec!["desired_read_enabled", "read_order"]
        );
        assert_eq!(
            placement_update_mask("active", "offline"),
            vec!["desired_state", "desired_read_enabled", "read_order"]
        );
        assert_eq!(placement_policy_expected_resource_version(None), "0");
        assert_eq!(
            placement_policy_expected_resource_version(Some(&aos_hub_api::PlacementPolicy {
                resource_version: "9".to_string(),
                ..Default::default()
            })),
            "9"
        );

        let placements = vec![
            aos_hub_api::Placement {
                name: "primary".to_string(),
                ..Default::default()
            },
            aos_hub_api::Placement {
                name: "replica".to_string(),
                ..Default::default()
            },
        ];
        assert_eq!(
            distinct_placement_pair_defaults(&placements),
            ("primary".to_string(), "replica".to_string())
        );
        assert_eq!(
            distinct_placement_pair_defaults(&placements[..1]),
            ("primary".to_string(), String::new())
        );
    }

    #[test]
    fn direct_route_update_preserves_base_path_while_create_omits_it() {
        let surface = aos_hub_api::SurfaceRef {
            target: Some(aos_hub_api::surface_ref::Target::RegistrySlug(
                "acme/main".to_string(),
            )),
        };
        let draft = RouteSpecDraft {
            endpoint_id: "ep:cdn".to_string(),
            endpoint_generation: "1".to_string(),
            base_path: "/cdn/acme/main".to_string(),
            mode: "direct".to_string(),
            target_kind: "placement".to_string(),
            target_ref: "primary".to_string(),
            gateway_ref: "gw:cdn@2".to_string(),
            capabilities: aos_hub_api::RouteCapabilities {
                serves_git: true,
                serves_cache: false,
                serves_web: true,
                serves_oci: false,
            },
            enabled: true,
        };
        let create_spec =
            build_route_spec(surface.clone(), &draft, None, false).expect("direct create spec");
        assert!(create_spec.base_path.is_empty());

        let update_spec =
            build_route_spec(surface, &draft, None, true).expect("direct update spec");
        assert_eq!(update_spec.base_path, "/cdn/acme/main");

        assert!(route_create_submit_disabled(
            false, "ep:cdn", "primary", "direct", ""
        ));
        assert!(!route_create_submit_disabled(
            false, "ep:cdn", "primary", "direct", "gw:cdn@2"
        ));
        assert!(lifecycle_delete_disabled(false, true));
        assert!(!lifecycle_delete_disabled(false, false));

        let placements = vec![aos_hub_api::Placement {
            name: "primary".to_string(),
            ..Default::default()
        }];
        assert_eq!(
            direct_mode_placement_default("policy-a@1", &placements),
            "primary"
        );
    }

    #[test]
    fn delivery_audiences_require_non_empty_supported_capabilities() {
        let git_only = aos_hub_api::RouteCapabilities {
            serves_git: true,
            serves_cache: false,
            serves_web: false,
            serves_oci: true,
        };
        assert_eq!(
            validate_delivery_capabilities_and_audiences(&git_only, true, false, false),
            Ok(vec!["git".to_string()])
        );
        assert!(
            validate_delivery_capabilities_and_audiences(&git_only, false, false, false).is_err()
        );
        assert!(
            validate_delivery_capabilities_and_audiences(&git_only, true, true, false).is_err()
        );
        assert!(is_delivery_waiting_for_verification(
            "awaiting_verification"
        ));
        assert!(is_delivery_waiting_for_verification(
            "waiting_for_verification"
        ));
        assert!(!is_delivery_waiting_for_verification("ready"));

        assert_eq!(
            delivery_domains_href(&aos_hub_api::SurfaceRef {
                target: Some(aos_hub_api::surface_ref::Target::RegistrySlug(
                    "acme/main".to_string()
                ))
            }),
            "/-/org/acme/domains"
        );
        assert_eq!(
            delivery_domains_href(&aos_hub_api::SurfaceRef {
                target: Some(aos_hub_api::surface_ref::Target::CacheSlug(
                    "shared".to_string()
                ))
            }),
            "/-/instance/domains"
        );
    }

    #[test]
    fn instance_oci_route_builders_enforce_backend_contract() {
        let public = build_instance_oci_access_policy("public", "", "", false)
            .expect("public access policy");
        assert!(build_instance_oci_access_policy("private-network", "", "", false).is_err());

        let create = plan_create_instance_oci_route_request(
            " instance-oci:main ",
            " ep:oci ",
            "2",
            public.clone(),
            " acme/core ",
            true,
            true,
            "k-create".to_string(),
        )
        .expect("create request");
        assert_eq!(create.stable_id, "instance-oci:main");
        assert!(create.expected_resource_version.is_empty());
        assert!(create.update_mask.is_empty());
        assert!(create.bind_existing_reservation);
        let spec = create.spec.as_ref().expect("spec");
        assert_eq!(spec.endpoint_id, "ep:oci");
        assert_eq!(spec.endpoint_generation, 2);
        assert_eq!(spec.default_registry, "acme/core");
        assert!(spec.enabled);

        assert!(
            plan_create_instance_oci_route_request(
                "",
                "ep:oci",
                "1",
                public.clone(),
                "",
                true,
                false,
                "k".to_string()
            )
            .is_err()
        );

        let route = aos_hub_api::InstanceOciRoute {
            stable_id: "instance-oci:main".to_string(),
            spec: create.spec.clone(),
            canonical_rendered_url: "https://oci.example.test".to_string(),
            ready: true,
            resource_version: "4".to_string(),
            created_at: 10,
            updated_at: 20,
        };
        assert_eq!(instance_oci_route_ready_badge(&route), ("ready", true));
        assert!(plan_delete_instance_oci_route_request(&route, "k-del".to_string()).is_err());

        assert!(
            plan_update_instance_oci_route_request(
                &route,
                "2",
                public.clone(),
                "acme/core",
                true,
                "k-noop".to_string(),
            )
            .is_err()
        );

        let update = plan_update_instance_oci_route_request(
            &route,
            "3",
            build_instance_oci_access_policy("hub-auth", "user:1", "oci", true)
                .expect("hub-auth policy"),
            "",
            false,
            "k-upd".to_string(),
        )
        .expect("update request");
        assert_eq!(update.expected_resource_version, "4");
        assert!(!update.bind_existing_reservation);
        assert_eq!(
            update.update_mask,
            vec![
                "spec.endpoint_generation",
                "spec.access_policy",
                "spec.default_registry",
                "spec.enabled",
            ]
        );

        let mut disabled = route;
        disabled.spec.as_mut().expect("spec").enabled = false;
        assert_eq!(
            instance_oci_route_ready_badge(&disabled),
            ("disabled", false)
        );
        let delete = plan_delete_instance_oci_route_request(&disabled, "k-del".to_string())
            .expect("delete disabled route");
        assert_eq!(delete.stable_id, "instance-oci:main");
        assert_eq!(delete.expected_resource_version.as_deref(), Some("4"));

        let convert = plan_convert_route_to_instance_oci_route_request(
            " route:oci-root ",
            "7",
            " instance-oci:migrated ",
            "k-conv".to_string(),
        )
        .expect("convert request");
        assert_eq!(convert.route_id, "route:oci-root");
        assert_eq!(convert.expected_resource_version, "7");
        assert_eq!(convert.stable_id, "instance-oci:migrated");
        assert!(
            plan_convert_route_to_instance_oci_route_request(
                "route:oci-root",
                "0",
                "",
                "k".to_string()
            )
            .is_err()
        );
    }

    #[test]
    fn http_endpoint_revision_omits_tls_configuration() {
        let revision = build_endpoint_revision(
            "http",
            "3",
            "external",
            "listener:cdn",
            "ignored",
            "ignored",
            true,
            "",
        )
        .expect("HTTP endpoint revision");
        assert_eq!(revision.boundary_revision, 3);
        assert!(revision.tls.is_none());
    }

    #[test]
    fn https_endpoint_revision_requires_tls_identity() {
        let error =
            build_endpoint_revision("https", "1", "external", "listener:cdn", "", "", false, "")
                .expect_err("missing HTTPS TLS identity must fail");
        assert!(error.contains("TLS provider"));
    }

    #[test]
    fn external_domain_supplies_endpoint_tls_defaults() {
        let domain = aos_hub_api::Domain {
            stable_id: "domain:cdn".to_string(),
            desired: Some(aos_hub_api::DomainDesiredState {
                certificate_configuration: Some(aos_hub_api::CertificateConfiguration {
                    configuration: Some(
                        aos_hub_api::certificate_configuration::Configuration::External(
                            aos_hub_api::ExternalCertificateConfiguration {
                                certificate_secret_ref: "secret:cdn-cert".to_string(),
                            },
                        ),
                    ),
                }),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert_eq!(
            domain_tls_defaults(&domain),
            ("external".to_string(), "secret:cdn-cert".to_string())
        );
    }

    #[test]
    fn managed_domain_identity_is_not_rendered_as_a_hostname() {
        let endpoint = aos_hub_api::Endpoint {
            scheme: "https".to_string(),
            effective_port: 443,
            host: Some(aos_hub_api::EndpointHost {
                host: Some(aos_hub_api::endpoint_host::Host::DomainId(
                    "domain:cdn".to_string(),
                )),
            }),
            ..Default::default()
        };

        assert_eq!(endpoint_identity(&endpoint), "Managed domain domain:cdn");
    }

    #[test]
    fn deployment_binding_displays_runtime_attachment() {
        let spec = aos_hub_api::BindingSpec {
            name: "default".to_string(),
            provider: Some(aos_hub_api::binding_spec::Provider::DeploymentR2(
                aos_hub_api::DeploymentR2StorageProvider {
                    bucket_binding: "REGISTRY_BUCKET".to_string(),
                },
            )),
        };
        assert_eq!(
            storage_provider_details(&spec),
            Some(vec![("Runtime attachment", "REGISTRY_BUCKET".to_string())])
        );
    }
}
