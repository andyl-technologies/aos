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

/// Builds a consumer-scope grant revocation plan request carrying the grant CAS.
#[must_use]
pub(crate) fn plan_revoke_consumer_grant_request(
    grant: &aos_hub_api::ConsumerScopeGrant,
    idempotency_key: String,
) -> aos_hub_api::PlanConsumerScopeGrantRequest {
    aos_hub_api::PlanConsumerScopeGrantRequest {
        resource_kind: grant.resource_kind.clone(),
        resource_stable_id: grant.resource_stable_id.clone(),
        resource_generation: grant.resource_generation,
        consumer_scope_key: grant.consumer_scope_key.clone(),
        expected_resource_version: grant.resource_version.clone(),
        idempotency_key,
        pin_resolutions: Vec::new(),
    }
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
        let revoke = plan_revoke_consumer_grant_request(&existing, "k2".to_string());
        assert_eq!(revoke.expected_resource_version, "7");
        assert_eq!(active_explicit_grant_scopes(&[existing]), vec!["org:beta"]);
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
}
