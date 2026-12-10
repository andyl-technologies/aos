//! Formats stable versioned JSON envelopes and readable topology responses.
//!
//! Machine output uses the following envelope shape:
//!
//! ```json
//! {"schema_version":"aos.hub.cli/v1","kind":"example","data":{}}
//! ```
//!
//! Human output renders concise key-value summaries and aligned tables rather
//! than raw JSON dumps.

use anyhow::Result;
use aos_cli_ui::output::Printer;
use serde::Serialize;

/// Version of the stable JSON envelope emitted by every `aos hub` command.
const HUB_CLI_JSON_SCHEMA: &str = "aos.hub.cli/v1";

/// Maximum scalar columns selected automatically for a human-readable list table.
const MAX_TABLE_COLUMNS: usize = 6;

/// Preferred table column order for human-readable inventory lists.
const PREFERRED_TABLE_COLUMNS: &[&str] = &[
    "slug",
    "stable_id",
    "id",
    "operation_id",
    "workflow_id",
    "plan_id",
    "job_id",
    "root_id",
    "token_id",
    "invitation_id",
    "name",
    "hostname",
    "origin",
    "email",
    "repository",
    "tag",
    "digest",
    "kind",
    "role",
    "state",
    "status",
    "visibility",
    "verdict",
    "scope",
    "owner_scope_key",
    "authorization_scope_key",
    "resource_version",
];

/// Converts canonical Connect-JSON lowerCamelCase keys to the CLI's stable
/// snake_case machine-output convention.
///
/// Leading uppercase characters are lowercased without inserting a leading `_`,
/// so PascalCase keys (if any appear in nested maps) normalize cleanly instead
/// of acquiring a leading underscore.
pub(super) fn snake_case_json(value: serde_json::Value) -> serde_json::Value {
    match value {
        serde_json::Value::Object(object) => serde_json::Value::Object(
            object
                .into_iter()
                .map(|(key, value)| {
                    let mut converted = String::with_capacity(key.len());
                    for (index, character) in key.chars().enumerate() {
                        if character.is_ascii_uppercase() {
                            if index != 0 {
                                converted.push('_');
                            }
                            converted.push(character.to_ascii_lowercase());
                        } else {
                            converted.push(character);
                        }
                    }
                    (converted, snake_case_json(value))
                })
                .collect(),
        ),
        serde_json::Value::Array(values) => {
            serde_json::Value::Array(values.into_iter().map(snake_case_json).collect())
        }
        scalar => scalar,
    }
}

/// Wraps Hub machine output in the stable, explicitly versioned CLI schema.
fn hub_json_envelope(kind: &str, data: serde_json::Value) -> serde_json::Value {
    serde_json::json!({
        "schema_version": HUB_CLI_JSON_SCHEMA,
        "kind": kind,
        "data": snake_case_json(data),
    })
}

/// Prints one Hub JSON envelope when machine output is active.
pub(super) fn print_hub_json(printer: &Printer, kind: &str, data: serde_json::Value) -> bool {
    printer.json_if_active(&hub_json_envelope(kind, data))
}

/// Explicit stable `aos.hub.cli/v1` `"kind"` identifier for ConnectRPC
/// responses emitted by `aos hub --json`.
///
/// Declaring the wire `"kind"` explicitly decouples public CLI machine output
/// from Rust's unstable `std::any::type_name` formatting.
pub(in crate::commands) trait HubCliResponse {
    const CLI_KIND: &'static str;
}

macro_rules! impl_hub_cli_response {
    ($($ty:ident => $kind:literal),+ $(,)?) => {
        $(
            impl HubCliResponse for aos_hub_client::hub_types::$ty {
                const CLI_KIND: &'static str = $kind;
            }
        )+
    };
}

impl_hub_cli_response! {
    AbilityDeploymentReporter => "ability_deployment_reporter",
    AcceptInvitationResponse => "accept_invitation_response",
    AccessTokenResponse => "access_token_response",
    AccessTokenRetirementResponse => "access_token_retirement_response",
    BinaryCacheResponse => "binary_cache_response",
    BindingCredentialResponse => "binding_credential_response",
    BindingResponse => "binding_response",
    BindingWriteRevisionResponse => "binding_write_revision_response",
    CacheClosureResponse => "cache_closure_response",
    CacheGcDeletionJobResponse => "cache_gc_deletion_job_response",
    CacheGcGenerationResponse => "cache_gc_generation_response",
    CacheGcPlanResponse => "cache_gc_plan_response",
    CacheGcRunResponse => "cache_gc_run_response",
    CacheIntegrationResponse => "cache_integration_response",
    ComparePackageDocumentationResponse => "compare_package_documentation_response",
    ConsumerCacheChangesetResponse => "consumer_cache_changeset_response",
    ConsumerCacheStackResponse => "consumer_cache_stack_response",
    ConsumerCacheStackValidationResponse => "consumer_cache_stack_validation_response",
    ConsumerScopeGrantResponse => "consumer_scope_grant_response",
    ContainerDeletionResponse => "container_deletion_response",
    ContainerGcPlacementActionResponse => "container_gc_placement_action_response",
    ContainerGcPlanResponse => "container_gc_plan_response",
    ContainerGcRunResponse => "container_gc_run_response",
    ContainerLayerResponse => "container_layer_response",
    ContainerManifestResponse => "container_manifest_response",
    ContainerNamespaceResponse => "container_namespace_response",
    ContainerPlatformResponse => "container_platform_response",
    ContainerProvenanceResponse => "container_provenance_response",
    ContainerPublication => "container_publication",
    ContainerRegistryPurgeFenceResponse => "container_registry_purge_fence_response",
    ContainerRepositoryResponse => "container_repository_response",
    ContainerRetentionPolicyResponse => "container_retention_policy_response",
    ContainerTagResolutionResponse => "container_tag_resolution_response",
    ContainerTagResponse => "container_tag_response",
    ContainerUntrackedRepairResponse => "container_untracked_repair_response",
    CoverageResponse => "coverage_response",
    CreateWebhookResponse => "create_webhook_response",
    DeleteTopologyResourceResponse => "delete_topology_resource_response",
    DeliveryWorkflowResponse => "delivery_workflow_response",
    DomainResponse => "domain_response",
    EndpointGenerationResponse => "endpoint_generation_response",
    EndpointResponse => "endpoint_response",
    ExplainRetentionResponse => "explain_retention_response",
    ExplainRouteResponse => "explain_route_response",
    ExplainSurfaceRequestResponse => "explain_surface_request_response",
    GatewayResponse => "gateway_response",
    GatewayRoutePreviewResponse => "gateway_route_preview_response",
    GetBindingResponse => "get_binding_response",
    GetCacheGcPolicyResponse => "get_cache_gc_policy_response",
    GetCacheObjectResponse => "get_cache_object_response",
    GetChangesetResponse => "get_changeset_response",
    GetChannelResponse => "get_channel_response",
    GetImageResponse => "get_image_response",
    GetInstanceSettingsResponse => "get_instance_settings_response",
    GetPackageAbilityReferenceResponse => "get_package_ability_reference_response",
    GetPackageDocumentationResponse => "get_package_documentation_response",
    GetPackageDocumentationSchemaResponse => "get_package_documentation_schema_response",
    GetPackageOptionResponse => "get_package_option_response",
    GetPackageResponse => "get_package_response",
    GetPlacementResponse => "get_placement_response",
    GetRegistryResponse => "get_registry_response",
    GetReleaseAbilityGraphResponse => "get_release_ability_graph_response",
    GetSurfaceTopologyResponse => "get_surface_topology_response",
    GetWriteAuthorityResponse => "get_write_authority_response",
    GitDiffResponse => "git_diff_response",
    GitLogResponse => "git_log_response",
    IdentityProviderResponse => "identity_provider_response",
    InstanceMaintenanceTriggerResponse => "instance_maintenance_trigger_response",
    InstanceOciRouteResponse => "instance_oci_route_response",
    InvitationResponse => "invitation_response",
    ListAccessTokensResponse => "list_access_tokens_response",
    ListAuditResponse => "list_audit_response",
    ListBinaryCachesResponse => "list_binary_caches_response",
    ListBindingWriteRevisionsResponse => "list_binding_write_revisions_response",
    ListBindingsResponse => "list_bindings_response",
    ListCacheGcDeletionJobsResponse => "list_cache_gc_deletion_jobs_response",
    ListCacheGcRunsResponse => "list_cache_gc_runs_response",
    ListCacheIntegrationsResponse => "list_cache_integrations_response",
    ListChangeRequestsResponse => "list_change_requests_response",
    ListChangesetsResponse => "list_changesets_response",
    ListChannelsResponse => "list_channels_response",
    ListContainerGcBlockersResponse => "list_container_gc_blockers_response",
    ListContainerGcCandidatesResponse => "list_container_gc_candidates_response",
    ListContainerGcPlacementActionsResponse => "list_container_gc_placement_actions_response",
    ListContainerGcRunsResponse => "list_container_gc_runs_response",
    ListContainerLayersResponse => "list_container_layers_response",
    ListContainerPlatformsResponse => "list_container_platforms_response",
    ListContainerPublicationsResponse => "list_container_publications_response",
    ListContainerReferrersResponse => "list_container_referrers_response",
    ListContainerRepositoriesResponse => "list_container_repositories_response",
    ListContainerTagHistoryResponse => "list_container_tag_history_response",
    ListContainerTagsResponse => "list_container_tags_response",
    ListContainerUntrackedInventoryResponse => "list_container_untracked_inventory_response",
    ListDeliveryWorkflowsResponse => "list_delivery_workflows_response",
    ListDomainsResponse => "list_domains_response",
    ListEndpointGenerationsResponse => "list_endpoint_generations_response",
    ListEndpointsResponse => "list_endpoints_response",
    ListGatewaysResponse => "list_gateways_response",
    ListImagesResponse => "list_images_response",
    ListInstanceOciRoutesResponse => "list_instance_oci_routes_response",
    ListInvitationsResponse => "list_invitations_response",
    ListMembershipsResponse => "list_memberships_response",
    ListNetworkPoliciesResponse => "list_network_policies_response",
    ListNetworkPolicyRevisionsResponse => "list_network_policy_revisions_response",
    ListObjectPresenceResponse => "list_object_presence_response",
    ListOperationsResponse => "list_operations_response",
    ListOrganizationDomainsResponse => "list_organization_domains_response",
    ListOrganizationsResponse => "list_organizations_response",
    ListPackageOptionsResponse => "list_package_options_response",
    ListPackagesResponse => "list_packages_response",
    ListPlacementEquivalencesResponse => "list_placement_equivalences_response",
    ListPlacementPoliciesResponse => "list_placement_policies_response",
    ListPlacementPolicyRevisionsResponse => "list_placement_policy_revisions_response",
    ListPlacementsResponse => "list_placements_response",
    ListPopulationTargetsResponse => "list_population_targets_response",
    ListProjectsResponse => "list_projects_response",
    ListRegistriesResponse => "list_registries_response",
    ListRegistryPublicationsResponse => "list_registry_publications_response",
    ListReleasesResponse => "list_releases_response",
    ListRetentionRootsResponse => "list_retention_roots_response",
    ListRetentionSubscriptionsResponse => "list_retention_subscriptions_response",
    ListRootReasonsResponse => "list_root_reasons_response",
    ListRoutesResponse => "list_routes_response",
    ListServiceAccountsResponse => "list_service_accounts_response",
    ListSigningKeysResponse => "list_signing_keys_response",
    ListStagedReleasesResponse => "list_staged_releases_response",
    ListWebhooksResponse => "list_webhooks_response",
    MembershipResponse => "membership_response",
    NetworkPolicyResponse => "network_policy_response",
    NetworkPolicyRevisionResponse => "network_policy_revision_response",
    OperationDetailResponse => "operation_detail_response",
    OperationResponse => "operation_response",
    OrganizationDomainResponse => "organization_domain_response",
    OrganizationResponse => "organization_response",
    PackageAbilityDeploymentResponse => "package_ability_deployment_response",
    PlacementEquivalenceResponse => "placement_equivalence_response",
    PlacementPolicyResponse => "placement_policy_response",
    PlacementPolicyRevisionResponse => "placement_policy_revision_response",
    PlacementResponse => "placement_response",
    PopulationTargetResponse => "population_target_response",
    PreviewCacheIntegrationResponse => "preview_cache_integration_response",
    ProjectResponse => "project_response",
    RegistryDeletePlanResponse => "registry_delete_plan_response",
    RegistryMetadataChangeResponse => "registry_metadata_change_response",
    RegistryMetadataResponse => "registry_metadata_response",
    RegistryMirrorResponse => "registry_mirror_response",
    RegistryPublication => "registry_publication",
    RegistryResponse => "registry_response",
    RemoveWriteAuthorityResponse => "remove_write_authority_response",
    RetentionLeaseResponse => "retention_lease_response",
    RetentionRootResponse => "retention_root_response",
    RetentionSubscriptionResponse => "retention_subscription_response",
    RouteAdvertisementResponse => "route_advertisement_response",
    RouteResponse => "route_response",
    SearchCacheResponse => "search_cache_response",
    SearchPackageDocumentationResponse => "search_package_documentation_response",
    ServiceAccountResponse => "service_account_response",
    SigningKeyResponse => "signing_key_response",
    SigningKeyUsageResponse => "signing_key_usage_response",
    StorageAuthorityDecisionResponse => "storage_authority_decision_response",
    StorageAuthorityProjection => "storage_authority_projection",
    TestPlacementPolicyRevisionResponse => "test_placement_policy_revision_response",
    TopologyDefaultsResponse => "topology_defaults_response",
    TopologyPlanResponse => "topology_plan_response",
    WatchOperationResponse => "watch_operation_response",
    WhoAmIResponse => "who_am_i_response",
    WriteAuthorityObservationResponse => "write_authority_observation_response",
}

/// Returns the explicit, stable CLI message kind for a ConnectRPC response.
pub(super) const fn topology_message_kind<T: HubCliResponse>() -> &'static str {
    T::CLI_KIND
}

/// Formats an aligned plain-text table from headers and rows.
pub(super) fn format_aligned_table(headers: &[&str], rows: &[Vec<String>]) -> Vec<String> {
    let mut widths = headers
        .iter()
        .map(|header| header.len())
        .collect::<Vec<_>>();
    for row in rows {
        for (index, cell) in row.iter().enumerate() {
            if let Some(width) = widths.get_mut(index) {
                *width = (*width).max(cell.len());
            }
        }
    }

    let mut lines = Vec::with_capacity(rows.len() + 1);
    lines.push(format_table_row(
        &headers
            .iter()
            .map(|header| (*header).to_string())
            .collect::<Vec<_>>(),
        &widths,
    ));
    for row in rows {
        lines.push(format_table_row(row, &widths));
    }
    lines
}

fn format_table_row(cells: &[String], widths: &[usize]) -> String {
    let mut line = String::new();
    for (index, cell) in cells.iter().enumerate() {
        if index > 0 {
            line.push_str("  ");
        }
        let width = widths.get(index).copied().unwrap_or(0);
        if index + 1 == cells.len() {
            line.push_str(cell);
        } else {
            line.push_str(&format!("{cell:<width$}"));
        }
    }
    line
}

/// Prints one generated Connect response in stable CLI form.
///
/// Under `--json`, emits the stable `aos.hub.cli/v1` envelope unchanged. In
/// human mode, renders concise key-value summaries and aligned tables.
///
/// # Errors
///
/// Returns an error if the response cannot be serialized as JSON.
pub(in crate::commands) fn print_topology_message<T: Serialize + HubCliResponse>(
    printer: &Printer,
    message: &T,
) -> Result<()> {
    let kind = topology_message_kind::<T>();
    let value = snake_case_json(serde_json::to_value(message)?);
    if print_hub_json(printer, kind, value.clone()) {
        return Ok(());
    }
    for line in format_human_response(kind, &value) {
        printer.plain(&line);
    }
    Ok(())
}

/// Renders one snake_case response payload into concise human-readable lines.
fn format_human_response(kind: &str, value: &serde_json::Value) -> Vec<String> {
    let Some(object) = value.as_object() else {
        return vec![format_scalar(value)];
    };

    if object.is_empty() {
        return vec![format!("{}: ok", human_title(kind))];
    }

    if let Some(plan) = object.get("plan").and_then(serde_json::Value::as_object) {
        return format_plan_response(plan, object);
    }

    if let Some((collection_key, items)) = find_primary_collection(object) {
        return format_list_response(collection_key, items, object);
    }

    if let Some((wrapper_key, inner)) = find_single_object_wrapper(object) {
        let mut lines = vec![format!("{}:", human_title(wrapper_key))];
        format_object_kv(inner, 2, &mut lines);
        append_auxiliary_fields(object, &[wrapper_key], 0, &mut lines);
        return lines;
    }

    let mut lines = vec![format!("{}:", human_title(kind))];
    format_object_kv(object, 2, &mut lines);
    lines
}

fn format_plan_response(
    plan: &serde_json::Map<String, serde_json::Value>,
    outer: &serde_json::Map<String, serde_json::Value>,
) -> Vec<String> {
    let mut lines = Vec::new();
    let plan_id = plan
        .get("plan_id")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default();
    if plan_id.is_empty() {
        lines.push("Plan:".to_string());
    } else {
        lines.push(format!("Plan {plan_id}"));
    }

    let priority_keys = [
        "action",
        "summary",
        "confirmation_hash",
        "resource_version",
        "expires_at",
    ];
    for key in priority_keys {
        if let Some(value) = plan.get(key)
            && !is_empty_value(value)
        {
            lines.push(format!("  {}: {}", human_label(key), format_scalar(value)));
        }
    }

    for (key, value) in plan {
        if matches!(
            key.as_str(),
            "plan_id"
                | "action"
                | "summary"
                | "confirmation_hash"
                | "resource_version"
                | "expires_at"
                | "effects"
                | "warnings"
        ) || is_empty_value(value)
        {
            continue;
        }
        format_field_kv(key, value, 2, &mut lines);
    }

    if let Some(effects) = plan.get("effects").and_then(serde_json::Value::as_array)
        && !effects.is_empty()
    {
        lines.push(format!("  effects ({}):", effects.len()));
        for effect in effects {
            lines.push(format!("    - {}", summarize_item(effect)));
        }
    }

    if let Some(warnings) = plan.get("warnings").and_then(serde_json::Value::as_array)
        && !warnings.is_empty()
    {
        lines.push(format!("  warnings ({}):", warnings.len()));
        for warning in warnings {
            lines.push(format!("    ! {}", summarize_item(warning)));
        }
    }

    append_auxiliary_fields(outer, &["plan"], 0, &mut lines);
    lines
}

fn find_primary_collection(
    object: &serde_json::Map<String, serde_json::Value>,
) -> Option<(&str, &[serde_json::Value])> {
    let mut candidate = None;
    for (key, value) in object {
        if let Some(items) = value.as_array() {
            if candidate.is_some() {
                return None;
            }
            candidate = Some((key.as_str(), items.as_slice()));
        } else if !matches!(
            key.as_str(),
            "next_page_token" | "total_count" | "page_size" | "surface"
        ) && !is_empty_value(value)
        {
            return None;
        }
    }
    candidate
}

fn find_single_object_wrapper(
    object: &serde_json::Map<String, serde_json::Value>,
) -> Option<(&str, &serde_json::Map<String, serde_json::Value>)> {
    let mut candidate = None;
    for (key, value) in object {
        if let Some(inner) = value.as_object() {
            if candidate.is_some() {
                return None;
            }
            candidate = Some((key.as_str(), inner));
        } else if !is_empty_value(value) && !value.is_boolean() && !value.is_string() {
            return None;
        }
    }
    candidate
}

fn format_list_response(
    collection_key: &str,
    items: &[serde_json::Value],
    outer: &serde_json::Map<String, serde_json::Value>,
) -> Vec<String> {
    let mut lines = Vec::new();
    if items.is_empty() {
        lines.push(format!("No {} found.", human_label(collection_key)));
        append_pagination_footer(outer, &mut lines);
        return lines;
    }

    let objects = items
        .iter()
        .filter_map(serde_json::Value::as_object)
        .collect::<Vec<_>>();
    if objects.len() == items.len() {
        let columns = select_table_columns(&objects);
        if !columns.is_empty() {
            let headers = columns
                .iter()
                .map(|column| column.to_ascii_uppercase())
                .collect::<Vec<_>>();
            let header_refs = headers.iter().map(String::as_str).collect::<Vec<_>>();
            let rows = objects
                .iter()
                .map(|object| {
                    columns
                        .iter()
                        .map(|column| {
                            object
                                .get(column)
                                .map(format_compact_cell)
                                .filter(|cell| !cell.is_empty())
                                .unwrap_or_else(|| "-".to_string())
                        })
                        .collect::<Vec<_>>()
                })
                .collect::<Vec<_>>();
            lines.extend(format_aligned_table(&header_refs, &rows));
            append_pagination_footer(outer, &mut lines);
            return lines;
        }
    }

    lines.push(format!(
        "{} ({}):",
        human_title(collection_key),
        items.len()
    ));
    for item in items {
        lines.push(format!("  - {}", summarize_item(item)));
    }
    append_pagination_footer(outer, &mut lines);
    lines
}

fn append_pagination_footer(
    outer: &serde_json::Map<String, serde_json::Value>,
    lines: &mut Vec<String>,
) {
    if let Some(token) = outer
        .get("next_page_token")
        .and_then(serde_json::Value::as_str)
        .filter(|token| !token.is_empty())
    {
        lines.push(format!("next_page_token: {token}"));
    }
}

fn append_auxiliary_fields(
    outer: &serde_json::Map<String, serde_json::Value>,
    skip: &[&str],
    indent: usize,
    lines: &mut Vec<String>,
) {
    for (key, value) in outer {
        if skip.contains(&key.as_str()) || is_empty_value(value) {
            continue;
        }
        format_field_kv(key, value, indent, lines);
    }
}

fn select_table_columns(objects: &[&serde_json::Map<String, serde_json::Value>]) -> Vec<String> {
    let mut columns = Vec::new();
    for preferred in PREFERRED_TABLE_COLUMNS {
        if columns.len() >= MAX_TABLE_COLUMNS {
            break;
        }
        if objects
            .iter()
            .any(|object| object.get(*preferred).is_some_and(is_table_scalar))
        {
            columns.push((*preferred).to_string());
        }
    }

    if let Some(first) = objects.first() {
        for key in first.keys() {
            if columns.len() >= MAX_TABLE_COLUMNS {
                break;
            }
            if columns.contains(key) {
                continue;
            }
            if objects
                .iter()
                .any(|object| object.get(key).is_some_and(is_table_scalar))
            {
                columns.push(key.clone());
            }
        }
    }
    columns
}

fn is_table_scalar(value: &serde_json::Value) -> bool {
    match value {
        serde_json::Value::String(text) => !text.is_empty(),
        serde_json::Value::Number(_) | serde_json::Value::Bool(_) => true,
        serde_json::Value::Null | serde_json::Value::Array(_) | serde_json::Value::Object(_) => {
            false
        }
    }
}

fn format_object_kv(
    object: &serde_json::Map<String, serde_json::Value>,
    indent: usize,
    lines: &mut Vec<String>,
) {
    let mut wrote_any = false;
    for (key, value) in object {
        if is_empty_value(value) {
            continue;
        }
        format_field_kv(key, value, indent, lines);
        wrote_any = true;
    }
    if !wrote_any {
        lines.push(format!("{}(empty)", " ".repeat(indent)));
    }
}

fn format_field_kv(key: &str, value: &serde_json::Value, indent: usize, lines: &mut Vec<String>) {
    let pad = " ".repeat(indent);
    let label = human_label(key);
    match value {
        serde_json::Value::Object(map) => {
            lines.push(format!("{pad}{label}:"));
            format_object_kv(map, indent + 2, lines);
        }
        serde_json::Value::Array(items) => {
            if items.iter().all(is_table_scalar) {
                let joined = items
                    .iter()
                    .map(format_scalar)
                    .collect::<Vec<_>>()
                    .join(", ");
                lines.push(format!("{pad}{label}: {joined}"));
            } else {
                lines.push(format!("{pad}{label} ({}):", items.len()));
                for item in items {
                    lines.push(format!("{pad}  - {}", summarize_item(item)));
                }
            }
        }
        scalar => {
            lines.push(format!("{pad}{label}: {}", format_scalar(scalar)));
        }
    }
}

fn summarize_item(value: &serde_json::Value) -> String {
    match value {
        serde_json::Value::Object(map) => {
            let mut parts = Vec::new();
            for (key, field) in map {
                if is_empty_value(field) {
                    continue;
                }
                let formatted = match field {
                    serde_json::Value::Object(_) | serde_json::Value::Array(_) => {
                        summarize_item(field)
                    }
                    scalar => format_scalar(scalar),
                };
                if !formatted.is_empty() {
                    parts.push(format!("{key}={formatted}"));
                }
                if parts.len() >= 5 {
                    break;
                }
            }
            if parts.is_empty() {
                "(empty)".to_string()
            } else {
                parts.join(" ")
            }
        }
        serde_json::Value::Array(items) => items
            .iter()
            .map(summarize_item)
            .collect::<Vec<_>>()
            .join(", "),
        scalar => format_scalar(scalar),
    }
}

fn format_compact_cell(value: &serde_json::Value) -> String {
    let text = format_scalar(value);
    aos_core::text::truncate_with_ellipsis(&text, 64)
}

fn format_scalar(value: &serde_json::Value) -> String {
    match value {
        serde_json::Value::Null => String::new(),
        serde_json::Value::Bool(flag) => flag.to_string(),
        serde_json::Value::Number(number) => number.to_string(),
        serde_json::Value::String(text) => text.clone(),
        other => other.to_string(),
    }
}

fn is_empty_value(value: &serde_json::Value) -> bool {
    match value {
        serde_json::Value::Null => true,
        serde_json::Value::String(text) => text.is_empty(),
        serde_json::Value::Array(items) => items.is_empty(),
        serde_json::Value::Object(map) => map.is_empty(),
        serde_json::Value::Bool(_) | serde_json::Value::Number(_) => false,
    }
}

fn human_title(kind: &str) -> String {
    let trimmed = kind
        .strip_suffix("_response")
        .unwrap_or(kind)
        .strip_prefix("get_")
        .unwrap_or_else(|| kind.strip_suffix("_response").unwrap_or(kind));
    let label = human_label(trimmed);
    let mut chars = label.chars();
    match chars.next() {
        Some(first) => format!("{}{}", first.to_ascii_uppercase(), chars.as_str()),
        None => "Response".to_string(),
    }
}

fn human_label(key: &str) -> String {
    key.replace('_', " ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use aos_hub_client::hub_types;

    #[test]
    fn hub_json_envelope_has_a_stable_versioned_shape() {
        assert_eq!(
            hub_json_envelope(
                "placement_list",
                serde_json::json!({
                    "nextPageToken": "next",
                    "items": [{ "resourceVersion": "7" }],
                })
            ),
            serde_json::json!({
                "schema_version": "aos.hub.cli/v1",
                "kind": "placement_list",
                "data": {
                    "next_page_token": "next",
                    "items": [{ "resource_version": "7" }],
                },
            })
        );
    }

    #[test]
    fn hub_json_envelope_discriminates_retained_and_topology_families() {
        assert_eq!(
            hub_json_envelope(
                "login",
                serde_json::json!({
                    "accessToken": "secret",
                    "tokenType": "Bearer",
                    "expiresIn": 300,
                }),
            ),
            serde_json::json!({
                "schema_version": "aos.hub.cli/v1",
                "kind": "login",
                "data": {
                    "access_token": "secret",
                    "token_type": "Bearer",
                    "expires_in": 300,
                },
            }),
        );
        assert_eq!(
            topology_message_kind::<hub_types::ListOrganizationsResponse>(),
            "list_organizations_response",
        );
        assert_eq!(
            topology_message_kind::<hub_types::TopologyPlanResponse>(),
            "topology_plan_response",
        );
    }

    #[test]
    fn connect_json_is_recursively_normalized_for_cli_output() {
        assert_eq!(
            snake_case_json(serde_json::json!({
                "nextPageToken": "next",
                "bindings": [{ "resourceVersion": "7" }],
                "LeadingUpper": true,
            })),
            serde_json::json!({
                "next_page_token": "next",
                "bindings": [{ "resource_version": "7" }],
                "leading_upper": true,
            })
        );
    }

    #[test]
    fn human_output_renders_aligned_tables_for_lists() {
        let lines = format_human_response(
            "list_organizations_response",
            &serde_json::json!({
                "organizations": [
                    { "slug": "acme", "display_name": "Acme Corp", "resource_version": "4" },
                    { "slug": "andyl", "display_name": "Andyl", "resource_version": "9" }
                ],
                "next_page_token": "cursor-2"
            }),
        );
        assert!(lines[0].contains("SLUG"));
        assert!(lines[0].contains("RESOURCE_VERSION"));
        assert!(lines[1].contains("acme"));
        assert!(lines[2].contains("andyl"));
        assert_eq!(
            lines.last().map(String::as_str),
            Some("next_page_token: cursor-2")
        );
        assert!(!lines.join("\n").contains('{'));
    }

    #[test]
    fn human_output_renders_plan_and_record_summaries_without_raw_json() {
        let plan_lines = format_human_response(
            "topology_plan_response",
            &serde_json::json!({
                "plan": {
                    "plan_id": "plan-123",
                    "confirmation_hash": "sha256:deadbeef",
                    "effects": [{ "action": "create", "target": "registry:acme/main" }],
                    "warnings": ["route starts disabled"]
                }
            }),
        );
        let rendered = plan_lines.join("\n");
        assert!(rendered.contains("Plan plan-123"));
        assert!(rendered.contains("confirmation hash: sha256:deadbeef"));
        assert!(rendered.contains("effects (1):"));
        assert!(rendered.contains("warnings (1):"));
        assert!(!rendered.contains('{'));

        let record_lines = format_human_response(
            "organization_response",
            &serde_json::json!({
                "organization": {
                    "slug": "acme",
                    "display_name": "Acme Corp",
                    "resource_version": "4"
                }
            }),
        );
        let record_text = record_lines.join("\n");
        assert!(record_text.contains("Organization:"));
        assert!(record_text.contains("slug: acme"));
        assert!(!record_text.contains('{'));
    }

    #[test]
    fn format_compact_cell_truncates_multibyte_utf8_without_panicking() {
        // Place multi-byte UTF-8 sequences across byte 61 and char 64 so any
        // byte-indexed slice would panic on a non-char boundary.
        let em_dash = format!("{}—{}", "a".repeat(60), "b".repeat(20));
        let truncated_em_dash = format_compact_cell(&serde_json::Value::String(em_dash));
        assert_eq!(truncated_em_dash.chars().count(), 64);
        assert!(truncated_em_dash.ends_with('…'));

        let cjk = "日本語のパッケージ説明".repeat(10);
        let truncated_cjk = format_compact_cell(&serde_json::Value::String(cjk));
        assert_eq!(truncated_cjk.chars().count(), 64);
        assert!(truncated_cjk.ends_with('…'));

        let emoji = format!("{}🦀🚀✨", "x".repeat(62));
        let truncated_emoji = format_compact_cell(&serde_json::Value::String(emoji));
        assert_eq!(truncated_emoji.chars().count(), 64);
        assert!(truncated_emoji.ends_with('…'));

        let short = "短い説明—ok🦀";
        assert_eq!(
            format_compact_cell(&serde_json::Value::String(short.to_string())),
            short
        );
    }
}
