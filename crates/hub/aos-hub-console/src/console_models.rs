//! Cross-target pure presentation, navigation, routing, and parsing helpers
//! shared between the `wasm32` browser application and native unit tests.
//!
//! Keeping pure logic out of `#[cfg(target_arch = "wasm32")]` modules ensures
//! every helper is compiled and verified by native `cargo test -p aos-hub-console`.

use aos_hub_ui::{ConsoleRoute, ConsoleScope, PageSpec};

/// One ordered group of visible settings navigation items.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct NavigationGroup {
    /// Human-facing section heading; empty for Overview.
    pub(crate) label: &'static str,
    /// Visible pages belonging to this group in navigation order.
    pub(crate) pages: Vec<&'static PageSpec>,
}

/// Groups a scope's visible navigation pages while preserving group boundaries.
#[must_use]
pub(crate) fn navigation_groups(
    route: &ConsoleRoute,
    permissions: &[String],
) -> Vec<NavigationGroup> {
    let mut groups = Vec::<NavigationGroup>::new();
    for page in route.visible_navigation(permissions) {
        match groups.last_mut() {
            Some(group) if group.label == page.group => group.pages.push(page),
            _ => groups.push(NavigationGroup {
                label: page.group,
                pages: vec![page],
            }),
        }
    }
    groups
}

/// Returns related canonical settings links permitted for the current scope.
#[must_use]
pub(crate) fn related_settings(
    route: &ConsoleRoute,
    permissions: &[String],
) -> Vec<(&'static str, String)> {
    let sibling = |suffix: &str| format!("{}/{suffix}", route.base_path);
    let current_href = route.href(route.page);
    let candidates = match &route.scope {
        ConsoleScope::Registry { .. } => vec![
            ("Placements", sibling("placements")),
            ("Delivery", sibling("delivery")),
            ("Binary caches", sibling("caches")),
        ],
        ConsoleScope::Cache { .. } => vec![
            ("Placements", sibling("placements")),
            ("Delivery", sibling("delivery")),
            ("Registry integrations", sibling("integrations")),
        ],
        ConsoleScope::Organization { .. } => vec![
            ("Bindings", sibling("bindings")),
            ("Endpoints", sibling("endpoints")),
            ("Gateways", sibling("gateways")),
            ("Registries", sibling("registries")),
            ("Binary caches", sibling("caches")),
        ],
        ConsoleScope::Instance => vec![
            ("Bindings", sibling("bindings")),
            ("Endpoints", sibling("endpoints")),
            ("Gateways", sibling("gateways")),
            ("Organizations", "/-/orgs".to_string()),
        ],
        ConsoleScope::Caches | ConsoleScope::Organizations => Vec::new(),
    };
    candidates
        .into_iter()
        .filter(|(_, href)| {
            if *href == current_href {
                return false;
            }
            ConsoleRoute::resolve(href).is_some_and(|target| {
                permissions
                    .iter()
                    .any(|permission| permission == target.page.navigation_permission())
            })
        })
        .collect()
}

/// Returns the header title for a resolved console scope.
#[must_use]
pub(crate) fn scope_title(scope: &ConsoleScope) -> String {
    match scope {
        ConsoleScope::Instance => "Settings".to_string(),
        ConsoleScope::Caches => "Caches".to_string(),
        ConsoleScope::Organizations => "Organizations".to_string(),
        ConsoleScope::Organization { slug } => slug.clone(),
        ConsoleScope::Registry { path } => path.clone(),
        ConsoleScope::Cache { path } => path.clone(),
    }
}

/// Returns the human-facing resource kind label for a resolved console scope.
#[must_use]
pub(crate) fn scope_kind(scope: &ConsoleScope) -> &'static str {
    match scope {
        ConsoleScope::Instance => "Instance",
        ConsoleScope::Caches => "Cache inventory",
        ConsoleScope::Organizations => "Organization inventory",
        ConsoleScope::Organization { .. } => "Organization",
        ConsoleScope::Registry { .. } => "Registry",
        ConsoleScope::Cache { .. } => "Binary cache",
    }
}

/// Returns the exact identity subtitle for a resolved console scope.
#[must_use]
pub(crate) fn scope_identity(scope: &ConsoleScope) -> String {
    match scope {
        ConsoleScope::Instance => "AOS Hub deployment".to_string(),
        ConsoleScope::Caches => "All visible caches".to_string(),
        ConsoleScope::Organizations => "All visible organizations".to_string(),
        ConsoleScope::Organization { slug }
        | ConsoleScope::Registry { path: slug }
        | ConsoleScope::Cache { path: slug } => slug.clone(),
    }
}

/// Returns whether `path` is one of the generated canonical Connect RPC paths.
#[must_use]
pub(crate) fn is_generated_connect_path(path: &str) -> bool {
    aos_hub_api::EXPECTED_CONNECT_PATHS.contains(&path)
}

/// Ensures an operation target ID carries its resource prefix.
#[must_use]
pub(crate) fn prefixed_target(prefix: &str, id: &str) -> String {
    if id.contains(':') {
        id.to_string()
    } else {
        format!("{prefix}:{id}")
    }
}

/// Formats one closed [`aos_hub_api::OperationTarget`] into a labeled identifier.
#[must_use]
pub(crate) fn operation_target_label(target: &aos_hub_api::OperationTarget) -> String {
    use aos_hub_api::operation_target::Target;

    match target.target.as_ref() {
        Some(Target::RegistryId(id)) => prefixed_target("registry", id),
        Some(Target::BinaryCacheId(id)) => prefixed_target("cache", id),
        Some(Target::PlacementId(id)) => prefixed_target("placement", id),
        Some(Target::DomainId(id)) => prefixed_target("domain", id),
        Some(Target::NetworkPolicyId(id)) => prefixed_target("boundary", id),
        Some(Target::EndpointId(id)) => prefixed_target("endpoint", id),
        Some(Target::GatewayId(id)) => prefixed_target("gateway", id),
        Some(Target::RouteId(id)) => prefixed_target("route", id),
        Some(Target::PlacementPolicyId(id)) => prefixed_target("policy", id),
        Some(Target::RetentionSubscriptionId(id)) => prefixed_target("retention", id),
        Some(Target::PopulationTargetId(id)) => prefixed_target("population", id),
        Some(Target::CacheGcGenerationId(id)) => prefixed_target("gc-generation", id),
        Some(Target::BindingId(id)) => prefixed_target("storage-binding", id),
        None => "unknown target".to_string(),
    }
}

/// Formats the generation and optional short digest of an operation target.
#[must_use]
pub(crate) fn operation_generation_label(target: &aos_hub_api::OperationTarget) -> String {
    match (target.generation_key, target.configuration_digest.as_str()) {
        (0, "") => "current identity".to_string(),
        (generation, "") => format!("generation {generation}"),
        (generation, digest) => format!("generation {generation} · {}", short_digest(digest)),
    }
}

/// Truncates a digest string to at most 12 bytes along a UTF-8 boundary.
#[must_use]
pub(crate) fn short_digest(digest: &str) -> &str {
    digest.get(..12).unwrap_or(digest)
}

/// Canonicalizes a comma- or whitespace-separated list of permission verbs.
///
/// # Errors
///
/// Returns an error when no non-empty permission verbs remain.
pub(crate) fn parse_permissions(value: &str) -> Result<Vec<String>, String> {
    let mut permissions = value
        .split(|character: char| character == ',' || character.is_whitespace())
        .map(str::trim)
        .filter(|permission| !permission.is_empty())
        .map(str::to_string)
        .collect::<Vec<_>>();
    permissions.sort();
    permissions.dedup();
    if permissions.is_empty() {
        return Err("At least one permission verb is required".to_string());
    }
    Ok(permissions)
}

/// Parses a non-negative token lifetime in seconds.
///
/// # Errors
///
/// Returns an error when `value` is not a non-negative integer.
pub(crate) fn parse_ttl(value: &str) -> Result<i64, String> {
    value
        .trim()
        .parse::<i64>()
        .ok()
        .filter(|ttl| *ttl >= 0)
        .ok_or_else(|| "Token lifetime must be a non-negative number".to_string())
}

/// Parses a non-negative `u64` integer for retention policy fields.
///
/// # Errors
///
/// Returns an error when `value` is negative or not a base-10 integer.
pub(crate) fn parse_non_negative_u64(value: &str, label: &str) -> Result<u64, String> {
    value
        .trim()
        .parse::<u64>()
        .map_err(|_| format!("{label} must be a non-negative integer."))
}

/// Returns the canonical management path for one binary cache slug.
#[must_use]
pub(crate) fn cache_path(slug: &str) -> String {
    match slug.split_once('/') {
        Some((organization, cache)) => format!("/-/org/{organization}/caches/{cache}"),
        None => format!("/-/caches/{slug}"),
    }
}

/// Returns the canonical cache inventory path owning `slug`.
#[must_use]
pub(crate) fn cache_inventory_path(slug: &str) -> String {
    match slug.split_once('/') {
        Some((organization, _)) => format!("/-/org/{organization}/caches"),
        None => "/-/caches".to_string(),
    }
}

/// Mode controlling how a registry's `llms.txt` document is produced.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum LlmsMode {
    /// Generated automatically from the signed package and channel index.
    Automatic,
    /// Operator-authored Markdown override served verbatim.
    Custom,
}

/// Projects the `llms.txt` override field for a registry update request.
///
/// # Errors
///
/// Returns an error when [`LlmsMode::Custom`] is selected with a blank body.
pub(crate) fn llms_override(mode: LlmsMode, body: &str) -> Result<String, String> {
    match mode {
        LlmsMode::Automatic => Ok(String::new()),
        LlmsMode::Custom if body.trim().is_empty() => {
            Err("Enter a custom llms.txt body or select automatic generation".to_string())
        }
        LlmsMode::Custom => Ok(body.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aos_hub_ui::AUTHENTICATED_PRIMARY_NAVIGATION;

    #[test]
    fn navigation_preserves_first_page_and_group_boundaries() {
        let route = ConsoleRoute::resolve("/-/org/acme/members").expect("route must resolve");
        let base_permissions = vec!["read".to_string(), "tokens.self".to_string()];
        let base_groups = navigation_groups(&route, &base_permissions);
        assert_eq!(base_groups[0].pages[0].key, "overview");
        assert_eq!(base_groups[1].label, "Resources");
        assert_eq!(base_groups[2].label, "Access & trust");
        let base_keys = base_groups
            .iter()
            .flat_map(|group| group.pages.iter().map(|page| page.key))
            .collect::<Vec<_>>();
        assert!(base_keys.contains(&"tokens"));
        assert!(!base_keys.contains(&"storage"));
        assert!(!base_keys.contains(&"sso"));
        assert!(!base_keys.contains(&"audit"));
        assert!(!base_keys.contains(&"danger"));

        let infra_permissions = vec![
            "read".to_string(),
            "binding.read".to_string(),
            "tokens.self".to_string(),
        ];
        let infra_groups = navigation_groups(&route, &infra_permissions);
        assert_eq!(infra_groups[0].pages[0].key, "overview");
        assert_eq!(infra_groups[1].label, "Resources");
        assert_eq!(infra_groups[2].label, "Infrastructure");
        assert_eq!(infra_groups[3].label, "Access & trust");
    }

    #[test]
    fn related_settings_use_canonical_links_without_claiming_resource_relationships() {
        let permissions = vec![
            "read".to_string(),
            "placement.read".to_string(),
            "route.read".to_string(),
        ];
        let registry = ConsoleRoute::resolve("/acme/main/-/settings/placements")
            .expect("registry topology route");
        let registry_links = related_settings(&registry, &permissions);
        assert_eq!(registry_links[0].1, "/acme/main/-/settings/delivery");
        assert_eq!(registry_links[1].1, "/acme/main/-/settings/caches");
        assert!(
            !registry_links
                .iter()
                .any(|(_, href)| href == "/acme/main/-/settings/placements")
        );

        let cache = ConsoleRoute::resolve("/-/org/acme/caches/build/delivery")
            .expect("cache topology route");
        let cache_links = related_settings(&cache, &permissions);
        assert_eq!(cache_links[0].1, "/-/org/acme/caches/build/placements");
        assert_eq!(cache_links[1].1, "/-/org/acme/caches/build/integrations");
        assert!(
            !cache_links
                .iter()
                .any(|(_, href)| href == "/-/org/acme/caches/build/delivery")
        );

        let read_only_links = related_settings(&registry, &["read".to_string()]);
        assert_eq!(read_only_links.len(), 1);
        assert_eq!(read_only_links[0].1, "/acme/main/-/settings/caches");
    }

    #[test]
    fn scope_header_names_resource_kind_and_exact_identity() {
        let route = ConsoleRoute::resolve("/acme/main/-/settings/delivery")
            .expect("registry delivery route");
        assert_eq!(scope_kind(&route.scope), "Registry");
        assert_eq!(scope_identity(&route.scope), "acme/main");
    }

    #[test]
    fn stylesheet_extends_the_shared_paper_design_without_replacing_it() {
        let css = include_str!("../assets/app.css");
        assert!(css.contains("var(--paper)"));
        assert!(css.contains("var(--rule)"));
        assert!(css.contains("var(--form-label-col)"));
        assert!(css.contains("@media (max-width: 48rem)"));
        for forbidden in [
            ":root",
            "color-scheme:",
            "--canvas:",
            "font-family: system-ui",
            "box-shadow:",
            "backdrop-filter:",
        ] {
            assert!(
                !css.contains(forbidden),
                "supplemental console CSS redefines the shared design with {forbidden}"
            );
        }
    }

    #[test]
    fn masthead_exposes_instance_settings() {
        let settings = AUTHENTICATED_PRIMARY_NAVIGATION
            .iter()
            .find(|item| item.href == "/-/instance")
            .expect("settings navigation item");
        assert_eq!(settings.label, "settings");
    }

    #[test]
    fn browser_connect_requests_use_the_required_protocol_version() {
        assert_eq!(
            aos_hub_api::CONNECT_PROTOCOL_VERSION_HEADER,
            "connect-protocol-version"
        );
        assert_eq!(aos_hub_api::CONNECT_PROTOCOL_VERSION, "1");
    }

    #[test]
    fn connect_paths_are_closed_and_error_details_are_bounded() {
        assert!(is_generated_connect_path(
            "/aos.hub.v1.IdentityService/WhoAmI"
        ));
        assert!(!is_generated_connect_path("https://example.test/steal"));
        assert!(!is_generated_connect_path("/aos.hub.v1.X/Method?token=x"));
        assert_eq!(
            crate::formatting::parse_connect_error_detail("bad\nrequest", None),
            "bad request"
        );
        assert_eq!(
            crate::formatting::parse_connect_error_detail("\n\r", None),
            "request rejected"
        );
        assert_eq!(
            crate::formatting::parse_connect_error_detail(&"x".repeat(20_000), None).len(),
            16_384
        );
    }

    #[test]
    fn target_labels_cover_the_closed_target_set() {
        let target = aos_hub_api::OperationTarget {
            role: "primary".to_string(),
            target: Some(aos_hub_api::operation_target::Target::BinaryCacheId(
                "cache:abc".to_string(),
            )),
            generation_key: 4,
            configuration_digest: "0123456789abcdef".to_string(),
        };
        assert_eq!(operation_target_label(&target), "cache:abc");
        let bare_target = aos_hub_api::OperationTarget {
            role: "primary".to_string(),
            target: Some(aos_hub_api::operation_target::Target::BinaryCacheId(
                "abc".to_string(),
            )),
            generation_key: 4,
            configuration_digest: "0123456789abcdef".to_string(),
        };
        assert_eq!(operation_target_label(&bare_target), "cache:abc");
        assert_eq!(
            operation_generation_label(&target),
            "generation 4 · 0123456789ab"
        );
    }

    #[test]
    fn permission_editor_canonicalizes_repeated_separators() {
        assert_eq!(
            parse_permissions("write, read\nwrite"),
            Ok(vec!["read".to_string(), "write".to_string()])
        );
        assert!(parse_permissions(" , \n").is_err());
        assert_eq!(parse_ttl("3600"), Ok(3600));
        assert!(parse_ttl("-5").is_err());
    }

    #[test]
    fn retention_numbers_reject_negative_or_non_numeric_values() {
        assert_eq!(parse_non_negative_u64("42", "Grace"), Ok(42));
        assert!(parse_non_negative_u64("-1", "Grace").is_err());
        assert!(parse_non_negative_u64("forever", "Grace").is_err());
    }

    #[test]
    fn cache_routes_preserve_ownership_scope() {
        assert_eq!(cache_path("acme/main"), "/-/org/acme/caches/main");
        assert_eq!(cache_inventory_path("acme/main"), "/-/org/acme/caches");
        assert_eq!(cache_path("nix"), "/-/caches/nix");
        assert_eq!(cache_inventory_path("nix"), "/-/caches");
    }

    #[test]
    fn llms_mode_projects_automatic_and_custom_updates() {
        assert_eq!(llms_override(LlmsMode::Automatic, "ignored").unwrap(), "");
        assert_eq!(
            llms_override(LlmsMode::Custom, "# Registry\n").unwrap(),
            "# Registry\n"
        );
        assert!(llms_override(LlmsMode::Custom, "  \n").is_err());
    }
}
