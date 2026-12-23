//! Loads infrastructure visible to a scope and resolves readable names.

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, Ipv6Addr};

use aos_hub_api as pb;
use sha2::{Digest as _, Sha256};

use crate::service::RpcError;
use crate::web::console::manage::cx::{Cx, PAGE_SIZE, collect, with_query};
use crate::web::console::manage::form::{Choice, slugify};
use crate::web::console::manage::problem::PageError;

/// Category of shared infrastructure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Kind {
    /// Storage binding.
    Storage,
    /// Managed domain.
    Domain,
    /// Network policy.
    Policy,
    /// Client endpoint.
    Endpoint,
    /// Direct storage gateway.
    Gateway,
}

impl Kind {
    /// All infrastructure kinds.
    pub(super) const ALL: &'static [Self] = &[
        Self::Storage,
        Self::Domain,
        Self::Policy,
        Self::Endpoint,
        Self::Gateway,
    ];

    /// Canonical singular noun.
    pub(super) fn noun(self) -> &'static str {
        match self {
            Self::Storage => "storage binding",
            Self::Domain => "domain",
            Self::Policy => "network policy",
            Self::Endpoint => "endpoint",
            Self::Gateway => "gateway",
        }
    }

    fn read_permission(self) -> &'static str {
        match self {
            Self::Storage => "binding.read",
            Self::Domain => "domain.read",
            Self::Policy => "network_policy.read",
            Self::Endpoint => "endpoint.read",
            Self::Gateway => "gateway.read",
        }
    }

    /// Page key for this kind's list view.
    pub(super) fn page(self) -> &'static str {
        match self {
            Self::Storage => "storage",
            Self::Domain => "domains",
            Self::Policy => "boundaries",
            Self::Endpoint => "endpoints",
            Self::Gateway => "gateways",
        }
    }
}

/// Infrastructure inventory visible to one scope.
#[derive(Default)]
pub(super) struct Estate {
    /// Scope key that owns newly created resources.
    pub(super) scope: String,
    pub(super) bindings: Vec<pb::Binding>,
    pub(super) domains: Vec<pb::Domain>,
    pub(super) policies: Vec<pb::NetworkPolicy>,
    pub(super) endpoints: Vec<pb::Endpoint>,
    pub(super) gateways: Vec<pb::Gateway>,
}

impl Estate {
    /// Loads requested infrastructure kinds for the current scope.
    ///
    /// # Errors
    ///
    /// Returns failures resolving the scope or listing permitted kinds.
    pub(super) async fn load(cx: &Cx, kinds: &[Kind]) -> Result<Self, PageError> {
        let mut estate = Self {
            scope: cx.scope_key().await?,
            ..Self::default()
        };
        let readable = |kind: Kind| kinds.contains(&kind) && cx.allows(kind.read_permission());
        let include_granted = estate.scope != "instance";
        let scope = estate.scope.as_str();

        if readable(Kind::Storage) {
            estate.bindings = collect(|page_token| async move {
                cx.svc
                    .list_bindings_v1(
                        cx.auth(),
                        pb::ListBindingsRequest {
                            owner_scope_key: scope.to_string(),
                            page_size: PAGE_SIZE,
                            page_token,
                            include_granted,
                        },
                    )
                    .await
                    .map(|page| (page.bindings, page.next_page_token))
            })
            .await?;
        }
        if readable(Kind::Domain) {
            estate.domains = collect(|page_token| async move {
                cx.svc
                    .list_domains(
                        cx.auth(),
                        pb::ListDomainsRequest {
                            owner_scope_key: scope.to_string(),
                            page_size: PAGE_SIZE,
                            page_token,
                        },
                    )
                    .await
                    .map(|page| (page.domains, page.next_page_token))
            })
            .await?;
        }

        let request = |page_token| pb::ListTopologyResourcesRequest {
            owner_scope_key: scope.to_string(),
            page_size: PAGE_SIZE,
            page_token,
            include_granted,
        };
        if readable(Kind::Policy) {
            estate.policies = collect(|page_token| async move {
                cx.svc
                    .list_network_policies(cx.auth(), request(page_token))
                    .await
                    .map(|page| (page.network_policies, page.next_page_token))
            })
            .await?;
        }
        if readable(Kind::Endpoint) {
            estate.endpoints = collect(|page_token| async move {
                cx.svc
                    .list_endpoints(cx.auth(), request(page_token))
                    .await
                    .map(|page| (page.endpoints, page.next_page_token))
            })
            .await?;
        }
        if readable(Kind::Gateway) {
            estate.gateways = collect(|page_token| async move {
                cx.svc
                    .list_gateways(
                        cx.auth(),
                        pb::ListGatewaysRequest {
                            binding: None,
                            page_size: PAGE_SIZE,
                            page_token,
                            owner_scope_key: scope.to_string(),
                            include_granted: true,
                        },
                    )
                    .await
                    .map(|page| (page.gateways, page.next_page_token))
            })
            .await?;
        }
        Ok(estate)
    }

    /// Returns whether this scope owns `owner`.
    pub(super) fn owns(&self, owner: &str) -> bool {
        self.scope == owner
    }

    /// Finds a storage binding by ID.
    pub(super) fn binding(&self, id: &str) -> Option<&pb::Binding> {
        self.bindings
            .iter()
            .find(|binding| binding.stable_id == id && !id.is_empty())
    }

    /// Finds a domain by ID.
    pub(super) fn domain(&self, id: &str) -> Option<&pb::Domain> {
        self.domains.iter().find(|domain| domain.stable_id == id)
    }

    /// Finds a network policy by ID.
    pub(super) fn policy(&self, id: &str) -> Option<&pb::NetworkPolicy> {
        self.policies.iter().find(|policy| policy.stable_id == id)
    }

    /// Finds an endpoint by ID.
    pub(super) fn endpoint(&self, id: &str) -> Option<&pb::Endpoint> {
        self.endpoints
            .iter()
            .find(|endpoint| endpoint.stable_id == id)
    }

    /// Finds a gateway by ID.
    pub(super) fn gateway(&self, id: &str) -> Option<&pb::Gateway> {
        self.gateways.iter().find(|gateway| gateway.stable_id == id)
    }

    /// Returns a binding's name, or its ID if unavailable.
    pub(super) fn binding_name(&self, id: &str) -> String {
        self.binding(id)
            .map_or_else(|| id.to_string(), binding_name)
    }

    /// Returns a network policy's name, or its ID if unavailable.
    pub(super) fn policy_name(&self, id: &str) -> String {
        self.policy(id)
            .map_or_else(|| id.to_string(), |policy| policy_name(policy))
    }

    /// Formats an endpoint origin, such as `https://cdn.example.com`.
    pub(super) fn endpoint_address(&self, endpoint: &pb::Endpoint) -> String {
        use pb::endpoint_host::Host;

        let host = match endpoint.host.as_ref().and_then(|host| host.host.as_ref()) {
            Some(Host::DomainId(id)) => self
                .domain(id)
                .map_or_else(|| id.clone(), |domain| domain.hostname.clone()),
            Some(Host::Ipv4(bytes)) => <[u8; 4]>::try_from(bytes.as_slice()).map_or_else(
                |_| "Unknown host".to_string(),
                |octets| Ipv4Addr::from(octets).to_string(),
            ),
            Some(Host::Ipv6(bytes)) => <[u8; 16]>::try_from(bytes.as_slice()).map_or_else(
                |_| "Unknown host".to_string(),
                |octets| format!("[{}]", Ipv6Addr::from(octets)),
            ),
            None => "Unknown host".to_string(),
        };
        origin(&endpoint.scheme, &host, endpoint.effective_port)
    }

    /// Formats an endpoint origin by ID, or returns the ID if unavailable.
    pub(super) fn address_of(&self, endpoint_id: &str) -> String {
        self.endpoint(endpoint_id).map_or_else(
            || endpoint_id.to_string(),
            |endpoint| self.endpoint_address(endpoint),
        )
    }

    /// Formats a gateway's full URL.
    pub(super) fn gateway_address(&self, gateway: &pb::Gateway) -> String {
        let spec = gateway.desired.clone().unwrap_or_default();
        format!(
            "{}{}",
            self.address_of(&spec.endpoint_id),
            spec.client_base_path.trim_end_matches('/')
        )
    }

    /// Returns the display name of any visible resource.
    pub(super) fn name(&self, kind: Kind, id: &str) -> Option<String> {
        match kind {
            Kind::Storage => self.binding(id).map(binding_name),
            Kind::Domain => self.domain(id).map(|domain| domain.hostname.clone()),
            Kind::Policy => self.policy(id).map(policy_name),
            Kind::Endpoint => self
                .endpoint(id)
                .map(|endpoint| self.endpoint_address(endpoint)),
            Kind::Gateway => self
                .gateway(id)
                .map(|gateway| self.gateway_address(gateway)),
        }
    }

    /// Builds storage binding select choices.
    pub(super) fn binding_choices(&self) -> Vec<Choice> {
        self.bindings
            .iter()
            .map(|binding| {
                let shared = if self.owns(&binding.owner_scope_key) {
                    ""
                } else {
                    " · Shared"
                };
                Choice::new(&binding.stable_id, binding_name(binding))
                    .about(format!("{}{shared}", provider_label(binding)))
            })
            .collect()
    }
}

/// Returns a binding's name.
pub(super) fn binding_name(binding: &pb::Binding) -> String {
    binding
        .spec
        .as_ref()
        .map(|spec| spec.name.clone())
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| binding.stable_id.clone())
}

/// Returns a network policy's display name.
pub(super) fn policy_name(policy: &pb::NetworkPolicy) -> String {
    if policy.kind == "public" {
        "Public internet".to_string()
    } else {
        policy.name.clone()
    }
}

/// Returns a concise storage provider label.
pub(super) fn provider_label(binding: &pb::Binding) -> &'static str {
    use pb::binding_spec::Provider;

    match binding
        .spec
        .as_ref()
        .and_then(|spec| spec.provider.as_ref())
    {
        Some(Provider::LocalFilesystem(_)) => "Local filesystem",
        Some(Provider::S3(provider)) => {
            let host = provider.endpoint.as_ref().map(endpoint_host);
            if host.is_some_and(|host| host.contains(".amazonaws.com")) {
                "Amazon S3"
            } else {
                "S3-compatible"
            }
        }
        Some(Provider::R2(_)) => "Cloudflare R2",
        Some(Provider::DeploymentR2(_)) => "Built-in R2",
        None => "Unknown",
    }
}

/// Extracts the host portion of a storage endpoint.
pub(super) fn endpoint_host(endpoint: &pb::StorageEndpoint) -> String {
    use pb::storage_endpoint::Host;

    match &endpoint.host {
        Some(Host::DnsName(name)) => name.clone(),
        Some(Host::Ipv4(bytes)) => <[u8; 4]>::try_from(bytes.as_slice())
            .map(|octets| Ipv4Addr::from(octets).to_string())
            .unwrap_or_default(),
        Some(Host::Ipv6(bytes)) => <[u8; 16]>::try_from(bytes.as_slice())
            .map(|octets| format!("[{}]", Ipv6Addr::from(octets)))
            .unwrap_or_default(),
        None => String::new(),
    }
}

/// Formats an origin URL, omitting the default port.
pub(super) fn origin(scheme: &str, host: &str, port: u32) -> String {
    let implied = matches!((scheme, port), ("https", 443) | ("http", 80));
    if implied {
        format!("{scheme}://{host}")
    } else {
        format!("{scheme}://{host}:{port}")
    }
}

/// Links to a resource's detail view.
pub(super) fn detail_href(cx: &Cx, kind: Kind, id: &str) -> String {
    with_query(&cx.page_href(kind.page()), &[("id", id)])
}

/// Generates a deterministic permanent ID from `key` unless `chosen` is set.
pub(super) fn new_id(kind: Kind, name: &str, chosen: Option<String>, key: &str) -> String {
    const NAME_LIMIT: usize = 40;

    if let Some(chosen) = chosen {
        return chosen;
    }
    let prefix = match kind {
        Kind::Storage => "storage",
        Kind::Domain => "domain",
        Kind::Policy => "policy",
        Kind::Endpoint => "endpoint",
        Kind::Gateway => "gateway",
    };
    let slug: String = slugify(name).chars().take(NAME_LIMIT).collect();
    let suffix = hex::encode(&Sha256::digest(key.as_bytes())[..4]);
    format!("{prefix}:{}-{suffix}", slug.trim_matches(['-', '.', '_']))
}

/// Validates a user-supplied permanent ID.
pub(super) fn id_problem(id: &str) -> Option<&'static str> {
    let allowed =
        |byte: u8| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b':' | b'.');
    if id.is_empty() || (id.len() <= 64 && id.bytes().all(allowed)) {
        None
    } else {
        Some("Use up to 64 ASCII letters, digits, hyphens, underscores, colons, or periods.")
    }
}

/// Resolves organization and project scope keys to readable labels.
pub(super) struct Directory {
    own: String,
    names: BTreeMap<String, String>,
}

impl Directory {
    /// Loads names for scope keys referenced on the current page.
    ///
    /// # Errors
    ///
    /// Returns failures listing organizations or projects.
    pub(super) async fn load(cx: &Cx, own: &str, keys: &[String]) -> Result<Self, PageError> {
        let mut names = BTreeMap::new();
        let foreign = |key: &&String| key.as_str() != own && key.as_str() != "instance";
        if keys.iter().any(|key| foreign(&key)) {
            for organization in organizations(cx).await? {
                let name = organization_label(&organization);
                names.insert(organization.authorization_scope_key.clone(), name.clone());

                let unnamed =
                    |key: &String| key.starts_with("project:") && !names.contains_key(key);
                if keys.iter().any(unnamed) {
                    for project in projects(cx, &organization.slug).await? {
                        names.insert(
                            project.authorization_scope_key.clone(),
                            format!("{}/{name}", project_label(&project)),
                        );
                    }
                }
            }
        }
        Ok(Self {
            own: own.to_string(),
            names,
        })
    }

    /// Returns a readable label for a scope key.
    pub(super) fn name(&self, key: &str) -> String {
        if key == self.own && key != "instance" {
            return "This organization".to_string();
        }
        if key == "instance" {
            return "Instance".to_string();
        }
        self.names.get(key).cloned().unwrap_or_else(|| {
            let kind = match key.split_once(':') {
                Some(("org", _)) => "Organization",
                Some(("project", _)) => "Project",
                Some(("registry", _)) => "Registry",
                Some(("cache", _)) => "Cache",
                _ => "Scope",
            };
            format!("{kind} (hidden)")
        })
    }
}

/// Lists organizations visible to the caller.
///
/// # Errors
///
/// Returns the service failure.
pub(super) async fn organizations(cx: &Cx) -> Result<Vec<pb::Organization>, RpcError> {
    collect(|page_token| async move {
        cx.svc
            .list_organizations(
                cx.auth(),
                pb::ListOrganizationsRequest {
                    page_size: PAGE_SIZE,
                    page_token,
                },
            )
            .await
            .map(|page| (page.organizations, page.next_page_token))
    })
    .await
}

/// Lists projects in `organization`.
///
/// # Errors
///
/// Returns the service failure.
pub(super) async fn projects(cx: &Cx, organization: &str) -> Result<Vec<pb::Project>, RpcError> {
    collect(|page_token| async move {
        cx.svc
            .list_projects(
                cx.auth(),
                pb::ListProjectsRequest {
                    org_slug: organization.to_string(),
                    page_size: PAGE_SIZE,
                    page_token,
                },
            )
            .await
            .map(|page| (page.projects, page.next_page_token))
    })
    .await
}

/// Returns an organization's display name, falling back to its slug.
pub(super) fn organization_label(organization: &pb::Organization) -> String {
    if organization.display_name.is_empty() {
        organization.slug.clone()
    } else {
        organization.display_name.clone()
    }
}

/// Returns a project's display name, falling back to its path.
pub(super) fn project_label(project: &pb::Project) -> String {
    if project.name.is_empty() {
        project.path.clone()
    } else {
        project.name.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn origins_hide_only_the_default_port() {
        assert_eq!(
            origin("https", "cdn.example.com", 443),
            "https://cdn.example.com"
        );
        assert_eq!(origin("http", "10.0.0.1", 8080), "http://10.0.0.1:8080");
        assert_eq!(origin("http", "10.0.0.1", 443), "http://10.0.0.1:443");
    }

    #[test]
    fn new_ids_are_repeatable_unique_and_within_the_service_limit() {
        let first = new_id(Kind::Storage, "Release Artifacts", None, "key-1");
        assert_eq!(
            first,
            new_id(Kind::Storage, "Release Artifacts", None, "key-1")
        );
        assert_ne!(
            first,
            new_id(Kind::Storage, "Release Artifacts", None, "key-2")
        );
        assert!(first.starts_with("storage:release-artifacts-"), "{first}");

        let long = new_id(Kind::Endpoint, &"name ".repeat(40), None, "key");
        assert!(id_problem(&long).is_none(), "{long}");
        assert_eq!(
            new_id(Kind::Policy, "x", Some("mine".into()), "key"),
            "mine"
        );
    }

    #[test]
    fn endpoint_names_come_from_the_domain_or_the_address() {
        let estate = Estate {
            domains: vec![pb::Domain {
                stable_id: "domain-1".into(),
                hostname: "cdn.example.com".into(),
                ..Default::default()
            }],
            ..Estate::default()
        };
        let endpoint = |host| pb::Endpoint {
            scheme: "https".into(),
            effective_port: 443,
            host: Some(pb::EndpointHost { host: Some(host) }),
            ..Default::default()
        };
        let by_domain = endpoint(pb::endpoint_host::Host::DomainId("domain-1".into()));
        assert_eq!(
            estate.endpoint_address(&by_domain),
            "https://cdn.example.com"
        );
        let by_address = endpoint(pb::endpoint_host::Host::Ipv6(vec![0; 16]));
        assert_eq!(estate.endpoint_address(&by_address), "https://[::]");
        let malformed = endpoint(pb::endpoint_host::Host::Ipv4(vec![1]));
        assert_eq!(estate.endpoint_address(&malformed), "https://Unknown host");
    }
}
