//! Loads the shared infrastructure a scope can use and names it for people.
//!
//! The service identifies resources by permanent IDs. Pages and forms show
//! names, addresses, and organizations instead, so everything that renders a
//! reference resolves it through an [`Estate`].

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, Ipv6Addr};

use aos_hub_api as pb;
use sha2::{Digest as _, Sha256};

use crate::service::RpcError;
use crate::web::console::manage::cx::{Cx, PAGE_SIZE, collect, with_query};
use crate::web::console::manage::form::{Choice, slugify};
use crate::web::console::manage::problem::PageError;

/// A kind of shared infrastructure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Kind {
    /// A place to keep objects.
    Storage,
    /// A hostname.
    Domain,
    /// A set of rules about who can reach an address.
    Policy,
    /// An address that clients connect to.
    Endpoint,
    /// A direct path from an endpoint to storage.
    Gateway,
}

impl Kind {
    /// Every kind, for pages that relate all of them.
    pub(super) const ALL: &'static [Self] = &[
        Self::Storage,
        Self::Domain,
        Self::Policy,
        Self::Endpoint,
        Self::Gateway,
    ];

    /// Returns the noun used in the middle of a sentence.
    pub(super) fn noun(self) -> &'static str {
        match self {
            Self::Storage => "storage binding",
            Self::Domain => "domain",
            Self::Policy => "network policy",
            Self::Endpoint => "endpoint",
            Self::Gateway => "gateway",
        }
    }

    /// Returns the permission needed to list this kind.
    fn read_permission(self) -> &'static str {
        match self {
            Self::Storage => "binding.read",
            Self::Domain => "domain.read",
            Self::Policy => "network_policy.read",
            Self::Endpoint => "endpoint.read",
            Self::Gateway => "gateway.read",
        }
    }

    /// Returns the key of the page that lists this kind.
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

/// Everything loaded for one page or form.
#[derive(Default)]
pub(super) struct Estate {
    /// The scope that owns what is created here.
    pub(super) scope: String,
    pub(super) bindings: Vec<pb::Binding>,
    pub(super) domains: Vec<pb::Domain>,
    pub(super) policies: Vec<pb::NetworkPolicy>,
    pub(super) endpoints: Vec<pb::Endpoint>,
    pub(super) gateways: Vec<pb::Gateway>,
}

impl Estate {
    /// Loads the given kinds: those owned here and those shared with this scope.
    ///
    /// A kind the viewer may not list stays empty, so one missing permission
    /// doesn't take down a page about something else.
    ///
    /// # Errors
    ///
    /// Returns a failure to resolve the scope or list a permitted kind.
    pub(super) async fn load(cx: &Cx, kinds: &[Kind]) -> Result<Self, PageError> {
        let mut estate = Self {
            scope: cx.scope_key().await?,
            ..Self::default()
        };
        let readable = |kind: Kind| kinds.contains(&kind) && cx.allows(kind.read_permission());
        // At the instance, shared bindings, policies, and endpoints would be
        // everything it owns already, plus rows it can't manage.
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

    /// Returns whether this scope owns, and so may change, a resource.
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

    /// Returns the name of a binding, or its ID when it isn't visible here.
    pub(super) fn binding_name(&self, id: &str) -> String {
        self.binding(id)
            .map_or_else(|| id.to_string(), binding_name)
    }

    /// Returns the name of a network policy, or its ID when it isn't visible.
    pub(super) fn policy_name(&self, id: &str) -> String {
        self.policy(id)
            .map_or_else(|| id.to_string(), |policy| policy_name(policy))
    }

    /// Returns the address clients use, such as `https://cdn.example.com`.
    pub(super) fn endpoint_address(&self, endpoint: &pb::Endpoint) -> String {
        use pb::endpoint_host::Host;

        let host = match endpoint.host.as_ref().and_then(|host| host.host.as_ref()) {
            Some(Host::DomainId(id)) => self
                .domain(id)
                .map_or_else(|| id.clone(), |domain| domain.hostname.clone()),
            Some(Host::Ipv4(bytes)) => <[u8; 4]>::try_from(bytes.as_slice()).map_or_else(
                |_| "Unknown address".to_string(),
                |octets| Ipv4Addr::from(octets).to_string(),
            ),
            Some(Host::Ipv6(bytes)) => <[u8; 16]>::try_from(bytes.as_slice()).map_or_else(
                |_| "Unknown address".to_string(),
                |octets| format!("[{}]", Ipv6Addr::from(octets)),
            ),
            None => "Unknown address".to_string(),
        };
        origin(&endpoint.scheme, &host, endpoint.effective_port)
    }

    /// Returns the address of an endpoint by ID, or the ID when it isn't visible.
    pub(super) fn address_of(&self, endpoint_id: &str) -> String {
        self.endpoint(endpoint_id).map_or_else(
            || endpoint_id.to_string(),
            |endpoint| self.endpoint_address(endpoint),
        )
    }

    /// Returns the full address a gateway answers on.
    pub(super) fn gateway_address(&self, gateway: &pb::Gateway) -> String {
        let spec = gateway.desired.clone().unwrap_or_default();
        format!(
            "{}{}",
            self.address_of(&spec.endpoint_id),
            spec.client_base_path.trim_end_matches('/')
        )
    }

    /// Returns the name shown for any resource, or nothing when it isn't visible.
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

    /// Returns the storage choices a new resource may use.
    pub(super) fn binding_choices(&self) -> Vec<Choice> {
        self.bindings
            .iter()
            .map(|binding| {
                let shared = if self.owns(&binding.owner_scope_key) {
                    ""
                } else {
                    ", shared with you"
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

/// Returns a network policy's name, spelling out the built-in public one.
pub(super) fn policy_name(policy: &pb::NetworkPolicy) -> String {
    if policy.kind == "public" {
        "Public internet".to_string()
    } else {
        policy.name.clone()
    }
}

/// Names the storage service behind a binding.
pub(super) fn provider_label(binding: &pb::Binding) -> &'static str {
    use pb::binding_spec::Provider;

    match binding
        .spec
        .as_ref()
        .and_then(|spec| spec.provider.as_ref())
    {
        Some(Provider::LocalFilesystem(_)) => "Folder on the Hub's server",
        Some(Provider::S3(provider)) => {
            let host = provider.endpoint.as_ref().map(endpoint_host);
            if host.is_some_and(|host| host.contains(".amazonaws.com")) {
                "Amazon S3"
            } else {
                "S3-compatible storage"
            }
        }
        Some(Provider::R2(_)) => "Cloudflare R2",
        Some(Provider::DeploymentR2(_)) => "The Hub's built-in bucket",
        None => "Unknown storage",
    }
}

/// Returns the host part of a storage address.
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

/// Builds an origin, leaving out the port when it is the scheme's default.
pub(super) fn origin(scheme: &str, host: &str, port: u32) -> String {
    let implied = matches!((scheme, port), ("https", 443) | ("http", 80));
    if implied {
        format!("{scheme}://{host}")
    } else {
        format!("{scheme}://{host}:{port}")
    }
}

/// Returns the link to a resource's own view.
pub(super) fn detail_href(cx: &Cx, kind: Kind, id: &str) -> String {
    with_query(&cx.page_href(kind.page()), &[("id", id)])
}

/// Builds a permanent ID for something new.
///
/// The ID is derived from the change's idempotency key, because planning the
/// same change again must send the same ID.
pub(super) fn new_id(kind: Kind, name: &str, chosen: Option<String>, key: &str) -> String {
    // The service allows 64 bytes; the prefix, separators, and hash use 19.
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

/// Explains why a chosen permanent ID can't be used, if it can't.
pub(super) fn id_problem(id: &str) -> Option<&'static str> {
    let allowed =
        |byte: u8| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b':' | b'.');
    if id.is_empty() || (id.len() <= 64 && id.bytes().all(allowed)) {
        None
    } else {
        Some("Use up to 64 letters, numbers, hyphens, underscores, colons, or periods.")
    }
}

/// Names organizations and projects by their permanent scope keys.
pub(super) struct Directory {
    own: String,
    names: BTreeMap<String, String>,
}

impl Directory {
    /// Loads the organizations the viewer can see, and the projects needed to
    /// name `keys`.
    ///
    /// # Errors
    ///
    /// Returns a failure to list organizations or projects.
    pub(super) async fn load(cx: &Cx, own: &str, keys: &[String]) -> Result<Self, PageError> {
        let mut names = BTreeMap::new();
        let foreign = |key: &&String| key.as_str() != own && key.as_str() != "instance";
        if keys.iter().any(|key| foreign(&key)) {
            for organization in organizations(cx).await? {
                let name = organization_label(&organization);
                names.insert(organization.authorization_scope_key.clone(), name.clone());

                // Projects cost one request per organization, so stop as soon
                // as every key has a name.
                let unnamed =
                    |key: &String| key.starts_with("project:") && !names.contains_key(key);
                if keys.iter().any(unnamed) {
                    for project in projects(cx, &organization.slug).await? {
                        names.insert(
                            project.authorization_scope_key.clone(),
                            format!("{} in {name}", project_label(&project)),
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

    /// Returns a readable name for a scope key.
    pub(super) fn name(&self, key: &str) -> String {
        if key == self.own && key != "instance" {
            return "This organization".to_string();
        }
        if key == "instance" {
            return "The Hub itself".to_string();
        }
        self.names.get(key).cloned().unwrap_or_else(|| {
            let kind = match key.split_once(':') {
                Some(("org", _)) => "An organization",
                Some(("project", _)) => "A project",
                Some(("registry", _)) => "A registry",
                Some(("cache", _)) => "A cache",
                _ => "Something",
            };
            format!("{kind} you can't see")
        })
    }
}

/// Lists the organizations the viewer can see.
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

/// Lists an organization's projects.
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

/// Returns an organization's display name, or its URL name without one.
pub(super) fn organization_label(organization: &pb::Organization) -> String {
    if organization.display_name.is_empty() {
        organization.slug.clone()
    } else {
        organization.display_name.clone()
    }
}

/// Returns a project's display name, or its path without one.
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
        assert_eq!(
            estate.endpoint_address(&malformed),
            "https://Unknown address"
        );
    }
}
