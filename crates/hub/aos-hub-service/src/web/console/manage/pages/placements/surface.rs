//! What the storage and delivery pages know about one registry or cache.
//!
//! Registries and caches share the same storage and delivery model, which the
//! service calls a surface. [`Surface`] names the resource in people's terms
//! and [`Topology`] is a snapshot of where its content lives and how it is
//! reached. Both tolerate viewers who may see storage but not delivery.

use std::collections::BTreeMap;

use aos_hub_api as pb;

use crate::service::RpcError;
use crate::web::console::manage::cx::{Cx, PAGE_SIZE, collect};
use crate::web::console::manage::problem::PageError;

use pb::route_target::Target;

/// The registry or cache a page describes.
#[derive(Clone, Debug)]
pub(crate) struct Surface {
    /// Path shown to people, such as `acme/tools`.
    pub(crate) slug: String,
    /// Whether this is a binary cache rather than a registry.
    pub(crate) is_cache: bool,
    /// Whether anyone may read it without signing in.
    pub(crate) public: bool,
    /// Scope that owns the infrastructure available to it.
    pub(crate) owner_scope_key: String,
}

impl Surface {
    /// Loads the surface selected by the route.
    ///
    /// # Errors
    ///
    /// Returns not-found outside a registry or cache, or the service failure.
    pub(crate) async fn load(cx: &Cx) -> Result<Self, PageError> {
        if cx.cache_slug().is_ok() {
            let cache = cx.cache().await?;
            return Ok(Self {
                slug: cache.slug,
                is_cache: true,
                public: cache.visibility == "public",
                owner_scope_key: cache.owner_scope_key,
            });
        }

        let registry = cx.registry().await?;
        Ok(Self {
            slug: registry.slug,
            is_cache: false,
            public: registry.visibility == "public",
            owner_scope_key: registry.owner_scope_key,
        })
    }

    /// Returns "cache" or "registry".
    pub(crate) fn noun(&self) -> &'static str {
        if self.is_cache { "cache" } else { "registry" }
    }

    /// Returns the service's reference to this surface.
    pub(crate) fn reference(&self) -> pb::SurfaceRef {
        use pb::surface_ref::Target as Reference;

        let target = if self.is_cache {
            Reference::CacheSlug(self.slug.clone())
        } else {
            Reference::RegistrySlug(self.slug.clone())
        };
        pb::SurfaceRef {
            target: Some(target),
        }
    }

    /// Names the people a delivery problem would reach.
    pub(crate) fn people(&self) -> String {
        if self.public {
            format!("anyone who downloads from {}", self.slug)
        } else {
            format!("everyone with access to {}", self.slug)
        }
    }
}

/// Where a surface's content is kept and how it is reached.
#[derive(Clone, Debug)]
pub(crate) struct Topology {
    /// The registry or cache.
    pub(crate) surface: Surface,
    /// Stored copies, in the order downloads try them.
    pub(crate) placements: Vec<pb::Placement>,
    /// Which copy accepts uploads; `None` when the surface is read-only.
    pub(crate) authority: Option<pb::SurfaceWriteAuthority>,
    /// Rules that choose a copy for each download.
    pub(crate) policies: Vec<pb::PlacementPolicy>,
    /// Pairs of copies confirmed to hold the same objects.
    pub(crate) equivalences: Vec<pb::PlacementEquivalence>,
    /// Addresses; empty when [`Topology::sees_routes`] is false.
    pub(crate) routes: Vec<pb::Route>,
    /// Addresses that clients are told to use, by audience.
    pub(crate) advertisements: Vec<pb::RouteAdvertisement>,
    /// Unfinished background work.
    pub(crate) operations: Vec<pb::OperationRef>,
    /// Whether the viewer may see addresses at all.
    pub(crate) sees_routes: bool,
}

impl Topology {
    /// Loads the current state.
    ///
    /// Someone who manages storage may lack delivery access. They still get
    /// everything about storage, and [`Topology::sees_routes`] says so.
    ///
    /// # Errors
    ///
    /// Returns the failure to load the surface or its storage.
    pub(crate) async fn load(cx: &Cx) -> Result<Self, PageError> {
        let surface = Surface::load(cx).await?;
        let complete = cx
            .svc
            .get_surface_topology(
                cx.auth(),
                pb::GetSurfaceTopologyRequest {
                    surface: Some(surface.reference()),
                },
            )
            .await;

        let mut topology = match complete {
            Ok(response) => Self {
                surface,
                placements: response.placements,
                authority: response.write_authority,
                policies: response.placement_policies,
                equivalences: response.placement_equivalences,
                routes: response.routes,
                advertisements: response.route_advertisements,
                operations: response.active_operations,
                sees_routes: true,
            },
            Err(error) if error.code() == "permission_denied" => {
                Self::storage_only(cx, surface).await?
            }
            Err(error) => return Err(error.into()),
        };
        topology
            .placements
            .sort_by_key(|placement| (read_order(placement), placement.name.clone()));
        Ok(topology)
    }

    async fn storage_only(cx: &Cx, surface: Surface) -> Result<Self, PageError> {
        let reference = Some(surface.reference());
        let placements = collect(|page_token| {
            let request = pb::ListPlacementsRequest {
                surface: reference.clone(),
                page_size: PAGE_SIZE,
                page_token,
            };
            async move {
                let page = cx.svc.list_placements(cx.auth(), request).await?;
                Ok((page.placements, page.next_page_token))
            }
        })
        .await?;
        let policies = collect(|page_token| {
            let request = surface_list(&surface, page_token);
            async move {
                let page = cx.svc.list_placement_policies(cx.auth(), request).await?;
                Ok((page.policies, page.next_page_token))
            }
        })
        .await?;
        let equivalences = collect(|page_token| {
            let request = surface_list(&surface, page_token);
            async move {
                let page = cx
                    .svc
                    .list_placement_equivalences(cx.auth(), request)
                    .await?;
                Ok((page.equivalences, page.next_page_token))
            }
        })
        .await?;
        let authority = cx
            .svc
            .get_write_authority(
                cx.auth(),
                pb::GetWriteAuthorityRequest { surface: reference },
            )
            .await?
            .authority;

        Ok(Self {
            surface,
            placements,
            authority,
            policies,
            equivalences,
            routes: Vec::new(),
            advertisements: Vec::new(),
            operations: Vec::new(),
            sees_routes: false,
        })
    }

    /// Finds a copy by name.
    pub(crate) fn placement(&self, name: &str) -> Option<&pb::Placement> {
        self.placements
            .iter()
            .find(|placement| placement.name == name)
    }

    /// Finds an address by its ID.
    pub(crate) fn route(&self, id: &str) -> Option<&pb::Route> {
        self.routes.iter().find(|route| route.stable_id == id)
    }

    /// Returns the copy that accepts uploads right now.
    pub(crate) fn writer(&self) -> Option<&str> {
        self.authority
            .as_ref()
            .map(|authority| authority.observed_placement_name.as_str())
            .filter(|name| !name.is_empty())
    }

    /// Returns whether a copy accepts uploads now or is about to.
    pub(crate) fn owns_writes(&self, name: &str) -> bool {
        self.authority.as_ref().is_some_and(|authority| {
            authority.desired_placement_name == name || authority.observed_placement_name == name
        })
    }

    /// Returns copies that hold everything and can be copied from.
    pub(crate) fn sources(&self) -> impl Iterator<Item = &pb::Placement> {
        self.placements
            .iter()
            .filter(|placement| is_complete_and_ready(placement))
    }

    /// Returns the audiences whose published address is `route_id`.
    pub(crate) fn advertised_for(&self, route_id: &str) -> Vec<&str> {
        self.advertisements
            .iter()
            .filter(|advertisement| advertisement.route_id == route_id)
            .map(|advertisement| advertisement.audience.as_str())
            .collect()
    }

    /// Lists the working addresses that read from one copy, directly or
    /// through download rules.
    ///
    /// # Errors
    ///
    /// Returns the failure to load the rules an address uses.
    pub(crate) async fn addresses_using(
        &self,
        cx: &Cx,
        name: &str,
    ) -> Result<Vec<String>, PageError> {
        let mut members: BTreeMap<&str, Vec<pb::PlacementPolicyRevision>> = BTreeMap::new();
        let mut addresses = Vec::new();
        for route in self.routes.iter().filter(|route| is_enabled(route)) {
            let uses = match target(route) {
                Some(Target::HubPlacement(target)) => target.placement_name == name,
                Some(Target::DirectGatewayPlacement(target)) => target.placement_name == name,
                Some(Target::HubPolicyRevision(target)) => {
                    let policy = self
                        .policies
                        .iter()
                        .find(|policy| policy.name == target.policy_name);
                    let Some(policy) = policy else { continue };
                    if !members.contains_key(policy.stable_id.as_str()) {
                        let revisions = policy_revisions(cx, &self.surface, &policy.stable_id);
                        members.insert(&policy.stable_id, revisions.await?);
                    }
                    members[policy.stable_id.as_str()]
                        .iter()
                        .filter(|revision| revision.revision == target.revision)
                        .any(|revision| policy_copies(revision).iter().any(|copy| copy == name))
                }
                None => false,
            };
            if uses {
                addresses.push(route.canonical_rendered_url.clone());
            }
        }
        Ok(addresses)
    }
}

/// Builds the shared list request for one page of a surface's resources.
fn surface_list(surface: &Surface, page_token: String) -> pb::SurfaceListRequest {
    pb::SurfaceListRequest {
        surface: Some(surface.reference()),
        page_size: PAGE_SIZE,
        page_token,
    }
}

/// Loads every version of one set of download rules, newest first.
///
/// # Errors
///
/// Returns the service failure.
pub(crate) async fn policy_revisions(
    cx: &Cx,
    surface: &Surface,
    policy_id: &str,
) -> Result<Vec<pb::PlacementPolicyRevision>, RpcError> {
    let mut revisions = collect(|page_token| {
        let request = pb::ListPlacementPolicyRevisionsRequest {
            surface: Some(surface.reference()),
            policy_id: policy_id.to_string(),
            page_size: PAGE_SIZE,
            page_token,
        };
        async move {
            let page = cx
                .svc
                .list_placement_policy_revisions(cx.auth(), request)
                .await?;
            Ok((page.revisions, page.next_page_token))
        }
    })
    .await?;
    revisions.sort_by_key(|revision| std::cmp::Reverse(revision.revision));
    Ok(revisions)
}

/// Returns every copy named by one version of download rules.
pub(crate) fn policy_copies(revision: &pb::PlacementPolicyRevision) -> Vec<String> {
    use pb::placement_policy_revision_spec::Selector;

    let selector = revision
        .spec
        .as_ref()
        .and_then(|spec| spec.selector.as_ref());
    let (groups, fallback): (&[pb::PlacementPolicyReplicaGroup], &[String]) = match selector {
        Some(Selector::OrderedFailover(policy)) => (&policy.replica_groups, &[]),
        Some(Selector::LocalThenRemote(policy)) => (&policy.replica_groups, &[]),
        Some(Selector::HashPartition(policy)) => {
            (&policy.ranges, &policy.complete_fallback_placements)
        }
        None => (&[], &[]),
    };
    groups
        .iter()
        .flat_map(|group| &group.placement_names)
        .chain(fallback)
        .cloned()
        .collect()
}

/// Returns what an address serves from.
pub(crate) fn target(route: &pb::Route) -> Option<&Target> {
    route.spec.as_ref()?.target.as_ref()?.target.as_ref()
}

/// Returns whether an address is turned on.
pub(crate) fn is_enabled(route: &pb::Route) -> bool {
    route.spec.as_ref().is_some_and(|spec| spec.enabled)
}

/// Returns the position in which downloads try a copy.
pub(crate) fn read_order(placement: &pb::Placement) -> i64 {
    placement.spec.as_ref().map_or(0, |spec| spec.read_order)
}

/// Returns the requested state, such as `active` or `draining`.
pub(crate) fn desired_state(placement: &pb::Placement) -> &str {
    placement
        .spec
        .as_ref()
        .map_or("", |spec| spec.desired_state.as_str())
}

/// Returns what a copy holds: `complete`, `shard`, or `archive`.
pub(crate) fn kind(placement: &pb::Placement) -> &str {
    placement
        .spec
        .as_ref()
        .map_or("", |spec| spec.kind.as_str())
}

/// Returns whether downloads currently come from a copy.
pub(crate) fn serves_downloads(placement: &pb::Placement) -> bool {
    placement
        .status
        .as_ref()
        .is_some_and(|status| status.effective_read_enabled)
}

/// Returns whether a copy holds everything and is working.
pub(crate) fn is_complete_and_ready(placement: &pb::Placement) -> bool {
    placement.observation.as_ref().is_some_and(|observation| {
        observation.state == "ready" && observation.completeness == "complete"
    })
}

/// Links to a page of the organization or instance that owns infrastructure.
pub(crate) fn infrastructure_href(cx: &Cx, page: &str) -> String {
    cx.org_slug().map_or_else(
        |_| format!("/-/instance/{page}"),
        |organization| format!("/-/org/{organization}/{page}"),
    )
}

/// Loads the storage connections this surface may use.
///
/// # Errors
///
/// Returns the service failure. Viewers without access get an empty list.
pub(crate) async fn bindings(cx: &Cx, surface: &Surface) -> Result<Vec<pb::Binding>, RpcError> {
    let bindings = collect(|page_token| {
        let request = pb::ListBindingsRequest {
            owner_scope_key: surface.owner_scope_key.clone(),
            page_size: PAGE_SIZE,
            page_token,
            include_granted: true,
        };
        async move {
            let page = cx.svc.list_bindings_v1(cx.auth(), request).await?;
            Ok((page.bindings, page.next_page_token))
        }
    })
    .await;
    without_access(bindings)
}

/// Treats missing permission for an optional list as an empty list.
///
/// # Errors
///
/// Returns every other failure.
pub(crate) fn without_access<T>(result: Result<Vec<T>, RpcError>) -> Result<Vec<T>, RpcError> {
    match result {
        Err(error) if error.code() == "permission_denied" => Ok(Vec::new()),
        other => other,
    }
}

#[cfg(test)]
pub(crate) mod fixtures {
    //! Small topologies for tests of the storage and delivery pages.

    use super::*;

    /// Builds a copy with the given name, download order, and observed state.
    pub(crate) fn copy(name: &str, order: i64, state: &str, completeness: &str) -> pb::Placement {
        pb::Placement {
            name: name.into(),
            binding_name: "bucket".into(),
            prefix: "acme/tools".into(),
            spec: Some(pb::PlacementSpec {
                kind: "complete".into(),
                desired_state: "active".into(),
                desired_read_enabled: true,
                read_order: order,
                ..Default::default()
            }),
            observation: Some(pb::PlacementObservation {
                state: state.into(),
                completeness: completeness.into(),
                ..Default::default()
            }),
            status: Some(pb::PlacementStatus {
                derived_role: "replica".into(),
                effective_read_enabled: true,
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    /// Builds a public registry with one writer and the given copies.
    pub(crate) fn topology(placements: Vec<pb::Placement>, writer: &str) -> Topology {
        Topology {
            surface: Surface {
                slug: "acme/tools".into(),
                is_cache: false,
                public: true,
                owner_scope_key: "org:1".into(),
            },
            placements,
            authority: (!writer.is_empty()).then(|| pb::SurfaceWriteAuthority {
                desired_placement_name: writer.into(),
                observed_placement_name: writer.into(),
                reconciliation_state: "ready".into(),
                ..Default::default()
            }),
            policies: Vec::new(),
            equivalences: Vec::new(),
            routes: Vec::new(),
            advertisements: Vec::new(),
            operations: Vec::new(),
            sees_routes: true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_access_hides_a_list_but_failures_still_surface() {
        let hidden: Result<Vec<u8>, _> = Err(RpcError::PermissionDenied("no".into()));
        assert!(without_access(hidden).is_ok_and(|items| items.is_empty()));
        let failed: Result<Vec<u8>, _> = Err(RpcError::Unavailable("down".into()));
        assert!(without_access(failed).is_err());
    }

    #[test]
    fn only_a_complete_working_copy_can_be_a_source() {
        let topology = fixtures::topology(
            vec![
                fixtures::copy("main", 0, "ready", "complete"),
                fixtures::copy("behind", 1, "ready", "partial"),
                fixtures::copy("broken", 2, "degraded", "complete"),
            ],
            "main",
        );
        let names: Vec<_> = topology.sources().map(|copy| copy.name.as_str()).collect();
        assert_eq!(names, ["main"]);
        assert!(topology.owns_writes("main"));
        assert!(!topology.owns_writes("behind"));
    }
}
