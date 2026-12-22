//! Guided changes to container routes.

use std::collections::BTreeSet;

use aos_hub_api as pb;
use maud::html;
use sha2::{Digest as _, Sha256};

use super::routes::{self, access_label, host, hub_auth};
use crate::service::RpcError;
use crate::web::console::manage::action::{
    Action, Change, Confirmed, Meta, Receipt, Review, Risk, confirm,
};
use crate::web::console::manage::cx::{Cx, PAGE_SIZE, collect};
use crate::web::console::manage::form::{Choice, Errors, Field, Form, Step};
use crate::web::console::manage::pages::access::outdated;
use crate::web::console::manage::problem::{ActionError, PageError};
use crate::web::console::manage::ui::{self, Tone};
use crate::web::console::manage::values::Values;

const PUBLIC: &str = "public";
const SIGNED_IN: &str = "signed-in";

fn meta(key: &'static str, risk: Risk) -> Meta {
    Meta {
        key,
        permission: "iam.admin",
        risk,
    }
}

fn home(cx: &Cx) -> String {
    cx.page_href("container-routes")
}

/// Loads the route a listed card refers to.
async fn listed_route(
    cx: &Cx,
    values: &Values,
) -> Result<(pb::InstanceOciRoute, pb::InstanceOciRouteSpec), PageError> {
    let route = cx
        .svc
        .get_instance_oci_route(
            cx.auth(),
            pb::GetTopologyResourceRequest {
                stable_id: values.get("id").to_string(),
            },
        )
        .await?
        .route
        .ok_or(PageError::NotFound)?;
    let spec = route.spec.clone().ok_or(PageError::NotFound)?;
    Ok((route, spec))
}

/// Builds the enforced access control selector.
fn access_field(policy: Option<&pb::DeliveryAccessPolicy>) -> Field {
    Field::cards(
        "access",
        "Access",
        vec![
            Choice::new(PUBLIC, access_label(None)).about(
                "Anonymous pulls allowed for public registries; private registries require authentication.",
            ),
            Choice::new(SIGNED_IN, "Authenticated only")
                .about("Require Hub authentication for all pulls, including public registries."),
        ],
    )
    .value(if hub_auth(policy).is_some() {
        SIGNED_IN
    } else {
        PUBLIC
    })
    .required()
}

/// Reads the enforced access policy described by the form.
fn access_policy(values: &Values) -> pb::DeliveryAccessPolicy {
    let policy = if values.get("access") == SIGNED_IN {
        pb::delivery_access_policy::Policy::HubAuth(pb::HubAuthPolicy::default())
    } else {
        pb::delivery_access_policy::Policy::Public(true)
    };
    pb::DeliveryAccessPolicy {
        policy: Some(policy),
    }
}

/// Offers the fallback registry for image pulls without a registry prefix.
async fn default_field(cx: &Cx, current: &str) -> Result<Field, PageError> {
    let mut choices = vec![Choice::new("", "None (reject)")];
    choices.extend(
        routes::all_registries(cx)
            .await?
            .into_iter()
            .map(|registry| Choice::new(registry.slug.clone(), registry.slug)),
    );
    // Keep a registry the viewer can't see, so saving doesn't drop it.
    if !choices.iter().any(|choice| choice.value == current) {
        choices.push(Choice::new(current, current));
    }
    Ok(Field::select("default", "Default registry", choices)
        .hint("Used when pulls omit the registry prefix.")
        .value(current))
}

fn default_label(slug: &str) -> &str {
    if slug.is_empty() { "Rejected" } else { slug }
}

/// Adds a container route at an endpoint.
pub(super) struct CreateRoute;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for CreateRoute {
    fn meta(&self) -> Meta {
        meta("container-route-create", Risk::Review)
    }

    async fn form(&self, cx: &Cx, _values: &Values) -> Result<Form, PageError> {
        let endpoints = available_endpoints(cx).await?;
        let missing = endpoints.is_empty();
        let choices = endpoints
            .into_iter()
            .map(|(endpoint, address)| Choice::new(endpoint.stable_id, address))
            .collect();
        let mut step = Step::new("");
        if missing {
            step = step.aside(ui::note(
                Tone::Warn,
                "No available endpoint",
                html! {
                    p {
                        "Requires an unused Hub-routed endpoint. "
                        a href=(cx.page_href("endpoints-new")) { "Add endpoint" }
                    }
                },
            ));
        }
        Ok(Form::new("Add container route", home(cx)).step(
            step.field(
                Field::select("endpoint", "Endpoint", choices)
                    .hint("Claims the entire hostname; OCI clients do not support path prefixes.")
                    .help("Only unused Hub-routed endpoints are listed.")
                    .required(),
            )
            .field(access_field(None))
            .field(default_field(cx, "").await?)
            .field(Field::switch("enabled", "Enable immediately").on(true))
            .field(
                Field::switch("takeover", "Rebind reserved route")
                    .hint("Required only if this hostname previously served another route."),
            ),
        ))
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let (endpoint, address) = available_endpoints(cx)
            .await?
            .into_iter()
            .find(|(endpoint, _)| endpoint.stable_id == values.get("endpoint"))
            .ok_or_else(|| ActionError::field("endpoint", "Select an available endpoint."))?;
        let policy = access_policy(values);
        let enabled = values.flag("enabled");
        let default = values.get("default").to_string();
        let result = cx
            .svc
            .plan_create_instance_oci_route(
                cx.auth(),
                pb::PlanInstanceOciRouteMutationRequest {
                    stable_id: route_id(key),
                    spec: Some(pb::InstanceOciRouteSpec {
                        endpoint_id: endpoint.stable_id,
                        endpoint_generation: endpoint.desired_generation,
                        access_policy: Some(policy.clone()),
                        default_registry: default.clone(),
                        enabled,
                    }),
                    expected_resource_version: String::new(),
                    idempotency_key: key.to_string(),
                    update_mask: Vec::new(),
                    bind_existing_reservation: values.flag("takeover"),
                },
            )
            .await;
        let response = match result {
            Err(RpcError::FailedPrecondition(message)) if message.contains("already reserved") => {
                return Err(ActionError::field(
                    "takeover",
                    "Hostname is reserved by a prior route. Enable Rebind reserved route to continue.",
                ));
            }
            other => other?,
        };

        let mut review = Review::planned(response, format!("add container route {address}."))?
            .change(Change::add("Hostname", &address))
            .change(Change::add("Access", access_label(Some(&policy))))
            .change(Change::add("Default registry", default_label(&default)))
            .change(Change::add(
                "Status",
                if enabled { "Enabled" } else { "Disabled" },
            ))
            .consequence("Claims the entire hostname; OCI clients do not support path prefixes.")
            .consequence("Each registry's own visibility still governs pull access.")
            .confirm("Add route");
        if !review.warnings.is_empty() {
            review.warnings.clear();
            review = review.warning(
                "rebinds a previously reserved hostname; existing clients will route here",
            );
        }
        Ok(review)
    }

    async fn apply(
        &self,
        cx: &Cx,
        _values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        cx.svc
            .create_instance_oci_route(cx.auth(), confirm!(confirmed, ApplyTopologyPlanRequest))
            .await
            .map_err(outdated)?;
        Ok(Receipt::done("Container route added", home(cx)))
    }
}

/// Derives the new route's identity from the review's key, so repeating the
/// same review plans the same route.
fn route_id(key: &str) -> String {
    let digest = hex::encode(Sha256::digest(key.as_bytes()));
    format!("instance-oci-route:{}", &digest[..32])
}

/// Finds endpoints that can serve containers and don't yet.
async fn available_endpoints(cx: &Cx) -> Result<Vec<(pb::Endpoint, String)>, PageError> {
    let taken: BTreeSet<String> = routes::all(cx)
        .await?
        .into_iter()
        .filter_map(|route| route.spec.map(|spec| spec.endpoint_id))
        .collect();
    let hosts = routes::hostnames(&routes::instance_domains(cx).await?);
    Ok(routes::instance_endpoints(cx)
        .await?
        .into_iter()
        .filter(|endpoint| serves_containers(endpoint) && !taken.contains(&endpoint.stable_id))
        .map(|endpoint| {
            let address = routes::endpoint_address(&endpoint, &hosts);
            (endpoint, address)
        })
        .collect())
}

/// Returns whether the endpoint's traffic passes through the Hub.
fn serves_containers(endpoint: &pb::Endpoint) -> bool {
    endpoint.desired.as_ref().is_some_and(|desired| {
        matches!(
            desired.ingress_kind(),
            pb::EndpointIngressKind::Hub | pb::EndpointIngressKind::Layer7
        )
    })
}

/// Plans an update that sends only the named fields.
async fn plan_update(
    cx: &Cx,
    route: &pb::InstanceOciRoute,
    spec: pb::InstanceOciRouteSpec,
    mask: &[&str],
    key: &str,
) -> Result<pb::TopologyPlanResponse, RpcError> {
    cx.svc
        .plan_update_instance_oci_route(
            cx.auth(),
            pb::PlanInstanceOciRouteMutationRequest {
                stable_id: route.stable_id.clone(),
                spec: Some(spec),
                expected_resource_version: route.resource_version.clone(),
                idempotency_key: key.to_string(),
                update_mask: mask.iter().map(ToString::to_string).collect(),
                bind_existing_reservation: false,
            },
        )
        .await
}

async fn apply_update(cx: &Cx, confirmed: &Confirmed, message: &str) -> Result<Receipt, RpcError> {
    cx.svc
        .update_instance_oci_route(cx.auth(), confirm!(confirmed, ApplyTopologyPlanRequest))
        .await
        .map_err(outdated)?;
    Ok(Receipt::done(message, home(cx)))
}

/// Finds the current settings version of a route's endpoint.
async fn endpoint_version(cx: &Cx, endpoint: &str) -> Result<Option<i64>, RpcError> {
    Ok(routes::instance_endpoints(cx)
        .await?
        .into_iter()
        .find(|candidate| candidate.stable_id == endpoint)
        .map(|endpoint| endpoint.desired_generation))
}

/// Changes who may connect, the fallback registry, and the endpoint version.
pub(super) struct EditRoute;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for EditRoute {
    fn meta(&self) -> Meta {
        meta("container-route-edit", Risk::Review)
    }

    async fn form(&self, cx: &Cx, values: &Values) -> Result<Form, PageError> {
        let (route, spec) = listed_route(cx, values).await?;
        let mut form = Form::new(format!("Edit {}", host(&route)), home(cx))
            .field(Field::hidden("id", &route.stable_id))
            .field(access_field(spec.access_policy.as_ref()))
            .field(default_field(cx, &spec.default_registry).await?);
        let newest = endpoint_version(cx, &spec.endpoint_id).await?;
        if newest.is_some_and(|newest| newest != spec.endpoint_generation) {
            form = form.field(
                Field::switch("refresh", "Sync endpoint generation")
                    .hint("Endpoint changed; route stays unready until updated.")
                    .on(true),
            );
        }
        Ok(form)
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let (route, spec) = listed_route(cx, values).await?;
        let mut desired = pb::InstanceOciRouteSpec {
            access_policy: Some(access_policy(values)),
            default_registry: values.get("default").to_string(),
            ..spec.clone()
        };
        if values.flag("refresh")
            && let Some(newest) = endpoint_version(cx, &spec.endpoint_id).await?
        {
            desired.endpoint_generation = newest;
        }
        let mask = changed_fields(&spec, &desired);
        if mask.is_empty() {
            return Err(ActionError::field("access", "No changes to save."));
        }
        let response = plan_update(cx, &route, desired.clone(), &mask, key).await?;

        let requires_sign_in =
            |spec: &pb::InstanceOciRouteSpec| hub_auth(spec.access_policy.as_ref()).is_some();
        let mut review = Review::planned(response, format!("update route {}.", host(&route)))?
            .changes([
                Change::update(
                    "Access",
                    access_label(spec.access_policy.as_ref()),
                    access_label(desired.access_policy.as_ref()),
                ),
                Change::update(
                    "Default registry",
                    default_label(&spec.default_registry),
                    default_label(&desired.default_registry),
                ),
                Change::update(
                    "Endpoint generation",
                    spec.endpoint_generation.to_string(),
                    desired.endpoint_generation.to_string(),
                ),
            ]);
        if requires_sign_in(&desired) && !requires_sign_in(&spec) {
            review = review.consequence("Anonymous pulls will fail; clients must authenticate.");
        } else if requires_sign_in(&spec) && !requires_sign_in(&desired) {
            review = review.consequence(
                "Public registries allow anonymous pulls; private registries still require auth.",
            );
        }
        if desired.default_registry != spec.default_registry {
            review = review.consequence(if desired.default_registry.is_empty() {
                "Pulls without a registry prefix will be rejected.".to_string()
            } else {
                format!(
                    "Pulls without a registry prefix will route to {}.",
                    desired.default_registry
                )
            });
        }
        Ok(review)
    }

    async fn apply(
        &self,
        cx: &Cx,
        _values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        apply_update(cx, confirmed, "Container route saved").await
    }
}

/// Names the fields that differ, as the service's update mask spells them.
fn changed_fields(
    before: &pb::InstanceOciRouteSpec,
    after: &pb::InstanceOciRouteSpec,
) -> Vec<&'static str> {
    [
        (
            "spec.endpoint_generation",
            before.endpoint_generation != after.endpoint_generation,
        ),
        (
            "spec.access_policy",
            before.access_policy != after.access_policy,
        ),
        (
            "spec.default_registry",
            before.default_registry != after.default_registry,
        ),
        ("spec.enabled", before.enabled != after.enabled),
    ]
    .into_iter()
    .filter_map(|(field, changed)| changed.then_some(field))
    .collect()
}

/// Turns a route on or off.
pub(super) struct SwitchRoute;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for SwitchRoute {
    fn meta(&self) -> Meta {
        meta("container-route-switch", Risk::Review)
    }

    async fn form(&self, cx: &Cx, values: &Values) -> Result<Form, PageError> {
        let (route, spec) = listed_route(cx, values).await?;
        let verb = if spec.enabled { "Disable" } else { "Enable" };
        Ok(Form::new(format!("{verb} {}", host(&route)), home(cx))
            .step(
                Step::new("")
                    .aside(ui::facts(&[
                        ("Hostname", html! { code { (host(&route)) } }),
                        ("Action", html! { (verb) }),
                    ]))
                    .field(Field::hidden("id", &route.stable_id))
                    .field(Field::hidden("to", if spec.enabled { "off" } else { "on" })),
            )
            .submit(verb))
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let (route, spec) = listed_route(cx, values).await?;
        let enabled = values.flag("to");
        if enabled == spec.enabled {
            return Err(RpcError::FailedPrecondition(
                "route state changed; reload the page".into(),
            )
            .into());
        }
        let desired = pb::InstanceOciRouteSpec {
            enabled,
            ..spec.clone()
        };
        let response = plan_update(cx, &route, desired, &["spec.enabled"], key).await?;
        let status = |on: bool| if on { "Enabled" } else { "Disabled" };
        let review = Review::planned(
            response,
            format!(
                "{} container route {}.",
                if enabled { "enable" } else { "disable" },
                host(&route)
            ),
        )?
        .changes([Change::update(
            "Status",
            status(spec.enabled),
            status(enabled),
        )]);
        Ok(if enabled {
            review
                .consequence("Traffic routes once endpoint health checks pass.")
                .confirm("Enable route")
        } else {
            review
                .consequence(format!(
                    "Pulls and pushes through {} fail while disabled.",
                    host(&route)
                ))
                .consequence("Stored images are unchanged.")
                .confirm("Disable route")
        })
    }

    async fn apply(
        &self,
        cx: &Cx,
        values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        let message = if values.flag("to") {
            "Container route enabled"
        } else {
            "Container route disabled"
        };
        apply_update(cx, confirmed, message).await
    }
}

/// Deletes a route that is already off.
pub(super) struct DeleteRoute;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for DeleteRoute {
    fn meta(&self) -> Meta {
        meta("container-route-delete", Risk::Destructive)
    }

    async fn form(&self, cx: &Cx, values: &Values) -> Result<Form, PageError> {
        let (route, _) = listed_route(cx, values).await?;
        Ok(Form::new(format!("Delete {}", host(&route)), home(cx))
            .step(
                Step::new("")
                    .aside(ui::facts(&[(
                        "Hostname",
                        html! { code { (host(&route)) } },
                    )]))
                    .field(Field::hidden("id", &route.stable_id)),
            )
            .submit("Delete route"))
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let (route, spec) = listed_route(cx, values).await?;
        let summary = format!("delete container route {}.", host(&route));
        if spec.enabled {
            return Ok(
                Review::direct(summary).blocker("Route is enabled. Disable it before deleting.")
            );
        }
        let response = cx
            .svc
            .plan_delete_instance_oci_route(
                cx.auth(),
                pb::PlanDeleteTopologyResourceRequest {
                    stable_id: route.stable_id.clone(),
                    expected_resource_version: Some(route.resource_version.clone()),
                    idempotency_key: key.to_string(),
                },
            )
            .await?;
        let mut review = Review::planned(response, summary)?;
        review.warnings.clear();
        Ok(review
            .change(Change::remove("Hostname", host(&route)))
            .consequence("Images remain in their registries.")
            .consequence("Hostname reservation stays available for future container routes.")
            .confirm("Delete route")
            .type_to_confirm(host(&route)))
    }

    async fn apply(
        &self,
        cx: &Cx,
        _values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        cx.svc
            .delete_instance_oci_route(
                cx.auth(),
                confirm!(confirmed, ApplyDeleteTopologyResourceRequest),
            )
            .await
            .map_err(outdated)?;
        Ok(Receipt::done("Container route deleted", home(cx)))
    }
}

/// Turns one registry's own container address into a shared one.
pub(super) struct ConvertRoute;

/// A registry route that serves only containers at the root of its host.
struct Convertible {
    registry: String,
    route: pb::Route,
}

impl Convertible {
    fn host(&self) -> &str {
        self.route
            .canonical_rendered_url
            .split_once("://")
            .map_or(self.route.canonical_rendered_url.as_str(), |(_, rest)| rest)
            .trim_end_matches('/')
    }
}

/// Applies the service's own rules, so only routes it accepts are offered.
fn is_convertible(route: &pb::Route) -> bool {
    use pb::delivery_access_policy::Policy;

    let Some(spec) = &route.spec else {
        return false;
    };
    let capabilities = spec.capabilities.unwrap_or_default();
    let only_containers = capabilities.serves_oci
        && !capabilities.serves_git
        && !capabilities.serves_cache
        && !capabilities.serves_web;
    let through_hub = !matches!(
        spec.target
            .as_ref()
            .and_then(|target| target.target.as_ref()),
        None | Some(pb::route_target::Target::DirectGatewayPlacement(_))
    );
    let access = spec
        .access_policy
        .as_ref()
        .and_then(|policy| policy.policy.as_ref());
    only_containers
        && through_hub
        && spec.base_path.trim_matches('/').is_empty()
        && matches!(access, Some(Policy::Public(_) | Policy::HubAuth(_)))
}

async fn convertible(cx: &Cx) -> Result<Vec<Convertible>, PageError> {
    let mut found = Vec::new();
    for registry in routes::all_registries(cx).await? {
        let slug = registry.slug.as_str();
        let listed = collect(|page_token| async move {
            cx.svc
                .list_routes(
                    cx.auth(),
                    pb::ListRoutesRequest {
                        surface: Some(pb::SurfaceRef {
                            target: Some(pb::surface_ref::Target::RegistrySlug(slug.to_string())),
                        }),
                        page_size: PAGE_SIZE,
                        page_token,
                    },
                )
                .await
                .map(|page| (page.routes, page.next_page_token))
        })
        .await?;
        found.extend(
            listed
                .into_iter()
                .filter(is_convertible)
                .map(|route| Convertible {
                    registry: registry.slug.clone(),
                    route,
                }),
        );
    }
    Ok(found)
}

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for ConvertRoute {
    fn meta(&self) -> Meta {
        meta("container-route-convert", Risk::Review)
    }

    async fn form(&self, cx: &Cx, _values: &Values) -> Result<Form, PageError> {
        let candidates = convertible(cx).await?;
        let missing = candidates.is_empty();
        let choices = candidates
            .iter()
            .map(|candidate| {
                Choice::new(&candidate.route.stable_id, candidate.host())
                    .about(format!("Currently serves {}.", candidate.registry))
            })
            .collect();
        let mut step = Step::new("");
        if missing {
            step = step.aside(ui::note(
                Tone::Warn,
                "No convertible routes",
                html! {
                    p {
                        "Requires an OCI-only root-path Hub route. "
                        a href=(cx.action_href("container-route-create")) { "Add route" }
                    }
                },
            ));
        }
        Ok(Form::new("Convert route", home(cx))
            .step(step.field(Field::cards("route", "Route", choices).required())))
    }

    async fn check(&self, _cx: &Cx, _values: &Values) -> Result<Errors, PageError> {
        Ok(Errors::new())
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let candidate = convertible(cx)
            .await?
            .into_iter()
            .find(|candidate| candidate.route.stable_id == values.get("route"))
            .ok_or_else(|| ActionError::field("route", "Select a route."))?;
        let response = cx
            .svc
            .plan_convert_route_to_instance_oci_route(
                cx.auth(),
                pb::PlanConvertRouteToInstanceOciRouteRequest {
                    route_id: candidate.route.stable_id.clone(),
                    expected_resource_version: candidate.route.resource_version.clone(),
                    stable_id: route_id(key),
                    idempotency_key: key.to_string(),
                },
            )
            .await?;
        let registry = &candidate.registry;
        let mut review = Review::planned(
            response,
            format!(
                "convert {} to an instance container route.",
                candidate.host()
            ),
        )?;
        review.warnings.clear();
        Ok(review
            .change(Change::add("Container route", candidate.host()))
            .change(Change::add("Default registry", registry))
            .change(Change::remove(
                "Registry route",
                format!("{} ({registry})", candidate.host()),
            ))
            .consequence(format!(
                "Pulls without a registry prefix keep routing to {registry}."
            ))
            .consequence(format!("Enables full-name container pulls for {registry}."))
            .consequence("Irreversible. Instance admins manage this route going forward.")
            .confirm("Convert route"))
    }

    async fn apply(
        &self,
        cx: &Cx,
        _values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        cx.svc
            .convert_route_to_instance_oci_route(
                cx.auth(),
                confirm!(confirmed, ApplyTopologyPlanRequest),
            )
            .await
            .map_err(outdated)?;
        Ok(Receipt::done("Route converted", home(cx)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_changed_fields_are_sent() {
        let before = pb::InstanceOciRouteSpec {
            endpoint_generation: 1,
            access_policy: Some(access_policy(&Values::from_body(b"access=public"))),
            ..Default::default()
        };
        assert!(changed_fields(&before, &before).is_empty());
        let after = pb::InstanceOciRouteSpec {
            default_registry: "acme/tools".into(),
            ..before.clone()
        };
        assert_eq!(changed_fields(&before, &after), ["spec.default_registry"]);
    }

    #[test]
    fn unenforced_restrictions_are_never_stored() {
        let public = access_policy(&Values::from_body(
            b"access=public&principals=user%3Aa%40example.com",
        ));
        assert!(hub_auth(Some(&public)).is_none());

        let signed_in = access_policy(&Values::from_body(
            b"access=signed-in&principals=user%3Aa%40example.com&clients=docker&metadata=on",
        ));
        let Some(policy) = hub_auth(Some(&signed_in)) else {
            panic!("expected signed-in policy");
        };
        assert!(policy.principals.is_empty());
        assert!(policy.client_classes.is_empty());
        assert!(!policy.allow_anonymous_metadata);
    }

    #[test]
    fn repeating_a_review_plans_the_same_route() {
        assert_eq!(route_id("k"), route_id("k"));
        assert_ne!(route_id("k"), route_id("other"));
    }

    #[test]
    fn a_route_that_also_serves_packages_cannot_be_converted() {
        let route = |web: bool| pb::Route {
            spec: Some(pb::RouteSpec {
                target: Some(pb::RouteTarget {
                    target: Some(pb::route_target::Target::HubPlacement(Default::default())),
                }),
                access_policy: Some(access_policy(&Values::default())),
                capabilities: Some(pb::RouteCapabilities {
                    serves_oci: true,
                    serves_web: web,
                    ..Default::default()
                }),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert!(is_convertible(&route(false)));
        assert!(!is_convertible(&route(true)));
    }
}
