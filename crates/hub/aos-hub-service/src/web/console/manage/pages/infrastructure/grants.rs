//! Shares infrastructure with other organizations and projects.
//!
//! Storage, network policies, endpoints, and gateways are all shared the same
//! way, so one pair of actions serves the four kinds.

use aos_hub_api as pb;
use maud::{Html, html};

use super::estate::{
    Directory, Estate, Kind, detail_href, organization_label, organizations, projects,
};
use super::pins;
use crate::service::RpcError;
use crate::web::console::manage::action::{
    Action, Change, Confirmed, Meta, Receipt, Review, Risk, confirm,
};
use crate::web::console::manage::cx::Cx;
use crate::web::console::manage::form::{Choice, Errors, Field, Form, Step, Suggestion};
use crate::web::console::manage::problem::{ActionError, PageError};
use crate::web::console::manage::ui;
use crate::web::console::manage::values::Values;

/// The parts of a resource that sharing needs.
struct Shared {
    name: String,
    owner: String,
    /// The version a grant covers; zero for kinds shared as a whole.
    generation: i64,
    grants: Vec<pb::ConsumerScopeGrant>,
}

fn shared(estate: &Estate, kind: Kind, id: &str) -> Option<Shared> {
    let name = estate.name(kind, id)?;
    let (owner, generation, grants) = match kind {
        Kind::Storage => estate
            .binding(id)
            .map(|binding| (&binding.owner_scope_key, 0, &binding.grants)),
        Kind::Policy => estate
            .policy(id)
            .map(|policy| (&policy.owner_scope_key, 0, &policy.grants)),
        Kind::Endpoint => estate.endpoint(id).map(|endpoint| {
            (
                &endpoint.owner_scope_key,
                endpoint.desired_generation,
                &endpoint.grants,
            )
        }),
        Kind::Gateway => estate.gateway(id).map(|gateway| {
            (
                &gateway.owner_scope_key,
                gateway.desired_generation,
                &gateway.grants,
            )
        }),
        Kind::Domain => None,
    }?;
    Some(Shared {
        name,
        owner: owner.clone(),
        generation,
        grants: grants.clone(),
    })
}

/// Returns the wire name of a kind.
fn resource_kind(kind: Kind) -> &'static str {
    match kind {
        Kind::Storage => "binding",
        Kind::Domain => "domain",
        Kind::Policy => "network_policy",
        Kind::Endpoint => "endpoint",
        Kind::Gateway => "gateway",
    }
}

fn grant_permission(kind: Kind) -> &'static str {
    match kind {
        Kind::Storage => "binding.grant",
        Kind::Domain => "domain.manage",
        Kind::Policy => "network_policy.grant",
        Kind::Endpoint => "endpoint.grant",
        Kind::Gateway => "gateway.grant",
    }
}

fn share_key(kind: Kind) -> &'static str {
    match kind {
        Kind::Storage => "binding-share",
        Kind::Domain => "domain-share",
        Kind::Policy => "policy-share",
        Kind::Endpoint => "endpoint-share",
        Kind::Gateway => "gateway-share",
    }
}

fn unshare_key(kind: Kind) -> &'static str {
    match kind {
        Kind::Storage => "binding-unshare",
        Kind::Domain => "domain-unshare",
        Kind::Policy => "policy-unshare",
        Kind::Endpoint => "endpoint-unshare",
        Kind::Gateway => "gateway-unshare",
    }
}

/// What someone else can do once a resource is shared with them.
fn outcome(kind: Kind) -> &'static str {
    match kind {
        Kind::Storage => {
            "They can store registries and caches in it. They never see its credentials."
        }
        Kind::Domain | Kind::Endpoint => "They can serve their registries and caches from it.",
        Kind::Policy => "They can use it to limit who reaches their own endpoints and URLs.",
        Kind::Gateway => "They can publish downloads through it.",
    }
}

/// Returns the grants someone chose to make, leaving out the owner's own.
pub(super) fn explicit(
    grants: &[pb::ConsumerScopeGrant],
) -> impl Iterator<Item = &pb::ConsumerScopeGrant> {
    grants
        .iter()
        .filter(|grant| grant.grant_kind == "explicit" && grant.state == "active")
}

/// Renders who a resource is shared with.
///
/// # Errors
///
/// Returns a failure to name the organizations and projects.
pub(super) async fn section(
    cx: &Cx,
    estate: &Estate,
    kind: Kind,
    id: &str,
) -> Result<Html, PageError> {
    let Some(resource) = shared(estate, kind, id) else {
        return Ok(html! {});
    };
    let keys: Vec<String> = resource
        .grants
        .iter()
        .map(|grant| grant.consumer_scope_key.clone())
        .collect();
    let directory = Directory::load(cx, &estate.scope, &keys).await?;
    let manageable = estate.owns(&resource.owner) && cx.allows(grant_permission(kind));

    let rows: Vec<Vec<Html>> = explicit(&resource.grants)
        .map(|grant| {
            vec![
                html! { (directory.name(&grant.consumer_scope_key)) },
                html! { (ui::time(grant.granted_at)) @if grant.granted_by.contains('@') { small { "by " (grant.granted_by) } } },
                html! { (pins::summary(&grant.live_pin_impacts)) },
                html! {
                    @if manageable {
                        a href=(cx.action_href_with(unshare_key(kind), &[("id", id), ("consumer", &grant.consumer_scope_key)])) {
                            "Stop sharing" span.sr-only { " with " (directory.name(&grant.consumer_scope_key)) }
                        }
                    }
                },
            ]
        })
        .collect();
    let share = manageable.then(|| {
        ui::button_secondary(
            "Share",
            &cx.action_href_with(share_key(kind), &[("id", id)]),
        )
    });
    let table = ui::table(
        "Shared with",
        &["Who", "Since", "Using it now", "Actions"],
        &rows,
        html! { p.dim { "Only the owner can use this " (kind.noun()) "." } },
    );
    Ok(ui::section_with(
        "Shared with",
        outcome(kind),
        html! { @if let Some(share) = share { (share) } },
        table,
    ))
}

/// Shares one kind of resource.
pub(super) struct Share(pub(super) Kind);

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for Share {
    fn meta(&self) -> Meta {
        Meta {
            key: share_key(self.0),
            permission: grant_permission(self.0),
            risk: Risk::Review,
        }
    }

    async fn form(&self, cx: &Cx, values: &Values) -> Result<Form, PageError> {
        let id = values.get("id");
        let estate = Estate::load(cx, &[self.0, Kind::Domain]).await?;
        let resource = shared(&estate, self.0, id).ok_or(PageError::NotFound)?;

        let organizations = organizations(cx).await?;
        let mut kinds = Vec::new();
        if !organizations.is_empty() {
            kinds.push(
                Choice::new("organization", "An organization")
                    .about("Everything the organization owns directly can use it."),
            );
            kinds.push(
                Choice::new("project", "One project")
                    .about("Only what belongs to that project can use it."),
            );
        }
        if estate.scope != "instance" {
            kinds.push(
                Choice::new("instance", "The Hub itself")
                    .about("For registries and caches run by the Hub's operators."),
            );
        }
        kinds.push(
            Choice::new("key", "Someone I can't see here")
                .about("Use the scope ID their administrator gives you."),
        );
        let organizations: Vec<Choice> = organizations
            .iter()
            .filter(|organization| organization.authorization_scope_key != estate.scope)
            .map(|organization| {
                Choice::new(&organization.slug, organization_label(organization))
                    .about(&organization.slug)
            })
            .collect();

        Ok(Form::new(
            format!("Share {}", resource.name),
            detail_href(cx, self.0, id),
        )
        .intro(format!("{} You can stop sharing later.", outcome(self.0)))
        .field(Field::hidden("id", id))
        .field(Field::cards("with", "Who should be able to use it?", kinds).required())
        .field(
            Field::select("organization", "Organization", organizations.clone())
                .required()
                .when("with", &["organization"]),
        )
        .field(
            Field::select("project_organization", "The project's organization", {
                let mut choices = organizations;
                if let Ok(own) = cx.org_slug() {
                    choices.insert(0, Choice::new(own, "This organization"));
                }
                choices
            })
            .required()
            .when("with", &["project"]),
        )
        .field(
            Field::combobox("project", "Project")
                .hint("Start typing to see the organization's projects.")
                .required()
                .when("with", &["project"]),
        )
        .field(
            Field::text("scope", "Scope ID")
                .hint("It starts with org: or project: followed by 32 letters and numbers.")
                .placeholder("org:0123456789abcdef0123456789abcdef")
                .required()
                .when("with", &["key"]),
        ))
    }

    async fn check(&self, cx: &Cx, values: &Values) -> Result<Errors, PageError> {
        let mut errors = Errors::new();
        match consumer(cx, values).await {
            Ok(key) => {
                let estate = Estate::load(cx, &[self.0, Kind::Domain]).await?;
                let resource =
                    shared(&estate, self.0, values.get("id")).ok_or(PageError::NotFound)?;
                if resource.owner == key {
                    errors.insert(
                        who_field(values).to_string(),
                        "The owner can already use it. Choose someone else.".to_string(),
                    );
                } else if explicit(&resource.grants).any(|grant| grant.consumer_scope_key == key) {
                    errors.insert(
                        who_field(values).to_string(),
                        "It's already shared with them.".to_string(),
                    );
                }
            }
            Err(ActionError::Field(name, problem)) => {
                errors.insert(name.to_string(), problem);
            }
            Err(ActionError::Page(error)) => return Err(error),
        }
        Ok(errors)
    }

    async fn suggest(
        &self,
        cx: &Cx,
        field: &str,
        query: &str,
        values: &Values,
    ) -> Result<Vec<Suggestion>, PageError> {
        let organization = values.get("project_organization");
        if field != "project" || organization.is_empty() {
            return Ok(Vec::new());
        }
        let query = query.to_lowercase();
        Ok(projects(cx, organization)
            .await?
            .into_iter()
            .filter(|project| {
                project.path.to_lowercase().contains(&query)
                    || project.name.to_lowercase().contains(&query)
            })
            .take(10)
            .map(|project| Suggestion {
                value: project.path.clone(),
                label: project.path,
                about: project.name,
            })
            .collect())
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let id = values.get("id");
        let estate = Estate::load(cx, &[self.0, Kind::Domain]).await?;
        let resource = shared(&estate, self.0, id).ok_or(PageError::NotFound)?;
        let consumer = consumer(cx, values).await?;
        let directory = Directory::load(cx, &estate.scope, std::slice::from_ref(&consumer)).await?;
        let request = pb::PlanConsumerScopeGrantRequest {
            resource_kind: resource_kind(self.0).to_string(),
            resource_stable_id: id.to_string(),
            resource_generation: resource.generation,
            consumer_scope_key: consumer.clone(),
            expected_resource_version: String::new(),
            idempotency_key: key.to_string(),
            pin_resolutions: Vec::new(),
        };
        let response = match self.0 {
            Kind::Storage => cx.svc.plan_grant_binding_scope(cx.auth(), request).await,
            Kind::Policy => {
                cx.svc
                    .plan_grant_network_policy_scope(cx.auth(), request)
                    .await
            }
            Kind::Endpoint => cx.svc.plan_grant_endpoint_scope(cx.auth(), request).await,
            Kind::Gateway => cx.svc.plan_grant_gateway_scope(cx.auth(), request).await,
            Kind::Domain => return Err(PageError::NotFound.into()),
        }?;

        let who = directory.name(&consumer);
        let review = Review::planned(response, format!("share {} with {who}.", resource.name))?
            .change(Change::add("Can use it", format!("{who}\n{consumer}")))
            .consequence(outcome(self.0))
            .confirm("Share");
        Ok(if resource.generation > 0 {
            review.consequence(format!(
                "This covers version {} of the {}. When you change it, you choose who the new version is shared with.",
                resource.generation,
                self.0.noun()
            ))
        } else {
            review
        })
    }

    async fn apply(
        &self,
        cx: &Cx,
        values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        let request = confirm!(confirmed, ApplyConsumerScopeGrantRequest);
        match self.0 {
            Kind::Storage => cx.svc.apply_grant_binding_scope(cx.auth(), request).await,
            Kind::Policy => {
                cx.svc
                    .apply_grant_network_policy_scope(cx.auth(), request)
                    .await
            }
            Kind::Endpoint => cx.svc.apply_grant_endpoint_scope(cx.auth(), request).await,
            Kind::Gateway => cx.svc.grant_gateway_scope(cx.auth(), request).await,
            Kind::Domain => return Err(RpcError::not_found("shared resource")),
        }?;
        Ok(Receipt::done(
            "Shared",
            detail_href(cx, self.0, values.get("id")),
        ))
    }
}

/// Reports a change that finishes in the background once traffic has moved.
pub(super) fn moving_traffic(cx: &Cx, message: &str, next: String) -> Receipt {
    Receipt::done(message, next).page(html! {
        p { "Live traffic is moving to what you chose. The change takes effect when all of it has moved." }
        @if cx.allows("audit.read") {
            p { (ui::button_secondary("Follow progress", &cx.page_href("operations"))) }
        }
    })
}

/// Returns the visible field that answers "who".
fn who_field(values: &Values) -> &'static str {
    match values.get("with") {
        "organization" => "organization",
        "project" => "project",
        "key" => "scope",
        _ => "with",
    }
}

async fn consumer(cx: &Cx, values: &Values) -> Result<String, ActionError> {
    match values.get("with") {
        "instance" => Ok("instance".to_string()),
        "organization" => organizations(cx)
            .await?
            .into_iter()
            .find(|organization| organization.slug == values.get("organization"))
            .map(|organization| organization.authorization_scope_key)
            .ok_or_else(|| ActionError::field("organization", "Choose an organization.")),
        "project" => {
            let organization = values.get("project_organization");
            if organization.is_empty() {
                return Err(ActionError::field(
                    "project_organization",
                    "Choose an organization.",
                ));
            }
            projects(cx, organization)
                .await?
                .into_iter()
                .find(|project| project.path == values.get("project"))
                .map(|project| project.authorization_scope_key)
                .ok_or_else(|| {
                    ActionError::field(
                        "project",
                        "No project has this path in that organization. Pick one from the list.",
                    )
                })
        }
        "key" => {
            let key = values.get("scope");
            let shareable = key.starts_with("org:") || key.starts_with("project:");
            if shareable && aos_hub_model::domain::Scope::is_canonical(key) {
                Ok(key.to_string())
            } else {
                Err(ActionError::field(
                    "scope",
                    "This isn't a complete scope ID. Copy it again, including org: or project:.",
                ))
            }
        }
        _ => Err(ActionError::field("with", "Choose an option.")),
    }
}

/// Stops sharing one kind of resource.
pub(super) struct Unshare(pub(super) Kind);

impl Unshare {
    async fn load(
        &self,
        cx: &Cx,
        values: &Values,
    ) -> Result<(Estate, Shared, pb::ConsumerScopeGrant), PageError> {
        let estate = Estate::load(cx, Kind::ALL).await?;
        let resource = shared(&estate, self.0, values.get("id")).ok_or(PageError::NotFound)?;
        let grant = explicit(&resource.grants)
            .find(|grant| grant.consumer_scope_key == values.get("consumer"))
            .cloned()
            .ok_or(PageError::NotFound)?;
        Ok((estate, resource, grant))
    }
}

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for Unshare {
    fn meta(&self) -> Meta {
        Meta {
            key: unshare_key(self.0),
            permission: grant_permission(self.0),
            risk: Risk::Destructive,
        }
    }

    async fn form(&self, cx: &Cx, values: &Values) -> Result<Form, PageError> {
        let (estate, resource, grant) = self.load(cx, values).await?;
        let form = Form::new(
            format!("Stop sharing {}", resource.name),
            detail_href(cx, self.0, values.get("id")),
        );
        let hidden = |step: Step| {
            step.field(Field::hidden("id", values.get("id")))
                .field(Field::hidden("consumer", values.get("consumer")))
        };
        let impacts = &grant.live_pin_impacts;
        if impacts.is_empty() || impacts.len() > pins::LIMIT {
            return Ok(form.step(hidden(Step::default())));
        }

        let dependencies = pins::load(cx, &estate, impacts, None).await?;
        Ok(form.step(hidden(pins::step(&dependencies))))
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let (estate, resource, grant) = self.load(cx, values).await?;
        let directory = Directory::load(
            cx,
            &estate.scope,
            std::slice::from_ref(&grant.consumer_scope_key),
        )
        .await?;
        let who = directory.name(&grant.consumer_scope_key);
        let summary = format!("stop sharing {} with {who}.", resource.name);
        if let Some(notice) = pins::too_many(grant.live_pin_impacts.len()) {
            return Ok(Review::direct(summary)
                .blocker("Too much still depends on it to change at once.")
                .illustration(notice));
        }

        let dependencies = pins::load(cx, &estate, &grant.live_pin_impacts, None).await?;
        let request = pb::PlanConsumerScopeGrantRequest {
            resource_kind: resource_kind(self.0).to_string(),
            resource_stable_id: grant.resource_stable_id.clone(),
            resource_generation: grant.resource_generation,
            consumer_scope_key: grant.consumer_scope_key.clone(),
            expected_resource_version: grant.resource_version.clone(),
            idempotency_key: key.to_string(),
            pin_resolutions: pins::resolve(cx, &dependencies, values).await?,
        };
        let response = match self.0 {
            Kind::Storage => cx.svc.plan_revoke_binding_scope(cx.auth(), request).await,
            Kind::Policy => {
                cx.svc
                    .plan_revoke_network_policy_scope(cx.auth(), request)
                    .await
            }
            Kind::Endpoint => cx.svc.plan_revoke_endpoint_scope(cx.auth(), request).await,
            Kind::Gateway => cx.svc.plan_revoke_gateway_scope(cx.auth(), request).await,
            Kind::Domain => return Err(PageError::NotFound.into()),
        }
        .map_err(pins::explain)?;

        let mut review = Review::planned(response, summary)?
            .change(Change::remove("Can use it", &who))
            .consequence(format!(
                "{who} can no longer choose this {} for anything new.",
                self.0.noun()
            ))
            .confirm("Stop sharing");
        for (label, outcome) in pins::describe(&dependencies, values) {
            review = review.changes([Change::update(label, "In use", outcome)]);
        }
        Ok(if dependencies.is_empty() {
            review.consequence("They aren't using it for anything right now.")
        } else {
            review.warning("Live traffic changes as soon as you confirm.")
        })
    }

    async fn apply(
        &self,
        cx: &Cx,
        values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        let request = confirm!(confirmed, ApplyConsumerScopeGrantRequest);
        let response = match self.0 {
            Kind::Storage => cx.svc.apply_revoke_binding_scope(cx.auth(), request).await,
            Kind::Policy => {
                cx.svc
                    .apply_revoke_network_policy_scope(cx.auth(), request)
                    .await
            }
            Kind::Endpoint => cx.svc.apply_revoke_endpoint_scope(cx.auth(), request).await,
            Kind::Gateway => cx.svc.revoke_gateway_scope(cx.auth(), request).await,
            Kind::Domain => return Err(RpcError::not_found("shared resource")),
        }?;

        let next = detail_href(cx, self.0, values.get("id"));
        // Moving live traffic runs as a background operation, so access isn't
        // necessarily gone when the request returns.
        Ok(if response.coordination_operation.is_some() {
            moving_traffic(cx, "Moving traffic, then sharing stops", next)
        } else {
            Receipt::done("No longer shared", next)
        })
    }
}
