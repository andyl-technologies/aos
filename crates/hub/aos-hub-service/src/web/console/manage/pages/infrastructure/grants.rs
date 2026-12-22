//! Shares and revokes infrastructure access across organizations and projects.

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

struct Shared {
    name: String,
    owner: String,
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

fn outcome(kind: Kind) -> &'static str {
    match kind {
        Kind::Storage => "Consumer can store replicas here; credentials remain hidden.",
        Kind::Domain | Kind::Endpoint => "Consumer can serve routes from this endpoint.",
        Kind::Policy => "Consumer can attach this network policy to endpoints and routes.",
        Kind::Gateway => "Consumer can serve routes through this gateway.",
    }
}

/// Returns active explicit grants, excluding the owner's implicit grant.
pub(super) fn explicit(
    grants: &[pb::ConsumerScopeGrant],
) -> impl Iterator<Item = &pb::ConsumerScopeGrant> {
    grants
        .iter()
        .filter(|grant| grant.grant_kind == "explicit" && grant.state == "active")
}

/// Renders the shared consumers table on a resource detail page.
///
/// # Errors
///
/// Returns failures resolving consumer names.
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
                html! { (ui::time(grant.granted_at)) @if grant.granted_by.contains('@') { small { (grant.granted_by) } } },
                html! { (pins::summary(&grant.live_pin_impacts)) },
                html! {
                    @if manageable {
                        a href=(cx.action_href_with(unshare_key(kind), &[("id", id), ("consumer", &grant.consumer_scope_key)])) {
                            "Stop sharing"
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
        &["Consumer", "Granted", "Active usage", ""],
        &rows,
        html! { p.dim { "Not shared." } },
    );
    Ok(ui::section_with(
        "Shared with",
        html! { @if let Some(share) = share { (share) } },
        table,
    ))
}

/// Grants a consumer scope access to a resource.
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
                Choice::new("organization", "Organization")
                    .about("Resources directly owned by that organization."),
            );
            kinds.push(Choice::new("project", "Project").about("Resources inside one project."));
        }
        if estate.scope != "instance" {
            kinds.push(Choice::new("instance", "Instance").about("Instance-level resources."));
        }
        kinds.push(Choice::new("key", "Scope ID").about("Grant by explicit scope key."));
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
        .field(Field::hidden("id", id))
        .field(Field::cards("with", "Consumer type", kinds).required())
        .field(
            Field::select("organization", "Organization", organizations.clone())
                .required()
                .when("with", &["organization"]),
        )
        .field(
            Field::select("project_organization", "Organization", {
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
                .required()
                .when("with", &["project"]),
        )
        .field(
            Field::text("scope", "Scope ID")
                .hint("Format: org:<32-hex> or project:<32-hex>.")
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
                        "Owner already has access. Choose another scope.".to_string(),
                    );
                } else if explicit(&resource.grants).any(|grant| grant.consumer_scope_key == key) {
                    errors.insert(
                        who_field(values).to_string(),
                        "Already shared with this scope.".to_string(),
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
            .change(Change::add("Consumer", format!("{who} ({consumer})")))
            .consequence(outcome(self.0))
            .confirm("Share");
        Ok(if resource.generation > 0 {
            review.consequence(format!(
                "Pinned to v{}; future versions require carrying forward the grant.",
                resource.generation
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
            "Shared.",
            detail_href(cx, self.0, values.get("id")),
        ))
    }
}

/// Receipt page for coordinated traffic migration operations.
pub(super) fn moving_traffic(cx: &Cx, message: &str, next: String) -> Receipt {
    Receipt::done(message, next).page(html! {
        p { "Traffic migration started in Operations." }
        @if cx.allows("audit.read") {
            p { (ui::button_secondary("Open Operations", &cx.page_href("operations"))) }
        }
    })
}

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
            .ok_or_else(|| ActionError::field("organization", "Select an organization.")),
        "project" => {
            let organization = values.get("project_organization");
            if organization.is_empty() {
                return Err(ActionError::field(
                    "project_organization",
                    "Select an organization.",
                ));
            }
            projects(cx, organization)
                .await?
                .into_iter()
                .find(|project| project.path == values.get("project"))
                .map(|project| project.authorization_scope_key)
                .ok_or_else(|| {
                    ActionError::field("project", "Project not found in that organization.")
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
                    "Invalid scope ID. Expected org:<32-hex> or project:<32-hex>.",
                ))
            }
        }
        _ => Err(ActionError::field("with", "Select a consumer type.")),
    }
}

/// Revokes a consumer scope's grant.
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
        let directory = Directory::load(
            cx,
            &estate.scope,
            std::slice::from_ref(&grant.consumer_scope_key),
        )
        .await?;
        let who = directory.name(&grant.consumer_scope_key);
        let form = Form::new("Stop sharing", detail_href(cx, self.0, values.get("id")));
        let hidden = |step: Step| {
            step.field(Field::hidden("id", values.get("id")))
                .field(Field::hidden("consumer", values.get("consumer")))
        };
        let impacts = &grant.live_pin_impacts;
        if impacts.is_empty() || impacts.len() > pins::LIMIT {
            let kind_label = ui::humanize(self.0.noun());
            return Ok(form.step(hidden(Step::default().aside(ui::facts(&[
                (kind_label.as_str(), html! { code { (resource.name) } }),
                ("Consumer", html! { (who) }),
            ])))));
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
        let summary = format!("revoke {} grant from {who}.", resource.name);
        if let Some(notice) = pins::too_many(grant.live_pin_impacts.len()) {
            return Ok(Review::direct(summary)
                .blocker("Too many live dependencies to revoke in one action.")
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
            .change(Change::remove("Consumer", &who))
            .consequence(format!("{who} loses access to this {}.", self.0.noun()))
            .confirm("Stop sharing");
        for (label, outcome) in pins::describe(&dependencies, values) {
            review = review.changes([Change::update(label, "Active", outcome)]);
        }
        Ok(if dependencies.is_empty() {
            review.consequence("No active dependencies.")
        } else {
            review.warning("Affected traffic changes immediately upon confirmation.")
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
        Ok(if response.coordination_operation.is_some() {
            moving_traffic(cx, "Migrating traffic before revoking grant", next)
        } else {
            Receipt::done("Grant revoked.", next)
        })
    }
}
