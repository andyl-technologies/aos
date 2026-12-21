//! Deletes infrastructure that nothing uses anymore.

use aos_hub_api as pb;

use super::common::plain_warnings;
use super::estate::{Estate, Kind, detail_href};
use crate::service::RpcError;
use crate::web::console::manage::action::{
    Action, Change, Confirmed, Meta, Receipt, Review, Risk, confirm,
};
use crate::web::console::manage::cx::Cx;
use crate::web::console::manage::form::{Field, Form};
use crate::web::console::manage::problem::{ActionError, PageError};
use crate::web::console::manage::ui;
use crate::web::console::manage::values::Values;

/// Deletes one kind of resource.
pub(super) struct Delete(pub(super) Kind);

impl Delete {
    /// Returns the action's key for a kind.
    pub(super) fn key(kind: Kind) -> &'static str {
        match kind {
            Kind::Storage => "binding-delete",
            Kind::Domain => "domain-delete",
            Kind::Policy => "policy-delete",
            Kind::Endpoint => "endpoint-delete",
            Kind::Gateway => "gateway-delete",
        }
    }
}

/// Returns the permission needed to change a kind.
pub(super) fn manage_permission(kind: Kind) -> &'static str {
    match kind {
        Kind::Storage => "binding.manage",
        Kind::Domain => "domain.manage",
        Kind::Policy => "network_policy.manage",
        Kind::Endpoint => "endpoint.manage",
        Kind::Gateway => "gateway.manage",
    }
}

/// Returns the owner and record version of a resource.
fn record(estate: &Estate, kind: Kind, id: &str) -> Option<(String, String)> {
    match kind {
        Kind::Storage => estate
            .binding(id)
            .map(|found| (&found.owner_scope_key, &found.resource_version)),
        Kind::Domain => estate
            .domain(id)
            .map(|found| (&found.owner_scope_key, &found.resource_version)),
        Kind::Policy => estate
            .policy(id)
            .map(|found| (&found.owner_scope_key, &found.resource_version)),
        Kind::Endpoint => estate
            .endpoint(id)
            .map(|found| (&found.owner_scope_key, &found.resource_version)),
        Kind::Gateway => estate
            .gateway(id)
            .map(|found| (&found.owner_scope_key, &found.resource_version)),
    }
    .map(|(owner, version)| (owner.clone(), version.clone()))
}

/// Finds what this page already knows would stop the deletion.
///
/// The service has the final word. Saying it here names the exact thing to
/// change instead of a count.
fn blockers(estate: &Estate, kind: Kind, id: &str) -> Vec<String> {
    let mut blockers = Vec::new();
    for gateway in &estate.gateways {
        let spec = gateway.desired.clone().unwrap_or_default();
        let uses = match kind {
            Kind::Storage => spec.binding_id == id,
            Kind::Endpoint => spec.endpoint_id == id,
            _ => false,
        };
        if uses {
            blockers.push(format!(
                "The gateway {} uses it. Change or delete the gateway first.",
                estate.gateway_address(gateway)
            ));
        }
    }
    for endpoint in &estate.endpoints {
        let host = endpoint.host.as_ref().and_then(|host| host.host.as_ref());
        let uses = match kind {
            Kind::Domain => {
                matches!(host, Some(pb::endpoint_host::Host::DomainId(domain)) if domain == id)
            }
            Kind::Policy => endpoint.network_policy_id == id,
            _ => false,
        };
        if uses {
            blockers.push(format!(
                "The endpoint {} uses it. Delete the endpoint first.",
                estate.endpoint_address(endpoint)
            ));
        }
    }
    if kind == Kind::Gateway && estate.gateway(id).is_some_and(|gateway| gateway.enabled) {
        blockers.push("The gateway is on. Turn it off first.".to_string());
    }
    blockers
}

/// Rewrites the service's reference counts as something to act on.
fn reference_advice(message: &str) -> String {
    let counted = message
        .split_once("referenced by ")
        .map(|(_, counted)| counted);
    counted.map_or_else(
        || message.to_string(),
        |counted| {
            let counted = counted
                .replace("active consumer grants", "organizations it's shared with")
                .replace("topology defaults", "default settings")
                .replace("placements", "registry or cache copies stored in it")
                .replace("active direct upload sessions", "uploads still running");
            format!("It's still in use: {counted}. Move or remove these first.")
        },
    )
}

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for Delete {
    fn meta(&self) -> Meta {
        Meta {
            key: Self::key(self.0),
            permission: manage_permission(self.0),
            risk: Risk::Destructive,
        }
    }

    async fn form(&self, cx: &Cx, values: &Values) -> Result<Form, PageError> {
        let id = values.get("id");
        let estate = Estate::load(cx, Kind::ALL).await?;
        let name = estate.name(self.0, id).ok_or(PageError::NotFound)?;
        Ok(
            Form::new(format!("Delete {name}"), detail_href(cx, self.0, id))
                .field(Field::hidden("id", id)),
        )
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let id = values.get("id");
        let estate = Estate::load(cx, Kind::ALL).await?;
        let name = estate.name(self.0, id).ok_or(PageError::NotFound)?;
        let (owner, version) = record(&estate, self.0, id).ok_or(PageError::NotFound)?;
        if !estate.owns(&owner) {
            return Err(PageError::NotFound.into());
        }
        let noun = self.0.noun();
        let summary = format!("delete the {noun} {name}.");
        let known = blockers(&estate, self.0, id);
        if !known.is_empty() {
            return Ok(known
                .into_iter()
                .fold(Review::direct(summary), Review::blocker));
        }

        let request = pb::PlanDeleteTopologyResourceRequest {
            stable_id: id.to_string(),
            expected_resource_version: Some(version),
            idempotency_key: key.to_string(),
        };
        let planned = match self.0 {
            Kind::Storage => cx.svc.plan_delete_binding(cx.auth(), request).await,
            Kind::Domain => cx.svc.plan_delete_domain(cx.auth(), request).await,
            Kind::Policy => cx.svc.plan_delete_network_policy(cx.auth(), request).await,
            Kind::Endpoint => cx.svc.plan_delete_endpoint(cx.auth(), request).await,
            Kind::Gateway => cx.svc.plan_delete_gateway(cx.auth(), request).await,
        };
        let response = match planned {
            Ok(response) => response,
            // Something this viewer can't see still depends on it. That is
            // an obstacle to explain, not a failed request.
            Err(RpcError::FailedPrecondition(message)) => {
                return Ok(Review::direct(summary).blocker(reference_advice(&message)));
            }
            Err(error) => return Err(error.into()),
        };

        let mut review = Review::planned(response, summary)?
            .change(Change::remove(ui::humanize(noun), &name))
            .confirm(format!("Delete {noun}"));
        // The consequences below already say this in context.
        review
            .warnings
            .retain(|warning| !warning.contains("credential revisions are deleted"));
        plain_warnings(&mut review.warnings);
        let consequences: &[&str] = match self.0 {
            Kind::Storage => &[
                "Your files stay where they are. The Hub only forgets how to reach them.",
                "Its credential references are deleted too. The secrets themselves stay in your secret manager.",
                "Its permanent ID can never be used again.",
            ],
            Kind::Domain => &[
                "The DNS records at your DNS provider stay until you remove them there.",
                "You can add the same hostname again later.",
            ],
            Kind::Policy => &["Every version of its rules is deleted."],
            Kind::Endpoint => &[
                "Nothing answers at this address on behalf of the Hub anymore.",
                "The domain and network policy it used are kept.",
            ],
            Kind::Gateway => &["The storage and the endpoint it connected are kept."],
        };
        review = consequences
            .iter()
            .copied()
            .fold(review, Review::consequence);
        Ok(review.consequence("This can't be undone."))
    }

    async fn apply(
        &self,
        cx: &Cx,
        _values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        let request = confirm!(confirmed, ApplyDeleteTopologyResourceRequest);
        match self.0 {
            Kind::Storage => {
                cx.svc.apply_delete_binding(cx.auth(), request).await?;
            }
            Kind::Domain => {
                cx.svc.delete_domain(cx.auth(), request).await?;
            }
            Kind::Policy => {
                cx.svc.delete_network_policy(cx.auth(), request).await?;
            }
            Kind::Endpoint => {
                cx.svc.delete_endpoint(cx.auth(), request).await?;
            }
            Kind::Gateway => {
                cx.svc.delete_gateway(cx.auth(), request).await?;
            }
        }
        Ok(Receipt::done(
            format!("{} deleted", ui::humanize(self.0.noun())),
            cx.page_href(self.0.page()),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deletion_names_what_is_in_the_way() {
        let estate = Estate {
            gateways: vec![pb::Gateway {
                stable_id: "gateway-1".into(),
                enabled: true,
                desired: Some(pb::GatewayRevisionSpec {
                    binding_id: "storage-1".into(),
                    client_base_path: "/files".into(),
                    endpoint_id: "https-cdn".into(),
                    ..Default::default()
                }),
                ..Default::default()
            }],
            ..Estate::default()
        };
        assert!(blockers(&estate, Kind::Storage, "storage-1")[0].contains("/files"));
        assert!(blockers(&estate, Kind::Storage, "storage-2").is_empty());
        assert_eq!(blockers(&estate, Kind::Gateway, "gateway-1").len(), 1);
    }

    #[test]
    fn reference_counts_become_advice() {
        assert_eq!(
            reference_advice("binding is still referenced by 2 placements, 1 topology defaults"),
            "It's still in use: 2 registry or cache copies stored in it, 1 default settings. Move or remove these first."
        );
        assert_eq!(reference_advice("version is stale"), "version is stale");
    }
}
