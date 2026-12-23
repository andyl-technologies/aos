//! Enables and disables gateways.

use aos_hub_api as pb;
use maud::html;

use super::super::estate::{Estate, Kind, detail_href};
use super::is_ready;
use crate::service::RpcError;
use crate::web::console::manage::action::{
    Action, Change, Confirmed, Meta, Receipt, Review, Risk, confirm,
};
use crate::web::console::manage::cx::Cx;
use crate::web::console::manage::form::{Field, Form, Step};
use crate::web::console::manage::problem::{ActionError, PageError};
use crate::web::console::manage::ui;
use crate::web::console::manage::values::Values;

/// Enables (`true`) or disables (`false`) a gateway.
pub(in super::super) struct SwitchGateway(pub(in super::super) bool);

async fn load(cx: &Cx, id: &str) -> Result<(pb::Gateway, String), PageError> {
    let estate = Estate::load(cx, &[Kind::Domain, Kind::Endpoint, Kind::Gateway]).await?;
    let gateway = estate
        .gateway(id)
        .filter(|gateway| estate.owns(&gateway.owner_scope_key))
        .cloned()
        .ok_or(PageError::NotFound)?;
    let address = estate.gateway_address(&gateway);
    Ok((gateway, address))
}

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for SwitchGateway {
    fn meta(&self) -> Meta {
        Meta {
            key: if self.0 {
                "gateway-enable"
            } else {
                "gateway-disable"
            },
            permission: "gateway.manage",
            risk: if self.0 {
                Risk::Review
            } else {
                Risk::Destructive
            },
        }
    }

    async fn form(&self, cx: &Cx, values: &Values) -> Result<Form, PageError> {
        let id = values.get("id");
        let (_, address) = load(cx, id).await?;
        let title = if self.0 {
            "Enable gateway"
        } else {
            "Disable gateway"
        };
        Ok(Form::new(title, detail_href(cx, Kind::Gateway, id)).step(
            Step::default()
                .aside(ui::facts(&[("Gateway", html! { code { (address) } })]))
                .field(Field::hidden("id", id)),
        ))
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let id = values.get("id");
        let (gateway, address) = load(cx, id).await?;
        let verb = if self.0 { "enable" } else { "disable" };
        let summary = format!("{verb} gateway {address}.");
        if gateway.enabled == self.0 {
            return Ok(Review::direct(summary).blocker(format!(
                "Gateway is already {}.",
                if self.0 { "active" } else { "disabled" }
            )));
        }
        if self.0 && !is_ready(&gateway) {
            return Ok(Review::direct(summary)
                .blocker("Latest generation is not reconciled yet. Retry when status is Ready."));
        }

        let request = pb::PlanDeleteTopologyResourceRequest {
            stable_id: id.to_string(),
            expected_resource_version: Some(gateway.resource_version),
            idempotency_key: key.to_string(),
        };
        let response = if self.0 {
            cx.svc.plan_enable_gateway(cx.auth(), request).await?
        } else {
            cx.svc.plan_disable_gateway(cx.auth(), request).await?
        };
        let urls = super::routes(cx, id).await?;
        let review = Review::planned(response, summary)?;
        if self.0 {
            return Ok(review
                .changes([Change::update("Status", "Disabled", "Active")])
                .consequence("Begins serving direct downloads from storage.")
                .confirm("Enable gateway"));
        }

        let review = review
            .changes([Change::update("Status", "Active", "Disabled")])
            .consequence("Stops downloads through this gateway; stored objects remain untouched.")
            .confirm("Disable gateway");
        Ok(urls.iter().fold(review, |review, url| {
            review.warning(format!("Route {} stops working.", url.canonical_url))
        }))
    }

    async fn apply(
        &self,
        cx: &Cx,
        values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        let request = confirm!(confirmed, ApplyDeleteTopologyResourceRequest);
        if self.0 {
            cx.svc.enable_gateway(cx.auth(), request).await?;
        } else {
            cx.svc.disable_gateway(cx.auth(), request).await?;
        }
        Ok(Receipt::done(
            if self.0 {
                "Gateway enabled."
            } else {
                "Gateway disabled."
            },
            detail_href(cx, Kind::Gateway, values.get("id")),
        ))
    }
}
