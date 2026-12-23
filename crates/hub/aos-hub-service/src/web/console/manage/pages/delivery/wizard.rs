//! Guided route setup for Hub-served and provider-served delivery routes.

use aos_hub_api as pb;
use maud::{Html, html};

use super::describe::{audience_choices, audience_label};
use super::infra::{Delivery, is_open};
use super::options::{HOSTNAME, HUB, Options, PROVIDER};
use crate::service::RpcError;
use crate::web::console::manage::action::{
    Action, Confirmed, Meta, Receipt, Review, Risk, confirm,
};
use crate::web::console::manage::cx::{Cx, with_query};
use crate::web::console::manage::form::{Choice, Errors, Field, Form, Rule, Step, Suggestion};
use crate::web::console::manage::problem::{ActionError, PageError};
use crate::web::console::manage::ui;
use crate::web::console::manage::values::Values;
use crate::web::console::manage::viz::{self, Task};

/// Guided setup for a new route.
pub(super) struct SetUp;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for SetUp {
    fn meta(&self) -> Meta {
        Meta {
            key: "address-setup",
            permission: "route.manage",
            risk: Risk::Review,
        }
    }

    async fn form(&self, cx: &Cx, values: &Values) -> Result<Form, PageError> {
        let options = Options::load(cx).await?;
        let form = Form::new("Add route", cx.page_href("delivery"));
        if options.ways().is_empty() {
            return Ok(form.step(Step::new("Prerequisites").aside(options.nothing_usable(cx))));
        }
        Ok(form
            .step(options.goal_step())
            .step(options.address_step(values))
            .step(options.content_step(values))
            .step(options.access_step())
            .step(options.connection_step()))
    }

    async fn check(&self, cx: &Cx, values: &Values) -> Result<Errors, PageError> {
        Ok(Options::load(cx).await?.errors(values))
    }

    async fn suggest(
        &self,
        cx: &Cx,
        field: &str,
        query: &str,
        _values: &Values,
    ) -> Result<Vec<Suggestion>, PageError> {
        if field != "hostname" {
            return Ok(Vec::new());
        }
        Ok(Options::load(cx).await?.suggested_hostnames(query))
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let options = Options::load(cx).await?;
        if options.ways().is_empty() {
            return Ok(Review::direct("add a route.")
                .blocker("Prerequisites are missing.")
                .illustration(options.nothing_usable(cx)));
        }
        if values.get("via") == HUB {
            options.plan_hub(cx, values, key).await
        } else {
            options.plan_provider(cx, values, key).await
        }
    }

    async fn apply(
        &self,
        cx: &Cx,
        values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        if values.get("via") == HUB {
            let route = cx
                .svc
                .create_route(cx.auth(), confirm!(confirmed, ApplyRouteMutationRequest))
                .await?
                .route
                .unwrap_or_default();
            return Ok(hub_receipt(cx, values, &route));
        }

        let workflow = cx
            .svc
            .apply_delivery_destination(
                cx.auth(),
                confirm!(confirmed, ApplyDeliveryDestinationRequest),
            )
            .await?
            .workflow
            .unwrap_or_default();
        Ok(Receipt::done(
            "Route setup started.",
            with_query(
                &cx.page_href("delivery"),
                &[("setup", &workflow.workflow_id)],
            ),
        ))
    }
}

/// Offers publishing links after creating a Hub-served route.
fn hub_receipt(cx: &Cx, values: &Values, route: &pb::Route) -> Receipt {
    let page = with_query(&cx.page_href("delivery"), &[("address", &route.stable_id)]);
    let mut tasks = vec![Task {
        title: "Create route".into(),
        about: "Probing in progress.".into(),
        done: true,
        action: None,
    }];
    for audience in values.list("serves").iter().filter(|key| *key != "oci") {
        tasks.push(Task {
            title: format!("Publish {} route", audience_label(audience)),
            about: "Advertise to new clients once Ready.".into(),
            done: false,
            action: Some((
                "Publish".into(),
                cx.action_href_with(
                    "address-publish",
                    &[("audience", audience), ("address", &route.stable_id)],
                ),
            )),
        });
    }
    Receipt::done("Route created", page.clone())
        .page(html! {
            (ui::copyable(&route.canonical_rendered_url))
            (viz::checklist(&tasks))
        })
        .link("Open route", page)
}

impl Options {
    fn goal_step(&self) -> Step {
        let recommended = self.recommended_way();
        let ways = self.ways();
        let option = |way: &'static str, label: &str, about: &str| {
            ways.contains(&way)
                .then(|| Choice::new(way, label).about(about))
        };
        let choices = [
            option(
                HUB,
                "Hub endpoint",
                "Active immediately; supports Hub authentication.",
            ),
            option(
                PROVIDER,
                "Existing provider endpoint",
                "Served by CDN or storage gateway; survives Hub outages.",
            ),
            option(
                HOSTNAME,
                "New provider hostname",
                "Creates endpoint, gateway, and domain for a custom hostname.",
            ),
        ];
        Step::new("Delivery").field(
            Field::cards(
                "via",
                "Delivery mode",
                choices.into_iter().flatten().collect(),
            )
            .value(recommended)
            .required(),
        )
    }

    fn address_step(&self, values: &Values) -> Step {
        let endpoint_field = |name, way, delivery| {
            Field::select(name, "Endpoint", self.endpoints(delivery))
                .value(self.recommended_endpoint(delivery))
                .required()
                .when("via", &[way])
        };
        Step::new("Route")
            .aside(preview("preview-address", self, values))
            .field(endpoint_field("hub_endpoint", HUB, Delivery::Hub))
            .field(endpoint_field(
                "provider_endpoint",
                PROVIDER,
                Delivery::Provider,
            ))
            .field(
                Field::combobox("hostname", "Hostname")
                    .hint("Suggests managed domains; new domains require DNS verification.")
                    .placeholder("packages.example.com")
                    .rule(Rule::Hostname)
                    .required()
                    .when("via", &[HOSTNAME]),
            )
            .field(
                Field::text("folder", "Path prefix")
                    .hint("Blank uses root path. Must be blank for containers.")
                    .value(self.free_folder())
                    .when("via", &[HUB]),
            )
            .field(
                Field::text("prefix", "Path prefix")
                    .hint("Prepended before the replica storage prefix.")
                    .placeholder("/packages")
                    .when("via", &[PROVIDER, HOSTNAME]),
            )
    }

    fn content_step(&self, values: &Values) -> Step {
        let is_cache = self.topology.surface.is_cache;
        let usual: Vec<String> = if is_cache {
            vec!["nix_cache".into()]
        } else {
            vec!["git".into(), "web".into()]
        };
        let official = audience_choices(is_cache, false);
        Step::new("Content")
            .aside(preview("preview-content", self, values))
            .field(
                Field::cards("copy", "Replica", self.copies())
                    .value(self.recommended_copy())
                    .required(),
            )
            .field(
                Field::checks("serves", "Serves", audience_choices(is_cache, true))
                    .hint("Containers require a Hub route with no path prefix.")
                    .selected(usual.clone())
                    .required(),
            )
            .field(
                Field::checks("official", "Publish for", official)
                    .hint("Replaces current published route upon activation.")
                    .selected(usual)
                    .required()
                    .when("via", &[PROVIDER, HOSTNAME]),
            )
    }

    fn access_step(&self) -> Step {
        self.access_form()
            .add(Step::new("Access"), &self.infrastructure, None)
    }

    /// Collects provider endpoint and probe-signing details for a new hostname.
    fn connection_step(&self) -> Step {
        const ONLY: &[&str] = &[HOSTNAME];
        let networks = self.infrastructure.network_choices();
        let open = self
            .infrastructure
            .networks
            .iter()
            .find(|network| is_open(network))
            .map(|network| network.stable_id.clone())
            .or_else(|| networks.first().map(|choice| choice.value.clone()))
            .unwrap_or_default();
        Step::new("Provider")
            .field(
                Field::select("network", "Network policy", networks)
                    .value(open)
                    .required()
                    .when("via", ONLY),
            )
            .field(
                Field::text("listener", "Listener ref")
                    .hint("Provider distribution, zone, or load balancer identifier.")
                    .required()
                    .when("via", ONLY),
            )
            .field(
                Field::text("tls_provider", "TLS provider")
                    .placeholder("cloudflare")
                    .required()
                    .when("via", ONLY),
            )
            .field(
                Field::text("certificate", "Certificate ref")
                    .hint("Provider certificate ID—never paste certificates or keys.")
                    .required()
                    .when("via", ONLY),
            )
            .field(
                Field::switch("client_certificate", "Require client certs")
                    .hint("Enforces mTLS; incompatible with public downloads.")
                    .when("via", ONLY),
            )
            .field(
                Field::cards(
                    "signer",
                    "Probe key store",
                    vec![
                        Choice::new("external", "External provider")
                            .about("Key held by your CDN or signing service."),
                        Choice::new("worker_secret", "Cloudflare Worker")
                            .about("Secret bound to a Cloudflare Worker."),
                        Choice::new("native_file", "Hub host file")
                            .about("Key file on self-hosted Hub."),
                    ],
                )
                .value("external")
                .required()
                .when("via", ONLY),
            )
            .field(
                Field::text("signer_secret", "Key reference")
                    .hint("Secret store reference only—never paste private keys.")
                    .required()
                    .when("via", ONLY),
            )
            .field(
                Field::text("signer_key", "Public key")
                    .hint("43-char base64url Ed25519 public key.")
                    .required()
                    .when("via", ONLY),
            )
    }
}

/// Renders live preview of the resulting URL and request path.
fn preview(id: &str, options: &Options, values: &Values) -> Html {
    let draft = options.with_defaults(values);
    let url = options.address(&draft);
    html! {
        div id=(id) data-preview aria-live="polite" {
            div.notice.notice-info {
                strong.notice-title { "Route URL" }
                p { @match &url {
                    Some(url) => code { (url) },
                    None => span.dim { "Complete required fields to preview URL." },
                } }
            }
            (options.path(&draft))
        }
    }
}
