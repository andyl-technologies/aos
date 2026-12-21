//! Setting up a download address, from "where should people download from?"
//! to a reviewed change.
//!
//! The answer decides which of the service's two flows applies:
//!
//! - The Hub serves the address itself. That is one change, and downloads work
//!   as soon as it's applied.
//! - A CDN or storage provider serves it. The Hub prepares the pieces, waits
//!   until it has seen the provider answer, and then asks for activation. The
//!   [`super::setups`] module shows that progress.
//!
//! People choose by outcome and never see that split, except as a choice of
//! who does the serving.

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
use aos_hub_api as pb;

/// Guided setup of a download address.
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
        let form = Form::new("Set up a download address", cx.page_href("delivery")).intro(
            "Answer a few questions and the Hub works out the rest. Nothing changes until you've reviewed it.",
        );
        if options.ways().is_empty() {
            return Ok(form.step(Step::new("Before you start").aside(options.nothing_usable(cx))));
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
            "Setup has started. Follow the steps below to finish it.",
            with_query(
                &cx.page_href("delivery"),
                &[("setup", &workflow.workflow_id)],
            ),
        ))
    }
}

/// Offers to point clients at an address that the Hub now serves.
fn hub_receipt(cx: &Cx, values: &Values, route: &pb::Route) -> Receipt {
    let page = with_query(&cx.page_href("delivery"), &[("address", &route.stable_id)]);
    let mut tasks = vec![Task {
        title: "Set up the address".into(),
        about: "The Hub checks it now, which takes a minute or so.".into(),
        done: true,
        action: None,
    }];
    // Container clients find the address through the registry itself.
    for audience in values.list("serves").iter().filter(|key| *key != "oci") {
        tasks.push(Task {
            title: format!(
                "Tell clients to use it for {}",
                audience_label(audience).to_lowercase()
            ),
            about: "Do this once the address works. New setups then use it automatically.".into(),
            done: false,
            action: Some((
                "Choose".into(),
                cx.action_href_with(
                    "address-publish",
                    &[("audience", audience), ("address", &route.stable_id)],
                ),
            )),
        });
    }
    Receipt::done("The address is set up", page.clone())
        .page(html! {
            (ui::copyable(&route.canonical_rendered_url))
            (viz::checklist(&tasks))
        })
        .link("Open the address", page)
}

impl Options {
    fn goal_step(&self) -> Step {
        let recommended = self.recommended_way();
        let ways = self.ways();
        let option = |way: &'static str, label: &str, about: &str| {
            let about = if way == recommended {
                format!("Recommended. {about}")
            } else {
                about.to_string()
            };
            ways.contains(&way)
                .then(|| Choice::new(way, label).about(about))
        };
        let choices = [
            option(
                HUB,
                "From this Hub, on an address it already answers",
                "Works right away. The Hub can also check who may download.",
            ),
            option(
                PROVIDER,
                "From a CDN or storage provider that's already connected",
                "Fast everywhere, and downloads keep working when the Hub is down.",
            ),
            option(
                HOSTNAME,
                "From a CDN or storage provider, on a new hostname",
                "For a name of your own, like packages.example.com. You'll need the provider's settings at hand.",
            ),
        ];
        Step::new("Goal").field(
            Field::cards(
                "via",
                "Where should people download from?",
                choices.into_iter().flatten().collect(),
            )
            .value(recommended)
            .required(),
        )
    }

    fn address_step(&self, values: &Values) -> Step {
        let endpoint_field = |name, way, delivery| {
            Field::select(name, "Hostname", self.endpoints(delivery))
                .value(self.recommended_endpoint(delivery))
                .required()
                .when("via", &[way])
        };
        Step::new("Address")
            .about("This is what people and programs will use, so choose something that lasts. An address can't be renamed later, only replaced.")
            .aside(preview("preview-address", self, values))
            .field(endpoint_field("hub_endpoint", HUB, Delivery::Hub))
            .field(endpoint_field("provider_endpoint", PROVIDER, Delivery::Provider))
            .field(
                Field::combobox("hostname", "New hostname")
                    .hint("Domains you already manage are suggested. For a new one, the Hub helps you prove that it's yours.")
                    .help("You need to be able to change this hostname's DNS records. Domains you already manage are listed under Domains in the organization's settings.")
                    .placeholder("packages.example.com")
                    .rule(Rule::Hostname)
                    .required()
                    .when("via", &[HOSTNAME]),
            )
            .field(
                Field::text("folder", "Folder in the address")
                    .hint("Keeps this apart from anything else on the same hostname. Leave it empty to use the whole hostname.")
                    .value(self.free_folder())
                    .when("via", &[HUB]),
            )
            .field(
                Field::text("prefix", "Folder in front")
                    .hint("The copy's own folder is always added after it, as the preview shows.")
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
                Field::cards("copy", "Which copy should it serve?", self.copies())
                    .value(self.recommended_copy())
                    .required(),
            )
            .field(
                Field::checks(
                    "serves",
                    "What can people get here?",
                    audience_choices(is_cache, true),
                )
                .hint("Container images need an address of their own, served by the Hub without a folder.")
                .selected(usual.clone())
                .required(),
            )
            .field(
                Field::checks("official", "Tell clients to use this address for", official)
                    .hint("New setups use this address automatically once it's active. Choose at least one.")
                    .help("Each kind of download has one published address. Choosing it here replaces the current one when you activate the address, not before.")
                    .selected(usual)
                    .required()
                    .when("via", &[PROVIDER, HOSTNAME]),
            )
    }

    fn access_step(&self) -> Step {
        self.access_form()
            .add(Step::new("Who can download"), &self.infrastructure, None)
    }

    /// Asks for the provider's side of a new hostname.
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
            .about("The Hub uses these details to confirm that the new hostname really reaches your provider. You'll find them in the provider's settings.")
            .field(
                Field::select("network", "Who can connect to the hostname?", networks)
                    .value(open)
                    .required()
                    .when("via", ONLY),
            )
            .field(
                Field::text("listener", "Provider's name for the hostname's entry point")
                    .hint("The distribution, zone, or load balancer that answers for the hostname.")
                    .help("Often called a listener, distribution, or custom domain. The Hub checks that exactly this one answers.")
                    .required()
                    .when("via", ONLY),
            )
            .field(
                Field::text("tls_provider", "Who issues the certificate?")
                    .hint("The service that keeps the HTTPS certificate, such as cloudflare or acm.")
                    .required()
                    .when("via", ONLY),
            )
            .field(
                Field::text("certificate", "Certificate name or ID")
                    .hint("As shown by that service. Never paste the certificate or its key.")
                    .required()
                    .when("via", ONLY),
            )
            .field(
                Field::switch("client_certificate", "Clients must show a certificate")
                    .hint("Leave this off for public downloads. Most clients can't do this.")
                    .when("via", ONLY),
            )
            .field(
                Field::cards(
                    "signer",
                    "How does the provider sign its test answer?",
                    vec![
                        Choice::new("external", "The provider signs it")
                            .about("The key stays with the provider or your own signing service."),
                        Choice::new("worker_secret", "A secret in a Cloudflare Worker")
                            .about("For hostnames that a Worker answers."),
                        Choice::new("native_file", "A key file on the Hub's server")
                            .about("For Hubs you run yourself."),
                    ],
                )
                .hint("The Hub sends a test request and checks the signature on the answer, so nobody else can pretend to be your provider.")
                .value("external")
                .required()
                .when("via", ONLY),
            )
            .field(
                Field::text("signer_secret", "Name of the signing secret")
                    .hint("Only its name in the secret store, never the secret itself.")
                    .required()
                    .when("via", ONLY),
            )
            .field(
                Field::text("signer_key", "Public key for checking the signature")
                    .hint("An Ed25519 public key: 43 letters, numbers, hyphens, and underscores.")
                    .required()
                    .when("via", ONLY),
            )
    }
}

/// Shows the resulting address and request path while the draft changes.
///
/// `hub.js` refreshes elements marked `data-preview` from the server, so the
/// preview and the review are computed by the same code.
fn preview(id: &str, options: &Options, values: &Values) -> Html {
    let draft = options.with_defaults(values);
    let address = options.address(&draft);
    html! {
        div id=(id) data-preview aria-live="polite" {
            div.notice.notice-info {
                strong.notice-title { "People will use" }
                p { @match &address {
                    Some(address) => code { (address) },
                    None => span.dim { "Fill in the fields below to see the address." },
                } }
            }
            (options.path(&draft))
        }
    }
}
