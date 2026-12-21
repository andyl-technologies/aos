//! Provider addresses that are still being set up.
//!
//! The Hub works through a setup by itself where it can and stops where a
//! person has to do something at the provider. Only the person who reviewed a
//! setup can continue it, because it runs with what they approved.

use aos_hub_api as pb;
use aos_hub_ui::{DeliveryWorkflowAction, delivery_setup_access, delivery_workflow_action};
use maud::{Html, html};

use super::super::Page;
use super::super::placements::describe::{plain, planned_or_blocked};
use super::super::placements::surface::{Topology, infrastructure_href, without_access};
use super::describe::{audience_label, copy_stops, host_of, labels};
use crate::service::RpcError;
use crate::web::console::manage::action::{
    Action, Change, Confirmed, Meta, Receipt, Review, Risk, confirm,
};
use crate::web::console::manage::cx::{Cx, PAGE_SIZE, collect, with_query};
use crate::web::console::manage::form::{Field, Form};
use crate::web::console::manage::problem::{ActionError, PageError, sentence};
use crate::web::console::manage::ui::{self, Tone};
use crate::web::console::manage::values::Values;
use crate::web::console::manage::viz::{self, Stop, Task};

use pb::delivery_destination_intent::Endpoint as Destination;

async fn load(cx: &Cx, topology: &Topology) -> Result<Vec<pb::DeliveryWorkflow>, RpcError> {
    let setups = collect(|page_token| {
        let request = pb::ListDeliveryWorkflowsRequest {
            surface: Some(topology.surface.reference()),
            page_size: PAGE_SIZE,
            page_token,
        };
        async move {
            let page = cx.svc.list_delivery_workflows(cx.auth(), request).await?;
            Ok((page.workflows, page.next_page_token))
        }
    })
    .await;
    without_access(setups)
}

async fn get(cx: &Cx, id: &str) -> Result<pb::DeliveryWorkflow, PageError> {
    cx.svc
        .get_delivery_workflow(
            cx.auth(),
            pb::GetDeliveryWorkflowRequest {
                workflow_id: id.to_string(),
            },
        )
        .await?
        .workflow
        .ok_or(PageError::NotFound)
}

fn href(cx: &Cx, setup: &pb::DeliveryWorkflow) -> String {
    with_query(&cx.page_href("delivery"), &[("setup", &setup.workflow_id)])
}

/// The service's reason while the provider hasn't connected the storage yet.
const NOT_CONNECTED: &str = "gateway must be reconciled and ready";

/// Returns whether a setup only waits for the provider.
///
/// The service counts this as blocked, but nothing went wrong: it's where
/// every new hostname pauses.
fn waits_for_provider(setup: &pb::DeliveryWorkflow) -> bool {
    setup.state == "awaiting_verification"
        || setup.state == "blocked"
            && setup
                .blockers
                .iter()
                .any(|blocker| blocker.contains(NOT_CONNECTED))
}

/// Says how a setup is going.
fn progress(setup: &pb::DeliveryWorkflow) -> (Tone, &'static str) {
    if waits_for_provider(setup) {
        return (Tone::Busy, "Waiting for your provider");
    }
    match setup.state.as_str() {
        "active" => (Tone::Good, "In use"),
        "ready" => (Tone::Good, "Ready to activate"),
        "blocked" => (Tone::Bad, "Needs attention"),
        _ => (Tone::Busy, "Being prepared"),
    }
}

fn is_moving(setup: &pb::DeliveryWorkflow) -> bool {
    matches!(setup.state.as_str(), "preparing" | "awaiting_verification")
}

/// Lists setups for the overview, or nothing when there are none.
///
/// A failure to list them must not hide the addresses that already work.
pub(super) async fn section(cx: &Cx, topology: &Topology) -> Html {
    let setups = match load(cx, topology).await {
        Ok(setups) => setups,
        Err(_) => {
            return ui::note(
                Tone::Warn,
                "Setups in progress aren't shown",
                html! { p { "They couldn't be loaded. Reload the page to try again." } },
            );
        }
    };
    // Finished setups are addresses like any other and are listed as such.
    let open: Vec<_> = setups
        .iter()
        .filter(|setup| setup.state != "active")
        .collect();
    if open.is_empty() {
        return html! {};
    }
    let rows: Vec<_> = open
        .iter()
        .map(|setup| {
            let (tone, label) = progress(setup);
            let done = setup
                .steps
                .iter()
                .filter(|step| step.state == "complete")
                .count();
            vec![
                html! {
                    a href=(href(cx, setup)) { (setup.canonical_url) }
                    small { "Started " (ui::time(setup.created_at)) }
                },
                ui::badge(tone, label),
                html! { (done) " of " (setup.steps.len()) " steps" },
            ]
        })
        .collect();
    ui::live(
        "delivery-setups",
        open.iter().any(|setup| is_moving(setup)),
        ui::section(
            "Being set up",
            "People can't use these addresses yet.",
            ui::table(
                "Addresses being set up",
                &["Address", "Status", "Progress"],
                &rows,
                html! {},
            ),
        ),
    )
}

/// Renders the progress of one setup.
///
/// # Errors
///
/// Returns not-found for an unknown setup, or the service failure.
pub(super) async fn page(cx: &Cx, id: &str) -> Result<Page, PageError> {
    let topology = Topology::load(cx).await?;
    let setup = get(cx, id).await?;
    let (tone, label) = progress(&setup);
    let next = delivery_workflow_action(&setup.state);
    let intent = setup.intent.clone().unwrap_or_default();

    let body = html! {
        p { a href=(cx.here_with(&[])) { "All addresses" } }
        (ui::live("setup-state", is_moving(&setup), html! {
            (ui::facts(&[
                ("Status", ui::badge(tone, label)),
                ("Address", ui::copyable(&setup.canonical_url)),
                ("Published address for", html! { (labels(&intent.audiences)) }),
                ("Last changed", ui::time(setup.updated_at)),
            ]))
            (setup_path(&topology, &setup, &intent))
            (waiting_for(cx, &setup))
            (ui::section("Steps", "", viz::checklist(&tasks(cx, &setup))))
        }))
        (help(cx, &setup, &intent))
        (technical(&setup))
    };
    let (action, usable) = match next {
        Some(DeliveryWorkflowAction::ReviewActivation) => (
            ui::button(
                "Activate this address",
                &cx.action_href_with("address-activate", &[("setup", id)]),
            ),
            cx.allows("route.manage"),
        ),
        Some(DeliveryWorkflowAction::Resume) => (
            ui::button(
                "Check again",
                &cx.action_href_with("address-continue", &[("setup", id)]),
            ),
            can_continue(cx, &intent),
        ),
        None => (html! {}, false),
    };
    Ok(Page::new(host_of(&setup.canonical_url), body)
        .lead(format!(
            "Setting up a provider address for {}.",
            topology.surface.slug
        ))
        .action_if(usable, action))
}

/// Returns whether the viewer has enough access to continue a setup.
fn can_continue(cx: &Cx, intent: &pb::DeliveryDestinationIntent) -> bool {
    let access = delivery_setup_access(cx.permissions());
    match intent.endpoint {
        Some(Destination::NewEndpoint(_)) => access.can_resume_new,
        _ => access.can_resume_existing,
    }
}

fn setup_path(
    topology: &Topology,
    setup: &pb::DeliveryWorkflow,
    intent: &pb::DeliveryDestinationIntent,
) -> Html {
    let has = |key: &str| {
        setup
            .steps
            .iter()
            .any(|step| step.key == key && step.state == "complete")
    };
    let tone = |done| if done { Tone::Good } else { Tone::Busy };
    let mut stops = vec![
        Stop::new(
            "Request to",
            host_of(&setup.canonical_url),
            tone(has("endpoint")),
        ),
        Stop::new("Served by", "CDN or provider", tone(has("verification"))),
    ];
    stops.extend(copy_stops(topology, &intent.placement_name));
    viz::path("How a download will travel", &stops)
}

/// Explains what the setup waits for, in the order to deal with it.
fn waiting_for(cx: &Cx, setup: &pb::DeliveryWorkflow) -> Html {
    let (tone, title) = match setup.state.as_str() {
        "active" => return html! {},
        "ready" => {
            return ui::note(
                Tone::Good,
                "Everything works",
                html! { p { "The Hub has seen your provider answer correctly. Activate the address to let clients use it." } },
            );
        }
        "blocked" if !waits_for_provider(setup) => (Tone::Bad, "Something has to be fixed"),
        _ => (Tone::Busy, "What happens now"),
    };
    let mut reasons: Vec<_> = setup.blockers.iter().map(|text| explain(text)).collect();
    let mut actions: Vec<_> = setup
        .next_actions
        .iter()
        .map(|text| explain(text))
        .collect();
    reasons.dedup();
    actions.dedup();
    html! {
        (ui::note(tone, title, html! {
            @for reason in &reasons { p { (sentence(reason)) } }
            @if !actions.is_empty() {
                p { strong { "What to do" } }
                ul { @for action in &actions { li { (sentence(action)) } } }
            }
            @if !setup.domain_id.is_empty() {
                p { a href=(infrastructure_href(cx, "domains")) { "Check the hostname under Domains" } }
            }
        }))
    }
}

/// Puts the service's fixed explanations in everyday words.
///
/// Anything unfamiliar passes through, because it may name the actual cause.
fn explain(message: &str) -> String {
    const PLAIN: &[(&str, &str)] = &[
        (
            NOT_CONNECTED,
            "Your provider isn't connected to the storage yet",
        ),
        (
            "must pass verification",
            "The Hub hasn't seen the address work from end to end yet. It checks the provider, the connection to storage, and the published content",
        ),
        (
            "Complete the provider attachment",
            "Connect the hostname and the storage at your provider, then choose Check again",
        ),
        (
            "requires owner verification",
            "The hostname hasn't been confirmed yet. Its owner has to verify it",
        ),
        (
            "Ask the endpoint owner",
            "Ask the hostname's owner to verify its domain. If that isn't possible, their provider integration has to report that the hostname works",
        ),
        (
            "Inspect the changed resources",
            "Something this setup relies on has changed since you reviewed it. Start a new setup to use the current settings",
        ),
        (
            "Review and activate",
            "Activate the address to let clients use it",
        ),
    ];
    PLAIN
        .iter()
        .find(|(part, _)| message.contains(part))
        .map_or_else(|| plain(message), |(_, words)| (*words).to_string())
}

/// Turns the service's steps into a checklist.
fn tasks(cx: &Cx, setup: &pb::DeliveryWorkflow) -> Vec<Task> {
    // The service repeats one problem on every unfinished step.
    let next = setup.steps.iter().position(|step| step.state != "complete");
    setup
        .steps
        .iter()
        .enumerate()
        .map(|(index, step)| {
            let (title, about) = match step.key.as_str() {
                "domain" => ("Register the hostname", "Adds it to your domains."),
                "endpoint" => (
                    "Describe where it's answered",
                    "Records how the provider is reached.",
                ),
                "gateway" => ("Connect the storage", "Links the provider to your storage."),
                "enable_gateway" => ("Turn on the connection", "Lets the Hub start checking it."),
                "route" => (
                    "Create the address",
                    "It stays unused until you activate it.",
                ),
                "verification" => (
                    "Confirm that it works",
                    "The Hub sends a test request through your provider.",
                ),
                "activation" => ("Activate it", "Clients start using the address."),
                _ => (step.label.as_str(), ""),
            };
            let mut about = about.to_string();
            if Some(index) == next && !step.detail.is_empty() {
                about = format!(
                    "{about} {}.",
                    sentence(&explain(&step.detail)).trim_end_matches('.')
                );
            }
            if let Some(operation) = &step.operation
                && matches!(operation.state.as_str(), "running" | "failed")
            {
                about = format!(
                    "{about} Work on this is {}.",
                    ui::humanize(&operation.state).to_lowercase()
                );
            }
            let action = (step.key == "domain" && setup.state != "active").then(|| {
                (
                    "Open domains".to_string(),
                    infrastructure_href(cx, "domains"),
                )
            });
            Task {
                title: title.to_string(),
                about: about.trim().to_string(),
                done: step.state == "complete",
                action,
            }
        })
        .collect()
}

fn help(cx: &Cx, setup: &pb::DeliveryWorkflow, intent: &pb::DeliveryDestinationIntent) -> Html {
    html! {
        @if setup.state != "active" {
            @if can_continue(cx, intent) {
                p.dim { "Only the person who started a setup can continue or activate it. If that wasn't you, ask them, or start a new setup." }
            } @else {
                p.dim { "Continuing needs permission to manage routes and gateways and to view storage bindings. With a new hostname, it also needs permission to manage endpoints and domains." }
            }
        }
    }
}

fn technical(setup: &pb::DeliveryWorkflow) -> Html {
    let id = |value: &str| {
        html! { @if value.is_empty() { span.dim { "Not created yet" } } @else { code { (value) } } }
    };
    html! {
        details.technical id="setup-technical" {
            summary { "Technical details" }
            (ui::facts(&[
                ("Setup ID", id(&setup.workflow_id)),
                ("Domain ID", id(&setup.domain_id)),
                ("Endpoint ID", html! { (id(&setup.endpoint_id)) @if setup.endpoint_generation > 0 { ", version " (setup.endpoint_generation) } }),
                ("Gateway ID", id(&setup.gateway_id)),
                ("Address ID", id(&setup.route_id)),
                ("Version", html! { (setup.resource_version) }),
            ]))
            @if !setup.blockers.is_empty() {
                p { "The Hub's own wording:" }
                ul { @for line in &setup.blockers { li { (line) } } }
            }
        }
    }
}

/// Checks a setup again and carries on with unfinished steps.
pub(super) struct Continue;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for Continue {
    fn meta(&self) -> Meta {
        Meta {
            key: "address-continue",
            permission: "route.manage",
            risk: Risk::Review,
        }
    }

    async fn form(&self, cx: &Cx, values: &Values) -> Result<Form, PageError> {
        let setup = get(cx, values.get("setup")).await?;
        Ok(Form::new("Continue this setup", href(cx, &setup))
            .field(Field::hidden("setup", &setup.workflow_id)))
    }

    async fn plan(&self, cx: &Cx, values: &Values, _key: &str) -> Result<Review, ActionError> {
        let setup = get(cx, values.get("setup")).await?;
        Ok(Review::direct(format!(
            "check {} again and finish the remaining steps.",
            setup.canonical_url
        ))
        .consequence("The Hub creates anything that's still missing, exactly as you reviewed it when you started.")
        .consequence("Clients don't notice. They only use the address once you activate it.")
        .confirm("Continue"))
    }

    async fn apply(
        &self,
        cx: &Cx,
        values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        // Continuing is safe to repeat, so it uses the newest version instead
        // of failing because a background check moved it on meanwhile.
        let id = values.get("setup");
        let current = cx
            .svc
            .get_delivery_workflow(
                cx.auth(),
                pb::GetDeliveryWorkflowRequest {
                    workflow_id: id.to_string(),
                },
            )
            .await?
            .workflow
            .unwrap_or_default();
        let setup = cx
            .svc
            .resume_delivery_destination(
                cx.auth(),
                pb::ResumeDeliveryDestinationRequest {
                    workflow_id: id.to_string(),
                    expected_resource_version: current.resource_version,
                    idempotency_key: confirmed.idempotency_key.clone(),
                },
            )
            .await?
            .workflow
            .unwrap_or_default();
        let message = match setup.state.as_str() {
            "ready" => "Everything works. You can activate the address now.",
            "blocked" if !waits_for_provider(&setup) => {
                "Something still has to be fixed. See below."
            }
            "blocked" => "Your provider isn't connected yet. Nothing else has changed.",
            _ => "The Hub is checking. This page updates by itself.",
        };
        Ok(Receipt::done(
            message,
            with_query(&cx.page_href("delivery"), &[("setup", id)]),
        ))
    }
}

/// Lets clients use an address that has been confirmed to work.
pub(super) struct Activate;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for Activate {
    fn meta(&self) -> Meta {
        Meta {
            key: "address-activate",
            permission: "route.manage",
            risk: Risk::Review,
        }
    }

    async fn form(&self, cx: &Cx, values: &Values) -> Result<Form, PageError> {
        let setup = get(cx, values.get("setup")).await?;
        Ok(Form::new("Activate this address", href(cx, &setup))
            .field(Field::hidden("setup", &setup.workflow_id)))
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let topology = Topology::load(cx).await?;
        let setup = get(cx, values.get("setup")).await?;
        let intent = setup.intent.clone().unwrap_or_default();
        let response = cx
            .svc
            .plan_activate_delivery_destination(
                cx.auth(),
                pb::PlanActivateDeliveryDestinationRequest {
                    workflow_id: setup.workflow_id.clone(),
                    expected_resource_version: setup.resource_version.clone(),
                    idempotency_key: key.to_string(),
                },
            )
            .await;
        let changes = intent.audiences.iter().map(|audience| {
            Change::update(
                format!("Address for {}", audience_label(audience).to_lowercase()),
                super::published_address(&topology, audience).unwrap_or("Not published"),
                &setup.canonical_url,
            )
        });
        Ok(
            planned_or_blocked(response, format!("let clients use {}.", setup.canonical_url))?
                .changes(changes)
                .illustration(setup_path(&topology, &setup, &intent))
                .consequence(format!(
                    "New setups of {} use this address from now on.",
                    topology.surface.slug
                ))
                .consequence("People who are already set up can keep using their current address for as long as it's turned on.")
                .confirm("Activate"),
        )
    }

    async fn apply(
        &self,
        cx: &Cx,
        _values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        cx.svc
            .activate_delivery_destination(
                cx.auth(),
                confirm!(confirmed, ApplyDeliveryDestinationRequest),
            )
            .await?;
        Ok(Receipt::done(
            "The address is active. Clients use it from now on.",
            cx.page_href("delivery"),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unfamiliar_reasons_are_kept() {
        assert_eq!(
            explain("quota exceeded at edge"),
            plain("quota exceeded at edge")
        );
        assert!(
            !explain("Endpoint 'e' generation 3 requires owner verification.")
                .contains("generation")
        );
    }

    #[test]
    fn waiting_for_the_provider_is_not_a_failure() {
        let blocked = |reason: &str| pb::DeliveryWorkflow {
            state: "blocked".into(),
            blockers: vec![reason.into()],
            ..Default::default()
        };
        let waiting = blocked("Verify: gateway must be reconciled and ready before enable");
        assert_eq!(progress(&waiting).0, Tone::Busy);
        assert_eq!(progress(&blocked("certificate expired")).0, Tone::Bad);
    }

    #[test]
    fn only_unattended_states_refresh_by_themselves() {
        let setup = |state: &str| pb::DeliveryWorkflow {
            state: state.into(),
            ..Default::default()
        };
        assert!(is_moving(&setup("preparing")));
        assert!(!is_moving(&setup("ready")));
        assert!(!is_moving(&setup("blocked")));
    }
}
