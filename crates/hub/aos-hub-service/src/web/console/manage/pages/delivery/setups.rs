//! Pending provider route setups and activation.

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
use crate::web::console::manage::form::{Field, Form, Step};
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

const NOT_CONNECTED: &str = "gateway must be reconciled and ready";

fn waits_for_provider(setup: &pb::DeliveryWorkflow) -> bool {
    setup.state == "awaiting_verification"
        || setup.state == "blocked"
            && setup
                .blockers
                .iter()
                .any(|blocker| blocker.contains(NOT_CONNECTED))
}

fn progress(setup: &pb::DeliveryWorkflow) -> (Tone, &'static str) {
    if waits_for_provider(setup) {
        return (Tone::Busy, "Awaiting provider");
    }
    match setup.state.as_str() {
        "active" => (Tone::Good, "Active"),
        "ready" => (Tone::Good, "Ready"),
        "blocked" => (Tone::Bad, "Blocked"),
        _ => (Tone::Busy, "Preparing"),
    }
}

fn is_moving(setup: &pb::DeliveryWorkflow) -> bool {
    matches!(setup.state.as_str(), "preparing" | "awaiting_verification")
}

/// Renders pending route setups on the delivery overview.
pub(super) async fn section(cx: &Cx, topology: &Topology) -> Html {
    let setups = match load(cx, topology).await {
        Ok(setups) => setups,
        Err(_) => {
            return ui::note(
                Tone::Warn,
                "Pending setups unavailable",
                html! { p { "Reload to retry." } },
            );
        }
    };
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
                    small { (ui::time(setup.created_at)) }
                },
                ui::badge(tone, label),
                html! { (done) "/" (setup.steps.len()) },
            ]
        })
        .collect();
    ui::live(
        "delivery-setups",
        open.iter().any(|setup| is_moving(setup)),
        ui::section(
            "Pending setups",
            ui::table(
                "Pending route setups",
                &["Route", "Status", "Steps"],
                &rows,
                html! {},
            ),
        ),
    )
}

/// Renders one route setup workflow.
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
        p { a href=(cx.here_with(&[])) { "Routes" } }
        (ui::live("setup-state", is_moving(&setup), html! {
            (ui::facts(&[
                ("Status", ui::badge(tone, label)),
                ("Route", ui::copyable(&setup.canonical_url)),
                ("Publish for", html! { (labels(&intent.audiences)) }),
                ("Updated", ui::time(setup.updated_at)),
            ]))
            (setup_path(&topology, &setup, &intent))
            (waiting_for(cx, &setup))
            (ui::section("Steps", viz::checklist(&tasks(cx, &setup))))
        }))
        (help(cx, &setup, &intent))
        (technical(&setup))
    };
    let (action, usable) = match next {
        Some(DeliveryWorkflowAction::ReviewActivation) => (
            ui::button(
                "Activate route",
                &cx.action_href_with("address-activate", &[("setup", id)]),
            ),
            cx.allows("route.manage"),
        ),
        Some(DeliveryWorkflowAction::Resume) => (
            ui::button(
                "Resume setup",
                &cx.action_href_with("address-continue", &[("setup", id)]),
            ),
            can_continue(cx, &intent),
        ),
        None => (html! {}, false),
    };
    Ok(Page::new(host_of(&setup.canonical_url), body)
        .lead(topology.surface.slug.clone())
        .action_if(usable, action))
}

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
            "Endpoint",
            host_of(&setup.canonical_url),
            tone(has("endpoint")),
        ),
        Stop::new("Gateway", "CDN / provider", tone(has("verification"))),
    ];
    stops.extend(copy_stops(topology, &intent.placement_name));
    viz::path("Route path", &stops)
}

fn waiting_for(cx: &Cx, setup: &pb::DeliveryWorkflow) -> Html {
    let (tone, title) = match setup.state.as_str() {
        "active" => return html! {},
        "ready" => {
            return ui::note(
                Tone::Good,
                "Ready to activate",
                html! { p { "Provider verified. Activate route to advertise it." } },
            );
        }
        "blocked" if !waits_for_provider(setup) => (Tone::Bad, "Blocked"),
        _ => (Tone::Busy, "Pending"),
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
                ul { @for action in &actions { li { (sentence(action)) } } }
            }
            @if !setup.domain_id.is_empty() {
                p { a href=(infrastructure_href(cx, "domains")) { "Open domains" } }
            }
        }))
    }
}

fn explain(message: &str) -> String {
    const PLAIN: &[(&str, &str)] = &[
        (NOT_CONNECTED, "Gateway not yet ready at provider"),
        (
            "must pass verification",
            "End-to-end verification pending across provider, gateway, and replica",
        ),
        (
            "Complete the provider attachment",
            "Attach hostname and storage at your provider, then run Resume setup",
        ),
        (
            "requires owner verification",
            "Domain verification required by endpoint owner",
        ),
        (
            "Ask the endpoint owner",
            "Endpoint owner must verify domain or report healthy provider probe",
        ),
        (
            "Inspect the changed resources",
            "Referenced resources changed after review; start a new route setup",
        ),
        ("Review and activate", "Activate route to advertise it"),
    ];
    PLAIN
        .iter()
        .find(|(part, _)| message.contains(part))
        .map_or_else(|| plain(message), |(_, words)| (*words).to_string())
}

fn tasks(cx: &Cx, setup: &pb::DeliveryWorkflow) -> Vec<Task> {
    let next = setup.steps.iter().position(|step| step.state != "complete");
    setup
        .steps
        .iter()
        .enumerate()
        .map(|(index, step)| {
            let title = match step.key.as_str() {
                "domain" => "Register domain",
                "endpoint" => "Create endpoint",
                "gateway" => "Create gateway",
                "enable_gateway" => "Enable gateway",
                "route" => "Create route",
                "verification" => "Verify route",
                "activation" => "Activate route",
                _ => step.label.as_str(),
            };
            let mut about = String::new();
            if Some(index) == next && !step.detail.is_empty() {
                about = format!(
                    "{}.",
                    sentence(&explain(&step.detail)).trim_end_matches('.')
                );
            }
            if let Some(operation) = &step.operation
                && matches!(operation.state.as_str(), "running" | "failed")
            {
                let op_note = format!("Operation: {}.", ui::humanize(&operation.state));
                if about.is_empty() {
                    about = op_note;
                } else {
                    about = format!("{about} {op_note}");
                }
            }
            let action = (step.key == "domain" && setup.state != "active").then(|| {
                (
                    "Open domains".to_string(),
                    infrastructure_href(cx, "domains"),
                )
            });
            Task {
                title: title.to_string(),
                about,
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
                p.dim { "Only the initiator can resume or activate this setup." }
            } @else {
                p.dim { "Requires route.manage, gateway.manage, and binding.read (plus endpoint.manage and domain.manage for new hostnames)." }
            }
        }
    }
}

fn technical(setup: &pb::DeliveryWorkflow) -> Html {
    let id = |value: &str| {
        html! { @if value.is_empty() { span.dim { "Unset" } } @else { code { (value) } } }
    };
    html! {
        details.technical id="setup-technical" {
            summary { "Technical details" }
            (ui::facts(&[
                ("Setup ID", id(&setup.workflow_id)),
                ("Domain ID", id(&setup.domain_id)),
                ("Endpoint ID", html! { (id(&setup.endpoint_id)) @if setup.endpoint_generation > 0 { " (v" (setup.endpoint_generation) ")" } }),
                ("Gateway ID", id(&setup.gateway_id)),
                ("Route ID", id(&setup.route_id)),
                ("Version", html! { (setup.resource_version) }),
            ]))
            @if !setup.blockers.is_empty() {
                ul { @for line in &setup.blockers { li { (line) } } }
            }
        }
    }
}

/// Resumes a pending route setup.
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
        Ok(Form::new("Resume setup", href(cx, &setup)).step(
            Step::default()
                .aside(ui::facts(&[(
                    "Route",
                    html! { code { (setup.canonical_url) } },
                )]))
                .field(Field::hidden("setup", &setup.workflow_id)),
        ))
    }

    async fn plan(&self, cx: &Cx, values: &Values, _key: &str) -> Result<Review, ActionError> {
        let setup = get(cx, values.get("setup")).await?;
        Ok(
            Review::direct(format!("resume route setup for {}.", setup.canonical_url))
                .consequence("Retries remaining steps using the approved intent.")
                .consequence("Traffic stays unaffected until activation.")
                .confirm("Resume setup"),
        )
    }

    async fn apply(
        &self,
        cx: &Cx,
        values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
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
            "ready" => "Verified. Ready to activate.",
            "blocked" if !waits_for_provider(&setup) => "Setup blocked. Resolve errors below.",
            "blocked" => "Still awaiting provider gateway readiness.",
            _ => "Verification running.",
        };
        Ok(Receipt::done(
            message,
            with_query(&cx.page_href("delivery"), &[("setup", id)]),
        ))
    }
}

/// Activates a verified provider route.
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
        Ok(Form::new("Activate route", href(cx, &setup)).step(
            Step::default()
                .aside(ui::facts(&[(
                    "Route",
                    html! { code { (setup.canonical_url) } },
                )]))
                .field(Field::hidden("setup", &setup.workflow_id)),
        ))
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
                format!("{} route", audience_label(audience)),
                super::published_address(&topology, audience).unwrap_or("Unpublished"),
                &setup.canonical_url,
            )
        });
        Ok(
            planned_or_blocked(response, format!("activate route {}.", setup.canonical_url))?
                .changes(changes)
                .illustration(setup_path(&topology, &setup, &intent))
                .consequence(format!(
                    "New {} setups advertise {}.",
                    topology.surface.slug, setup.canonical_url
                ))
                .consequence("Previous routes keep working while enabled.")
                .confirm("Activate route"),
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
        Ok(Receipt::done("Route activated.", cx.page_href("delivery")))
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
