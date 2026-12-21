//! Alerts raised when a scan finds something new.

use aos_hub_api as pb;
use maud::{Html, html};

use super::assessments::{self, severity};
use crate::service::RpcError;
use crate::web::console::manage::action::{
    Action, Change, Confirmed, Meta, Receipt, Review, Risk, confirm,
};
use crate::web::console::manage::actors::Actors;
use crate::web::console::manage::cx::{Cx, PAGE_SIZE};
use crate::web::console::manage::form::{Field, Form, Rule};
use crate::web::console::manage::problem::{ActionError, PageError};
use crate::web::console::manage::ui::{self, Tone};
use crate::web::console::manage::values::Values;

/// Filter values and their labels. Open alerts come first: they need someone.
const STATES: &[(&str, &str)] = &[
    ("open", "Open"),
    ("acknowledged", "Being handled"),
    ("resolved", "Resolved"),
    ("all", "All"),
];

/// Lists alerts, open ones by default.
pub(super) async fn list(cx: &Cx) -> Result<Html, PageError> {
    let state = STATES
        .iter()
        .map(|(value, _)| *value)
        .find(|value| *value == cx.query.get("state"))
        .unwrap_or("open");
    let response = cx
        .svc
        .list_assessment_alerts(
            cx.auth(),
            pb::ListAssessmentAlertsRequest {
                registry_slug: cx.registry_slug()?.to_string(),
                state: if state == "all" { "" } else { state }.to_string(),
                page_size: PAGE_SIZE,
                page_token: cx.query.get("page").to_string(),
            },
        )
        .await?;
    let filter = [("view", "alerts"), ("state", state)];
    let next = (!response.next_page_token.is_empty())
        .then(|| cx.here_with(&[filter[0], filter[1], ("page", &response.next_page_token)]));
    let first = cx.query.contains("page").then(|| cx.here_with(&filter));
    let actors = Actors::load(
        cx,
        response
            .alerts
            .iter()
            .map(|alert| alert.acknowledged_by.as_str())
            .collect(),
    )
    .await?;
    let rows: Vec<_> = response
        .alerts
        .iter()
        .map(|alert| {
            vec![
                html! {
                    @if alert.last_scan_id.is_empty() { (alert.title) }
                    @else { a href=(cx.here_with(&[("scan", &alert.last_scan_id)])) { (alert.title) } }
                },
                html! { (severity(&alert.severity)) },
                state_cell(&actors, alert),
                html! { (ui::time(alert.first_seen_at)) },
                html! { (ui::time(alert.last_seen_at)) },
                html! {
                    @if alert.state == "open" && cx.allows("assessment.alert.acknowledge") {
                        a href=(cx.action_href_with("alert-acknowledge", &[
                            ("alert", &alert.alert_id), ("version", &alert.revision.to_string()), ("title", &alert.title),
                        ])) { "Acknowledge" span.sr-only { " " (alert.title) } }
                    }
                },
            ]
        })
        .collect();
    let empty = if state == "open" {
        ui::empty(
            "No open alerts",
            "You'll see one here when a scan finds a new vulnerability or update.",
            None,
        )
    } else {
        ui::empty("No matching alerts", "Try a different filter.", None)
    };
    Ok(html! {
        nav.local-nav aria-label="Filter by status" {
            @for (value, label) in STATES {
                a href=(cx.here_with(&[("view", "alerts"), ("state", value)])) aria-current=[(*value == state).then_some("page")] { (label) }
            }
        }
        (ui::table("Alerts", &["Alert", "Severity", "Status", "First seen", "Last seen", "Actions"], &rows, empty))
        (ui::pager(first.as_deref(), next.as_deref()))
    })
}

fn state_cell(actors: &Actors, alert: &pb::AssessmentAlert) -> Html {
    match alert.state.as_str() {
        "open" => ui::badge(Tone::Warn, "Open"),
        "acknowledged" => html! {
            (ui::badge(Tone::Busy, "Being handled"))
            small { "By " (actors.name(&alert.acknowledged_by)) ", " (ui::time(alert.acknowledged_at)) }
            @if !alert.acknowledgement_note.is_empty() { small { (alert.acknowledgement_note) } }
        },
        "resolved" => {
            html! { (ui::badge(Tone::Good, "Resolved")) small { (ui::time(alert.resolved_at)) } }
        }
        other => ui::status(other),
    }
}

/// Records that someone is looking into an alert.
pub(super) struct AcknowledgeAlert;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for AcknowledgeAlert {
    fn meta(&self) -> Meta {
        Meta {
            key: "alert-acknowledge",
            permission: "assessment.alert.acknowledge",
            risk: Risk::Quick,
        }
    }

    async fn form(&self, cx: &Cx, values: &Values) -> Result<Form, PageError> {
        if values.get("alert").is_empty() {
            return Err(PageError::NotFound);
        }
        Ok(Form::new("Acknowledge an alert", assessments::view_href(cx, "alerts"))
            .intro(format!("Let others know you're handling “{}”. The alert resolves by itself once a scan no longer finds the problem.", values.get("title")))
            .submit("Acknowledge")
            .field(Field::hidden("alert", values.get("alert")))
            .field(Field::hidden("version", values.get("version")))
            .field(Field::hidden("title", values.get("title")))
            .field(
                Field::area("note", "Note", 3)
                    .hint("What you're doing about it, for whoever looks next.")
                    .rule(Rule::MaxLength(1_000)),
            ))
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let response = cx
            .svc
            .plan_acknowledge_assessment_alert(
                cx.auth(),
                pb::PlanAcknowledgeAssessmentAlertRequest {
                    registry_slug: cx.registry_slug()?.to_string(),
                    alert_id: values.get("alert").to_string(),
                    note: values.get("note").to_string(),
                    expected_resource_version: values.get("version").to_string(),
                    idempotency_key: key.to_string(),
                },
            )
            .await?;
        Ok(
            Review::planned(response, format!("take on “{}”.", values.get("title")))?
                .changes([Change::update("Status", "Open", "Being handled")])
                .confirm("Acknowledge"),
        )
    }

    async fn apply(
        &self,
        cx: &Cx,
        _values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        cx.svc
            .acknowledge_assessment_alert(cx.auth(), confirm!(confirmed, ApplyTopologyPlanRequest))
            .await?;
        Ok(Receipt::done(
            "Alert acknowledged",
            assessments::view_href(cx, "alerts"),
        ))
    }
}
