//! Assessment scans: requesting, following, cancelling, and retrying them.

use aos_hub_api as pb;
use maud::{Html, html};

use super::super::Page;
use super::assessments::{self, check_choices, check_names};
use super::count;
use crate::service::RpcError;
use crate::web::console::manage::action::{
    Action, Change, Confirmed, Meta, Receipt, Review, Risk, confirm,
};
use crate::web::console::manage::actors::Actors;
use crate::web::console::manage::cx::{Cx, PAGE_SIZE, with_query};
use crate::web::console::manage::form::{Field, Form};
use crate::web::console::manage::problem::{ActionError, PageError, sentence};
use crate::web::console::manage::ui::{self, Tone};
use crate::web::console::manage::values::Values;

/// Lists scans, newest first.
pub(super) async fn list(cx: &Cx) -> Result<Html, PageError> {
    let response = cx
        .svc
        .list_scans(
            cx.auth(),
            pb::ListScansRequest {
                registry_slug: cx.registry_slug()?.to_string(),
                page_size: PAGE_SIZE,
                page_token: cx.query.get("page").to_string(),
            },
        )
        .await?;
    let newest = !cx.query.contains("page");
    let actors = Actors::load(
        cx,
        response
            .scans
            .iter()
            .map(|scan| scan.requested_by.as_str())
            .collect(),
    )
    .await?;
    let rows: Vec<_> = response
        .scans
        .iter()
        .map(|scan| {
            vec![
                html! { a href=(cx.here_with(&[("scan", &scan.scan_id)])) { "Scan from " (ui::time(scan.created_at)) } },
                html! { (check_names(&scan.profiles)) },
                html! { (ui::status(&scan.state)) },
                html! { (outcome(scan)) },
                html! { (requester(&actors, &scan.requested_by)) },
                controls(cx, scan),
            ]
        })
        .collect();
    let next = (!response.next_page_token.is_empty())
        .then(|| cx.here_with(&[("view", "scans"), ("page", &response.next_page_token)]));
    let first = (!newest).then(|| cx.here_with(&[("view", "scans")]));
    let table = ui::table(
        "Scans",
        &["Scan", "Checks", "Status", "Found", "Started by", "Actions"],
        &rows,
        ui::empty(
            "No scans yet",
            "Run one now, or set up a schedule so results stay current without anyone thinking about it.",
            cx.allows("assessment.schedule.manage").then(|| {
                ui::button_secondary("Set up a schedule", &cx.action_href("schedule-save"))
            }),
        ),
    );
    Ok(html! {
        (ui::live("scans", newest && response.scans.iter().any(is_active), table))
        (ui::pager(first.as_deref(), next.as_deref()))
    })
}

/// Shows one scan and, once finished, what it found.
pub(super) async fn detail(cx: &Cx, id: &str) -> Result<Page, PageError> {
    let scan = load(cx, id).await?;
    let actors = Actors::load(cx, vec![scan.requested_by.as_str()]).await?;
    let status = html! {
        (ui::facts(&[
            ("Status", ui::status(&scan.state)),
            ("Checks", html! { (check_names(&scan.profiles)) }),
            ("Started by", html! { (requester(&actors, &scan.requested_by)) }),
            ("Requested", ui::time(scan.created_at)),
            ("Started", ui::time(scan.started_at)),
            ("Finished", ui::time(scan.completed_at)),
        ]))
        @if !scan.error_summary.is_empty() {
            (ui::note(Tone::Bad, "The scan failed", html! {
                p { (sentence(&scan.error_summary)) }
                p { "Earlier results are still shown. Try again in a few minutes." }
            }))
        }
    };
    let findings = if scan.state == "completed" {
        assessments::findings(cx, id, cx.query.get("package")).await?
    } else {
        html! {}
    };
    Ok(Page::new(
        "Scan results",
        html! {
            p { a href=(assessments::view_href(cx, "scans")) { "All scans" } }
            (ui::section("Scan", "", ui::live("scan-status", is_active(&scan), status)))
            (findings)
        },
    )
    .action(controls(cx, &scan)))
}

fn outcome(scan: &pb::AssessmentScan) -> Html {
    if scan.state != "completed" {
        return html! { @if scan.error_summary.is_empty() { span.dim { "–" } } @else { (sentence(&scan.error_summary)) } };
    }
    html! {
        (count(scan.summary_vulnerabilities.into(), "vulnerability", "vulnerabilities")) ", "
        (count(scan.summary_updates.into(), "update", "updates"))
        @if scan.summary_coverage_gaps > 0 {
            small { (count(scan.summary_coverage_gaps.into(), "package", "packages")) " not fully checked" }
        }
    }
}

fn controls(cx: &Cx, scan: &pb::AssessmentScan) -> Html {
    let target = [("scan", scan.scan_id.as_str())];
    html! {
        @if cx.allows("assessment.scan") {
            @if is_active(scan) { a href=(cx.action_href_with("scan-cancel", &target)) { "Cancel" } }
            @else if is_retryable(scan) { a href=(cx.action_href_with("scan-retry", &target)) { "Try again" } }
        }
    }
}

fn requester<'a>(actors: &'a Actors, requested_by: &'a str) -> &'a str {
    if requested_by.is_empty() {
        "The schedule"
    } else {
        actors.name(requested_by)
    }
}

fn is_active(scan: &pb::AssessmentScan) -> bool {
    matches!(scan.state.as_str(), "queued" | "running")
}

fn is_retryable(scan: &pb::AssessmentScan) -> bool {
    matches!(scan.state.as_str(), "failed" | "cancelled")
}

async fn load(cx: &Cx, id: &str) -> Result<pb::AssessmentScan, PageError> {
    if id.is_empty() {
        return Err(PageError::NotFound);
    }
    cx.svc
        .get_scan(
            cx.auth(),
            pb::GetScanRequest {
                registry_slug: cx.registry_slug()?.to_string(),
                scan_id: id.to_string(),
            },
        )
        .await?
        .scan
        .ok_or(PageError::NotFound)
}

fn scan_href(cx: &Cx, id: &str) -> String {
    with_query(&cx.page_href("assessments"), &[("scan", id)])
}

fn registry_slug(cx: &Cx) -> Result<String, RpcError> {
    cx.registry_slug()
        .map(ToString::to_string)
        .map_err(|_| RpcError::not_found("registry"))
}

/// Starts a scan of the current packages.
pub(super) struct RequestScan;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for RequestScan {
    fn meta(&self) -> Meta {
        Meta {
            key: "scan-start",
            permission: "assessment.scan",
            risk: Risk::Quick,
        }
    }

    async fn form(&self, cx: &Cx, _values: &Values) -> Result<Form, PageError> {
        let all = assessments::CHECKS
            .iter()
            .map(|(value, _, _)| (*value).to_string())
            .collect();
        Ok(Form::new("Scan packages", cx.page_href("assessments"))
            .intro("A scan usually takes a few minutes. It only reads, so nothing in the registry changes.")
            .submit("Start scan")
            .field(
                Field::checks("checks", "What should it check?", check_choices())
                    .selected(all)
                    .required(),
            ))
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let checks = values.list("checks");
        let response = cx
            .svc
            .plan_request_scan(
                cx.auth(),
                pb::PlanRequestScanRequest {
                    registry_slug: cx.registry_slug()?.to_string(),
                    profiles: checks.clone(),
                    expected_resource_version: String::new(),
                    idempotency_key: key.to_string(),
                },
            )
            .await
            .map_err(|error| match error {
                RpcError::FailedPrecondition(message) if message.contains("inventory") => {
                    ActionError::field(
                        "checks",
                        "There's nothing to scan yet. Publish a release first.",
                    )
                }
                other => other.into(),
            })?;
        Ok(
            Review::planned(response, "scan every package in this registry.")?
                .change(Change::add("Checks", check_names(&checks)))
                .confirm("Start scan"),
        )
    }

    async fn apply(
        &self,
        cx: &Cx,
        _values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        let scan = cx
            .svc
            .request_scan(cx.auth(), confirm!(confirmed, ApplyTopologyPlanRequest))
            .await?
            .scan
            .unwrap_or_default();
        Ok(Receipt::done("Scan started", scan_href(cx, &scan.scan_id)))
    }
}

/// Stops a scan that hasn't finished.
pub(super) struct CancelScan;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for CancelScan {
    fn meta(&self) -> Meta {
        Meta {
            key: "scan-cancel",
            permission: "assessment.scan",
            risk: Risk::Quick,
        }
    }

    async fn form(&self, cx: &Cx, values: &Values) -> Result<Form, PageError> {
        let scan = load(cx, values.get("scan")).await?;
        Ok(Form::new("Cancel this scan?", scan_href(cx, &scan.scan_id))
            .intro("Results from earlier scans are kept. You can start another scan at any time.")
            .field(Field::hidden("scan", scan.scan_id))
            .submit("Cancel scan"))
    }

    async fn plan(&self, cx: &Cx, values: &Values, _key: &str) -> Result<Review, ActionError> {
        let scan = load(cx, values.get("scan")).await?;
        let review = Review::direct("cancel this scan.").confirm("Cancel scan");
        Ok(if is_active(&scan) {
            review
        } else {
            review.blocker("This scan has already finished.")
        })
    }

    async fn apply(
        &self,
        cx: &Cx,
        values: &Values,
        _confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        cx.svc
            .cancel_scan(
                cx.auth(),
                pb::CancelScanRequest {
                    registry_slug: registry_slug(cx)?,
                    scan_id: values.get("scan").to_string(),
                },
            )
            .await?;
        Ok(Receipt::done(
            "Scan cancelled",
            assessments::view_href(cx, "scans"),
        ))
    }
}

/// Repeats a scan that failed or was cancelled.
pub(super) struct RetryScan;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for RetryScan {
    fn meta(&self) -> Meta {
        Meta {
            key: "scan-retry",
            permission: "assessment.scan",
            risk: Risk::Quick,
        }
    }

    async fn form(&self, cx: &Cx, values: &Values) -> Result<Form, PageError> {
        let scan = load(cx, values.get("scan")).await?;
        Ok(
            Form::new("Try this scan again?", scan_href(cx, &scan.scan_id))
                .intro("A new scan runs the same checks on the packages that are published now.")
                .field(Field::hidden("scan", scan.scan_id))
                .submit("Try again"),
        )
    }

    async fn plan(&self, cx: &Cx, values: &Values, _key: &str) -> Result<Review, ActionError> {
        let scan = load(cx, values.get("scan")).await?;
        let review = Review::direct("run this scan again.").confirm("Try again");
        Ok(if is_retryable(&scan) {
            review
        } else {
            review.blocker(
                "Only scans that failed or were cancelled can be repeated. Start a new scan instead.",
            )
        })
    }

    async fn apply(
        &self,
        cx: &Cx,
        values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        let scan = cx
            .svc
            .retry_scan(
                cx.auth(),
                pb::RetryScanRequest {
                    registry_slug: registry_slug(cx)?,
                    scan_id: values.get("scan").to_string(),
                    idempotency_key: confirmed.idempotency_key.clone(),
                },
            )
            .await?
            .scan
            .unwrap_or_default();
        Ok(Receipt::done("Scan started", scan_href(cx, &scan.scan_id)))
    }
}
