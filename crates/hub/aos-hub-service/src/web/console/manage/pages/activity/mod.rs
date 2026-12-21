//! Background operations and the audit log.

mod audit;

use aos_hub_api as pb;
use maud::{Html, html};

use super::Page;
use crate::service::RpcError;
use crate::web::console::manage::action::{Action, Change, Confirmed, Meta, Receipt, Review, Risk};
use crate::web::console::manage::cx::{Cx, PAGE_SIZE};
use crate::web::console::manage::form::{Field, Form};
use crate::web::console::manage::problem::{ActionError, PageError, sentence};
use crate::web::console::manage::ui;
use crate::web::console::manage::values::Values;

/// Guided changes in this group.
pub(crate) static ACTIONS: &[&dyn Action] = &[&CANCEL, &RETRY];

const CANCEL: MutateOperation = MutateOperation { retry: false };
const RETRY: MutateOperation = MutateOperation { retry: true };

/// Filter values and their labels, in the order shown.
const STATES: &[(&str, &str)] = &[
    ("", "All"),
    ("running", "Running"),
    ("pending", "Waiting"),
    ("failed", "Failed"),
    ("succeeded", "Finished"),
    ("cancelled", "Cancelled"),
];

/// Renders the selected page.
///
/// # Errors
///
/// Returns not-found, permission, or service failures.
pub(crate) async fn page(cx: &Cx) -> Result<Page, PageError> {
    match cx.route.page.key {
        "operations" => operations(cx).await,
        "audit" => audit::page(cx).await,
        _ => Err(PageError::NotFound),
    }
}

async fn operations(cx: &Cx) -> Result<Page, PageError> {
    let state = cx.query.get("state").to_string();
    let response = cx
        .svc
        .list_operations(
            cx.auth(),
            pb::ListOperationsRequest {
                target: None,
                state: state.clone(),
                page_size: PAGE_SIZE,
                page_token: cx.query.get("page").to_string(),
                authorization_scope_key: cx.scope_key().await?,
            },
        )
        .await?;

    // Refresh only the newest page: replacing an older one under the reader
    // would shift its contents as new work arrives.
    let newest = !cx.query.contains("page");
    let active = newest && response.operations.iter().any(is_active);
    let next = (!response.next_page_token.is_empty())
        .then(|| cx.here_with(&[("state", &state), ("page", &response.next_page_token)]));
    let first = (!newest).then(|| cx.here_with(&[("state", &state)]));

    Ok(Page::new("Operations", html! {
        nav.local-nav aria-label="Filter by state" {
            @for (value, label) in STATES {
                a href=(if value.is_empty() { cx.here_with(&[]) } else { cx.here_with(&[("state", value)]) })
                    aria-current=[(*value == state).then_some("page")] { (label) }
            }
        }
        (ui::live("operations", active, operation_table(cx, &response.operations, &state)))
        (ui::pager(first.as_deref(), next.as_deref()))
    })
    .lead("Work the Hub does in the background, such as copying content, verifying domains, and cleaning up caches."))
}

fn operation_table(cx: &Cx, operations: &[pb::OperationDetail], state: &str) -> Html {
    let rows: Vec<_> = operations
        .iter()
        .filter_map(|detail| {
            detail
                .operation
                .as_ref()
                .map(|operation| (detail, operation))
        })
        .map(|(detail, operation)| {
            let id = operation.operation_id.as_str();
            let change = |key: &str| cx.action_href_with(key, &[("id", id)]);
            vec![
                html! { (ui::humanize(&operation.kind)) small { code { (id) } } },
                html! {
                    (ui::status(&operation.state))
                    @if !detail.error.is_empty() { small { (sentence(&detail.error)) } }
                },
                html! { (progress(detail)) },
                html! { (ui::time(operation.created_at)) },
                html! { (ui::time(detail.updated_at)) },
                html! {
                    @if cx.allows("iam.admin") {
                        @if is_active(detail) { a href=(change("operation-cancel")) { "Cancel" } }
                        @else if matches!(operation.state.as_str(), "failed" | "cancelled") {
                            a href=(change("operation-retry")) { "Retry" }
                        }
                    }
                },
            ]
        })
        .collect();
    let empty = if state.is_empty() {
        ui::empty(
            "Nothing has run yet",
            "Background work appears here as soon as a change needs it.",
            None,
        )
    } else {
        ui::empty(
            "No matching operations",
            "Try a different filter.",
            Some(ui::button_secondary("Show all", &cx.here_with(&[]))),
        )
    };
    ui::table(
        "Operations",
        &[
            "Operation",
            "Status",
            "Progress",
            "Started",
            "Updated",
            "Actions",
        ],
        &rows,
        empty,
    )
}

fn is_active(detail: &pb::OperationDetail) -> bool {
    detail
        .operation
        .as_ref()
        .is_some_and(|operation| matches!(operation.state.as_str(), "pending" | "running"))
}

fn progress(detail: &pb::OperationDetail) -> Html {
    html! {
        @match detail.total_units {
            Some(total) if total > 0 => {
                progress max=(total) value=(detail.completed_units) aria-label="Progress" {}
                small { (detail.completed_units) " of " (total) }
            }
            _ if detail.completed_units > 0 => { (detail.completed_units) " done" }
            _ => { span.dim { "–" } }
        }
    }
}

/// Cancels unfinished work, or starts another attempt at stopped work.
struct MutateOperation {
    retry: bool,
}

impl MutateOperation {
    async fn load(cx: &Cx, id: &str) -> Result<pb::OperationDetail, RpcError> {
        cx.svc
            .get_operation(
                cx.auth(),
                pb::GetOperationRequest {
                    operation_id: id.to_string(),
                },
            )
            .await?
            .operation
            .ok_or_else(|| RpcError::Unavailable("the Hub omitted the operation".into()))
    }
}

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for MutateOperation {
    fn meta(&self) -> Meta {
        Meta {
            key: if self.retry {
                "operation-retry"
            } else {
                "operation-cancel"
            },
            permission: "iam.admin",
            risk: if self.retry {
                Risk::Quick
            } else {
                Risk::Review
            },
        }
    }

    async fn form(&self, cx: &Cx, values: &Values) -> Result<Form, PageError> {
        let detail = Self::load(cx, values.get("id")).await?;
        let kind = detail
            .operation
            .map(|operation| ui::humanize(&operation.kind))
            .unwrap_or_default();
        let (title, intro) = if self.retry {
            (
                format!("Retry “{kind}”?"),
                "This starts another attempt from where the operation can safely resume.",
            )
        } else {
            (
                format!("Cancel “{kind}”?"),
                "Work that already finished is kept. You can retry the operation later.",
            )
        };
        Ok(Form::new(title, cx.page_href("operations"))
            .intro(intro)
            // Carrying the reviewed version makes a concurrent change fail
            // instead of acting on an operation that has since moved on.
            .field(Field::hidden("id", values.get("id")))
            .field(Field::hidden("version", detail.resource_version))
            .submit(if self.retry {
                "Retry operation"
            } else {
                "Continue"
            }))
    }

    async fn plan(&self, cx: &Cx, values: &Values, _key: &str) -> Result<Review, ActionError> {
        let detail = Self::load(cx, values.get("id")).await?;
        let operation = detail.operation.unwrap_or_default();
        let target = if self.retry { "Waiting" } else { "Cancelled" };
        Ok(Review::direct(format!(
            "{} “{}”.",
            if self.retry { "retry" } else { "cancel" },
            ui::humanize(&operation.kind)
        ))
        .changes([Change::update(
            "Status",
            ui::humanize(&operation.state),
            target,
        )])
        .confirm(if self.retry {
            "Retry operation"
        } else {
            "Cancel operation"
        }))
    }

    async fn apply(
        &self,
        cx: &Cx,
        values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        let request = pb::MutateOperationRequest {
            operation_id: values.get("id").to_string(),
            expected_resource_version: values.get("version").to_string(),
            idempotency_key: confirmed.idempotency_key.clone(),
        };
        let message = if self.retry {
            cx.svc.retry_operation(cx.auth(), request).await?;
            "Operation restarted"
        } else {
            cx.svc.cancel_operation(cx.auth(), request).await?;
            "Operation cancelled"
        };
        Ok(Receipt::done(message, cx.page_href("operations")))
    }
}
