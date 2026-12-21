//! Scans that repeat by themselves.

use aos_hub_api as pb;
use maud::{Html, html};

use super::assessments::{self, check_choices, check_names};
use crate::service::RpcError;
use crate::web::console::manage::action::{
    Action, Change, Confirmed, Meta, Receipt, Review, Risk, confirm,
};
use crate::web::console::manage::actors::Actors;
use crate::web::console::manage::cx::{Cx, PAGE_SIZE, collect};
use crate::web::console::manage::form::{Choice, Errors, Field, Form, Rule};
use crate::web::console::manage::problem::{ActionError, PageError};
use crate::web::console::manage::ui::{self, Tone};
use crate::web::console::manage::values::Values;

/// Interval bounds the service accepts: five minutes to thirty days.
const INTERVALS: std::ops::RangeInclusive<i64> = 300..=2_592_000;
const DAY: i64 = 86_400;

/// Lists repeating scans.
pub(super) async fn list(cx: &Cx) -> Result<Html, PageError> {
    let schedules = load_all(cx).await?;
    let can_manage = cx.allows("assessment.schedule.manage");
    let add = ui::button_secondary("Add schedule", &cx.action_href("schedule-save"));
    let actors = Actors::load(
        cx,
        schedules
            .iter()
            .map(|schedule| schedule.created_by.as_str())
            .collect(),
    )
    .await?;
    let rows: Vec<_> = schedules
        .iter()
        .map(|schedule| {
            let target = [("schedule", schedule.schedule_id.as_str())];
            vec![
                html! { (schedule.name) small { "Added by " (actors.name(&schedule.created_by)) } },
                html! { (check_names(&schedule.profiles)) },
                html! { "Every " (ui::duration(schedule.interval_seconds)) },
                html! { @if schedule.enabled { (ui::badge(Tone::Good, "On")) small { "Next " (ui::time(schedule.next_due_at)) } } @else { (ui::badge(Tone::Quiet, "Paused")) } },
                html! {
                    @if schedule.last_scan_id.is_empty() { (ui::time(schedule.last_run_at)) }
                    @else { a href=(cx.here_with(&[("scan", &schedule.last_scan_id)])) { (ui::time(schedule.last_run_at)) } }
                },
                html! { @if can_manage {
                    a href=(cx.action_href_with("schedule-save", &target)) { "Edit" span.sr-only { " " (schedule.name) } } " "
                    a href=(cx.action_href_with("schedule-delete", &target)) { "Delete" span.sr-only { " " (schedule.name) } }
                } },
            ]
        })
        .collect();
    let empty = ui::empty(
        "No schedules yet",
        "New vulnerabilities are announced every day. A daily scan catches them without anyone having to remember.",
        can_manage.then(|| add.clone()),
    );
    Ok(ui::section_with(
        "Schedules",
        "Scans that repeat by themselves.",
        html! { @if can_manage && !rows.is_empty() { (add) } },
        ui::table(
            "Schedules",
            &["Name", "Checks", "Repeats", "Status", "Last run", "Actions"],
            &rows,
            empty,
        ),
    ))
}

async fn load_all(cx: &Cx) -> Result<Vec<pb::AssessmentSchedule>, PageError> {
    Ok(cx
        .svc
        .list_assessment_schedules(
            cx.auth(),
            pb::ListAssessmentSchedulesRequest {
                registry_slug: cx.registry_slug()?.to_string(),
            },
        )
        .await?
        .schedules)
}

/// Finds the schedule being edited; `None` when adding one.
async fn load(cx: &Cx, id: &str) -> Result<Option<pb::AssessmentSchedule>, PageError> {
    if id.is_empty() {
        return Ok(None);
    }
    load_all(cx)
        .await?
        .into_iter()
        .find(|schedule| schedule.schedule_id == id)
        .map(Some)
        .ok_or(PageError::NotFound)
}

/// Adds a schedule or changes an existing one.
pub(super) struct SaveSchedule;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for SaveSchedule {
    fn meta(&self) -> Meta {
        Meta {
            key: "schedule-save",
            permission: "assessment.schedule.manage",
            risk: Risk::Quick,
        }
    }

    async fn form(&self, cx: &Cx, values: &Values) -> Result<Form, PageError> {
        let current = load(cx, values.get("schedule")).await?;
        let editing = current.is_some();
        let current = current.unwrap_or_else(|| pb::AssessmentSchedule {
            name: "Daily scan".to_string(),
            profiles: assessments::CHECKS
                .iter()
                .map(|(value, _, _)| (*value).to_string())
                .collect(),
            interval_seconds: DAY,
            enabled: true,
            ..Default::default()
        });
        let form = Form::new(
            if editing {
                "Edit schedule"
            } else {
                "Add a schedule"
            },
            assessments::view_href(cx, "schedules"),
        )
        .submit(if editing { "Save" } else { "Add schedule" })
        .field(Field::hidden("schedule", current.schedule_id))
        // The service identifies schedules by name, so renaming would
        // silently create a second one.
        .field(if editing {
            Field::hidden("name", current.name)
        } else {
            Field::text("name", "Name")
                .value(current.name)
                .required()
                .rule(Rule::MaxLength(128))
        })
        .field(
            Field::checks("checks", "What should it check?", check_choices())
                .selected(current.profiles)
                .required(),
        )
        .field(
            Field::duration("interval", "Repeat every")
                .hint("Once a day suits most registries. From 5 minutes to 30 days.")
                .base_units(current.interval_seconds)
                .required(),
        )
        .field(account_field(cx, current.service_account_id).await?)
        .field(
            Field::switch("enabled", "Run this schedule")
                .hint("Turn it off to pause without losing the settings.")
                .on(current.enabled),
        );
        Ok(form)
    }

    async fn check(&self, cx: &Cx, values: &Values) -> Result<Errors, PageError> {
        let mut errors = Errors::new();
        if values
            .quantity("interval")
            .is_some_and(|interval| !INTERVALS.contains(&interval))
        {
            errors.insert(
                "interval".into(),
                "Choose between 5 minutes and 30 days.".into(),
            );
        }
        if values.get("schedule").is_empty() {
            let name = values.get("name");
            if load_all(cx).await?.iter().any(|it| it.name == name) {
                errors.insert(
                    "name".into(),
                    "A schedule with this name already exists. Choose another name, or edit that one."
                        .into(),
                );
            }
        }
        Ok(errors)
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let current = load(cx, values.get("schedule")).await?;
        let checks = values.list("checks");
        let interval = values.quantity("interval").unwrap_or(DAY);
        let enabled = values.flag("enabled");
        let response = cx
            .svc
            .plan_upsert_assessment_schedule(
                cx.auth(),
                pb::PlanUpsertAssessmentScheduleRequest {
                    registry_slug: cx.registry_slug()?.to_string(),
                    name: values.get("name").to_string(),
                    profiles: checks.clone(),
                    interval_seconds: interval,
                    enabled,
                    service_account_id: values.integer("account").unwrap_or_default(),
                    expected_resource_version: current
                        .as_ref()
                        .map(|schedule| schedule.revision.to_string())
                        .unwrap_or_default(),
                    idempotency_key: key.to_string(),
                },
            )
            .await?;
        let before = current.unwrap_or_default();
        let state = |on: bool| if on { "On" } else { "Paused" };
        Ok(Review::planned(
            response,
            format!("save the schedule “{}”.", values.get("name")),
        )?
        .changes([
            Change::update(
                "Checks",
                check_names(&before.profiles),
                check_names(&checks),
            ),
            Change::update(
                "Repeats every",
                ui::duration(before.interval_seconds),
                ui::duration(interval),
            ),
            Change::update("Status", state(before.enabled), state(enabled)),
        ])
        .confirm("Save"))
    }

    async fn apply(
        &self,
        cx: &Cx,
        _values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        cx.svc
            .upsert_assessment_schedule(cx.auth(), confirm!(confirmed, ApplyTopologyPlanRequest))
            .await?;
        Ok(Receipt::done(
            "Schedule saved",
            assessments::view_href(cx, "schedules"),
        ))
    }
}

/// Offers the identities a scheduled scan can run under.
async fn account_field(cx: &Cx, current: i64) -> Result<Field, PageError> {
    // People who can't list service accounts keep whatever is set already.
    if !cx.allows("members.manage") {
        return Ok(Field::hidden("account", current.to_string()));
    }
    let organization = cx.org_slug()?;
    let accounts = collect(|page_token| async move {
        cx.svc
            .list_service_accounts(
                cx.auth(),
                pb::ListServiceAccountsRequest {
                    org_slug: organization.to_string(),
                    page_size: PAGE_SIZE,
                    page_token,
                },
            )
            .await
            .map(|page| (page.service_accounts, page.next_page_token))
    })
    .await;
    let accounts = match accounts {
        Ok(accounts) => accounts,
        // Managing this registry doesn't imply managing the organization.
        Err(RpcError::PermissionDenied(_)) => Vec::new(),
        Err(error) => return Err(error.into()),
    };
    if accounts.is_empty() && current == 0 {
        return Ok(Field::hidden("account", "0"));
    }
    let mut choices = vec![Choice::new("0", "The Hub itself")];
    if current != 0 && !accounts.iter().any(|account| account.id == current) {
        choices.push(Choice::new(current.to_string(), "The account set now"));
    }
    choices.extend(
        accounts
            .into_iter()
            .map(|account| Choice::new(account.id.to_string(), account.name)),
    );
    Ok(Field::select("account", "Run as", choices)
        .hint("Scans appear in the audit log under this name.")
        .value(current.to_string()))
}

/// Deletes a schedule.
pub(super) struct DeleteSchedule;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for DeleteSchedule {
    fn meta(&self) -> Meta {
        Meta {
            key: "schedule-delete",
            permission: "assessment.schedule.manage",
            risk: Risk::Review,
        }
    }

    async fn form(&self, cx: &Cx, values: &Values) -> Result<Form, PageError> {
        let schedule = load(cx, values.get("schedule"))
            .await?
            .ok_or(PageError::NotFound)?;
        Ok(Form::new(
            format!("Delete “{}”", schedule.name),
            assessments::view_href(cx, "schedules"),
        )
        .field(Field::hidden("schedule", schedule.schedule_id)))
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let schedule = load(cx, values.get("schedule"))
            .await?
            .ok_or(PageError::NotFound)?;
        let response = cx
            .svc
            .plan_delete_assessment_schedule(
                cx.auth(),
                pb::PlanDeleteAssessmentScheduleRequest {
                    registry_slug: cx.registry_slug()?.to_string(),
                    schedule_id: schedule.schedule_id,
                    expected_resource_version: schedule.revision.to_string(),
                    idempotency_key: key.to_string(),
                },
            )
            .await?;
        Ok(Review::planned(
            response,
            format!("delete the schedule “{}”.", schedule.name),
        )?
        .change(Change::remove(
            "Schedule",
            format!(
                "{} every {}",
                check_names(&schedule.profiles),
                ui::duration(schedule.interval_seconds)
            ),
        ))
        .consequence("Results from earlier scans are kept.")
        .consequence(
            "Nobody is alerted to new vulnerabilities unless another schedule covers them.",
        )
        .confirm("Delete schedule"))
    }

    async fn apply(
        &self,
        cx: &Cx,
        _values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        cx.svc
            .delete_assessment_schedule(cx.auth(), confirm!(confirmed, ApplyTopologyPlanRequest))
            .await?;
        Ok(Receipt::done(
            "Schedule deleted",
            assessments::view_href(cx, "schedules"),
        ))
    }
}
