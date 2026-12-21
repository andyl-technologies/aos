//! Reviewed decisions not to act on a vulnerability for now.

use aos_hub_api as pb;
use maud::{Html, html};

use super::assessments;
use crate::service::RpcError;
use crate::web::console::manage::action::{
    Action, Change, Confirmed, Meta, Receipt, Review, Risk, confirm,
};
use crate::web::console::manage::actors::Actors;
use crate::web::console::manage::cx::Cx;
use crate::web::console::manage::form::{Choice, Errors, Field, Form};
use crate::web::console::manage::problem::{ActionError, PageError};
use crate::web::console::manage::ui::{self, Tone};
use crate::web::console::manage::values::Values;

const DAY: i64 = 86_400;
const DEFAULT_LIFETIME: i64 = 90 * DAY;

/// Longest explanation the service stores, in bytes.
const MAX_REASON: usize = 2_048;

/// Recent scans searched for the newest vulnerability report.
const SEARCHED_SCANS: u32 = 25;

/// Decisions: value, label, and when each one is right.
const DECISIONS: &[(&str, &str, &str)] = &[
    (
        "not-affected",
        "Not affected",
        "The vulnerable part isn't used or can't be reached.",
    ),
    (
        "mitigated",
        "Protected another way",
        "Something else prevents the problem, such as a setting or a firewall.",
    ),
    (
        "accepted-risk",
        "Risk accepted",
        "The problem is real, and you've decided to live with it for now.",
    ),
];

/// Names a decision for people.
pub(super) fn label(decision: &str) -> &str {
    DECISIONS
        .iter()
        .find(|(value, _, _)| *value == decision)
        .map_or(decision, |(_, label, _)| label)
}

/// Identifies one vulnerability in one package. Advisory IDs have no spaces.
pub(super) fn finding_key(advisory: &str, subject: &str) -> String {
    format!("{advisory} {subject}")
}

/// Lists decisions, current ones by default.
pub(super) async fn list(cx: &Cx) -> Result<Html, PageError> {
    let everything = cx.query.get("show") == "all";
    let decisions = load_all(cx, !everything).await?;
    let can_decide = cx.allows("assessment.disposition.review");
    let now = aos_hub_model::clock::now_unix_secs();
    let actors = Actors::load(
        cx,
        decisions
            .iter()
            .map(|decision| decision.reviewed_by.as_str())
            .collect(),
    )
    .await?;
    let rows: Vec<_> = decisions
        .iter()
        .map(|decision| {
            vec![
                html! { (decision.advisory_id) small { (decision.subject_ref) } },
                html! { (label(&decision.decision)) small { (decision.justification) } },
                state(decision, now),
                html! { (actors.name(&decision.reviewed_by)) small { (ui::time(decision.reviewed_at)) } },
                html! { @if can_decide && is_current(decision, now) {
                    a href=(cx.action_href_with("risk-withdraw", &[("decision", &decision.disposition_id)])) { "Withdraw" span.sr-only { " decision on " (decision.advisory_id) } }
                } },
            ]
        })
        .collect();
    let toggle = if everything {
        html! { a href=(cx.here_with(&[("view", "decisions")])) { "Show only current decisions" } }
    } else {
        html! { a href=(cx.here_with(&[("view", "decisions"), ("show", "all")])) { "Include expired and withdrawn decisions" } }
    };
    let add = html! { @if can_decide { (ui::button_secondary("Record a decision", &cx.action_href("risk-record"))) } };
    Ok(ui::section_with(
        "Accepted risks",
        "Vulnerabilities someone reviewed and decided not to fix right away. They stop counting as problems until the decision expires.",
        add,
        html! {
            (ui::filterable("decisions", rows.len(), ui::table("Accepted risks", &["Vulnerability", "Decision", "Status", "Decided by", "Actions"], &rows,
                ui::empty("No decisions recorded", "Open a scan's results to accept the risk of a vulnerability you've looked into.", None))))
            p { (toggle) }
        },
    ))
}

fn is_current(decision: &pb::AssessmentDisposition, now: i64) -> bool {
    decision.revoked_at <= 0 && decision.expires_at > now
}

fn state(decision: &pb::AssessmentDisposition, now: i64) -> Html {
    if decision.revoked_at > 0 {
        html! { (ui::badge(Tone::Quiet, "Withdrawn")) small { (ui::time(decision.revoked_at)) } }
    } else if decision.expires_at <= now {
        html! { (ui::badge(Tone::Quiet, "Expired")) small { (ui::time(decision.expires_at)) } }
    } else {
        html! { (ui::badge(Tone::Good, "In effect")) small { "Expires " (ui::time(decision.expires_at)) } }
    }
}

async fn load_all(cx: &Cx, active_only: bool) -> Result<Vec<pb::AssessmentDisposition>, PageError> {
    Ok(cx
        .svc
        .list_assessment_dispositions(
            cx.auth(),
            pb::ListAssessmentDispositionsRequest {
                registry_slug: cx.registry_slug()?.to_string(),
                active_only,
            },
        )
        .await?
        .dispositions)
}

/// Lists undecided vulnerabilities from the newest finished scan for them.
async fn open_findings(cx: &Cx) -> Result<Vec<Choice>, PageError> {
    let registry = cx.registry_slug()?.to_string();
    let scans = cx
        .svc
        .list_scans(
            cx.auth(),
            pb::ListScansRequest {
                registry_slug: registry.clone(),
                page_size: SEARCHED_SCANS,
                page_token: String::new(),
            },
        )
        .await?
        .scans;
    let Some(scan) = scans.into_iter().find(|scan| {
        scan.state == "completed"
            && scan
                .profiles
                .iter()
                .any(|profile| profile == "vulnerabilities")
    }) else {
        return Ok(Vec::new());
    };
    let report = cx
        .svc
        .get_assessment(
            cx.auth(),
            pb::GetAssessmentRequest {
                registry_slug: registry,
                scan_id: scan.scan_id,
                assessment_digest: String::new(),
            },
        )
        .await?;
    Ok(report
        .subjects
        .iter()
        .flat_map(|subject| {
            subject
                .vulnerabilities
                .iter()
                .filter(|finding| finding.disposition_decision.is_empty())
                .map(|finding| {
                    Choice::new(
                        finding_key(&finding.advisory_id, &subject.subject_ref),
                        format!(
                            "{} in {} {}",
                            finding.advisory_id, subject.package_name, subject.current_version
                        ),
                    )
                })
        })
        .collect())
}

/// Records a decision about one vulnerability.
pub(super) struct RecordDecision;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for RecordDecision {
    fn meta(&self) -> Meta {
        Meta {
            key: "risk-record",
            permission: "assessment.disposition.review",
            risk: Risk::Review,
        }
    }

    async fn form(&self, cx: &Cx, _values: &Values) -> Result<Form, PageError> {
        let findings = open_findings(cx).await?;
        let hint = if findings.is_empty() {
            "There are no undecided vulnerabilities in the latest scan."
        } else {
            "Undecided vulnerabilities from the latest scan."
        };
        let decisions = DECISIONS
            .iter()
            .map(|(value, label, about)| Choice::new(*value, *label).about(*about))
            .collect();
        Ok(Form::new("Record a decision", assessments::view_href(cx, "decisions"))
            .intro("Use this once you've looked into a vulnerability and don't plan to update the package right away.")
            .field(Field::select("finding", "Vulnerability", findings).hint(hint).required())
            .field(Field::cards("decision", "What did you conclude?", decisions).required())
            .field(
                Field::area("reason", "Why?", 4)
                    .hint("Write it for an auditor who reads it a year from now.")
                    .required(),
            )
            .field(
                Field::duration("lifetime", "Look at it again after")
                    .hint("Then it counts as a problem again until someone decides anew.")
                    .base_units(DEFAULT_LIFETIME)
                    .required(),
            ))
    }

    async fn check(&self, _cx: &Cx, values: &Values) -> Result<Errors, PageError> {
        let mut errors = Errors::new();
        if values.get("reason").len() > MAX_REASON {
            errors.insert(
                "reason".into(),
                "Shorten this to about 2,000 characters.".into(),
            );
        }
        if values.quantity("lifetime") == Some(0) {
            errors.insert(
                "lifetime".into(),
                "Enter how long the decision should last.".into(),
            );
        }
        Ok(errors)
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let (advisory, subject) = values
            .get("finding")
            .split_once(' ')
            .ok_or_else(|| ActionError::field("finding", "Choose a vulnerability."))?;
        let decision = values.get("decision");
        let lifetime = values.quantity("lifetime").unwrap_or(DEFAULT_LIFETIME);
        let expires_at = aos_hub_model::clock::now_unix_secs()
            .checked_add(lifetime)
            .ok_or_else(|| ActionError::field("lifetime", "Choose a shorter time."))?;
        let response = cx
            .svc
            .plan_create_assessment_disposition(
                cx.auth(),
                pb::PlanCreateAssessmentDispositionRequest {
                    registry_slug: cx.registry_slug()?.to_string(),
                    subject_ref: subject.to_string(),
                    advisory_id: advisory.to_string(),
                    decision: decision.to_string(),
                    justification: values.get("reason").to_string(),
                    expires_at,
                    expected_resource_version: String::new(),
                    idempotency_key: key.to_string(),
                },
            )
            .await?;
        Ok(
            Review::planned(response, format!("record a decision about {advisory}."))?
                .change(Change::add("Package", subject))
                .change(Change::add("Decision", label(decision)))
                .change(Change::add("Reason", values.get("reason")))
                .change(Change::add("Lasts", ui::duration(lifetime)))
                .consequence(
                    "The vulnerability stops counting as a problem for this package until then.",
                )
                .consequence("Your name and reason are kept as a permanent record.")
                .confirm("Record decision"),
        )
    }

    async fn apply(
        &self,
        cx: &Cx,
        _values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        cx.svc
            .create_assessment_disposition(cx.auth(), confirm!(confirmed, ApplyTopologyPlanRequest))
            .await?;
        Ok(Receipt::done(
            "Decision recorded",
            assessments::view_href(cx, "decisions"),
        ))
    }
}

/// Withdraws a decision, so the vulnerability counts again.
pub(super) struct WithdrawDecision;

impl WithdrawDecision {
    async fn load(cx: &Cx, id: &str) -> Result<pb::AssessmentDisposition, PageError> {
        load_all(cx, true)
            .await?
            .into_iter()
            .find(|decision| decision.disposition_id == id)
            .ok_or(PageError::NotFound)
    }
}

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for WithdrawDecision {
    fn meta(&self) -> Meta {
        Meta {
            key: "risk-withdraw",
            permission: "assessment.disposition.review",
            risk: Risk::Review,
        }
    }

    async fn form(&self, cx: &Cx, values: &Values) -> Result<Form, PageError> {
        let decision = Self::load(cx, values.get("decision")).await?;
        Ok(Form::new(
            format!("Withdraw the decision on {}", decision.advisory_id),
            assessments::view_href(cx, "decisions"),
        )
        .field(Field::hidden("decision", decision.disposition_id)))
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let decision = Self::load(cx, values.get("decision")).await?;
        let response = cx
            .svc
            .plan_revoke_assessment_disposition(
                cx.auth(),
                pb::PlanRevokeAssessmentDispositionRequest {
                    registry_slug: cx.registry_slug()?.to_string(),
                    disposition_id: decision.disposition_id,
                    expected_resource_version: String::new(),
                    idempotency_key: key.to_string(),
                },
            )
            .await?;
        Ok(Review::planned(
            response,
            format!("withdraw the decision on {}.", decision.advisory_id),
        )?
        .change(Change::remove("Decision", label(&decision.decision)))
        .change(Change::remove("Reason", decision.justification))
        .consequence("The vulnerability counts as a problem again and can raise an alert.")
        .consequence("The record that it was once accepted is kept.")
        .confirm("Withdraw decision"))
    }

    async fn apply(
        &self,
        cx: &Cx,
        _values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        cx.svc
            .revoke_assessment_disposition(cx.auth(), confirm!(confirmed, ApplyTopologyPlanRequest))
            .await?;
        Ok(Receipt::done(
            "Decision withdrawn",
            assessments::view_href(cx, "decisions"),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_finding_key_keeps_both_identities() {
        let key = finding_key("CVE-2026-1", "pkg:aos/openssl@3.5 (x86_64)");
        assert_eq!(
            key.split_once(' '),
            Some(("CVE-2026-1", "pkg:aos/openssl@3.5 (x86_64)"))
        );
    }

    #[test]
    fn only_unexpired_and_unrevoked_decisions_are_current() {
        let decision = |expires_at, revoked_at| pb::AssessmentDisposition {
            expires_at,
            revoked_at,
            ..Default::default()
        };
        assert!(is_current(&decision(11, 0), 10));
        assert!(!is_current(&decision(10, 0), 10));
        assert!(!is_current(&decision(11, 5), 10));
    }
}
