//! Guided changes: one lifecycle from form to outcome.
//!
//! Every management change implements [`Action`]. The framework owns the parts
//! that must behave identically everywhere:
//!
//! ```text
//! GET  form ──► POST check    live field corrections (JSON)
//!          ├──► GET  suggest  combobox choices (JSON)
//!          └──► POST review ──► plan ──► what will change ──► POST apply ──► outcome
//!                    ▲                        │                    │
//!                    └──── edit, draft kept ──┴── expired, stale ──┘
//! ```
//!
//! The service issues an immutable plan and verifies it again on apply, so the
//! review page can carry the plan's identity in hidden fields without trusting
//! them. [`Risk`] decides only how much ceremony surrounds that exchange; no
//! level skips planning, and any warning restores the full review.

use maud::{Html, html};

use aos_hub_api as pb;

use crate::service::RpcError;

use super::cx::Cx;
use super::form::{Errors, Form, Suggestion};
use super::problem::{ActionError, PageError};
use super::values::Values;

/// How much confirmation a change needs.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Risk {
    /// Easily undone and invisible to consumers. Applied directly unless the
    /// plan carries a warning.
    Quick,
    /// Shows what will change and asks for confirmation.
    Review,
    /// Destroys something. Also requires typing the resource's name.
    Destructive,
}

/// Static description of an action.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Meta {
    /// URL key, unique within its scope.
    pub(crate) key: &'static str,
    /// Permission required to open it.
    pub(crate) permission: &'static str,
    /// Confirmation level.
    pub(crate) risk: Risk,
}

/// One guided change.
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
pub(crate) trait Action: Send + Sync {
    /// Returns the static description.
    fn meta(&self) -> Meta;

    /// Builds the form for the current state. `values` is the draft so far.
    async fn form(&self, cx: &Cx, values: &Values) -> Result<Form, PageError>;

    /// Checks relationships that field rules cannot express, such as whether a
    /// name is free. Runs while people type, so it must be cheap and read-only.
    async fn check(&self, _cx: &Cx, _values: &Values) -> Result<Errors, PageError> {
        Ok(Errors::new())
    }

    /// Suggests values for a combobox field.
    async fn suggest(
        &self,
        _cx: &Cx,
        _field: &str,
        _query: &str,
        _values: &Values,
    ) -> Result<Vec<Suggestion>, PageError> {
        Ok(Vec::new())
    }

    /// Plans the change without making it, and describes the outcome.
    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError>;

    /// Applies exactly what was reviewed.
    async fn apply(
        &self,
        cx: &Cx,
        values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError>;
}

/// The identity of a reviewed plan, as returned by the confirmation form.
#[derive(Clone, Debug, Default)]
pub(crate) struct Confirmed {
    /// Server-issued plan ID; empty for changes the service applies directly.
    pub(crate) plan_id: String,
    /// Hash proving which effects were reviewed.
    pub(crate) confirmation_hash: String,
    /// Key that makes repeating the apply safe.
    pub(crate) idempotency_key: String,
}

/// Builds the service's apply request for a reviewed plan.
///
/// Most apply messages have the same three fields under a method-specific type.
macro_rules! confirm {
    ($confirmed:expr, $request:ident) => {
        ::aos_hub_api::$request {
            plan_id: $confirmed.plan_id.clone(),
            idempotency_key: $confirmed.idempotency_key.clone(),
            confirmation_hash: $confirmed.confirmation_hash.clone(),
        }
    };
}
pub(crate) use confirm;

/// Kind of difference a change makes to one property.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ChangeKind {
    /// Something new.
    Add,
    /// A different value.
    Update,
    /// Something goes away.
    Remove,
}

/// One property that will differ after the change.
#[derive(Clone, Debug)]
pub(crate) struct Change {
    kind: ChangeKind,
    label: String,
    before: String,
    after: String,
}

impl Change {
    /// Describes something new.
    pub(crate) fn add(label: impl Into<String>, after: impl Into<String>) -> Self {
        Self {
            kind: ChangeKind::Add,
            label: label.into(),
            before: String::new(),
            after: after.into(),
        }
    }

    /// Describes something that goes away.
    pub(crate) fn remove(label: impl Into<String>, before: impl Into<String>) -> Self {
        Self {
            kind: ChangeKind::Remove,
            label: label.into(),
            before: before.into(),
            after: String::new(),
        }
    }

    /// Describes a different value, or `None` when nothing differs.
    pub(crate) fn update(
        label: impl Into<String>,
        before: impl Into<String>,
        after: impl Into<String>,
    ) -> Option<Self> {
        let (before, after) = (before.into(), after.into());
        (before != after).then(|| Self {
            kind: ChangeKind::Update,
            label: label.into(),
            before,
            after,
        })
    }
}

/// What a person sees before confirming.
#[derive(Debug, Default)]
pub(crate) struct Review {
    pub(crate) plan: pb::TopologyPlan,
    pub(crate) summary: String,
    pub(crate) changes: Vec<Change>,
    pub(crate) consequences: Vec<String>,
    pub(crate) warnings: Vec<String>,
    pub(crate) blockers: Vec<String>,
    pub(crate) illustration: Option<Html>,
    pub(crate) confirm: String,
    pub(crate) type_to_confirm: Option<String>,
}

impl Review {
    /// Starts a review from a service plan.
    ///
    /// `summary` completes the sentence "You're about to ...".
    ///
    /// # Errors
    ///
    /// Returns an unavailable error when the service omitted the plan or its
    /// confirmation, since applying it could not then be tied to this review.
    pub(crate) fn planned(
        response: pb::TopologyPlanResponse,
        summary: impl Into<String>,
    ) -> Result<Self, ActionError> {
        let plan = response
            .plan
            .filter(|plan| !plan.plan_id.is_empty() && !plan.confirmation_hash.is_empty())
            .ok_or_else(|| RpcError::Unavailable("the Hub returned an incomplete plan".into()))?;
        Ok(Self {
            warnings: plan.warnings.clone(),
            plan,
            ..Self::direct(summary)
        })
    }

    /// Starts a review for a change the service applies without a stored plan.
    pub(crate) fn direct(summary: impl Into<String>) -> Self {
        Self {
            summary: summary.into(),
            confirm: "Apply changes".to_string(),
            ..Self::default()
        }
    }

    /// Lists property differences. Pass [`Change::update`] results directly.
    pub(crate) fn changes(mut self, changes: impl IntoIterator<Item = Option<Change>>) -> Self {
        self.changes.extend(changes.into_iter().flatten());
        self
    }

    /// Adds one property difference.
    pub(crate) fn change(mut self, change: Change) -> Self {
        self.changes.push(change);
        self
    }

    /// States an outcome in plain language, from the reader's point of view.
    pub(crate) fn consequence(mut self, text: impl Into<String>) -> Self {
        self.consequences.push(text.into());
        self
    }

    /// Adds a caution, which also prevents a quick change from skipping review.
    pub(crate) fn warning(mut self, text: impl Into<String>) -> Self {
        self.warnings.push(text.into());
        self
    }

    /// Adds something that must be resolved first. Confirmation is withheld.
    pub(crate) fn blocker(mut self, text: impl Into<String>) -> Self {
        self.blockers.push(text.into());
        self
    }

    /// Adds a diagram or table that explains the outcome.
    pub(crate) fn illustration(mut self, illustration: Html) -> Self {
        self.illustration = Some(illustration);
        self
    }

    /// Names the confirming button after what it does, such as "Delete cache".
    pub(crate) fn confirm(mut self, label: impl Into<String>) -> Self {
        self.confirm = label.into();
        self
    }

    /// Requires typing `name` before confirming.
    pub(crate) fn type_to_confirm(mut self, name: impl Into<String>) -> Self {
        self.type_to_confirm = Some(name.into());
        self
    }

    /// Returns whether a quick change may be applied without stopping here.
    pub(crate) fn is_uneventful(&self) -> bool {
        self.warnings.is_empty()
            && self.blockers.is_empty()
            && self.plan.pin_impacts.is_empty()
            && self.type_to_confirm.is_none()
    }

    pub(super) fn render(&self) -> Html {
        html! {
            p.review-summary { "You're about to " (self.summary) }
            @if !self.blockers.is_empty() {
                div.notice.notice-bad role="alert" {
                    strong.notice-title { "Resolve this first" }
                    ul { @for blocker in &self.blockers { li { (super::problem::sentence(blocker)) } } }
                }
            }
            @if !self.warnings.is_empty() {
                div.notice.notice-warn {
                    strong.notice-title { "Check before you continue" }
                    ul { @for warning in &self.warnings { li { (super::problem::sentence(warning)) } } }
                }
            }
            @if !self.changes.is_empty() { (render_changes(&self.changes)) }
            @if let Some(illustration) = &self.illustration { (illustration) }
            @if !self.consequences.is_empty() {
                section.review-section {
                    h2 { "What this means" }
                    ul.consequences { @for text in &self.consequences { li { (text) } } }
                }
            }
            @if !self.plan.pin_impacts.is_empty() {
                section.review-section {
                    h2 { "Links that depend on this" }
                    p { (self.plan.pin_impacts.len()) " published link(s) currently rely on what you're changing." }
                    ul { @for pin in &self.plan.pin_impacts {
                        li { (pin.target_kind) " " code { (pin.target_stable_id) } }
                    } }
                }
            }
            @if !self.plan.plan_id.is_empty() {
                details.technical {
                    summary { "Technical details" }
                    @if !self.plan.effects.is_empty() {
                        ul { @for effect in &self.plan.effects { li { (effect) } } }
                    }
                    p.dim { "Plan " code { (self.plan.plan_id) } }
                }
            }
        }
    }
}

fn render_changes(changes: &[Change]) -> Html {
    html! {
        section.review-section {
            h2 { "What will change" }
            dl.changes {
                @for change in changes {
                    div.change.(match change.kind {
                        ChangeKind::Add => "change-add",
                        ChangeKind::Update => "change-update",
                        ChangeKind::Remove => "change-remove",
                    }) {
                        dt { (change.label) }
                        dd {
                            @if change.kind != ChangeKind::Add {
                                del { span.sr-only { "From " } (shown(&change.before)) }
                            }
                            @if change.kind == ChangeKind::Update { span.change-arrow aria-hidden="true" { "→" } }
                            @if change.kind != ChangeKind::Remove {
                                ins { span.sr-only { "To " } (shown(&change.after)) }
                            }
                        }
                    }
                }
            }
        }
    }
}

fn shown(value: &str) -> &str {
    if value.trim().is_empty() {
        "Not set"
    } else {
        value
    }
}

/// The outcome of an applied change.
#[derive(Debug, Default)]
pub(crate) struct Receipt {
    pub(crate) message: String,
    pub(crate) next: String,
    pub(crate) body: Option<Html>,
    pub(crate) links: Vec<(String, String)>,
}

impl Receipt {
    /// Reports success and returns to `next`, where the message is shown.
    pub(crate) fn done(message: impl Into<String>, next: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            next: next.into(),
            ..Self::default()
        }
    }

    /// Shows a dedicated outcome page instead of returning immediately.
    ///
    /// Use it when there is something to do or save, such as a one-time secret.
    pub(crate) fn page(mut self, body: Html) -> Self {
        self.body = Some(body);
        self
    }

    /// Offers a next step on the outcome page.
    pub(crate) fn link(mut self, label: impl Into<String>, href: impl Into<String>) -> Self {
        self.links.push((label.into(), href.into()));
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn warnings_restore_the_review_of_a_quick_change() {
        assert!(Review::direct("rename it").is_uneventful());
        assert!(
            !Review::direct("rename it")
                .warning("links break")
                .is_uneventful()
        );
        assert!(!Review::direct("rename it").blocker("busy").is_uneventful());
    }

    #[test]
    fn unchanged_properties_are_left_out() {
        assert!(Change::update("Visibility", "public", "public").is_none());
    }

    #[test]
    fn a_plan_without_confirmation_cannot_be_reviewed() {
        let response = pb::TopologyPlanResponse {
            plan: Some(pb::TopologyPlan {
                plan_id: "plan".into(),
                ..Default::default()
            }),
        };
        assert!(Review::planned(response, "change it").is_err());
    }
}
