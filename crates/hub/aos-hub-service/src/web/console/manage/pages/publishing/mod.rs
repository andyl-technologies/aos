//! Staged releases, publications, assessments, and configuration changes.

mod alerts;
mod assessments;
mod candidate;
mod changes;
mod configuration;
mod decisions;
mod publications;
mod reporters;
mod scans;
mod schedules;
mod staging;

use maud::{Html, html};

use super::Page;
use crate::web::console::manage::action::Action;
use crate::web::console::manage::cx::Cx;
use crate::web::console::manage::problem::PageError;
use crate::web::toml_highlight::render_toml_diff;

/// Guided changes in this group.
pub(crate) static ACTIONS: &[&dyn Action] = &[
    &staging::SaveStage,
    &staging::ReleaseStage,
    &staging::DiscardStage,
    &publications::BeginPublication,
    &publications::FinishPublication,
    &publications::CancelPublication,
    &scans::RequestScan,
    &scans::CancelScan,
    &scans::RetryScan,
    &alerts::AcknowledgeAlert,
    &schedules::SaveSchedule,
    &schedules::DeleteSchedule,
    &decisions::RecordDecision,
    &decisions::WithdrawDecision,
    &reporters::SetReporter,
];

/// Renders the selected page.
///
/// # Errors
///
/// Returns not-found, permission, or service failures.
pub(crate) async fn page(cx: &Cx) -> Result<Page, PageError> {
    match cx.route.page.key {
        "staged-releases" => staging::page(cx).await,
        "publish-history" => publications::page(cx).await,
        "assessments" => assessments::page(cx).await,
        "configuration" => configuration::page(cx).await,
        "changes" => changes::page(cx).await,
        _ => Ok(Page::new(cx.route.page.label, html! {})),
    }
}

/// Renders tabs that switch one query parameter of the current page.
///
/// The first tab is the default and leaves the parameter out.
fn tabs(cx: &Cx, parameter: &str, tabs: &[(&str, &str)]) -> Html {
    let current = cx.query.get(parameter);
    let known = tabs.iter().any(|(value, _)| *value == current);
    html! {
        nav.local-nav aria-label="Views" {
            @for (index, (value, label)) in tabs.iter().enumerate() {
                @let selected = *value == current || (index == 0 && !known);
                a href=(if index == 0 { cx.here_with(&[]) } else { cx.here_with(&[(parameter, value)]) })
                    aria-current=[selected.then_some("page")] { (label) }
            }
        }
    }
}

/// Renders a unified diff of signed configuration files.
fn diff(unified: &str) -> Html {
    // The renderer escapes every source line before adding its own markup.
    Html::from_already_escaped(render_toml_diff(unified))
}

/// Formats a byte count.
fn size(bytes: u64) -> String {
    crate::web::render::human_size(bytes)
}

/// Describes a count with the right noun, such as "3 files".
fn count(amount: u64, one: &str, many: &str) -> String {
    format!("{amount} {}", if amount == 1 { one } else { many })
}
