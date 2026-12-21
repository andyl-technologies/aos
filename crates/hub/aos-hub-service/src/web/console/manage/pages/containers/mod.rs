//! Container images: repositories, tags, uploads, cleanup, and settings.

mod cleanup;
mod freeze;
mod inspection;
mod publications;
mod repositories;
mod settings;
mod strays;
mod tags;

use aos_hub_api as pb;
use maud::{Html, html};

use super::Page;
use crate::service::RpcError;
use crate::web::console::manage::action::Action;
use crate::web::console::manage::cx::{Cx, with_query};
use crate::web::console::manage::problem::PageError;
use crate::web::console::manage::ui::{self, Tone};

/// Guided changes in this group.
pub(crate) static ACTIONS: &[&dyn Action] = &[
    &repositories::CreateRepository,
    &repositories::EditRepository,
    &repositories::DeleteRepository,
    &tags::SetTag,
    &tags::DeleteTag,
    &publications::CancelUpload,
    &settings::SetAccess,
    &settings::SetRetention,
    &cleanup::StartCleanup,
    &cleanup::CancelCleanup,
    &cleanup::RetryDeletion,
    &strays::DeleteStray,
    &freeze::Freeze,
    &freeze::Unfreeze,
];

/// Views of the page, in the order shown.
const VIEWS: &[(&str, &str)] = &[
    ("", "Repositories"),
    ("uploads", "Published images"),
    ("cleanup", "Cleanup"),
    ("settings", "Settings"),
];

/// Renders the selected page.
///
/// # Errors
///
/// Returns not-found, permission, or service failures.
pub(crate) async fn page(cx: &Cx) -> Result<Page, PageError> {
    if cx.query.contains("digest") {
        return inspection::page(cx).await;
    }
    if cx.query.contains("tag") {
        return tags::page(cx).await;
    }
    if cx.query.contains("repository") && !cx.query.contains("view") {
        return repositories::detail(cx).await;
    }
    if cx.query.contains("run") {
        return cleanup::detail(cx).await;
    }
    if cx.query.contains("upload") {
        return publications::detail(cx).await;
    }

    let view = cx.query.get("view");
    let content = match view {
        "uploads" => publications::list(cx).await?,
        "cleanup" => cleanup::overview(cx).await?,
        "settings" => settings::view(cx).await?,
        _ => repositories::list(cx).await?,
    };
    let known = VIEWS.iter().any(|(value, _)| *value == view);
    Ok(Page::new("Containers", html! {
        nav.local-nav aria-label="Views" {
            @for (index, (value, label)) in VIEWS.iter().enumerate() {
                @let selected = *value == view || (index == 0 && !known);
                a href=(if index == 0 { cx.here_with(&[]) } else { cx.here_with(&[("view", value)]) })
                    aria-current=[selected.then_some("page")] { (label) }
            }
        }
        (content)
    })
    .lead("Container images that people pull with Docker, Podman, or Kubernetes.")
    .action_if(
        cx.allows("registry.configure") && cx.svc.container_rollout.administration,
        ui::button("New repository", &cx.action_href("container-repository-create")),
    ))
}

/// Links to a view of the containers page.
fn view_href(cx: &Cx, view: &str) -> String {
    with_query(&cx.page_href("containers"), &[("view", view)])
}

/// Links to one repository.
fn repository_href(cx: &Cx, repository: &str) -> String {
    with_query(&cx.page_href("containers"), &[("repository", repository)])
}

/// Links to one tag of a repository.
fn tag_href(cx: &Cx, repository: &str, tag: &str) -> String {
    with_query(
        &cx.page_href("containers"),
        &[("repository", repository), ("tag", tag)],
    )
}

/// Links to one exact image.
///
/// `release` lets the image page look up the signed release that vouches for
/// it; pass an empty string when none is known.
fn image_href(cx: &Cx, repository: &str, digest: &str, release: &str) -> String {
    with_query(
        &cx.page_href("containers"),
        &[
            ("repository", repository),
            ("digest", digest),
            ("release", release),
        ],
    )
}

async fn load_repository(cx: &Cx, name: &str) -> Result<pb::ContainerRepository, PageError> {
    if name.is_empty() {
        return Err(PageError::NotFound);
    }
    cx.svc
        .get_container_repository(
            cx.auth(),
            pb::GetContainerRepositoryRequest {
                registry: cx.registry_slug()?.to_string(),
                repository: name.to_string(),
            },
        )
        .await?
        .repository
        .ok_or(PageError::NotFound)
}

/// Returns the registry's name inside an action's apply step.
fn registry_slug(cx: &Cx) -> Result<String, RpcError> {
    cx.registry_slug()
        .map(ToString::to_string)
        .map_err(|_| RpcError::not_found("registry"))
}

/// Explains that an instance administrator turned a feature off.
fn unavailable(feature: &str) -> Html {
    ui::note(
        Tone::Quiet,
        "Not available on this Hub",
        html! { p { (feature) " is turned off for the whole Hub. An instance administrator can turn it on." } },
    )
}

/// Shows copyable commands that download an image.
fn pull_commands(reference: &str, tag: Option<&str>, digest: Option<&str>) -> Html {
    let commands = aos_hub_ui::container_pull_commands_for(reference, tag, digest);
    if commands.is_empty() {
        return html! {
            p.dim { "Images can't be pulled yet. Container access has to be on, and the Hub needs a working container address." }
        };
    }
    html! {
        @for command in &commands {
            p { strong { (command.client) } }
            (ui::copyable(&command.command))
        }
    }
}

/// Formats a byte count.
fn size(bytes: u64) -> String {
    crate::web::render::human_size(bytes)
}

/// Describes a count with the right noun, such as "3 images".
fn count(amount: u64, one: &str, many: &str) -> String {
    format!("{amount} {}", if amount == 1 { one } else { many })
}

/// Shortens a digest for headings and summaries.
fn short(digest: &str) -> &str {
    let hash = digest.strip_prefix("sha256:").unwrap_or(digest);
    hash.get(..12).unwrap_or(hash)
}

/// Converts a stored period to the signed seconds that forms use.
fn seconds(period: u64) -> i64 {
    i64::try_from(period).unwrap_or(i64::MAX)
}
