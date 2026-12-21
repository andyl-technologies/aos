//! Inventories, naming rules, and wording shared by organization pages.

use aos_hub_api as pb;
use aos_hub_ui::ConsoleRoute;
use maud::{Html, html};

use super::super::Page;
use crate::service::RpcError;
use crate::web::console::manage::cx::{Cx, PAGE_SIZE, collect};
use crate::web::console::manage::form::{Choice, Field};
use crate::web::console::manage::problem::ActionError;
use crate::web::console::manage::ui;

/// Who can see a registry or cache: value, label, and explanation.
const VISIBILITIES: &[(&str, &str, &str)] = &[
    (
        "private",
        "People you choose",
        "Only people and tokens you give access to can see that it exists. You can open it up later.",
    ),
    (
        "internal",
        "Organization members",
        "Everyone in this organization can browse and download.",
    ),
    (
        "public",
        "Everyone",
        "Anyone on the internet can browse and download, without signing in.",
    ),
];

/// Names a visibility the way people think about it.
pub(in super::super) fn visibility_label(visibility: &str) -> &str {
    VISIBILITIES
        .iter()
        .find(|(value, ..)| *value == visibility)
        .map_or(visibility, |(_, label, _)| label)
}

/// Builds the visibility question, defaulting to the most restrictive answer.
pub(super) fn visibility_field(noun: &str) -> Field {
    let choices = VISIBILITIES
        .iter()
        .map(|(value, label, about)| Choice::new(*value, *label).about(*about))
        .collect();
    Field::cards("visibility", format!("Who can use this {noun}?"), choices)
        .value("private")
        .required()
}

/// Lists every project of the organization, parents before children.
pub(in super::super) async fn projects(
    cx: &Cx,
    organization: &str,
) -> Result<Vec<pb::Project>, RpcError> {
    let mut projects = collect(|page_token| async move {
        cx.svc
            .list_projects(
                cx.auth(),
                pb::ListProjectsRequest {
                    org_slug: organization.to_string(),
                    page_size: PAGE_SIZE,
                    page_token,
                },
            )
            .await
            .map(|page| (page.projects, page.next_page_token))
    })
    .await?;
    projects.sort_by(|left, right| left.path.split('/').cmp(right.path.split('/')));
    Ok(projects)
}

/// Lists every registry of the organization the viewer can see.
pub(in super::super) async fn registries(
    cx: &Cx,
    organization: &str,
) -> Result<Vec<pb::Registry>, RpcError> {
    let prefix = format!("{organization}/");
    let mut registries = all_registries(cx).await?;
    registries.retain(|registry| registry.slug.starts_with(&prefix));
    Ok(registries)
}

/// Lists every registry the viewer can see, in any organization.
pub(in super::super) async fn all_registries(cx: &Cx) -> Result<Vec<pb::Registry>, RpcError> {
    collect(|page_token| async move {
        cx.svc
            .list_registries(
                cx.auth(),
                pb::ListRegistriesRequest {
                    page_size: PAGE_SIZE,
                    page_token,
                },
            )
            .await
            .map(|page| (page.registries, page.next_page_token))
    })
    .await
}

/// Lists every cache owned by one scope that the viewer can see.
pub(in super::super) async fn caches(
    cx: &Cx,
    owner_scope_key: &str,
) -> Result<Vec<pb::BinaryCache>, RpcError> {
    collect(|page_token| async move {
        cx.svc
            .list_binary_caches(
                cx.auth(),
                pb::ListBinaryCachesRequest {
                    owner_scope_key: owner_scope_key.to_string(),
                    page_size: PAGE_SIZE,
                    page_token,
                },
            )
            .await
            .map(|page| (page.caches, page.next_page_token))
    })
    .await
}

/// Returns the management link of a registry page, by its registered key.
pub(in super::super) fn registry_href(slug: &str, key: &str) -> String {
    scope_href(&format!("/{slug}/-/settings"), key)
}

/// Returns the management link of a cache page, by its registered key.
pub(in super::super) fn cache_href(slug: &str, key: &str) -> String {
    let base = slug.split_once('/').map_or_else(
        || format!("/-/caches/{slug}"),
        |(organization, cache)| format!("/-/org/{organization}/caches/{cache}"),
    );
    scope_href(&base, key)
}

fn scope_href(base: &str, key: &str) -> String {
    ConsoleRoute::resolve(base)
        .and_then(|route| {
            route
                .navigation()
                .iter()
                .find(|page| page.key == key)
                .map(|page| route.href(page))
        })
        .unwrap_or_else(|| base.to_string())
}

/// Explains what is wrong with a name used as one URL segment.
///
/// The service accepts more than this, but such names produce addresses that
/// cannot be typed or that collide with the Hub's own pages.
pub(in super::super) fn segment_problem(name: &str) -> Option<&'static str> {
    let allowed = |byte: u8| {
        byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'-' | b'_' | b'.')
    };
    if name.is_empty() {
        return Some("Enter a name.");
    }
    if name == "new" || matches!(name, "." | ".." | "-") {
        return Some("The Hub uses this name for its own pages. Choose another.");
    }
    if name.len() > 63 {
        return Some("Shorten this to 63 characters.");
    }
    if !name.bytes().all(allowed) {
        return Some("Use lowercase letters, numbers, hyphens, underscores, or periods.");
    }
    if !name.starts_with(|first: char| first.is_ascii_alphanumeric()) {
        return Some("Start with a letter or number.");
    }
    None
}

/// Turns "already exists" into a correction beside the field that caused it.
pub(in super::super) fn taken(
    error: RpcError,
    field: &'static str,
    message: impl Into<String>,
) -> ActionError {
    if error.code() == "already_exists" {
        ActionError::field(field, message)
    } else {
        error.into()
    }
}

/// Counts things in words, such as "1 registry" or "3 registries".
pub(in super::super) fn counted(count: usize, one: &str, many: &str) -> String {
    format!("{count} {}", if count == 1 { one } else { many })
}

/// Builds the entry page of a creation, which explains it before it starts.
///
/// These addresses are bookmarkable and read-only. The form itself is served
/// as a guided change.
pub(in super::super) fn start_page(
    title: &str,
    lead: &str,
    needs: &[&str],
    action: &str,
    href: &str,
) -> Page {
    let body: Html = ui::section(
        "Before you start",
        "",
        html! {
            ul { @for need in needs { li { (need) } } }
            (ui::button(action, href))
        },
    );
    Page::new(title, body).lead(lead)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn links_reach_nested_registries_and_standalone_caches() {
        assert_eq!(
            registry_href("acme/tools", "overview"),
            "/acme/tools/-/settings"
        );
        assert_eq!(
            registry_href("acme/platform/tools", "placements"),
            "/acme/platform/tools/-/settings/placements"
        );
        assert_eq!(
            cache_href("acme/build", "overview"),
            "/-/org/acme/caches/build"
        );
        assert_eq!(cache_href("shared", "overview"), "/-/caches/shared");
    }

    #[test]
    fn names_that_break_addresses_are_refused_with_advice() {
        assert!(segment_problem("tools-2.1").is_none());
        for name in ["", "new", "..", "-", "-tools", "Tools", "a/b", "a b"] {
            assert!(segment_problem(name).is_some(), "{name:?} was accepted");
        }
        assert!(segment_problem(&"a".repeat(64)).is_some());
    }

    #[test]
    fn unknown_visibility_is_shown_rather_than_hidden() {
        assert_eq!(visibility_label("public"), "Everyone");
        assert_eq!(visibility_label("future"), "future");
    }
}
