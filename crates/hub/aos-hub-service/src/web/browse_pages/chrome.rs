//! The frame, navigation, and controls shared by public pages.

use aos_hub_db::db::IndexStatus;
use aos_hub_model::clock::Instant;
use maud::{Html, html};

use crate::web::console_render::{Pager, SessionIndicator, StateLine, urlencode};
use crate::web::render;
use crate::web::shell::Document;

/// Describes a registry's index state for the page footer.
pub(crate) fn state_line(status: Option<&IndexStatus>, started: Instant) -> StateLine {
    match status {
        Some(status) => StateLine {
            surface_commit: status.last_indexed_commit.clone(),
            indexed_at: status.indexed_at,
            state: Some(status.state.clone()),
            started: Some(started),
        },
        None => StateLine::timed(started),
    }
}

/// Renders a complete public page.
pub(crate) fn document(
    title: &str,
    crumbs: &[(String, String)],
    body: Html,
    state: &StateLine,
    session: &SessionIndicator,
) -> String {
    Document {
        title,
        crumbs,
        sidebar: None,
        body,
        state,
        session,
        flash: None,
        csrf: None,
    }
    .render()
}

/// Builds an unlinked breadcrumb for the page being viewed.
pub(crate) fn crumb(label: &str) -> (String, String) {
    (String::new(), label.to_string())
}

/// Builds the breadcrumb trail of a page inside a registry.
pub(crate) fn registry_crumbs(slug: &str, tail: &[(String, String)]) -> Vec<(String, String)> {
    let mut crumbs = vec![
        ("/".to_string(), "Registries".to_string()),
        (format!("/{slug}/"), slug.to_string()),
    ];
    crumbs.extend_from_slice(tail);
    crumbs
}

/// Renders registry navigation that keeps the viewed release.
///
/// Overview, releases, and channels describe the whole registry, so
/// their links carry no release. Only images and containers can list all of them.
pub(crate) fn registry_nav_at_release(slug: &str, active: &str, release: Option<&str>) -> Html {
    let items = [
        ("overview", format!("/{slug}/"), "Overview"),
        ("releases", format!("/{slug}/-/releases"), "Releases"),
        ("packages", format!("/{slug}/-/packages"), "Packages"),
        ("abilities", format!("/{slug}/-/abilities"), "Abilities"),
        ("docs", format!("/{slug}/-/docs"), "Docs"),
        ("images", format!("/{slug}/-/images"), "Images"),
        ("containers", format!("/{slug}/-/containers"), "Containers"),
        ("channels", format!("/{slug}/-/channels"), "Channels"),
    ];

    let release_query = |key: &str| {
        let release = release?;
        let accepts = match key {
            "images" | "containers" => true,
            "packages" | "abilities" | "docs" => release != "all",
            _ => false,
        };
        accepts.then(|| format!("?release={}", urlencode(release)))
    };

    html! {
        nav.local-nav aria-label="registry" data-registry-slug=(slug) {
            @for (key, href, label) in &items {
                a href=(format!("{href}{}", release_query(key).unwrap_or_default()))
                    aria-current=[(*key == active).then_some("page")] { (label) }
            }
        }
    }
}

/// Renders numbered page links, or nothing for a single page.
pub(crate) fn pager_nav(pager: Pager, path: &str, query: &str) -> Html {
    // `Pager::nav` escapes the path and query itself.
    Html::from_already_escaped(pager.nav(path, query))
}

/// Encodes the present parameters as a query string without a leading `?`.
pub(crate) fn query_string(parameters: &[(&str, Option<&str>)]) -> String {
    parameters
        .iter()
        .filter_map(|(name, value)| value.map(|value| format!("{name}={}", urlencode(value))))
        .collect::<Vec<_>>()
        .join("&")
}

/// Renders the link that removes every filter but keeps the viewed release.
pub(crate) fn clear_link(path: &str, release: Option<&str>) -> Html {
    let release = release.filter(|value| !value.is_empty());
    let href = match release {
        Some(release) => format!("{path}?release={}", urlencode(release)),
        None => path.to_string(),
    };
    html! { a href=(href) { "Clear filters" } }
}

/// Renders hidden inputs that carry state through a GET form.
pub(crate) fn hidden_inputs(values: &[(&str, &str)]) -> Html {
    html! {
        @for (name, value) in values { input type="hidden" name=(name) value=(value); }
    }
}

/// Renders a filter menu whose first choice applies no filter.
pub(crate) fn catalog_select(
    name: &str,
    label: &str,
    all_label: &str,
    values: &[(String, String)],
    current: Option<&str>,
) -> Html {
    html! {
        label {
            (label)
            select name=(name) {
                option value="" { (all_label) }
                @for (value, label) in values {
                    option value=(value) selected[current == Some(value.as_str())] { (label) }
                }
            }
        }
    }
}

/// Renders a command or configuration snippet with a copy button.
///
/// Unlike [`ui::copyable`](crate::web::console::manage::ui::copyable), line
/// breaks are kept.
pub(crate) fn command(label: &str, text: &str) -> Html {
    html! {
        div.command {
            pre tabindex="0" aria-label=(label) { (text) }
            button.copy type="button" data-copy=(text) aria-label=(format!("Copy {label}")) { "Copy" }
        }
    }
}

/// Renders a shortened hash whose full value can be copied.
pub(crate) fn hash(value: &str) -> Html {
    // The builder escapes the value and only adds fixed markup.
    Html::from_already_escaped(render::hash_value(value))
}

/// Renders a shortened hash that links to `href`.
pub(super) fn hash_link(value: &str, href: &str) -> Html {
    Html::from_already_escaped(render::hash_value_link(value, href))
}

/// Renders a full machine value beside a copy button without truncating it.
pub(super) fn copy_inline(value: &str, label: &str) -> Html {
    html! {
        span.hash {
            code { (value) }
            button.copy type="button" data-copy=(value) aria-label=(label) { "Copy" }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn navigation_keeps_a_release_only_where_the_page_accepts_it() {
        let exact = registry_nav_at_release("demo", "docs", Some("1.0")).into_string();
        assert!(exact.contains("data-registry-slug=\"demo\""));
        assert!(exact.contains("href=\"/demo/-/packages?release=1.0\""));
        assert!(exact.contains("href=\"/demo/-/channels\""));
        assert!(exact.contains("aria-current=\"page\">Docs"));

        let all = registry_nav_at_release("demo", "images", Some("all")).into_string();
        assert!(all.contains("href=\"/demo/-/containers?release=all\""));
        assert!(all.contains("href=\"/demo/-/packages\""));
    }

    #[test]
    fn snippets_escape_their_text_and_copy_value() {
        let html = command("setup", "echo \"<x>\"\nnext").into_string();
        assert!(html.contains("echo &quot;&lt;x&gt;&quot;\nnext"));
        assert!(!html.contains("<x>"));
    }

    #[test]
    fn absent_parameters_are_left_out_of_queries() {
        assert_eq!(
            query_string(&[("q", Some("a b")), ("format", None), ("release", Some("1"))]),
            "q=a+b&release=1"
        );
    }
}
