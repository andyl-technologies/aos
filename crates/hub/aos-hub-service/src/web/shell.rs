//! The page shell shared by public, account, and management pages.
//!
//! [`Document`] renders the complete HTML document: site identity, primary
//! navigation, search, breadcrumbs, an optional scope sidebar, the main content,
//! and the footer that exposes index state. Every page uses it, so signing in
//! or opening settings never feels like moving to a different application.
//!
//! Markup carries no inline script or style, which lets every page keep the
//! strict `default-src 'self'` content policy.

use aos_hub_ui::{
    AUTHENTICATED_PRIMARY_NAVIGATION, ConsoleRoute, ConsoleScope, navigation_icon_path,
};
use maud::{DOCTYPE, Html, html};

use super::console_render::{
    SessionIndicator, StateLine, app_version, effective_brand, site_chrome_snapshot,
};

/// Everything the shell needs to render one document.
pub(crate) struct Document<'a> {
    /// Page name for the browser tab.
    pub(crate) title: &'a str,
    /// Trail of `(href, label)`; an empty href renders unlinked.
    pub(crate) crumbs: &'a [(String, String)],
    /// Scope navigation shown beside the content.
    pub(crate) sidebar: Option<Html>,
    /// Main content.
    pub(crate) body: Html,
    /// Footer state.
    pub(crate) state: &'a StateLine,
    /// Signed-in identity.
    pub(crate) session: &'a SessionIndicator,
    /// Outcome of the change that led here.
    pub(crate) flash: Option<&'a str>,
    /// Form token of the session, for scripts that exchange it for a bearer at
    /// `/-/auth/session-token`.
    pub(crate) csrf: Option<&'a str>,
}

impl Document<'_> {
    /// Renders the complete document.
    pub(crate) fn render(&self) -> String {
        let version = super::assets::asset_version();
        let brand = Some(effective_brand())
            .filter(|brand| !brand.is_empty())
            .unwrap_or_else(|| "AOS Hub".to_string());
        let chrome = site_chrome_snapshot();
        let managed = self.sidebar.is_some();

        html! {
            (DOCTYPE)
            html lang="en" {
                head {
                    meta charset="utf-8";
                    meta name="viewport" content="width=device-width, initial-scale=1";
                    @if let Some(csrf) = self.csrf { meta name="aos-session-csrf" content=(csrf); }
                    title { (self.title) " — " (brand) }
                    script src=(format!("/_assets/theme.js?v={version}")) {}
                    link rel="stylesheet" href=(format!("/_assets/style.css?v={version}"));
                    link rel="stylesheet" href=(format!("/_assets/hub.css?v={version}"));
                    script src=(format!("/_assets/app.js?v={version}")) defer {}
                    script src=(format!("/_assets/hub.js?v={version}")) defer {}
                }
                body.managed[managed] {
                    a.skip-link href="#main-content" { "Skip to content" }
                    (self.header(&brand, &chrome.tagline))
                    @if !chrome.announcement.is_empty() { div.announce { (chrome.announcement) } }
                    div.hub-frame {
                        @if let Some(sidebar) = &self.sidebar { (sidebar) }
                        main id="main-content" tabindex="-1" {
                            @if let Some(message) = self.flash {
                                div.flash role="status" data-flash {
                                    span aria-hidden="true" { "✓" } " " (message)
                                }
                            }
                            (self.body)
                        }
                    }
                    (self.footer(&chrome.tos_url, &chrome.privacy_url, &chrome.support_url))
                    (palette())
                }
            }
        }
        .into_string()
    }

    fn header(&self, brand: &str, tagline: &str) -> Html {
        let signed_in = self.session.email.as_deref();
        html! {
            header.masthead.hub-top {
                div.hub-bar {
                    div.hub-identity {
                        a.brand href="/" { (brand) }
                        @if !tagline.is_empty() { span.tagline { (tagline) } }
                    }
                    nav.hub-primary aria-label="Main" { (primary_links(signed_in.is_some())) }
                    div.hub-tools {
                        button.hub-search type="button" data-palette-open hidden {
                            span { "Search" } kbd { "/" }
                        }
                        a.hub-search href="/-/search" data-palette-fallback { "Search" }
                        details.hub-menu {
                            summary aria-label="Account and navigation" {
                                @match signed_in {
                                    Some(email) => span.avatar aria-hidden="true" { (initial(email)) },
                                    None => span.avatar aria-hidden="true" { "☰" },
                                }
                            }
                            nav.hub-menu-card aria-label="Account" {
                                @if let Some(email) = signed_in { p.hub-who { "Signed in as " strong { (email) } } }
                                div.hub-menu-primary { (primary_links(signed_in.is_some())) }
                                @if signed_in.is_some() {
                                    a href="/-/account" { (icon("/-/account")) "Your account" }
                                    a href="/logout" { (icon("/logout")) "Sign out" }
                                } @else {
                                    a href="/login" { (icon("/login")) "Sign in" }
                                }
                                button.theme-toggle type="button" data-theme-toggle {
                                    "Theme: "
                                    span data-theme-label="system" { "System" }
                                    span data-theme-label="light" { "Light" }
                                    span data-theme-label="dark" { "Dark" }
                                }
                            }
                        }
                    }
                }
                @if !self.crumbs.is_empty() {
                    nav.crumbs aria-label="Breadcrumb" {
                        ol {
                            @for (index, (href, label)) in self.crumbs.iter().enumerate() {
                                @let current = (index + 1 == self.crumbs.len()).then_some("page");
                                li {
                                    @if href.is_empty() { span aria-current=[current] { (label) } }
                                    @else { a href=(href) aria-current=[current] { (label) } }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    fn footer(&self, terms: &str, privacy: &str, support: &str) -> Html {
        let commit = self
            .state
            .surface_commit
            .as_deref()
            .map(|commit| commit.chars().take(12).collect::<String>());
        let index_state = self
            .state
            .state
            .as_deref()
            .filter(|state| *state != "fresh");
        html! {
            footer.statline {
                @if let Some(commit) = commit { span { "surface " code { (commit) } } }
                @if let Some(at) = self.state.indexed_at.filter(|at| *at > 0) {
                    span { "indexed " (super::console::manage::ui::time(at)) }
                }
                @if let Some(state) = index_state { span { "index state: " (state) } }
                span { (app_version()) }
                @if let Some(started) = self.state.started {
                    // The Worker clock only advances across I/O, so zero means
                    // "too fast to measure", not "not measured".
                    @let elapsed = started.elapsed().as_millis();
                    span { "rendered " @if elapsed == 0 { "<1ms" } @else { (elapsed) "ms" } }
                }
                span.footer-links {
                    @for (label, url) in [("Terms", terms), ("Privacy", privacy), ("Support", support)] {
                        // An administrator-entered link must not become script.
                        @if url.starts_with("https://") || url.starts_with("http://") {
                            a href=(url) { (label) } " "
                        }
                    }
                }
            }
        }
    }
}

fn primary_links(signed_in: bool) -> Html {
    html! {
        @if signed_in {
            // The account link lives in the account menu.
            @for item in AUTHENTICATED_PRIMARY_NAVIGATION.iter().filter(|item| item.href != "/-/account") {
                a href=(item.href) data-primary { (icon(item.href)) (capitalize(item.label)) }
            }
        } @else {
            a href="/" data-primary { (icon("/")) "Registries" }
        }
    }
}

fn icon(href: &str) -> Html {
    html! {
        svg.menu-icon viewBox="0 0 24 24" aria-hidden="true" { path d=(navigation_icon_path(href)); }
    }
}

fn initial(email: &str) -> String {
    email.chars().take(1).flat_map(char::to_uppercase).collect()
}

fn capitalize(label: &str) -> String {
    let mut characters = label.chars();
    characters.next().map_or_else(String::new, |first| {
        first.to_uppercase().chain(characters).collect()
    })
}

/// Renders the search dialog that `hub.js` opens with `/` or Command-K.
fn palette() -> Html {
    html! {
        dialog.palette id="palette" aria-label="Search" {
            form method="get" action="/-/search" role="search" {
                input.input type="search" name="q" autocomplete="off" spellcheck="false"
                    placeholder="Search packages, registries, and settings"
                    role="combobox" aria-expanded="false" aria-controls="palette-results"
                    aria-autocomplete="list" aria-label="Search" data-palette-input;
            }
            ul id="palette-results" role="listbox" aria-label="Results" {}
            p.dim data-palette-hint { "Use the arrow keys to move and Enter to open." }
        }
    }
}

/// Builds the breadcrumb trail for a management page.
pub(crate) fn management_crumbs(route: &ConsoleRoute) -> Vec<(String, String)> {
    let mut crumbs = Vec::new();
    match &route.scope {
        ConsoleScope::Instance => {
            crumbs.push((route.base_path.clone(), "Instance settings".to_string()));
        }
        ConsoleScope::Organizations => {
            crumbs.push((route.base_path.clone(), "Organizations".to_string()));
        }
        ConsoleScope::Caches => {
            crumbs.push((route.base_path.clone(), "Caches".to_string()));
        }
        ConsoleScope::Organization { slug } => {
            crumbs.push(("/-/orgs".to_string(), "Organizations".to_string()));
            crumbs.push((route.base_path.clone(), slug.clone()));
        }
        ConsoleScope::Registry { path } => {
            push_owner(&mut crumbs, path);
            let name = path.split_once('/').map_or(path.as_str(), |(_, name)| name);
            crumbs.push((format!("/{path}"), name.to_string()));
            crumbs.push((route.base_path.clone(), "Settings".to_string()));
        }
        ConsoleScope::Cache { path } => {
            push_owner(&mut crumbs, path);
            let name = path.split_once('/').map_or(path.as_str(), |(_, name)| name);
            crumbs.push((route.base_path.clone(), name.to_string()));
        }
    }
    if route.page.key != "overview" {
        crumbs.push((route.href(route.page), route.page.label.to_string()));
    }
    crumbs
}

fn push_owner(crumbs: &mut Vec<(String, String)>, path: &str) {
    if let Some((organization, _)) = path.split_once('/') {
        crumbs.push((format!("/-/org/{organization}"), organization.to_string()));
    }
}

/// Renders scope navigation limited to pages the viewer can open.
pub(crate) fn management_sidebar(route: &ConsoleRoute, permissions: &[String]) -> Html {
    let pages = route.visible_navigation(permissions);
    let mut groups: Vec<&str> = Vec::new();
    for page in &pages {
        if !groups.contains(&page.group) {
            groups.push(page.group);
        }
    }
    let (kind, name) = match &route.scope {
        ConsoleScope::Instance => ("Instance", "Settings"),
        ConsoleScope::Organizations => ("Hub", "Organizations"),
        ConsoleScope::Caches => ("Hub", "Caches"),
        ConsoleScope::Organization { slug } => ("Organization", slug.as_str()),
        ConsoleScope::Registry { path } => ("Registry", path.as_str()),
        ConsoleScope::Cache { path } => ("Cache", path.as_str()),
    };
    // A creation page has no entry of its own, so mark its inventory instead.
    let selected = route
        .page
        .key
        .strip_suffix("-new")
        .unwrap_or(route.page.key);

    html! {
        aside.hub-side {
            details open data-side-nav {
                summary { span.hub-side-kind { (kind) } span.hub-side-name { (name) } }
                nav aria-label=(format!("{kind} pages")) {
                    @if let ConsoleScope::Registry { path } = &route.scope {
                        a.hub-side-out href=(format!("/{path}")) { "View registry" }
                    }
                    @for group in groups {
                        div.hub-side-group {
                            @if !group.is_empty() { span.hub-side-label { (group) } }
                            @for page in pages.iter().filter(|page| page.group == group) {
                                a href=(route.href(page))
                                    aria-current=[(page.key == selected).then_some("page")] { (page.label) }
                            }
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn render(session: &SessionIndicator, title: &str) -> String {
        Document {
            title,
            crumbs: &[],
            sidebar: None,
            body: html! {},
            state: &StateLine::default(),
            session,
            flash: Some("<b>done</b>"),
            csrf: None,
        }
        .render()
    }

    #[test]
    fn documents_escape_text_and_stay_within_the_content_policy() {
        let page = render(&SessionIndicator::signed_in("a@example.com"), "<script>");
        assert!(!page.contains("<title><script>"));
        assert!(!page.contains("<b>done</b>"));
        assert!(!page.contains(" style="));
        assert!(!page.contains("onclick"));
        assert!(!page.contains("<script>"));
    }

    #[test]
    fn anonymous_visitors_are_not_sent_to_pages_that_need_an_account() {
        let page = render(&SessionIndicator::anonymous(), "Home");
        assert!(!page.contains("/-/orgs"));
        assert!(!page.contains("/-/caches"));
        assert!(page.contains("href=\"/login\""));
    }

    #[test]
    fn navigation_lists_only_permitted_pages_and_marks_the_inventory() {
        let route = ConsoleRoute::resolve("/-/org/acme/registries/new").expect("route");
        let page = management_sidebar(&route, &["read".to_string()]).into_string();
        assert!(page.contains("href=\"/-/org/acme/registries\" aria-current=\"page\""));
        assert!(!page.contains("/-/org/acme/danger"));
    }
}
