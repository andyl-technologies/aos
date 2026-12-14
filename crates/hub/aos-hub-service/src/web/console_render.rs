//! Transport-neutral HTML rendering for browser authentication and account security.
//!
//! The retained ceremony pages and their shared chrome are pure string-building
//! over the `aos.hub.v1` read shapes ([`aos_hub_db::db`] record types) and the
//! callers' explicitly-passed identity, so the module is **transport- and
//! task-local-free**: the signed-in email, the per-session CSRF token, and the
//! masthead brand are all passed in through the process-wide editable site
//! chrome, never a tokio task-local, and the module compiles to
//! `wasm32-unknown-unknown` (no `axum` server, no `tokio`, no `std::fs`).
//!
//! # Module map
//!
//! - The chrome — [`page_with_session`], [`StateLine`], [`SessionIndicator`],
//!   [`Pager`], [`csrf_field`], [`ago`], and [`urlencode`] — is the
//!   shared layout for retained identity pages.
//! - Login, account, invitation, and device-approval builders each return a
//!   complete document.
//!
//! The pure primitives ([`escape`], [`crate::web::render::table`],
//! [`crate::web::render::human_size`], [`crate::web::render::key_fingerprint`]) live in
//! [`crate::web::render`] and are re-used here so the console and the shared
//! browse surface render byte-identically.

use aos_hub_model::clock::Instant;
use std::fmt::Write as _;
use std::sync::{OnceLock, RwLock};

use crate::web::render::authenticated_navigation;
use crate::web::render::escape;
use crate::web::render::masthead;
use crate::web::render::table as render_table;
use aos_hub_db::db::ChannelSummary;
use aos_hub_db::db::WebauthnCredentialRecord;
use aos_hub_model::domain::Permission;

/// Items per page for the console's paginated lists (orgs, members, tokens,
/// keys, audit). Mirrors the browse tier's list size so both paginate alike.
pub const LIST_PER_PAGE: usize = 50;

// -- brand + app version chrome --------------------------------------------

/// The footer application label, e.g. `"aos-hub 0.1.0"`.
///
/// Set once at startup via [`set_app_version`]; defaults to this crate's own
/// `aos-hub <version>` string so the native hub's footer is unchanged
/// when the hub does not override it (the hub and core share a version).
static APP_VERSION: OnceLock<String> = OnceLock::new();

/// Editable, database-backed site chrome.
///
/// An instance admin's edit takes effect immediately for the serving process.
/// Native startup and settings applies refresh it from `instance_config`.
/// Worker browser requests reload it because other isolates may have saved
/// settings since this request shard was initialized.
#[derive(Default)]
struct SiteChrome {
    title: Option<String>,
    tagline: Option<String>,
    announcement: Option<String>,
    tos_url: Option<String>,
    privacy_url: Option<String>,
    support_url: Option<String>,
}

/// Browser-safe values needed to render the shared site chrome in the CSR shell.
#[derive(Clone, Debug, Default)]
pub(crate) struct SiteChromeSnapshot {
    /// Configured masthead tagline.
    pub(crate) tagline: String,
    /// Configured global announcement.
    pub(crate) announcement: String,
    /// Configured terms-of-service URL.
    pub(crate) tos_url: String,
    /// Configured privacy-policy URL.
    pub(crate) privacy_url: String,
    /// Configured support URL.
    pub(crate) support_url: String,
}

static SITE_CHROME: RwLock<SiteChrome> = RwLock::new(SiteChrome {
    title: None,
    tagline: None,
    announcement: None,
    tos_url: None,
    privacy_url: None,
    support_url: None,
});

/// Sets the editable site chrome (title, tagline, announcement, footer links).
///
/// Called at startup to seed from `instance_config`, and on a branding save so
/// the change is live without a restart. A poisoned lock is recovered (the
/// chrome is advisory presentation state, never a correctness invariant).
pub fn set_site_chrome(
    title: Option<&str>,
    tagline: Option<&str>,
    announcement: Option<&str>,
    tos_url: Option<&str>,
    privacy_url: Option<&str>,
    support_url: Option<&str>,
) {
    let mut chrome = SITE_CHROME.write().unwrap_or_else(|e| e.into_inner());
    *chrome = SiteChrome {
        title: title.map(str::to_string),
        tagline: tagline.map(str::to_string),
        announcement: announcement.map(str::to_string),
        tos_url: tos_url.map(str::to_string),
        privacy_url: privacy_url.map(str::to_string),
        support_url: support_url.map(str::to_string),
    };
}

/// Refreshes all shared presentation settings from one database snapshot.
pub fn apply_instance_settings(settings: &aos_hub_db::db::InstanceSettings) {
    set_site_chrome(
        settings.site_title.as_deref(),
        settings.tagline.as_deref(),
        settings.announcement.as_deref(),
        settings.tos_url.as_deref(),
        settings.privacy_url.as_deref(),
        settings.support_url.as_deref(),
    );
    set_caches_public(settings.caches_public);
}

/// The configured tagline (empty when unset) — a short dim subtitle beside the
/// masthead brand.
fn site_tagline() -> String {
    let chrome = SITE_CHROME.read().unwrap_or_else(|e| e.into_inner());
    chrome.tagline.clone().unwrap_or_default()
}

/// Returns the effective masthead brand from editable instance settings.
pub(crate) fn effective_brand() -> String {
    let chrome = SITE_CHROME.read().unwrap_or_else(|e| e.into_inner());
    chrome.title.clone().unwrap_or_default()
}

/// Returns the editable chrome values consumed by the browser application shell.
pub(crate) fn site_chrome_snapshot() -> SiteChromeSnapshot {
    let chrome = SITE_CHROME.read().unwrap_or_else(|e| e.into_inner());
    SiteChromeSnapshot {
        tagline: chrome.tagline.clone().unwrap_or_default(),
        announcement: chrome.announcement.clone().unwrap_or_default(),
        tos_url: chrome.tos_url.clone().unwrap_or_default(),
        privacy_url: chrome.privacy_url.clone().unwrap_or_default(),
        support_url: chrome.support_url.clone().unwrap_or_default(),
    }
}

/// The announcement-banner HTML (empty when no banner is set).
fn announcement_html() -> String {
    let chrome = SITE_CHROME.read().unwrap_or_else(|e| e.into_inner());
    match &chrome.announcement {
        Some(a) if !a.is_empty() => {
            format!("<div class=\"announce\">{}</div>\n", escape(a))
        }
        _ => String::new(),
    }
}

/// Formats footer legal/contact links, keeping only `http://` and `https://` URLs.
fn footer_links_for_urls(
    tos_url: Option<&str>,
    privacy_url: Option<&str>,
    support_url: Option<&str>,
) -> String {
    let mut links = Vec::new();
    for (label, url) in [
        ("terms", tos_url),
        ("privacy", privacy_url),
        ("support", support_url),
    ] {
        if let Some(u) = url
            && (u.starts_with("http://") || u.starts_with("https://"))
        {
            links.push(format!("<a href=\"{}\">{}</a>", escape(u), label));
        }
    }
    if links.is_empty() {
        String::new()
    } else {
        format!("<span class=\"footer-links\">{}</span>", links.join(" · "))
    }
}

/// The footer legal/contact links HTML (empty when none are set).
fn footer_links_html() -> String {
    let chrome = SITE_CHROME.read().unwrap_or_else(|e| e.into_inner());
    footer_links_for_urls(
        chrome.tos_url.as_deref(),
        chrome.privacy_url.as_deref(),
        chrome.support_url.as_deref(),
    )
}

/// Whether the binary-caches surface (the masthead **caches** tab, the global
/// caches list, and direct cache pages) is visible to **logged-out** visitors.
///
/// Seeded from the `caches_public` instance setting (default `false`: caches are
/// a signed-in-only surface). Like [`SITE_CHROME`], a mutable cell so an admin's
/// change takes effect immediately for the serving process. Signed-in users
/// always see caches regardless of this flag.
static CACHES_PUBLIC: RwLock<bool> = RwLock::new(false);

/// Sets whether the caches surface is visible to anonymous visitors (the
/// `caches_public` instance setting). Seeded at startup and updated on save.
pub fn set_caches_public(public: bool) {
    *CACHES_PUBLIC.write().unwrap_or_else(|e| e.into_inner()) = public;
}

/// Whether the caches surface is shown to logged-out visitors.
#[must_use]
pub fn caches_public() -> bool {
    *CACHES_PUBLIC.read().unwrap_or_else(|e| e.into_inner())
}

/// Set the footer application label once, at startup.
///
/// The deploying shell (native hub or Worker) passes its own
/// `<name> <version>` string so the footer reflects the serving binary. A no-op
/// after the first call.
pub fn set_app_version(label: impl Into<String>) {
    let _ = APP_VERSION.set(label.into());
}

/// The footer application label, defaulting to `aos-hub <version>`.
#[must_use]
pub(crate) fn app_version() -> &'static str {
    APP_VERSION
        .get()
        .map(String::as_str)
        .unwrap_or(concat!("aos-hub ", env!("CARGO_PKG_VERSION")))
}

/// The `<title>` text: `"<page> — <brand>"`, or `"<page> — AOS Hub"`
/// when no brand is configured.
fn page_title(brand: &str, title: &str) -> String {
    if brand.is_empty() {
        format!("{} — AOS Hub", escape(title))
    } else {
        format!("{} — {}", escape(title), escape(brand))
    }
}

/// The hidden CSRF synchronizer field every console `POST` form embeds.
///
/// `token` is the value from [`mint_csrf_token`](crate::web::csrf::mint_csrf_token)
/// for the current session; the
/// `POST` handler verifies it with
/// [`connect_or_csrf_ok`](crate::web::csrf::connect_or_csrf_ok) and rejects a
/// mismatch with `403`.
#[must_use]
pub fn csrf_field(token: &str) -> String {
    format!(
        "<input type=\"hidden\" name=\"csrf\" value=\"{}\">",
        escape(token)
    )
}

/// A session indicator for the signed-in `email`.
fn indicator(email: &str) -> SessionIndicator {
    SessionIndicator::signed_in(email)
}

// -- state line + session indicator ----------------------------------------

/// Data for the footer state line ("expose state" — every page carries
/// the surface commit, index freshness, render time, and hub version).
#[derive(Debug, Default, Clone)]
pub struct StateLine {
    /// Indexed surface commit (short form is rendered).
    pub surface_commit: Option<String>,
    /// Unix time of the last successful index.
    pub indexed_at: Option<i64>,
    /// Index state when not `fresh`.
    pub state: Option<String>,
    /// Handler entry time; when set, the footer shows "rendered NNms".
    pub started: Option<Instant>,
}

impl StateLine {
    /// A state line that only carries the render-time clock.
    #[must_use]
    pub fn timed(started: Instant) -> Self {
        Self {
            started: Some(started),
            ..Self::default()
        }
    }
}

/// The masthead session indicator: the logged-in email plus a logout link,
/// or a "log in" link for an anonymous visitor.
///
/// Passed to [`page_with_session`] so every authenticated identity page shows
/// who is signed in (the masthead "[log in]" affordance). `None` renders the
/// anonymous indicator; the browse pages pass `None` and remain unchanged.
#[derive(Debug, Default, Clone)]
pub struct SessionIndicator {
    /// The signed-in user's email, or `None` when anonymous.
    pub email: Option<String>,
}

impl SessionIndicator {
    /// A session indicator for the signed-in user `email`.
    #[must_use]
    pub fn signed_in(email: impl Into<String>) -> Self {
        Self {
            email: Some(email.into()),
        }
    }

    /// The anonymous session indicator (the home + log-in masthead).
    #[must_use]
    pub fn anonymous() -> Self {
        Self { email: None }
    }

    /// Renders the indicator as the right-hand masthead HTML fragment.
    ///
    /// It always leads with a "registries" home link (so there is always a
    /// way back to the instance home). When signed in it continues as the
    /// primary navigation — the caller's organizations and account profile
    /// (the entry points to all management pages) plus the email and a
    /// log-out link; when anonymous it is the home link plus log-in.
    fn render(&self) -> String {
        match &self.email {
            Some(email) => format!(
                "<nav class=\"session\" aria-label=\"Account navigation\">\
                 {}<span class=\"who\">{}</span>\
                 <a href=\"/logout\">log out</a></nav>",
                authenticated_navigation(),
                escape(email),
            ),
            // `/-/caches` is an authenticated management shell route, so do not
            // advertise it to anonymous visitors and send them into a login loop.
            None => "<nav class=\"session\" aria-label=\"Account navigation\">\
                 <a href=\"/\">registries</a>\
                 <a class=\"session-action\" href=\"/login\">log in</a></nav>"
                .to_string(),
        }
    }
}

/// Renders a non-mutating logout confirmation with a CSRF-protected POST.
#[must_use]
pub fn logout_page(email: &str, csrf: &str, started: Instant) -> String {
    let body = format!(
        "<h1>Log out</h1>\n<p>End the current Hub session?</p>\n<form class=\"console\" method=\"post\" action=\"/logout\">{}<button>log out</button></form>\n",
        csrf_field(csrf),
    );
    page_with_session(
        "log out",
        &[(String::new(), "log out".to_string())],
        &body,
        &StateLine::timed(started),
        &indicator(email),
    )
}

/// Render a complete page, threading a masthead session indicator.
///
/// `crumbs` is the masthead trail as `(href, label)` pairs; the final crumb
/// should be the current page (empty href renders unlinked). `session` renders
/// on the right of the masthead — the signed-in email and a logout link, or the
/// anonymous "log in" link. The configured site brand leads the masthead when
/// configured; the footer carries the surface commit, index freshness, the app
/// version, and the render time.
#[must_use]
pub fn page_with_session(
    title: &str,
    crumbs: &[(String, String)],
    body: &str,
    state: &StateLine,
    session: &SessionIndicator,
) -> String {
    let mut statline = String::new();
    if let Some(commit) = &state.surface_commit {
        let short: String = commit.chars().take(12).collect();
        let _ = write!(statline, "surface {}", escape(&short));
    }
    if let Some(at) = state.indexed_at {
        if !statline.is_empty() {
            statline.push_str(" · ");
        }
        let _ = write!(statline, "indexed at unix {at}");
    }
    if let Some(s) = &state.state
        && s != "fresh"
    {
        if !statline.is_empty() {
            statline.push_str(" · ");
        }
        let _ = write!(statline, "index state: {}", escape(s));
    }
    if !statline.is_empty() {
        statline.push_str(" · ");
    }
    statline.push_str(app_version());
    if let Some(started) = state.started {
        // A page that does no I/O renders in sub-millisecond time — and on the
        // Cloudflare Worker the wall clock (`Date.now()`) only advances across
        // I/O, so an I/O-free page always measures exactly 0. Render that as
        // "<1ms" so the footer reads as "instant" rather than looking broken.
        let ms = started.elapsed().as_millis();
        if ms == 0 {
            statline.push_str(" · rendered <1ms");
        } else {
            let _ = write!(statline, " · rendered {ms}ms");
        }
    }

    // The brand is operator-configurable through instance settings.
    let brand = effective_brand();
    let header = masthead(&brand, &site_tagline(), crumbs, &session.render());
    let page_title = page_title(&brand, title);
    // The announcement banner (when set) sits above the content on every page;
    // the footer carries the configured legal/contact links beside the statline.
    let announcement = announcement_html();
    let footer_links = footer_links_html();

    format!(
        "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n\
         <title>{page_title}</title>\n\
         <script src=\"/_assets/theme.js?v={ver}\"></script>\n\
         <link rel=\"stylesheet\" href=\"/_assets/style.css?v={ver}\">\n\
         <script src=\"/_assets/app.js?v={ver}\" defer></script>\n</head>\n<body>\n\
         <a class=\"skip-link\" href=\"#main-content\">Skip to content</a>\
         {header}\n\
         {announcement}\
         <main id=\"main-content\">\n{body}\n</main>\n\
         <footer class=\"statline\">{statline}{footer_links}\
         <button class=\"theme-toggle\" type=\"button\" data-theme-toggle \
         title=\"Switch theme: system, light, dark\">Theme: \
         <span data-theme-label=\"system\">System</span>\
         <span data-theme-label=\"light\">Light</span>\
         <span data-theme-label=\"dark\">Dark</span></button></footer>\n</body>\n</html>\n",
        ver = crate::web::assets::asset_version(),
    )
}

// -- table variants + small primitives -------------------------------------

/// Renders a semantic table in a keyboard-accessible horizontal scroll region.
///
/// Delegates to [`crate::web::render::table`], which already emits the
/// `.table-scroll` focusable region, accessible `<caption>`, and `<th scope="col">`.
fn table(headers: &[&str], rows: &[Vec<String>]) -> String {
    render_table(headers, rows)
}

/// Render a table whose header cells are pre-rendered HTML.
///
/// Identical to `table` but each header is inserted into its `<th>` as-is
/// (not escaped), so callers can embed sort links or other markup; body cells
/// follow the same as-is contract as `table`.
#[must_use]
pub fn table_raw_headers(headers: &[String], rows: &[Vec<String>]) -> String {
    let mut out = String::from(
        "<div class=\"table-scroll\" role=\"region\" aria-label=\"Scrollable sortable data table\" tabindex=\"0\"><table>\n<caption class=\"visually-hidden\">Sortable data table</caption><thead><tr>",
    );
    for header in headers {
        let _ = write!(out, "<th scope=\"col\">{header}</th>");
    }
    out.push_str("</tr></thead>\n<tbody>\n");
    for row in rows {
        out.push_str("<tr>");
        for cell in row {
            let _ = write!(out, "<td>{cell}</td>");
        }
        out.push_str("</tr>\n");
    }
    out.push_str("</tbody>\n</table></div>\n");
    out
}

/// Render a table tagged for the live-search enhancement (`search.js`).
///
/// Identical to `table` but adds `data-live-list` and a `data-live-noun`
/// so the client script can filter the `<tbody>` rows in place; `noun` is
/// the plural label shown in the result count ("registries", "packages").
#[must_use]
pub fn live_table(headers: &[&str], rows: &[Vec<String>], noun: &str) -> String {
    let plain = table(headers, rows);
    plain.replacen(
        "<table>",
        &format!("<table data-live-list data-live-noun=\"{}\">", escape(noun)),
        1,
    )
}

/// Percent-encode a string for safe inclusion in a URL query value.
#[must_use]
pub fn urlencode(text: &str) -> String {
    url::form_urlencoded::byte_serialize(text.as_bytes()).collect()
}

/// Render a solid horizontal progress meter filled to `percent` (0–100).
///
/// A bordered track with a fill element whose width is a `pct-N` class (CSS,
/// in 5% steps) rather than an inline `style="width:…"` — the strict
/// `default-src 'self'` CSP forbids inline styles. Drawing the bar as a styled
/// box rather than repeated block glyphs avoids the hairline gaps that
/// `█`-tiling leaves between cells.
#[must_use]
pub fn meter(percent: usize) -> String {
    let pct = (percent.min(100) + 2) / 5 * 5; // nearest 5%
    format!("<span class=\"meter\"><span class=\"meter-fill pct-{pct}\"></span></span>")
}

/// Render a `<datalist id="…">` of `<option>`s for native input autocomplete.
///
/// An `<input list="id">` bound to this list gets browser-native suggestions
/// with no JavaScript. Empty values are skipped; every value is escaped.
#[must_use]
pub fn datalist(id: &str, values: &[String]) -> String {
    let mut out = format!("<datalist id=\"{}\">", escape(id));
    for value in values {
        if value.is_empty() {
            continue;
        }
        let _ = write!(out, "<option value=\"{}\">", escape(value));
    }
    out.push_str("</datalist>\n");
    out
}

/// A one-based pagination window over a list of `total` items.
///
/// Construct with [`Pager::new`], which clamps the requested page into
/// `1..=pages()`; slice the current page's items with [`Pager::slice`] and
/// render the prev/next navigation with [`Pager::nav`]. The same type backs
/// every paginated list (registries, organizations, packages, audit) so they
/// share one off-by-one-free implementation and one look.
///
/// ```no_run
/// use aos_hub_service::web::console_render::Pager;
/// let items: Vec<u32> = (0..250).collect();
/// let pager = Pager::new(2, 100, items.len());
/// assert_eq!(pager.page(), 2);
/// assert_eq!(pager.pages(), 3);
/// assert_eq!(pager.slice(&items).len(), 100);
/// ```
#[derive(Debug, Clone, Copy)]
pub struct Pager {
    page: usize,
    per_page: usize,
    total: usize,
}

impl Pager {
    /// Build a pager, clamping `requested_page` (1-based) into the valid
    /// range and `per_page` to at least 1.
    #[must_use]
    pub fn new(requested_page: usize, per_page: usize, total: usize) -> Self {
        let per_page = per_page.max(1);
        let pages = total.div_ceil(per_page).max(1);
        let page = requested_page.max(1).min(pages);
        Self {
            page,
            per_page,
            total,
        }
    }

    /// The clamped, 1-based current page.
    #[must_use]
    pub fn page(self) -> usize {
        self.page
    }

    /// The total number of pages (at least 1, even when `total` is 0).
    #[must_use]
    pub fn pages(self) -> usize {
        self.total.div_ceil(self.per_page).max(1)
    }

    /// The current page's half-open item range `start..end`.
    #[must_use]
    pub fn range(self) -> (usize, usize) {
        let start = (self.page - 1) * self.per_page;
        let end = start.saturating_add(self.per_page).min(self.total);
        (start.min(self.total), end)
    }

    /// Slice `items` to the current page, tolerating a slice shorter than
    /// `total` (returns an empty slice if the window is past the end).
    #[must_use]
    pub fn slice<T>(self, items: &[T]) -> &[T] {
        let (start, end) = self.range();
        let start = start.min(items.len());
        let end = end.min(items.len());
        &items[start..end]
    }

    /// Render the `‹ first · prev · page N of M · next · last ›` navigation,
    /// or an empty string when there is only one page.
    ///
    /// `path` is the page's own path; `query` is the already-encoded query
    /// string to preserve across navigation (search terms, sort, facets),
    /// without a leading `?`/`&` and without any `page=` pair — empty when
    /// there is nothing to preserve. Each link appends `page=N`.
    #[must_use]
    pub fn nav(self, path: &str, query: &str) -> String {
        self.nav_with(path, query, "page")
    }

    /// Like [`Pager::nav`] but with a custom page-parameter name, so several
    /// independent paginators can coexist on one page (e.g. a dashboard's
    /// `members_page` and `registries_page`).
    #[must_use]
    pub fn nav_with(self, path: &str, query: &str, page_param: &str) -> String {
        let pages = self.pages();
        if pages <= 1 {
            return String::new();
        }
        let href = |n: usize| -> String {
            let raw = if query.is_empty() {
                format!("{path}?{page_param}={n}")
            } else {
                format!("{path}?{query}&{page_param}={n}")
            };
            escape(&raw)
        };
        let mut out = String::from("<p class=\"pager\">");
        if self.page > 1 {
            let _ = write!(out, "<a href=\"{}\">⏮ first</a> ", href(1));
            let _ = write!(out, "<a href=\"{}\">← prev</a> ", href(self.page - 1));
        }
        let _ = write!(
            out,
            "<span class=\"of\">page {} of {pages}</span>",
            self.page
        );
        if self.page < pages {
            let _ = write!(out, " <a href=\"{}\">next →</a>", href(self.page + 1));
            let _ = write!(out, " <a href=\"{}\">last ⏭</a>", href(pages));
        }
        out.push_str("</p>\n");
        out
    }
}

/// Format a Unix timestamp as a coarse relative age ("38s ago",
/// "4m ago", "3h ago", "2d ago").
///
/// Timestamps in the future (clock skew) render as "0s ago".
#[must_use]
pub fn ago(unix: i64) -> String {
    // Use the cross-platform clock: `std::time::SystemTime::now()` PANICS on the
    // Worker (wasm32 has no system clock), which would crash every page that
    // renders a relative time (e.g. the audit feed calls this per row). See
    // `aos_hub_model::clock`.
    let now = aos_hub_model::clock::now_unix_secs();
    let delta = (now - unix).max(0);
    if delta < 60 {
        format!("{delta}s ago")
    } else if delta < 3600 {
        format!("{}m ago", delta / 60)
    } else if delta < 86400 {
        format!("{}h ago", delta / 3600)
    } else {
        format!("{}d ago", delta / 86400)
    }
}

// -- partition grid (shared with the consumer channel page) -----------------

/// The glyph ramp for the 16×16 partition grid (newest release first).
const GRID_GLYPHS: [char; 6] = ['■', '▣', '▥', '▤', '▧', '▢'];

/// Assign a stable glyph index to each release in a channel, frontier-first.
fn release_glyphs(
    channel: &ChannelSummary,
) -> (Vec<String>, std::collections::BTreeMap<String, usize>) {
    let mut release_order: Vec<String> = Vec::new();
    if let Some(frontier) = &channel.frontier {
        release_order.push(frontier.clone());
    }
    for release in channel.partitions.iter().flatten() {
        if !release_order.contains(release) {
            release_order.push(release.clone());
        }
    }
    let class_for: std::collections::BTreeMap<String, usize> = release_order
        .iter()
        .enumerate()
        .map(|(i, release)| (release.clone(), i.min(GRID_GLYPHS.len() - 1)))
        .collect();
    (release_order, class_for)
}

/// Render the 16×16 partition grid as a `<pre>` block plus its legend table.
///
/// Uses the same glyph and color conventions as the consumer channel page.
/// The grid is content, not decoration.
#[must_use]
pub fn channel_grid_pre(channel: &ChannelSummary) -> String {
    let (release_order, class_for) = release_glyphs(channel);
    let mut grid = String::new();
    for row in 0..16 {
        for col in 0..16 {
            let bucket = row * 16 + col;
            let cell = match channel.partitions.get(bucket).and_then(|p| p.as_deref()) {
                Some(release) => {
                    let i = class_for
                        .get(release)
                        .copied()
                        .unwrap_or(GRID_GLYPHS.len() - 1);
                    format!("<span class=\"r{i}\">{}</span>", GRID_GLYPHS[i])
                }
                None => "<span class=\"dim\">·</span>".to_string(),
            };
            grid.push_str(&cell);
        }
        grid.push('\n');
    }
    let mut out = format!("<pre class=\"partition-grid\">{grid}</pre>\n");
    let legend_rows: Vec<Vec<String>> = release_order
        .iter()
        .map(|release| {
            let count = channel
                .partitions
                .iter()
                .flatten()
                .filter(|r| *r == release)
                .count();
            let i = class_for
                .get(release)
                .copied()
                .unwrap_or(GRID_GLYPHS.len() - 1);
            vec![
                format!("<span class=\"r{i}\">{}</span>", GRID_GLYPHS[i]),
                escape(release),
                format!("{count} partitions ({}%)", count * 100 / 256),
            ]
        })
        .collect();
    out.push_str(&table(&["glyph", "release", "coverage"], &legend_rows));
    out
}

// -- console page builders --------------------------------------------------

/// Display options for the no-JS login ceremony rendered by [`login_page`].
#[derive(Clone, Debug)]
pub struct LoginPageOptions<'a> {
    /// Inline error shown above the sign-in forms.
    pub error: Option<&'a str>,
    /// Per-request CSP nonce enabling the inline passkey sign-in button.
    pub passkey_nonce: Option<&'a str>,
    /// Validated same-origin destination carried through authentication.
    pub next: Option<&'a str>,
    /// Whether the deployment currently permits email + password sign-in.
    pub password_login_enabled: bool,
    /// Explicit `?mode=magic` bypass for optional-SSO domains.
    pub magic_mode: bool,
    /// Optional email prefill carried from an optional-SSO fallback link.
    pub email_prefill: Option<&'a str>,
    /// Masthead session indicator (signed-in when rendering an error for an
    /// already authenticated browser, anonymous otherwise).
    pub session: SessionIndicator,
}

impl Default for LoginPageOptions<'_> {
    fn default() -> Self {
        Self {
            error: None,
            passkey_nonce: None,
            next: None,
            password_login_enabled: true,
            magic_mode: false,
            email_prefill: None,
            session: SessionIndicator::default(),
        }
    }
}

/// The login page: an optional email + password form, a one-time email-link
/// form, and an optional "Sign in with a passkey" button.
///
/// `options.error` renders an inline error (e.g. a malformed address or a
/// failed password attempt). The forms `POST` anonymously — `/login/password`
/// for the password sign-in, `/login` for the magic link — and carry no CSRF
/// token because the caller is anonymous (no ambient cookie to forge against).
///
/// Up to three no-JS sign-in routes are offered side by side:
///
/// - **password** — email + password fields posting to `/login/password`,
///   hidden when `options.password_login_enabled` is `false`.
/// - **email link** — the email-only magic-link form posting to `/login`. When
///   `options.magic_mode` is `true`, a hidden `mode=magic` field bypasses the
///   optional-SSO prompt (never enforced SSO).
/// - **passkey** — only when `options.passkey_nonce` is `Some`.
#[must_use]
pub fn login_page(options: &LoginPageOptions<'_>, started: Instant) -> String {
    let mut body = String::from("<h1>Log in</h1>\n");
    if let Some(error) = options.error {
        let _ = writeln!(body, "<p class=\"bad\">{}</p>", escape(error));
    }
    let next_field = options.next.map_or_else(String::new, |path| {
        format!(
            "<input type=\"hidden\" name=\"next\" value=\"{}\">\n",
            escape(path)
        )
    });
    let email_value = options
        .email_prefill
        .map_or_else(String::new, |email| format!(" value=\"{}\"", escape(email)));
    if options.password_login_enabled && !options.magic_mode {
        let _ = write!(
            body,
            "<p class=\"dim\">Sign in with your email and password.</p>\n\
             <form class=\"console\" method=\"post\" action=\"/login/password\">\n\
             {next_field}\
             <label>email <input type=\"email\" name=\"email\" required \
             placeholder=\"you@example.com\"{email_value}></label>\n\
             <label>password <input type=\"password\" name=\"password\" required \
             autocomplete=\"current-password\"></label>\n\
             <button>sign in with password</button>\n</form>\n",
        );
    }
    let magic_intro = if options.password_login_enabled && !options.magic_mode {
        "Or have us email you a one-time sign-in link instead."
    } else {
        "Have us email you a one-time sign-in link."
    };
    let mode_field = if options.magic_mode {
        "<input type=\"hidden\" name=\"mode\" value=\"magic\">\n"
    } else {
        ""
    };
    let _ = write!(
        body,
        "<p class=\"dim\">{magic_intro}</p>\n\
         <form class=\"console\" method=\"post\" action=\"/login\">\n\
         {next_field}\
         {mode_field}\
         <label>email <input type=\"email\" name=\"email\" required \
         placeholder=\"you@example.com\"{email_value}></label>\n\
         <button>send sign-in link</button>\n</form>\n",
    );
    if let Some(nonce) = options.passkey_nonce {
        body.push_str(
            "<p class=\"dim\">Already set up a passkey?</p>\n\
             <p><button type=\"button\" id=\"passkey-login\">sign in with a passkey</button></p>\n\
             <p id=\"passkey-error\" class=\"bad\"></p>\n",
        );
        let _ = write!(body, "{}", passkey_login_script(nonce, options.next));
    }
    page_with_session(
        "log in",
        &[(String::new(), "log in".into())],
        &body,
        &StateLine::timed(started),
        &options.session,
    )
}

/// Display options for the sudo re-authentication ceremony ([`reauth_page`]).
#[derive(Clone, Debug)]
pub struct ReauthPageOptions<'a> {
    /// Signed-in account email address.
    pub email: &'a str,
    /// Per-session CSRF synchronizer token.
    pub csrf: &'a str,
    /// Validated same-origin destination after re-authentication.
    pub return_to: &'a str,
    /// Inline failure detail from a previous attempt.
    pub error: Option<&'a str>,
    /// Whether the user has a local password and password sign-in is enabled.
    pub password_enabled: bool,
    /// Per-request CSP nonce when the user has a registered passkey.
    pub passkey_nonce: Option<&'a str>,
}

/// The "confirm your identity" (sudo re-authentication) page.
///
/// The most destructive console actions (registry/org deletion, password
/// change, passkey management) require a *recently* re-authenticated session
/// (a "sudo" window). Password, passkey, magic-link, and SSO accounts can all
/// refresh sudo and return directly to `options.return_to`.
#[must_use]
pub fn reauth_page(options: &ReauthPageOptions<'_>, started: Instant) -> String {
    let mut body = String::from("<h1>Confirm your identity</h1>\n");
    body.push_str(
        "<p class=\"dim\">For your security, this action needs a recent sign-in. \
         Confirm your identity below to continue — you'll return to where you were.</p>\n",
    );
    if let Some(error) = options.error {
        let _ = writeln!(body, "<p class=\"bad\">{}</p>", escape(error));
    }
    if options.password_enabled {
        let _ = write!(
            body,
            "<form class=\"console\" method=\"post\" action=\"/-/reauth\">\n{csrf}\
             <input type=\"hidden\" name=\"return_to\" value=\"{rt}\">\n\
             <label>password <input type=\"password\" name=\"password\" required \
             autocomplete=\"current-password\"></label>\n\
             <button>confirm with password</button>\n</form>\n",
            csrf = csrf_field(options.csrf),
            rt = escape(options.return_to),
        );
    }
    if let Some(nonce) = options.passkey_nonce {
        body.push_str(
            "<p class=\"dim\">Confirm with your registered passkey.</p>\n\
             <p><button type=\"button\" id=\"passkey-login\">confirm with passkey</button></p>\n\
             <p id=\"passkey-error\" class=\"bad\"></p>\n",
        );
        let _ = write!(
            body,
            "{}",
            passkey_login_script(nonce, Some(options.return_to))
        );
    }
    let _ = write!(
        body,
        "<p class=\"dim\">Or confirm with a one-time link emailed to <code>{email}</code>.</p>\n\
         <form class=\"console\" method=\"post\" action=\"/login\">\n\
         <input type=\"hidden\" name=\"email\" value=\"{email}\">\n\
         <input type=\"hidden\" name=\"mode\" value=\"magic\">\n\
         <input type=\"hidden\" name=\"next\" value=\"{rt}\">\n\
         <button>email confirmation link</button>\n</form>\n",
        email = escape(options.email),
        rt = escape(options.return_to),
    );
    let next_q: String =
        url::form_urlencoded::byte_serialize(options.return_to.as_bytes()).collect();
    let _ = writeln!(
        body,
        "<p class=\"dim\">Using SSO? \
         <a href=\"/login?next={next_q}\">re-authenticate with your sign-in provider →</a></p>",
    );
    page_with_session(
        "confirm identity",
        &[(String::new(), "confirm identity".into())],
        &body,
        &StateLine::timed(started),
        &indicator(options.email),
    )
}

/// The "check your email" confirmation after a magic link is issued.
///
/// In dev mode the page also shows the link itself (the [`LogMailer`] does
/// not send mail), gated by `dev_link`; in production `dev_link` is `None`
/// and the operator follows the logged link.
///
/// [`LogMailer`]: crate::auth::magic::LogMailer
#[must_use]
pub fn login_sent_page(email: &str, dev_link: Option<&str>, started: Instant) -> String {
    let mut body = String::from("<h1>Check your email</h1>\n");
    let _ = writeln!(
        body,
        "<p>If <code>{}</code> has an account, a sign-in link is on its way. \
         The link expires in 15 minutes.</p>",
        escape(email),
    );
    if let Some(link) = dev_link {
        let _ = writeln!(
            body,
            "<p class=\"notice\">dev mode: <a href=\"{0}\">{0}</a></p>",
            escape(link),
        );
    }
    page_with_session(
        "check your email",
        &[(String::new(), "log in".into())],
        &body,
        &StateLine::timed(started),
        &SessionIndicator::default(),
    )
}

/// The two-step "single sign-on available" page (domain capture, not
/// enforced).
///
/// Shown after `POST /login` when the typed email's domain is captured by an
/// org that has an OIDC IdP but does *not* enforce SSO: it offers a "Sign in
/// with SSO" button (`POST /auth/sso` with the org slug — no-JS) alongside a
/// fall-back link to request a magic link. `start_url` is the
/// `/auth/oidc/start?org=…` link the GET entry point uses.
#[must_use]
pub fn login_sso_page(
    email: &str,
    org_slug: &str,
    start_url: &str,
    next: Option<&str>,
    started: Instant,
) -> String {
    let mut body = String::from("<h1>Single sign-on available</h1>\n");
    let _ = writeln!(
        body,
        "<p><code>{}</code> signs in through <strong>{}</strong>'s identity \
         provider.</p>",
        escape(email),
        escape(org_slug),
    );
    let _ = writeln!(
        body,
        "<form class=\"console\" method=\"post\" action=\"/auth/sso\">\n\
         <input type=\"hidden\" name=\"org\" value=\"{}\">\n\
         {}\
         <button>sign in with SSO</button>\n</form>",
        escape(org_slug),
        next.map_or_else(String::new, |path| format!(
            "<input type=\"hidden\" name=\"next\" value=\"{}\">",
            escape(path)
        )),
    );
    let encoded_email: String = url::form_urlencoded::byte_serialize(email.as_bytes()).collect();
    let login_fallback = next.map_or_else(
        || format!("/login?mode=magic&email={encoded_email}"),
        |path| {
            let encoded: String = url::form_urlencoded::byte_serialize(path.as_bytes()).collect();
            format!("/login?mode=magic&email={encoded_email}&next={encoded}")
        },
    );
    let _ = writeln!(
        body,
        "<p class=\"dim\">Or <a href=\"{}\">use a one-time email link</a> \
         instead. (<a href=\"{}\">direct SSO link</a>)</p>",
        escape(&login_fallback),
        escape(start_url),
    );
    page_with_session(
        "single sign-on",
        &[(String::new(), "log in".into())],
        &body,
        &StateLine::timed(started),
        &SessionIndicator::default(),
    )
}

/// The first-party inline script that drives passkey **login**
/// (`navigator.credentials.get`), nonced for the page's CSP.
///
/// The script POSTs `/auth/passkey/begin` for the options, runs the WebAuthn
/// `get` ceremony, base64url-encodes the binary response fields, and POSTs them
/// to `/auth/passkey/finish`; on success the server set a session cookie and the
/// script navigates to `/`. It is the one first-party inline script the no-JS
/// console serves, gated by `script-src 'nonce-…'`.
fn passkey_login_script(nonce: &str, next: Option<&str>) -> String {
    let target = serde_json::to_string(next.unwrap_or("/"))
        .unwrap_or_else(|_| "\"/\"".into())
        .replace('&', "\\u0026")
        .replace('<', "\\u003c")
        .replace('>', "\\u003e")
        .replace('\u{2028}', "\\u2028")
        .replace('\u{2029}', "\\u2029");
    format!(
        "<script nonce=\"{nonce}\">\nconst aosLoginNext={target};\n{}\n</script>\n",
        PASSKEY_LOGIN_FLOW,
    )
}

/// The first-party inline script that drives passkey **registration**
/// (`navigator.credentials.create`), nonced for the page's CSP.
///
/// The script reads the CSRF token from the page, POSTs
/// `/-/account/passkeys/begin` for the options, runs the WebAuthn `create`
/// ceremony, base64url-encodes the response, and POSTs it to
/// `/-/account/passkeys/finish`; on success it reloads to show the new passkey.
fn passkey_register_script(nonce: &str) -> String {
    format!(
        "<script nonce=\"{nonce}\">\n{}\n</script>\n",
        PASSKEY_REGISTER_FLOW
    )
}

/// The passkey login ceremony flow (includes the shared b64 helpers, so each
/// script is fully self-contained and dependency-free).
const PASSKEY_LOGIN_FLOW: &str = r#"
function b64uToBuf(s){s=s.replace(/-/g,'+').replace(/_/g,'/');var p=s.length%4;if(p)s+='='.repeat(4-p);var bin=atob(s);var b=new Uint8Array(bin.length);for(var i=0;i<bin.length;i++)b[i]=bin.charCodeAt(i);return b.buffer;}
function bufToB64u(buf){var b=new Uint8Array(buf);var s='';for(var i=0;i<b.length;i++)s+=String.fromCharCode(b[i]);return btoa(s).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');}
function parseErr(text,fallback){var j=null;try{j=JSON.parse(text);}catch(e){}return {json:j,message:(j&&j.error)||(text&&text.trim())||fallback};}
document.getElementById('passkey-login').addEventListener('click', async function(){
  var err=document.getElementById('passkey-error'); err.textContent='';
  try{
    var beginRes=await fetch('/auth/passkey/begin',{method:'POST',headers:{'connect-protocol-version':'1'}});
    var beginText=await beginRes.text();
    var beginParsed=parseErr(beginText,'Could not start passkey sign-in.');
    if(!beginRes.ok||!beginParsed.json){err.textContent=beginParsed.message;return;}
    var opts=beginParsed.json;
    var pk={challenge:b64uToBuf(opts.challenge),rpId:opts.rp_id,userVerification:'preferred',timeout:60000};
    if(opts.allow_credentials&&opts.allow_credentials.length){pk.allowCredentials=opts.allow_credentials.map(function(id){return {type:'public-key',id:b64uToBuf(id)};});}
    var cred=await navigator.credentials.get({publicKey:pk});
    var body={credential_id:bufToB64u(cred.rawId),client_data_json:bufToB64u(cred.response.clientDataJSON),authenticator_data:bufToB64u(cred.response.authenticatorData),signature:bufToB64u(cred.response.signature)};
    var r=await fetch('/auth/passkey/finish',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
    if(r.ok){window.location=aosLoginNext;return;}
    var finishParsed=parseErr(await r.text(),'Passkey sign-in failed.');
    if(finishParsed.json&&finishParsed.json.redirect){var sep=finishParsed.json.redirect.indexOf('?')<0?'?':'&';window.location=finishParsed.json.redirect+sep+'next='+encodeURIComponent(aosLoginNext);return;}
    err.textContent=finishParsed.message;
  }catch(e){err.textContent='Passkey sign-in was cancelled or failed.';}
});
"#;

/// The passkey registration ceremony flow.
const PASSKEY_REGISTER_FLOW: &str = r#"
function b64uToBuf(s){s=s.replace(/-/g,'+').replace(/_/g,'/');var p=s.length%4;if(p)s+='='.repeat(4-p);var bin=atob(s);var b=new Uint8Array(bin.length);for(var i=0;i<bin.length;i++)b[i]=bin.charCodeAt(i);return b.buffer;}
function bufToB64u(buf){var b=new Uint8Array(buf);var s='';for(var i=0;i<b.length;i++)s+=String.fromCharCode(b[i]);return btoa(s).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');}
function parseErr(text,fallback){var j=null;try{j=JSON.parse(text);}catch(e){}return {json:j,message:(j&&j.error)||(text&&text.trim())||fallback};}
document.getElementById('passkey-add').addEventListener('click', async function(){
  var err=document.getElementById('passkey-error'); err.textContent='';
  var csrf=document.getElementById('passkey-csrf').value;
  var label=document.getElementById('passkey-label').value;
  try{
    var beginRes=await fetch('/-/account/passkeys/begin',{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body:'csrf='+encodeURIComponent(csrf)});
    var beginParsed=parseErr(await beginRes.text(),'Could not start passkey registration.');
    var opts=beginParsed.json;
    if(!beginRes.ok||!opts){
      if(opts&&opts.reauth_url){window.location=opts.reauth_url;return;}
      err.textContent=beginParsed.message;
      return;
    }
    var ex=(opts.exclude_credentials||[]).map(function(id){return {type:'public-key',id:b64uToBuf(id)};});
    var cred=await navigator.credentials.create({publicKey:{
      challenge:b64uToBuf(opts.challenge),
      rp:{id:opts.rp_id,name:opts.rp_name},
      user:{id:b64uToBuf(opts.user_handle),name:opts.user_name,displayName:opts.user_name},
      pubKeyCredParams:[{type:'public-key',alg:-7},{type:'public-key',alg:-8},{type:'public-key',alg:-257}],
      authenticatorSelection:{residentKey:'required',userVerification:'preferred'},
      attestation:'none',
      excludeCredentials:ex,
      timeout:60000
    }});
    var body={csrf:csrf,label:label,client_data_json:bufToB64u(cred.response.clientDataJSON),attestation_object:bufToB64u(cred.response.attestationObject)};
    var r=await fetch('/-/account/passkeys/finish',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
    if(r.ok){window.location.reload();return;}
    var finishParsed=parseErr(await r.text(),'Could not register the passkey.');
    if(finishParsed.json&&finishParsed.json.reauth_url){window.location=finishParsed.json.reauth_url;return;}
    err.textContent=finishParsed.message;
  }catch(e){err.textContent='Passkey registration was cancelled or failed.';}
});
"#;

/// The passkey management page: the user's registered passkeys and an add form.
///
/// `creds` are the user's registered credentials. `nonce` gates the inline
/// registration script (the handler sets the matching `script-src 'nonce-…'`
/// CSP). `csrf` is the per-session synchronizer token both begin and finish
/// verify.
#[must_use]
pub fn passkeys_page(
    email: &str,
    csrf: &str,
    creds: &[WebauthnCredentialRecord],
    nonce: &str,
    started: Instant,
) -> String {
    let mut body = String::from("<h1>Passkeys</h1>\n");
    body.push_str(
        "<p class=\"dim\">Passkeys sign you in with your device — no password, \
         no one-time link. Add one per device or browser.</p>\n",
    );

    if creds.is_empty() {
        body.push_str("<p class=\"dim\">No passkeys registered yet.</p>\n");
    } else {
        // The WebAuthn signature counter is deliberately not shown: synced
        // passkeys (iCloud Keychain, Google Password Manager, …) report it as 0
        // by spec, so it is meaningless to a human. The useful facts are the
        // label, when it was added, and when it last signed you in.
        let rows: Vec<Vec<String>> = creds
            .iter()
            .map(|c| {
                let label = c.label.as_deref().unwrap_or("passkey");
                let last = c.last_used_at.map_or_else(|| "never".to_string(), ago);
                let remove = format!(
                    "<form class=\"console inline-action\" method=\"post\" \
                     action=\"/-/account/passkeys/remove\">{csrf}\
                     <input type=\"hidden\" name=\"id\" value=\"{id}\">\
                     <button class=\"danger\">remove</button></form>",
                    csrf = csrf_field(csrf),
                    id = c.id,
                );
                vec![escape(label), ago(c.created_at), escape(&last), remove]
            })
            .collect();
        body.push_str(&table(&["label", "added", "last used", ""], &rows));
    }

    // The add-passkey control. The CSRF token and label are read by the inline
    // script; the button has no <form> because the ceremony is script-driven.
    let _ = write!(
        body,
        "<h2>Add a passkey</h2>\n\
         <input type=\"hidden\" id=\"passkey-csrf\" value=\"{}\">\n\
         <p><label>label (optional) <input type=\"text\" id=\"passkey-label\" \
         placeholder=\"work laptop\"></label></p>\n\
         <p><button type=\"button\" id=\"passkey-add\">add passkey</button></p>\n\
         <p id=\"passkey-error\" class=\"bad\"></p>\n",
        escape(csrf),
    );
    body.push_str(&passkey_register_script(nonce));

    page_with_session(
        "passkeys",
        &[(String::new(), "passkeys".into())],
        &body,
        &StateLine::timed(started),
        &indicator(email),
    )
}

/// One resolved token row displayed on `/-/account`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AccountTokenItem {
    /// Stable token identifier.
    pub id: String,
    /// Human-readable scope display path (or raw scope key if retired).
    pub scope_label: String,
    /// Canonical token management route for the token's scope, when resolvable.
    pub manage_href: Option<String>,
    /// Granted permissions on the token.
    pub permissions: Vec<Permission>,
}

/// Maps an authorization `scope_key` and its resolved display path to the
/// canonical token-management route in [`aos_hub_ui`].
#[must_use]
pub fn token_manage_href(scope_key: &str, display_path: Option<&str>) -> Option<String> {
    if scope_key == "instance" {
        return Some("/-/instance/tokens".to_string());
    }
    let display = display_path?.trim();
    if display.is_empty() {
        return None;
    }
    if scope_key.starts_with("org:") {
        Some(format!("/-/org/{display}/tokens"))
    } else if scope_key.starts_with("reg:") {
        Some(format!("/{display}/-/settings/tokens"))
    } else if scope_key.starts_with("cache:") {
        match display.split_once('/') {
            Some((org, cache)) => Some(format!("/-/org/{org}/caches/{cache}/tokens")),
            None => Some(format!("/-/caches/{display}/tokens")),
        }
    } else if scope_key.starts_with("prj:") {
        display
            .split_once('/')
            .map(|(org, _)| format!("/-/org/{org}/tokens"))
    } else {
        None
    }
}

/// Display options for the account profile page ([`account_page`]).
#[derive(Clone, Debug)]
pub struct AccountPageOptions<'a> {
    /// Whether the account currently has a local password configured.
    pub password_set: bool,
    /// Whether local password changes are allowed (`None` when allowed, or
    /// `Some(reason)` explaining why the password form is unavailable).
    pub password_disabled_reason: Option<&'a str>,
    /// Inline confirmation notice (e.g. after updating the password).
    pub notice: Option<&'a str>,
    /// Inline error banner (e.g. validation or policy refusal).
    pub error: Option<&'a str>,
}

/// The account profile page: email, password, sessions, tokens, passkeys.
///
/// `tokens` lists every active provisioning token owned by the user, already
/// resolved to human-readable scopes and canonical management URLs.
#[must_use]
pub fn account_page(
    email: &str,
    csrf: &str,
    tokens: &[AccountTokenItem],
    options: &AccountPageOptions<'_>,
    started: Instant,
) -> String {
    let mut body = format!(
        "<h1>Account</h1>\n<p>signed in as <code>{}</code></p>\n",
        escape(email)
    );

    if let Some(notice) = options.notice {
        let _ = writeln!(body, "<p class=\"notice\">{}</p>", escape(notice));
    }
    if let Some(error) = options.error {
        let _ = writeln!(body, "<p class=\"bad\">{}</p>", escape(error));
    }

    // Password: set one, or change an existing one. Hidden when disabled by
    // instance policy or SSO enforcement.
    body.push_str("<h2>Password</h2>\n");
    if let Some(reason) = options.password_disabled_reason {
        let _ = writeln!(body, "<p class=\"dim\">{}</p>", escape(reason));
    } else {
        if options.password_set {
            body.push_str(
                "<p class=\"dim\">A password is set for this account. \
                 Enter a new one (at least 12 characters) to change it.</p>\n",
            );
        } else {
            body.push_str(
                "<p class=\"dim\">No password is set. Set one (at least 12 characters) \
                 to sign in with your email and password.</p>\n",
            );
        }
        body.push_str("<form class=\"console\" method=\"post\" action=\"/-/account/password\">\n");
        body.push_str(&csrf_field(csrf));
        let _ = write!(
            body,
            "<label>new password <input type=\"password\" name=\"password\" required \
             minlength=\"12\" maxlength=\"1024\" autocomplete=\"new-password\"></label>\n\
             <button>{}</button>\n</form>\n",
            if options.password_set {
                "change password"
            } else {
                "set password"
            },
        );
    }

    body.push_str("<h2>Sessions</h2>\n");
    body.push_str(
        "<p class=\"dim\">Sign out of every browser, including this one.</p>\n\
         <form class=\"console\" method=\"post\" action=\"/-/account/sessions/revoke-all\">\n",
    );
    body.push_str(&csrf_field(csrf));
    body.push_str("<button>sign out everywhere</button>\n</form>\n");

    body.push_str("<h2>Tokens</h2>\n");
    if tokens.is_empty() {
        body.push_str("<p class=\"dim\">No provisioning tokens.</p>\n");
    } else {
        body.push_str("<div class=\"token-list\">\n");
        for token in tokens {
            let short_id = token.id.chars().take(12).collect::<String>();
            let suffix = if token.id.chars().count() > 12 {
                "…"
            } else {
                ""
            };
            let manage_link = token
                .manage_href
                .as_deref()
                .map_or_else(String::new, |href| {
                    format!(
                        "<a class=\"token-manage\" href=\"{}\">manage →</a>",
                        escape(href)
                    )
                });
            let _ = writeln!(
                body,
                "<section class=\"token-item\"><div class=\"token-head\">\
                 <code class=\"token-id\" title=\"{}\">{}{}</code>\
                 <code class=\"token-scope\">{}</code>\
                 {manage_link}</div>\
                 <div class=\"token-permissions\"><span class=\"dim\">permissions</span> {}</div></section>",
                escape(&token.id),
                escape(&short_id),
                suffix,
                escape(&token.scope_label),
                escape(
                    &token
                        .permissions
                        .iter()
                        .map(|permission| permission.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
            );
        }
        body.push_str("</div>\n");
    }

    body.push_str(
        "<h2>Passkeys</h2>\n\
         <p class=\"dim\">Sign in with your device instead of an email link. \
         <a href=\"/-/account/passkeys\">Manage passkeys →</a></p>\n",
    );

    page_with_session(
        "account",
        &[(String::new(), "account".into())],
        &body,
        &StateLine::timed(started),
        &indicator(email),
    )
}

/// The device-authorization approval page (`/activate`, RFC 8628).
///
/// Shows the requested scope and permissions for a pending device grant and
/// an approve/deny form. `user_code` prefills the field (from
/// `?user_code=`); `request` is `Some((scope, permissions))` once a code
/// resolves to a live grant, or `None` to show only the entry field.
/// `message` renders an inline result (approved/denied/expired).
#[must_use]
pub fn activate_page(
    email: &str,
    csrf: &str,
    user_code: &str,
    request: Option<(&str, &[String])>,
    message: Option<&str>,
    started: Instant,
) -> String {
    let mut body = String::from("<h1>Approve a device</h1>\n");
    body.push_str(
        "<p class=\"dim\">A command-line tool is asking to sign in as you. \
         Enter the code it printed.</p>\n",
    );
    if let Some(message) = message {
        let _ = writeln!(body, "<p class=\"notice\">{}</p>", escape(message));
    }

    // The code-entry form (GET) prefills from ?user_code= so a copy-pasted
    // verification URL lands straight on the request.
    let _ = write!(
        body,
        "<form class=\"console\" method=\"get\" action=\"/activate\">\n\
         <label>code <input type=\"text\" name=\"user_code\" value=\"{}\" \
         placeholder=\"ABCD-1234\"></label>\n<button>look up</button>\n</form>\n",
        escape(user_code),
    );

    if let Some((scope, perms)) = request {
        let scope_label = if scope.is_empty() {
            "the whole instance".to_string()
        } else {
            format!("<code>{}</code>", escape(scope))
        };
        let perm_label = if perms.is_empty() {
            "(none requested)".to_string()
        } else {
            escape(&perms.join(", "))
        };
        let _ = writeln!(
            body,
            "<p class=\"confirm\">This grants a token for {scope_label} \
             with permissions <strong>{perm_label}</strong>, clamped to your own grants.</p>",
        );
        body.push_str("<form class=\"console\" method=\"post\" action=\"/activate\">\n");
        body.push_str(&csrf_field(csrf));
        let _ = write!(
            body,
            "<input type=\"hidden\" name=\"user_code\" value=\"{}\">\n\
             <button name=\"decision\" value=\"approve\">approve</button> \
             <button name=\"decision\" value=\"deny\">deny</button>\n</form>\n",
            escape(user_code),
        );
    }

    page_with_session(
        "activate",
        &[(String::new(), "activate".into())],
        &body,
        &StateLine::timed(started),
        &indicator(email),
    )
}

/// Renders the authenticated invitation-acceptance ceremony.
#[must_use]
pub fn invitation_acceptance_page(
    email: &str,
    org_slug: &str,
    csrf: &str,
    started: Instant,
) -> String {
    let body = format!(
        "<h1>Accept invitation</h1>\n\
         <p>You are signed in as <code>{email}</code>. Accepting joins organization <code>{org}</code> with the exact role and scope recorded by the invitation.</p>\n\
         <form class=\"console\" method=\"post\" action=\"/-/org/{org}/invitations/accept\">\n{csrf}\
         <button>accept invitation</button>\n</form>\n\
         <p class=\"dim\">The invitation works only for this account's exact email address and can be used once.</p>\n",
        email = escape(email),
        org = escape(org_slug),
        csrf = csrf_field(csrf),
    );
    page_with_session(
        "accept invitation",
        &[(String::new(), "accept invitation".into())],
        &body,
        &StateLine::timed(started),
        &indicator(email),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn account_tokens_use_stacked_bounded_rows() {
        let id = "0123456789abcdef0123456789abcdef".to_string();
        let tokens = vec![AccountTokenItem {
            id: id.clone(),
            scope_label: "andyl/main".to_string(),
            manage_href: Some("/andyl/main/-/settings/tokens".to_string()),
            permissions: vec![Permission::Read, Permission::Publish],
        }];

        let html = account_page(
            "user@example.test",
            "csrf",
            &tokens,
            &AccountPageOptions {
                password_set: true,
                password_disabled_reason: None,
                notice: None,
                error: None,
            },
            Instant::now(),
        );

        assert!(html.contains("class=\"token-list\""));
        assert!(html.contains("class=\"token-head\""));
        assert!(html.contains("class=\"token-permissions\""));
        assert!(html.contains("<a class=\"token-manage\" href=\"/andyl/main/-/settings/tokens\">"));
        assert!(html.contains("<a href=\"/-/instance\"><svg class=\"menu-icon\""));
        assert!(html.contains("</svg>settings</a>"));
        assert!(html.contains(&format!("title=\"{id}\"")));
        assert!(html.contains(">0123456789ab…</code>"));
        assert!(!html.contains("<th>permissions</th>"));
    }

    #[test]
    fn token_manage_href_resolves_canonical_scope_routes() {
        assert_eq!(
            token_manage_href("instance", Some("instance")).as_deref(),
            Some("/-/instance/tokens")
        );
        assert_eq!(
            token_manage_href("org:01900000-0000-7000-8000-000000000001", Some("acme")).as_deref(),
            Some("/-/org/acme/tokens")
        );
        assert_eq!(
            token_manage_href(
                "reg:01900000-0000-7000-8000-000000000002",
                Some("acme/main")
            )
            .as_deref(),
            Some("/acme/main/-/settings/tokens")
        );
        assert_eq!(
            token_manage_href(
                "cache:01900000-0000-7000-8000-000000000003",
                Some("acme/build")
            )
            .as_deref(),
            Some("/-/org/acme/caches/build/tokens")
        );
        assert_eq!(
            token_manage_href("cache:01900000-0000-7000-8000-000000000004", Some("shared"))
                .as_deref(),
            Some("/-/caches/shared/tokens")
        );
        assert_eq!(
            token_manage_href(
                "prj:01900000-0000-7000-8000-000000000005",
                Some("acme/core")
            )
            .as_deref(),
            Some("/-/org/acme/tokens")
        );
    }

    #[test]
    fn login_page_hides_password_form_when_disabled_and_sets_magic_mode() {
        let html = login_page(
            &LoginPageOptions {
                password_login_enabled: false,
                magic_mode: true,
                email_prefill: Some("user@acme.example"),
                ..Default::default()
            },
            Instant::now(),
        );
        assert!(!html.contains("action=\"/login/password\""));
        assert!(html.contains("name=\"mode\" value=\"magic\""));
        assert!(html.contains("value=\"user@acme.example\""));
    }

    #[test]
    fn table_has_single_scroll_wrapper_and_caption() {
        let html = table(&["col"], &[vec!["val".into()]]);
        assert_eq!(html.matches("class=\"table-scroll\"").count(), 1, "{html}");
        assert_eq!(html.matches("<caption").count(), 1, "{html}");
    }

    #[test]
    fn anonymous_masthead_does_not_link_auth_gated_caches() {
        let html = SessionIndicator::default().render();
        assert!(!html.contains("href=\"/-/caches\""), "{html}");
    }

    #[test]
    fn footer_links_drop_non_http_schemes() {
        let html = footer_links_for_urls(
            Some("javascript:alert(1)"),
            Some("https://example.test/privacy"),
            Some("data:text/html,hi"),
        );
        assert!(!html.contains("javascript:"), "{html}");
        assert!(!html.contains("data:"), "{html}");
        assert!(
            html.contains("href=\"https://example.test/privacy\""),
            "{html}"
        );
    }

    #[test]
    fn passkeys_page_uses_inline_action_class_without_inline_style() {
        let credential = aos_hub_db::db::WebauthnCredentialRecord {
            id: 7,
            user_id: 1,
            credential_id: "AQID".into(),
            public_key: "BAUG".into(),
            sign_count: 0,
            transports: None,
            label: Some("laptop".into()),
            created_at: 1_700_000_000,
            last_used_at: None,
            owner_incarnation: "00000000-0000-4000-8000-000000000001".into(),
        };
        let html = passkeys_page(
            "dev@example.test",
            "csrf-tok",
            &[credential],
            "nonce-123",
            Instant::now(),
        );
        assert!(!html.contains("style="), "{html}");
        assert!(html.contains("class=\"console inline-action\""), "{html}");
    }
}
