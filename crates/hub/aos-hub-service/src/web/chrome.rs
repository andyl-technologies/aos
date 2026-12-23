//! Site identity and session state that every page shows.
//!
//! The masthead, footer, and announcement come from editable instance settings
//! held in process-wide cells. [`SessionIndicator`] and [`StateLine`] carry the
//! per-request parts, and [`page_with_session`] wraps a page body with all of
//! them. Nothing here reads a task-local or needs a server runtime, so the
//! native Hub and the Cloudflare Worker share it.

use std::sync::{OnceLock, RwLock};

use aos_hub_model::clock::Instant;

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
    crate::web::shell::Document {
        title,
        crumbs,
        sidebar: None,
        // Callers build this fragment from escaped parts.
        body: maud::Html::from_already_escaped(body.to_string()),
        state,
        session,
        flash: None,
        csrf: None,
    }
    .render()
}
