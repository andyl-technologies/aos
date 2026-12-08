//! Page composition, re-exported from [`aos_hub_service::web::browse_pages`].
//!
//! The rich, session-aware browse renderer — the instance home, registry home,
//! the searchable/sortable package index and data-rich package detail, the
//! channel partition grid and bucket calculator, the releases list, and the
//! per-registry health page — into the shared, wasm-clean core crate so the
//! Cloudflare Worker serves the *identical* branded/searchable/session-aware
//! browse the native hub does.
//!
//! The plain data types, enums, and constants ([`SortColumn`], [`SortDir`],
//! [`PackageBrowse`], [`ResolvedDependency`], [`PackageClosure`],
//! [`PACKAGES_PER_PAGE`], [`LIST_PER_PAGE`], [`channel_grid_pre`]) are re-exported
//! unchanged. The page-building functions take an explicit
//! [`SessionIndicator`](aos_hub_service::web::console_render::SessionIndicator)
//! in core (so the renderer stays task-local-free and wasm-clean); the thin
//! wrappers below preserve the hub's historical signatures by supplying the
//! current request's indicator from the native session middleware's task-local
//! ([`current_session_indicator`](crate::ui::render::current_session_indicator)),
//! so every `crate::ui::pages::…` call site in the hub compiles unchanged.

use aos_hub_service::web::release_browse::ReleaseContext;
use std::time::Instant;

pub use aos_hub_service::web::browse_pages::channel_grid_pre;
pub use aos_hub_service::web::browse_pages::ImageBrowse;
pub use aos_hub_service::web::browse_pages::PackageBrowse;
pub use aos_hub_service::web::browse_pages::PackageClosure;
pub use aos_hub_service::web::browse_pages::RegistrySetup;
pub use aos_hub_service::web::browse_pages::ResolvedDependency;
pub use aos_hub_service::web::browse_pages::RouteHealthRow;
pub use aos_hub_service::web::browse_pages::SortColumn;
pub use aos_hub_service::web::browse_pages::SortDir;
pub use aos_hub_service::web::browse_pages::LIST_PER_PAGE;
pub use aos_hub_service::web::browse_pages::PACKAGES_PER_PAGE;

use aos_hub_db::db::ChannelSummary;
use aos_hub_db::db::IndexStatus;
use aos_hub_db::db::IndexedSystemImage;
use aos_hub_db::db::PackageDetail;
use aos_hub_db::db::PackageRow;
use aos_hub_db::db::RegistryRecord;
use aos_hub_db::db::ReleaseRow;
use aos_hub_service::stack::StackNode;

use crate::ui::render::current_session_indicator;

/// The instance home: every registered registry and its index state.
///
/// Native-hub shim over
/// [`aos_hub_service::web::browse_pages::instance_home`], supplying the
/// request's masthead identity from the session middleware's task-local.
#[must_use]
pub fn instance_home(
    rows: &[(RegistryRecord, Option<IndexStatus>)],
    query: Option<&str>,
    page_number: usize,
    started: Instant,
) -> String {
    aos_hub_service::web::browse_pages::instance_home(
        rows,
        query,
        page_number,
        started,
        &current_session_indicator(),
        None,
    )
}

/// The registry home: trust anchors, channels, caches, package count, setup.
///
/// Native-hub shim over
/// [`aos_hub_service::web::browse_pages::registry_home`].
#[allow(clippy::too_many_arguments)]
#[must_use]
pub fn registry_home(
    registry: &RegistryRecord,
    status: Option<&IndexStatus>,
    channels: &[ChannelSummary],
    caches: &[(String, u32)],
    roster: &[(String, String, String)],
    context: &ReleaseContext,
    external_url: &str,
    manage_link: bool,
    started: Instant,
) -> String {
    let setup = RegistrySetup::new(registry, status, Some(external_url), caches);
    aos_hub_service::web::browse_pages::registry_home(
        registry,
        status,
        channels,
        roster,
        &setup,
        context,
        manage_link,
        started,
        &current_session_indicator(),
        None,
    )
}

/// The package index page: one pre-filtered, pre-sorted, pre-sliced page.
///
/// Native-hub shim over
/// [`aos_hub_service::web::browse_pages::package_index`].
#[must_use]
pub fn package_index(
    registry: &RegistryRecord,
    status: Option<&IndexStatus>,
    rows: &[PackageRow],
    browse: &PackageBrowse<'_>,
    started: Instant,
) -> String {
    aos_hub_service::web::browse_pages::package_index(
        registry,
        status,
        rows,
        browse,
        started,
        &current_session_indicator(),
    )
}

/// One package's detail page — the data-rich closure browser.
///
/// Native-hub shim over
/// [`aos_hub_service::web::browse_pages::package_page`].
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn package_page(
    registry: &RegistryRecord,
    status: Option<&IndexStatus>,
    detail: &PackageDetail,
    closures: &[PackageClosure],
    caches: &[(String, u32)],
    external_url: &str,
    context: &ReleaseContext,
    started: Instant,
) -> String {
    let setup = RegistrySetup::new(registry, status, Some(external_url), caches);
    aos_hub_service::web::browse_pages::package_page(
        registry,
        status,
        detail,
        closures,
        &setup,
        context,
        None,
        false,
        None,
        false,
        started,
        &current_session_indicator(),
    )
}

/// The channel page with the 16×16 partition grid and bucket calculator.
///
/// Native-hub shim over
/// [`aos_hub_service::web::browse_pages::channel_page`].
#[must_use]
pub fn channel_page(
    registry: &RegistryRecord,
    status: Option<&IndexStatus>,
    channel: &ChannelSummary,
    floor: Option<&str>,
    bucket_query: Option<&str>,
    started: Instant,
) -> String {
    aos_hub_service::web::browse_pages::channel_page(
        registry,
        status,
        channel,
        floor,
        bucket_query,
        started,
        &current_session_indicator(),
    )
}

/// The channels index page.
///
/// Native-hub shim over
/// [`aos_hub_service::web::browse_pages::channels_index`].
#[must_use]
pub fn channels_index(
    registry: &RegistryRecord,
    status: Option<&IndexStatus>,
    channels: &[ChannelSummary],
    page_number: usize,
    started: Instant,
) -> String {
    aos_hub_service::web::browse_pages::channels_index(
        registry,
        status,
        channels,
        page_number,
        started,
        &current_session_indicator(),
    )
}

/// The signed system-image catalog with direct disk-download actions.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn images_page(
    registry: &RegistryRecord,
    status: Option<&IndexStatus>,
    images: &[IndexedSystemImage],
    channels: &[ChannelSummary],
    download_base: Option<&str>,
    hub_url: &str,
    browse: &ImageBrowse<'_>,
    context: &ReleaseContext,
    started: Instant,
) -> String {
    aos_hub_service::web::browse_pages::images_page(
        registry,
        status,
        images,
        channels,
        download_base,
        hub_url,
        browse,
        context,
        started,
        &current_session_indicator(),
    )
}

/// The releases page: every verified signed tag, newest first by semver.
///
/// Native-hub shim over
/// [`aos_hub_service::web::browse_pages::releases_page`].
#[must_use]
pub fn releases_page(
    registry: &RegistryRecord,
    status: Option<&IndexStatus>,
    releases: &[ReleaseRow],
    page_number: usize,
    started: Instant,
) -> String {
    aos_hub_service::web::browse_pages::releases_page(
        registry,
        status,
        releases,
        &[],
        &[],
        page_number,
        started,
        &current_session_indicator(),
    )
}

/// The health page: index, cache policy, and delivery-route status.
///
/// Native-hub shim over [`aos_hub_service::web::browse_pages::health_page`].
#[must_use]
pub fn health_page(
    registry: &RegistryRecord,
    status: Option<&IndexStatus>,
    stack: Option<&StackNode>,
    routes: &[RouteHealthRow],
    started: Instant,
) -> String {
    aos_hub_service::web::browse_pages::health_page(
        registry,
        status,
        stack,
        routes,
        started,
        &current_session_indicator(),
    )
}
