//! Public browse pages: index data in, complete HTML documents out.
//!
//! Every page renders from data its handler in [`browse`](crate::web::browse)
//! already loaded, so building a page performs no reads. Pages work without
//! JavaScript: search, filters, the rollout lookup, and pagination are plain
//! links and GET forms.
//!
//! A registry's overview lives at `/{slug}/`. Its other pages sit under
//! `/{slug}/-/`, a reserved segment that cannot collide with the paths clients
//! download from.
//!
//! - `chrome`: the document frame, registry navigation, and shared controls.
//! - `setup`: install commands and client configuration.
//! - `home`: the list of registries.
//! - `registry`: one registry's overview.
//! - `packages` and `package`: the package index and one package.
//! - `channels`: rollout assignments and the bucket lookup.
//! - `images`: system image downloads.
//! - `caches`: binary caches and their contents.
//! - `health`: index state, cache policy, and delivery routes.

mod caches;
mod channels;
mod chrome;
#[cfg(test)]
mod fixtures;
mod health;
mod home;
mod images;
mod package;
mod packages;
mod registry;
mod setup;

pub use caches::{cache_closure, cache_home, cache_object, cache_objects};
pub use channels::{channel_page, channels_index};
pub(crate) use chrome::{
    catalog_select, clear_link, crumb, document, hash, hidden_inputs, pager_nav, query_string,
    registry_crumbs, registry_nav_at_release, state_line,
};
pub use health::{RouteHealthRow, health_page};
pub use home::instance_home;
pub use images::{ImageBrowse, images_page};
pub use package::{
    PackageClosure, PackageDocumentationReference, ResolvedDependency, package_page,
};
pub use packages::{
    PackageBrowse, SortColumn, SortDir, package_index, package_snapshot_unavailable,
};
pub use registry::registry_home;
pub use setup::RegistrySetup;

/// Rows per page on the package index.
pub const PACKAGES_PER_PAGE: usize = 100;

/// Rows per page in the system image catalog.
pub const IMAGES_PER_PAGE: usize = 25;

/// Rows per page on lists that are scanned rather than searched.
pub const LIST_PER_PAGE: usize = 50;
