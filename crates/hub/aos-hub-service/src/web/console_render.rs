//! Stable paths for the shared page chrome and list helpers.
//!
//! Public pages, both server binaries, and settings changes import these names
//! from here. The code itself lives in focused modules:
//!
//! - [`chrome`](super::chrome): site identity, session indicator, footer state,
//!   and [`page_with_session`].
//! - [`listing`](super::listing): tables, [`Pager`], and text helpers.
//!
//! Sign-in and account pages live in `web::account`.

pub use super::chrome::{
    SessionIndicator, StateLine, apply_instance_settings, caches_public, page_with_session,
    set_app_version, set_caches_public, set_site_chrome,
};
pub(crate) use super::chrome::{app_version, effective_brand, site_chrome_snapshot};
pub use super::listing::{Pager, ago, live_table, table_raw_headers, urlencode};
