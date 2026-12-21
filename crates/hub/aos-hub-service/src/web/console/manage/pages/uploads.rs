//! Browser uploads, embedded in the pages whose resource they add to.
//!
//! The browser streams files with a small WebAssembly engine. Everything
//! around it is ordinary markup, so the host page stays readable without it.

use maud::{Html, html};

use super::Page;
use crate::web::console::manage::cx::Cx;
use crate::web::console::manage::problem::PageError;

/// An upload panel together with what its page must allow.
pub(crate) struct Uploader {
    /// The panel's markup.
    pub(crate) panel: Html,
    /// Storage origins the browser sends file data to directly.
    pub(crate) connect_origins: Vec<String>,
}

impl Uploader {
    /// Permits on `page` what the upload engine needs.
    ///
    /// The caller still places [`Uploader::panel`] in the page's content.
    pub(crate) fn allow_on(&self, mut page: Page) -> Page {
        page.connect_origins.clone_from(&self.connect_origins);
        page.wasm = true;
        page
    }
}

/// Builds the panel that adds objects to the current binary cache.
///
/// # Errors
///
/// Returns not-found, permission, or service failures.
pub(crate) async fn cache_objects(_cx: &Cx) -> Result<Uploader, PageError> {
    Ok(Uploader {
        panel: html! {},
        connect_origins: Vec::new(),
    })
}

/// Builds the panel that publishes files to the current registry.
///
/// # Errors
///
/// Returns not-found, permission, or service failures.
pub(crate) async fn registry_publication(_cx: &Cx) -> Result<Uploader, PageError> {
    Ok(Uploader {
        panel: html! {},
        connect_origins: Vec::new(),
    })
}
