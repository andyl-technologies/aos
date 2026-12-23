//! Publishing a prepared registry from the browser.
//!
//! - [`surface`] turns a chosen folder into the list of files to publish.
//! - [`model`] retains the admission across reloads.
//! - [`rules`] says what each publication state allows.
//! - [`admission`] talks to the Hub and sends the files.

#[cfg(target_arch = "wasm32")]
pub(crate) mod admission;
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
pub(crate) mod model;
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
pub(crate) mod rules;
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
pub(crate) mod surface;
