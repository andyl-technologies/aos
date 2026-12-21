//! Adding files to a binary cache from the browser.
//!
//! - [`paths`] turns chosen files into cache paths and checks them.
//! - [`transfer`] sends one file by whichever route the Hub requires.

#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
pub(crate) mod paths;
#[cfg(target_arch = "wasm32")]
pub(crate) mod transfer;
