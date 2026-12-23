//! Uploads straight to storage, resumable from this browser.
//!
//! - [`model`] owns source commitments and the retained record types.
//! - [`checkpoint`] keeps those records in IndexedDB.
//! - [`driver`] runs admission, part transfer and completion.
//! - [`lifecycle`] reads, stops and retires a retained upload.
//! - [`pool`] bounds how many parts travel at once.
//! - [`source`] reads and rechecks the chosen file.

#[cfg(target_arch = "wasm32")]
pub(crate) mod checkpoint;
#[cfg(target_arch = "wasm32")]
mod driver;
#[cfg(target_arch = "wasm32")]
pub(crate) mod lifecycle;
#[cfg(any(target_arch = "wasm32", test))]
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
pub(crate) mod lifecycle_model;
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
pub(crate) mod model;
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
pub(crate) mod pool;
#[cfg(target_arch = "wasm32")]
pub(crate) mod source;

#[cfg(target_arch = "wasm32")]
pub(crate) use driver::{upload, upload_target};

#[cfg(target_arch = "wasm32")]
pub(crate) use crate::transport::direct_browser_now as browser_now;
