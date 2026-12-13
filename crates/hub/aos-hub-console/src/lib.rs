//! Browser management application for the AOS Hub control plane.
//!
//! This crate is the single client-side settings application. [`aos_hub_ui`]
//! owns the closed canonical deep-link registry and is compiled on every target
//! for contract tests. On `wasm32`, [`transport`] exchanges the ambient browser
//! session for an in-memory bearer and invokes generated Connect paths with the
//! ProtoJSON types from [`aos_hub_api`]. [`app`] renders the shared settings
//! shell.
//!
//! The native and Cloudflare Worker deployments consume one content-addressed
//! build of this crate. Both serve the same closed deep links and all resource
//! management leaves the browser through the canonical API; there is no
//! server-rendered management fallback.

pub mod cache_models;
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
pub(crate) mod console_models;
pub mod formatting;
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
pub(crate) mod registry_models;
#[cfg(any(target_arch = "wasm32", test))]
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
mod staging;
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
pub(crate) mod topology_models;

#[cfg(any(target_arch = "wasm32", test))]
#[path = "workflows/cache_objects/direct/model.rs"]
mod direct_upload_model;

#[cfg(any(target_arch = "wasm32", test))]
#[path = "workflows/registry_publication/direct_model.rs"]
mod publication_upload_model;

#[cfg(any(target_arch = "wasm32", test))]
#[path = "workflows/cache_objects/direct/pool.rs"]
mod direct_upload_pool;

#[cfg(any(target_arch = "wasm32", test))]
#[path = "workflows/cache_objects/direct/lifecycle_model.rs"]
mod cache_upload_lifecycle_model;

#[cfg(target_arch = "wasm32")]
pub mod app;
#[cfg(target_arch = "wasm32")]
pub mod components;
#[cfg(target_arch = "wasm32")]
pub mod mutation;
#[cfg(all(not(target_arch = "wasm32"), test))]
#[allow(dead_code)]
mod mutation;
#[cfg(any(target_arch = "wasm32", test))]
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
mod registry_deletion;
#[cfg(target_arch = "wasm32")]
pub mod transport;
#[cfg(target_arch = "wasm32")]
mod workflows;

/// Mounts the management application into the document body.
#[cfg(target_arch = "wasm32")]
#[wasm_bindgen::prelude::wasm_bindgen]
pub fn mount() {
    use leptos::prelude::*;

    #[cfg(debug_assertions)]
    std::panic::set_hook(Box::new(|information| {
        leptos::web_sys::console::error_1(&format!("{information}").into());
    }));
    mount_to_body(app::App);
}
