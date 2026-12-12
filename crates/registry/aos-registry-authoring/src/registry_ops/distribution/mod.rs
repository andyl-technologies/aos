//! Static cache, web, and origin publication with upload configuration.
//!
//! Submodules:
//! - `cache`: static Nix binary-cache generation and local/staged cache GC.
//! - `web`: no-JS static web surface generation and upload.
//! - `origin`: static dumb-HTTP git origin upload, index-bundle preparation,
//!   and persisted upload defaults.

mod cache;
mod origin;
mod web;

pub use cache::run_cache;
pub use origin::run_origin;
pub use web::run_web;
