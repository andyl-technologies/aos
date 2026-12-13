//! Grouped integration test suite: `registry_suite`.

mod common;
mod support;

#[path = "registry_suite/e2e.rs"]
mod e2e;
#[path = "registry_suite/git_interop.rs"]
mod git_interop;
#[path = "registry_suite/hardening.rs"]
mod hardening;
#[path = "registry_suite/http_source.rs"]
mod http_source;
#[path = "registry_suite/mirror.rs"]
mod mirror;
#[path = "registry_suite/native_direct_upload.rs"]
mod native_direct_upload;
#[path = "registry_suite/seed.rs"]
mod seed;
