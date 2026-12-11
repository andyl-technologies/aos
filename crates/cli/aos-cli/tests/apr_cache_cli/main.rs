//! End-to-end CLI tests for `apr cache`, `apr release`, `apr origin upload`, and `apm` cache consumption.

#[path = "../support/cli_harness.rs"]
mod cli_harness;
#[path = "../support/registry_fixture.rs"]
mod registry_fixture;
#[path = "../support/store_cache_fixture.rs"]
mod store_cache_fixture;

mod cache_generate;
mod install_upgrade;
mod release_and_origin;
