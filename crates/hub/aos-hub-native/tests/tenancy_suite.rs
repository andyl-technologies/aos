//! Grouped integration test suite: `tenancy_suite`.

mod common;
mod support;

#[path = "tenancy_suite/config.rs"]
mod config;
#[path = "tenancy_suite/gitconfig.rs"]
mod gitconfig;
#[path = "tenancy_suite/operations.rs"]
mod operations;
#[path = "tenancy_suite/settings_workflows.rs"]
mod settings_workflows;
#[path = "tenancy_suite/tenancy.rs"]
mod tenancy;
#[path = "tenancy_suite/tenancy_read_authz.rs"]
mod tenancy_read_authz;
#[path = "tenancy_suite/webhook.rs"]
mod webhook;
