//! End-to-end coverage for the `APM_SYSTEM_CONFIG_DIR` environment variable.
//!
//! The variable redirects the system configuration root (default `/etc/apm`)
//! so that `apm`/`apr` can be exercised against a writable fixture tree on
//! non-AOS hosts. Both derived paths must follow it: `trusted-keys.d`
//! (trusted key lookups) and `registries.d` (registry configuration).

#[path = "../support/cli_harness.rs"]
mod cli_harness;
mod harness;
mod lifecycle_and_updates;
mod maintainer_and_shadows;
mod trust_and_discovery;
