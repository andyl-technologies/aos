//! Grouped integration test suite: `oci_suite`.

mod common;
mod support;

#[path = "oci_suite/container_admin.rs"]
mod container_admin;
#[path = "oci_suite/oci_alert_rules.rs"]
mod oci_alert_rules;
#[path = "oci_suite/oci_distribution.rs"]
mod oci_distribution;
