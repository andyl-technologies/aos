//! Loopback OCI Distribution fixtures for resumability, authentication, and ordering.

#![allow(clippy::disallowed_methods, clippy::expect_used)]

#[path = "../support/mod.rs"]
mod support;

#[allow(dead_code)]
#[path = "../../src/test_support/registry_mock/mod.rs"]
mod registry_mock;

mod auth_and_manifests;
mod harness;
mod pull_and_cancel;
mod push_and_mounts;
mod release_graph;
