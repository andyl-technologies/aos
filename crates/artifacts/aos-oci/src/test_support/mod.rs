//! Test-only helpers shared across OCI integration tests.
//!
//! Exposed exclusively behind the opt-in `test-support` Cargo feature so
//! production builds never compile or link mock HTTP server code.

pub mod registry_mock;
