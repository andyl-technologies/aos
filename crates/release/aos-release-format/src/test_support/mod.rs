//! Test-only semantic fixtures shared by unit and integration-style checks.
//!
//! Exposed to downstream crates exclusively behind the opt-in `test-support`
//! Cargo feature so production builds never compile synthetic fixture data.

pub mod qualification;
