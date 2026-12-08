//! Dependency advisory inspection, live OSV/GHSA scanning, native-inventory
//! refresh, and canonical release advisory-disposition verification.
//!
//! # Module layout
//!
//! - [`advisory`]: repository advisory snapshot freshness, exception policy,
//!   native inventory verification/refresh, Nix recipe parsing, and canonical
//!   `aos.release.advisory-disposition/v1` generation/verification.
//! - [`osv`]: shared chunked, bounded HTTP client for the OSV v1 REST API.
//! - [`scan`]: offline and live OSV/GHSA scanning over SPDX SBOMs and native
//!   inventories, with bounded exception matching and OSV report rendering.

#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

pub mod advisory;
pub mod osv;
pub mod scan;
