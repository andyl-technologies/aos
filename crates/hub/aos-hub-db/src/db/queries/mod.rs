//! Capability operations organized by responsibility.

use super::*;

mod administration;
mod caches;
mod identity;
mod registries;
mod releases;
mod runtime;
mod tenancy;
mod topology;
mod webhooks;

pub(in crate::db) use releases::normalize_release_semver;
