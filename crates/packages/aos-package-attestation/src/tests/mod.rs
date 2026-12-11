//! Tests for package event log, measurement, quote, and enrollment handling.

use std::os::unix::fs::PermissionsExt;

use super::*;
use aos_deployment_format::inventory::{InstalledPackageRecord, PackageInventoryDetails};
use aos_registry_format::consumer::{
    AttestationMeta, NativeArtifactMeta, PACKAGE_META_FORMAT, PackageMeta,
};
use tempfile::TempDir;
use fixtures::*;

mod event_log;
mod fixtures;
mod measurement;
mod quote;
