//! Unit tests for advisory status, checks, scanning, and pinned policy gates.

use aos_release_format::test_support::qualification as qualification_fixture;

use super::disposition::{
    AdvisoryDispositionV1, DispositionRequest, generate_disposition, verify_disposition_files,
};
use super::inventory::{
    NativeComponentFile, NativeInventoryFile, NativePatchFile, refresh_native_inventory,
    resolve_repo_relative_path,
};
use super::nix_recipe::parse_nix_backports;
use super::snapshot::{
    AdvisoryExceptionFile, AdvisoryExceptionsFile, AdvisorySnapshotFile, NativeFindingFile,
    refresh_snapshot,
};
use super::*;
use crate::scan::LiveQueryConfig;
use aos_package_maintenance::discovery::{AdvisoryFinding, UnitDiscovery};
use aos_package_maintenance::workflow::DiscoveryDecision;
use aos_release_format::build::{BUILD_REPORT_V1, BuildOutputEvidence, ReproducibilityResult};
use aos_release_format::canonical;
use aos_release_format::digest::Sha256Digest;
use aos_release_format::inventory::PackagePublicationMetadata;
use aos_release_format::plan::ReleasePlan;
use aos_release_format::plan::{
    ImagePlan, PackagePlan, PlannedArtifact, PlannedArtifactSet, PlannedSurface, PlatformCell,
    ReleaseClass, RetentionPolicy, SourceIdentity, SurfaceKind, SurfaceRole,
};
use aos_release_format::platform::{MatrixCell, Platform};
use aos_release_format::qualification::change_scope::{CHANGE_SCOPE, ChangedPackageCell};
use aos_release_format::qualification::{ChangeScope, PackageRule};
use aos_release_format::registry::registry_policy;
use aos_release_format::registry::{EXPERIMENTAL_REGISTRY, MAIN_REGISTRY};
use aos_release_format::sbom::SpdxDocument;
use aos_release_format::signing::{SignerRequirement, SignerRole};
use sha2::{Digest as _, Sha256};
use std::fs;

use fixtures::{AdvisoryFixture, test_plan_and_sbom};

mod fixtures;
mod inventory;
mod policy;
mod scan;
