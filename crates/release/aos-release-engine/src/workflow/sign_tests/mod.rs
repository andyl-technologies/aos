//! End-to-end unit tests for asynchronous multi-party threshold signing.
//!
//! Exercises 2-of-3 manifest finalization (`step finalize`), 2-of-3 TUF
//! metadata construction (`step tuf` across round 1 targets/delegated and
//! round 2 snapshot), 2-of-3 timestamp refresh (`step timestamp refresh`),
//! porcelain `sign collect` / `sign status`, and fail-closed rejection of
//! below-threshold, duplicate, tampered, foreign, and unauthorized shares.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use anyhow::Result;
use aos_cli_ui::output::Printer;
use aos_release_format::artifact::{
    ArtifactKind, ArtifactRecord, ArtifactRelation, ArtifactRelationship, BundlePath, Compression,
    ImageArtifactIdentity,
};
use aos_release_format::canonical;
use aos_release_format::digest::Sha256Digest;
use aos_release_format::manifest::{
    FinalArtifactSet, ImageResult, PackageResult, ReleaseManifestV1,
};
use aos_release_format::multiparty::{
    SIGNATURE_SHARE_V1, SignatureShareV1, SigningRequestV1, ThresholdArtifactKind,
};
use aos_release_format::plan::{PlatformCell, ReleasePlan};
use aos_release_format::platform::MatrixCell;
use aos_release_format::signing::{
    SIGNING_REQUEST_DOMAIN, SignatureAlgorithm, SignatureResponse, SignerRole, SigningContext,
    SigningOperation, SigningRequest, TrustedEd25519Key,
};
use aos_release_format::state::{JournalEntry, ReleaseState};
use aos_release_format::tuf::{
    DelegatedTargetsMetadataV1, ImmutableTufSetV1, RootMetadataV1, SnapshotMetadataV1, TUF_ROOT_V1,
    TUF_SPEC_VERSION, TargetsMetadataV1, TimestampMetadataV1, TufEnvelopeV1, TufKeyV1,
    TufReleaseExpectation, TufRole, TufRolePolicyV1, TufRootTrust, TufSignatureV1,
    metadata_signing_digest, verify_immutable_set, verify_timestamp,
};
use base64::Engine as _;
use ed25519_dalek::{Signer as _, SigningKey};

use super::super::super::{finalize, sign_share, timestamp, tuf, verify};
use super::super::testing;
use super::super::workdir::{ReleaseIndex, WORK_INDEX, WorkDir, digest_string};
use super::{run_collect, run_status};
use crate::options::{
    ReleaseFinalizeArgs, ReleaseSignCollectArgs, ReleaseTimestampCommand,
    ReleaseTimestampRefreshArgs, ReleaseTufArgs, ReleaseVerifyArgs, ReleaseWorkArgs,
};

use fixture::{TestKey, build_plan_and_manifest, sign_root_envelope};
use multiparty::MultipartyFixture;

mod fixture;
mod manifest;
mod multiparty;
mod tuf_shares;
