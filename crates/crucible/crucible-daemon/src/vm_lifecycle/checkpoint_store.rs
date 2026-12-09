//! Durable content-addressed closure store for exact production checkpoints.

use super::*;
use crucible_engine::LocalDagStore;
use crucible_engine::exact_checkpoint::PRODUCTION_EXACT_CLOSURE_SCHEMA_VERSION;
use crucible_engine::model::FaultResourceLimits;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Seek, SeekFrom, Write};
use std::sync::Arc;

mod authenticated_restore;
mod decode;
pub use authenticated_restore::{
    DecodedProductionExactCheckpoint, ProductionVmExactNodeRestoreAdmissions,
    decode_authenticated_production_exact_checkpoint,
};
mod io;
use io::{BoundedReadError, read_bounded_file_with_boundary};
mod paths;
use paths::{closure_parent, object_parent};
mod publication;
pub(super) use publication::{PersistExactCheckpointError, PreparedExactCheckpointPublication};
use publication::{
    admit_new_checkpoint_publication, enforce_published_checkpoint_count, scheduler_resource_limit,
};
mod read_budget;
use read_budget::CheckpointReadBudget;
mod recovery;
pub(super) use recovery::{
    reconcile_indeterminate_publication, recover_published_checkpoint_catalog,
};
mod retirement;
pub use retirement::{
    ProductionExactCheckpointRetirement, ProductionExactCheckpointRetirementError,
    ProductionExactCheckpointRetirementReport, retire_production_exact_checkpoint_catalog,
};
mod storage;
use storage::*;
pub(in crate::vm_lifecycle) use storage::{
    stream_checkpoint_artifact_with_boundary, validate_chunked_artifact,
    validate_retained_chunked_artifact_with_boundary,
};
mod sparse;
#[cfg(test)]
use sparse::sparse_artifact_identity;
pub(super) use sparse::{ArtifactExtent, stage_sparse_checkpoint_artifact_chunks_with_boundary};
use sparse::{
    stream_sparse_artifact_bytes, validate_sparse_artifact_manifest,
    validate_sparse_artifact_manifest_with_lifecycle_boundary,
    validate_sparse_artifact_manifest_with_scheduler_boundary, validate_sparse_artifact_shape,
};
#[cfg(any(test, feature = "test-support"))]
mod test_support;
#[cfg(any(test, feature = "test-support"))]
pub use test_support::{
    AuthenticatedProductionCheckpointCodecFixture, AuthenticatedProductionExactRamCodecFixture,
    build_authenticated_production_checkpoint_codec_fixture,
    build_exact_ram_production_checkpoint_codec_fixture,
    build_streaming_production_checkpoint_codec_fixture,
};

const MANIFEST_MAGIC: &[u8] = b"crucible.production-exact-closure.v9\0";
const MANIFEST_VERSION: u8 = PRODUCTION_EXACT_CLOSURE_SCHEMA_VERSION;
const MANIFEST_FILE: &str = "manifest.cbor";
const MAX_MANIFEST_BYTES: usize = 64 * 1024 * 1024;
const MAX_MANIFEST_BYTES_U64: u64 = 64 * 1024 * 1024;
const ARTIFACT_CHUNK_BYTES: usize = 4 * 1024 * 1024;
const ARTIFACT_CHUNK_BYTES_U64: u64 = 4 * 1024 * 1024;
const SPARSE_COPY_BUFFER_BYTES: usize = 1024 * 1024;
const SMALL_CONTINUATION_MAX_BYTES: u64 = 268_435_456;
const LARGE_CONTINUATION_MAX_BYTES: u64 = 1_610_612_800;

mod hashing;
mod persist;
mod set_io;
mod wire_manifest;

#[cfg(any(test, feature = "test-support"))]
pub(super) use hashing::hash_exact_checkpoint_file_sha256_with_boundary;
#[cfg(all(test, feature = "test-support"))]
pub(super) use hashing::load_exact_ram_checkpoint_parent;
use hashing::*;
use persist::*;
pub use set_io::open_exact_checkpoint_closure;
#[cfg(test)]
pub(super) use set_io::prepare_exact_checkpoint_set;
#[cfg(any(test, feature = "test-support"))]
pub(super) use set_io::stage_checkpoint_artifact_chunks_with_boundary;
#[cfg(test)]
use set_io::stage_open_checkpoint_artifact_chunks_with_boundary;
use set_io::{
    artifact_object_identities, load_exact_checkpoint_set_with_boundary,
    target_machine_state_manifest_artifacts,
};
pub(super) use set_io::{
    load_exact_checkpoint_set, open_exact_checkpoint_closure_with_boundary,
    prepare_exact_checkpoint_set_with_boundary,
    stage_open_checkpoint_artifact_chunks_with_sha256_and_boundary,
};
use wire_manifest::*;

mod replay;
pub use replay::{
    PreparedProductionReplayOraclePromotion, ProductionBakedSnapshotCatalog,
    ProductionBakedSnapshotSet, ProductionExactCheckpointClosure, ProductionExactCheckpointObject,
};

pub(super) fn checkpoint_dag_store(
    run_state_root: &Path,
    scenario: ContentHash,
) -> Arc<dyn DagStore> {
    Arc::new(LocalDagStore::new(object_parent(run_state_root, scenario)))
}

fn object_path(root: &Path, identity: ContentHash) -> PathBuf {
    LocalDagStore::new(root).object_path(&identity)
}

fn sync_directory(path: &Path) -> Result<(), SchedulerError> {
    crate::anchored_fs::sync_directory(path).map_err(|error| {
        store_error(format!(
            "flush checkpoint directory {}: {error}",
            path.display()
        ))
    })
}

fn store_error(message: impl Into<String>) -> SchedulerError {
    SchedulerError::BoundaryViolation {
        message: message.into(),
    }
}

fn hex_bytes(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len().saturating_mul(2));
    for byte in bytes {
        output.push(char::from(HEX[usize::from(byte >> 4)]));
        output.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    output
}

#[cfg(test)]
mod tests;
