//! Shared request, receipt, intent, and context types for candidate image staging.

use std::path::{Path, PathBuf};

use aos_activation::adapter::CancellationToken;
use aos_cli_ui::output::Printer;
use aos_package_manager::types::{BootProviderState, ImageGeneration};
use aos_registry_client::config::ApmConfig;
use aos_registry_format::consumer::{
    ImageArtifactContractDocumentReference, ImageDelivery, ImageStoreReference, PackageMeta,
    SysrootImageEntry,
};
use serde::{Deserialize, Serialize};

pub(super) const MAX_RECEIPT_BYTES: u64 = 64 * 1024;
pub(super) const MAX_CONTRACT_BYTES: usize = 1024 * 1024;
pub(super) const STAGE_TIMEOUT_MS: u64 = 60 * 60 * 1000;

#[derive(Serialize)]
pub(super) struct StageRequest<'a> {
    pub(super) schema: &'static str,
    pub(super) action: &'static str,
    pub(super) generation: u32,
    pub(super) source: &'a Path,
    pub(super) metadata: &'a Path,
    pub(super) artifacts: &'a Path,
    pub(super) delivery: &'a ImageDelivery,
    pub(super) candidate: &'a ImageGeneration,
    pub(super) running: &'a ImageGeneration,
    pub(super) retained_generations: &'a [ImageGeneration],
    pub(super) retained_store_roots: &'a [String],
    pub(super) initrd_state_directory: &'a Path,
    pub(super) initrd_storage_root: &'a Path,
    pub(super) retained_initrd_store_roots: &'a [String],
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct StagePreflight {
    pub(super) schema: String,
    pub(super) generation: u32,
    pub(super) retirement_required: bool,
}

#[derive(Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct StageIntent {
    pub(super) schema: String,
    pub(super) generation: u32,
    pub(super) toplevel: String,
    pub(super) source_sha256: String,
    pub(super) stage_executable: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct StageReceipt {
    pub(super) schema: String,
    pub(super) generation: u32,
    pub(super) toplevel: String,
    pub(super) boot_artifact_contract: String,
    pub(super) boot_provider_state: BootProviderState,
}

pub(super) struct ValidatedStageInputs<'a> {
    pub(super) raw: &'a SysrootImageEntry,
    pub(super) document: &'a ImageArtifactContractDocumentReference,
    pub(super) artifacts: &'a ImageStoreReference,
    pub(super) mirror: Vec<String>,
}

pub(super) struct BlockingStageRequest {
    pub(super) config: ApmConfig,
    pub(super) package: PackageMeta,
    pub(super) registry_name: String,
    pub(super) raw: SysrootImageEntry,
    pub(super) document: ImageArtifactContractDocumentReference,
    pub(super) artifacts_store_path: String,
    pub(super) created_at: String,
    pub(super) qualified: bool,
    pub(super) cancellation: CancellationToken,
    pub(super) printer: Printer,
}

pub(super) struct RunningStageConfig {
    pub(super) executable: String,
    pub(super) initrd_state_directory: PathBuf,
    pub(super) initrd_storage_root: PathBuf,
}

pub(super) struct StageArtifacts<'a> {
    pub(super) source: &'a Path,
    pub(super) metadata: &'a Path,
    pub(super) artifacts: &'a Path,
    pub(super) delivery: &'a ImageDelivery,
}

pub(super) struct StageContext<'a> {
    pub(super) profile: &'a Path,
    pub(super) running: &'a ImageGeneration,
    pub(super) running_config: &'a RunningStageConfig,
    pub(super) artifacts: &'a StageArtifacts<'a>,
    pub(super) cancellation: &'a CancellationToken,
}

pub(super) struct ExactImportArtifact<'a> {
    pub(super) store_path: &'a str,
    pub(super) nar_hash: &'a str,
    pub(super) nar_size: u64,
}
