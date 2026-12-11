//! The R2- and S3-backed [`SurfaceProvider`](aos_hub_service::fetch::SurfaceProvider)
//! for the shared service (wasm32-only).
//!
//! The shared [`RpcService`](aos_hub_service::service::RpcService) reads a
//! registry/cache wire surface (loose git objects, `info/refs`, channel
//! partitions, NARs, ...) through the
//! [`SurfaceProvider`](aos_hub_service::fetch::SurfaceProvider) and
//! [`SurfaceFetch`](aos_hub_service::fetch::SurfaceFetch) ports. On the
//! Cloudflare Worker a topology placement maps its binding plus prefix to
//! either the hub-owned R2 bucket ([`r2`]) or an external S3-compatible store
//! ([`s3`]).

#[cfg(feature = "do-e2e")]
mod e2e;
mod inspect;
pub(crate) mod metadata_batch;
pub(crate) mod prepared_control;
mod r2;
mod s3;
mod storage_work;

#[allow(unused_imports)]
use crate::consoleports::WorkerEgressClient;
#[allow(unused_imports)]
use crate::r2_adapter::R2Contract;
#[allow(unused_imports)]
use anyhow::{Context as _, Result};
#[allow(unused_imports)]
use aos_hub_db::storage_work::{
    MAX_METADATA_BYTES, StorageBindingPublication, StorageCredentialSelector, StorageWorkOperation,
    StorageWorkOutcome, StorageWorkPlan, StorageWorkResult,
};
#[allow(unused_imports)]
use aos_hub_model::storage::PartTag;
#[allow(unused_imports)]
use aos_hub_service::fetch::SurfaceFetch;
#[allow(unused_imports)]
use aos_hub_service::s3surface::S3Surface;
#[allow(unused_imports)]
use aos_hub_service::surface_write::SurfaceWrite;
#[allow(unused_imports)]
use aos_registry_format::object_bundle;
#[allow(unused_imports)]
use r2::{R2SurfaceFetch, WorkerR2BucketAdapter};
#[allow(unused_imports)]
use s3::{S3SurfaceFetch, S3Write};
#[allow(unused_imports)]
use sha2::{Digest as _, Sha256};
#[allow(unused_imports)]
use std::sync::Arc;
#[allow(unused_imports)]
use worker::Env;

#[cfg(feature = "do-e2e")]
pub(crate) use e2e::e2e_assert_r2_js_shape;
pub(crate) use inspect::{
    inspect_documentation, inspect_guarded_git_object, inspect_guarded_git_objects,
    read_bounded_source,
};
#[cfg(feature = "worker-only")]
pub use r2::{R2SurfaceProvider, R2SurfaceWriteProvider};
pub(crate) use r2::{
    hybrid_delivery_head, hybrid_delivery_read, hybrid_publication_companion_pack,
    hybrid_r2_abort_multipart, hybrid_r2_complete, hybrid_r2_create_multipart, hybrid_r2_delete,
    hybrid_r2_head, hybrid_r2_put, hybrid_r2_put_with_attempt, hybrid_r2_upload_part,
    resume_r2_multipart,
};
#[cfg(feature = "worker-only")]
pub use s3::WorkerOriginFetch;
pub(crate) use s3::{hybrid_s3_delivery_head, hybrid_s3_delivery_read};
pub(crate) use storage_work::{
    execute_external_storage_work, execute_r2_storage_work, storage_work_result,
};
