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
#[cfg(any(not(feature = "worker-only"), feature = "do-e2e"))]
mod inspect;
#[cfg(any(not(feature = "worker-only"), feature = "do-e2e"))]
pub(crate) mod metadata_batch;
#[cfg(any(not(feature = "worker-only"), feature = "do-e2e"))]
pub(crate) mod prepared_control;
mod r2;
mod s3;
#[cfg(any(not(feature = "worker-only"), feature = "do-e2e"))]
mod storage_work;

#[cfg(feature = "do-e2e")]
pub(crate) use e2e::e2e_assert_r2_js_shape;
#[cfg(any(not(feature = "worker-only"), feature = "do-e2e"))]
pub(crate) use inspect::read_bounded_source;
#[cfg(feature = "worker-only")]
pub use r2::{R2SurfaceProvider, R2SurfaceWriteProvider};
#[cfg(any(not(feature = "worker-only"), feature = "do-e2e"))]
pub(crate) use r2::{
    hybrid_delivery_head, hybrid_delivery_read, hybrid_publication_companion_pack,
    hybrid_r2_read_exact_snapshot, resume_r2_multipart,
};
pub(crate) use r2::{
    hybrid_r2_abort_multipart, hybrid_r2_complete, hybrid_r2_create_multipart, hybrid_r2_delete,
    hybrid_r2_head, hybrid_r2_put, hybrid_r2_put_with_attempt, hybrid_r2_upload_part,
};
#[cfg(feature = "worker-only")]
pub use s3::WorkerOriginFetch;
#[cfg(any(not(feature = "worker-only"), feature = "do-e2e"))]
pub(crate) use s3::{hybrid_s3_delivery_head, hybrid_s3_delivery_read};
#[cfg(any(not(feature = "worker-only"), feature = "do-e2e"))]
pub(crate) use storage_work::{
    execute_external_storage_work, execute_r2_storage_work, storage_work_result,
};
