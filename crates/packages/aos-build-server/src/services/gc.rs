//! ConnectRPC implementation of `GcService`.
//!
//! Exposes a single `Collect` RPC — the ConnectRPC twin of the REST
//! `POST /{view}/gc` endpoint — running TTL expiry, optional budget-based
//! eviction, and an optional store-wide `nix-store --gc`.

use std::sync::Arc;

use connectrpc::{
    ConnectError, Encodable, ErrorCode, RequestContext, Response, ServiceRequest, ServiceResult,
};

use aos_build_api::aos::gc::v1::*;

use crate::ops::{self, GcOptions};
use crate::routes::AppState;
use crate::services;

/// ConnectRPC GC service backed by the shared [`AppState`].
pub struct GcServiceImpl {
    /// Shared server state (store, views, config).
    pub state: Arc<AppState>,
}

impl GcService for GcServiceImpl {
    /// `Collect` — runs garbage collection for a view.
    ///
    /// Requires a JWT with the `build` permission on the view. Steps:
    /// TTL expiry (always), eviction down to `max_size` when given, and
    /// `nix-store --gc` when `collect_store` is set and `dry_run` is not.
    /// Returns expiry/eviction counts, the scored candidates, and the
    /// freed byte count when the store GC ran.
    async fn collect<'a>(
        &'a self,
        ctx: RequestContext,
        req: ServiceRequest<'_, GcRequest>,
    ) -> ServiceResult<impl Encodable<GcResponse> + Send + use<'a>> {
        let view: &str = req.view;
        let opts = GcOptions {
            dry_run: req.dry_run,
            collect: req.collect_store,
            max_size: req.max_size,
        };

        if self.state.views.get_view(view).is_none() {
            return Err(ConnectError::new(ErrorCode::NotFound, "unknown view"));
        }
        services::require_rpc_permission(&ctx, &self.state, view, "build")?;

        let summary = ops::run_view_gc(&self.state, view, opts)
            .await
            .map_err(ops::OpsError::into_connect_error)?;

        let eviction_candidates: Vec<EvictionCandidate> = summary
            .candidates
            .into_iter()
            .map(|c| EvictionCandidate {
                hash: c.hash,
                store_path: c.store_path,
                unique_size: c.unique_size,
                age_days: c.age_days,
                score: c.score,
                ..Default::default()
            })
            .collect();
        let evicted = eviction_candidates.len() as u64;

        Response::ok(GcResponse {
            expired: summary.expired as u64,
            evicted,
            eviction_candidates,
            dry_run: summary.dry_run,
            collected_bytes: summary.collected_bytes,
            ..Default::default()
        })
    }
}
