//! Native HTTP client, background reindexer, and origin-fetch adapters.

use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use async_trait::async_trait;

use aos_hub_db::db::{Database, RegistryRecord};
use aos_hub_model::binding::BindingKind;
use aos_hub_service::fetch as core_fetch;
use aos_hub_service::reindex as core_reindex;
use aos_hub_service::web::console::ports as console_ports;

use super::parse_content_range;

/// Maximum response-body size for an OIDC outbound call: 1 MiB.
///
/// A token-endpoint response and a JWKS document are KB-scale by nature, so a
/// 1 MiB cap leaves ample headroom while ensuring a hostile IdP endpoint cannot
/// stream an unbounded body and OOM the hub.
const MAX_OIDC_BODY_BYTES: u64 = 1024 * 1024;

/// The native [`HttpClient`](console_ports::HttpClient): the hub's hardened
/// [`reqwest`] client behind the shared console's OIDC outbound port.
///
/// Both methods inherit the hardened client's SSRF resolver (which refuses
/// private, loopback, and link-local addresses), its bounded request timeout,
/// and a 1 MiB body cap via [`crate::fetch::read_body_capped`] — the exact
/// hardening the hub's own OIDC code applies — so routing the OIDC flow through
/// this port preserves the multi-tenant safety properties unchanged.
pub struct HubHttpClient {
    /// The hub's shared hardened HTTP client (SSRF-resolving, timeout-bounded).
    client: reqwest::Client,
}

impl HubHttpClient {
    /// Build the port over the hub's hardened [`reqwest`] client.
    #[must_use]
    pub fn new(client: reqwest::Client) -> HubHttpClient {
        HubHttpClient { client }
    }
}

#[async_trait]
impl console_ports::HttpClient for HubHttpClient {
    async fn post_form(&self, url: &str, form: &[(String, String)]) -> Result<Vec<u8>> {
        crate::fetch::is_safe_remote_url(url).with_context(|| format!("POST {url}"))?;
        let response = self
            .client
            .post(url)
            .form(form)
            .send()
            .await
            .with_context(|| format!("POST {url}"))?
            .error_for_status()
            .with_context(|| format!("POST {url}"))?;
        crate::fetch::read_body_capped(response, MAX_OIDC_BODY_BYTES, "OIDC token response").await
    }

    async fn get(&self, url: &str) -> Result<Vec<u8>> {
        crate::fetch::is_safe_remote_url(url).with_context(|| format!("GET {url}"))?;
        let response = self
            .client
            .get(url)
            .send()
            .await
            .with_context(|| format!("GET {url}"))?
            .error_for_status()
            .with_context(|| format!("GET {url}"))?;
        crate::fetch::read_body_capped(response, MAX_OIDC_BODY_BYTES, "JWKS document").await
    }

    async fn probe_https(&self, url: &str) -> Result<Vec<u8>> {
        crate::fetch::is_safe_remote_url(url).with_context(|| format!("probe {url}"))?;
        let parsed = url::Url::parse(url).with_context(|| format!("probe {url}"))?;
        if parsed.scheme() != "https" {
            bail!("domain TLS probes require https");
        }
        // Any HTTP status is acceptable: reaching it proves the TLS stack
        // validated the certificate chain, current validity, and hostname.
        let response = self
            .client
            .get(url)
            .send()
            .await
            .with_context(|| format!("TLS probe {url}"))?
            .error_for_status()
            .with_context(|| format!("TLS probe {url}"))?;
        crate::fetch::read_body_capped(response, MAX_OIDC_BODY_BYTES, "domain TLS proof").await
    }
}

/// The native [`Reindexer`](core_reindex::Reindexer): re-indexes a managed
/// registry inline from its local surface and records an `index` audit row.
///
/// Resolves a deterministic reconciled read placement and indexes from a
/// [`LocalFsFetch`](crate::fetch::LocalFsFetch) over it through
/// [`crate::indexer::index_and_record`], then records a `system`-actor `index`
/// audit row cross-referencing the resulting commit. This is the relocated,
/// byte-identical behavior of the hub's prior facade `reindex`, so a managed
/// publish becomes browse-visible the instant its completing pointer write
/// returns.
pub struct HubReindexer {
    /// The hub database the indexer reads/writes and the audit row lands in.
    db: Arc<Database>,
    image_snapshots: Option<Arc<crate::image_snapshot::ImageSnapshotStore>>,
    surfaces: Option<Arc<dyn core_fetch::SurfaceProvider>>,
}

impl HubReindexer {
    /// Build the reindexer over the hub database.
    #[must_use]
    pub fn new(
        db: Arc<Database>,
        image_snapshots: Option<Arc<crate::image_snapshot::ImageSnapshotStore>>,
    ) -> HubReindexer {
        HubReindexer {
            db,
            image_snapshots,
            surfaces: None,
        }
    }

    /// Attaches the configured multi-binding provider used by the serving runtime.
    #[must_use]
    pub fn with_surface_provider(mut self, surfaces: Arc<dyn core_fetch::SurfaceProvider>) -> Self {
        self.surfaces = Some(surfaces);
        self
    }
}

#[async_trait]
impl core_reindex::Reindexer for HubReindexer {
    async fn reindex(&self, registry: &RegistryRecord) -> Result<Option<String>> {
        let placement = self
            .db
            .reconciled_surface_reader(aos_hub_db::db::SurfaceTarget::Registry(registry.id))
            .await
            .with_context(|| {
                format!(
                    "registry '{}' has no reconciled read placement to re-index from",
                    registry.slug
                )
            })?;
        if let Some(surfaces) = &self.surfaces {
            let fetch = surfaces.placement_fetcher(&placement).await?;
            let outcome = crate::indexer::index_and_record_from_placement(
                &self.db,
                fetch.as_ref(),
                registry,
                Some(placement.id),
            )
            .await?;
            if outcome.pending || outcome.commit.is_empty() {
                return Ok(None);
            }
            self.db
                .record_audit(
                    "system",
                    None,
                    "system",
                    "index",
                    &registry.slug,
                    None,
                    Some(&outcome.commit),
                    None,
                    None,
                )
                .await?;
            return Ok(Some(outcome.commit));
        }
        let binding = self
            .db
            .binding(placement.binding_id)
            .await?
            .context("reindex placement references a missing binding")?;
        if BindingKind::parse(&binding.kind) != Some(BindingKind::LocalFs) {
            bail!("native inline reindex requires a local-fs read placement");
        }
        let root = PathBuf::from(
            binding
                .local_root_path
                .context("local reindex binding has no localRootPath")?,
        )
        .join(placement.prefix);
        let fetch = crate::fetch::LocalFsFetch::new(&root);
        let fetch = match &self.image_snapshots {
            Some(store) => fetch
                .with_image_snapshots(Arc::clone(store))
                .with_image_snapshot_db(Arc::clone(&self.db))
                .with_image_snapshot_indexing(),
            None => fetch,
        };
        let outcome = crate::indexer::index_and_record_from_placement(
            &self.db,
            &fetch,
            registry,
            Some(placement.id),
        )
        .await?;
        if outcome.pending || outcome.commit.is_empty() {
            return Ok(None);
        }
        // Record an `index` audit row so the publish-pipeline view (and the org
        // audit feed) reflects the inline reindex a managed publish triggers.
        // The actor is the hub itself (`system`); the resulting commit cross-
        // references the cryptographic history.
        self.db
            .record_audit(
                "system",
                None,
                "system",
                "index",
                &registry.slug,
                None,
                Some(&outcome.commit),
                None,
                None,
            )
            .await?;
        Ok(Some(outcome.commit))
    }
}

/// A `reqwest`-backed [`OriginFetch`](core_fetch::OriginFetch) for the native hub.
///
/// Streams a private external origin's bytes through the hub (the proxy-read
/// alternative to a `302` presigned redirect), forwarding a byte range as a
/// `Range` request header and re-deriving the served range/total from the
/// origin's `Content-Range`/`Content-Length` response headers. The body is
/// `reqwest`'s chunked `bytes_stream`, so a large NAR never buffers in the hub.
pub struct ReqwestOriginFetch {
    http: reqwest::Client,
}

impl ReqwestOriginFetch {
    /// Wrap the hub's shared `reqwest` client as an origin proxy fetcher.
    #[must_use]
    pub fn new(http: reqwest::Client) -> ReqwestOriginFetch {
        ReqwestOriginFetch { http }
    }
}

#[async_trait]
impl core_fetch::OriginFetch for ReqwestOriginFetch {
    async fn get_stream(
        &self,
        url: &str,
        range: Option<(u64, u64)>,
    ) -> Result<Option<core_fetch::StreamedRead>> {
        use reqwest::header;

        let mut req = self.http.get(url);
        if let Some((start, end)) = range {
            // Forward the inclusive range as an HTTP `Range` header; an open-ended
            // request (`end == u64::MAX`) becomes `bytes=start-`.
            let spec = if end == u64::MAX {
                format!("bytes={start}-")
            } else {
                format!("bytes={start}-{end}")
            };
            req = req.header(header::RANGE, spec);
        }
        let resp = req
            .send()
            .await
            .with_context(|| format!("origin GET {url}"))?;
        let status = resp.status();
        if status == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !status.is_success() {
            bail!("origin GET {url}: status {status}");
        }
        // `Content-Range: bytes start-end/total` on a 206 gives both the served
        // range and the full size; a plain 200 carries the size in
        // `Content-Length` and serves the whole object.

        let (served, total) = if status == reqwest::StatusCode::PARTIAL_CONTENT {
            let cr = resp
                .headers()
                .get(header::CONTENT_RANGE)
                .and_then(|v| v.to_str().ok())
                .and_then(parse_content_range)
                .context("origin 206 without a parseable Content-Range")?;
            // Trust nothing from the origin: a malformed `Content-Range`
            // (`end < start`, or `end` past `total`) would underflow/overflow the
            // `Content-Length` arithmetic downstream. Enforce `fetch_stream`'s
            // invariant — `start <= end < total` — at the boundary.
            if cr.0 > cr.1 || cr.1 >= cr.2 {
                bail!(
                    "origin {url}: malformed Content-Range bytes {}-{}/{}",
                    cr.0,
                    cr.1,
                    cr.2
                );
            }
            (Some((cr.0, cr.1)), cr.2)
        } else {
            (
                None,
                resp.content_length()
                    .context("origin 200 without a Content-Length")?,
            )
        };
        // `reqwest::Error` satisfies `Body::from_stream`'s `Into<BoxError>` bound,
        // so the chunked body streams straight through with no re-wrapping.
        Ok(Some(core_fetch::StreamedRead {
            body: axum::body::Body::from_stream(resp.bytes_stream()),
            total,
            range: served,
            strong_etag: None,
            snapshot_lease_id: None,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aos_hub_db::db::{Database, NewSurfacePlacementSpec, SurfaceTarget};
    use aos_hub_service::reindex::Reindexer as _;

    #[tokio::test]
    async fn hub_reindexer_returns_none_when_surface_is_pending_or_empty() {
        let dir = tempfile::tempdir().unwrap();
        let db = Arc::new(Database::open_in_memory().await.unwrap());
        let org_id = db.create_org("reindex-pend", "reindex-pend").await.unwrap();
        let reg_id = db
            .create_managed_registry(org_id, "", "main", "public", &[], false)
            .await
            .unwrap();
        let registry = db.registry_by_id(reg_id).await.unwrap().unwrap();
        let binding = db
            .ensure_instance_default_binding("local_fs", Some(dir.path().to_str().unwrap()), None)
            .await
            .unwrap();
        db.grant_consumer_scope(
            aos_hub_db::db::GrantResource::Binding {
                id: binding.id,
                stable_id: &binding.stable_id,
            },
            &registry.owner_scope_key,
            "instance_default",
            "system:test",
            "request:reindex-pend-grant",
        )
        .await
        .unwrap();
        let placement = db
            .create_surface_placement(&NewSurfacePlacementSpec {
                surface: SurfaceTarget::Registry(reg_id),
                name: "primary".into(),
                binding_id: binding.id,
                prefix: "reindex-pend/main".into(),
                kind: "complete".into(),
                desired_state: "active".into(),
                hash_range: None,
                desired_read_enabled: true,
                read_order: 0,
                requires_conditional_writes: false,
            })
            .await
            .unwrap();
        db.observe_surface_placement(placement.id, "ready", "complete", 1)
            .await
            .unwrap();

        // Empty surface with no `info/refs` produces `outcome.pending == true` / empty commit.
        let reindexer = HubReindexer::new(Arc::clone(&db), None);
        let commit = reindexer.reindex(&registry).await.unwrap();
        assert_eq!(
            commit, None,
            "HubReindexer must return Ok(None) when outcome.pending || outcome.commit.is_empty()"
        );
    }
}
