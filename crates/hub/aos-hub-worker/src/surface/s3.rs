//! External S3-compatible surface fetch, origin fetch, and write adapters.

use std::sync::Arc;

use anyhow::{Context as _, Result};
use async_trait::async_trait;
use worker::Env;

#[cfg(feature = "worker-only")]
use aos_hub_db::db::{BindingWriteRevisionRecord, Database, SurfacePlacementRecord};
use aos_hub_db::hybrid_ingress::HybridDeliveryTarget;
use aos_hub_db::storage_work::StorageCredentialSelector;
#[cfg(feature = "worker-only")]
use aos_hub_service::fetch::OriginFetch;
use aos_hub_service::fetch::{StreamedRead, SurfaceDeliveryHead, SurfaceFetch, SurfaceListPage};
use aos_hub_service::s3surface::{Method as S3Method, S3Surface};
#[cfg(feature = "worker-only")]
use aos_hub_service::storage_credential::StorageCredentialResolver;
use aos_hub_service::surface_write::SurfaceWrite;

use crate::consoleports::WorkerEgressClient;

#[cfg(feature = "worker-only")]
pub(super) async fn placement_s3_surface(
    db: &Database,
    credentials: &dyn StorageCredentialResolver,
    placement: &SurfacePlacementRecord,
    write_revision: Option<&BindingWriteRevisionRecord>,
) -> Result<Option<S3Surface>> {
    let binding = db.binding(placement.binding_id).await?.ok_or_else(|| {
        aos_hub_service::placement_read::terminal_read_error(format!(
            "placement '{}' references a missing binding",
            placement.name
        ))
    })?;
    if binding.is_instance_default {
        return Ok(None);
    }
    if !matches!(binding.kind.as_str(), "s3" | "r2") {
        return Err(aos_hub_service::placement_read::terminal_read_error(
            format!(
                "placement '{}' uses unsupported Worker storage kind '{}'",
                placement.name, binding.kind
            ),
        ));
    }
    let credential = if binding.access_mode.as_deref() == Some("private") {
        if let Some(revision) = write_revision {
            anyhow::ensure!(
                placement.binding_id == revision.binding_id,
                "placement does not match frozen binding revision"
            );
            Some(
                credentials
                    .resolve_exact(
                        binding.id,
                        &revision.write_credential_purpose,
                        revision.write_credential_generation,
                    )
                    .await?,
            )
        } else {
            Some(credentials.resolve_current(binding.id, "read").await?)
        }
    } else {
        None
    };
    S3Surface::from_binding(
        &binding,
        &placement.prefix,
        credential
            .as_ref()
            .map(|credential| credential.secret())
            .transpose()?,
    )
    .map_err(|error| {
        aos_hub_service::placement_read::terminal_read_error(format!(
            "placement '{}' has invalid object-store configuration: {error:#}",
            placement.name
        ))
    })
}

/// Resolves physical conditional-delete access without consulting write authority.
#[cfg(feature = "worker-only")]
pub(super) async fn placement_s3_delete_surface(
    db: &Database,
    credentials: &dyn StorageCredentialResolver,
    placement: &SurfacePlacementRecord,
    expected_binding_resource_version: i64,
    delete_credential_generation: i64,
) -> Result<S3Surface> {
    let binding = db
        .binding(placement.binding_id)
        .await?
        .context("deletion placement references a missing binding")?;
    if binding.resource_version != expected_binding_resource_version {
        anyhow::bail!(
            "placement '{}' binding changed after deletion was planned",
            placement.name
        );
    }
    if binding.is_instance_default || !matches!(binding.kind.as_str(), "s3" | "r2") {
        anyhow::bail!(
            "placement '{}' backend '{}' cannot enforce conditional deletion",
            placement.name,
            binding.kind
        );
    }
    let credential = credentials
        .resolve_exact(binding.id, "delete", delete_credential_generation)
        .await?;
    S3Surface::from_binding(&binding, &placement.prefix, Some(credential.secret()?))?
        .context("deletion placement object-store binding cannot be resolved")
}

/// Whether an R2 error message names a transient, retryable condition.
///
/// Cloudflare R2 surfaces error `10001` ("We encountered an internal error.
/// Please try again.") for transient server-side faults, which it explicitly
/// asks callers to retry. A missing object is not an error (it returns
/// `Ok(None)`), so this never matches a 404-equivalent.

#[cfg(any(not(feature = "worker-only"), feature = "do-e2e"))]
async fn hybrid_s3_delivery_fetcher(
    env: &Env,
    target: &HybridDeliveryTarget,
) -> Result<S3SurfaceFetch> {
    let binding = target
        .external_binding
        .as_ref()
        .context("external delivery has no binding fence")?;
    let publication = crate::hybrid_binding::resolve_for_delivery(
        env,
        binding.binding_id,
        binding.binding_resource_version,
    )
    .await?;
    let deployment_id = env.var("HUB_DEPLOYMENT_ID")?.to_string();
    let now = aos_hub_model::clock::now_unix_secs();
    let credential = if publication.snapshot.access_mode == "private" {
        let reference = publication
            .snapshot
            .credentials
            .iter()
            .find(|reference| reference.purpose == "read")
            .context("external delivery binding has no read credential")?;
        Some(publication.credential_text(
            &StorageCredentialSelector {
                purpose: "read".into(),
                generation: reference.generation,
            },
            &deployment_id,
            now,
        )?)
    } else {
        None
    };
    let surface = S3Surface::from_snapshot(
        &publication.snapshot,
        &deployment_id,
        "",
        credential.as_ref().map(|value| value.as_str()),
        now,
    )?;
    Ok(S3SurfaceFetch {
        surface,
        egress: Arc::new(WorkerEgressClient::direct()),
    })
}

/// Opens the exact external object snapshot admitted by the Native origin.
///
/// # Errors
///
/// Returns an error when the binding, object, size, or strong ETag changed.
#[cfg(any(not(feature = "worker-only"), feature = "do-e2e"))]
pub(crate) async fn hybrid_s3_delivery_read(
    env: &Env,
    target: &HybridDeliveryTarget,
    range: Option<(u64, u64)>,
) -> Result<StreamedRead> {
    let fetcher = hybrid_s3_delivery_fetcher(env, target).await?;
    let read = fetcher
        .fetch_stream(&target.object_key, range)
        .await?
        .context("authorized S3 delivery object disappeared")?;
    anyhow::ensure!(
        read.total == target.object_size
            && read.strong_etag.as_deref() == Some(target.object_etag.as_str()),
        "authorized S3 delivery object changed after Native admission"
    );
    Ok(read)
}

/// Confirms a bodyless HEAD against the exact Native-authorized external snapshot.
///
/// # Errors
///
/// Returns an error when the binding, object, size, or strong ETag changed.
#[cfg(any(not(feature = "worker-only"), feature = "do-e2e"))]
pub(crate) async fn hybrid_s3_delivery_head(
    env: &Env,
    target: &HybridDeliveryTarget,
) -> Result<()> {
    let fetcher = hybrid_s3_delivery_fetcher(env, target).await?;
    let head = fetcher
        .delivery_head(&target.object_key)
        .await?
        .context("authorized S3 delivery object disappeared")?;
    anyhow::ensure!(
        head.size == target.object_size && head.strong_etag == target.object_etag,
        "authorized S3 delivery object changed after Native admission"
    );
    Ok(())
}

/// Writes one Native-admitted cache body beside the deployment R2 bucket.
///
/// # Errors
///
/// Returns an error if R2 does not acknowledge the exact object write.

pub(super) struct S3SurfaceFetch {
    pub(super) surface: S3Surface,
    pub(super) egress: Arc<WorkerEgressClient>,
}

#[async_trait(?Send)]
impl SurfaceFetch for S3SurfaceFetch {
    async fn delivery_head(&self, path: &str) -> Result<Option<SurfaceDeliveryHead>> {
        let now = aos_hub_model::clock::now_unix_secs();
        let url = self.surface.object_url(S3Method::Head, path, now)?;
        let response = self
            .egress
            .send(&url, "HEAD", None, None, None, None, None)
            .await
            .map_err(|error| anyhow::anyhow!("s3 delivery HEAD: {error}"))?;
        if response.status_code() == 404 {
            return Ok(None);
        }
        anyhow::ensure!(
            response.status_code() == 200,
            "s3 delivery HEAD returned HTTP {}",
            response.status_code()
        );
        let headers = response.headers();
        let size = headers
            .get("content-length")?
            .context("s3 delivery HEAD omitted Content-Length")?
            .parse::<u64>()?;
        let strong_etag = headers
            .get("etag")?
            .context("s3 delivery HEAD omitted ETag")?;
        aos_hub_model::delivery_http::strong_if_match_etag(&strong_etag)?;
        Ok(Some(SurfaceDeliveryHead { size, strong_etag }))
    }

    async fn fetch(&self, path: &str) -> Result<Option<Vec<u8>>> {
        let now = aos_hub_model::clock::now_unix_secs();
        let url = self.surface.object_url(S3Method::Get, path, now)?;
        let mut response = self
            .egress
            .send(&url, "GET", None, None, None, None, None)
            .await
            .map_err(|err| {
                aos_hub_service::placement_read::retryable_read_error(format!(
                    "s3 GET {}: {err}",
                    self.surface.describe()
                ))
            })?;
        let status = response.status_code();
        if status == 404 {
            return Ok(None);
        }
        if !(200..300).contains(&status) {
            return Err(aos_hub_service::placement_read::http_status_read_error(
                &format!("s3 GET {}", self.surface.describe()),
                status,
            ));
        }
        let bytes = crate::consoleports::read_response_capped(
            &mut response,
            aos_hub_service::s3surface::MAX_S3_BUFFERED_OBJECT_BYTES,
            "S3 object GET",
        )
        .await
        .map_err(|err| {
            aos_hub_service::placement_read::retryable_read_error(format!(
                "s3 read body {}: {err}",
                self.surface.describe()
            ))
        })?;
        Ok(Some(bytes))
    }

    async fn list_page(
        &self,
        prefix: &str,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<SurfaceListPage> {
        anyhow::ensure!(
            limit > 0 && limit <= aos_hub_service::fetch::WORKER_MAX_SURFACE_LIST_PAGE_OBJECTS,
            "invalid S3 listing page limit"
        );
        anyhow::ensure!(
            cursor.is_none_or(|value| {
                value.len() <= aos_hub_model::storage::WORKER_MAX_SURFACE_LIST_CURSOR_BYTES
            }),
            "S3 listing cursor is too large"
        );
        let mut parsed_keys = 0_usize;
        let now = aos_hub_model::clock::now_unix_secs();
        let url = self.surface.list_url(prefix, cursor, limit, now)?;
        let mut response = self
            .egress
            .send(&url, "GET", None, None, None, None, None)
            .await
            .map_err(|err| anyhow::anyhow!("s3 list {}: {err}", self.surface.describe()))?;
        let status = response.status_code();
        if !(200..300).contains(&status) {
            return Err(aos_hub_service::placement_read::http_status_read_error(
                &format!("s3 list {}", self.surface.describe()),
                status,
            ));
        }
        let body = crate::consoleports::read_response_capped(
            &mut response,
            aos_hub_service::s3surface::WORKER_MAX_S3_LIST_PAGE_BYTES,
            "S3 ListObjectsV2",
        )
        .await
        .map_err(|err| anyhow::anyhow!("s3 list body {}: {err}", self.surface.describe()))?;
        let body = String::from_utf8(body).context("S3 ListObjectsV2 response is not UTF-8")?;
        let mut paths = Vec::new();
        let (next, truncated) = aos_hub_service::s3surface::visit_list_objects_v2(&body, |key| {
            parsed_keys = parsed_keys
                .checked_add(1)
                .context("S3 inventory key count overflow")?;
            anyhow::ensure!(
                parsed_keys <= limit,
                "S3 listing page exceeds the requested key limit"
            );
            if let Some(rel) = self.surface.relative_from_key(&key) {
                if !rel.is_empty() {
                    paths.push(rel);
                }
            }
            Ok(())
        })?;
        paths.sort();
        paths.dedup();
        let next_cursor = if truncated {
            Some(next.context("truncated S3 inventory page has no continuation token")?)
        } else {
            None
        };
        Ok(SurfaceListPage {
            paths,
            evidence: Default::default(),
            next_cursor,
        })
    }

    async fn inventory_strong_etag(&self, path: &str) -> Result<Option<String>> {
        let now = aos_hub_model::clock::now_unix_secs();
        let url = self.surface.object_url(S3Method::Head, path, now)?;
        let response = self
            .egress
            .send(&url, "HEAD", None, None, None, None, None)
            .await
            .map_err(|err| {
                anyhow::anyhow!("s3 inventory HEAD {}: {err}", self.surface.describe())
            })?;
        let status = response.status_code();
        if status == 404 {
            return Ok(None);
        }
        if !(200..300).contains(&status) {
            return Err(aos_hub_service::placement_read::http_status_read_error(
                &format!("s3 inventory HEAD {}", self.surface.describe()),
                status,
            ));
        }
        let etag = response
            .headers()
            .get("etag")
            .ok()
            .flatten()
            .map(|value| value.trim().to_string());
        Ok(etag.filter(|value| aos_hub_model::delivery_http::strong_if_match_etag(value).is_ok()))
    }

    async fn fetch_stream(
        &self,
        path: &str,
        range: Option<(u64, u64)>,
    ) -> Result<Option<StreamedRead>> {
        use futures_util::TryStreamExt as _;
        let now = aos_hub_model::clock::now_unix_secs();
        let url = self.surface.object_url(S3Method::Get, path, now)?;

        // The presigned URL signs only the Host header, so a `Range` request
        // header travels unsigned and the origin honors it as a normal byte
        // range — the served range/total are re-derived from the response.
        let range = range.map(|(start, end)| {
            if end == u64::MAX {
                format!("bytes={start}-")
            } else {
                format!("bytes={start}-{end}")
            }
        });
        let mut response = self
            .egress
            .send(&url, "GET", None, None, range.as_deref(), None, None)
            .await
            .map_err(|err| {
                aos_hub_service::placement_read::retryable_read_error(format!(
                    "s3 GET {}: {err}",
                    self.surface.describe()
                ))
            })?;
        let status = response.status_code();
        if status == 404 {
            return Ok(None);
        }
        if !(200..300).contains(&status) {
            return Err(aos_hub_service::placement_read::http_status_read_error(
                &format!("s3 GET {}", self.surface.describe()),
                status,
            ));
        }
        // A `206` carries the served range + total in `Content-Range`; a `200`
        // carries the size in `Content-Length` and serves the whole object.
        let served;
        let total;
        if status == 206 {
            let cr = response
                .headers()
                .get("content-range")
                .ok()
                .flatten()
                .and_then(|v| parse_content_range(&v))
                .ok_or_else(|| anyhow::anyhow!("s3 206 without a parseable Content-Range"))?;
            // Trust nothing from the origin: a malformed range would
            // underflow/overflow the downstream `Content-Length` arithmetic.
            if cr.0 > cr.1 || cr.1 >= cr.2 {
                anyhow::bail!(
                    "s3 malformed Content-Range bytes {}-{}/{}",
                    cr.0,
                    cr.1,
                    cr.2
                );
            }
            served = Some((cr.0, cr.1));
            total = cr.2;
        } else {
            served = None;
            total = response
                .headers()
                .get("content-length")
                .ok()
                .flatten()
                .and_then(|v| v.parse::<u64>().ok())
                .ok_or_else(|| anyhow::anyhow!("s3 200 without a Content-Length"))?;
        }
        let strong_etag = response
            .headers()
            .get("etag")
            .ok()
            .flatten()
            .map(|value| value.trim().to_string())
            .filter(|value| aos_hub_model::delivery_http::strong_if_match_etag(value).is_ok());
        let stream = response
            .stream()
            .map_err(|err| anyhow::anyhow!("s3 stream {}: {err}", self.surface.describe()))?
            .map_err(|err| std::io::Error::other(err.to_string()));
        // The `worker::Response` `ByteStream` is `!Send`; `SendWrapper` makes it
        // `Send` (sound on the single-threaded Worker) so the same
        // `StreamedRead` the R2/native paths return flows through `cache_serve`.
        let body =
            aos_hub_service::fetch::StreamBody::from_stream(send_wrapper::SendWrapper::new(stream));
        Ok(Some(StreamedRead {
            body,
            total,
            range: served,
            strong_etag,
            snapshot_lease_id: None,
        }))
    }

    async fn size(&self, path: &str) -> Result<Option<u64>> {
        let now = aos_hub_model::clock::now_unix_secs();
        let url = self.surface.object_url(S3Method::Head, path, now)?;
        let response = self
            .egress
            .send(&url, "HEAD", None, None, None, None, None)
            .await
            .map_err(|err| anyhow::anyhow!("s3 HEAD {}: {err}", self.surface.describe()))?;
        let status = response.status_code();
        if status == 404 {
            return Ok(None);
        }
        if !(200..300).contains(&status) {
            return Err(aos_hub_service::placement_read::http_status_read_error(
                &format!("s3 HEAD {}", self.surface.describe()),
                status,
            ));
        }
        let len = response
            .headers()
            .get("content-length")
            .ok()
            .flatten()
            .and_then(|v| v.parse::<u64>().ok())
            .ok_or_else(|| anyhow::anyhow!("s3 HEAD without a Content-Length"))?;
        Ok(Some(len))
    }

    fn describe(&self) -> String {
        self.surface.describe()
    }
}

/// An [`OriginFetch`] over the fixed authenticated egress gateway.
///
/// The Worker counterpart of the native `ReqwestOriginFetch`: it streams a
/// private external origin's bytes through the isolate (the proxy-read
/// alternative to a `302` presigned redirect), forwarding a byte range as a
/// `Range` request header and re-deriving the served range/total from the
/// origin's `Content-Range`/`Content-Length` response headers. The body is the
/// `worker::Response` `ByteStream`, `SendWrapper`-wrapped into the axum body
/// exactly like the R2 read path, so a large NAR never buffers in the isolate.
#[cfg(feature = "worker-only")]
pub struct WorkerOriginFetch {
    pub(super) egress: Arc<WorkerEgressClient>,
}

#[cfg(feature = "worker-only")]
impl WorkerOriginFetch {
    /// Creates an origin reader over the fixed authenticated gateway.
    #[must_use]
    pub fn new(egress: Arc<WorkerEgressClient>) -> Self {
        Self { egress }
    }
}

#[cfg(feature = "worker-only")]
#[async_trait(?Send)]
impl OriginFetch for WorkerOriginFetch {
    async fn get_stream(
        &self,
        url: &str,
        range: Option<(u64, u64)>,
    ) -> Result<Option<StreamedRead>> {
        use futures_util::TryStreamExt as _;
        let range = range.map(|(start, end)| {
            if end == u64::MAX {
                format!("bytes={start}-")
            } else {
                format!("bytes={start}-{end}")
            }
        });
        let mut response = self
            .egress
            .send(url, "GET", None, None, range.as_deref(), None, None)
            .await
            .map_err(|err| anyhow::anyhow!("origin GET {url}: {err}"))?;
        let status = response.status_code();
        if status == 404 {
            return Ok(None);
        }
        if !(200..300).contains(&status) {
            anyhow::bail!("origin GET {url}: status {status}");
        }
        // A `206` carries the served range + total in `Content-Range`; a `200`
        // carries the size in `Content-Length` and serves the whole object.
        let served;
        let total;
        if status == 206 {
            let cr = response
                .headers()
                .get("content-range")
                .ok()
                .flatten()
                .and_then(|v| parse_content_range(&v))
                .ok_or_else(|| anyhow::anyhow!("origin 206 without a parseable Content-Range"))?;
            // Trust nothing from the origin: a malformed range (`end < start` or
            // `end >= total`) would underflow/overflow the downstream
            // `Content-Length` arithmetic. Enforce `fetch_stream`'s invariant.
            if cr.0 > cr.1 || cr.1 >= cr.2 {
                anyhow::bail!(
                    "origin malformed Content-Range bytes {}-{}/{}",
                    cr.0,
                    cr.1,
                    cr.2
                );
            }
            served = Some((cr.0, cr.1));
            total = cr.2;
        } else {
            served = None;
            total = response
                .headers()
                .get("content-length")
                .ok()
                .flatten()
                .and_then(|v| v.parse::<u64>().ok())
                .ok_or_else(|| anyhow::anyhow!("origin 200 without a Content-Length"))?;
        }
        let stream = response
            .stream()
            .map_err(|err| anyhow::anyhow!("origin stream {url}: {err}"))?
            .map_err(|err| std::io::Error::other(err.to_string()));
        let body =
            aos_hub_service::fetch::StreamBody::from_stream(send_wrapper::SendWrapper::new(stream));
        Ok(Some(StreamedRead {
            body,
            total,
            range: served,
            strong_etag: None,
            snapshot_lease_id: None,
        }))
    }
}

/// Parse a `Content-Range: bytes START-END/TOTAL` value into `(start, end, total)`.
///
/// Returns `None` for an unsatisfiable (`bytes */TOTAL`) or malformed value.
fn parse_content_range(value: &str) -> Option<(u64, u64, u64)> {
    let range = aos_core::net::parse_content_range(value)?;
    Some((range.start, range.end, range.total?))
}

/// A [`SurfaceWriteProvider`] that writes every registry into one R2 bucket, or
/// into an external S3/R2 origin when the resource names an `s3`/`r2` binding.
///
/// The write sibling of [`R2SurfaceProvider`]: holds the hub-owned bucket
/// binding plus the shared [`Database`] and [`SecretVersionResolver`] for resolving an
/// external binding, and scopes a writer to the requested registry's prefix —
/// signed `PUT`/`DELETE` against the external origin ([`S3Write`]) when the
/// binding is external, else the hub R2 bucket ([`R2Write`]). The shared
/// git-backed change-request flow ([`aos_hub_service::gitwrite`]) uses it to write
/// loose objects and draft refs.

pub(super) struct S3Write {
    pub(super) surface: S3Surface,
    pub(super) egress: Arc<WorkerEgressClient>,
}

#[async_trait(?Send)]
impl SurfaceWrite for S3Write {
    async fn write(&self, path: &str, bytes: &[u8]) -> Result<()> {
        let now = aos_hub_model::clock::now_unix_secs();
        let url = self.surface.object_url(S3Method::Put, path, now)?;
        let response = self
            .egress
            .send(&url, "PUT", Some(bytes.to_vec()), None, None, None, None)
            .await
            .map_err(|err| anyhow::anyhow!("s3 PUT {}: {err}", self.surface.describe()))?;
        let status = response.status_code();
        if !(200..300).contains(&status) {
            anyhow::bail!("s3 PUT {}: status {status}", self.surface.describe());
        }
        Ok(())
    }

    fn supports_conditional_write(&self) -> bool {
        self.egress.supports_if_none_match()
    }

    async fn write_conditional(
        &self,
        path: &str,
        bytes: &[u8],
        precondition: &aos_hub_service::surface_write::ConditionalWritePrecondition,
    ) -> Result<aos_hub_service::surface_write::ConditionalWriteOutcome> {
        use aos_hub_service::surface_write::{
            ConditionalWriteOutcome, ConditionalWritePrecondition,
        };
        let now = aos_hub_model::clock::now_unix_secs();
        let url = self.surface.object_url(S3Method::Put, path, now)?;
        let response = match precondition {
            ConditionalWritePrecondition::IfAbsent => self
                .egress
                .send_conditional_put(&url, bytes.to_vec(), "application/octet-stream", "*")
                .await
                .map_err(|err| {
                    anyhow::anyhow!("s3 conditional PUT {}: {err}", self.surface.describe())
                })?,
            ConditionalWritePrecondition::IfMatch(etag) => {
                let normalized = aos_hub_model::delivery_http::strong_if_match_etag(etag)?;
                self.egress
                    .send(
                        &url,
                        "PUT",
                        Some(bytes.to_vec()),
                        None,
                        None,
                        Some(&normalized),
                        None,
                    )
                    .await
                    .map_err(|err| {
                        anyhow::anyhow!("s3 conditional PUT {}: {err}", self.surface.describe())
                    })?
            }
        };
        let status = response.status_code();
        if (200..300).contains(&status) {
            return Ok(ConditionalWriteOutcome::Written);
        }
        if status == 412 || status == 409 {
            return Ok(ConditionalWriteOutcome::PreconditionFailed);
        }
        anyhow::bail!(
            "s3 conditional PUT {}: status {status}",
            self.surface.describe()
        );
    }

    async fn delete(&self, path: &str) -> Result<()> {
        let now = aos_hub_model::clock::now_unix_secs();
        let url = self.surface.object_url(S3Method::Delete, path, now)?;
        let response = self
            .egress
            .send(&url, "DELETE", None, None, None, None, None)
            .await
            .map_err(|err| anyhow::anyhow!("s3 DELETE {}: {err}", self.surface.describe()))?;
        let status = response.status_code();
        // Idempotent: deleting an absent object (404) succeeds, as does a 204
        // No Content or any other 2xx the origin returns.
        if status == 404 || (200..300).contains(&status) {
            return Ok(());
        }
        anyhow::bail!("s3 DELETE {}: status {status}", self.surface.describe());
    }

    async fn delete_if_matches(
        &self,
        path: &str,
        expected: &aos_hub_service::surface_write::SurfaceDeletePrecondition,
    ) -> Result<aos_hub_service::surface_write::SurfaceDeleteOutcome> {
        let etag = expected
            .etag
            .as_deref()
            .filter(|etag| !etag.is_empty())
            .context("s3 identity-checked deletion requires a strong ETag")?;
        let etag = aos_hub_model::delivery_http::strong_if_match_etag(etag)?;
        let now = aos_hub_model::clock::now_unix_secs();
        let url = match expected.expected_provider_version.as_deref() {
            Some(version) => self
                .surface
                .versioned_conditional_delete_url(path, version, &etag, now, 300)?,
            None => self.surface.object_url(S3Method::Delete, path, now)?,
        };
        let response = self
            .egress
            .send(&url, "DELETE", None, None, None, Some(&etag), None)
            .await
            .map_err(|err| anyhow::anyhow!("s3 conditional DELETE: {err}"))?;
        match response.status_code() {
            200..=299 => Ok(
                aos_hub_service::surface_write::SurfaceDeleteOutcome::ConditionalDeleteAcknowledged {
                    etag,
                },
            ),
            404 => Ok(aos_hub_service::surface_write::SurfaceDeleteOutcome::NotFound),
            412 => Ok(
                aos_hub_service::surface_write::SurfaceDeleteOutcome::PreconditionFailed {
                    detail: "backend object identity changed after inventory".to_string(),
                },
            ),
            status => anyhow::bail!(
                "s3 conditional DELETE {}: status {status}",
                self.surface.describe()
            ),
        }
    }

    async fn create_multipart(&self, path: &str) -> Result<String> {
        let url = self.surface.multipart_url(
            "create",
            path,
            None,
            None,
            aos_hub_model::clock::now_unix_secs(),
        )?;
        let mut response = self
            .egress
            .send(&url, "POST", Some(Vec::new()), None, None, None, None)
            .await
            .context("S3 create multipart gateway request")?;
        anyhow::ensure!(
            (200..300).contains(&response.status_code()),
            "S3 create multipart failed: {}",
            response.status_code()
        );
        let body = crate::consoleports::read_response_capped(
            &mut response,
            1024 * 1024,
            "S3 create multipart response",
        )
        .await?;
        let body = String::from_utf8(body).context("S3 create multipart response is not UTF-8")?;
        aos_hub_service::s3surface::parse_multipart_upload_id(&body)
    }

    async fn upload_part(
        &self,
        path: &str,
        upload_id: &str,
        part_number: u32,
        bytes: &[u8],
    ) -> Result<aos_hub_model::storage::PartTag> {
        let url = self.surface.multipart_url(
            "part",
            path,
            Some(upload_id),
            Some(part_number),
            aos_hub_model::clock::now_unix_secs(),
        )?;
        let response = self
            .egress
            .send(&url, "PUT", Some(bytes.to_vec()), None, None, None, None)
            .await
            .context("S3 upload-part gateway request")?;
        anyhow::ensure!(
            (200..300).contains(&response.status_code()),
            "S3 upload part failed: {}",
            response.status_code()
        );
        let etag = response
            .headers()
            .get("etag")?
            .context("S3 upload-part response omitted ETag")?;
        Ok(aos_hub_model::storage::PartTag { part_number, etag })
    }

    async fn complete_multipart(
        &self,
        path: &str,
        upload_id: &str,
        parts: &[aos_hub_model::storage::PartTag],
    ) -> Result<String> {
        let url = self.surface.multipart_url(
            "complete",
            path,
            Some(upload_id),
            None,
            aos_hub_model::clock::now_unix_secs(),
        )?;
        let body = aos_hub_service::s3surface::complete_multipart_xml(parts)?.into_bytes();
        let mut response = self
            .egress
            .send(
                &url,
                "POST",
                Some(body),
                Some("application/xml"),
                None,
                None,
                None,
            )
            .await
            .context("S3 complete-multipart gateway request")?;
        anyhow::ensure!(
            (200..300).contains(&response.status_code()),
            "S3 complete multipart failed: {}",
            response.status_code()
        );
        let body = crate::consoleports::read_response_capped(
            &mut response,
            1024 * 1024,
            "S3 complete multipart response",
        )
        .await?;
        let body =
            String::from_utf8(body).context("S3 complete multipart response is not UTF-8")?;
        aos_hub_service::s3surface::complete_multipart_etag(&body)
    }

    async fn abort_multipart(
        &self,
        path: &str,
        upload_id: &str,
    ) -> Result<aos_hub_model::storage::MultipartAbortOutcome> {
        let url = self.surface.multipart_url(
            "abort",
            path,
            Some(upload_id),
            None,
            aos_hub_model::clock::now_unix_secs(),
        )?;
        let response = self
            .egress
            .send(&url, "DELETE", None, None, None, None, None)
            .await
            .context("S3 abort-multipart gateway request")?;
        match response.status_code() {
            404 => Ok(aos_hub_model::storage::MultipartAbortOutcome::Absent),
            200..=299 => Ok(aos_hub_model::storage::MultipartAbortOutcome::Aborted),
            status => anyhow::bail!("S3 abort multipart failed: {status}"),
        }
    }
}
