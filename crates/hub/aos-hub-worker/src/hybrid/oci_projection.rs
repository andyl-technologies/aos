//! Authenticated storage-side OCI document projection endpoint for Hybrid Worker.
//!
//! Serves `POST /_internal/storage/oci-document-projection` authenticated by the
//! paired `StorageWorkKey`. Reads the exact Managed deployment-R2 object beside
//! storage, verifies byte length, strong ETag, upload version, and SHA-256
//! digest, parses the bounded OCI manifest/index/config metadata, and returns a
//! signed [`OciProjectionReply`] without transmitting raw document bytes to
//! Native.

use aos_hub_db::oci_projection::guard::{
    MAX_OCI_PROJECTION_LOOKUP_BYTES, OCI_PROJECTION_SIGNATURE_HEADER, OciProjectionReply,
    sign_oci_projection_reply, verify_oci_projection_lookup,
};
use aos_hub_db::oci_projection::{MAX_OCI_PROJECTION_BYTES, OciDocumentProjection};
use aos_oci_types::Sha256Digest;
use worker::{Env, Headers, Method, Request, Response, Result};

use super::proxy::read_bounded_body;

/// Handles one authenticated storage-side OCI metadata readback challenge.
///
/// # Errors
///
/// Returns an error if required Worker bindings or response construction fail.
pub(super) async fn project_oci_document(mut request: Request, env: &Env) -> Result<Response> {
    if request.method() != Method::Post {
        return Response::error("method not allowed", 405);
    }

    // Workerd joins duplicate headers with `, `; require a single signature.
    let Some(signature) = request.headers().get(OCI_PROJECTION_SIGNATURE_HEADER)? else {
        return Response::error("OCI projection signature is required", 401);
    };
    if signature.contains(',') {
        return Response::error("OCI projection signature must be a single header", 401);
    }

    let Some(body) = read_bounded_body(&mut request, MAX_OCI_PROJECTION_LOOKUP_BYTES).await? else {
        return Response::error("OCI projection lookup body is too large", 413);
    };

    let key = super::load_storage_work_key(env)?;
    let deployment_id = env.var("HUB_DEPLOYMENT_ID")?.to_string();
    let Ok(latest_now) = u64::try_from(aos_hub_model::clock::now_unix_secs()) else {
        return Response::error("OCI projection clock is unavailable", 503);
    };

    let lookup =
        match verify_oci_projection_lookup(&key, &signature, &body, &deployment_id, latest_now) {
            Ok(lookup) => lookup,
            Err(_) => return Response::error("OCI projection lookup is not authorized", 401),
        };

    if !lookup.source.is_managed() {
        return Response::error("external OCI projection source is unsupported", 501);
    }

    let bucket = env.bucket(aos_hub_model::binding::DEPLOYMENT_R2_ATTACHMENT)?;
    let max_read_bytes = aos_oci_types::limits::MAX_JSON_BYTES.min(MAX_OCI_PROJECTION_BYTES);
    let snapshot =
        match crate::surface::hybrid_r2_read_exact_snapshot(bucket, &lookup.key, max_read_bytes)
            .await
        {
            Ok(Some(snapshot)) => snapshot,
            Ok(None) => return Response::error("not found", 404),
            Err(error) => {
                worker::console_error!("hybrid_oci_projection_read_failed: {error:#}");
                return Response::error("OCI projection storage read failed", 503);
            }
        };
    let (object, bytes) = snapshot;

    let etag_valid = aos_hub_model::delivery_http::strong_if_match_etag(&object.etag)
        .ok()
        .as_deref()
        == Some(object.etag.as_str());
    if bytes.len() > MAX_OCI_PROJECTION_BYTES
        || bytes.len() as u64 != lookup.descriptor.size
        || object.size != lookup.descriptor.size
        || !etag_valid
        || Sha256Digest::digest(&bytes) != lookup.descriptor.digest
    {
        return Response::error("stored OCI object differs from its descriptor", 422);
    }

    let projection = match OciDocumentProjection::from_stored_bytes(&lookup.descriptor, &bytes) {
        Ok(projection) => projection,
        Err(_) => return Response::error("stored OCI document is invalid", 422),
    };

    let Ok(observed_now) = u64::try_from(aos_hub_model::clock::now_unix_secs()) else {
        return Response::error("OCI projection clock is unavailable", 503);
    };
    let Some(observed_at) = observed_now.checked_add(lookup.clock_uncertainty_seconds) else {
        return Response::error("OCI projection clock overflowed", 503);
    };

    let reply = OciProjectionReply {
        request: lookup,
        object,
        projection,
        observed_at,
    };
    let signed = match sign_oci_projection_reply(&key, &reply) {
        Ok(signed) => signed,
        Err(error) => {
            worker::console_error!("hybrid_oci_projection_sign_failed: {error:#}");
            return Response::error("OCI projection reply signing failed", 503);
        }
    };

    let headers = Headers::new();
    headers.set("content-type", "application/json")?;
    headers.set("cache-control", "private, no-store")?;
    headers.set(OCI_PROJECTION_SIGNATURE_HEADER, &signed.signature)?;
    Ok(Response::from_bytes(signed.body)?.with_headers(headers))
}
