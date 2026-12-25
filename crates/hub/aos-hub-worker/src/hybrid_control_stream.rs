//! Bounded response-size policy and streaming pass-through for hybrid control
//! responses.
//!
//! Large `POST /aos.hub.v1.*` Connect RPC replies (such as
//! `SealRegistryPublicationManifest` or `CompleteRegistryPublication` carrying
//! tens of thousands of publication objects) can exceed the 8 MiB buffered
//! control limit while staying well within the 64 MiB client RPC cap. Streaming
//! those responses through a checked byte counter avoids allocating tens of MiB
//! in Wasm linear memory while still failing closed on oversized or malformed
//! responses. `GET` control responses remain strictly buffered under 8 MiB and
//! subject to the 256 KiB edge-cache policy.

use futures_util::{Stream, StreamExt as _};

/// Maximum buffered body accepted for non-RPC hybrid control responses (`GET`,
/// etc.).
pub(crate) const MAX_CONTROL_RESPONSE_BYTES: usize = 8 * 1024 * 1024;

/// Maximum streamed body accepted for `POST` Connect RPC control responses,
/// matching `aos_hub_api::limits::MAX_CONNECT_RPC_FRAME_BYTES`.
pub(crate) const MAX_RPC_CONTROL_RESPONSE_BYTES: usize =
    aos_hub_api::limits::MAX_CONNECT_RPC_FRAME_BYTES;

/// Validates that a `worker_proxy` upload's cumulative object size stays within
/// [`aos_hub_api::limits::MAX_WORKER_PROXY_OBJECT_BYTES`] (64 MiB).
pub(crate) fn validate_worker_proxy_upload_size(
    object_label: &str,
    cumulative_bytes: u64,
) -> std::result::Result<(), String> {
    aos_hub_api::limits::validate_worker_proxy_object_bytes(object_label, cumulative_bytes)
}

/// Returns whether a hybrid origin control response should stream under
/// [`MAX_RPC_CONTROL_RESPONSE_BYTES`] instead of buffering under
/// [`MAX_CONTROL_RESPONSE_BYTES`].
///
/// Only non-cacheable `POST` Connect RPC routes qualify; `GET` responses keep
/// bounded 8 MiB buffering and the 256 KiB edge-cache path unchanged.
#[must_use]
pub(crate) fn is_streamed_control_response(method: &str, path: &str) -> bool {
    method.eq_ignore_ascii_case("POST") && path.starts_with("/aos.hub.v1.")
}

/// Validates an optional `Content-Length` header against `max_bytes`.
///
/// Missing headers return `true` because transfer-encoded streams are bounded
/// chunk-by-chunk by [`bounded_byte_stream`]. Present headers fail closed when
/// unparseable or larger than `max_bytes`.
#[must_use]
pub(crate) fn declared_content_length_within_limit(header: Option<&str>, max_bytes: usize) -> bool {
    match header {
        None => true,
        Some(raw) => raw
            .trim()
            .parse::<usize>()
            .is_ok_and(|length| length <= max_bytes),
    }
}

/// Wraps an upstream byte stream so it forwards chunks without full-body
/// buffering and aborts with `on_limit()` the instant total forwarded bytes
/// would exceed `max_bytes`.
pub(crate) fn bounded_byte_stream<S, E>(
    stream: S,
    max_bytes: usize,
    on_limit: fn() -> E,
) -> impl Stream<Item = std::result::Result<Vec<u8>, E>>
where
    S: Stream<Item = std::result::Result<Vec<u8>, E>>,
{
    let pinned = Box::pin(stream);
    futures_util::stream::try_unfold(
        (pinned, 0_usize),
        move |(mut inner, forwarded)| async move {
            match inner.next().await {
                None => Ok(None),
                Some(Err(error)) => Err(error),
                Some(Ok(chunk)) => {
                    let Some(next_total) = forwarded.checked_add(chunk.len()) else {
                        return Err(on_limit());
                    };
                    if next_total > max_bytes {
                        return Err(on_limit());
                    }
                    Ok(Some((chunk, (inner, next_total))))
                }
            }
        },
    )
}

#[cfg(test)]
mod tests {
    use futures_util::{TryStreamExt as _, stream};

    use super::*;

    #[test]
    fn only_post_connect_rpc_routes_use_streamed_control_limit() {
        assert!(is_streamed_control_response(
            "POST",
            "/aos.hub.v1.PublishService/SealRegistryPublicationManifest"
        ));
        assert!(is_streamed_control_response(
            "POST",
            "/aos.hub.v1.PublishService/BeginDeltaRegistryPublication"
        ));
        assert!(is_streamed_control_response(
            "POST",
            "/aos.hub.v1.PublishService/CompleteRegistryPublication"
        ));
        assert!(is_streamed_control_response(
            "POST",
            "/aos.hub.v1.PublishService/GetRegistryPublication"
        ));

        assert!(!is_streamed_control_response(
            "GET",
            "/aos.hub.v1.PublishService/GetRegistryPublication"
        ));
        assert!(!is_streamed_control_response(
            "HEAD",
            "/aos.hub.v1.PublishService/GetRegistryPublication"
        ));
        assert!(!is_streamed_control_response("GET", "/-/instance"));
        assert!(!is_streamed_control_response("POST", "/-/instance"));
    }

    #[test]
    fn declared_content_length_fails_closed_above_limit_or_malformed() {
        assert!(declared_content_length_within_limit(
            None,
            MAX_RPC_CONTROL_RESPONSE_BYTES
        ));
        assert!(declared_content_length_within_limit(
            Some("0"),
            MAX_RPC_CONTROL_RESPONSE_BYTES
        ));
        assert!(declared_content_length_within_limit(
            Some(&MAX_RPC_CONTROL_RESPONSE_BYTES.to_string()),
            MAX_RPC_CONTROL_RESPONSE_BYTES
        ));
        assert!(!declared_content_length_within_limit(
            Some(&(MAX_RPC_CONTROL_RESPONSE_BYTES + 1).to_string()),
            MAX_RPC_CONTROL_RESPONSE_BYTES
        ));
        assert!(!declared_content_length_within_limit(
            Some("not-a-length"),
            MAX_RPC_CONTROL_RESPONSE_BYTES
        ));
        assert!(!declared_content_length_within_limit(
            Some("-1"),
            MAX_RPC_CONTROL_RESPONSE_BYTES
        ));
    }

    #[tokio::test]
    async fn bounded_byte_stream_forwards_exact_limit_and_aborts_above_limit() {
        let exact = stream::iter(vec![
            Ok::<Vec<u8>, &'static str>(vec![1, 2, 3]),
            Ok(vec![4, 5]),
        ]);
        let collected = bounded_byte_stream(exact, 5, || "limit")
            .try_collect::<Vec<_>>()
            .await;
        assert_eq!(collected, Ok(vec![vec![1, 2, 3], vec![4, 5]]));

        let oversized = stream::iter(vec![
            Ok::<Vec<u8>, &'static str>(vec![1, 2, 3]),
            Ok(vec![4, 5, 6]),
        ]);
        let err = bounded_byte_stream(oversized, 5, || "limit")
            .try_collect::<Vec<_>>()
            .await;
        assert_eq!(err, Err("limit"));

        let upstream_err = stream::iter(vec![
            Ok::<Vec<u8>, &'static str>(vec![1]),
            Err("upstream-failure"),
        ]);
        let err = bounded_byte_stream(upstream_err, 5, || "limit")
            .try_collect::<Vec<_>>()
            .await;
        assert_eq!(err, Err("upstream-failure"));

        let empty = stream::iter(Vec::<std::result::Result<Vec<u8>, &'static str>>::new());
        let collected = bounded_byte_stream(empty, 5, || "limit")
            .try_collect::<Vec<_>>()
            .await;
        assert_eq!(collected, Ok(Vec::new()));
    }

    #[test]
    fn worker_proxy_upload_ceiling_accepts_64_mib_and_rejects_64_mib_plus_one() {
        let limit = aos_hub_api::limits::MAX_WORKER_PROXY_OBJECT_BYTES;
        assert!(validate_worker_proxy_upload_size("upload-1", limit).is_ok());
        let err = validate_worker_proxy_upload_size("upload-1", limit + 1).unwrap_err();
        assert!(err.contains("HUB_HYBRID_UPLOAD_MODE=direct"), "{err}");
    }
}
