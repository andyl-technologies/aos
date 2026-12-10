//! Unit tests for HTTP protocol resume validation, bounded bodies, auth headers, and redirects.

use anyhow::Result;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use crate::auth::Credential;
use crate::pool::PoolConfig;
use crate::protocol::Protocol;
use crate::types::{Method, TransferOutput, TransferRequest};

use super::resume::{bounded_error_body, bounded_response_body, validate_resumed_response};
use super::{HttpProtocol, HttpStatusError};

async fn spawn_single_response_server(status_line: &'static str, body: Vec<u8>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback");
    let addr = listener.local_addr().expect("local addr");

    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept connection");
        let mut request_buf = [0_u8; 4096];
        let _ = stream.read(&mut request_buf).await;

        let header = format!(
            "HTTP/1.1 {status_line}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        let _ = stream.write_all(header.as_bytes()).await;
        let _ = stream.write_all(&body).await;
        let _ = stream.shutdown().await;
    });

    format!("http://{addr}/object")
}

fn test_protocol() -> HttpProtocol {
    let client = reqwest::Client::builder()
        .no_proxy()
        .build()
        .expect("build test client");
    HttpProtocol::with_client(client)
}

#[tokio::test]
async fn do_post_enforces_maximum_bytes_on_success() {
    let protocol = test_protocol();

    let ok_url = spawn_single_response_server("200 OK", b"hello".to_vec()).await;
    let ok_req = TransferRequest::post(&ok_url, b"payload".to_vec()).with_maximum_bytes(5);
    let result = protocol.execute(&ok_req, None).await.expect("within cap");
    assert_eq!(result.status, 200);
    assert_eq!(result.body.as_deref(), Some(b"hello".as_slice()));

    let over_url = spawn_single_response_server("200 OK", b"hello!".to_vec()).await;
    let over_req = TransferRequest::post(&over_url, b"payload".to_vec()).with_maximum_bytes(5);
    let err = protocol
        .execute(&over_req, None)
        .await
        .expect_err("oversized POST response must fail");
    assert!(err.to_string().contains("exceeds the 5 byte limit"));
}

#[tokio::test]
async fn do_post_returns_typed_http_status_error_with_bounded_body() {
    let protocol = test_protocol();
    let url = spawn_single_response_server("429 Too Many Requests", vec![b'x'; 20_000]).await;
    let request = TransferRequest::post(&url, b"body".to_vec()).with_maximum_bytes(128);

    let err = protocol
        .execute(&request, None)
        .await
        .expect_err("429 must fail");
    let status_err = err
        .downcast_ref::<HttpStatusError>()
        .expect("POST error must be typed HttpStatusError");
    assert_eq!(status_err.status, 429);
    assert_eq!(status_err.body.len(), 128);
}

#[tokio::test]
async fn do_delete_returns_typed_http_status_error_with_bounded_body() {
    let protocol = test_protocol();
    let url = spawn_single_response_server("503 Service Unavailable", vec![b'y'; 20_000]).await;
    let mut request = TransferRequest::head(&url).with_maximum_bytes(64);
    request.method = Method::Delete;

    let err = protocol
        .execute(&request, None)
        .await
        .expect_err("503 must fail");
    let status_err = err
        .downcast_ref::<HttpStatusError>()
        .expect("DELETE error must be typed HttpStatusError");
    assert_eq!(status_err.status, 503);
    assert_eq!(status_err.body.len(), 64);
}

async fn spawn_custom_response_server(raw_response: Vec<u8>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback");
    let addr = listener.local_addr().expect("local addr");

    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept connection");
        let mut request_buf = [0_u8; 4096];
        let _ = stream.read(&mut request_buf).await;
        let _ = stream.write_all(&raw_response).await;
        let _ = stream.shutdown().await;
    });

    format!("http://{addr}/object")
}

async fn raw_reqwest_response(raw_response: Vec<u8>) -> reqwest::Response {
    let url = spawn_custom_response_server(raw_response).await;
    let client = reqwest::Client::builder()
        .no_proxy()
        .build()
        .expect("build client");
    client.get(&url).send().await.expect("send request")
}

#[tokio::test]
async fn validate_resumed_response_accepts_exact_206_and_rejects_mismatches() {
    let ok = raw_reqwest_response(
        b"HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 5-9/10\r\nContent-Length: 5\r\nConnection: close\r\n\r\n56789"
            .to_vec(),
    )
    .await;
    validate_resumed_response(&ok, 5, Some(10), "http://example/obj")
        .expect("exact matching 206 must succeed");

    let non_206 = raw_reqwest_response(
        b"HTTP/1.1 200 OK\r\nContent-Range: bytes 5-9/10\r\nContent-Length: 5\r\nConnection: close\r\n\r\n56789"
            .to_vec(),
    )
    .await;
    let err = validate_resumed_response(&non_206, 5, Some(10), "http://example/obj")
        .expect_err("200 must be rejected by validate_resumed_response");
    assert!(err.to_string().contains("expected 206 Partial Content"));

    let missing_header = raw_reqwest_response(
        b"HTTP/1.1 206 Partial Content\r\nContent-Length: 5\r\nConnection: close\r\n\r\n56789"
            .to_vec(),
    )
    .await;
    let err = validate_resumed_response(&missing_header, 5, Some(10), "http://example/obj")
        .expect_err("missing Content-Range must fail");
    assert!(err.to_string().contains("omitted Content-Range"));

    let wrong_start = raw_reqwest_response(
        b"HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 4-9/10\r\nContent-Length: 6\r\nConnection: close\r\n\r\n456789"
            .to_vec(),
    )
    .await;
    let err = validate_resumed_response(&wrong_start, 5, Some(10), "http://example/obj")
        .expect_err("wrong start offset must fail");
    assert!(err.to_string().contains("starts at byte 4, expected 5"));

    let bad_total = raw_reqwest_response(
        b"HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 5-9/11\r\nContent-Length: 5\r\nConnection: close\r\n\r\n56789"
            .to_vec(),
    )
    .await;
    let err = validate_resumed_response(&bad_total, 5, Some(10), "http://example/obj")
        .expect_err("total size mismatch must fail");
    assert!(err.to_string().contains("inconsistent Content-Range"));

    let truncated_end = raw_reqwest_response(
        b"HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 5-8/10\r\nContent-Length: 4\r\nConnection: close\r\n\r\n5678"
            .to_vec(),
    )
    .await;
    let err = validate_resumed_response(&truncated_end, 5, Some(10), "http://example/obj")
        .expect_err("end mismatch must fail");
    assert!(err.to_string().contains("inconsistent Content-Range"));
}

#[tokio::test]
async fn do_get_resume_handles_200_fallback_for_file_and_rejects_ignored_range_for_sink() {
    let protocol = test_protocol();

    // File output: 200 OK restarts cleanly from byte 0 instead of appending.
    let dir = tempfile::tempdir().expect("tempdir");
    let dest = dir.path().join("partial.bin");
    tokio::fs::write(&dest, b"stale")
        .await
        .expect("seed partial file");
    let url = spawn_single_response_server("200 OK", b"fresh-full-body".to_vec()).await;
    let request = TransferRequest::get_to_file(&url, dest.clone()).with_resume();
    let result = protocol
        .execute(&request, None)
        .await
        .expect("200 fallback should restart file download");
    assert_eq!(result.status, 200);
    assert!(!result.resumed);
    assert_eq!(
        tokio::fs::read(&dest).await.expect("read restarted file"),
        b"fresh-full-body"
    );

    // Sink output: a server that ignores Range and returns 200 must fail closed.
    struct PreSeededSink(u64);
    impl crate::types::TransferSink for PreSeededSink {
        fn position(&self) -> Result<u64> {
            Ok(self.0)
        }
        fn write(&self, _bytes: &[u8]) -> Result<()> {
            Ok(())
        }
        fn flush(&self) -> Result<()> {
            Ok(())
        }
    }
    let sink_url = spawn_single_response_server("200 OK", b"full-body".to_vec()).await;
    let mut sink_req = TransferRequest::get(&sink_url).with_resume();
    sink_req.output = TransferOutput::Sink(std::sync::Arc::new(PreSeededSink(4)));
    let err = protocol
        .execute(&sink_req, None)
        .await
        .expect_err("sink must reject 200 OK when Range was sent");
    assert!(err.to_string().contains("server ignored the resume range"));
}

#[tokio::test]
async fn bounded_error_body_and_bounded_response_body_enforce_limits() {
    // Invalid UTF-8 bytes expand to 3-byte U+FFFD replacement chars; body must stay <= limit.
    let bad_utf8_resp = raw_reqwest_response(
        [
            b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 10\r\nConnection: close\r\n\r\n"
                .as_slice(),
            &[0xff; 10],
        ]
        .concat(),
    )
    .await;
    let body = bounded_error_body(bad_utf8_resp, Some(5)).await;
    assert!(body.len() <= 5);
    assert!(std::str::from_utf8(body.as_bytes()).is_ok());

    // Oversized Content-Length is rejected before buffering.
    let cl_over = raw_reqwest_response(
        b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\n0123456789".to_vec(),
    )
    .await;
    let err = bounded_response_body(cl_over, Some(8))
        .await
        .expect_err("oversized Content-Length must fail");
    assert!(err.to_string().contains("exceeds the 8 byte limit"));

    // Oversized chunked response (no Content-Length) is rejected mid-stream.
    let chunked_over = raw_reqwest_response(
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nhello\r\n5\r\nworld\r\n0\r\n\r\n"
            .to_vec(),
    )
    .await;
    let err = bounded_response_body(chunked_over, Some(7))
        .await
        .expect_err("oversized chunked body must fail");
    assert!(err.to_string().contains("exceeds the 7 byte limit"));

    // Within-limit chunked response succeeds.
    let chunked_ok = raw_reqwest_response(
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nhello\r\n0\r\n\r\n"
            .to_vec(),
    )
    .await;
    assert_eq!(
        bounded_response_body(chunked_ok, Some(5))
            .await
            .expect("within limit"),
        b"hello"
    );
}

#[test]
fn apply_auth_and_explicit_authorization_header_behavior() {
    let protocol = test_protocol();
    let client = protocol.client().expect("client");

    let bearer_req = protocol
        .apply_auth(
            client.get("http://127.0.0.1/test"),
            Some(&Credential::Bearer {
                token: "secret-tok".to_string(),
                refresh: None,
            }),
        )
        .build()
        .expect("build bearer");
    assert_eq!(
        bearer_req
            .headers()
            .get(reqwest::header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok()),
        Some("Bearer secret-tok")
    );

    let basic_req = protocol
        .apply_auth(
            client.get("http://127.0.0.1/test"),
            Some(&Credential::Basic {
                username: "alice".to_string(),
                password: "pw".to_string(),
            }),
        )
        .build()
        .expect("build basic");
    assert_eq!(
        basic_req
            .headers()
            .get(reqwest::header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok()),
        Some("Basic YWxpY2U6cHc=")
    );

    let custom_req = protocol
        .apply_auth(
            client.get("http://127.0.0.1/test"),
            Some(&Credential::Header {
                name: "X-Api-Key".to_string(),
                value: "k-123".to_string(),
            }),
        )
        .build()
        .expect("build custom header");
    assert_eq!(
        custom_req
            .headers()
            .get("x-api-key")
            .and_then(|v| v.to_str().ok()),
        Some("k-123")
    );

    // Explicit Authorization in request.headers suppresses the engine credential.
    let tx_req = TransferRequest::get("http://127.0.0.1/test")
        .with_header("Authorization", "Bearer explicit-only");
    let built = protocol
        .apply_headers_and_auth(
            client.get(&tx_req.url),
            &tx_req,
            Some(&Credential::Bearer {
                token: "engine-cred".to_string(),
                refresh: None,
            }),
        )
        .build()
        .expect("build explicit auth");
    let auth_values: Vec<&str> = built
        .headers()
        .get_all(reqwest::header::AUTHORIZATION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .collect();
    assert_eq!(auth_values, vec!["Bearer explicit-only"]);
}

#[tokio::test]
async fn redirect_policy_controls_whether_302_is_followed() {
    let target_url = spawn_single_response_server("200 OK", b"redirected-ok".to_vec()).await;
    let redirect_raw = format!(
        "HTTP/1.1 302 Found\r\nLocation: {target_url}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    )
    .into_bytes();

    let no_follow_url = spawn_custom_response_server(redirect_raw.clone()).await;
    let no_follow = HttpProtocol::try_with_pool_config_and_redirects(&PoolConfig::default(), false)
        .expect("build no-redirect protocol");
    let res = no_follow
        .execute(&TransferRequest::get(&no_follow_url), None)
        .await
        .expect("302 should return directly when redirects disabled");
    assert_eq!(res.status, 302);

    let follow_url = spawn_custom_response_server(redirect_raw).await;
    let follow = HttpProtocol::try_with_pool_config_and_redirects(&PoolConfig::default(), true)
        .expect("build follow-redirect protocol");
    let res = follow
        .execute(&TransferRequest::get(&follow_url), None)
        .await
        .expect("302 should be followed when enabled");
    assert_eq!(res.status, 200);
    assert_eq!(res.body.as_deref(), Some(b"redirected-ok".as_slice()));
}
