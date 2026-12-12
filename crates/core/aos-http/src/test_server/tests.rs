//! Unit tests for [`crate::test_server`].

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::atomic::{AtomicU64, Ordering};

use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;

use crate::client::{HttpClientConfig, build_client};

use super::*;

static TEMP_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

fn unique_temp_dir(prefix: &str) -> PathBuf {
    let seq = TEMP_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!("{prefix}-{}-{seq}", std::process::id()))
}

fn test_client() -> reqwest::Client {
    build_client(&HttpClientConfig::default().with_no_proxy(true)).unwrap()
}

#[tokio::test]
async fn serve_sequence_captures_headers_content_length_and_chunked_bodies() {
    let (server, captured_rx) = TestHttpServer::serve_sequence([
        TestResponse::json(201, &serde_json::json!({ "ok": true }))
            .unwrap()
            .with_header("X-Test", "alpha"),
        TestResponse::chunked(200, &[b"part-", b"two"]),
    ])
    .await
    .unwrap();

    let client = test_client();
    let first = client
        .post(server.url("/items?mode=fast"))
        .header("X-Custom", "Value-1")
        .body(r#"{"name":"widget"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(first.status(), reqwest::StatusCode::CREATED);
    assert_eq!(
        first
            .headers()
            .get("x-test")
            .and_then(|value| value.to_str().ok()),
        Some("alpha")
    );
    let first_json: serde_json::Value = first.json().await.unwrap();
    assert_eq!(first_json["ok"], serde_json::json!(true));

    // Send a raw HTTP/1.1 chunked request directly to exercise chunked request parsing.
    let mut raw_stream = TcpStream::connect(server.addr()).await.unwrap();
    raw_stream
        .write_all(
            b"PUT /upload HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\nX-Multi: one\r\nX-Multi: two\r\n\r\n5\r\nhello\r\n6;ext=1\r\n world\r\n0\r\n\r\n",
        )
        .await
        .unwrap();
    let mut raw_reply = Vec::new();
    raw_stream.read_to_end(&mut raw_reply).await.unwrap();
    let raw_reply_text = String::from_utf8(raw_reply).unwrap();
    assert!(raw_reply_text.starts_with("HTTP/1.1 200 OK\r\n"));
    assert!(raw_reply_text.contains("5\r\npart-\r\n3\r\ntwo\r\n0\r\n\r\n"));

    let captured = captured_rx.await.unwrap();
    assert_eq!(captured.len(), 2);

    assert_eq!(captured[0].method, "POST");
    assert_eq!(captured[0].target, "/items?mode=fast");
    assert_eq!(captured[0].path(), "/items");
    assert_eq!(captured[0].header("x-custom"), Some("Value-1"));
    assert_eq!(
        captured[0].body_json::<serde_json::Value>().unwrap()["name"],
        serde_json::json!("widget")
    );

    assert_eq!(captured[1].method, "PUT");
    assert_eq!(captured[1].target, "/upload");
    assert_eq!(captured[1].header("x-multi"), Some("one, two"));
    assert_eq!(captured[1].body, b"hello world");
}

#[tokio::test]
async fn serve_raw_once_and_serve_handler_work() {
    let raw_server = TestHttpServer::serve_raw_once(
        b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\nraw",
    )
    .await
    .unwrap();

    let client = test_client();
    let text = client
        .get(raw_server.url("/"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert_eq!(text, "raw");

    let handler_server = TestHttpServer::serve_handler(|req| match req.path() {
        "/ping" => TestResponse::ok_text("pong"),
        _ => TestResponse::status(404, "Not Found", b"nope"),
    })
    .await
    .unwrap();

    let pong = client
        .get(handler_server.url("/ping"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert_eq!(pong, "pong");

    let missing = client
        .get(handler_server.url("/missing"))
        .send()
        .await
        .unwrap();
    assert_eq!(missing.status(), reqwest::StatusCode::NOT_FOUND);
    assert_eq!(missing.text().await.unwrap(), "nope");
}

#[tokio::test]
async fn serve_connections_exposes_bound_addr_and_stream() {
    let server = TestHttpServer::serve_connections(|addr, req, mut stream| async move {
        let body = format!("{}@{}", req.path(), addr.port());
        let wire = TestResponse::ok_text(body).into_bytes();
        let _ = stream.write_all(&wire).await;
        let _ = stream.shutdown().await;
    })
    .await
    .unwrap();

    let client = test_client();
    let text = client
        .get(server.url("/echo"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert_eq!(text, format!("/echo@{}", server.addr().port()));
}

#[tokio::test]
async fn serve_scripted_handles_finite_steps_and_closes_listener() {
    let server = TestHttpServer::serve_scripted(
        |addr| vec![format!("first@{}", addr.port())],
        |label, req, mut stream| async move {
            let wire = TestResponse::ok_text(format!("{}:{label}", req.path())).into_bytes();
            let _ = stream.write_all(&wire).await;
            let _ = stream.shutdown().await;
        },
    )
    .await
    .unwrap();

    let client = test_client();
    let first = client
        .get(server.url("/step"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert_eq!(first, format!("/step:first@{}", server.addr().port()));

    // Once the finite script is exhausted the listener is closed.
    let second = client.get(server.url("/step")).send().await;
    assert!(second.is_err());
}

#[tokio::test]
async fn serve_static_dir_handles_get_head_percent_decoding_and_traversal_guards() {
    let root = unique_temp_dir("aos-http-static-test");
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("sub")).unwrap();
    std::fs::write(root.join("sub/hello world+1.txt"), b"static-payload").unwrap();

    let server = TestHttpServer::serve_static_dir(root.clone())
        .await
        .unwrap();
    let client = test_client();

    let get_resp = client
        .get(server.url("/sub/hello%20world%2B1.txt?cache=1"))
        .send()
        .await
        .unwrap();
    assert_eq!(get_resp.status(), reqwest::StatusCode::OK);
    assert_eq!(get_resp.bytes().await.unwrap().as_ref(), b"static-payload");

    let head_resp = client
        .head(server.url("/sub/hello%20world%2B1.txt"))
        .send()
        .await
        .unwrap();
    assert_eq!(head_resp.status(), reqwest::StatusCode::OK);
    assert_eq!(
        head_resp
            .headers()
            .get("content-length")
            .and_then(|value| value.to_str().ok()),
        Some("14")
    );
    assert!(head_resp.bytes().await.unwrap().is_empty());

    let dir_resp = client.get(server.url("/sub")).send().await.unwrap();
    assert_eq!(dir_resp.status(), reqwest::StatusCode::FORBIDDEN);

    let not_found = client.get(server.url("/nope")).send().await.unwrap();
    assert_eq!(not_found.status(), reqwest::StatusCode::NOT_FOUND);

    let method_not_allowed = client.post(server.url("/nope")).send().await.unwrap();
    assert_eq!(
        method_not_allowed.status(),
        reqwest::StatusCode::METHOD_NOT_ALLOWED
    );

    // Send raw percent-encoded traversal directly so URL normalization does not strip it.
    let mut raw_stream = TcpStream::connect(server.addr()).await.unwrap();
    raw_stream
        .write_all(b"GET /%2e%2e/etc/passwd HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
        .await
        .unwrap();
    let mut raw_reply = Vec::new();
    raw_stream.read_to_end(&mut raw_reply).await.unwrap();
    assert!(
        String::from_utf8_lossy(&raw_reply).starts_with("HTTP/1.1 403 Forbidden\r\n"),
        "expected 403 for traversal, got {}",
        String::from_utf8_lossy(&raw_reply)
    );

    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn serve_static_dir_rejects_oversized_headers_with_431() {
    let root = unique_temp_dir("aos-http-static-431-test");
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(root.join("ok.txt"), b"ok").unwrap();

    let server = TestHttpServer::serve_static_dir_with_max_header_bytes(root.clone(), 256)
        .await
        .unwrap();

    let client = test_client();
    let within_limit = client.get(server.url("/ok.txt")).send().await.unwrap();
    assert_eq!(within_limit.status(), reqwest::StatusCode::OK);
    assert_eq!(within_limit.text().await.unwrap(), "ok");

    // Incomplete headers that hit the byte limit before `\r\n\r\n` must fail immediately with 431.
    let mut incomplete_stream = TcpStream::connect(server.addr()).await.unwrap();
    let mut incomplete_headers = b"GET /ok.txt HTTP/1.1\r\nX-Pad: ".to_vec();
    incomplete_headers.resize(256, b'a');
    incomplete_stream
        .write_all(&incomplete_headers)
        .await
        .unwrap();
    let mut incomplete_reply = Vec::new();
    incomplete_stream
        .read_to_end(&mut incomplete_reply)
        .await
        .unwrap();
    assert!(
        String::from_utf8_lossy(&incomplete_reply)
            .starts_with("HTTP/1.1 431 Request Header Fields Too Large\r\n"),
        "expected 431 for incomplete oversized headers, got {}",
        String::from_utf8_lossy(&incomplete_reply)
    );

    // Complete headers exceeding the limit in a single write must also receive 431.
    let mut complete_stream = TcpStream::connect(server.addr()).await.unwrap();
    let mut complete_headers = b"GET /ok.txt HTTP/1.1\r\nX-Pad: ".to_vec();
    complete_headers.resize(260, b'b');
    complete_headers.extend_from_slice(b"\r\n\r\n");
    complete_stream.write_all(&complete_headers).await.unwrap();
    let mut complete_reply = Vec::new();
    complete_stream
        .read_to_end(&mut complete_reply)
        .await
        .unwrap();
    assert!(
        String::from_utf8_lossy(&complete_reply)
            .starts_with("HTTP/1.1 431 Request Header Fields Too Large\r\n"),
        "expected 431 for complete oversized headers, got {}",
        String::from_utf8_lossy(&complete_reply)
    );

    let _ = std::fs::remove_dir_all(&root);
}
