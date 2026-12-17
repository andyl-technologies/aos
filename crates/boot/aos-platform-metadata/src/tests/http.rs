//! Unit tests for `EngineHttp` timeout and response-body bounds.

use std::time::{Duration, Instant};

use aos_transfer::protocol::http::HttpStatusError;
use aos_transfer::transfer::{TransferEngine, TransferEngineConfig};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

use super::block_on;
use crate::http::{EngineHttp, MetadataHttp};

#[test]
fn production_http_timeout_bounds_a_nonresponding_endpoint() {
    block_on(async {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _connection = listener.accept().await;
            std::future::pending::<()>().await;
        });
        let http = EngineHttp::new(TransferEngine::new(TransferEngineConfig::default()))
            .with_timeout(Duration::from_millis(25));
        let started = Instant::now();
        let error = http
            .get(&format!("http://{address}/black-hole"), &[], 1024)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("timed out"));
        assert!(started.elapsed() < Duration::from_secs(1));
        server.abort();
    });
}

#[test]
fn production_http_bounds_content_length_and_chunked_bodies() {
    block_on(async {
        for (response, maximum, succeeds) in [
            (
                b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nabcd".as_slice(),
                4,
                true,
            ),
            (
                b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nabcd".as_slice(),
                3,
                false,
            ),
            (
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n2\r\nab\r\n2\r\ncd\r\n0\r\n\r\n".as_slice(),
                4,
                true,
            ),
            (
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n2\r\nab\r\n2\r\ncd\r\n0\r\n\r\n".as_slice(),
                3,
                false,
            ),
        ] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let response = response.to_vec();
            let server = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut request = [0u8; 1024];
                assert!(stream.read(&mut request).await.unwrap() > 0);
                let _ = stream.write_all(&response).await;
            });
            let mut config = TransferEngineConfig::default();
            config.retry.max_attempts = 1;
            let http = EngineHttp::new(TransferEngine::new(config));

            let result = http
                .get(&format!("http://{address}/metadata"), &[], maximum)
                .await;

            assert_eq!(result.is_ok(), succeeds);
            server.await.unwrap();
        }
    });
}

#[test]
fn production_http_bounds_put_success_and_error_bodies() {
    block_on(async {
        for (status, maximum, succeeds) in [(200, 4, true), (200, 3, false), (500, 3, false)] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let server = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut request = [0u8; 1024];
                assert!(stream.read(&mut request).await.unwrap() > 0);
                let response = format!(
                    "HTTP/1.1 {status} Reply\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n2\r\nab\r\n2\r\ncd\r\n0\r\n\r\n"
                );
                let _ = stream.write_all(response.as_bytes()).await;
            });
            let mut config = TransferEngineConfig::default();
            config.retry.max_attempts = 1;
            let http = EngineHttp::new(TransferEngine::new(config));

            let result = http
                .put(&format!("http://{address}/token"), Vec::new(), &[], maximum)
                .await;

            assert_eq!(result.is_ok(), succeeds);
            if status == 500 {
                let error = result.unwrap_err();
                let response = error
                    .chain()
                    .find_map(|cause| cause.downcast_ref::<HttpStatusError>())
                    .unwrap();
                assert_eq!(response.body.as_bytes(), b"abc");
            }
            server.await.unwrap();
        }
    });
}

#[test]
fn metadata_transfer_config_refuses_http_redirects() {
    block_on(async {
        let target_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = target_listener.local_addr().unwrap();
        let target_hit = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let target_hit_flag = std::sync::Arc::clone(&target_hit);
        let target_server = tokio::spawn(async move {
            if let Ok((mut stream, _)) = target_listener.accept().await {
                target_hit_flag.store(true, std::sync::atomic::Ordering::SeqCst);
                let mut buf = [0u8; 256];
                let _ = stream.read(&mut buf).await;
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .await;
            }
        });

        let redirect_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let redirect_addr = redirect_listener.local_addr().unwrap();
        let redirect_server = tokio::spawn(async move {
            let (mut stream, _) = redirect_listener.accept().await.unwrap();
            let mut request = [0u8; 1024];
            assert!(stream.read(&mut request).await.unwrap() > 0);
            let response = format!(
                "HTTP/1.1 302 Found\r\nLocation: http://{target_addr}/downgraded\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            let _ = stream.write_all(response.as_bytes()).await;
        });

        let mut config = crate::metadata_transfer_config();
        assert!(!config.follow_http_redirects);
        config.retry.max_attempts = 1;
        let http = EngineHttp::new(TransferEngine::new(config));

        let result = http
            .get(&format!("http://{redirect_addr}/host.nix"), &[], 1024)
            .await;

        tokio::time::timeout(Duration::from_secs(2), redirect_server)
            .await
            .expect("redirect server accepted the request")
            .unwrap();
        target_server.abort();
        assert!(
            !target_hit.load(std::sync::atomic::Ordering::SeqCst),
            "redirect target must never be contacted"
        );
        // TransferEngine with redirects disabled either surfaces a status error
        // (for 3xx) or returns the non-2xx 302 response (which `into_ok_body()`
        // rejects).
        match result {
            Ok(response) => {
                assert_eq!(response.status, 302);
                assert!(response.into_ok_body().is_none());
            }
            Err(error) => {
                let status = error
                    .chain()
                    .find_map(|cause| cause.downcast_ref::<HttpStatusError>())
                    .expect("redirect rejection should surface HttpStatusError");
                assert_eq!(status.status, 302);
            }
        }
    });
}

#[test]
fn production_http_surfaces_404_as_response_and_errors_on_other_statuses() {
    block_on(async {
        // 1. HTTP 404 must be returned as Ok(HttpResponse { status: 404, .. }) so
        //    cloud fetchers can treat absent optional attributes as Ok(None).
        let listener_404 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_404 = listener_404.local_addr().unwrap();
        let server_404 = tokio::spawn(async move {
            let (mut stream, _) = listener_404.accept().await.unwrap();
            let mut request = [0u8; 1024];
            assert!(stream.read(&mut request).await.unwrap() > 0);
            let _ = stream
                .write_all(
                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\nConnection: close\r\n\r\nnot found",
                )
                .await;
        });

        let mut config = TransferEngineConfig::default();
        config.retry.max_attempts = 1;
        let http = EngineHttp::new(TransferEngine::new(config));

        let resp_404 = http
            .get(&format!("http://{addr_404}/user-data-sig"), &[], 1024)
            .await
            .expect("HTTP 404 must surface as Ok(HttpResponse)");
        assert_eq!(resp_404.status, 404);
        assert_eq!(resp_404.body, b"not found");
        assert!(resp_404.into_ok_body().is_none());
        server_404.await.unwrap();

        // 2. Non-404 4xx/5xx (e.g., 500) must still return Err carrying HttpStatusError.
        let listener_500 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_500 = listener_500.local_addr().unwrap();
        let server_500 = tokio::spawn(async move {
            let (mut stream, _) = listener_500.accept().await.unwrap();
            let mut request = [0u8; 1024];
            assert!(stream.read(&mut request).await.unwrap() > 0);
            let _ = stream
                .write_all(
                    b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 4\r\nConnection: close\r\n\r\nboom",
                )
                .await;
        });

        let err_500 = http
            .get(&format!("http://{addr_500}/user-data"), &[], 1024)
            .await
            .expect_err("HTTP 500 must remain Err");
        let status_error = err_500
            .chain()
            .find_map(|cause| cause.downcast_ref::<HttpStatusError>())
            .expect("HTTP 500 error chain must contain HttpStatusError");
        assert_eq!(status_error.status, 500);
        assert_eq!(status_error.body, "boom");
        server_500.await.unwrap();
    });
}
