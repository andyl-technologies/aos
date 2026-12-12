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
