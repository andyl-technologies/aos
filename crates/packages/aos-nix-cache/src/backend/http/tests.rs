//! Unit tests for the HTTP(S) cache backend and Hub Connect-JSON helpers.

use aos_transfer::TransferRequest;

use super::*;
use crate::backend::AuthOptions;
use aos_transfer::TransferEngineConfig;

async fn make_backend(base_url: &str) -> HttpBackend {
    let engine = Arc::new(TransferEngine::new(TransferEngineConfig::default()));
    let auth = AuthOptions {
        view: "default".to_string(),
        ..Default::default()
    };
    HttpBackend::new(base_url, &auth, engine).await.unwrap()
}

#[tokio::test]
async fn static_file_identity_treats_only_not_found_as_absent() -> anyhow::Result<()> {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::TcpListener;

    for status in [404, 401] {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let origin = format!("http://{}", listener.local_addr()?);
        let server = tokio::spawn(async move {
            let (mut connection, _) = listener.accept().await?;
            let mut request = Vec::new();
            let mut buffer = [0_u8; 1024];
            while !request.windows(4).any(|bytes| bytes == b"\r\n\r\n") {
                let count = connection.read(&mut buffer).await?;
                anyhow::ensure!(count > 0 && request.len() < 8192, "invalid test request");
                request.extend_from_slice(&buffer[..count]);
            }
            assert!(request.starts_with(b"GET /objects/pack/test.pack HTTP/1.1\r\n"));
            let reason = if status == 404 {
                "Not Found"
            } else {
                "Unauthorized"
            };
            let response = format!(
                "HTTP/1.1 {status} {reason}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            connection.write_all(response.as_bytes()).await?;
            Ok::<_, anyhow::Error>(())
        });
        let backend = make_backend(&origin).await;

        let identity = backend.static_file_identity("objects/pack/test.pack").await;

        if status == 404 {
            assert!(identity?.is_none());
        } else {
            let error = identity.unwrap_err();
            assert_eq!(
                error
                    .downcast_ref::<aos_transfer::protocol::http::HttpStatusError>()
                    .map(|error| error.status),
                Some(401)
            );
        }
        tokio::time::timeout(std::time::Duration::from_secs(5), server).await???;
    }
    Ok(())
}

#[tokio::test]
async fn multipart_requests_classify_only_not_found_as_expired() -> anyhow::Result<()> {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::TcpListener;

    for complete in [false, true] {
        for status in [404, 401] {
            let listener = TcpListener::bind("127.0.0.1:0").await?;
            let origin = format!("http://{}", listener.local_addr()?);
            let server = tokio::spawn(async move {
                let (mut connection, _) = listener.accept().await?;
                let mut request = Vec::new();
                let mut buffer = [0_u8; 1024];
                let head_end = loop {
                    let count = connection.read(&mut buffer).await?;
                    anyhow::ensure!(count > 0 && request.len() < 8192, "invalid test request");
                    request.extend_from_slice(&buffer[..count]);
                    if let Some(index) = request.windows(4).position(|bytes| bytes == b"\r\n\r\n") {
                        break index + 4;
                    }
                };
                let head = std::str::from_utf8(&request[..head_end])?.to_ascii_lowercase();
                let content_length = head
                    .lines()
                    .find_map(|line| line.strip_prefix("content-length:"))
                    .map(|length| length.trim().parse::<usize>())
                    .transpose()?
                    .unwrap_or(0);
                while request.len() < head_end + content_length {
                    let count = connection.read(&mut buffer).await?;
                    anyhow::ensure!(count > 0, "test upload body ended early");
                    request.extend_from_slice(&buffer[..count]);
                }
                let expected = if complete {
                    "post /aos.hub.v1.binarycacheservice/completecachemultipartupload "
                } else {
                    "put /aos.hub.v1.binarycacheservice/uploadpart/expired/1 "
                };
                assert!(head.starts_with(expected));
                let reason = if status == 404 {
                    "Not Found"
                } else {
                    "Unauthorized"
                };
                let response = format!(
                    "HTTP/1.1 {status} {reason}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
                connection.write_all(response.as_bytes()).await?;
                Ok::<_, anyhow::Error>(())
            });
            let mut config = TransferEngineConfig::default();
            config.retry.max_attempts = 1;
            let engine = Arc::new(TransferEngine::new(config));
            let backend = HttpBackend::new(&origin, &AuthOptions::default(), engine).await?;

            let result = if complete {
                backend
                    .complete_multipart("nar/exact", "expired", &[(1, "etag".into())])
                    .await
            } else {
                backend
                    .upload_part("nar/exact", "expired", 1, b"x")
                    .await
                    .map(|_| ())
            };

            let error = result.unwrap_err();
            assert_eq!(
                error
                    .downcast_ref::<super::super::MultipartSessionExpired>()
                    .is_some(),
                status == 404
            );
            if status == 401 {
                assert!(format!("{error:#}").contains("HTTP 401"));
            }
            tokio::time::timeout(std::time::Duration::from_secs(5), server).await???;
        }
    }
    Ok(())
}

#[tokio::test]
async fn origin_strips_view_path() {
    let backend = make_backend("http://127.0.0.1:15000/default").await;
    assert_eq!(backend.transport.origin, "http://127.0.0.1:15000");
}

#[tokio::test]
async fn narinfo_url_does_not_double_view() {
    let backend = make_backend("http://127.0.0.1:15000/default").await;
    assert_eq!(
        backend.transport.narinfo_url("abc"),
        "http://127.0.0.1:15000/default/abc.narinfo"
    );
}

#[tokio::test]
async fn nar_url_does_not_double_view() {
    let backend = make_backend("http://127.0.0.1:15000/default").await;
    assert_eq!(
        backend.transport.nar_url("nar/x.nar.zst"),
        "http://127.0.0.1:15000/default/nar/x.nar.zst"
    );
}

#[test]
fn connect_json_requests_carry_protocol_version() {
    let mut request = TransferRequest::post("https://hub.example/rpc", Vec::new());
    hub::add_connect_json_headers(&mut request);

    assert!(request.headers.iter().any(|(name, value)| {
        name.eq_ignore_ascii_case("content-type") && value == "application/json"
    }));
    assert!(request.headers.iter().any(|(name, value)| {
        name.eq_ignore_ascii_case("connect-protocol-version") && value == "1"
    }));
}

#[test]
fn connect_json_encodes_u64_values_as_decimal_strings() {
    let size = u64::MAX;
    let single = serde_json::json!({ "size": hub::connect_json_u64(size) });
    let batch = serde_json::json!({ "sizes": [hub::connect_json_u64(size)] });

    assert_eq!(single["size"], size.to_string());
    assert_eq!(batch["sizes"][0], size.to_string());
}

#[test]
fn multipart_admission_decodes_proto_json_u64_strings() {
    let response: aos_hub_api::BeginCacheMultipartUploadResponse =
        serde_json::from_value(serde_json::json!({
            "uploadId": "upload-one",
            "partSize": "8388608",
            "partUploadUrl": "https://hub.example/upload/one",
        }))
        .unwrap();

    assert_eq!(response.part_size, 8 * 1024 * 1024);
}
