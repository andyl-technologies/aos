//! Unit tests for the streaming transfer engine, retries, replayable sinks, and hashing.

use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;

use super::*;

#[derive(Default)]
struct MemorySink {
    bytes: std::sync::Mutex<Vec<u8>>,
}

impl crate::types::TransferSink for MemorySink {
    fn position(&self) -> Result<u64> {
        Ok(self.bytes.lock().unwrap().len() as u64)
    }

    fn write(&self, bytes: &[u8]) -> Result<()> {
        self.bytes.lock().unwrap().extend_from_slice(bytes);
        Ok(())
    }

    fn flush(&self) -> Result<()> {
        Ok(())
    }
}

#[test]
fn test_default_config() {
    let config = TransferEngineConfig::default();
    assert_eq!(config.min_speed, None);
    assert_eq!(config.min_speed_duration, Duration::from_secs(30));
}

#[test]
fn test_engine_creation() {
    let engine = TransferEngine::new(TransferEngineConfig::default());
    assert_eq!(engine.pool().config().max_total_connections, 64);
}

#[tokio::test]
async fn replayable_sink_retries_from_its_committed_position() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut first, _) = listener.accept().await.unwrap();
        let mut request = vec![0_u8; 2048];
        let count = first.read(&mut request).await.unwrap();
        assert!(!String::from_utf8_lossy(&request[..count]).contains("Range:"));
        first
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: close\r\n\r\nhello")
            .await
            .unwrap();
        drop(first);

        let (mut second, _) = listener.accept().await.unwrap();
        let count = second.read(&mut request).await.unwrap();
        assert!(
            String::from_utf8_lossy(&request[..count]).contains("range: bytes=5-")
                || String::from_utf8_lossy(&request[..count]).contains("Range: bytes=5-")
        );
        second
            .write_all(
                b"HTTP/1.1 206 Partial Content\r\nContent-Length: 6\r\nContent-Range: bytes 5-10/11\r\nConnection: close\r\n\r\n world",
            )
            .await
            .unwrap();
    });

    let mut config = TransferEngineConfig::default();
    config.retry.max_attempts = 2;
    config.retry.initial_delay = Duration::ZERO;
    config.retry.jitter = false;
    let engine = TransferEngine::new(config);
    let sink = Arc::new(MemorySink::default());
    let output: Arc<dyn crate::types::TransferSink> = sink.clone();
    let mut request = TransferRequest::get(&format!("http://{address}/image"))
        .with_resume()
        .with_expected_size(11)
        .with_maximum_bytes(11);
    request.output = TransferOutput::Sink(output);

    let result = engine.execute(request).await.unwrap();
    server.await.unwrap();
    assert_eq!(result.bytes_transferred, 11);
    assert_eq!(sink.bytes.lock().unwrap().as_slice(), b"hello world");
}

#[test]
fn test_engine_with_min_speed() {
    let config = TransferEngineConfig {
        min_speed: Some(1024),
        min_speed_duration: Duration::from_secs(10),
        ..Default::default()
    };
    let engine = TransferEngine::new(config);
    assert_eq!(engine.min_speed, Some(1024));
    assert_eq!(engine.min_speed_duration, Duration::from_secs(10));
}

#[test]
fn test_engine_auth() {
    let engine = TransferEngine::new(TransferEngineConfig::default());
    engine.auth().set(
        "example.com",
        crate::auth::Credential::Bearer {
            token: "test".to_string(),
            refresh: None,
        },
    );
    assert!(engine.auth().get("https://example.com/path").is_some());
}

#[test]
fn test_extract_host() {
    assert_eq!(
        extract_host("https://example.com/path"),
        Some("example.com".to_string())
    );
    assert_eq!(extract_host("s3://bucket/key"), Some("bucket".to_string()));
    assert_eq!(extract_host("not-a-url"), None);
}

#[tokio::test]
async fn test_execute_batch_empty() {
    let engine = TransferEngine::new(TransferEngineConfig::default());
    let results = engine.execute_batch(Vec::new()).await;
    assert!(results.is_empty());
}

#[tokio::test]
async fn batch_preserves_file_outputs_and_hash_verification() {
    let dir = tempfile::TempDir::new().unwrap();
    let first_source = dir.path().join("first-source");
    let second_source = dir.path().join("second-source");
    let first_destination = dir.path().join("first-destination");
    let second_destination = dir.path().join("second-destination");
    std::fs::write(&first_source, b"hello").unwrap();
    std::fs::write(&second_source, b"world").unwrap();

    let requests = vec![
        TransferRequest::get_to_file(
            &format!("file://{}", first_source.display()),
            first_destination.clone(),
        )
        .with_hash(
            crate::types::HashAlgorithm::Sha256,
            "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824",
        ),
        TransferRequest::get_to_file(
            &format!("file://{}", second_source.display()),
            second_destination.clone(),
        )
        .with_hash(
            crate::types::HashAlgorithm::Sha256,
            "486ea46224d1bb4fb680f34f7c9ad96a8f24ec88be73ea8e5a6c65260e9cb8a7",
        ),
    ];

    let engine = TransferEngine::new(TransferEngineConfig::default());
    let results = engine.execute_batch(requests).await;

    assert!(results.iter().all(Result::is_ok));
    assert_eq!(std::fs::read(first_destination).unwrap(), b"hello");
    assert_eq!(std::fs::read(second_destination).unwrap(), b"world");
    assert!(
        results
            .into_iter()
            .all(|result| result.unwrap().hash.is_some())
    );
}

#[tokio::test]
async fn test_head_file() {
    let dir = tempfile::TempDir::new().unwrap();
    let file_path = dir.path().join("test.txt");
    std::fs::write(&file_path, "hello").unwrap();

    let url = format!("file://{}", file_path.display());
    let engine = TransferEngine::new(TransferEngineConfig::default());
    let result = engine.head(&url).await.unwrap();
    assert_eq!(result.status, 200);
    assert_eq!(result.content_length, Some(5));
}

#[tokio::test]
async fn test_head_nonexistent() {
    let engine = TransferEngine::new(TransferEngineConfig::default());
    let result = engine
        .head("file:///tmp/aos_net_test_nonexistent_12345")
        .await
        .unwrap();
    assert_eq!(result.status, 404);
}

#[tokio::test]
async fn test_execute_file_get_memory() {
    let dir = tempfile::TempDir::new().unwrap();
    let file_path = dir.path().join("test.txt");
    std::fs::write(&file_path, "hello world").unwrap();

    let url = format!("file://{}", file_path.display());
    let engine = TransferEngine::new(TransferEngineConfig::default());
    let result = engine.execute(TransferRequest::get(&url)).await.unwrap();
    assert_eq!(result.status, 200);
    assert_eq!(result.body.unwrap(), b"hello world");
}

#[tokio::test]
async fn test_execute_file_get_to_file() {
    let dir = tempfile::TempDir::new().unwrap();
    let src_path = dir.path().join("src.txt");
    let dst_path = dir.path().join("dst.txt");
    std::fs::write(&src_path, "file content").unwrap();

    let url = format!("file://{}", src_path.display());
    let engine = TransferEngine::new(TransferEngineConfig::default());
    let result = engine
        .execute(TransferRequest::get_to_file(&url, dst_path.clone()))
        .await
        .unwrap();
    assert_eq!(result.status, 200);
    assert!(result.body.is_none());
    assert_eq!(std::fs::read_to_string(&dst_path).unwrap(), "file content");
}

#[tokio::test]
async fn test_execute_file_get_with_hash_correct() {
    let dir = tempfile::TempDir::new().unwrap();
    let file_path = dir.path().join("test.txt");
    std::fs::write(&file_path, "hello").unwrap();

    let url = format!("file://{}", file_path.display());
    let engine = TransferEngine::new(TransferEngineConfig::default());

    let result = engine
        .execute(TransferRequest::get(&url).with_hash(
            crate::types::HashAlgorithm::Sha256,
            "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824",
        ))
        .await
        .unwrap();
    assert_eq!(
        result.hash.as_deref(),
        Some("2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824")
    );
}

#[tokio::test]
async fn test_execute_file_get_with_hash_mismatch() {
    let dir = tempfile::TempDir::new().unwrap();
    let file_path = dir.path().join("test.txt");
    std::fs::write(&file_path, "hello").unwrap();

    let url = format!("file://{}", file_path.display());
    let engine = TransferEngine::new(TransferEngineConfig::default());

    let err = engine
        .execute(TransferRequest::get(&url).with_hash(
            crate::types::HashAlgorithm::Sha256,
            "0000000000000000000000000000000000000000000000000000000000000000",
        ))
        .await
        .unwrap_err();
    assert!(err.to_string().contains("hash mismatch"));
}

#[tokio::test]
async fn test_execute_file_get_to_file_with_hash() {
    let dir = tempfile::TempDir::new().unwrap();
    let src_path = dir.path().join("src.txt");
    let dst_path = dir.path().join("dst.txt");
    std::fs::write(&src_path, "hello").unwrap();

    let url = format!("file://{}", src_path.display());
    let engine = TransferEngine::new(TransferEngineConfig::default());

    // Correct hash with file output -- proves streaming hash works on file output.
    let result = engine
        .execute(
            TransferRequest::get_to_file(&url, dst_path.clone()).with_hash(
                crate::types::HashAlgorithm::Sha256,
                "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824",
            ),
        )
        .await
        .unwrap();
    assert_eq!(
        result.hash.as_deref(),
        Some("2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824")
    );
    assert_eq!(std::fs::read_to_string(&dst_path).unwrap(), "hello");
}

#[tokio::test]
async fn test_execute_rejects_response_over_maximum_bytes() {
    let dir = tempfile::TempDir::new().unwrap();
    let file_path = dir.path().join("test.txt");
    std::fs::write(&file_path, "five!").unwrap();

    let url = format!("file://{}", file_path.display());
    let engine = TransferEngine::new(TransferEngineConfig::default());
    let err = engine
        .execute(TransferRequest::get(&url).with_maximum_bytes(4))
        .await
        .unwrap_err();

    assert!(err.to_string().contains("exceeds the 4 byte limit"));
}

#[tokio::test]
async fn test_execute_file_get_callback() {
    let dir = tempfile::TempDir::new().unwrap();
    let file_path = dir.path().join("test.txt");
    std::fs::write(&file_path, "callback test").unwrap();

    let url = format!("file://{}", file_path.display());
    let engine = TransferEngine::new(TransferEngineConfig::default());

    let received = Arc::new(std::sync::Mutex::new(Vec::new()));
    let received_clone = Arc::clone(&received);

    let request = TransferRequest {
        url: url.clone(),
        method: crate::types::Method::Get,
        headers: Vec::new(),
        body: None,
        hash: None,
        maximum_bytes: None,
        expected_size: None,
        resume: false,
        output: TransferOutput::Callback(Box::new(move |data| {
            received_clone.lock().unwrap().extend_from_slice(data);
            Ok(())
        })),
    };

    let result = engine.execute(request).await.unwrap();
    assert_eq!(result.status, 200);
    assert!(result.bytes_transferred > 0);
    // Body should be None for callback output.
    assert!(result.body.is_none());

    let data = received.lock().unwrap();
    assert_eq!(data.as_slice(), b"callback test");
}

#[tokio::test]
async fn test_progress_fires_per_chunk() {
    let dir = tempfile::TempDir::new().unwrap();
    let file_path = dir.path().join("test.txt");
    std::fs::write(&file_path, "progress data").unwrap();

    let progress_calls = Arc::new(std::sync::Mutex::new(Vec::new()));
    let calls = Arc::clone(&progress_calls);

    struct TestObserver {
        calls: Arc<std::sync::Mutex<Vec<(String, u64)>>>,
    }
    impl TransferObserver for TestObserver {
        fn observe(&self, event: TransferEvent<'_>) {
            if let TransferEvent::Progress {
                url,
                transferred_bytes,
                ..
            } = event
            {
                self.calls
                    .lock()
                    .unwrap()
                    .push((url.to_string(), transferred_bytes));
            }
        }
    }

    let engine = TransferEngine::new(TransferEngineConfig::default());
    let observer = TestObserver { calls };
    let url = format!("file://{}", file_path.display());
    let _result = engine
        .execute_observed(TransferRequest::get(&url), &observer)
        .await
        .unwrap();

    let calls = progress_calls.lock().unwrap();
    assert!(!calls.is_empty());
    assert_eq!(calls.last().unwrap().1, 13);
}
