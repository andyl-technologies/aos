//! Unit tests for the local filesystem (`file://`) transfer protocol.

use std::time::Duration;

use super::conditional_ops::{PutSource, conditional_write};
use super::*;
use crate::protocol::conditional::{WritePrecondition, content_version};

#[test]
fn test_parse_url() {
    let path = FsProtocol::parse_url("file:///tmp/test/file.txt").unwrap();
    assert_eq!(path, PathBuf::from("/tmp/test/file.txt"));
}

#[test]
fn test_parse_url_invalid() {
    assert!(FsProtocol::parse_url("not-a-url").is_err());
}

#[tokio::test]
async fn test_head_nonexistent() {
    let proto = FsProtocol::new();
    let request = TransferRequest::head("file:///tmp/nonexistent_aos_test_file_12345");
    let result = proto.execute(&request, None).await.unwrap();
    assert_eq!(result.status, 404);
}

#[tokio::test]
async fn test_put_get_delete() {
    let dir = tempfile::TempDir::new().unwrap();
    let file_path = dir.path().join("test.txt");
    let url = format!("file://{}", file_path.display());

    let proto = FsProtocol::new();

    // PUT
    let put_req = TransferRequest::put(&url, b"hello world".to_vec());
    let result = proto.execute(&put_req, None).await.unwrap();
    assert_eq!(result.status, 200);
    assert_eq!(result.bytes_transferred, 11);

    // HEAD
    let head_req = TransferRequest::head(&url);
    let result = proto.execute(&head_req, None).await.unwrap();
    assert_eq!(result.status, 200);
    assert_eq!(result.content_length, Some(11));

    // GET
    let get_req = TransferRequest::get(&url);
    let result = proto.execute(&get_req, None).await.unwrap();
    assert_eq!(result.status, 200);
    assert_eq!(result.body.unwrap(), b"hello world");

    // DELETE
    let del_req = TransferRequest {
        url: url.clone(),
        method: crate::types::Method::Delete,
        headers: Vec::new(),
        body: None,
        hash: None,
        maximum_bytes: None,
        expected_size: None,
        resume: false,
        output: TransferOutput::Memory,
    };
    let result = proto.execute(&del_req, None).await.unwrap();
    assert_eq!(result.status, 204);

    // HEAD again (should be 404)
    let head_req = TransferRequest::head(&url);
    let result = proto.execute(&head_req, None).await.unwrap();
    assert_eq!(result.status, 404);
}

#[tokio::test]
async fn concurrent_same_stem_puts_keep_distinct_bytes() {
    let dir = tempfile::TempDir::new().unwrap();
    let pack_path = dir.path().join("pack-deadbeef.pack");
    let bitmap_path = dir.path().join("pack-deadbeef.bitmap");
    let pack_url = format!("file://{}", pack_path.display());
    let bitmap_url = format!("file://{}", bitmap_path.display());
    let pack_bytes = vec![b'P'; 4 * 1024 * 1024];
    let bitmap_bytes = vec![b'B'; 4 * 1024 * 1024];
    let pack_request = TransferRequest::put(&pack_url, pack_bytes.clone());
    let bitmap_request = TransferRequest::put(&bitmap_url, bitmap_bytes.clone());
    let proto = FsProtocol::new();

    let (pack_result, bitmap_result) = tokio::join!(
        proto.execute(&pack_request, None),
        proto.execute(&bitmap_request, None),
    );
    assert_eq!(pack_result.unwrap().status, 200);
    assert_eq!(bitmap_result.unwrap().status, 200);
    assert_eq!(std::fs::read(pack_path).unwrap(), pack_bytes);
    assert_eq!(std::fs::read(bitmap_path).unwrap(), bitmap_bytes);
}

#[tokio::test]
async fn test_stream_get() {
    use futures_util::StreamExt;

    let dir = tempfile::TempDir::new().unwrap();
    let file_path = dir.path().join("stream_test.txt");
    let content = "streaming content here";
    std::fs::write(&file_path, content).unwrap();

    let url = format!("file://{}", file_path.display());
    let proto = FsProtocol::new();

    let request = TransferRequest::get(&url);
    let (result, mut stream) = proto.stream(&request, None).await.unwrap();

    assert_eq!(result.status, 200);
    assert_eq!(result.content_length, Some(content.len() as u64));

    let mut collected = Vec::new();
    while let Some(chunk) = stream.next().await {
        collected.extend_from_slice(&chunk.unwrap());
    }
    assert_eq!(collected, content.as_bytes());
}

#[tokio::test]
async fn conditional_put_creates_only_absent_files() {
    let dir = tempfile::TempDir::new().unwrap();
    let path = dir.path().join("channels/edge/generation");
    let url = format!("file://{}", path.display());
    let proto = FsProtocol::new();
    let create = || TransferRequest::put(&url, b"one".to_vec()).with_header("If-None-Match", "*");

    let created = proto.execute(&create(), None).await.unwrap();
    let refused = proto.execute(&create(), None).await.unwrap();

    assert_eq!(created.status, 200);
    assert_eq!(
        created.header("ETag"),
        Some(content_version(b"one").as_str())
    );
    assert_eq!(refused.status, 412);
    assert_eq!(
        refused.header("ETag"),
        Some(content_version(b"one").as_str())
    );
    assert_eq!(std::fs::read(&path).unwrap(), b"one");
    assert!(!dir.path().join("channels/edge/.generation.lock").exists());
}

#[tokio::test]
async fn conditional_put_replaces_only_the_expected_version() {
    let dir = tempfile::TempDir::new().unwrap();
    let path = dir.path().join("generation");
    std::fs::write(&path, b"one").unwrap();
    let url = format!("file://{}", path.display());
    let proto = FsProtocol::new();
    let current = content_version(b"one");

    let stale = TransferRequest::put(&url, b"two".to_vec()).with_header("If-Match", "stale");
    let fresh = TransferRequest::put(&url, b"two".to_vec()).with_header("If-Match", &current);
    let stale_result = proto.execute(&stale, None).await.unwrap();
    let fresh_result = proto.execute(&fresh, None).await.unwrap();

    assert_eq!(stale_result.status, 412);
    assert_eq!(stale_result.header("ETag"), Some(current.as_str()));
    assert_eq!(fresh_result.status, 200);
    assert_eq!(
        fresh_result.header("ETag"),
        Some(content_version(b"two").as_str())
    );
    assert_eq!(std::fs::read(&path).unwrap(), b"two");
    assert!(!dir.path().join(".generation.lock").exists());
}

#[tokio::test]
async fn conditional_put_fails_closed_while_another_writer_holds_the_lock() {
    let dir = tempfile::TempDir::new().unwrap();
    let path = dir.path().join("generation");
    let lock = dir.path().join(".generation.lock");
    std::fs::write(&lock, b"held elsewhere").unwrap();

    let error = conditional_write(
        &path,
        PutSource::Bytes(b"one"),
        &WritePrecondition::Absent,
        Duration::from_millis(150),
    )
    .await
    .unwrap_err();

    assert!(format!("{error:#}").contains("conditional-write lock"));
    assert!(!path.exists());
    assert_eq!(std::fs::read(&lock).unwrap(), b"held elsewhere");
}

#[test]
fn parse_url_redacts_credentials_in_errors() {
    let secret = "file-url-secret";
    for bad_url in [
        format!("https://alice:{secret}@example.com/file.txt"),
        format!("file://alice:{secret}@:badport/tmp/a"),
    ] {
        let err = FsProtocol::parse_url(&bad_url).unwrap_err();
        let rendered = format!("{err:#}");
        assert!(
            !rendered.contains(secret),
            "file protocol error leaked credential: {rendered}"
        );
    }
}

#[tokio::test]
async fn memory_get_enforces_maximum_bytes_bound() -> Result<()> {
    let dir = tempfile::TempDir::new()?;
    let source = dir.path().join("bounded.bin");
    let payload = vec![b'z'; 1024];
    std::fs::write(&source, &payload)?;
    let url = format!("file://{}", source.display());
    let proto = FsProtocol::new();

    let exact = TransferRequest::get(&url).with_maximum_bytes(1024);
    let ok = proto.execute(&exact, None).await?;
    assert_eq!(ok.status, 200);
    assert_eq!(ok.bytes_transferred, 1024);
    assert_eq!(ok.body.as_deref(), Some(payload.as_slice()));

    let too_small = TransferRequest::get(&url).with_maximum_bytes(1023);
    let err = match proto.execute(&too_small, None).await {
        Ok(_) => anyhow::bail!("expected oversized memory GET to be rejected"),
        Err(err) => err,
    };
    assert!(
        format!("{err:#}").contains("exceeds the 1023 byte limit"),
        "unexpected error: {err:#}"
    );

    Ok(())
}

#[tokio::test]
async fn streaming_get_to_file_callback_and_sink() -> Result<()> {
    use std::sync::{Arc, Mutex};

    struct RecordingSink {
        bytes: Mutex<Vec<u8>>,
        chunks: Mutex<usize>,
        flushed: Mutex<bool>,
    }

    impl crate::types::TransferSink for RecordingSink {
        fn position(&self) -> Result<u64> {
            let guard = self
                .bytes
                .lock()
                .map_err(|_| anyhow::anyhow!("sink lock poisoned"))?;
            Ok(guard.len() as u64)
        }

        fn write(&self, bytes: &[u8]) -> Result<()> {
            self.bytes
                .lock()
                .map_err(|_| anyhow::anyhow!("sink lock poisoned"))?
                .extend_from_slice(bytes);
            *self
                .chunks
                .lock()
                .map_err(|_| anyhow::anyhow!("sink lock poisoned"))? += 1;
            Ok(())
        }

        fn flush(&self) -> Result<()> {
            *self
                .flushed
                .lock()
                .map_err(|_| anyhow::anyhow!("sink lock poisoned"))? = true;
            Ok(())
        }
    }

    let dir = tempfile::TempDir::new()?;
    let source = dir.path().join("multi-chunk.bin");
    // Larger than 2x FS_CHUNK_SIZE (64 KiB) to exercise multi-chunk streaming.
    let payload: Vec<u8> = (0..(FS_CHUNK_SIZE * 2 + 137))
        .map(|i| (i % 251) as u8)
        .collect();
    std::fs::write(&source, &payload)?;
    let url = format!("file://{}", source.display());
    let proto = FsProtocol::new();

    // TransferOutput::File
    let dest = dir.path().join("nested/copied.bin");
    let file_req = TransferRequest::get_to_file(&url, dest.clone());
    let file_res = proto.execute(&file_req, None).await?;
    assert_eq!(file_res.status, 200);
    assert_eq!(file_res.bytes_transferred, payload.len() as u64);
    assert!(file_res.body.is_none());
    assert_eq!(std::fs::read(&dest)?, payload);

    // TransferOutput::Callback
    let cb_bytes = Arc::new(Mutex::new(Vec::new()));
    let cb_chunks = Arc::new(Mutex::new(0usize));
    let cb_bytes_clone = Arc::clone(&cb_bytes);
    let cb_chunks_clone = Arc::clone(&cb_chunks);
    let mut cb_req = TransferRequest::get(&url);
    cb_req.output = TransferOutput::Callback(Box::new(move |chunk| {
        cb_bytes_clone
            .lock()
            .map_err(|_| anyhow::anyhow!("callback lock poisoned"))?
            .extend_from_slice(chunk);
        *cb_chunks_clone
            .lock()
            .map_err(|_| anyhow::anyhow!("callback lock poisoned"))? += 1;
        Ok(())
    }));
    let cb_res = proto.execute(&cb_req, None).await?;
    assert_eq!(cb_res.status, 200);
    assert_eq!(cb_res.bytes_transferred, payload.len() as u64);
    assert_eq!(
        *cb_bytes
            .lock()
            .map_err(|_| anyhow::anyhow!("callback lock poisoned"))?,
        payload
    );
    assert!(
        *cb_chunks
            .lock()
            .map_err(|_| anyhow::anyhow!("callback lock poisoned"))?
            >= 3
    );

    // TransferOutput::Sink
    let sink = Arc::new(RecordingSink {
        bytes: Mutex::new(Vec::new()),
        chunks: Mutex::new(0),
        flushed: Mutex::new(false),
    });
    let mut sink_req = TransferRequest::get(&url);
    sink_req.output = TransferOutput::Sink(sink.clone());
    let sink_res = proto.execute(&sink_req, None).await?;
    assert_eq!(sink_res.status, 200);
    assert_eq!(sink_res.bytes_transferred, payload.len() as u64);
    assert_eq!(
        *sink
            .bytes
            .lock()
            .map_err(|_| anyhow::anyhow!("sink lock poisoned"))?,
        payload
    );
    assert!(
        *sink
            .chunks
            .lock()
            .map_err(|_| anyhow::anyhow!("sink lock poisoned"))?
            >= 3
    );
    assert!(
        *sink
            .flushed
            .lock()
            .map_err(|_| anyhow::anyhow!("sink lock poisoned"))?
    );

    Ok(())
}

#[tokio::test]
async fn streaming_put_file_unconditional_and_conditional() -> Result<()> {
    let dir = tempfile::TempDir::new()?;
    let src_one = dir.path().join("src-one.bin");
    let src_two = dir.path().join("src-two.bin");
    let payload_one: Vec<u8> = (0..(FS_CHUNK_SIZE + 512))
        .map(|i| (i % 199) as u8)
        .collect();
    let payload_two: Vec<u8> = (0..(FS_CHUNK_SIZE + 1024))
        .map(|i| (i % 173) as u8)
        .collect();
    std::fs::write(&src_one, &payload_one)?;
    std::fs::write(&src_two, &payload_two)?;

    let proto = FsProtocol::new();

    // Unconditional PUT from file
    let plain_dest = dir.path().join("out/plain.bin");
    let plain_url = format!("file://{}", plain_dest.display());
    let plain_res = proto
        .execute(
            &TransferRequest::put_file(&plain_url, src_one.clone()),
            None,
        )
        .await?;
    assert_eq!(plain_res.status, 200);
    assert_eq!(plain_res.bytes_transferred, payload_one.len() as u64);
    assert_eq!(std::fs::read(&plain_dest)?, payload_one);

    // Conditional PUT from file: If-None-Match: * then If-Match
    let cond_dest = dir.path().join("out/cond.bin");
    let cond_url = format!("file://{}", cond_dest.display());
    let create =
        TransferRequest::put_file(&cond_url, src_one.clone()).with_header("If-None-Match", "*");
    let created = proto.execute(&create, None).await?;
    assert_eq!(created.status, 200);
    assert_eq!(created.bytes_transferred, payload_one.len() as u64);
    let etag_one = content_version(&payload_one);
    assert_eq!(created.header("ETag"), Some(etag_one.as_str()));

    let refused = proto.execute(&create, None).await?;
    assert_eq!(refused.status, 412);
    assert_eq!(refused.header("ETag"), Some(etag_one.as_str()));

    let update = TransferRequest::put_file(&cond_url, src_two).with_header("If-Match", &etag_one);
    let updated = proto.execute(&update, None).await?;
    assert_eq!(updated.status, 200);
    assert_eq!(updated.bytes_transferred, payload_two.len() as u64);
    assert_eq!(
        updated.header("ETag"),
        Some(content_version(&payload_two).as_str())
    );
    assert_eq!(std::fs::read(&cond_dest)?, payload_two);

    Ok(())
}
