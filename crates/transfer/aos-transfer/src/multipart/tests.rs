//! Unit tests for the multipart upload orchestrator and descriptor-range reads.

use std::io::{Seek, SeekFrom, Write};
use std::sync::Mutex;

use super::*;
use crate::transfer::TransferEngineConfig;

#[cfg(unix)]
#[tokio::test]
async fn descriptor_ranges_preserve_cursor_and_replay_exact_bytes() {
    let mut file = tempfile::tempfile().unwrap();
    file.write_all(b"0123456789abcdefghijklmnop").unwrap();
    file.seek(SeekFrom::Start(21)).unwrap();
    let mut observer = file.try_clone().unwrap();
    let source = MultipartSource::file(file);

    for _ in 0..3 {
        let bytes = read_source_part(&source, 5, 11).await.unwrap();
        assert_eq!(&bytes[..], b"56789abcdef");
        assert_eq!(observer.stream_position().unwrap(), 21);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn simultaneous_descriptor_ranges_ignore_shared_cursor_changes() {
    let contents: Vec<u8> = (0..256 * 1024)
        .map(|index| ((index * 31 + index / 257) % 251) as u8)
        .collect();
    let mut file = tempfile::tempfile().unwrap();
    file.write_all(&contents).unwrap();
    let mut observer = file.try_clone().unwrap();
    let source = MultipartSource::file(file);
    let barrier = Arc::new(tokio::sync::Barrier::new(33));

    let mut readers = Vec::new();
    for index in 0..32 {
        let source = source.clone();
        let barrier = Arc::clone(&barrier);
        readers.push(tokio::spawn(async move {
            barrier.wait().await;
            let offset = (index * 7271) % (256 * 1024 - 8192);
            let bytes = read_source_part(&source, offset as u64, 8192)
                .await
                .unwrap();
            (offset, bytes)
        }));
    }

    barrier.wait().await;
    for index in 0..128 {
        observer.seek(SeekFrom::Start(index * 137)).unwrap();
        tokio::task::yield_now().await;
    }
    observer.seek(SeekFrom::Start(43)).unwrap();

    for reader in readers {
        let (offset, bytes) = reader.await.unwrap();
        assert_eq!(&bytes[..], &contents[offset..offset + 8192]);
    }
    #[cfg(unix)]
    assert_eq!(observer.stream_position().unwrap(), 43);
}

#[tokio::test]
async fn descriptor_short_ranges_fail() {
    let mut file = tempfile::tempfile().unwrap();
    file.write_all(b"abcdef").unwrap();
    file.seek(SeekFrom::Start(2)).unwrap();
    let mut observer = file.try_clone().unwrap();
    let source = MultipartSource::file(file);

    for (offset, length) in [(4, 3), (6, 1), (64, 1)] {
        let error = read_source_part(&source, offset, length).await.unwrap_err();
        assert_eq!(
            error.downcast_ref::<std::io::Error>().unwrap().kind(),
            std::io::ErrorKind::UnexpectedEof
        );
        #[cfg(unix)]
        assert_eq!(observer.stream_position().unwrap(), 2);
    }
    assert!(read_source_part(&source, 6, 0).await.unwrap().is_empty());
}

struct RecordingBackend {
    uploaded: Mutex<Vec<u32>>,
    aborts: AtomicU64,
    fail_part: Option<u32>,
    next_part: u32,
}

#[async_trait]
impl MultipartBackend for RecordingBackend {
    type Session = ();
    type Part = u32;

    async fn begin(&self, _size: u64) -> Result<MultipartAdmission<Self::Session>> {
        Ok(MultipartAdmission {
            session: (),
            part_size: 3,
            next_part_number: self.next_part,
            state: MultipartSessionState::Active,
        })
    }

    async fn upload_part(
        &self,
        _session: &Self::Session,
        part_number: u32,
        _offset: u64,
        _bytes: Bytes,
    ) -> Result<Self::Part> {
        if self.fail_part == Some(part_number) {
            anyhow::bail!("injected part failure");
        }
        self.uploaded.lock().unwrap().push(part_number);
        Ok(part_number)
    }

    async fn complete(&self, _session: &Self::Session, _parts: &[Self::Part]) -> Result<()> {
        Ok(())
    }

    async fn abort(&self, _session: &Self::Session) -> Result<()> {
        self.aborts.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
}

#[tokio::test]
async fn resumes_at_backend_part_and_orders_completion() {
    let backend = RecordingBackend {
        uploaded: Mutex::new(Vec::new()),
        aborts: AtomicU64::new(0),
        fail_part: None,
        next_part: 2,
    };
    let manager = TransferEngine::new(TransferEngineConfig::default());
    let request = MultipartUploadRequest::new(
        "test://object",
        MultipartSource::Bytes(Bytes::from_static(b"abcdefgh")),
    )
    .with_concurrency(2)
    .with_part_limits(1, 4, 10);

    let result = manager.upload_multipart(request, &backend).await.unwrap();
    let mut uploaded = backend.uploaded.lock().unwrap().clone();
    uploaded.sort_unstable();
    assert_eq!(uploaded, vec![2, 3]);
    assert_eq!(result.resumed_bytes, 3);
    assert_eq!(result.uploaded_parts, 2);
}

#[tokio::test]
async fn applies_abort_and_preserve_failure_policies() {
    let backend = RecordingBackend {
        uploaded: Mutex::new(Vec::new()),
        aborts: AtomicU64::new(0),
        fail_part: Some(1),
        next_part: 1,
    };
    let mut config = TransferEngineConfig::default();
    config.retry.max_attempts = 1;
    let manager = TransferEngine::new(config);
    let source = MultipartSource::Bytes(Bytes::from_static(b"abcdef"));
    let abort =
        MultipartUploadRequest::new("test://abort", source.clone()).with_part_limits(1, 4, 10);
    assert!(manager.upload_multipart(abort, &backend).await.is_err());
    assert_eq!(backend.aborts.load(Ordering::Relaxed), 1);

    let preserve = MultipartUploadRequest::new("test://preserve", source)
        .with_part_limits(1, 4, 10)
        .with_failure_policy(MultipartFailurePolicy::Preserve);
    assert!(manager.upload_multipart(preserve, &backend).await.is_err());
    assert_eq!(backend.aborts.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn invalid_negotiated_geometry_aborts_the_admitted_session() {
    let backend = RecordingBackend {
        uploaded: Mutex::new(Vec::new()),
        aborts: AtomicU64::new(0),
        fail_part: None,
        next_part: 1,
    };
    let manager = TransferEngine::new(TransferEngineConfig::default());
    let request = MultipartUploadRequest::new(
        "test://invalid-geometry",
        MultipartSource::Bytes(Bytes::from_static(b"abcdef")),
    )
    .with_part_limits(4, 8, 10);

    assert!(manager.upload_multipart(request, &backend).await.is_err());
    assert_eq!(backend.aborts.load(Ordering::Relaxed), 1);
    assert!(backend.uploaded.lock().unwrap().is_empty());
}
