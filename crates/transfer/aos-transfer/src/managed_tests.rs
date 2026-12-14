//! Unit tests for managed resumable downloads and hash-only streaming.

use std::ffi::OsString;

use super::*;
use crate::transfer::TransferEngineConfig;

const HELLO_SHA256: &str = "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824";

#[tokio::test]
async fn managed_download_installs_atomically_and_reuses_verified_final() {
    let directory = tempfile::TempDir::new().unwrap();
    let source = directory.path().join("source");
    let destination = directory.path().join("destination");
    std::fs::write(&source, b"hello").unwrap();
    let request = DownloadRequest::new(format!("file://{}", source.display()), destination.clone())
        .with_expected_size(5)
        .with_hash(HashAlgorithm::Sha256, HELLO_SHA256);
    let manager = TransferEngine::new(TransferEngineConfig::default());

    let first = manager.download(request.clone()).await.unwrap();
    std::fs::remove_file(source).unwrap();
    let second = manager.download(request).await.unwrap();

    assert_eq!(std::fs::read(destination).unwrap(), b"hello");
    assert_eq!(first.resumed_bytes, 0);
    assert_eq!(second.resumed_bytes, 5);
}

#[tokio::test]
async fn mismatched_checkpoint_discards_partial_bytes() {
    let directory = tempfile::TempDir::new().unwrap();
    let destination = directory.path().join("destination");
    let partial = sibling_path(&destination, ".aos-part").unwrap();
    let checkpoint = sibling_path(&destination, ".aos-part.json").unwrap();
    std::fs::write(&partial, b"wrong").unwrap();
    std::fs::write(
        &checkpoint,
        br#"{"schemaVersion":1,"expectedSize":5,"hashAlgorithm":"sha256","expectedHash":"wrong"}"#,
    )
    .unwrap();
    let request = DownloadRequest::new("file:///missing", destination)
        .with_expected_size(5)
        .with_hash(HashAlgorithm::Sha256, HELLO_SHA256);

    prepare_partial(&request, &partial, &checkpoint)
        .await
        .unwrap();

    assert_eq!(existing_length(&partial).await.unwrap(), 0);
    assert_eq!(
        read_checkpoint(&checkpoint).await.unwrap(),
        Some(DownloadCheckpoint {
            schema_version: CHECKPOINT_SCHEMA_VERSION,
            expected_size: Some(5),
            hash_algorithm: "sha256".to_string(),
            expected_hash: HELLO_SHA256.to_string(),
        })
    );
}

#[tokio::test]
async fn hash_download_streams_without_retaining_a_body() {
    let directory = tempfile::TempDir::new().unwrap();
    let source = directory.path().join("source");
    std::fs::write(&source, b"hello").unwrap();
    let request = HashDownloadRequest::new(
        format!("file://{}", source.display()),
        HashAlgorithm::Sha256,
    );
    let manager = TransferEngine::new(TransferEngineConfig::default());

    let result = manager.hash_download(request).await.unwrap();

    assert_eq!(result.hash, HELLO_SHA256);
    assert_eq!(result.bytes, 5);
}

#[tokio::test]
async fn managed_http_download_resumes_a_digest_bound_partial() {
    use aos_http::test_server::{TestHttpServer, TestResponse};

    const HELLO_WORLD_SHA256: &str =
        "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9";
    let (server, captured) =
        TestHttpServer::serve_sequence([TestResponse::status(206, "Partial Content", b"world")
            .with_header("Content-Range", "bytes 6-10/11")])
        .await
        .unwrap();
    let directory = tempfile::TempDir::new().unwrap();
    let destination = directory.path().join("destination");
    let partial = sibling_path(&destination, ".aos-part").unwrap();
    let checkpoint = sibling_path(&destination, ".aos-part.json").unwrap();
    let request = DownloadRequest::new(server.url("/object"), &destination)
        .with_expected_size(11)
        .with_hash(HashAlgorithm::Sha256, HELLO_WORLD_SHA256);
    prepare_partial(&request, &partial, &checkpoint)
        .await
        .unwrap();
    std::fs::write(&partial, b"hello ").unwrap();
    let manager = TransferEngine::new(TransferEngineConfig::default());

    let result = manager.download(request).await.unwrap();
    let requests = captured.await.unwrap();

    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].header("range"), Some("bytes=6-"));
    assert_eq!(result.resumed_bytes, 6);
    assert_eq!(std::fs::read(destination).unwrap(), b"hello world");
    assert!(!checkpoint.exists());
}

#[test]
fn sibling_paths_preserve_non_utf8_names() {
    use std::os::unix::ffi::OsStringExt;

    let destination = PathBuf::from(OsString::from_vec(vec![b'f', 0x80]));
    let partial = sibling_path(&destination, ".part").unwrap();
    assert_eq!(
        partial.file_name().unwrap().as_encoded_bytes(),
        &[b'.', b'f', 0x80, b'.', b'p', b'a', b'r', b't']
    );
}

#[test]
fn normalize_hash_and_hashes_equal_handle_case_insensitive_prefixes() {
    assert_eq!(normalize_hash("SHA256:ABCDEF"), "abcdef");
    assert_eq!(normalize_hash("Sha512:0123AB"), "0123ab");
    assert_eq!(normalize_hash("sha256:deadbeef"), "deadbeef");
    assert_eq!(normalize_hash("DEADBEEF"), "deadbeef");

    assert!(hashes_equal(
        HELLO_SHA256,
        &format!("SHA256:{}", HELLO_SHA256.to_ascii_uppercase())
    ));
    assert!(hashes_equal(
        &HELLO_SHA256.to_ascii_uppercase(),
        &format!("sha256:{HELLO_SHA256}")
    ));
    assert!(!hashes_equal(HELLO_SHA256, "sha256:0000"));
}

#[tokio::test]
async fn validate_regular_or_absent_and_existing_length_reject_symlinks() {
    let directory = tempfile::TempDir::new().unwrap();
    let target = directory.path().join("target");
    let link = directory.path().join("link");
    let missing = directory.path().join("missing");

    std::fs::write(&target, b"hello").unwrap();
    std::os::unix::fs::symlink(&target, &link).unwrap();

    assert!(validate_regular_or_absent(&missing).await.is_ok());
    assert!(validate_regular_or_absent(&target).await.is_ok());
    assert!(validate_regular_or_absent(&link).await.is_err());

    assert_eq!(existing_length(&missing).await.unwrap(), 0);
    assert_eq!(existing_length(&target).await.unwrap(), 5);
    assert!(existing_length(&link).await.is_err());
}
