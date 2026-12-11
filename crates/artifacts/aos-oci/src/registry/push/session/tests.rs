//! Unit tests for upload checkpoint bounds, remote blob HEAD verification, Range parsing, and SSRF location checks.

use std::fs::{self, File};

use aos_oci_types::{Descriptor, MediaType, Sha256Digest};
use reqwest::header::HeaderValue;
use url::Url;

use super::super::{CHECKPOINT_SCHEMA, RegistryClient, RegistryReference};
use super::checkpoint::{
    MAX_CHECKPOINT_BYTES, MAX_STATE_MARKER_BYTES, UploadCheckpoint, acknowledged_offset,
    load_checkpoint, open_state_marker, validate_checkpoint, validate_upload_location,
};
use super::rpc::validate_remote_blob_head;

#[test]
fn load_checkpoint_and_state_marker_enforce_byte_bounds() {
    let temp = tempfile::tempdir().expect("tempdir");
    let dir = File::open(temp.path()).expect("open dir");

    fs::write(
        temp.path().join("oversized.json"),
        vec![b' '; MAX_CHECKPOINT_BYTES + 1],
    )
    .expect("write oversized checkpoint");
    assert!(load_checkpoint(&dir, "oversized.json").is_err());

    fs::write(
        temp.path().join(".aos-oci-upload-state"),
        vec![b'a'; MAX_STATE_MARKER_BYTES + 1],
    )
    .expect("write oversized marker");
    assert!(open_state_marker(&dir).is_err());

    fs::write(temp.path().join(".aos-oci-upload-state"), b"valid-marker")
        .expect("write valid marker");
    assert_eq!(
        open_state_marker(&dir).expect("read valid marker"),
        Some(b"valid-marker".to_vec())
    );
}

fn test_client_and_ref() -> (RegistryClient, RegistryReference, Descriptor) {
    let reference =
        RegistryReference::parse("registry.example.test/team/app:v1").expect("parse reference");
    let client = RegistryClient::new(&reference, Some("https://registry.example.test"), None)
        .expect("build client");
    let digest = Sha256Digest::digest(b"hello-blob");
    let descriptor = Descriptor {
        media_type: MediaType::OciLayerTar,
        digest,
        size: 10,
        urls: Vec::new(),
        annotations: aos_oci_types::Annotations::new(),
        data: None,
        artifact_type: None,
        platform: None,
    };
    (client, reference, descriptor)
}

async fn raw_head_response(headers: &str) -> reqwest::Response {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let raw = format!("HTTP/1.1 200 OK\r\n{headers}Connection: close\r\n\r\n");
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept");
        let mut buf = [0_u8; 2048];
        let _ = stream.read(&mut buf).await;
        let _ = stream.write_all(raw.as_bytes()).await;
        let _ = stream.shutdown().await;
    });

    let client = reqwest::Client::builder()
        .no_proxy()
        .build()
        .expect("client");
    client
        .head(format!("http://{addr}/v2/repo/blobs/sha256:0"))
        .send()
        .await
        .expect("send head")
}

#[tokio::test]
async fn validate_remote_blob_head_checks_length_and_digest() {
    let (_, _, descriptor) = test_client_and_ref();
    let other_digest = Sha256Digest::digest(b"different");

    let ok = raw_head_response(&format!(
        "Content-Length: 10\r\nDocker-Content-Digest: {}\r\n",
        descriptor.digest
    ))
    .await;
    validate_remote_blob_head(&ok, &descriptor).expect("matching HEAD must pass");

    let wrong_len = raw_head_response(&format!(
        "Content-Length: 99\r\nDocker-Content-Digest: {}\r\n",
        descriptor.digest
    ))
    .await;
    assert!(validate_remote_blob_head(&wrong_len, &descriptor).is_err());

    let wrong_digest = raw_head_response(&format!(
        "Content-Length: 10\r\nDocker-Content-Digest: {other_digest}\r\n"
    ))
    .await;
    assert!(validate_remote_blob_head(&wrong_digest, &descriptor).is_err());

    let bad_digest =
        raw_head_response("Content-Length: 10\r\nDocker-Content-Digest: not-a-digest\r\n").await;
    assert!(validate_remote_blob_head(&bad_digest, &descriptor).is_err());
}

#[test]
fn acknowledged_offset_parses_valid_ranges_and_rejects_malformed() {
    assert_eq!(acknowledged_offset(None).expect("none"), None);
    assert_eq!(
        acknowledged_offset(Some(&HeaderValue::from_static("0-0"))).expect("0-0"),
        Some(1)
    );
    assert_eq!(
        acknowledged_offset(Some(&HeaderValue::from_static("bytes=0-9"))).expect("bytes=0-9"),
        Some(10)
    );

    for bad in [
        "1-9",
        "bytes=5-9",
        "0",
        "0-abc",
        "0-18446744073709551615",
        "0--1",
    ] {
        let value = HeaderValue::from_str(bad).expect("header value");
        assert!(
            acknowledged_offset(Some(&value)).is_err(),
            "expected invalid range: {bad}"
        );
    }
}

#[test]
fn validate_upload_location_blocks_ssrf_downgrade_credentials_and_fragments() {
    let (client, _, _) = test_client_and_ref();

    let valid = Url::parse("https://registry.example.test/v2/team/app/blobs/uploads/123")
        .expect("valid url");
    validate_upload_location(&client, &valid).expect("same origin must pass");

    for rejected in [
        "http://registry.example.test/v2/team/app/blobs/uploads/123",
        "https://169.254.169.254/latest/meta-data",
        "https://evil.example.test/v2/team/app/blobs/uploads/123",
        "https://registry.example.test:8443/v2/team/app/blobs/uploads/123",
        "https://user:pass@registry.example.test/v2/team/app/blobs/uploads/123",
        "https://registry.example.test/v2/team/app/blobs/uploads/123#frag",
    ] {
        let url = Url::parse(rejected).expect("parse url");
        assert!(
            validate_upload_location(&client, &url).is_err(),
            "expected upload location rejection: {rejected}"
        );
    }
}

#[test]
fn validate_checkpoint_rejects_tampered_fields() {
    let (client, reference, descriptor) = test_client_and_ref();
    let valid = UploadCheckpoint {
        schema: CHECKPOINT_SCHEMA.to_string(),
        authority: reference.authority().to_string(),
        repository: reference.repository().to_string(),
        digest: descriptor.digest,
        size: descriptor.size,
        location: "https://registry.example.test/v2/team/app/blobs/uploads/u1".to_string(),
        offset: 5,
    };
    validate_checkpoint(&client, &reference, &descriptor, &valid)
        .expect("valid checkpoint must pass");

    let mut bad_schema = valid.clone();
    bad_schema.schema = "aos.oci.upload-checkpoint/v999".to_string();
    assert!(validate_checkpoint(&client, &reference, &descriptor, &bad_schema).is_err());

    let mut bad_auth = valid.clone();
    bad_auth.authority = "other.example.test".to_string();
    assert!(validate_checkpoint(&client, &reference, &descriptor, &bad_auth).is_err());

    let mut bad_repo = valid.clone();
    bad_repo.repository = "team/other".to_string();
    assert!(validate_checkpoint(&client, &reference, &descriptor, &bad_repo).is_err());

    let mut bad_digest = valid.clone();
    bad_digest.digest = Sha256Digest::digest(b"tampered");
    assert!(validate_checkpoint(&client, &reference, &descriptor, &bad_digest).is_err());

    let mut bad_size = valid.clone();
    bad_size.size = descriptor.size + 1;
    assert!(validate_checkpoint(&client, &reference, &descriptor, &bad_size).is_err());

    let mut bad_offset = valid.clone();
    bad_offset.offset = descriptor.size + 1;
    assert!(validate_checkpoint(&client, &reference, &descriptor, &bad_offset).is_err());

    let mut ssrf_loc = valid;
    ssrf_loc.location = "https://attacker.example.test/upload".to_string();
    assert!(validate_checkpoint(&client, &reference, &descriptor, &ssrf_loc).is_err());
}
