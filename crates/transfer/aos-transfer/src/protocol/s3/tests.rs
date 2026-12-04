//! Unit tests for the S3 transfer protocol.

use super::*;

#[test]
fn test_parse_url() {
    let (bucket, key) = S3Protocol::parse_url("s3://my-bucket/path/to/file.tar.gz").unwrap();
    assert_eq!(bucket, "my-bucket");
    assert_eq!(key, "path/to/file.tar.gz");
}

#[test]
fn test_parse_url_root_key() {
    let (bucket, key) = S3Protocol::parse_url("s3://my-bucket/file.txt").unwrap();
    assert_eq!(bucket, "my-bucket");
    assert_eq!(key, "file.txt");
}

#[test]
fn test_parse_url_no_key() {
    assert!(S3Protocol::parse_url("s3://my-bucket/").is_err());
}

#[test]
fn test_parse_url_invalid() {
    assert!(S3Protocol::parse_url("not-a-url").is_err());
}

#[test]
fn test_multipart_threshold() {
    let proto = S3Protocol::new();
    assert_eq!(proto.multipart_threshold(), Some(5 * 1024 * 1024));
}
