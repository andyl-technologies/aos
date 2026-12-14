//! Unit tests for REAPI v2 digest validation and ByteStream resource parsing.

use super::*;

const VALID_HASH: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

#[test]
fn digest_validate_checks_length_lowercase_hex_and_non_negative_size() {
    let valid = Digest {
        hash: VALID_HASH.to_owned(),
        size_bytes: 0,
    };
    assert_eq!(valid.validate(), Ok(0));

    let computed = Digest::of_bytes(b"hello");
    assert_eq!(computed.validate(), Ok(5));

    let uppercase = Digest {
        hash: VALID_HASH.to_ascii_uppercase(),
        size_bytes: 0,
    };
    assert!(matches!(
        uppercase.validate(),
        Err(ProtoError::InvalidHash(_))
    ));

    let short = Digest {
        hash: "deadbeef".to_owned(),
        size_bytes: 4,
    };
    assert!(matches!(short.validate(), Err(ProtoError::InvalidHash(_))));

    let non_hex = Digest {
        hash: "z".repeat(64),
        size_bytes: 1,
    };
    assert!(matches!(
        non_hex.validate(),
        Err(ProtoError::InvalidHash(_))
    ));

    let negative = Digest {
        hash: VALID_HASH.to_owned(),
        size_bytes: -1,
    };
    assert_eq!(negative.validate(), Err(ProtoError::NegativeSize(-1)));
}

#[test]
fn validate_digest_function_accepts_zero_and_sha256_only() {
    assert_eq!(validate_digest_function(0), Ok(()));
    assert_eq!(validate_digest_function(DIGEST_FUNCTION_SHA256), Ok(()));
    assert!(matches!(
        validate_digest_function(2),
        Err(ProtoError::Unsupported(_))
    ));
    assert!(matches!(
        validate_digest_function(-1),
        Err(ProtoError::Unsupported(_))
    ));
}

#[test]
fn parse_read_resource_accepts_valid_and_rejects_malformed() {
    let bare = parse_read_resource(&format!("blobs/{VALID_HASH}/42")).expect("bare read");
    assert_eq!(bare.hash, VALID_HASH);
    assert_eq!(bare.size_bytes, 42);

    let with_instance =
        parse_read_resource(&format!("team/prod/blobs/{VALID_HASH}/0")).expect("instanced");
    assert_eq!(with_instance.size_bytes, 0);

    for invalid in [
        "",
        "compressed-blobs/zstd/e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855/0",
        &format!("blobs/{VALID_HASH}"),
        &format!("blobs/{VALID_HASH}/10/extra"),
        &format!("blobs/{VALID_HASH}/notanumber"),
        &format!("blobs/{VALID_HASH}/-5"),
        "blobs/short/10",
    ] {
        assert!(
            parse_read_resource(invalid).is_err(),
            "expected invalid read resource: {invalid}"
        );
    }
}

#[test]
fn parse_write_resource_accepts_valid_and_rejects_malformed() {
    let bare =
        parse_write_resource(&format!("uploads/uuid-1/blobs/{VALID_HASH}/12")).expect("bare");
    assert_eq!(bare.hash, VALID_HASH);
    assert_eq!(bare.size_bytes, 12);

    let with_instance_and_suffix = parse_write_resource(&format!(
        "inst/uploads/uuid-2/blobs/{VALID_HASH}/7/extra/meta"
    ))
    .expect("with instance and trailing metadata");
    assert_eq!(with_instance_and_suffix.size_bytes, 7);

    for invalid in [
        "",
        &format!("blobs/{VALID_HASH}/12"),
        &format!("uploads/uuid-1/compressed-blobs/zstd/{VALID_HASH}/12"),
        &format!("uploads/uuid-1/blobs/{VALID_HASH}"),
        &format!("uploads/uuid-1/blobs/{VALID_HASH}/abc"),
        &format!("uploads/uuid-1/blobs/{VALID_HASH}/-1"),
        "uploads/uuid-1/blobs/badhash/12",
    ] {
        assert!(
            parse_write_resource(invalid).is_err(),
            "expected invalid write resource: {invalid}"
        );
    }
}
