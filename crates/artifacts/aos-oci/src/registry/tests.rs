//! Unit tests for OCI registry HTTP and auth helpers.

#![allow(clippy::expect_used)]

use super::*;

#[test]
fn challenge_parser_is_strict_and_order_independent() {
    let parsed = parse_bearer_challenge(
        r#"Bearer service="aos-hub",realm="https://registry.example/token",scope="repository:aos:pull""#,
    )
    .expect("challenge");
    assert_eq!(parsed.get("service").map(String::as_str), Some("aos-hub"));
    assert_eq!(
        parsed.get("scope").map(String::as_str),
        Some("repository:aos:pull")
    );
    assert!(parse_bearer_challenge("Basic abc").is_err());
    assert!(parse_bearer_challenge("Bearer realm=https://bad").is_err());
    assert!(parse_bearer_challenge("BEARER realm=\"https://registry.example/token\"").is_ok());
    assert!(challenge_scope_is_subset(
        "repository:aos:pull,push",
        "repository:aos:push,pull"
    ));
    assert!(challenge_scope_is_subset(
        "repository:aos:pull,push",
        "repository:aos:pull"
    ));
    assert!(!challenge_scope_is_subset(
        "repository:aos:pull,push",
        "repository:other:pull,push"
    ));
    assert!(!challenge_scope_is_subset(
        "repository:aos:pull,push",
        "repository:aos:pull,delete"
    ));
    assert!(!challenge_scope_is_subset(
        "repository:aos:pull,push",
        "repository:aos:"
    ));
    assert!(!challenge_scope_is_subset(
        "repository:aos:pull,push",
        "repository:AOS:pull"
    ));
}

#[test]
fn origin_validation_allows_only_matching_loopback_http() {
    assert!(
        validate_origin(
            &Url::parse("http://127.0.0.1:5000/").expect("URL"),
            "127.0.0.1:5000"
        )
        .is_ok()
    );
    assert!(
        validate_origin(
            &Url::parse("http://registry.example/").expect("URL"),
            "registry.example"
        )
        .is_err()
    );
    assert!(
        validate_origin(
            &Url::parse("https://other.example/").expect("URL"),
            "registry.example"
        )
        .is_err()
    );
}

#[test]
fn redirect_and_bearer_endpoints_reject_downgrade_and_loopback_ssrf() {
    let origin = Url::parse("https://registry.example/").expect("origin");
    assert!(
        validate_blob_redirect(
            &origin,
            &Url::parse("http://registry.example/blob").expect("downgrade")
        )
        .is_err()
    );
    assert!(
        validate_bearer_realm(
            &origin,
            &Url::parse("http://127.0.0.1/token").expect("loopback realm")
        )
        .is_err()
    );
    assert!(
        validate_bearer_realm(
            &Url::parse("http://127.0.0.1:5000/").expect("local origin"),
            &Url::parse("http://127.0.0.1:5001/token").expect("other local realm")
        )
        .is_err()
    );
}
