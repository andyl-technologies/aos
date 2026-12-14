//! Tests for conditional PutObject header mapping and precondition results.
//!
//! The wire-level tests point a real SDK client at a one-shot local HTTP
//! responder, so they cover exactly what S3 would receive and how its
//! answers are mapped, without provider credentials or external network access.

use aos_http::test_server::{TestHttpServer, TestResponse};

use super::*;
use crate::protocol::conditional::PRECONDITION_FAILED;

/// Builds an SDK client with static credentials, no retries, and a
/// path-style `endpoint`.
fn test_client(endpoint: &str) -> aws_sdk_s3::Client {
    let credentials =
        aws_sdk_s3::config::Credentials::new("test-access", "test-secret", None, None, "test");
    // This fixture serves plain loopback HTTP; loading machine TLS roots would
    // add an unrelated environment requirement before any request is sent.
    let http_client = aws_smithy_http_client::Builder::new().build_http();
    let config = aws_sdk_s3::Config::builder()
        .behavior_version(aws_sdk_s3::config::BehaviorVersion::latest())
        .region(aws_sdk_s3::config::Region::new("us-east-1"))
        .credentials_provider(credentials)
        .http_client(http_client)
        .endpoint_url(endpoint)
        .force_path_style(true)
        .retry_config(aws_sdk_s3::config::retry::RetryConfig::disabled())
        .build();
    aws_sdk_s3::Client::from_conf(config)
}

fn headers(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
    pairs
        .iter()
        .map(|(name, value)| (name.to_string(), value.to_string()))
        .collect()
}

const PRECONDITION_FAILED_BODY: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
<Error><Code>PreconditionFailed</Code><Message>At least one of the pre-conditions you specified did not hold</Message></Error>";

async fn send(
    endpoint: &str,
    request_headers: &[(String, String)],
    conditional: bool,
) -> Result<TransferResult> {
    let client = test_client(endpoint);
    let put = SinglePut {
        client: &client,
        bucket: "bucket",
        key: "channels/edge/generation",
        headers: request_headers,
        conditional,
        target: "test endpoint",
    };
    put.send(b"record".to_vec()).await
}

#[test]
fn put_headers_map_preconditions_onto_the_builder() {
    let client = test_client("http://127.0.0.1:9");
    let request_headers = headers(&[
        ("Content-Type", "application/json"),
        ("If-Match", "\"etag-1\""),
    ]);
    let absent_headers = headers(&[("if-none-match", "*")]);

    let matching = apply_put_object_headers(client.put_object(), &request_headers);
    let absent = apply_put_object_headers(client.put_object(), &absent_headers);

    assert_eq!(matching.get_if_match().as_deref(), Some("\"etag-1\""));
    assert_eq!(matching.get_if_none_match().as_deref(), None);
    assert_eq!(
        matching.get_content_type().as_deref(),
        Some("application/json")
    );
    assert_eq!(absent.get_if_none_match().as_deref(), Some("*"));
    assert_eq!(absent.get_if_match().as_deref(), None);
}

#[test]
fn conditional_multipart_requires_native_resolver_without_endpoint_overrides() {
    #[derive(Debug)]
    struct ServiceEndpoint;

    impl aws_types::service_config::LoadServiceConfig for ServiceEndpoint {
        fn load_config(
            &self,
            _: aws_types::service_config::ServiceConfigKey<'_>,
        ) -> Option<String> {
            Some("https://custom-s3.example.test".into())
        }
    }

    let native = aws_config::SdkConfig::builder().build();
    let global = aws_config::SdkConfig::builder()
        .endpoint_url("https://s3.amazonaws.com.attacker.example.test")
        .build();
    let service = aws_config::SdkConfig::builder()
        .service_config(ServiceEndpoint)
        .build();

    assert!(native_aws_configuration(&native).unwrap());
    assert!(!native_aws_configuration(&global).unwrap());
    assert!(!native_aws_configuration(&service).unwrap());
}

#[tokio::test]
async fn conditional_put_sends_if_none_match_and_returns_the_etag() {
    let (server, captured) =
        TestHttpServer::serve_sequence([
            TestResponse::status(200, "OK", Vec::new()).with_header("ETag", "\"etag-2\"")
        ])
        .await
        .unwrap();
    let request_headers = headers(&[("If-None-Match", "*")]);

    let result = send(&server.base_url(), &request_headers, true)
        .await
        .unwrap();
    let requests = captured.await.unwrap();

    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].header("if-none-match"), Some("*"));
    assert_eq!(result.status, 200);
    assert_eq!(result.header("ETag"), Some("\"etag-2\""));
}

#[tokio::test]
async fn sdk_client_preserves_requests_across_endpoint_cache_churn() {
    const REQUEST_COUNT: usize = 80;

    let (server, captured) = TestHttpServer::serve_sequence(std::iter::repeat_n(
        TestResponse::status(200, "OK", Vec::new()).with_header("ETag", "\"stable\""),
        REQUEST_COUNT,
    ))
    .await
    .unwrap();
    let client = test_client(&server.base_url());

    for index in 0..REQUEST_COUNT {
        let bucket = format!("bucket-{index}");
        let response = client
            .head_object()
            .bucket(&bucket)
            .key("object")
            .send()
            .await
            .unwrap();

        assert_eq!(response.e_tag(), Some("\"stable\""));
    }

    let requests = captured.await.unwrap();
    assert_eq!(requests.len(), REQUEST_COUNT);
    for (index, request) in requests.iter().enumerate() {
        assert_eq!(request.method, "HEAD");
        assert_eq!(request.path(), format!("/bucket-{index}/object"));
    }
}

#[tokio::test]
async fn conditional_put_maps_412_to_a_precondition_failed_result() {
    let (server, captured) = TestHttpServer::serve_sequence([TestResponse::status(
        412,
        "Precondition Failed",
        PRECONDITION_FAILED_BODY,
    )
    .with_header("Content-Type", "application/xml")])
    .await
    .unwrap();
    let request_headers = headers(&[("If-Match", "\"stale\"")]);

    let result = send(&server.base_url(), &request_headers, true)
        .await
        .unwrap();
    let requests = captured.await.unwrap();

    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].header("if-match"), Some("\"stale\""));
    assert_eq!(result.status, PRECONDITION_FAILED);
    assert_eq!(result.header("ETag"), None);
}

#[tokio::test]
async fn unconditional_put_keeps_reporting_412_as_an_error() {
    let (server, captured) = TestHttpServer::serve_sequence([TestResponse::status(
        412,
        "Precondition Failed",
        PRECONDITION_FAILED_BODY,
    )
    .with_header("Content-Type", "application/xml")])
    .await
    .unwrap();

    let error = send(&server.base_url(), &[], false).await.unwrap_err();
    captured.await.unwrap();

    assert!(
        format!("{error:#}").contains("HTTP status 412"),
        "{error:#}"
    );
}
