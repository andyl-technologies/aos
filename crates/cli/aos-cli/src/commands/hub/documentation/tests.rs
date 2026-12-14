//! Unit tests for Hub documentation and ability-graph verification.

use aos_module_docs::runtime::deployment::NativeReleaseGraph;
use sha2::{Digest as _, Sha256};

use super::abilities::verify_ability_graph_response;
use super::*;

#[test]
fn native_documentation_verification_preserves_exact_signed_bytes() {
    let bytes = br#"{"schema":"aos.module.documentation","scope":["package","sample"],"system":"x86_64-linux","packages":[{"name":"sample","version":"1"}],"options":[],"abilities":{}}"#.to_vec();
    let digest = format!("sha256:{}", hex::encode(Sha256::digest(&bytes)));
    let mut response = hub_types::GetPackageDocumentationResponse {
        identity: Some(hub_types::PackageDocumentationIdentity {
            registry_commit: "a".repeat(40),
            package: "sample".into(),
            version: "1".into(),
            platform: "x86_64-linux".into(),
            format: aos_module_docs::runtime::MODULE_DOCUMENTATION_SCHEMA.into(),
            document_sha256: digest.clone(),
            document_size: bytes.len() as u64,
            release: "1.0.0".into(),
            verified_tag_oid: "b".repeat(40),
            release_snapshot_id: "verified".into(),
            ..Default::default()
        }),
        canonical_json: bytes,
        etag: digest,
    };

    assert!(verify_documentation_response(&response).is_ok());
    response.canonical_json.push(b' ');
    assert!(verify_documentation_response(&response).is_err());
    response.canonical_json.pop();
    response.identity.as_mut().unwrap().platform = "aarch64-linux".into();
    assert!(verify_documentation_response(&response).is_err());
}

#[test]
fn documentation_browser_urls_preserve_registry_path_segments() {
    let url = documentation_browser_url(
        "https://hub.example.test",
        "acme/platform/production",
        "nginx",
        "1.30.4",
        "x86_64-linux",
    )
    .unwrap();

    assert_eq!(
        url.as_str(),
        "https://hub.example.test/acme/platform/production/-/docs/nginx/1.30.4/x86_64-linux"
    );
    assert!(
        documentation_browser_url(
            "https://hub.example.test",
            "acme//production",
            "nginx",
            "1.30.4",
            "x86_64-linux",
        )
        .is_err()
    );
}

#[test]
fn release_ability_graph_response_binds_identity_to_canonical_bytes() {
    let graph = NativeReleaseGraph {
        schema: "aos.module.release-graph".into(),
        release: "1.0.0".into(),
        registry_commit: "a".repeat(40),
        platform: "x86_64-linux".into(),
        references: Vec::new(),
    };
    let canonical_json = graph.canonical_bytes().expect("native graph");
    let digest = Sha256Digest::of_bytes(&canonical_json).to_string();
    let mut response = hub_types::GetReleaseAbilityGraphResponse {
        identity: Some(hub_types::ReleaseAbilityGraphIdentity {
            registry_commit: graph.registry_commit.clone(),
            release: "1.0.0".to_string(),
            platform: graph.platform.clone(),
            graph_sha256: digest.clone(),
        }),
        canonical_json: canonical_json.clone(),
        etag: digest,
    };

    assert_eq!(
        verify_ability_graph_response(&response)
            .expect("verified graph")
            .canonical_bytes()
            .unwrap(),
        canonical_json
    );
    response.etag = "tampered".to_string();
    assert!(verify_ability_graph_response(&response).is_err());
}
