//! Unit tests for topology probe scheduling, attestation, routes, and DNS verification.

use std::sync::Arc;

use anyhow::Context as _;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use ed25519_dalek::Signer as _;
use sha2::{Digest as _, Sha256};

use crate::jobs::Job;
use crate::web::console::ports::HttpClient;
use aos_hub_db::db::Database;
use aos_hub_model::clock;

use super::dns::dns_txt_value;
use super::routes::{
    MAX_PUBLICATION_MANIFEST_VALIDITY_SECS, cloudflare_snapshot_revision, validate_route_evidence,
    validated_route_liveness_url,
};
use super::storage_coordination::GrantRevocationTarget;
use super::*;

#[tokio::test]
async fn explicit_controller_wakeup_enqueues_topology_pass() {
    let database = Arc::new(Database::open_in_memory().await.unwrap());
    let queue = Arc::new(crate::jobs::InMemoryQueue::new());
    let scheduler = DatabaseTopologyProbeScheduler::new(database).with_wakeup(queue.clone());

    scheduler.wake_controller().await.unwrap();

    assert_eq!(queue.drain(), vec![Job::RunTopologyProbes]);
}

#[test]
fn grant_revocation_detail_accepts_generated_target_field_names() {
    for replacement in [
        serde_json::json!({
            "resource_kind": "endpoint",
            "resource_stable_id": "endpoint:test",
            "resource_generation": 2,
            "configuration_digest": "a".repeat(64),
            "expected_resource_version": "3"
        }),
        serde_json::json!({
            "resourceKind": "endpoint",
            "resourceStableId": "endpoint:test",
            "resourceGeneration": 2,
            "configurationDigest": "a".repeat(64),
            "expectedResourceVersion": "3"
        }),
    ] {
        let target: GrantRevocationTarget = serde_json::from_value(replacement).unwrap();
        assert_eq!(target.resource_generation, 2);
        assert_eq!(target.expected_resource_version, "3");
    }
}

struct MockCloudflareApi {
    responses: std::collections::BTreeMap<String, Vec<u8>>,
}

#[async_trait::async_trait]
impl CloudflareControlPlaneClient for MockCloudflareApi {
    async fn get(&self, path: &str) -> Result<Vec<u8>> {
        self.responses
            .get(path)
            .cloned()
            .with_context(|| format!("unexpected Cloudflare API path {path}"))
    }
}

struct MockRouteHttp {
    url: String,
    body: Vec<u8>,
}

#[async_trait::async_trait]
impl HttpClient for MockRouteHttp {
    async fn post_form(&self, _url: &str, _form: &[(String, String)]) -> Result<Vec<u8>> {
        anyhow::bail!("unexpected POST")
    }

    async fn get(&self, url: &str) -> Result<Vec<u8>> {
        anyhow::ensure!(url == self.url, "unexpected edge URL");
        Ok(self.body.clone())
    }
}

fn cloudflare_target(revision: String) -> aos_hub_db::db::RouteReconciliationTarget {
    aos_hub_db::db::RouteReconciliationTarget {
        id: "route:cdn".to_string(),
        configuration_generation: 8,
        configuration_digest: "a".repeat(64),
        endpoint_id: "endpoint:cdn".to_string(),
        endpoint_generation: 3,
        canonical_url: "https://cdn.example/cache".to_string(),
        mode: "hub_redirect".to_string(),
        access_policy_digest: "b".repeat(64),
        access_policy_kind: "external_provider".to_string(),
        external_provider_kind: Some("cloudflare".to_string()),
        external_provider_resource_id: Some(
            "accounts/account1/zones/zone1/custom_hostnames/host1/access_apps/app1".to_string(),
        ),
        external_provider_revision: Some(revision),
        publication_manifest_id: None,
    }
}

fn cloudflare_fixture(
    metadata_change: Option<(&str, &str)>,
    edge_body: Vec<u8>,
    access: serde_json::Value,
) -> (
    CloudflareRouteControlPlane,
    aos_hub_db::db::RouteReconciliationTarget,
) {
    let expected_body = vec![9_u8; 4];
    let mut metadata = serde_json::json!({
        "aos_route_id": "route:cdn",
        "aos_configuration_generation": "8",
        "aos_configuration_digest": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "aos_endpoint_id": "endpoint:cdn",
        "aos_endpoint_generation": "3",
        "aos_access_policy_digest": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        "aos_liveness_url": "https://cdn.example/cache/live-object",
        "aos_liveness_sha256": hex::encode(Sha256::digest(&expected_body)),
    });
    if let Some((key, value)) = metadata_change {
        metadata[key] = serde_json::Value::String(value.to_string());
    }
    let hostname = serde_json::json!({
        "id": "host1",
        "status": "active",
        "custom_metadata": metadata,
    });
    let snapshot = serde_json::json!({
        "hostname": hostname,
        "accessPolicies": access,
    });
    let revision = cloudflare_snapshot_revision(&snapshot).unwrap();
    let responses = std::collections::BTreeMap::from([
        (
            "/client/v4/zones/zone1/custom_hostnames/host1".to_string(),
            serde_json::to_vec(&serde_json::json!({
                "success": true,
                "result": snapshot["hostname"].clone(),
            }))
            .unwrap(),
        ),
        (
            "/client/v4/accounts/account1/access/apps/app1/policies".to_string(),
            serde_json::to_vec(&serde_json::json!({
                "success": true,
                "result": snapshot["accessPolicies"].clone(),
            }))
            .unwrap(),
        ),
    ]);
    (
        CloudflareRouteControlPlane::new(
            Arc::new(MockCloudflareApi { responses }),
            Arc::new(MockRouteHttp {
                url: "https://cdn.example/cache/live-object".to_string(),
                body: edge_body,
            }),
        ),
        cloudflare_target(revision),
    )
}

fn route_target() -> aos_hub_db::db::RouteReconciliationTarget {
    aos_hub_db::db::RouteReconciliationTarget {
        id: "route:test".to_string(),
        configuration_generation: 4,
        configuration_digest: "a".repeat(64),
        endpoint_id: "endpoint:test".to_string(),
        endpoint_generation: 7,
        canonical_url: "https://cache.example/cache".to_string(),
        mode: "direct".to_string(),
        access_policy_digest: "b".repeat(64),
        access_policy_kind: "external_provider".to_string(),
        external_provider_kind: Some("cloudflare".to_string()),
        external_provider_resource_id: Some("distribution:test".to_string()),
        external_provider_revision: Some("etag:4".to_string()),
        publication_manifest_id: Some("manifest:4".to_string()),
    }
}

fn route_evidence() -> RouteProbeResult {
    RouteProbeResult {
        route_id: "route:test".to_string(),
        configuration_generation: 4,
        configuration_digest: "a".repeat(64),
        endpoint_id: "endpoint:test".to_string(),
        endpoint_generation: 7,
        access_policy_digest: "b".repeat(64),
        publication_manifest_id: Some("manifest:4".to_string()),
        external_provider_kind: Some("cloudflare".to_string()),
        external_provider_resource_id: Some("distribution:test".to_string()),
        external_provider_revision: Some("etag:4".to_string()),
        provider_configuration_observed: true,
        deployment_observed: true,
        access_observed: true,
        edge_observed: true,
    }
}

#[test]
fn route_evidence_rejects_stale_generation_manifest_access_and_edge() {
    let target = route_target();
    let evidence = route_evidence();
    assert!(validate_route_evidence(&target, &evidence).is_ok());

    let mut stale = evidence.clone();
    stale.configuration_generation = 3;
    assert!(validate_route_evidence(&target, &stale).is_err());
    let mut stale = evidence.clone();
    stale.publication_manifest_id = Some("manifest:3".to_string());
    assert!(validate_route_evidence(&target, &stale).is_err());
    let mut stale = evidence.clone();
    stale.access_policy_digest = "c".repeat(64);
    assert!(validate_route_evidence(&target, &stale).is_err());
    let mut stale = evidence;
    stale.edge_observed = false;
    assert!(validate_route_evidence(&target, &stale).is_err());
}

#[test]
fn direct_liveness_url_is_same_origin_and_segment_contained() {
    let canonical = "https://cache.example/cache";
    assert!(
        validated_route_liveness_url(canonical, "https://cache.example/cache/live-object").is_ok()
    );
    for rejected in [
        "https://cache.example/cache-evil/live-object",
        "https://other.example/cache/live-object",
        "http://cache.example/cache/live-object",
        "https://user@cache.example/cache/live-object",
        "https://cache.example/cache/live-object?token=secret",
        "https://cache.example/cache/live-object#fragment",
    ] {
        assert!(
            validated_route_liveness_url(canonical, rejected).is_err(),
            "accepted {rejected}"
        );
    }
}

#[tokio::test]
async fn cloudflare_control_plane_requires_exact_metadata_revision_access_and_edge() {
    let access = serde_json::json!([{"id": "policy1", "decision": "allow"}]);
    let (adapter, target) = cloudflare_fixture(None, vec![9_u8; 4], access.clone());
    assert!(adapter.observe_external(&target).await.is_ok());

    let mut stale_revision = target.clone();
    stale_revision.external_provider_revision = Some(format!("sha256:{}", "0".repeat(64)));
    assert!(adapter.observe_external(&stale_revision).await.is_err());

    for (field, wrong) in [
        ("aos_route_id", "route:other"),
        ("aos_configuration_generation", "7"),
        (
            "aos_configuration_digest",
            "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
        ),
        ("aos_endpoint_id", "endpoint:other"),
        ("aos_endpoint_generation", "2"),
        (
            "aos_access_policy_digest",
            "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
        ),
    ] {
        let (adapter, target) =
            cloudflare_fixture(Some((field, wrong)), vec![9_u8; 4], access.clone());
        assert!(
            adapter.observe_external(&target).await.is_err(),
            "accepted mismatched {field}"
        );
    }

    let (adapter, target) = cloudflare_fixture(None, vec![8_u8; 4], access.clone());
    assert!(adapter.observe_external(&target).await.is_err());

    let (adapter, mut target) = cloudflare_fixture(
        None,
        vec![9_u8; 4],
        serde_json::json!([{"id": "different-policy", "decision": "deny"}]),
    );
    target.external_provider_revision = Some(
        cloudflare_target(
            cloudflare_snapshot_revision(&serde_json::json!({
                "hostname": {},
                "accessPolicies": access,
            }))
            .unwrap(),
        )
        .external_provider_revision
        .unwrap(),
    );
    assert!(adapter.observe_external(&target).await.is_err());
}

fn signed_proof(signing_key: &ed25519_dalek::SigningKey, nonce: &str, issued_at: i64) -> Vec<u8> {
    sign_domain_probe_response(
        signing_key,
        DomainProbeResponseInput {
            nonce: nonce.to_string(),
            hostname: "cache.example".to_string(),
            endpoint_id: "endpoint-1".to_string(),
            endpoint_generation: 4,
            issued_at,
        },
    )
    .unwrap()
}

#[test]
fn tls_proof_is_signature_nonce_identity_and_freshness_bound() {
    let verifier = DomainTlsProbeVerifier::new();
    let signing_key = ed25519_dalek::SigningKey::from_bytes(&[11_u8; 32]);
    let identity = aos_hub_db::db::EndpointProbeSigningIdentity {
        provider: "native_file".to_string(),
        signer_secret_ref: "test".to_string(),
        public_key: URL_SAFE_NO_PAD.encode(signing_key.verifying_key().as_bytes()),
    };
    let nonce = URL_SAFE_NO_PAD.encode([7_u8; 32]);
    let proof = signed_proof(&signing_key, &nonce, 90);
    assert!(
        verifier
            .verify(
                &proof,
                &nonce,
                "cache.example",
                "endpoint-1",
                4,
                &identity,
                100
            )
            .is_ok()
    );
    assert!(
        verifier
            .verify(
                &proof,
                "another-nonce",
                "cache.example",
                "endpoint-1",
                4,
                &identity,
                100
            )
            .is_err()
    );
    assert!(
        verifier
            .verify(
                &proof,
                &nonce,
                "other.example",
                "endpoint-1",
                4,
                &identity,
                100
            )
            .is_err()
    );
    assert!(
        verifier
            .verify(
                &proof,
                &nonce,
                "cache.example",
                "endpoint-1",
                4,
                &identity,
                121
            )
            .is_err()
    );

    let other_key = ed25519_dalek::SigningKey::from_bytes(&[12_u8; 32]);
    let other_identity = aos_hub_db::db::EndpointProbeSigningIdentity {
        public_key: URL_SAFE_NO_PAD.encode(other_key.verifying_key().as_bytes()),
        ..identity.clone()
    };
    assert!(
        verifier
            .verify(
                &proof,
                &nonce,
                "cache.example",
                "endpoint-1",
                4,
                &other_identity,
                100
            )
            .is_err()
    );
}

#[test]
fn dns_txt_values_preserve_exact_content_and_join_segments() {
    assert_eq!(
        dns_txt_value(r#""aos-domain-verify=abc""#).unwrap(),
        "aos-domain-verify=abc"
    );
    assert_eq!(
        dns_txt_value(r#""aos-domain-" "verify=abc""#).unwrap(),
        "aos-domain-verify=abc"
    );
    assert_eq!(
        dns_txt_value("aos-domain-verify=abc").unwrap(),
        "aos-domain-verify=abc"
    );
}

/// Signs a one-route publication manifest for `route_target()` whose
/// validity window is `[issued_at, expires_at]`.
fn signed_publication_manifest(
    signing_key: &ed25519_dalek::SigningKey,
    issued_at: i64,
    expires_at: i64,
    edge_body: &[u8],
) -> String {
    let payload = serde_json::to_vec(&serde_json::json!({
        "version": 1,
        "issuedAt": issued_at,
        "expiresAt": expires_at,
        "routes": [{
            "routeId": "route:test",
            "configurationGeneration": 4,
            "configurationDigest": "a".repeat(64),
            "endpointId": "endpoint:test",
            "endpointGeneration": 7,
            "accessPolicyDigest": "b".repeat(64),
            "publicationManifestId": "manifest:4",
            "livenessUrl": "https://cache.example/cache/live-object",
            "livenessSha256": hex::encode(Sha256::digest(edge_body)),
        }],
    }))
    .unwrap();
    let signature = signing_key.sign(&payload);
    serde_json::json!({
        "payload": URL_SAFE_NO_PAD.encode(&payload),
        "signature": URL_SAFE_NO_PAD.encode(signature.to_bytes()),
    })
    .to_string()
}

fn publication_manifest_provider(
    signing_key: &ed25519_dalek::SigningKey,
    issued_at: i64,
    expires_at: i64,
) -> Result<SignedManifestRouteObservationProvider> {
    let edge_body = b"live-object".to_vec();
    let manifest = signed_publication_manifest(signing_key, issued_at, expires_at, &edge_body);
    SignedManifestRouteObservationProvider::from_signed_json(
        &manifest,
        &URL_SAFE_NO_PAD.encode(signing_key.verifying_key().as_bytes()),
        Arc::new(MockRouteHttp {
            url: "https://cache.example/cache/live-object".to_string(),
            body: edge_body,
        }),
    )
}

#[tokio::test]
async fn lapsed_publication_manifest_loads_but_does_not_observe() {
    let signing_key = ed25519_dalek::SigningKey::from_bytes(&[13_u8; 32]);
    let now = clock::now_unix_secs();

    // A proof that expired an hour ago must not fail runtime construction,
    // which would take unrelated Hub requests down with it.
    let lapsed = publication_manifest_provider(&signing_key, now - 7 * 3600, now - 3600)
        .expect("a lapsed manifest still loads");
    let error = lapsed.observe(&route_target()).await.unwrap_err();
    assert!(
        error.to_string().contains("not currently valid"),
        "unexpected error: {error:#}"
    );

    let current = publication_manifest_provider(&signing_key, now - 60, now + 3600)
        .expect("a current manifest loads");
    let evidence = current.observe(&route_target()).await.unwrap();
    assert_eq!(
        evidence.publication_manifest_id.as_deref(),
        Some("manifest:4")
    );
}

#[test]
fn publication_manifest_window_must_be_ordered_and_bounded() {
    let signing_key = ed25519_dalek::SigningKey::from_bytes(&[13_u8; 32]);
    let now = clock::now_unix_secs();

    assert!(publication_manifest_provider(&signing_key, now, now - 1).is_err());
    assert!(
        publication_manifest_provider(
            &signing_key,
            now,
            now + MAX_PUBLICATION_MANIFEST_VALIDITY_SECS + 1
        )
        .is_err()
    );
    assert!(
        publication_manifest_provider(
            &signing_key,
            now,
            now + MAX_PUBLICATION_MANIFEST_VALIDITY_SECS
        )
        .is_ok()
    );
}

#[tokio::test]
async fn reloadable_publication_manifest_picks_up_refreshed_window_without_restart() {
    let signing_key = ed25519_dalek::SigningKey::from_bytes(&[19_u8; 32]);
    let verifying_key = URL_SAFE_NO_PAD.encode(signing_key.verifying_key().as_bytes());
    let edge_body = b"live-object".to_vec();
    let now = clock::now_unix_secs();

    let expired_json =
        signed_publication_manifest(&signing_key, now - 7200, now - 3600, &edge_body);
    let refreshed_json =
        signed_publication_manifest(&signing_key, now - 60, now + 3600, &edge_body);

    let slot = Arc::new(std::sync::Mutex::new(("fp-v1".to_string(), expired_json)));
    let loader_slot = Arc::clone(&slot);
    let provider = SignedManifestRouteObservationProvider::from_reloadable_loader(
        verifying_key,
        Arc::new(MockRouteHttp {
            url: "https://cache.example/cache/live-object".to_string(),
            body: edge_body,
        }),
        Arc::new(move || Ok(Some(loader_slot.lock().unwrap().clone()))),
    )
    .unwrap();

    // Initially expired -> observation fails.
    assert!(provider.observe(&route_target()).await.is_err());

    // Refresh the manifest on disk without restarting -> observation succeeds.
    *slot.lock().unwrap() = ("fp-v2".to_string(), refreshed_json);
    let observed = provider.observe(&route_target()).await.unwrap();
    assert_eq!(
        observed.publication_manifest_id.as_deref(),
        Some("manifest:4")
    );

    // Corrupt updated manifest -> ignored; prior verified manifest stays active.
    *slot.lock().unwrap() = ("fp-v3-bad".to_string(), "{not-json".to_string());
    let still_ok = provider.observe(&route_target()).await.unwrap();
    assert_eq!(
        still_ok.publication_manifest_id.as_deref(),
        Some("manifest:4")
    );
}

#[test]
fn domain_probe_terminator_supports_deployment_and_endpoint_fallbacks() {
    let exact_seed = [1_u8; 32];
    let endpoint_seed = [2_u8; 32];
    let deployment_seed = [3_u8; 32];
    let wildcard_seed = [4_u8; 32];

    let manifest = serde_json::json!([
        {
            "endpointId": "ep-exact",
            "endpointGeneration": 2,
            "signerSecretRef": "secret://exact",
            "signingSeed": URL_SAFE_NO_PAD.encode(exact_seed),
        },
        {
            "endpointId": "ep-exact",
            "signerSecretRef": "secret://endpoint-wide",
            "signingSeed": URL_SAFE_NO_PAD.encode(endpoint_seed),
        },
        {
            "scope": "deployment",
            "signerSecretRef": "secret://shared-ref",
            "signingSeed": URL_SAFE_NO_PAD.encode(deployment_seed),
        },
        {
            "endpointId": "*",
            "signerSecretRef": "*",
            "signingSeed": URL_SAFE_NO_PAD.encode(wildcard_seed),
        }
    ])
    .to_string();

    let provider =
        ManifestDomainProbeTerminatorProvider::from_json(&manifest, "native_file").unwrap();

    let identity = |secret_ref: &str| aos_hub_db::db::EndpointProbeSigningIdentity {
        provider: "native_file".into(),
        signer_secret_ref: secret_ref.into(),
        public_key: String::new(),
    };

    let m_exact = provider
        .resolve("ep-exact", 2, &identity("secret://exact"))
        .unwrap();
    assert_eq!(m_exact.signing_key.to_bytes(), exact_seed);

    let m_ep = provider
        .resolve("ep-exact", 9, &identity("secret://endpoint-wide"))
        .unwrap();
    assert_eq!(m_ep.signing_key.to_bytes(), endpoint_seed);

    let m_dep = provider
        .resolve("ep-brand-new", 1, &identity("secret://shared-ref"))
        .unwrap();
    assert_eq!(m_dep.signing_key.to_bytes(), deployment_seed);

    let m_wild = provider
        .resolve("ep-brand-new", 1, &identity("secret://unlisted-ref"))
        .unwrap();
    assert_eq!(m_wild.signing_key.to_bytes(), wildcard_seed);
}
