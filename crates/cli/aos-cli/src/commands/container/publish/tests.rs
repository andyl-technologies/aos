//! Unit tests for container image publication, tag promotion, and hub registration.

use std::collections::VecDeque;
use std::sync::Mutex;

use aos_oci_types::{
    Annotations, CONTAINER_RELEASE_SCHEMA_VERSION, ContainerNixProvenance, ContainerOciRelease,
    ContainerReferrers, ContainerReleaseIdentity, Descriptor, MediaType, NixDefinitionIdentity,
    NixOutputIdentity, Platform, RepositoryName,
};

use super::*;

fn test_descriptor(media_type: MediaType, label: &str) -> Descriptor {
    Descriptor {
        media_type,
        digest: Sha256Digest::digest(label.as_bytes()),
        size: label.len() as u64,
        urls: Vec::new(),
        annotations: Annotations::new(),
        data: None,
        artifact_type: None,
        platform: None,
    }
}

fn test_evidence(artifact_type: MediaType, label: &str) -> Descriptor {
    Descriptor {
        artifact_type: Some(artifact_type),
        ..test_descriptor(MediaType::OciImageManifest, label)
    }
}

fn test_request() -> VerifiedPublicationRequest {
    let mut platform_manifest = test_descriptor(MediaType::OciImageManifest, "manifest");
    platform_manifest.platform = Some(Platform::linux_amd64());
    let release = ContainerRelease {
        schema_version: CONTAINER_RELEASE_SCHEMA_VERSION,
        media_type: MediaType::AosContainerRelease,
        identity: ContainerReleaseIdentity {
            release: "1.0.0".to_owned(),
            package: "aos".to_owned(),
            package_version: "0.1.0".to_owned(),
            image: "aos".to_owned(),
        },
        oci: ContainerOciRelease {
            index: test_descriptor(MediaType::OciImageIndex, "index"),
            platform_manifests: vec![platform_manifest],
        },
        nix: ContainerNixProvenance {
            definition: NixDefinitionIdentity {
                attribute: "containerImages.aos".to_owned(),
                derivation_path: "/nix/store/0123456789abcdfghijklmnpqrsvwxyz-aos-container.drv"
                    .to_owned(),
            },
            output: NixOutputIdentity {
                name: "out".to_owned(),
                store_path: "/nix/store/0123456789abcdfghijklmnpqrsvwxyz-aos-container".to_owned(),
            },
            closure: test_evidence(MediaType::AosNixClosure, "closure"),
        },
        evidence: ContainerReferrers {
            deployment: None,
            abilities: None,
            sbom: test_evidence(MediaType::SpdxJson, "sbom"),
            source: test_evidence(MediaType::AosSourceClosure, "source"),
            license: test_evidence(MediaType::AosLicenseReport, "license"),
            provenance: test_evidence(MediaType::InTotoJson, "provenance"),
            signature: test_evidence(MediaType::DsseEnvelope, "signature"),
        },
    };
    VerifiedPublicationRequest {
        registry: "core".to_owned(),
        repository: RepositoryName::parse("aos").expect("repository"),
        release,
        target_tag: Some("stable".to_owned()),
        target_kind: "channel".to_owned(),
        expected_tag_version: None,
        expected_tag_digest: None,
        idempotency_key: "pub-1".to_owned(),
    }
}

fn base_proto_publication(root: &Sha256Digest) -> hub_types::ContainerPublication {
    hub_types::ContainerPublication {
        publication_id: "pub-id-1".to_owned(),
        registry: "core".to_owned(),
        repository: "aos".to_owned(),
        root_digest: root.to_string(),
        catalog_digest: Sha256Digest::digest(b"catalog").to_string(),
        state: "ready".to_owned(),
        target_tag: "stable".to_owned(),
        resource_version: "2".to_owned(),
        expires_at: 1_800_000_000,
        created_at: 1_700_000_000,
        committed_at: 1_700_000_001,
        confirmation_hash: Sha256Digest::digest(b"confirm").to_string(),
        verified_release_root: root.to_string(),
        topology_digest: Sha256Digest::digest(b"topology").to_string(),
        required_placement_count: 2,
        source_kind: "channel".to_owned(),
        ..Default::default()
    }
}

fn test_session(state: &str) -> VerifiedPublicationSession {
    VerifiedPublicationSession {
        publication_id: "pub-id-1".to_owned(),
        resource_version: "2".to_owned(),
        expires_at: 1_800_000_000,
        state: state.to_owned(),
        confirmation_hash: Sha256Digest::digest(b"confirm"),
        topology_digest: Sha256Digest::digest(b"topology"),
        required_placement_count: 2,
        source_kind: "channel".to_owned(),
    }
}

struct ScriptedHook {
    begin_result: VerifiedPublicationSession,
    get_results: Mutex<VecDeque<Result<VerifiedPublicationSession>>>,
    commit_results: Mutex<VecDeque<Result<VerifiedPublicationResult>>>,
    calls: Mutex<Vec<String>>,
}

impl VerifiedPublicationHook for ScriptedHook {
    async fn begin(
        &self,
        _request: &VerifiedPublicationRequest,
        _cancellation: &CancellationToken,
    ) -> Result<VerifiedPublicationSession> {
        self.calls.lock().unwrap().push("begin".to_owned());
        Ok(self.begin_result.clone())
    }

    async fn get(
        &self,
        _publication_id: &str,
        _cancellation: &CancellationToken,
    ) -> Result<VerifiedPublicationSession> {
        self.calls.lock().unwrap().push("get".to_owned());
        self.get_results
            .lock()
            .unwrap()
            .pop_front()
            .expect("scripted get result")
    }

    async fn commit(
        &self,
        _request: &VerifiedPublicationCommit,
        _cancellation: &CancellationToken,
    ) -> Result<VerifiedPublicationResult> {
        self.calls.lock().unwrap().push("commit".to_owned());
        self.commit_results
            .lock()
            .unwrap()
            .pop_front()
            .expect("scripted commit result")
    }

    async fn abort(
        &self,
        _publication_id: &str,
        _resource_version: &str,
        _idempotency_key: &str,
        _cancellation: &CancellationToken,
    ) -> Result<()> {
        self.calls.lock().unwrap().push("abort".to_owned());
        Ok(())
    }
}

#[test]
fn publication_topology_session_and_result_enforce_contracts() {
    let root = Sha256Digest::digest(b"index");
    let valid = base_proto_publication(&root);
    let session = publication_session(valid.clone()).expect("valid session");
    assert_eq!(session.publication_id, "pub-id-1");
    let result = publication_result(valid.clone()).expect("valid result");
    assert_eq!(result.target_tag.as_deref(), Some("stable"));

    let mut missing_id = valid.clone();
    missing_id.publication_id.clear();
    assert!(publication_session(missing_id).is_err());

    let mut missing_rv = valid.clone();
    missing_rv.resource_version.clear();
    assert!(publication_session(missing_rv).is_err());

    let mut missing_state = valid.clone();
    missing_state.state.clear();
    assert!(publication_session(missing_state).is_err());

    let mut zero_placements = valid.clone();
    zero_placements.required_placement_count = 0;
    assert!(publication_topology(&zero_placements).is_err());

    let mut negative_placements = valid.clone();
    negative_placements.required_placement_count = -1;
    assert!(publication_topology(&negative_placements).is_err());

    let mut bad_source = valid.clone();
    bad_source.source_kind = "adhoc".to_owned();
    assert!(publication_topology(&bad_source).is_err());

    let mut not_ready = valid.clone();
    not_ready.state = "preparing".to_owned();
    assert!(publication_result(not_ready).is_err());

    let mut mismatched_root = valid.clone();
    mismatched_root.verified_release_root = Sha256Digest::digest(b"other").to_string();
    assert!(publication_result(mismatched_root).is_err());

    let mut untagged = valid;
    untagged.target_tag.clear();
    assert_eq!(publication_result(untagged).unwrap().target_tag, None);
}

#[test]
fn publication_registry_token_trusts_control_or_advertised_oci_origin_and_rejects_third_parties() {
    assert_eq!(
        publication_registry_token(
            "https://oci.other.example",
            "https://hub.example",
            None,
            Some("explicit-tok"),
            "control-tok",
        )
        .unwrap(),
        "explicit-tok"
    );
    assert_eq!(
        publication_registry_token(
            "https://hub.example:443/v2",
            "https://hub.example/",
            None,
            None,
            "control-tok",
        )
        .unwrap(),
        "control-tok"
    );
    assert_eq!(
        publication_registry_token(
            "https://cdn.hub.example:443/",
            "https://hub.example",
            Some("https://CDN.HUB.EXAMPLE"),
            None,
            "control-tok",
        )
        .unwrap(),
        "control-tok"
    );
    assert!(
        publication_registry_token(
            "https://oci.other.example",
            "https://hub.example",
            None,
            None,
            "control-tok",
        )
        .is_err()
    );
    assert!(
        publication_registry_token(
            "https://untrusted.example",
            "https://hub.example",
            Some("https://cdn.hub.example"),
            None,
            "control-tok",
        )
        .is_err()
    );
    assert!(
        publication_registry_token(
            "http://cdn.hub.example",
            "https://hub.example",
            Some("https://cdn.hub.example"),
            None,
            "control-tok",
        )
        .is_err()
    );
}

#[test]
fn validate_publication_result_rejects_root_tag_topology_and_source_drift() {
    let request = test_request();
    let session = test_session("preparing");
    let valid = VerifiedPublicationResult {
        publication_id: session.publication_id.clone(),
        resource_version: "3".to_owned(),
        verified_release_root: request.release.oci.index.digest,
        root_index_digest: request.release.oci.index.digest,
        target_tag: request.target_tag.clone(),
        topology_digest: session.topology_digest,
        required_placement_count: session.required_placement_count,
        source_kind: "channel".to_owned(),
    };
    assert!(validate_publication_result(&request, &session, valid.clone()).is_ok());

    let mut bad_root = valid.clone();
    bad_root.verified_release_root = Sha256Digest::digest(b"wrong");
    assert!(validate_publication_result(&request, &session, bad_root).is_err());

    let mut bad_tag = valid.clone();
    bad_tag.target_tag = Some("beta".to_owned());
    assert!(validate_publication_result(&request, &session, bad_tag).is_err());

    let mut bad_topology = valid.clone();
    bad_topology.required_placement_count = 1;
    assert!(validate_publication_result(&request, &session, bad_topology).is_err());

    let mut bad_source = valid;
    bad_source.source_kind = "release".to_owned();
    assert!(validate_publication_result(&request, &session, bad_source).is_err());
}

#[test]
fn ensure_publication_active_fails_when_cancelled() {
    let token = CancellationToken::new();
    assert!(ensure_publication_active(&token).is_ok());
    token.cancel();
    assert!(ensure_publication_active(&token).is_err());
}

#[tokio::test]
async fn publish_verified_aborts_on_confirmation_hash_drift() {
    let mut drifted = test_session("preparing");
    drifted.confirmation_hash = Sha256Digest::digest(b"mutated");
    let hook = ScriptedHook {
        begin_result: test_session("preparing"),
        get_results: Mutex::new(VecDeque::from([Ok(drifted)])),
        commit_results: Mutex::new(VecDeque::new()),
        calls: Mutex::new(Vec::new()),
    };
    let err = publish_verified(&hook, &test_request(), &CancellationToken::new())
        .await
        .expect_err("confirmation hash drift must fail");
    assert!(err.to_string().contains("confirmation hash"));
    assert_eq!(*hook.calls.lock().unwrap(), ["begin", "get", "abort"]);
}

#[tokio::test]
async fn publish_verified_recovers_when_commit_failed_after_hub_became_ready() {
    let request = test_request();
    let preparing = test_session("preparing");
    let ready = test_session("ready");
    let expected_result = VerifiedPublicationResult {
        publication_id: ready.publication_id.clone(),
        resource_version: "3".to_owned(),
        verified_release_root: request.release.oci.index.digest,
        root_index_digest: request.release.oci.index.digest,
        target_tag: request.target_tag.clone(),
        topology_digest: ready.topology_digest,
        required_placement_count: ready.required_placement_count,
        source_kind: "channel".to_owned(),
    };
    let hook = ScriptedHook {
        begin_result: preparing.clone(),
        get_results: Mutex::new(VecDeque::from([Ok(preparing), Ok(ready)])),
        commit_results: Mutex::new(VecDeque::from([
            Err(anyhow::anyhow!("transient transport drop")),
            Ok(expected_result.clone()),
        ])),
        calls: Mutex::new(Vec::new()),
    };
    let recovered = publish_verified(&hook, &request, &CancellationToken::new())
        .await
        .expect("ready publication must recover without aborting");
    assert_eq!(
        recovered.verified_release_root,
        expected_result.verified_release_root
    );
    assert_eq!(
        *hook.calls.lock().unwrap(),
        ["begin", "get", "commit", "get", "commit"]
    );
}

#[tokio::test]
async fn publish_verified_rejects_already_aborted_session() {
    let hook = ScriptedHook {
        begin_result: test_session("preparing"),
        get_results: Mutex::new(VecDeque::from([Ok(test_session("aborted"))])),
        commit_results: Mutex::new(VecDeque::new()),
        calls: Mutex::new(Vec::new()),
    };
    let err = publish_verified(&hook, &test_request(), &CancellationToken::new())
        .await
        .expect_err("already aborted publication must fail");
    assert!(err.to_string().contains("already aborted"));
    assert_eq!(*hook.calls.lock().unwrap(), ["begin", "get"]);
}
