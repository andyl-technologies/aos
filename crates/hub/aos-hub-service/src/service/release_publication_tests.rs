//! Service regressions for deployment-bound channel advances and anonymous
//! release-receipt read-back.

use super::*;
use crate::release_receipt_signer::Ed25519ReleaseEvidenceAuthority;
use aos_hub_db::db::NewRegistryPublication;
use aos_hub_db::value::ToValue as _;
use aos_release_format::digest::Sha256Digest;
use base64::Engine as _;

const STAGING: &str = "staging-deployment";
const PRODUCTION: &str = "production-deployment";
const REGISTRY: &str = "andyl/experimental";
const BASE_COMMIT: &str = "base-commit";

struct Fixture {
    service: RpcService,
    auth: String,
    bundle_digest: String,
    manifest_digest: String,
}

/// Builds a release authority for `deployment` with fixed test key material.
fn authority(deployment: &str) -> Arc<Ed25519ReleaseEvidenceAuthority> {
    let encode = |bytes: &[u8]| base64::engine::general_purpose::STANDARD.encode(bytes);
    let publication_seed = [7_u8; 32];
    let publication_public = ed25519_dalek::SigningKey::from_bytes(&publication_seed)
        .verifying_key()
        .to_bytes();
    let authority = Ed25519ReleaseEvidenceAuthority::from_base64(
        deployment,
        "publication-key",
        &encode(&publication_seed),
        "channel-key",
        &encode(&[8_u8; 32]),
        BTreeMap::from([("publication-key".into(), encode(&publication_public))]),
        BTreeMap::new(),
    )
    .unwrap();
    Arc::new(authority)
}

async fn ready_publication(db: &Database, registry_id: i64, publication_id: &str, digit: char) {
    db.create_registry_publication(&NewRegistryPublication {
        publication_id: publication_id.into(),
        registry_id,
        generation: format!("{publication_id}-generation"),
        manifest_digest: digit.to_string().repeat(64),
        refs_digest: "f".repeat(64),
        default_commit: Some(BASE_COMMIT.into()),
        parent_publication_id: None,
    })
    .await
    .unwrap();
    db.fixture_backend()
        .execute(
            "UPDATE registry_publications SET state = 'ready', completed_at = ?2
             WHERE publication_id = ?1",
            &[publication_id.to_value(), 10_i64.to_value()],
        )
        .await
        .unwrap();
}

/// Admits one release bundle on a Hub serving `deployment`.
///
/// The bundle pins [`STAGING`] and [`PRODUCTION`], and the registry carries an
/// `edge` channel plus ready publications for the base and the staging upload.
async fn fixture(deployment: &str) -> Fixture {
    let (service, db, auth) = super::cache_upload_tests::release_test_service().await;
    let service = service.with_release_evidence(authority(deployment));
    let org_id = db.create_org("andyl", "Andyl").await.unwrap();
    db.create_managed_registry(org_id, "", "experimental", "public", &[], true)
        .await
        .unwrap();
    let registry = db.registry_by_slug(REGISTRY).await.unwrap().unwrap();
    ready_publication(&db, registry.id, "release-base", '1').await;
    ready_publication(&db, registry.id, "release-staging", '2').await;
    db.fixture_backend()
        .execute(
            "INSERT INTO channels (id, registry_id, name, frontier, active)
             VALUES (1, ?1, 'edge', NULL, 1)",
            &[registry.id.to_value()],
        )
        .await
        .unwrap();

    let bundle_digest = Sha256Digest::of_bytes(b"bundle").to_string();
    let manifest_digest = Sha256Digest::of_bytes(b"manifest").to_string();
    service
        .begin_release_publication(
            Some(&auth),
            pb::BeginReleasePublicationRequest {
                registry: REGISTRY.into(),
                bundle_digest: bundle_digest.clone(),
                release_id: "2026.03.0".into(),
                manifest_digest: manifest_digest.clone(),
                registry_base_commit: BASE_COMMIT.into(),
                staging_deployment_id: STAGING.into(),
                production_deployment_id: PRODUCTION.into(),
                backing_publication_id: "release-base".into(),
            },
        )
        .await
        .unwrap();

    Fixture {
        service,
        auth,
        bundle_digest,
        manifest_digest,
    }
}

impl Fixture {
    async fn commit_staging(&self) -> pb::ReleaseReceipt {
        self.service
            .commit_release_publication(
                Some(&self.auth),
                pb::CommitReleasePublicationRequest {
                    registry: REGISTRY.into(),
                    bundle_digest: self.bundle_digest.clone(),
                    environment: "staging".into(),
                    publication_id: "release-staging".into(),
                    expected_deployment_id: STAGING.into(),
                    staging_receipt_digest: String::new(),
                    destination: "staging/edge".into(),
                },
            )
            .await
            .unwrap()
    }

    async fn advance(
        &self,
        channel: &str,
        receipt_digest: &str,
    ) -> Result<pb::ReleaseReceipt, RpcError> {
        self.advance_ring(channel, receipt_digest, 1).await
    }

    async fn advance_ring(
        &self,
        channel: &str,
        receipt_digest: &str,
        ring: i64,
    ) -> Result<pb::ReleaseReceipt, RpcError> {
        self.service
            .advance_release_channel(
                Some(&self.auth),
                pb::AdvanceReleaseChannelRequest {
                    registry: REGISTRY.into(),
                    channel: channel.into(),
                    prior_generation: 0,
                    first_partition: 0,
                    last_partition: 255,
                    manifest_digest: self.manifest_digest.clone(),
                    publication_receipt_digest: receipt_digest.into(),
                    destination: format!("staging/{channel}"),
                    ring,
                },
            )
            .await
    }

    async fn read_receipt(&self, environment: &str) -> Result<pb::ReleaseReceipt, RpcError> {
        self.service
            .get_release_receipt(
                None,
                pb::GetReleaseReceiptRequest {
                    bundle_digest: self.bundle_digest.clone(),
                    environment: environment.into(),
                },
            )
            .await
    }
}

#[tokio::test]
async fn staging_channel_advance_requires_the_staging_commit() {
    let hub = fixture(STAGING).await;
    let unissued = Sha256Digest::of_bytes(b"unissued receipt").to_string();

    let premature = hub.advance("edge", &unissued).await;
    assert!(
        matches!(premature, Err(RpcError::FailedPrecondition(_))),
        "{premature:?}"
    );

    let staging = hub.commit_staging().await;
    let receipt: serde_json::Value = serde_json::from_str(&staging.signed_receipt_json).unwrap();
    assert_eq!(receipt["payload"]["destination"], "staging/edge");
    assert_eq!(receipt["payload"]["surface_role"], "staging");
    assert_eq!(receipt["payload"]["surface_kind"], "hub");
    assert_eq!(receipt["payload"]["surface_identity"], STAGING);

    let wrong_receipt = hub.advance("edge", &unissued).await;
    assert!(
        matches!(wrong_receipt, Err(RpcError::FailedPrecondition(_))),
        "{wrong_receipt:?}"
    );

    let advanced = hub.advance("edge", &staging.receipt_digest).await.unwrap();
    let envelope: serde_json::Value = serde_json::from_str(&advanced.signed_receipt_json).unwrap();
    assert_eq!(envelope["payload"]["channel"], "edge");
    assert_eq!(envelope["payload"]["destination"], "staging/edge");
    assert_eq!(envelope["payload"]["ring"], 1);
    assert_eq!(envelope["payload"]["surface_identity"], STAGING);
    assert_eq!(
        envelope["payload"]["publication_receipt_digest"],
        staging.receipt_digest.as_str(),
    );

    let retried = hub.advance("edge", &staging.receipt_digest).await.unwrap();
    assert_eq!(retried, advanced);
    let conflicting = hub.advance_ring("edge", &staging.receipt_digest, 2).await;
    assert!(
        matches!(conflicting, Err(RpcError::FailedPrecondition(_))),
        "{conflicting:?}"
    );
}

#[tokio::test]
async fn staging_commit_requires_a_staging_destination() {
    let hub = fixture(STAGING).await;
    let outcome = hub
        .service
        .commit_release_publication(
            Some(&hub.auth),
            pb::CommitReleasePublicationRequest {
                registry: REGISTRY.into(),
                bundle_digest: hub.bundle_digest.clone(),
                environment: "staging".into(),
                publication_id: "release-staging".into(),
                expected_deployment_id: STAGING.into(),
                staging_receipt_digest: String::new(),
                destination: "production/edge".into(),
            },
        )
        .await;
    assert!(
        matches!(outcome, Err(RpcError::InvalidArgument(_))),
        "{outcome:?}"
    );
}

#[tokio::test]
async fn production_channel_advance_still_requires_a_promotion() {
    let hub = fixture(PRODUCTION).await;

    // No promotion exists on this production Hub, so no receipt digest can
    // authorize the advance.
    let unpromoted = hub
        .advance("edge", &Sha256Digest::of_bytes(b"production").to_string())
        .await;
    assert!(
        matches!(unpromoted, Err(RpcError::FailedPrecondition(_))),
        "{unpromoted:?}"
    );
}

#[tokio::test]
async fn malformed_channel_names_are_rejected_before_signing() {
    let hub = fixture(STAGING).await;
    let staging = hub.commit_staging().await;

    for malformed in ["nightly", "stable-", "stable-2026.13", "stable-02026.3"] {
        let outcome = hub.advance(malformed, &staging.receipt_digest).await;
        assert!(
            matches!(outcome, Err(RpcError::InvalidArgument(_))),
            "{malformed}: {outcome:?}"
        );
    }
}

#[tokio::test]
async fn staging_receipt_reads_back_only_from_the_staging_deployment() {
    let hub = fixture(STAGING).await;
    assert!(matches!(
        hub.read_receipt("staging").await,
        Err(RpcError::NotFound(_))
    ));

    let staging = hub.commit_staging().await;
    assert_eq!(hub.read_receipt("staging").await.unwrap(), staging);
    assert!(matches!(
        hub.read_receipt("production").await,
        Err(RpcError::NotFound(_))
    ));
    assert!(matches!(
        hub.read_receipt("qualification").await,
        Err(RpcError::InvalidArgument(_))
    ));

    let production_hub = fixture(PRODUCTION).await;
    let mismatched = production_hub.read_receipt("staging").await;
    assert!(
        matches!(mismatched, Err(RpcError::FailedPrecondition(_))),
        "{mismatched:?}"
    );
}

#[tokio::test]
async fn advance_release_channel_rpc_atomically_updates_oci_release_channel_and_latest_tags() {
    let hub = fixture(STAGING).await;
    let staging = hub.commit_staging().await;
    let registry = hub
        .service
        .db
        .registry_by_slug(REGISTRY)
        .await
        .unwrap()
        .expect("registry");

    // Seed an indexed release and verified signed OCI release root matching the
    // fixture bundle (`2026.03.0` at `BASE_COMMIT`).
    let commit_oid = BASE_COMMIT.to_owned();
    let tag_oid = "b".repeat(64);
    let index_digest = format!("sha256:{}", "c".repeat(64));
    let snapshot = aos_hub_db::db::IndexSnapshot {
        commit: commit_oid.clone(),
        name: REGISTRY.into(),
        releases: vec![aos_hub_db::db::ReleaseRow {
            semver: "2026.03.0".into(),
            tag_oid: tag_oid.clone(),
            commit_oid: commit_oid.clone(),
            signer: Some("maint".into()),
            tagged_at: Some(10),
            pack_present: true,
        }],
        ..Default::default()
    };
    hub.service
        .db
        .apply_snapshot(registry.id, &snapshot)
        .await
        .unwrap();

    let repo_id = hub
        .service
        .db
        .seed_verified_oci_release_root_for_test(
            registry.id,
            "2026.03.0",
            &commit_oid,
            &tag_oid,
            "aos",
            &index_digest,
        )
        .await
        .expect("seed verified OCI release root");

    // Advance `stable` through the ConnectRPC service and verify `:<version>`,
    // `:stable`, and `:latest` tags are all created atomically.
    let receipt = hub
        .advance("stable", &staging.receipt_digest)
        .await
        .expect("advance stable channel");
    let retried = hub
        .advance("stable", &staging.receipt_digest)
        .await
        .expect("idempotent retry");
    assert_eq!(retried, receipt);

    for (tag_name, expected_kind) in [
        ("2026.03.0", "release"),
        ("stable", "channel"),
        ("latest", "channel"),
    ] {
        let entry = hub
            .service
            .db
            .oci_tag_digest_and_source_for_test(repo_id, tag_name)
            .await
            .unwrap()
            .unwrap_or_else(|| panic!("expected OCI tag '{tag_name}' to be created"));
        assert_eq!(entry.0, index_digest);
        assert_eq!(entry.1, expected_kind);
    }
}

#[tokio::test]
async fn advance_release_channel_rpc_updates_oci_tags_for_canonical_release_at_finalized_commit() {
    let (service, db, auth) = super::cache_upload_tests::release_test_service().await;
    let service = service.with_release_evidence(authority(STAGING));
    let org_id = db.create_org("andyl", "Andyl").await.unwrap();
    db.create_managed_registry(org_id, "", "experimental", "public", &[], true)
        .await
        .unwrap();
    let registry = db.registry_by_slug(REGISTRY).await.unwrap().unwrap();
    ready_publication(&db, registry.id, "release-base", '1').await;
    ready_publication(&db, registry.id, "release-staging", '2').await;

    let bundle_digest = Sha256Digest::of_bytes(b"finalized-bundle").to_string();
    let manifest_digest = Sha256Digest::of_bytes(b"finalized-manifest").to_string();
    service
        .begin_release_publication(
            Some(&auth),
            pb::BeginReleasePublicationRequest {
                registry: REGISTRY.into(),
                bundle_digest: bundle_digest.clone(),
                release_id: "release-2026.12.0-dev.1".into(),
                manifest_digest: manifest_digest.clone(),
                registry_base_commit: BASE_COMMIT.into(),
                staging_deployment_id: STAGING.into(),
                production_deployment_id: PRODUCTION.into(),
                backing_publication_id: "release-base".into(),
            },
        )
        .await
        .unwrap();

    let staging = service
        .commit_release_publication(
            Some(&auth),
            pb::CommitReleasePublicationRequest {
                registry: REGISTRY.into(),
                bundle_digest,
                environment: "staging".into(),
                publication_id: "release-staging".into(),
                expected_deployment_id: STAGING.into(),
                staging_receipt_digest: String::new(),
                destination: "staging/stable".into(),
            },
        )
        .await
        .unwrap();

    // Real finalized releases have `registry_index.last_indexed_commit == BASE_COMMIT`
    // while `releases.semver` is bare `<version>` pointing at the finalized release commit.
    let release_commit = "finalized-release-commit".to_owned();
    let tag_oid = "b".repeat(64);
    let index_digest = format!("sha256:{}", "c".repeat(64));
    let snapshot = aos_hub_db::db::IndexSnapshot {
        commit: BASE_COMMIT.into(),
        name: REGISTRY.into(),
        releases: vec![aos_hub_db::db::ReleaseRow {
            semver: "2026.12.0-dev.1".into(),
            tag_oid: tag_oid.clone(),
            commit_oid: release_commit.clone(),
            signer: Some("maint".into()),
            tagged_at: Some(10),
            pack_present: true,
        }],
        ..Default::default()
    };
    service
        .db
        .apply_snapshot(registry.id, &snapshot)
        .await
        .unwrap();

    let repo_id = service
        .db
        .seed_verified_oci_release_root_for_test(
            registry.id,
            "2026.12.0-dev.1",
            &release_commit,
            &tag_oid,
            "aos",
            &index_digest,
        )
        .await
        .expect("seed verified OCI release root");

    let request = pb::AdvanceReleaseChannelRequest {
        registry: REGISTRY.into(),
        channel: "stable".into(),
        prior_generation: 0,
        first_partition: 0,
        last_partition: 255,
        manifest_digest,
        publication_receipt_digest: staging.receipt_digest,
        destination: "staging/stable".into(),
        ring: 1,
    };
    let receipt = service
        .advance_release_channel(Some(&auth), request.clone())
        .await
        .expect("advance stable channel");
    let retried = service
        .advance_release_channel(Some(&auth), request)
        .await
        .expect("idempotent retry");
    assert_eq!(retried, receipt);

    for (tag_name, expected_kind) in [
        ("2026.12.0-dev.1", "release"),
        ("stable", "channel"),
        ("latest", "channel"),
    ] {
        let entry = service
            .db
            .oci_tag_digest_and_source_for_test(repo_id, tag_name)
            .await
            .unwrap()
            .unwrap_or_else(|| panic!("expected OCI tag '{tag_name}' to be created"));
        assert_eq!(entry.0, index_digest);
        assert_eq!(entry.1, expected_kind);
    }
}

#[tokio::test]
async fn direct_production_edge_commit_and_channel_advance_work_and_fail_closed() {
    let (service, db, auth) = super::cache_upload_tests::release_test_service().await;
    let service = service.with_release_evidence(authority(PRODUCTION));

    let andyl_org = db.create_org("andyl", "Andyl").await.unwrap();
    db.create_managed_registry(andyl_org, "", "experimental", "public", &[], true)
        .await
        .unwrap();
    db.create_managed_registry(andyl_org, "", "main", "public", &[], true)
        .await
        .unwrap();
    let acme_org = db.create_org("acme", "Acme").await.unwrap();
    db.create_managed_registry(acme_org, "", "dev", "public", &[], true)
        .await
        .unwrap();

    // 1. Direct single-surface `production/edge` succeeds end-to-end through real
    //    `RpcService` + real `Database` for both `andyl/experimental` and self-hosted `acme/dev`.
    for (idx, slug) in [(1_u8, "andyl/experimental"), (2_u8, "acme/dev")] {
        let reg = db.registry_by_slug(slug).await.unwrap().unwrap();
        let base_pub = format!("rpc-direct-base-{idx}");
        let rel_pub = format!("rpc-direct-pub-{idx}");
        ready_publication(&db, reg.id, &base_pub, '3').await;
        ready_publication(&db, reg.id, &rel_pub, '4').await;

        let bundle_digest = Sha256Digest::of_bytes([idx + 40; 16]).to_string();
        let manifest_digest = Sha256Digest::of_bytes([idx + 50; 16]).to_string();
        let release_id = format!("release-2026.9.0-dev.20260929.{idx}");

        service
            .begin_release_publication(
                Some(&auth),
                pb::BeginReleasePublicationRequest {
                    registry: slug.into(),
                    bundle_digest: bundle_digest.clone(),
                    release_id: release_id.clone(),
                    manifest_digest: manifest_digest.clone(),
                    registry_base_commit: BASE_COMMIT.into(),
                    staging_deployment_id: PRODUCTION.into(),
                    production_deployment_id: PRODUCTION.into(),
                    backing_publication_id: base_pub,
                },
            )
            .await
            .unwrap();

        // Direct production commits for candidate/stable must fail closed.
        for forbidden in ["production/candidate", "production/stable"] {
            let rejected = service
                .commit_release_publication(
                    Some(&auth),
                    pb::CommitReleasePublicationRequest {
                        registry: slug.into(),
                        bundle_digest: bundle_digest.clone(),
                        environment: "production".into(),
                        publication_id: rel_pub.clone(),
                        expected_deployment_id: PRODUCTION.into(),
                        staging_receipt_digest: String::new(),
                        destination: forbidden.into(),
                    },
                )
                .await;
            assert!(
                matches!(rejected, Err(RpcError::InvalidArgument(_))),
                "expected InvalidArgument for {forbidden}, got {rejected:?}"
            );
        }

        let committed = service
            .commit_release_publication(
                Some(&auth),
                pb::CommitReleasePublicationRequest {
                    registry: slug.into(),
                    bundle_digest: bundle_digest.clone(),
                    environment: "production".into(),
                    publication_id: rel_pub.clone(),
                    expected_deployment_id: PRODUCTION.into(),
                    staging_receipt_digest: String::new(),
                    destination: "production/edge".into(),
                },
            )
            .await
            .unwrap();
        let receipt: serde_json::Value =
            serde_json::from_str(&committed.signed_receipt_json).unwrap();
        assert_eq!(receipt["payload"]["destination"], "production/edge");
        assert_eq!(receipt["payload"]["surface_role"], "production");
        assert_eq!(receipt["payload"]["surface_identity"], PRODUCTION);
        assert!(receipt["payload"]["predecessor_receipt_digest"].is_null());

        // Anonymous receipt read-back returns the exact direct production receipt.
        let read_back = service
            .get_release_receipt(
                None,
                pb::GetReleaseReceiptRequest {
                    bundle_digest: bundle_digest.clone(),
                    environment: "production".into(),
                },
            )
            .await
            .unwrap();
        assert_eq!(read_back, committed);

        // Idempotent retry returns the same receipt; conflicting publication id fails closed.
        let retried = service
            .commit_release_publication(
                Some(&auth),
                pb::CommitReleasePublicationRequest {
                    registry: slug.into(),
                    bundle_digest: bundle_digest.clone(),
                    environment: "production".into(),
                    publication_id: rel_pub,
                    expected_deployment_id: PRODUCTION.into(),
                    staging_receipt_digest: String::new(),
                    destination: "production/edge".into(),
                },
            )
            .await
            .unwrap();
        assert_eq!(retried, committed);

        let conflict = service
            .commit_release_publication(
                Some(&auth),
                pb::CommitReleasePublicationRequest {
                    registry: slug.into(),
                    bundle_digest: bundle_digest.clone(),
                    environment: "production".into(),
                    publication_id: "conflicting-pub-id".into(),
                    expected_deployment_id: PRODUCTION.into(),
                    staging_receipt_digest: String::new(),
                    destination: "production/edge".into(),
                },
            )
            .await;
        assert!(matches!(conflict, Err(RpcError::FailedPrecondition(_))));

        // Advancing `candidate` or `stable` with a direct `production/edge` receipt fails closed.
        for forbidden_channel in ["candidate", "stable"] {
            let denied = service
                .advance_release_channel(
                    Some(&auth),
                    pb::AdvanceReleaseChannelRequest {
                        registry: slug.into(),
                        channel: forbidden_channel.into(),
                        prior_generation: 0,
                        first_partition: 0,
                        last_partition: 255,
                        manifest_digest: manifest_digest.clone(),
                        publication_receipt_digest: committed.receipt_digest.clone(),
                        destination: format!("production/{forbidden_channel}"),
                        ring: 1,
                    },
                )
                .await;
            assert!(
                matches!(denied, Err(RpcError::FailedPrecondition(_))),
                "direct receipt must not advance {forbidden_channel}: {denied:?}"
            );
        }

        // Advancing `edge` succeeds and verifies via `get_channel`.
        let advanced = service
            .advance_release_channel(
                Some(&auth),
                pb::AdvanceReleaseChannelRequest {
                    registry: slug.into(),
                    channel: "edge".into(),
                    prior_generation: 0,
                    first_partition: 0,
                    last_partition: 255,
                    manifest_digest,
                    publication_receipt_digest: committed.receipt_digest.clone(),
                    destination: "production/edge".into(),
                    ring: 1,
                },
            )
            .await
            .unwrap();
        let chan_env: serde_json::Value =
            serde_json::from_str(&advanced.signed_receipt_json).unwrap();
        assert_eq!(chan_env["payload"]["destination"], "production/edge");
        assert_eq!(chan_env["payload"]["channel"], "edge");
        assert_eq!(chan_env["payload"]["new_generation"], 1);
        assert_eq!(
            chan_env["payload"]["publication_receipt_digest"],
            committed.receipt_digest.as_str()
        );

        let channel_resp = service
            .get_channel(
                None,
                pb::GetChannelRequest {
                    slug: slug.into(),
                    name: "edge".into(),
                },
            )
            .await
            .unwrap();
        let channel = channel_resp.channel.expect("channel must exist");
        assert_eq!(channel.frontier, release_id);
        assert_eq!(channel.partitions.len(), 256);
    }

    // 2. `andyl/main` MUST ALWAYS fail closed on direct `production/edge` commit.
    let main = db.registry_by_slug("andyl/main").await.unwrap().unwrap();
    ready_publication(&db, main.id, "rpc-main-base", '5').await;
    ready_publication(&db, main.id, "rpc-main-pub", '6').await;
    let main_bundle = Sha256Digest::of_bytes(b"rpc-main-bundle").to_string();
    service
        .begin_release_publication(
            Some(&auth),
            pb::BeginReleasePublicationRequest {
                registry: "andyl/main".into(),
                bundle_digest: main_bundle.clone(),
                release_id: "release-2026.9.0-dev.20260929.9".into(),
                manifest_digest: Sha256Digest::of_bytes(b"rpc-main-manifest").to_string(),
                registry_base_commit: BASE_COMMIT.into(),
                staging_deployment_id: PRODUCTION.into(),
                production_deployment_id: PRODUCTION.into(),
                backing_publication_id: "rpc-main-base".into(),
            },
        )
        .await
        .unwrap();
    let main_denied = service
        .commit_release_publication(
            Some(&auth),
            pb::CommitReleasePublicationRequest {
                registry: "andyl/main".into(),
                bundle_digest: main_bundle,
                environment: "production".into(),
                publication_id: "rpc-main-pub".into(),
                expected_deployment_id: PRODUCTION.into(),
                staging_receipt_digest: String::new(),
                destination: "production/edge".into(),
            },
        )
        .await;
    assert!(
        matches!(main_denied, Err(RpcError::FailedPrecondition(_))),
        "andyl/main direct production commit must fail closed: {main_denied:?}"
    );

    // 3. Two-surface bundle (`STAGING != PRODUCTION`) MUST fail closed on direct production commit.
    let exp = db
        .registry_by_slug("andyl/experimental")
        .await
        .unwrap()
        .unwrap();
    ready_publication(&db, exp.id, "rpc-two-base", '7').await;
    ready_publication(&db, exp.id, "rpc-two-pub", '8').await;
    let two_bundle = Sha256Digest::of_bytes(b"rpc-two-bundle").to_string();
    service
        .begin_release_publication(
            Some(&auth),
            pb::BeginReleasePublicationRequest {
                registry: "andyl/experimental".into(),
                bundle_digest: two_bundle.clone(),
                release_id: "release-2026.9.0-dev.20260929.8".into(),
                manifest_digest: Sha256Digest::of_bytes(b"rpc-two-manifest").to_string(),
                registry_base_commit: BASE_COMMIT.into(),
                staging_deployment_id: STAGING.into(),
                production_deployment_id: PRODUCTION.into(),
                backing_publication_id: "rpc-two-base".into(),
            },
        )
        .await
        .unwrap();
    let two_denied = service
        .commit_release_publication(
            Some(&auth),
            pb::CommitReleasePublicationRequest {
                registry: "andyl/experimental".into(),
                bundle_digest: two_bundle,
                environment: "production".into(),
                publication_id: "rpc-two-pub".into(),
                expected_deployment_id: PRODUCTION.into(),
                staging_receipt_digest: String::new(),
                destination: "production/edge".into(),
            },
        )
        .await;
    assert!(
        matches!(two_denied, Err(RpcError::FailedPrecondition(_))),
        "two-surface direct production commit must fail closed: {two_denied:?}"
    );
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn connect_http_direct_production_edge_commit_and_channel_advance_e2e() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    async fn connect_post(
        addr: std::net::SocketAddr,
        path: &str,
        auth: Option<&str>,
        body: &serde_json::Value,
    ) -> (u16, serde_json::Value) {
        let payload = serde_json::to_vec(body).unwrap();
        let auth_header = auth
            .map(|value| format!("Authorization: {value}\r\n"))
            .unwrap_or_default();
        let raw = format!(
            "POST {path} HTTP/1.1\r\n\
             Host: {addr}\r\n\
             Content-Type: application/json\r\n\
             Connect-Protocol-Version: 1\r\n\
             {auth_header}\
             Content-Length: {}\r\n\
             Connection: close\r\n\r\n",
            payload.len()
        );
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        stream.write_all(raw.as_bytes()).await.unwrap();
        stream.write_all(&payload).await.unwrap();
        stream.flush().await.unwrap();
        let mut response = Vec::new();
        stream.read_to_end(&mut response).await.unwrap();
        let text = String::from_utf8(response).unwrap();
        let (head, body) = text.split_once("\r\n\r\n").unwrap();
        let status: u16 = head
            .lines()
            .next()
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        let json = serde_json::from_str(body).unwrap_or_else(|err| {
            panic!("invalid JSON for {path} (status {status}): {err}; head={head}; body={body:?}")
        });
        (status, json)
    }

    let (service, db, auth) = super::cache_upload_tests::release_test_service().await;
    let service = Arc::new(service.with_release_evidence(authority(PRODUCTION)));

    let acme_org = db.create_org("acme", "Acme").await.unwrap();
    db.create_managed_registry(acme_org, "", "dev", "public", &[], true)
        .await
        .unwrap();
    let acme = db.registry_by_slug("acme/dev").await.unwrap().unwrap();
    ready_publication(&db, acme.id, "http-direct-base", '9').await;
    ready_publication(&db, acme.id, "http-direct-pub", 'a').await;

    let andyl_org = db.create_org("andyl", "Andyl").await.unwrap();
    db.create_managed_registry(andyl_org, "", "main", "public", &[], true)
        .await
        .unwrap();
    let main = db.registry_by_slug("andyl/main").await.unwrap().unwrap();
    ready_publication(&db, main.id, "http-main-base", 'b').await;
    ready_publication(&db, main.id, "http-main-pub", 'c').await;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = crate::connect::rpc_router(Arc::clone(&service));
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let bundle_digest = Sha256Digest::of_bytes(b"http-direct-bundle").to_string();
    let manifest_digest = Sha256Digest::of_bytes(b"http-direct-manifest").to_string();
    let release_id = "release-2026.9.0-dev.20260929.7";

    let (status, _) = connect_post(
        addr,
        "/aos.hub.v1.PublishService/BeginReleasePublication",
        Some(&auth),
        &serde_json::json!({
            "registry": "acme/dev",
            "bundleDigest": bundle_digest,
            "releaseId": release_id,
            "manifestDigest": manifest_digest,
            "registryBaseCommit": BASE_COMMIT,
            "stagingDeploymentId": PRODUCTION,
            "productionDeploymentId": PRODUCTION,
            "backingPublicationId": "http-direct-base",
        }),
    )
    .await;
    assert_eq!(status, 200);

    let (status, commit_resp) = connect_post(
        addr,
        "/aos.hub.v1.PublishService/CommitReleasePublication",
        Some(&auth),
        &serde_json::json!({
            "registry": "acme/dev",
            "bundleDigest": bundle_digest,
            "environment": "production",
            "publicationId": "http-direct-pub",
            "expectedDeploymentId": PRODUCTION,
            "stagingReceiptDigest": "",
            "destination": "production/edge",
        }),
    )
    .await;
    assert_eq!(status, 200, "{commit_resp}");
    let receipt_digest = commit_resp["receiptDigest"].as_str().unwrap().to_owned();

    let (status, read_resp) = connect_post(
        addr,
        "/aos.hub.v1.PublishService/GetReleaseReceipt",
        None,
        &serde_json::json!({
            "bundleDigest": bundle_digest,
            "environment": "production",
        }),
    )
    .await;
    assert_eq!(status, 200, "{read_resp}");
    assert_eq!(read_resp["receiptDigest"], receipt_digest);

    let (status, adv_resp) = connect_post(
        addr,
        "/aos.hub.v1.PublishService/AdvanceReleaseChannel",
        Some(&auth),
        &serde_json::json!({
            "registry": "acme/dev",
            "channel": "edge",
            "priorGeneration": 0,
            "firstPartition": 0,
            "lastPartition": 255,
            "manifestDigest": manifest_digest,
            "publicationReceiptDigest": receipt_digest,
            "destination": "production/edge",
            "ring": 1,
        }),
    )
    .await;
    assert_eq!(status, 200, "{adv_resp}");

    let (status, chan_resp) = connect_post(
        addr,
        "/aos.hub.v1.ChannelService/GetChannel",
        None,
        &serde_json::json!({
            "slug": "acme/dev",
            "name": "edge",
        }),
    )
    .await;
    assert_eq!(status, 200, "{chan_resp}");
    assert_eq!(chan_resp["channel"]["frontier"], release_id);

    // Over live Connect HTTP, `andyl/main` direct production commit MUST fail closed.
    let main_bundle = Sha256Digest::of_bytes(b"http-main-bundle").to_string();
    let (status, _) = connect_post(
        addr,
        "/aos.hub.v1.PublishService/BeginReleasePublication",
        Some(&auth),
        &serde_json::json!({
            "registry": "andyl/main",
            "bundleDigest": main_bundle,
            "releaseId": "release-2026.9.0-dev.20260929.9",
            "manifestDigest": Sha256Digest::of_bytes(b"http-main-manifest").to_string(),
            "registryBaseCommit": BASE_COMMIT,
            "stagingDeploymentId": PRODUCTION,
            "productionDeploymentId": PRODUCTION,
            "backingPublicationId": "http-main-base",
        }),
    )
    .await;
    assert_eq!(status, 200);

    let (status, denied) = connect_post(
        addr,
        "/aos.hub.v1.PublishService/CommitReleasePublication",
        Some(&auth),
        &serde_json::json!({
            "registry": "andyl/main",
            "bundleDigest": main_bundle,
            "environment": "production",
            "publicationId": "http-main-pub",
            "expectedDeploymentId": PRODUCTION,
            "stagingReceiptDigest": "",
            "destination": "production/edge",
        }),
    )
    .await;
    assert_eq!(
        status, 400,
        "andyl/main must fail closed over HTTP: {denied}"
    );
    assert_eq!(denied["code"], "failed_precondition");

    server.abort();
}

#[tokio::test]
async fn commit_and_promote_release_publication_replay_identity_checks() {
    use aos_release_format::canonical;
    use aos_release_format::evidence::Outcome;
    use aos_release_format::receipt::{
        QUALIFICATION_RECEIPT, RECEIPT_SIGNATURE_DOMAIN, SIGNED_RECEIPT, SignedEnvelope,
        StagingTestApproval,
    };
    use ed25519_dalek::Signer as _;

    let encode = |bytes: &[u8]| base64::engine::general_purpose::STANDARD.encode(bytes);
    let publication_seed = [7_u8; 32];
    let publication_public = ed25519_dalek::SigningKey::from_bytes(&publication_seed)
        .verifying_key()
        .to_bytes();
    let qualification_seed = [9_u8; 32];
    let qualification_key = ed25519_dalek::SigningKey::from_bytes(&qualification_seed);
    let qualification_public = qualification_key.verifying_key().to_bytes();

    let staging_authority = Arc::new(
        Ed25519ReleaseEvidenceAuthority::from_base64(
            STAGING,
            "publication-key",
            &encode(&publication_seed),
            "channel-key",
            &encode(&[8_u8; 32]),
            BTreeMap::from([("publication-key".into(), encode(&publication_public))]),
            BTreeMap::from([("qualification-key".into(), encode(&qualification_public))]),
        )
        .unwrap(),
    );
    let production_authority = Arc::new(
        Ed25519ReleaseEvidenceAuthority::from_base64(
            PRODUCTION,
            "publication-key",
            &encode(&publication_seed),
            "channel-key",
            &encode(&[8_u8; 32]),
            BTreeMap::from([("publication-key".into(), encode(&publication_public))]),
            BTreeMap::from([("qualification-key".into(), encode(&qualification_public))]),
        )
        .unwrap(),
    );

    let (base_service, db, auth) = super::cache_upload_tests::release_test_service().await;
    let org_id = db.create_org("andyl", "Andyl").await.unwrap();
    db.create_managed_registry(org_id, "", "experimental", "public", &[], true)
        .await
        .unwrap();
    let registry = db.registry_by_slug(REGISTRY).await.unwrap().unwrap();
    ready_publication(&db, registry.id, "replay-base", '1').await;
    ready_publication(&db, registry.id, "replay-staging-1", '2').await;
    ready_publication(&db, registry.id, "replay-staging-2", '3').await;
    ready_publication(&db, registry.id, "replay-prod-1", '4').await;
    ready_publication(&db, registry.id, "replay-prod-2", '5').await;

    let staging_service = base_service.with_release_evidence(staging_authority.clone());

    let bundle_digest = Sha256Digest::of_bytes(b"replay-bundle").to_string();
    let manifest_digest = Sha256Digest::of_bytes(b"replay-manifest").to_string();
    staging_service
        .begin_release_publication(
            Some(&auth),
            pb::BeginReleasePublicationRequest {
                registry: REGISTRY.into(),
                bundle_digest: bundle_digest.clone(),
                release_id: "2026.04.0".into(),
                manifest_digest: manifest_digest.clone(),
                registry_base_commit: BASE_COMMIT.into(),
                staging_deployment_id: STAGING.into(),
                production_deployment_id: PRODUCTION.into(),
                backing_publication_id: "replay-base".into(),
            },
        )
        .await
        .unwrap();

    // 1. Initial staging commit and idempotent staging replay on matching deployment.
    let staging_receipt = staging_service
        .commit_release_publication(
            Some(&auth),
            pb::CommitReleasePublicationRequest {
                registry: REGISTRY.into(),
                bundle_digest: bundle_digest.clone(),
                environment: "staging".into(),
                publication_id: "replay-staging-1".into(),
                expected_deployment_id: STAGING.into(),
                staging_receipt_digest: String::new(),
                destination: "staging/edge".into(),
            },
        )
        .await
        .unwrap();
    let staging_replay = staging_service
        .commit_release_publication(
            Some(&auth),
            pb::CommitReleasePublicationRequest {
                registry: REGISTRY.into(),
                bundle_digest: bundle_digest.clone(),
                environment: "staging".into(),
                publication_id: "replay-staging-2".into(),
                expected_deployment_id: STAGING.into(),
                staging_receipt_digest: String::new(),
                destination: "staging/edge".into(),
            },
        )
        .await
        .unwrap();
    assert_eq!(staging_replay, staging_receipt);

    // Switch the service to the production deployment authority sharing the same DB.
    let production_service = staging_service.with_release_evidence(production_authority);

    // Staging replay from a different deployment MUST fail closed.
    let wrong_deployment = production_service
        .commit_release_publication(
            Some(&auth),
            pb::CommitReleasePublicationRequest {
                registry: REGISTRY.into(),
                bundle_digest: bundle_digest.clone(),
                environment: "staging".into(),
                publication_id: "replay-staging-1".into(),
                expected_deployment_id: PRODUCTION.into(),
                staging_receipt_digest: String::new(),
                destination: "staging/edge".into(),
            },
        )
        .await;
    assert!(
        matches!(wrong_deployment, Err(RpcError::FailedPrecondition(_))),
        "CommitReleasePublication replay must reject mismatched deployment_id: {wrong_deployment:?}"
    );

    // 2. Build signed qualification evidence for staging_receipt.
    let approval = StagingTestApproval {
        schema_version: QUALIFICATION_RECEIPT.into(),
        staging_receipt_digest: Sha256Digest::parse(&staging_receipt.receipt_digest).unwrap(),
        manifest_digest: Sha256Digest::parse(&manifest_digest).unwrap(),
        policy_id: "staging-smoke-v1".into(),
        policy_digest: Sha256Digest::of_bytes(b"smoke-policy"),
        result: Outcome::Passed,
        report_digest: Sha256Digest::of_bytes(b"smoke-passed"),
        authority_id: "qualification-key".into(),
        nonce: "0123456789abcdef".repeat(4),
        qualified_at: "2026-04-01T00:00:00Z".into(),
    };
    let approval_bytes = canonical::to_vec(&approval).unwrap();
    let approval_json = String::from_utf8(approval_bytes.clone()).unwrap();
    let sig_digest = Sha256Digest::separated(RECEIPT_SIGNATURE_DOMAIN, &approval_bytes);
    let signature = qualification_key.sign(sig_digest.as_bytes());
    let signed_approval = SignedEnvelope {
        schema_version: SIGNED_RECEIPT.into(),
        key_id: "qualification-key".into(),
        payload: serde_json::from_slice(&approval_bytes).unwrap(),
        signature_base64: encode(&signature.to_bytes()),
    };
    let signed_approval_bytes = canonical::to_vec(&signed_approval).unwrap();
    let qualification_digest = Sha256Digest::of_bytes(&signed_approval_bytes).to_string();
    let signed_approval_json = String::from_utf8(signed_approval_bytes).unwrap();

    // 3. Initial PromoteReleasePublication succeeds with publication_id = "replay-prod-1".
    let promoted = production_service
        .promote_release_publication(
            Some(&auth),
            pb::PromoteReleasePublicationRequest {
                registry: REGISTRY.into(),
                bundle_digest: bundle_digest.clone(),
                publication_id: "replay-prod-1".into(),
                expected_deployment_id: PRODUCTION.into(),
                staging_receipt_digest: staging_receipt.receipt_digest.clone(),
                signed_staging_receipt_json: staging_receipt.signed_receipt_json.clone(),
                qualification_digest: qualification_digest.clone(),
                qualification_receipt_json: approval_json.clone(),
                signed_qualification_json: signed_approval_json.clone(),
                destination: "production/edge".into(),
            },
        )
        .await
        .unwrap();

    // 4. Retrying PromoteReleasePublication after a duplicate surface upload
    //    (new publication_id = "replay-prod-2") MUST return the committed
    //    receipt instead of wedging with FailedPrecondition.
    let replayed_promotion = production_service
        .promote_release_publication(
            Some(&auth),
            pb::PromoteReleasePublicationRequest {
                registry: REGISTRY.into(),
                bundle_digest: bundle_digest.clone(),
                publication_id: "replay-prod-2".into(),
                expected_deployment_id: PRODUCTION.into(),
                staging_receipt_digest: staging_receipt.receipt_digest.clone(),
                signed_staging_receipt_json: staging_receipt.signed_receipt_json.clone(),
                qualification_digest: qualification_digest.clone(),
                qualification_receipt_json: approval_json.clone(),
                signed_qualification_json: signed_approval_json.clone(),
                destination: "production/edge".into(),
            },
        )
        .await
        .unwrap();
    assert_eq!(replayed_promotion, promoted);

    // 5. Promotion replay from a different deployment MUST fail closed.
    let staging_service = production_service.with_release_evidence(staging_authority);
    let wrong_promo_deployment = staging_service
        .promote_release_publication(
            Some(&auth),
            pb::PromoteReleasePublicationRequest {
                registry: REGISTRY.into(),
                bundle_digest,
                publication_id: "replay-prod-2".into(),
                expected_deployment_id: STAGING.into(),
                staging_receipt_digest: staging_receipt.receipt_digest,
                signed_staging_receipt_json: staging_receipt.signed_receipt_json,
                qualification_digest,
                qualification_receipt_json: approval_json,
                signed_qualification_json: signed_approval_json,
                destination: "production/edge".into(),
            },
        )
        .await;
    assert!(
        matches!(wrong_promo_deployment, Err(RpcError::FailedPrecondition(_))),
        "PromoteReleasePublication replay must reject mismatched deployment_id: {wrong_promo_deployment:?}"
    );
}
