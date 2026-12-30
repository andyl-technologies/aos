//! Integration tests for single-surface direct `testing`-tier publication,
//! self-hosted `<org>/<registry>` releases, and fail-closed `--hub` and
//! `production`-tier staging continuity checks.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, ensure};
use aos_cli_ui::output::Printer;
use aos_http::test_server::{TestHttpServer, TestResponse};
use aos_hub_client::DirectUploadOptions;
use aos_release_format::RELEASE_MANIFEST_V2;
use aos_release_format::artifact::{
    ArtifactKind, ArtifactRecord, ArtifactRelation, ArtifactRelationship, BundlePath, Compression,
    ImageArtifactIdentity,
};
use aos_release_format::canonical;
use aos_release_format::digest::Sha256Digest;
use aos_release_format::manifest::{
    FinalArtifactSet, ImageResult, MANIFEST_DOMAIN, MANIFEST_ENVELOPE_V1, ManifestEnvelopeV1,
    ManifestSignature, PackageResult, ReleaseManifestV1,
};
use aos_release_format::plan::{
    PlannedSurface, PlatformCell, ReleasePlan, RequestedDestination, SurfaceKind, SurfaceRole,
    planned_destinations_for_tier,
};
use aos_release_format::platform::MatrixCell;
use aos_release_format::receipt::{
    CHANNEL_RECEIPT, ChannelReceipt, PUBLICATION_RECEIPT, PublicationReceipt,
    RECEIPT_SIGNATURE_DOMAIN, SIGNED_RECEIPT, SignedEnvelope,
};
use aos_release_format::registry::{EXPERIMENTAL_REGISTRY, MAIN_REGISTRY, RegistryTier};
use aos_release_format::signing::{
    SignatureAlgorithm, SignatureResponse, SignerRole, SigningContext, SigningOperation,
    SigningRequest,
};
use aos_release_format::state::{JournalEntry, ReleaseState};
use base64::Engine as _;
use ed25519_dalek::{Signer as _, SigningKey};

use crate::access::{self, SignerNeed};
use crate::journal::Journal;
use crate::options::{ReleaseDirectUploadArgs, ReleaseFitnessInputArgs, ReleasePublishArgs};
use crate::surface::{
    ChannelAdvance, ChannelExpectation, HubSurface, Promotion, PublicationRequest,
    PublishedSurface, SignedReceipt, SurfaceClient as _, verify_channel_receipt,
    verify_publication_receipt,
};
use crate::{publish, workflow};

/// Signs a canonical receipt payload with an Ed25519 key into a `SignedEnvelope` JSON string.
fn sign_receipt<T: serde::Serialize>(
    payload: &T,
    key_id: &str,
    signing_key: &SigningKey,
) -> Result<(String, Sha256Digest)> {
    let payload_bytes = canonical::to_vec(payload)?;
    let digest = Sha256Digest::separated(RECEIPT_SIGNATURE_DOMAIN, &payload_bytes);
    let signature = signing_key.sign(digest.as_bytes());
    let envelope = SignedEnvelope {
        schema_version: SIGNED_RECEIPT.to_owned(),
        key_id: key_id.to_owned(),
        payload: serde_json::from_slice(&payload_bytes)?,
        signature_base64: base64::engine::general_purpose::STANDARD.encode(signature.to_bytes()),
    };
    let bytes = canonical::to_vec(&envelope)?;
    let envelope_digest = Sha256Digest::of_bytes(&bytes);
    let json = String::from_utf8(bytes)?;
    Ok((json, envelope_digest))
}

/// Builds a single-surface Hub `testing`-tier plan with no `[surfaces.staging]`.
fn single_surface_testing_plan(
    registry: &str,
    registry_tier: Option<RegistryTier>,
    hub_origin: &str,
) -> Result<ReleasePlan> {
    let mut plan = workflow::testing::sample_plan("release-2026.9.0-dev.20260929.1")?;
    plan.registry = registry.to_owned();
    plan.registry_tier = registry_tier;
    if let Some(predecessor) = &mut plan.qualification_predecessor {
        predecessor.registry = registry.to_owned();
    }
    plan.surfaces = vec![PlannedSurface {
        role: SurfaceRole::Production,
        kind: SurfaceKind::Hub,
        origin: hub_origin.to_owned(),
        readback_origin: None,
        identity: "hub-prod-direct-v1".to_owned(),
    }];
    let requested = [RequestedDestination {
        surface: SurfaceRole::Production,
        channel: "edge".to_owned(),
        effective: None,
    }];
    plan.destinations = planned_destinations_for_tier(
        &plan.qualification,
        plan.registry_tier()?,
        &requested,
        plan.change_scope.as_ref(),
    )?;
    plan.validate()?;
    Ok(plan)
}

/// Builds a two-surface Hub `production`-tier edge plan on `andyl/main` (`after = ["staging"]`).
fn two_surface_production_edge_plan(hub_origin: &str) -> Result<ReleasePlan> {
    let mut plan = workflow::testing::sample_plan("release-2026.9.0-dev.20260929.1")?;
    plan.registry = MAIN_REGISTRY.to_owned();
    plan.registry_tier = None;
    if let Some(predecessor) = &mut plan.qualification_predecessor {
        predecessor.registry = MAIN_REGISTRY.to_owned();
    }
    plan.surfaces = vec![
        PlannedSurface {
            role: SurfaceRole::Staging,
            kind: SurfaceKind::Hub,
            origin: "https://staging.andyl.example".to_owned(),
            readback_origin: None,
            identity: "hub-staging-v1".to_owned(),
        },
        PlannedSurface {
            role: SurfaceRole::Production,
            kind: SurfaceKind::Hub,
            origin: hub_origin.to_owned(),
            readback_origin: None,
            identity: "hub-prod-v1".to_owned(),
        },
    ];
    let requested = [
        RequestedDestination {
            surface: SurfaceRole::Staging,
            channel: "edge".to_owned(),
            effective: None,
        },
        RequestedDestination {
            surface: SurfaceRole::Production,
            channel: "edge".to_owned(),
            effective: None,
        },
    ];
    plan.destinations = planned_destinations_for_tier(
        &plan.qualification,
        plan.registry_tier()?,
        &requested,
        plan.change_scope.as_ref(),
    )?;
    plan.validate()?;
    Ok(plan)
}

/// Materialized finalized release bundle and journal under a temporary root.
struct FinalizedBundleFixture {
    bundle_dir: PathBuf,
    journal_path: PathBuf,
    manifest_key_spec: String,
    receipt_key_spec: String,
}

fn write_finalized_bundle(root: &Path, plan: &ReleasePlan) -> Result<FinalizedBundleFixture> {
    let keys_dir = root.join("keys");
    let bundle_dir = root.join("bundle");
    fs::create_dir_all(&keys_dir)?;
    fs::create_dir_all(&bundle_dir)?;

    let evidence_key_id = plan
        .signers
        .iter()
        .find(|signer| signer.role == SignerRole::ReleaseEvidence)
        .and_then(|signer| signer.key_ids.first())
        .context("plan lacks ReleaseEvidence signer")?
        .clone();
    let evidence_signing_key = SigningKey::from_bytes(&[17_u8; 32]);
    let evidence_pub_path = keys_dir.join("evidence.pub");
    fs::write(
        &evidence_pub_path,
        base64::engine::general_purpose::STANDARD
            .encode(evidence_signing_key.verifying_key().to_bytes()),
    )?;

    let receipt_key_id = "hub-receipt-v1".to_owned();
    let receipt_signing_key = SigningKey::from_bytes(&[29_u8; 32]);
    let receipt_pub_path = keys_dir.join("receipt.pub");
    fs::write(
        &receipt_pub_path,
        base64::engine::general_purpose::STANDARD
            .encode(receipt_signing_key.verifying_key().to_bytes()),
    )?;

    let plan_bytes = canonical::to_vec(plan)?;
    let plan_digest = Sha256Digest::of_bytes(&plan_bytes);
    fs::write(bundle_dir.join("release-plan.json"), &plan_bytes)?;

    let mut artifacts = vec![ArtifactRecord {
        id: "control/release-plan".to_owned(),
        kind: ArtifactKind::ReleasePlan,
        platform: None,
        system_variant: None,
        image: None,
        path: BundlePath::parse("release-plan.json")?,
        sha256: plan_digest,
        size_bytes: u64::try_from(plan_bytes.len())?,
        media_type: "application/json".to_owned(),
        compression: Compression::None,
        derivation: None,
        output: None,
        store_path: None,
        nar_hash: None,
        relationships: Vec::new(),
    }];

    let mut images = Vec::new();
    for image in &plan.images {
        let mut cells = Vec::new();
        for cell in &image.platforms {
            let decision = match &cell.decision {
                MatrixCell::Artifact { artifact } => {
                    let contract_artifact = format!("provenance/image-contract/{}", cell.platform);
                    let contract_path = format!("metadata/image-contract-{}.json", cell.platform);
                    let contract_bytes = br#"{"schema":"aos.test.image-provider/v1"}"#;
                    let contract_full = bundle_dir.join(&contract_path);
                    if let Some(parent) = contract_full.parent() {
                        fs::create_dir_all(parent)?;
                    }
                    fs::write(&contract_full, contract_bytes)?;
                    artifacts.push(ArtifactRecord {
                        id: contract_artifact.clone(),
                        kind: ArtifactKind::Provenance,
                        platform: Some(cell.platform),
                        system_variant: None,
                        image: None,
                        path: BundlePath::parse(&contract_path)?,
                        sha256: Sha256Digest::of_bytes(contract_bytes),
                        size_bytes: u64::try_from(contract_bytes.len())?,
                        media_type: "application/json".to_owned(),
                        compression: Compression::None,
                        derivation: None,
                        output: None,
                        store_path: None,
                        nar_hash: None,
                        relationships: Vec::new(),
                    });

                    let mut ids = Vec::new();
                    for planned in &artifact.artifacts {
                        let rel_path = format!(
                            "artifacts/images/{}/{}/disk.raw.zst",
                            image.system_variant, cell.platform
                        );
                        let payload =
                            format!("disk-{}-{}", image.system_variant, cell.platform).into_bytes();
                        let full = bundle_dir.join(&rel_path);
                        if let Some(parent) = full.parent() {
                            fs::create_dir_all(parent)?;
                        }
                        fs::write(&full, &payload)?;
                        artifacts.push(ArtifactRecord {
                            id: planned.id.clone(),
                            kind: ArtifactKind::Image,
                            platform: Some(cell.platform),
                            system_variant: Some(image.system_variant.clone()),
                            image: Some(ImageArtifactIdentity {
                                contract_schema: "aos.test.image-provider/v1".to_owned(),
                                contract_artifact: contract_artifact.clone(),
                                role: "aos.test.image-artifact.disk/v1".to_owned(),
                            }),
                            path: BundlePath::parse(&rel_path)?,
                            sha256: Sha256Digest::of_bytes(&payload),
                            size_bytes: u64::try_from(payload.len())?,
                            media_type: "application/zstd".to_owned(),
                            compression: Compression::Zstd,
                            derivation: planned.derivation.clone(),
                            output: planned.output.clone(),
                            store_path: planned.store_path.clone(),
                            nar_hash: Some(Sha256Digest::of_bytes(&payload)),
                            relationships: vec![ArtifactRelationship {
                                relation: ArtifactRelation::Documents,
                                target: contract_artifact.clone(),
                            }],
                        });
                        ids.push(planned.id.clone());
                    }
                    MatrixCell::Artifact {
                        artifact: FinalArtifactSet { artifact_ids: ids },
                    }
                }
                MatrixCell::NotApplicable { rule, reason } => MatrixCell::NotApplicable {
                    rule: rule.clone(),
                    reason: reason.clone(),
                },
                MatrixCell::Blocked {
                    required_work,
                    failure_evidence,
                } => MatrixCell::Blocked {
                    required_work: required_work.clone(),
                    failure_evidence: *failure_evidence,
                },
            };
            cells.push(PlatformCell {
                platform: cell.platform,
                decision,
            });
        }
        images.push(ImageResult {
            system_variant: image.system_variant.clone(),
            platforms: cells,
        });
    }

    let packages = plan
        .packages
        .iter()
        .map(|package| PackageResult {
            name: package.name.clone(),
            platforms: package
                .platforms
                .iter()
                .map(|cell| PlatformCell {
                    platform: cell.platform,
                    decision: MatrixCell::NotApplicable {
                        rule: "test-fixture".to_owned(),
                        reason: "fixture".to_owned(),
                    },
                })
                .collect(),
        })
        .collect();

    // Include the required OCI index and platform manifests for released Linux platforms.
    for (id, kind, platform, rel_path, content) in [(
        "oci/index".to_owned(),
        ArtifactKind::OciIndex,
        None,
        "oci/index.json".to_owned(),
        br#"{"schemaVersion":2,"manifests":[]}"#.as_slice(),
    )]
    .into_iter()
    .chain(
        aos_release_format::platform::Platform::LINUX
            .into_iter()
            .filter(|platform| !plan.qualification.is_deferred(*platform))
            .map(|platform| {
                (
                    format!("oci/{platform}"),
                    ArtifactKind::OciManifest,
                    Some(platform),
                    format!("oci/manifest-{platform}.json"),
                    br#"{"schemaVersion":2,"layers":[]}"#.as_slice(),
                )
            }),
    ) {
        let full = bundle_dir.join(&rel_path);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&full, content)?;
        artifacts.push(ArtifactRecord {
            id,
            kind,
            platform,
            system_variant: None,
            image: None,
            path: BundlePath::parse(&rel_path)?,
            sha256: Sha256Digest::of_bytes(content),
            size_bytes: u64::try_from(content.len())?,
            media_type: "application/vnd.oci.image.manifest.v1+json".to_owned(),
            compression: Compression::None,
            derivation: None,
            output: None,
            store_path: None,
            nar_hash: None,
            relationships: Vec::new(),
        });
    }

    for (id, kind, rel_path, media_type, content) in [
        (
            "registry/catalog",
            ArtifactKind::RegistryObject,
            "registry/catalog.json",
            "application/json",
            br#"{"ok":true}"#.as_slice(),
        ),
        (
            "sbom/release",
            ArtifactKind::Sbom,
            "metadata/sbom.spdx.json",
            "application/spdx+json",
            br#"{"spdxVersion":"SPDX-2.3"}"#.as_slice(),
        ),
        (
            "provenance/release",
            ArtifactKind::Provenance,
            "metadata/provenance.json",
            "application/json",
            br#"{"authorized":true}"#.as_slice(),
        ),
        (
            "evidence/build",
            ArtifactKind::Evidence,
            "metadata/build-evidence.json",
            "application/json",
            br#"{"outcome":"pass"}"#.as_slice(),
        ),
    ] {
        let full = bundle_dir.join(rel_path);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&full, content)?;
        artifacts.push(ArtifactRecord {
            id: id.to_owned(),
            kind,
            platform: None,
            system_variant: None,
            image: None,
            path: BundlePath::parse(rel_path)?,
            sha256: Sha256Digest::of_bytes(content),
            size_bytes: u64::try_from(content.len())?,
            media_type: media_type.to_owned(),
            compression: Compression::None,
            derivation: None,
            output: None,
            store_path: None,
            nar_hash: None,
            relationships: Vec::new(),
        });
    }
    artifacts.sort_by(|left, right| left.id.cmp(&right.id));

    let manifest = ReleaseManifestV1 {
        schema_version: RELEASE_MANIFEST_V2.to_owned(),
        plan_digest,
        release_id: plan.release_id.clone(),
        version: plan.version.clone(),
        release_class: plan.release_class,
        registry: plan.registry.clone(),
        source_commit: plan.source.commit.clone(),
        packages,
        images,
        artifacts,
    };
    manifest.validate(plan)?;
    let manifest_digest = Sha256Digest::of_canonical(MANIFEST_DOMAIN, &manifest)?;

    let request = SigningRequest {
        schema_version: "aos.release.signing-request/v1".to_owned(),
        request_id: "manifest-sig-1".to_owned(),
        nonce: "11".repeat(32),
        registry: plan.registry.clone(),
        release_id: plan.release_id.clone(),
        plan_digest,
        manifest_digest: Some(manifest_digest),
        role: SignerRole::ReleaseEvidence,
        key_id: evidence_key_id.clone(),
        provider_revision: "provider-v1".to_owned(),
        algorithm: SignatureAlgorithm::Ed25519,
        operation: SigningOperation::SignPayload,
        context: SigningContext::Payload {
            artifact_kind: "release-manifest".to_owned(),
        },
        payload_digest: manifest_digest,
        approval_policy_digest: plan.restricted_operator_policy_digest,
    };
    let request_digest = request.digest()?;
    let signature = evidence_signing_key.sign(request_digest.as_bytes());
    let response = SignatureResponse {
        schema_version: "aos.release.signature-response/v1".to_owned(),
        request_digest,
        role: SignerRole::ReleaseEvidence,
        key_id: evidence_key_id.clone(),
        provider_revision: "provider-v1".to_owned(),
        algorithm: SignatureAlgorithm::Ed25519,
        provider_operation_id: "op-1".to_owned(),
        verification_identity: "slot-evidence".to_owned(),
        verification_material_digest: Sha256Digest::of_bytes(
            evidence_signing_key.verifying_key().to_bytes(),
        ),
        output_digest: None,
        signature_base64: base64::engine::general_purpose::STANDARD.encode(signature.to_bytes()),
    };
    let envelope = ManifestEnvelopeV1 {
        schema_version: MANIFEST_ENVELOPE_V1.to_owned(),
        payload: manifest,
        payload_digest: manifest_digest,
        signatures: vec![ManifestSignature { request, response }],
    };
    let envelope_bytes = canonical::to_vec(&envelope)?;
    fs::write(bundle_dir.join("release-manifest.json"), &envelope_bytes)?;

    let manifest_key_spec = format!("{evidence_key_id}={}", evidence_pub_path.display());
    let verified =
        crate::verify::verified_bundle(&bundle_dir, std::slice::from_ref(&manifest_key_spec))?;

    let planned_entry = JournalEntry {
        schema_version: aos_release_format::RELEASE_JOURNAL_ENTRY.to_owned(),
        sequence: 1,
        previous_entry_digest: None,
        plan_digest,
        manifest_digest: None,
        prior_state: None,
        new_state: ReleaseState::Planned,
        destination: None,
        operation_ids: vec!["plan-1".to_owned()],
        attachments: Vec::new(),
        recorded_at: "2026-09-29T09:00:00Z".to_owned(),
    };
    let built_entry = JournalEntry {
        schema_version: aos_release_format::RELEASE_JOURNAL_ENTRY.to_owned(),
        sequence: 2,
        previous_entry_digest: Some(planned_entry.digest()?),
        plan_digest,
        manifest_digest: None,
        prior_state: Some(ReleaseState::Planned),
        new_state: ReleaseState::Built,
        destination: None,
        operation_ids: vec!["build-1".to_owned()],
        attachments: Vec::new(),
        recorded_at: "2026-09-29T09:30:00Z".to_owned(),
    };
    let finalized_entry = JournalEntry {
        schema_version: aos_release_format::RELEASE_JOURNAL_ENTRY.to_owned(),
        sequence: 3,
        previous_entry_digest: Some(built_entry.digest()?),
        plan_digest,
        manifest_digest: Some(manifest_digest),
        prior_state: Some(ReleaseState::Built),
        new_state: ReleaseState::Finalized,
        destination: None,
        operation_ids: vec!["finalize-1".to_owned()],
        attachments: vec![verified.bundle_digest],
        recorded_at: "2026-09-29T10:00:00Z".to_owned(),
    };
    let mut journal_bytes = Vec::new();
    for entry in [&planned_entry, &built_entry, &finalized_entry] {
        journal_bytes.extend(canonical::to_vec(entry)?);
        journal_bytes.push(b'\n');
    }
    let journal_path = root.join("release-journal.jsonl");
    fs::write(&journal_path, &journal_bytes)?;

    Ok(FinalizedBundleFixture {
        bundle_dir,
        journal_path,
        manifest_key_spec,
        receipt_key_spec: format!("{receipt_key_id}={}", receipt_pub_path.display()),
    })
}

#[tokio::test]
async fn hub_surface_receipt_and_channel_advance_directly_without_staging() -> Result<()> {
    let receipt_key = SigningKey::from_bytes(&[33_u8; 32]);
    let manifest_digest = Sha256Digest::of_bytes(b"manifest");
    let bundle_digest = Sha256Digest::of_bytes(b"bundle");
    let trusted_receipt_keys = BTreeMap::from([(
        "hub-receipt-v1".to_owned(),
        receipt_key.verifying_key().to_bytes(),
    )]);

    for (registry, tier) in [
        (EXPERIMENTAL_REGISTRY, None),
        ("acme/dev", Some(RegistryTier::Testing)),
    ] {
        let plan = single_surface_testing_plan(registry, tier, "https://hub.acme.example")?;
        ensure!(
            !plan.has_surface(SurfaceRole::Staging),
            "single-surface plan must omit staging"
        );
        let destination = plan.destination("production/edge")?;
        ensure!(
            !plan.destination_requires_staging(destination)?,
            "testing-tier production/edge must not require staging"
        );

        let receipt_payload = PublicationReceipt {
            schema_version: PUBLICATION_RECEIPT.to_owned(),
            destination: "production/edge".to_owned(),
            surface_role: SurfaceRole::Production,
            surface_kind: SurfaceKind::Hub,
            surface_identity: "hub-prod-direct-v1".to_owned(),
            registry: registry.to_owned(),
            release_id: plan.release_id.clone(),
            manifest_digest,
            bundle_digest,
            operation_id: "pub-direct-1".to_owned(),
            predecessor_receipt_digest: None,
            committed_at: "2026-09-29T10:05:00Z".to_owned(),
        };
        let (signed_receipt_json, receipt_digest) =
            sign_receipt(&receipt_payload, "hub-receipt-v1", &receipt_key)?;

        let channel_payload = ChannelReceipt {
            schema_version: CHANNEL_RECEIPT.to_owned(),
            destination: "production/edge".to_owned(),
            channel: "edge".to_owned(),
            ring: 1,
            first_partition: 0,
            last_partition: 255,
            prior_generation: 0,
            new_generation: 1,
            manifest_digest,
            publication_receipt_digest: receipt_digest,
            surface_kind: SurfaceKind::Hub,
            surface_identity: "hub-prod-direct-v1".to_owned(),
            committed_at: "2026-09-29T10:06:00Z".to_owned(),
        };
        let (signed_channel_json, channel_digest) =
            sign_receipt(&channel_payload, "hub-receipt-v1", &receipt_key)?;

        let partitions: Vec<_> = (0_u32..=255)
            .map(|bucket| {
                serde_json::json!({
                    "bucket": bucket,
                    "release": plan.release_id,
                })
            })
            .collect();
        let responses = vec![
            TestResponse::json(200, &serde_json::json!({}))?,
            TestResponse::json(
                200,
                &serde_json::json!({
                    "receipt_digest": receipt_digest.to_string(),
                    "signed_receipt_json": signed_receipt_json,
                }),
            )?,
            TestResponse::json(
                200,
                &aos_hub_api::GetRegistryIndexStatusResponse {
                    registry: registry.to_owned(),
                    index_state: "fresh".into(),
                    latest_job: Some(aos_hub_api::RegistryIndexJob {
                        id: "job-direct-1".into(),
                        target_publication_id: "pub-direct-1".into(),
                        state: "succeeded".into(),
                        ..Default::default()
                    }),
                    ..Default::default()
                },
            )?,
            TestResponse::json(
                200,
                &serde_json::json!({
                    "receipt_digest": channel_digest.to_string(),
                    "signed_receipt_json": signed_channel_json,
                }),
            )?,
            TestResponse::json(
                200,
                &serde_json::json!({
                    "channel": {
                        "name": "edge",
                        "frontier": plan.release_id,
                        "partitions": partitions,
                    }
                }),
            )?,
        ];
        let (server, captured) = TestHttpServer::serve_sequence(responses).await?;

        let loopback_surface = PlannedSurface {
            role: SurfaceRole::Production,
            kind: SurfaceKind::Hub,
            origin: server.base_url(),
            readback_origin: None,
            identity: "hub-prod-direct-v1".to_owned(),
        };
        let client = HubSurface::new(
            loopback_surface,
            registry,
            Some("test-token".to_owned()),
            DirectUploadOptions::default(),
        )?;

        let publication = PublishedSurface {
            operation_id: "pub-direct-1".to_owned(),
            objects: Vec::new(),
            default_commit: plan.registry_base_commit.clone(),
            parent: None,
        };
        let signed = client
            .receipt(&PublicationRequest {
                plan: &plan,
                destination,
                manifest_digest,
                bundle_digest,
                publication: &publication,
                promotion: None,
            })
            .await?;
        ensure!(signed.digest == receipt_digest);

        let verified_pub =
            verify_publication_receipt(&plan, destination, &signed, &trusted_receipt_keys)?;
        ensure!(verified_pub.predecessor_receipt_digest.is_none());
        ensure!(verified_pub.destination == "production/edge");

        let channel_signed = client
            .advance_ring(&ChannelAdvance {
                plan: &plan,
                destination,
                ring: 1,
                prior_generation: 0,
                first_partition: 0,
                last_partition: 255,
                manifest_digest,
                publication_receipt: &signed,
                release_tag_object: None,
            })
            .await?;
        ensure!(channel_signed.digest == channel_digest);
        let verified_channel = verify_channel_receipt(
            &plan,
            destination,
            Some(1),
            &channel_signed,
            &trusted_receipt_keys,
        )?;
        ensure!(verified_channel.new_generation == 1);
        ensure!(verified_channel.last_partition == 255);

        client
            .read_back_channel(&ChannelExpectation {
                channel: "edge",
                release_id: &plan.release_id,
                release_tag_object: None,
                first_partition: 0,
                last_partition: 255,
            })
            .await?;

        let requests = captured.await?;
        ensure!(requests.len() == 5);
        ensure!(requests[0].target.ends_with("/BeginReleasePublication"));
        ensure!(requests[1].target.ends_with("/CommitReleasePublication"));
        ensure!(requests[2].target.ends_with("/GetRegistryIndexStatus"));
        ensure!(requests[3].target.ends_with("/AdvanceReleaseChannel"));
        ensure!(requests[4].target.ends_with("/GetChannel"));

        let begin_body: aos_hub_api::BeginReleasePublicationRequest =
            serde_json::from_slice(&requests[0].body)?;
        ensure!(begin_body.staging_deployment_id == "hub-prod-direct-v1");
        ensure!(begin_body.production_deployment_id == "hub-prod-direct-v1");

        let commit_body: aos_hub_api::CommitReleasePublicationRequest =
            serde_json::from_slice(&requests[1].body)?;
        ensure!(commit_body.environment == "production");
        ensure!(commit_body.staging_receipt_digest.is_empty());
        ensure!(commit_body.destination == "production/edge");
    }

    // Production-tier `andyl/main` (`production/edge`, `after = ["staging"]`) MUST fail closed
    // when no promotion continuity is provided.
    let (server, _captured) =
        TestHttpServer::serve_sequence(vec![TestResponse::json(200, &serde_json::json!({}))?])
            .await?;
    let prod_plan = two_surface_production_edge_plan("https://aos.andyl.example")?;
    let prod_destination = prod_plan.destination("production/edge")?;
    ensure!(prod_plan.destination_requires_staging(prod_destination)?);
    let prod_client = HubSurface::new(
        PlannedSurface {
            role: SurfaceRole::Production,
            kind: SurfaceKind::Hub,
            origin: server.base_url(),
            readback_origin: None,
            identity: "hub-prod-v1".to_owned(),
        },
        MAIN_REGISTRY,
        Some("test-token".to_owned()),
        DirectUploadOptions::default(),
    )?;
    let publication = PublishedSurface {
        operation_id: "pub-prod-1".to_owned(),
        objects: Vec::new(),
        default_commit: prod_plan.registry_base_commit.clone(),
        parent: None,
    };
    let err = prod_client
        .receipt(&PublicationRequest {
            plan: &prod_plan,
            destination: prod_destination,
            manifest_digest,
            bundle_digest,
            publication: &publication,
            promotion: None,
        })
        .await
        .err()
        .context("production-tier Hub receipt without staging continuity must fail closed")?;
    ensure!(
        err.to_string()
            .contains("requires staging and qualification evidence"),
        "unexpected error: {err:#}"
    );

    // Single-surface testing-tier `production/edge` rejects unexpected promotion continuity.
    let (server, _captured) =
        TestHttpServer::serve_sequence(vec![TestResponse::json(200, &serde_json::json!({}))?])
            .await?;
    let direct_plan = single_surface_testing_plan(
        "acme/dev",
        Some(RegistryTier::Testing),
        "https://hub.acme.example",
    )?;
    let direct_destination = direct_plan.destination("production/edge")?;
    let direct_client = HubSurface::new(
        PlannedSurface {
            role: SurfaceRole::Production,
            kind: SurfaceKind::Hub,
            origin: server.base_url(),
            readback_origin: None,
            identity: "hub-prod-direct-v1".to_owned(),
        },
        "acme/dev",
        Some("test-token".to_owned()),
        DirectUploadOptions::default(),
    )?;
    let dummy_receipt = SignedReceipt {
        bytes: b"{}".to_vec(),
        digest: Sha256Digest::of_bytes(b"{}"),
    };
    let err = direct_client
        .receipt(&PublicationRequest {
            plan: &direct_plan,
            destination: direct_destination,
            manifest_digest,
            bundle_digest,
            publication: &publication,
            promotion: Some(Promotion {
                staging_receipt: &dummy_receipt,
                qualification_payload: b"{}",
                signed_qualification: b"{}",
            }),
        })
        .await
        .err()
        .context("single-surface direct receipt must reject promotion continuity")?;
    ensure!(
        err.to_string()
            .contains("cannot import production continuity evidence"),
        "unexpected error: {err:#}"
    );
    Ok(())
}

#[tokio::test]
async fn connect_with_hub_enforces_frozen_plan_origin_fail_closed() -> Result<()> {
    let plan = single_surface_testing_plan(
        "acme/dev",
        Some(RegistryTier::Testing),
        "https://hub.acme.example",
    )?;

    // Exact match (and trailing slash normalization) succeeds.
    access::connect_with_direct_upload_and_hub(
        &plan,
        SurfaceRole::Production,
        Some("test-token"),
        None,
        Some("https://hub.acme.example/"),
        SignerNeed::None,
        DirectUploadOptions::default(),
    )
    .await?;

    // A self-hosted maintainer config that omits `registry_tier` in TOML still
    // loads cleanly when the frozen plan carries `plan.registry_tier`.
    let fixture = crate::workflow::testing::config_fixture()?;
    let root = fixture.directory.path();
    let mut text = fs::read_to_string(&fixture.path)?;
    text = text.replace(
        "registry = \"andyl/experimental\"",
        "registry = \"acme/dev\"",
    );
    let staging_start = text
        .find("[surfaces.staging]")
        .context("fixture lacks staging block")?;
    let signer_start = text
        .find("[signer]")
        .context("fixture lacks signer block")?;
    let production_block = format!(
        "[surfaces.production]\nkind = \"hub\"\norigin = \"https://hub.acme.example\"\n\
         identity = \"hub-prod-direct-v1\"\n\
         receipt_keys = [\"prod-receipt-v1={root}/keys/prod-receipt-v1.pub\"]\n\
         token_credential = \"{root}/keys/prod-token\"\n\n",
        root = root.display()
    );
    text.replace_range(staging_start..signer_start, &production_block);
    let config_path = root.join("self-hosted.toml");
    fs::write(&config_path, text)?;
    access::connect_with_direct_upload_and_hub(
        &plan,
        SurfaceRole::Production,
        Some("test-token"),
        Some(&config_path),
        Some("https://hub.acme.example"),
        SignerNeed::None,
        DirectUploadOptions::default(),
    )
    .await?;

    // Different Hub origin must fail closed — never silently redirect a frozen plan.
    let mismatch = access::connect_with_direct_upload_and_hub(
        &plan,
        SurfaceRole::Production,
        Some("test-token"),
        None,
        Some("https://evil.hub.example"),
        SignerNeed::None,
        DirectUploadOptions::default(),
    )
    .await
    .err()
    .context("mismatched --hub against frozen plan must fail closed")?;
    ensure!(
        mismatch
            .to_string()
            .contains("differs from the frozen plan's production Hub origin"),
        "unexpected error: {mismatch:#}"
    );

    // Passing --hub on a staging step ALSO validates against the frozen plan's
    // production Hub origin (never silently ignoring a mismatched --hub).
    let two_surface = two_surface_production_edge_plan("https://aos.andyl.example")?;
    access::connect_with_direct_upload_and_hub(
        &two_surface,
        SurfaceRole::Staging,
        Some("test-token"),
        None,
        Some("https://aos.andyl.example"),
        SignerNeed::None,
        DirectUploadOptions::default(),
    )
    .await?;
    let staging_mismatch = access::connect_with_direct_upload_and_hub(
        &two_surface,
        SurfaceRole::Staging,
        Some("test-token"),
        None,
        Some("https://evil.hub.example"),
        SignerNeed::None,
        DirectUploadOptions::default(),
    )
    .await
    .err()
    .context("mismatched --hub on staging step must fail closed")?;
    ensure!(
        staging_mismatch
            .to_string()
            .contains("differs from the frozen plan's production Hub origin"),
        "unexpected error: {staging_mismatch:#}"
    );

    // Passing --hub against a static production surface fails closed.
    let static_plan = workflow::testing::sample_plan("release-2026.9.0-dev.20260929.1")?;
    let static_err = access::connect_with_direct_upload_and_hub(
        &static_plan,
        SurfaceRole::Production,
        None,
        None,
        Some("https://hub.acme.example"),
        SignerNeed::None,
        DirectUploadOptions::default(),
    )
    .await
    .err()
    .context("--hub on static production surface must fail closed")?;
    ensure!(
        static_err
            .to_string()
            .contains("--hub applies only to a Hub production surface"),
        "unexpected error: {static_err:#}"
    );
    Ok(())
}

#[tokio::test]
async fn publish_run_enforces_direct_testing_and_production_staging_gates() -> Result<()> {
    let printer = Printer::new(0, true, false);
    let workspace = tempfile::tempdir()?;

    // 1. Production-tier `andyl/main` (`production/edge`, `after = ["staging"]`) MUST fail closed
    //    in `publish::run` when `--predecessor-receipt` is omitted.
    let prod_root = workspace.path().join("prod-tier");
    let prod_plan = two_surface_production_edge_plan("https://aos.andyl.example")?;
    let prod_fixture = write_finalized_bundle(&prod_root, &prod_plan)?;
    let prod_err = publish::run(
        &ReleasePublishArgs {
            stage_revision: None,
            stage_only: false,
            staged_upload: None,
            to: "production/edge".to_owned(),
            bundle: prod_fixture.bundle_dir,
            journal: prod_fixture.journal_path,
            surface: None,
            trusted_root_keys: Vec::new(),
            trusted_root_threshold: 2,
            trusted_keys: vec![prod_fixture.manifest_key_spec],
            receipt_keys: vec![prod_fixture.receipt_key_spec],
            predecessor_receipt: None,
            predecessor_receipt_keys: Vec::new(),
            evidence: Vec::new(),
            qualification_keys: Vec::new(),
            fitness: ReleaseFitnessInputArgs::default(),
            hub: Some("https://aos.andyl.example".to_owned()),
            token: Some("test-token".to_owned()),
            config: None,
            output: prod_root.join("published"),
            verify_all_objects: false,
            direct_upload: ReleaseDirectUploadArgs::default(),
        },
        &printer,
    )
    .await
    .err()
    .context("production-tier publish without staging must fail closed")?;
    ensure!(
        prod_err.to_string().contains("requires staging")
            || prod_err.to_string().contains("predecessor")
            || prod_err.to_string().contains("staging"),
        "unexpected production-tier failure: {prod_err:#}"
    );

    // 2. Single-surface self-hosted `acme/dev` (`testing` tier, no `[surfaces.staging]`):
    //    - journal allows publishing `production/edge` directly with no staging entries
    //    - rejects unexpected `--predecessor-receipt` fail-closed
    //    - rejects mismatched `--hub` against frozen plan fail-closed.
    let direct_root = workspace.path().join("direct-tier");
    let direct_plan = single_surface_testing_plan(
        "acme/dev",
        Some(RegistryTier::Testing),
        "https://hub.acme.example",
    )?;
    let check_fixture = write_finalized_bundle(&direct_root, &direct_plan)?;

    let journal = Journal::read(&check_fixture.journal_path, "finalized journal")?;
    journal
        .summary
        .can_publish(&direct_plan, "production/edge")?;

    let extra_receipt = direct_root.join("unexpected-predecessor.json");
    fs::write(&extra_receipt, b"{}")?;
    let unexpected_err = publish::run(
        &ReleasePublishArgs {
            stage_revision: None,
            stage_only: false,
            staged_upload: None,
            to: "production/edge".to_owned(),
            bundle: check_fixture.bundle_dir.clone(),
            journal: check_fixture.journal_path.clone(),
            surface: None,
            trusted_root_keys: Vec::new(),
            trusted_root_threshold: 2,
            trusted_keys: vec![check_fixture.manifest_key_spec.clone()],
            receipt_keys: vec![check_fixture.receipt_key_spec.clone()],
            predecessor_receipt: Some(extra_receipt),
            predecessor_receipt_keys: Vec::new(),
            evidence: Vec::new(),
            qualification_keys: Vec::new(),
            fitness: ReleaseFitnessInputArgs::default(),
            hub: Some("https://hub.acme.example".to_owned()),
            token: Some("test-token".to_owned()),
            config: None,
            output: direct_root.join("published-unexpected"),
            verify_all_objects: false,
            direct_upload: ReleaseDirectUploadArgs::default(),
        },
        &printer,
    )
    .await
    .err()
    .context("direct testing-tier publish with unexpected predecessor must fail closed")?;
    ensure!(
        unexpected_err
            .to_string()
            .contains("takes no predecessor receipt"),
        "unexpected error: {unexpected_err:#}"
    );

    let hub_mismatch_err = publish::run(
        &ReleasePublishArgs {
            stage_revision: None,
            stage_only: false,
            staged_upload: None,
            to: "production/edge".to_owned(),
            bundle: check_fixture.bundle_dir,
            journal: check_fixture.journal_path,
            surface: None,
            trusted_root_keys: Vec::new(),
            trusted_root_threshold: 2,
            trusted_keys: vec![check_fixture.manifest_key_spec],
            receipt_keys: vec![check_fixture.receipt_key_spec],
            predecessor_receipt: None,
            predecessor_receipt_keys: Vec::new(),
            evidence: Vec::new(),
            qualification_keys: Vec::new(),
            fitness: ReleaseFitnessInputArgs::default(),
            hub: Some("https://other-hub.acme.example".to_owned()),
            token: Some("test-token".to_owned()),
            config: None,
            output: direct_root.join("published-mismatch"),
            verify_all_objects: false,
            direct_upload: ReleaseDirectUploadArgs::default(),
        },
        &printer,
    )
    .await
    .err()
    .context("mismatched --hub in publish::run must fail closed")?;
    ensure!(
        hub_mismatch_err
            .to_string()
            .contains("differs from the frozen plan's production Hub origin"),
        "unexpected error: {hub_mismatch_err:#}"
    );
    Ok(())
}
