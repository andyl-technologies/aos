//! End-to-end unit tests for asynchronous multi-party threshold signing.
//!
//! Exercises 2-of-3 manifest finalization (`step finalize`), 2-of-3 TUF
//! metadata construction (`step tuf` across round 1 targets/delegated and
//! round 2 snapshot), 2-of-3 timestamp refresh (`step timestamp refresh`),
//! porcelain `sign collect` / `sign status`, and fail-closed rejection of
//! below-threshold, duplicate, tampered, foreign, and unauthorized shares.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use anyhow::Result;
use aos_cli_ui::output::Printer;
use aos_release_format::artifact::{
    ArtifactKind, ArtifactRecord, ArtifactRelation, ArtifactRelationship, BundlePath, Compression,
    ImageArtifactIdentity,
};
use aos_release_format::canonical;
use aos_release_format::digest::Sha256Digest;
use aos_release_format::manifest::{
    FinalArtifactSet, ImageResult, PackageResult, ReleaseManifestV1,
};
use aos_release_format::multiparty::{
    SIGNATURE_SHARE_V1, SignatureShareV1, SigningRequestV1, ThresholdArtifactKind,
};
use aos_release_format::plan::{PlatformCell, ReleasePlan};
use aos_release_format::platform::MatrixCell;
use aos_release_format::signing::{
    SIGNING_REQUEST_DOMAIN, SignatureAlgorithm, SignatureResponse, SignerRole, SigningContext,
    SigningOperation, SigningRequest, TrustedEd25519Key,
};
use aos_release_format::state::{JournalEntry, ReleaseState};
use aos_release_format::tuf::{
    DelegatedTargetsMetadataV1, ImmutableTufSetV1, RootMetadataV1, SnapshotMetadataV1, TUF_ROOT_V1,
    TUF_SPEC_VERSION, TargetsMetadataV1, TimestampMetadataV1, TufEnvelopeV1, TufKeyV1,
    TufReleaseExpectation, TufRole, TufRolePolicyV1, TufRootTrust, TufSignatureV1,
    metadata_signing_digest, verify_immutable_set, verify_timestamp,
};
use base64::Engine as _;
use ed25519_dalek::{Signer as _, SigningKey};

use super::super::super::{finalize, sign_share, timestamp, tuf, verify};
use super::super::testing;
use super::super::workdir::{ReleaseIndex, WORK_INDEX, WorkDir, digest_string};
use crate::options::{
    ReleaseFinalizeArgs, ReleaseSignCollectArgs, ReleaseTimestampCommand,
    ReleaseTimestampRefreshArgs, ReleaseTufArgs, ReleaseVerifyArgs, ReleaseWorkArgs,
};

struct TestKey {
    key_id: String,
    signing: SigningKey,
    public_path: PathBuf,
    verification_identity: String,
}

impl TestKey {
    fn create(dir: &Path, key_id: &str, seed: u8) -> Result<Self> {
        let signing = SigningKey::from_bytes(&[seed; 32]);
        let public_path = dir.join(format!("{key_id}.pub"));
        let b64 =
            base64::engine::general_purpose::STANDARD.encode(signing.verifying_key().to_bytes());
        fs::write(&public_path, b64)?;
        Ok(Self {
            key_id: key_id.to_owned(),
            signing,
            public_path,
            verification_identity: format!("slot-{key_id}"),
        })
    }

    fn spec(&self) -> String {
        format!("{}={}", self.key_id, self.public_path.display())
    }

    fn identity_spec(&self) -> String {
        format!("{}={}", self.key_id, self.verification_identity)
    }

    fn trusted(&self) -> TrustedEd25519Key {
        TrustedEd25519Key {
            key_id: self.key_id.clone(),
            public_key: self.signing.verifying_key().to_bytes(),
        }
    }

    fn tuf_key(&self) -> TufKeyV1 {
        TufKeyV1 {
            key_id: self.key_id.clone(),
            public_key_base64: base64::engine::general_purpose::STANDARD
                .encode(self.signing.verifying_key().to_bytes()),
            verification_identity: self.verification_identity.clone(),
        }
    }

    fn sign_threshold_request(
        &self,
        request: &SigningRequestV1,
        nonce_byte: u8,
    ) -> Result<SignatureShareV1> {
        let nonce = format!("{nonce_byte:02x}").repeat(32);
        let signer_request = request.build_signer_request(
            &self.key_id,
            format!("test-{}-{nonce_byte}", self.key_id),
            nonce,
        )?;
        let digest = signer_request.digest()?;
        let sig_b64 = base64::engine::general_purpose::STANDARD
            .encode(self.signing.sign(digest.as_bytes()).to_bytes());
        let signer_response = SignatureResponse {
            schema_version: "aos.release.signature-response/v1".to_owned(),
            request_digest: digest,
            role: signer_request.role,
            key_id: self.key_id.clone(),
            provider_revision: signer_request.provider_revision.clone(),
            algorithm: SignatureAlgorithm::Ed25519,
            provider_operation_id: format!("op-{}-{nonce_byte}", self.key_id),
            verification_identity: self.verification_identity.clone(),
            verification_material_digest: Sha256Digest::of_bytes(
                self.signing.verifying_key().to_bytes(),
            ),
            output_digest: None,
            signature_base64: sig_b64.clone(),
        };
        Ok(SignatureShareV1 {
            schema_version: SIGNATURE_SHARE_V1.to_owned(),
            request_digest: request.digest()?,
            artifact_kind: request.artifact_kind,
            role: request.role,
            key_id: self.key_id.clone(),
            verification_identity: self.verification_identity.clone(),
            provider_revision: request.provider_revision.clone(),
            signature_base64: sig_b64,
            signer_request,
            signer_response,
            signed_at: "2026-09-29T12:00:00Z".to_owned(),
        })
    }
}

fn sign_root_envelope(
    root: RootMetadataV1,
    plan_digest: Sha256Digest,
    approval_policy_digest: Sha256Digest,
    keys: &[&TestKey],
) -> Result<TufEnvelopeV1<RootMetadataV1>> {
    let payload_digest = metadata_signing_digest(TufRole::Root, &root)?;
    let mut signatures = Vec::with_capacity(keys.len());
    for (idx, key) in keys.iter().enumerate() {
        let nonce = format!("{:02x}", idx + 0xa1).repeat(32);
        let request = SigningRequest {
            schema_version: SIGNING_REQUEST_DOMAIN.to_owned(),
            request_id: format!("root-sign-{idx}"),
            nonce,
            registry: root.registry.clone(),
            release_id: "root-ceremony-1".to_owned(),
            plan_digest,
            manifest_digest: None,
            role: SignerRole::TufRoot,
            key_id: key.key_id.clone(),
            provider_revision: "provider-v1".to_owned(),
            algorithm: SignatureAlgorithm::Ed25519,
            operation: SigningOperation::SignPayload,
            context: SigningContext::Tuf {
                metadata_role: "root".to_owned(),
                metadata_version: root.version,
            },
            payload_digest,
            approval_policy_digest,
        };
        let req_digest = request.digest()?;
        let sig = base64::engine::general_purpose::STANDARD
            .encode(key.signing.sign(req_digest.as_bytes()).to_bytes());
        let response = SignatureResponse {
            schema_version: "aos.release.signature-response/v1".to_owned(),
            request_digest: req_digest,
            role: SignerRole::TufRoot,
            key_id: key.key_id.clone(),
            provider_revision: "provider-v1".to_owned(),
            algorithm: SignatureAlgorithm::Ed25519,
            provider_operation_id: format!("op-root-{idx}"),
            verification_identity: key.verification_identity.clone(),
            verification_material_digest: Sha256Digest::of_bytes(
                key.signing.verifying_key().to_bytes(),
            ),
            output_digest: None,
            signature_base64: sig,
        };
        signatures.push(TufSignatureV1 { request, response });
    }
    Ok(TufEnvelopeV1 {
        signed: root,
        signatures,
    })
}

fn build_plan_and_manifest(
    evidence_ids: &[&str],
    tuf_roles: &BTreeMap<TufRole, (u16, Vec<String>)>,
    payload_dir: &Path,
) -> Result<(ReleasePlan, Vec<u8>, ReleaseManifestV1, Vec<u8>, Vec<u8>)> {
    use aos_release_format::inventory::{
        DERIVATION_INVENTORY_V1, DerivationInventoryV1, InventoryDecision, InventoryPackage,
        InventoryPlatformCell, PACKAGE_INVENTORY_V1, PackageInventoryV1,
    };
    use aos_release_format::plan::{
        ImagePlan, PLAN_REQUEST, PlannedArtifact, PlannedArtifactSet, PlannedSurface,
        PlanningSource, ReleaseClass, ReleasePlanRequest, RequestedDestination, RetentionPolicy,
        SourceIdentity, SurfaceKind, SurfaceRole,
    };
    use aos_release_format::platform::Platform;
    use aos_release_format::qualification::change_scope::{CHANGE_SCOPE, ChangeScope};
    use aos_release_format::release_tests::QualificationPredecessor;
    use aos_release_format::signing::SignerRequirement;

    let contract = testing::contract()?;
    let signers = [
        SignerRole::Registry,
        SignerRole::Cache,
        SignerRole::Provenance,
        SignerRole::ReleaseEvidence,
        SignerRole::Qualification,
        SignerRole::Channel,
        SignerRole::SurfaceReceipt,
        SignerRole::TufRoot,
        SignerRole::TufTargets,
        SignerRole::TufEdge,
        SignerRole::TufSnapshot,
        SignerRole::TufTimestamp,
    ]
    .into_iter()
    .enumerate()
    .map(|(index, role)| {
        if role == SignerRole::ReleaseEvidence {
            return SignerRequirement {
                role,
                threshold: 2,
                key_ids: evidence_ids.iter().map(|id| (*id).to_owned()).collect(),
                provider_revision: "provider-v1".to_owned(),
            };
        }
        if let Some((_, (threshold, ids))) = tuf_roles
            .iter()
            .find(|(tuf_role, _)| tuf_role.signer_role() == role)
        {
            return SignerRequirement {
                role,
                threshold: *threshold,
                key_ids: ids.clone(),
                provider_revision: "provider-v1".to_owned(),
            };
        }
        SignerRequirement {
            role,
            threshold: 1,
            key_ids: vec![format!("key-{index}")],
            provider_revision: "provider-v1".to_owned(),
        }
    })
    .collect();

    let request = ReleasePlanRequest {
        schema_version: PLAN_REQUEST.to_owned(),
        qualification_predecessor: Some(QualificationPredecessor {
            registry: "andyl/experimental".to_owned(),
            release_id: "release-2026.9.0-dev.20260928.1".to_owned(),
            manifest_digest: Sha256Digest::of_bytes("predecessor-manifest"),
        }),
        release_id: "release-2026.9.0-dev.20260929.1".to_owned(),
        version: "2026.9.0-dev.20260929.1".to_owned(),
        release_class: ReleaseClass::Edge,
        registry: "andyl/experimental".to_owned(),
        registry_base_commit: "0".repeat(64),
        registry_base_generation: 1,
        first_release: false,
        source: PlanningSource {
            protected_branch: "master".to_owned(),
            source_tag: "release/2026.9.0-dev.20260929.1".to_owned(),
            contributor_authorization_digest: Sha256Digest::of_bytes("auth"),
        },
        images: vec![ImagePlan {
            system_variant: "server".to_owned(),
            platforms: Platform::LINUX
                .into_iter()
                .map(|platform| PlatformCell {
                    platform,
                    decision: MatrixCell::Artifact {
                        artifact: PlannedArtifactSet {
                            artifacts: vec![PlannedArtifact {
                                id: format!("image/server/{platform}/logical-disk"),
                                derivation: None,
                                output: None,
                                store_path: None,
                                source_store_paths: Vec::new(),
                            }],
                        },
                    },
                })
                .collect(),
        }],
        signers,
        surfaces: vec![
            PlannedSurface {
                role: SurfaceRole::Staging,
                kind: SurfaceKind::Static,
                origin: "file:///tmp/staging".to_owned(),
                readback_origin: None,
                identity: "staging-id".to_owned(),
            },
            PlannedSurface {
                role: SurfaceRole::Production,
                kind: SurfaceKind::Static,
                origin: "file:///tmp/production".to_owned(),
                readback_origin: None,
                identity: "prod-id".to_owned(),
            },
        ],
        destinations: vec![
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
        ],
        change_scope: Some(ChangeScope {
            schema_version: CHANGE_SCOPE.to_owned(),
            predecessor_manifest_digest: Some(Sha256Digest::of_bytes("predecessor-manifest")),
            image_affecting: false,
            container_affecting: false,
            changed_package_cells: Vec::new(),
            reason: "multiparty signing test fixture".to_owned(),
        }),
        profile_overrides: Vec::new(),
        retention: RetentionPolicy {
            policy_id: "retention".to_owned(),
            policy_digest: Sha256Digest::of_bytes("retention"),
            require_corresponding_source: true,
        },
        public_evidence_policy_digest: contract.digest()?,
        restricted_operator_policy_digest: Sha256Digest::of_bytes("operator"),
    };
    let inventory = PackageInventoryV1 {
        schema_version: PACKAGE_INVENTORY_V1.to_owned(),
        platforms: Platform::ALL.to_vec(),
        packages: contract
            .package_rules
            .iter()
            .map(|rule| InventoryPackage {
                name: rule.name.clone(),
                platforms: Platform::ALL
                    .into_iter()
                    .map(|platform| InventoryPlatformCell {
                        platform,
                        decision: InventoryDecision::NotApplicable {
                            rule: "test-fixture".to_owned(),
                            reason: "fixture".to_owned(),
                        },
                    })
                    .collect(),
            })
            .collect(),
    };
    let derivations = Platform::ALL
        .into_iter()
        .map(|platform| DerivationInventoryV1 {
            schema_version: DERIVATION_INVENTORY_V1.to_owned(),
            platform,
            packages: Vec::new(),
        })
        .collect::<Vec<_>>();
    let plan = request.materialize(
        &inventory,
        &derivations,
        SourceIdentity {
            commit: "a".repeat(40),
            tree_digest: Sha256Digest::of_bytes("tree"),
            protected_branch: "master".to_owned(),
            source_tag: "release/2026.9.0-dev.20260929.1".to_owned(),
            contributor_authorization_digest: Sha256Digest::of_bytes("auth"),
        },
        contract,
    )?;
    plan.validate()?;
    let plan_bytes = canonical::to_vec(&plan)?;
    let plan_digest = Sha256Digest::of_bytes(&plan_bytes);

    let packages = plan
        .packages
        .iter()
        .map(|pkg| PackageResult {
            name: pkg.name.clone(),
            platforms: pkg
                .platforms
                .iter()
                .map(|cell| PlatformCell {
                    platform: cell.platform,
                    decision: match &cell.decision {
                        MatrixCell::NotApplicable { rule, reason } => MatrixCell::NotApplicable {
                            rule: rule.clone(),
                            reason: reason.clone(),
                        },
                        _ => panic!("expected not-applicable package cell in test fixture"),
                    },
                })
                .collect(),
        })
        .collect();
    let mut artifacts = vec![ArtifactRecord {
        id: "release-plan".to_owned(),
        kind: ArtifactKind::ReleasePlan,
        platform: None,
        system_variant: None,
        image: None,
        path: BundlePath::parse("release-plan.json")?,
        size_bytes: u64::try_from(plan_bytes.len())?,
        sha256: plan_digest,
        media_type: "application/json".to_owned(),
        compression: Compression::None,
        derivation: None,
        output: None,
        store_path: None,
        nar_hash: None,
        relationships: Vec::new(),
    }];
    let mut image_cells = Vec::new();
    for platform in Platform::LINUX {
        let contract_id = format!("image/server/{platform}/contract");
        let contract_rel = format!("objects/server-{platform}-contract.json");
        let contract_bytes = format!("{{\"platform\":\"{platform}\"}}").into_bytes();
        let contract_path = payload_dir.join(&contract_rel);
        fs::create_dir_all(contract_path.parent().expect("parent"))?;
        fs::write(&contract_path, &contract_bytes)?;
        artifacts.push(ArtifactRecord {
            id: contract_id.clone(),
            kind: ArtifactKind::Provenance,
            platform: Some(platform),
            system_variant: None,
            image: None,
            path: BundlePath::parse(contract_rel)?,
            size_bytes: u64::try_from(contract_bytes.len())?,
            sha256: Sha256Digest::of_bytes(&contract_bytes),
            media_type: "application/json".to_owned(),
            compression: Compression::None,
            derivation: None,
            output: None,
            store_path: None,
            nar_hash: None,
            relationships: Vec::new(),
        });

        let disk_id = format!("image/server/{platform}/logical-disk");
        let disk_rel = format!("objects/server-{platform}-logical-disk.img");
        let disk_bytes = format!("disk-bytes-{platform}").into_bytes();
        let disk_path = payload_dir.join(&disk_rel);
        fs::write(&disk_path, &disk_bytes)?;
        artifacts.push(ArtifactRecord {
            id: disk_id.clone(),
            kind: ArtifactKind::Image,
            platform: Some(platform),
            system_variant: Some("server".to_owned()),
            image: Some(ImageArtifactIdentity {
                contract_schema: "aos.test.image-provider/v1".to_owned(),
                contract_artifact: contract_id.clone(),
                role: "aos.test.image-artifact.logical-disk/v1".to_owned(),
            }),
            path: BundlePath::parse(disk_rel)?,
            size_bytes: u64::try_from(disk_bytes.len())?,
            sha256: Sha256Digest::of_bytes(&disk_bytes),
            media_type: "application/octet-stream".to_owned(),
            compression: Compression::None,
            derivation: None,
            output: None,
            store_path: None,
            nar_hash: None,
            relationships: vec![ArtifactRelationship {
                relation: ArtifactRelation::Documents,
                target: contract_id,
            }],
        });
        image_cells.push(PlatformCell {
            platform,
            decision: MatrixCell::Artifact {
                artifact: FinalArtifactSet {
                    artifact_ids: vec![disk_id],
                },
            },
        });
    }

    let manifest = ReleaseManifestV1 {
        schema_version: aos_release_format::RELEASE_MANIFEST_V2.to_owned(),
        release_id: plan.release_id.clone(),
        version: plan.version.clone(),
        release_class: plan.release_class,
        registry: plan.registry.clone(),
        plan_digest,
        source_commit: plan.source.commit.clone(),
        packages,
        images: vec![ImageResult {
            system_variant: "server".to_owned(),
            platforms: image_cells,
        }],
        artifacts,
    };
    manifest.validate(&plan)?;
    let manifest_bytes = canonical::to_vec(&manifest)?;

    let planned = JournalEntry {
        schema_version: aos_release_format::RELEASE_JOURNAL_ENTRY.to_owned(),
        sequence: 1,
        previous_entry_digest: None,
        plan_digest,
        manifest_digest: None,
        prior_state: None,
        new_state: ReleaseState::Planned,
        destination: None,
        operation_ids: Vec::new(),
        attachments: Vec::new(),
        recorded_at: "2026-09-29T10:00:00Z".to_owned(),
    };
    let built = JournalEntry {
        schema_version: aos_release_format::RELEASE_JOURNAL_ENTRY.to_owned(),
        sequence: 2,
        previous_entry_digest: Some(planned.digest()?),
        plan_digest,
        manifest_digest: None,
        prior_state: Some(ReleaseState::Planned),
        new_state: ReleaseState::Built,
        destination: None,
        operation_ids: vec!["build-1".to_owned()],
        attachments: Vec::new(),
        recorded_at: "2026-09-29T11:00:00Z".to_owned(),
    };
    let mut journal_bytes = Vec::new();
    for entry in [&planned, &built] {
        journal_bytes.extend(canonical::to_vec(entry)?);
        journal_bytes.push(b'\n');
    }

    Ok((plan, plan_bytes, manifest, manifest_bytes, journal_bytes))
}

struct MultipartyFixture {
    temp: tempfile::TempDir,
    work_path: PathBuf,
    work: WorkDir,
    cfg_path: PathBuf,
    _cfg_dir: tempfile::TempDir,
    plan: ReleasePlan,
    plan_digest: Sha256Digest,
    printer: Printer,
    ev1: TestKey,
    ev2: TestKey,
    ev3: TestKey,
    rogue: TestKey,
    root1: TestKey,
    root2: TestKey,
    tgt1: TestKey,
    tgt2: TestKey,
    tgt3: TestKey,
    edge1: TestKey,
    edge2: TestKey,
    edge3: TestKey,
    stable1: TestKey,
    cand1: TestKey,
    snap1: TestKey,
    snap2: TestKey,
    snap3: TestKey,
    ts1: TestKey,
    ts2: TestKey,
    ts3: TestKey,
}

impl MultipartyFixture {
    fn new() -> Result<Self> {
        let temp = tempfile::tempdir()?;
        let root_dir = temp.path();
        let keys_dir = root_dir.join("keys");
        fs::create_dir_all(&keys_dir)?;

        let ev1 = TestKey::create(&keys_dir, "evidence-1", 1)?;
        let ev2 = TestKey::create(&keys_dir, "evidence-2", 2)?;
        let ev3 = TestKey::create(&keys_dir, "evidence-3", 3)?;
        let rogue = TestKey::create(&keys_dir, "rogue-9", 99)?;

        let root1 = TestKey::create(&keys_dir, "root-1", 10)?;
        let root2 = TestKey::create(&keys_dir, "root-2", 11)?;
        let tgt1 = TestKey::create(&keys_dir, "targets-1", 20)?;
        let tgt2 = TestKey::create(&keys_dir, "targets-2", 21)?;
        let tgt3 = TestKey::create(&keys_dir, "targets-3", 22)?;
        let edge1 = TestKey::create(&keys_dir, "edge-1", 30)?;
        let edge2 = TestKey::create(&keys_dir, "edge-2", 31)?;
        let edge3 = TestKey::create(&keys_dir, "edge-3", 32)?;
        let stable1 = TestKey::create(&keys_dir, "stable-1", 40)?;
        let cand1 = TestKey::create(&keys_dir, "cand-1", 45)?;
        let snap1 = TestKey::create(&keys_dir, "snapshot-1", 50)?;
        let snap2 = TestKey::create(&keys_dir, "snapshot-2", 51)?;
        let snap3 = TestKey::create(&keys_dir, "snapshot-3", 52)?;
        let ts1 = TestKey::create(&keys_dir, "timestamp-1", 60)?;
        let ts2 = TestKey::create(&keys_dir, "timestamp-2", 61)?;
        let ts3 = TestKey::create(&keys_dir, "timestamp-3", 62)?;

        let tuf_role_map = BTreeMap::from([
            (
                TufRole::Root,
                (2, vec!["root-1".to_owned(), "root-2".to_owned()]),
            ),
            (
                TufRole::Targets,
                (
                    2,
                    vec![
                        "targets-1".to_owned(),
                        "targets-2".to_owned(),
                        "targets-3".to_owned(),
                    ],
                ),
            ),
            (
                TufRole::Edge,
                (
                    2,
                    vec![
                        "edge-1".to_owned(),
                        "edge-2".to_owned(),
                        "edge-3".to_owned(),
                    ],
                ),
            ),
            (
                TufRole::Snapshot,
                (
                    2,
                    vec![
                        "snapshot-1".to_owned(),
                        "snapshot-2".to_owned(),
                        "snapshot-3".to_owned(),
                    ],
                ),
            ),
            (
                TufRole::Timestamp,
                (
                    2,
                    vec![
                        "timestamp-1".to_owned(),
                        "timestamp-2".to_owned(),
                        "timestamp-3".to_owned(),
                    ],
                ),
            ),
        ]);

        let work_path = root_dir.join("work");
        let payload_dir = work_path.join("assembled/payload");
        fs::create_dir_all(&payload_dir)?;
        fs::create_dir_all(work_path.join("build"))?;

        let (plan, plan_bytes, _manifest, manifest_bytes, journal_bytes) = build_plan_and_manifest(
            &["evidence-1", "evidence-2", "evidence-3"],
            &tuf_role_map,
            &payload_dir,
        )?;
        let plan_digest = Sha256Digest::of_bytes(&plan_bytes);

        let cfg_fixture = testing::config_fixture()?;
        let config_text = fs::read_to_string(&cfg_fixture.path)?
            .replace(
                "protected_branch = \"master\"",
                "protected_branch = \"master\"\nsigning_mode = \"multiparty\"",
            )
            .replace(
                &format!(
                    "trusted_keys = [\"evidence-1={r}/keys/evidence-1.pub\", \"evidence-2={r}/keys/evidence-2.pub\"]",
                    r = cfg_fixture.directory.path().display()
                ),
                &format!(
                    "trusted_keys = [\"{}\", \"{}\", \"{}\"]",
                    ev1.spec(),
                    ev2.spec(),
                    ev3.spec(),
                ),
            )
            .replace(
                &format!(
                    "keys = [\n  {{ key_id = \"evidence-1\", public_key = \"{r}/keys/evidence-1.pub\", verification_identity = \"slot-1\" }},\n  {{ key_id = \"evidence-2\", public_key = \"{r}/keys/evidence-2.pub\", verification_identity = \"slot-2\" }},\n]",
                    r = cfg_fixture.directory.path().display()
                ),
                &format!(
                    "keys = [\n  {{ key_id = \"evidence-1\", public_key = \"{}\", verification_identity = \"slot-evidence-1\" }},\n  {{ key_id = \"evidence-2\", public_key = \"{}\", verification_identity = \"slot-evidence-2\" }},\n  {{ key_id = \"evidence-3\", public_key = \"{}\", verification_identity = \"slot-evidence-3\" }},\n]",
                    ev1.public_path.display(),
                    ev2.public_path.display(),
                    ev3.public_path.display(),
                ),
            );
        fs::write(&cfg_fixture.path, &config_text)?;

        let work = WorkDir::new(&work_path)?;
        work.create_index(&ReleaseIndex {
            schema_version: WORK_INDEX.to_owned(),
            registry: plan.registry.clone(),
            version: plan.version.clone(),
            release_id: plan.release_id.clone(),
            config_digest: digest_string(config_text.as_bytes()),
            created_at: "2026-09-29T10:00:00Z".to_owned(),
            latest_journal: None,
        })?;
        fs::write(work.plan(), &plan_bytes)?;
        fs::write(
            work.request(),
            canonical::to_vec(&serde_json::json!({
                "schema_version": aos_release_format::plan::PLAN_REQUEST,
                "release_id": plan.release_id,
                "version": plan.version,
                "release_class": plan.release_class,
                "registry": plan.registry,
                "registry_base_commit": plan.registry_base_commit,
                "registry_base_generation": plan.registry_base_generation,
                "first_release": false,
                "source": {
                    "protected_branch": plan.source.protected_branch,
                    "source_tag": plan.source.source_tag,
                    "contributor_authorization_digest": plan.source.contributor_authorization_digest,
                },
                "images": plan.images,
                "signers": plan.signers,
                "surfaces": plan.surfaces,
                "destinations": [],
                "retention": plan.retention,
                "public_evidence_policy_digest": plan.public_evidence_policy_digest,
                "restricted_operator_policy_digest": plan.restricted_operator_policy_digest,
            }))?,
        )?;
        fs::write(
            work.assembled().join("release-manifest-payload.json"),
            &manifest_bytes,
        )?;
        fs::write(work.build_journal(), &journal_bytes)?;

        Ok(Self {
            temp,
            work_path,
            work,
            cfg_path: cfg_fixture.path,
            _cfg_dir: cfg_fixture.directory,
            plan,
            plan_digest,
            printer: Printer::new(0, true, false),
            ev1,
            ev2,
            ev3,
            rogue,
            root1,
            root2,
            tgt1,
            tgt2,
            tgt3,
            edge1,
            edge2,
            edge3,
            stable1,
            cand1,
            snap1,
            snap2,
            snap3,
            ts1,
            ts2,
            ts3,
        })
    }

    fn all_evidence_keys(&self) -> Vec<String> {
        vec![self.ev1.spec(), self.ev2.spec(), self.ev3.spec()]
    }

    fn all_evidence_identities(&self) -> Vec<String> {
        vec![
            self.ev1.identity_spec(),
            self.ev2.identity_spec(),
            self.ev3.identity_spec(),
        ]
    }

    async fn prepare_manifest_request(&self) -> Result<SigningRequestV1> {
        let req_path = self.work.finalized_signing_request();
        finalize::run(
            &ReleaseFinalizeArgs {
                plan: self.work.plan(),
                payload: self.work.assembled().join("payload"),
                manifest_payload: self.work.assembled().join("release-manifest-payload.json"),
                journal: self.work.build_journal(),
                signing_keys: Vec::new(),
                verification_identities: Vec::new(),
                prepare_only: true,
                signature_shares: Vec::new(),
                signer_executable: None,
                signer_config: None,
                signer_timeout_seconds: 120,
                recorded_at: "2026-09-29T12:00:00Z".to_owned(),
                output: req_path.clone(),
            },
            &self.printer,
        )
        .await?;
        sign_share::read_canonical_request(&req_path)
    }

    async fn finalize_bundle_with_quorum(&self) -> Result<()> {
        let manifest_req = self.prepare_manifest_request().await?;
        let shares_staging = self.temp.path().join("quorum-shares");
        fs::create_dir_all(&shares_staging)?;
        let s1 = shares_staging.join("share-evidence-1.json");
        let s3 = shares_staging.join("share-evidence-3.json");
        sign_share::write_new_canonical(
            &s1,
            &self.ev1.sign_threshold_request(&manifest_req, 0x11)?,
            "share ev1",
        )?;
        sign_share::write_new_canonical(
            &s3,
            &self.ev3.sign_threshold_request(&manifest_req, 0x33)?,
            "share ev3",
        )?;
        finalize::run(
            &ReleaseFinalizeArgs {
                plan: self.work.plan(),
                payload: self.work.assembled().join("payload"),
                manifest_payload: self.work.assembled().join("release-manifest-payload.json"),
                journal: self.work.build_journal(),
                signing_keys: self.all_evidence_keys(),
                verification_identities: self.all_evidence_identities(),
                prepare_only: false,
                signature_shares: vec![s3, s1],
                signer_executable: None,
                signer_config: None,
                signer_timeout_seconds: 120,
                recorded_at: "2026-09-29T13:30:00Z".to_owned(),
                output: self.work.finalized(),
            },
            &self.printer,
        )
        .await
    }

    fn write_signed_root(&self, now: SystemTime) -> Result<PathBuf> {
        let root_exp =
            humantime::format_rfc3339_seconds(now + Duration::from_secs(90 * 86_400)).to_string();
        let mut root_keys = vec![
            self.root1.tuf_key(),
            self.root2.tuf_key(),
            self.tgt1.tuf_key(),
            self.tgt2.tuf_key(),
            self.tgt3.tuf_key(),
            self.edge1.tuf_key(),
            self.edge2.tuf_key(),
            self.edge3.tuf_key(),
            self.stable1.tuf_key(),
            self.cand1.tuf_key(),
            self.snap1.tuf_key(),
            self.snap2.tuf_key(),
            self.snap3.tuf_key(),
            self.ts1.tuf_key(),
            self.ts2.tuf_key(),
            self.ts3.tuf_key(),
        ];
        root_keys.sort_by(|a, b| a.key_id.cmp(&b.key_id));
        let root_meta = RootMetadataV1 {
            schema_version: TUF_ROOT_V1.to_owned(),
            spec_version: TUF_SPEC_VERSION.to_owned(),
            registry: self.plan.registry.clone(),
            version: 1,
            expires: root_exp,
            consistent_snapshot: true,
            keys: root_keys,
            roles: vec![
                TufRolePolicyV1 {
                    role: TufRole::Root,
                    key_ids: vec!["root-1".to_owned(), "root-2".to_owned()],
                    threshold: 2,
                },
                TufRolePolicyV1 {
                    role: TufRole::Targets,
                    key_ids: vec![
                        "targets-1".to_owned(),
                        "targets-2".to_owned(),
                        "targets-3".to_owned(),
                    ],
                    threshold: 2,
                },
                TufRolePolicyV1 {
                    role: TufRole::Stable,
                    key_ids: vec!["stable-1".to_owned()],
                    threshold: 1,
                },
                TufRolePolicyV1 {
                    role: TufRole::Candidate,
                    key_ids: vec!["cand-1".to_owned()],
                    threshold: 1,
                },
                TufRolePolicyV1 {
                    role: TufRole::Edge,
                    key_ids: vec![
                        "edge-1".to_owned(),
                        "edge-2".to_owned(),
                        "edge-3".to_owned(),
                    ],
                    threshold: 2,
                },
                TufRolePolicyV1 {
                    role: TufRole::Snapshot,
                    key_ids: vec![
                        "snapshot-1".to_owned(),
                        "snapshot-2".to_owned(),
                        "snapshot-3".to_owned(),
                    ],
                    threshold: 2,
                },
                TufRolePolicyV1 {
                    role: TufRole::Timestamp,
                    key_ids: vec![
                        "timestamp-1".to_owned(),
                        "timestamp-2".to_owned(),
                        "timestamp-3".to_owned(),
                    ],
                    threshold: 2,
                },
            ],
        };
        let signed_root = sign_root_envelope(
            root_meta,
            self.plan_digest,
            self.plan.restricted_operator_policy_digest,
            &[&self.root1, &self.root2],
        )?;
        let root_path = self.temp.path().join("1.root.json");
        sign_share::write_new_canonical(&root_path, &signed_root, "TUF root")?;
        Ok(root_path)
    }

    async fn assemble_tuf_set(&self, now: SystemTime) -> Result<(PathBuf, ImmutableTufSetV1)> {
        let root_path = self.write_signed_root(now)?;
        let now_str = humantime::format_rfc3339_seconds(now).to_string();
        let targets_exp =
            humantime::format_rfc3339_seconds(now + Duration::from_secs(30 * 86_400)).to_string();
        let snapshot_exp =
            humantime::format_rfc3339_seconds(now + Duration::from_secs(15 * 86_400)).to_string();

        let tuf_signing_dir = self.temp.path().join("tuf-signing");
        tuf::run(
            &ReleaseTufArgs {
                to: Some("staging/edge".to_owned()),
                release_record: None,
                plan: self.work.plan(),
                bundle: self.work.bundle(),
                manifest_keys: self.all_evidence_keys(),
                root: root_path.clone(),
                previous_root: None,
                trusted_root_keys: vec![self.root1.spec(), self.root2.spec()],
                trusted_root_threshold: 2,
                targets_keys: Vec::new(),
                delegated_keys: Vec::new(),
                snapshot_keys: Vec::new(),
                prepare_only: true,
                signature_shares: Vec::new(),
                signer_executable: None,
                signer_config: None,
                signer_timeout_seconds: 120,
                targets_version: 1,
                delegated_version: 1,
                snapshot_version: 1,
                targets_expires: targets_exp.clone(),
                delegated_expires: targets_exp.clone(),
                snapshot_expires: snapshot_exp.clone(),
                now: now_str.clone(),
                output: tuf_signing_dir.clone(),
            },
            &self.printer,
        )
        .await?;

        let tgt_req = sign_share::read_canonical_request(
            &tuf_signing_dir.join(ThresholdArtifactKind::TufTargets.request_filename()),
        )?;
        let del_req = sign_share::read_canonical_request(
            &tuf_signing_dir.join(ThresholdArtifactKind::TufDelegated.request_filename()),
        )?;

        let tgt_s1 = tuf_signing_dir.join("targets-share-targets-1.json");
        let tgt_s3 = tuf_signing_dir.join("targets-share-targets-3.json");
        sign_share::write_new_canonical(
            &tgt_s1,
            &self.tgt1.sign_threshold_request(&tgt_req, 0x51)?,
            "targets share 1",
        )?;
        sign_share::write_new_canonical(
            &tgt_s3,
            &self.tgt3.sign_threshold_request(&tgt_req, 0x53)?,
            "targets share 3",
        )?;

        let del_s2 = tuf_signing_dir.join("delegated-share-edge-2.json");
        let del_s3 = tuf_signing_dir.join("delegated-share-edge-3.json");
        sign_share::write_new_canonical(
            &del_s2,
            &self.edge2.sign_threshold_request(&del_req, 0x62)?,
            "delegated share 2",
        )?;
        sign_share::write_new_canonical(
            &del_s3,
            &self.edge3.sign_threshold_request(&del_req, 0x63)?,
            "delegated share 3",
        )?;

        // Round 2: prepare snapshot signing request from verified targets + delegated shares.
        tuf::run(
            &ReleaseTufArgs {
                to: Some("staging/edge".to_owned()),
                release_record: None,
                plan: self.work.plan(),
                bundle: self.work.bundle(),
                manifest_keys: self.all_evidence_keys(),
                root: root_path.clone(),
                previous_root: None,
                trusted_root_keys: vec![self.root1.spec(), self.root2.spec()],
                trusted_root_threshold: 2,
                targets_keys: vec![self.tgt1.spec(), self.tgt2.spec(), self.tgt3.spec()],
                delegated_keys: vec![self.edge1.spec(), self.edge2.spec(), self.edge3.spec()],
                snapshot_keys: Vec::new(),
                prepare_only: true,
                signature_shares: vec![
                    tgt_s1.clone(),
                    tgt_s3.clone(),
                    del_s2.clone(),
                    del_s3.clone(),
                ],
                signer_executable: None,
                signer_config: None,
                signer_timeout_seconds: 120,
                targets_version: 1,
                delegated_version: 1,
                snapshot_version: 1,
                targets_expires: targets_exp.clone(),
                delegated_expires: targets_exp.clone(),
                snapshot_expires: snapshot_exp.clone(),
                now: now_str.clone(),
                output: tuf_signing_dir.clone(),
            },
            &self.printer,
        )
        .await?;

        let snap_req = sign_share::read_canonical_request(
            &tuf_signing_dir.join(ThresholdArtifactKind::TufSnapshot.request_filename()),
        )?;
        let snap_s1 = tuf_signing_dir.join("snapshot-share-snapshot-1.json");
        let snap_s2 = tuf_signing_dir.join("snapshot-share-snapshot-2.json");
        sign_share::write_new_canonical(
            &snap_s1,
            &self.snap1.sign_threshold_request(&snap_req, 0x71)?,
            "snapshot share 1",
        )?;
        sign_share::write_new_canonical(
            &snap_s2,
            &self.snap2.sign_threshold_request(&snap_req, 0x72)?,
            "snapshot share 2",
        )?;

        let tuf_output = self.temp.path().join("tuf-metadata");
        // Final TUF assembly (passing shares in reversed order to verify order-independence).
        tuf::run(
            &ReleaseTufArgs {
                to: Some("staging/edge".to_owned()),
                release_record: None,
                plan: self.work.plan(),
                bundle: self.work.bundle(),
                manifest_keys: self.all_evidence_keys(),
                root: root_path,
                previous_root: None,
                trusted_root_keys: vec![self.root1.spec(), self.root2.spec()],
                trusted_root_threshold: 2,
                targets_keys: vec![self.tgt1.spec(), self.tgt2.spec(), self.tgt3.spec()],
                delegated_keys: vec![self.edge1.spec(), self.edge2.spec(), self.edge3.spec()],
                snapshot_keys: vec![self.snap1.spec(), self.snap2.spec(), self.snap3.spec()],
                prepare_only: false,
                signature_shares: vec![snap_s2, snap_s1, del_s3, del_s2, tgt_s3, tgt_s1],
                signer_executable: None,
                signer_config: None,
                signer_timeout_seconds: 120,
                targets_version: 1,
                delegated_version: 1,
                snapshot_version: 1,
                targets_expires: targets_exp.clone(),
                delegated_expires: targets_exp,
                snapshot_expires: snapshot_exp,
                now: now_str,
                output: tuf_output.clone(),
            },
            &self.printer,
        )
        .await?;

        let set = ImmutableTufSetV1 {
            root: canonical::from_slice(&fs::read(tuf_output.join("1.root.json"))?, "root")?,
            targets: canonical::from_slice::<TufEnvelopeV1<TargetsMetadataV1>>(
                &fs::read(tuf_output.join("1.targets.json"))?,
                "targets",
            )?,
            delegated: canonical::from_slice::<TufEnvelopeV1<DelegatedTargetsMetadataV1>>(
                &fs::read(tuf_output.join("1.edge.json"))?,
                "delegated",
            )?,
            snapshot: canonical::from_slice::<TufEnvelopeV1<SnapshotMetadataV1>>(
                &fs::read(tuf_output.join("1.snapshot.json"))?,
                "snapshot",
            )?,
        };
        Ok((tuf_output, set))
    }
}

#[tokio::test]
async fn manifest_share_quorum_and_fail_closed_collection() -> Result<()> {
    let fixture = MultipartyFixture::new()?;
    let manifest_req = fixture.prepare_manifest_request().await?;
    assert_eq!(manifest_req.threshold, 2);
    assert_eq!(
        manifest_req.eligible_key_ids,
        vec!["evidence-1", "evidence-2", "evidence-3"]
    );

    let share_ev1 = fixture.ev1.sign_threshold_request(&manifest_req, 0x11)?;
    let share_ev3 = fixture.ev3.sign_threshold_request(&manifest_req, 0x33)?;
    let shares_staging = fixture.temp.path().join("incoming-shares");
    fs::create_dir_all(&shares_staging)?;
    let share_ev1_path = shares_staging.join("share-evidence-1.json");
    let share_ev3_path = shares_staging.join("share-evidence-3.json");
    sign_share::write_new_canonical(&share_ev1_path, &share_ev1, "share ev1")?;
    sign_share::write_new_canonical(&share_ev3_path, &share_ev3, "share ev3")?;

    // Tampered request_digest is rejected by `sign collect`.
    let mut foreign_share = share_ev1;
    foreign_share.request_digest = Sha256Digest::of_bytes("foreign-request");
    let foreign_path = shares_staging.join("foreign.json");
    sign_share::write_new_canonical(&foreign_path, &foreign_share, "foreign share")?;
    assert!(
        super::run_collect(
            &ReleaseSignCollectArgs {
                shares: vec![foreign_path],
                work: Some(fixture.work_path.clone()),
                config: Some(fixture.cfg_path.clone()),
            },
            &fixture.printer,
        )
        .is_err()
    );

    // Unauthorized rogue key is rejected.
    let mut rogue_req = manifest_req.clone();
    rogue_req.eligible_key_ids.push("rogue-9".to_owned());
    rogue_req.eligible_key_ids.sort();
    let rogue_share = fixture.rogue.sign_threshold_request(&rogue_req, 0x99)?;
    let rogue_path = shares_staging.join("rogue.json");
    sign_share::write_new_canonical(&rogue_path, &rogue_share, "rogue share")?;
    assert!(
        super::run_collect(
            &ReleaseSignCollectArgs {
                shares: vec![rogue_path],
                work: Some(fixture.work_path.clone()),
                config: Some(fixture.cfg_path.clone()),
            },
            &fixture.printer,
        )
        .is_err()
    );

    // Collect share 1 via porcelain `sign collect`, then verify no-clobber.
    super::run_collect(
        &ReleaseSignCollectArgs {
            shares: vec![share_ev1_path.clone()],
            work: Some(fixture.work_path.clone()),
            config: Some(fixture.cfg_path.clone()),
        },
        &fixture.printer,
    )?;
    assert!(
        super::run_collect(
            &ReleaseSignCollectArgs {
                shares: vec![share_ev1_path],
                work: Some(fixture.work_path.clone()),
                config: Some(fixture.cfg_path.clone()),
            },
            &fixture.printer,
        )
        .is_err()
    );

    // Below-threshold (1 of 2) finalize fails closed.
    let all_ev_keys = fixture.all_evidence_keys();
    let all_ev_ids = fixture.all_evidence_identities();
    assert!(
        finalize::run(
            &ReleaseFinalizeArgs {
                plan: fixture.work.plan(),
                payload: fixture.work.assembled().join("payload"),
                manifest_payload: fixture
                    .work
                    .assembled()
                    .join("release-manifest-payload.json"),
                journal: fixture.work.build_journal(),
                signing_keys: all_ev_keys.clone(),
                verification_identities: all_ev_ids.clone(),
                prepare_only: false,
                signature_shares: vec![fixture.work.finalized_share("evidence-1")],
                signer_executable: None,
                signer_config: None,
                signer_timeout_seconds: 120,
                recorded_at: "2026-09-29T13:00:00Z".to_owned(),
                output: fixture.work.finalized(),
            },
            &fixture.printer,
        )
        .await
        .is_err()
    );

    // Duplicate key_id share fails closed even when count == 2.
    let share_ev1_dup = fixture.ev1.sign_threshold_request(&manifest_req, 0x12)?;
    let dup_path = shares_staging.join("share-evidence-1-dup.json");
    sign_share::write_new_canonical(&dup_path, &share_ev1_dup, "dup share")?;
    assert!(
        finalize::run(
            &ReleaseFinalizeArgs {
                plan: fixture.work.plan(),
                payload: fixture.work.assembled().join("payload"),
                manifest_payload: fixture
                    .work
                    .assembled()
                    .join("release-manifest-payload.json"),
                journal: fixture.work.build_journal(),
                signing_keys: all_ev_keys.clone(),
                verification_identities: all_ev_ids.clone(),
                prepare_only: false,
                signature_shares: vec![fixture.work.finalized_share("evidence-1"), dup_path],
                signer_executable: None,
                signer_config: None,
                signer_timeout_seconds: 120,
                recorded_at: "2026-09-29T13:00:00Z".to_owned(),
                output: fixture.work.finalized(),
            },
            &fixture.printer,
        )
        .await
        .is_err()
    );

    // Collect share 3, inspect status, finalize with 2-of-3 quorum, and verify offline.
    super::run_collect(
        &ReleaseSignCollectArgs {
            shares: vec![share_ev3_path],
            work: Some(fixture.work_path.clone()),
            config: Some(fixture.cfg_path.clone()),
        },
        &fixture.printer,
    )?;
    super::run_status(
        &ReleaseWorkArgs {
            work: Some(fixture.work_path.clone()),
            config: Some(fixture.cfg_path.clone()),
        },
        &fixture.printer,
    )?;
    finalize::run(
        &ReleaseFinalizeArgs {
            plan: fixture.work.plan(),
            payload: fixture.work.assembled().join("payload"),
            manifest_payload: fixture
                .work
                .assembled()
                .join("release-manifest-payload.json"),
            journal: fixture.work.build_journal(),
            signing_keys: all_ev_keys.clone(),
            verification_identities: all_ev_ids,
            prepare_only: false,
            signature_shares: vec![
                fixture.work.finalized_share("evidence-3"),
                fixture.work.finalized_share("evidence-1"),
            ],
            signer_executable: None,
            signer_config: None,
            signer_timeout_seconds: 120,
            recorded_at: "2026-09-29T13:30:00Z".to_owned(),
            output: fixture.work.finalized(),
        },
        &fixture.printer,
    )
    .await?;

    verify::run(
        &ReleaseVerifyArgs {
            bundle: fixture.work.bundle(),
            trusted_keys: all_ev_keys,
            journal: Some(fixture.work.finalized_journal()),
        },
        &fixture.printer,
    )
}

#[tokio::test]
async fn tuf_targets_delegated_and_snapshot_share_collection() -> Result<()> {
    let fixture = MultipartyFixture::new()?;
    fixture.finalize_bundle_with_quorum().await?;

    let now = SystemTime::now();
    let (_tuf_output, set) = fixture.assemble_tuf_set(now).await?;
    let manifest_envelope_digest =
        Sha256Digest::of_bytes(fs::read(fixture.work.bundle().join("release-manifest.json"))?);
    let root_trusted = [fixture.root1.trusted(), fixture.root2.trusted()];
    verify_immutable_set(
        &set,
        &TufRootTrust {
            keys: &root_trusted,
            threshold: 2,
        },
        None,
        now,
        &TufReleaseExpectation {
            registry: &fixture.plan.registry,
            release_id: &fixture.plan.release_id,
            release_class: fixture.plan.release_class,
            manifest_digest: manifest_envelope_digest,
        },
    )
}

#[tokio::test]
async fn timestamp_refresh_enforces_quorum_and_verifies_signatures() -> Result<()> {
    let fixture = MultipartyFixture::new()?;
    fixture.finalize_bundle_with_quorum().await?;

    let now = SystemTime::now();
    let (tuf_output, set) = fixture.assemble_tuf_set(now).await?;
    let ts_req_path = fixture.temp.path().join("timestamp-signing-request.json");
    let ts_issued = humantime::format_rfc3339_seconds(now - Duration::from_secs(60)).to_string();
    let ts_expires =
        humantime::format_rfc3339_seconds(now + Duration::from_secs(24 * 3600)).to_string();

    timestamp::run(
        &ReleaseTimestampCommand::Refresh(ReleaseTimestampRefreshArgs {
            to: "staging/edge".to_owned(),
            plan: fixture.work.plan(),
            root: tuf_output.join("1.root.json"),
            snapshot: tuf_output.join("1.snapshot.json"),
            previous_timestamp: None,
            trusted_root_keys: vec![fixture.root1.spec(), fixture.root2.spec()],
            trusted_root_threshold: 2,
            signing_keys: Vec::new(),
            prepare_only: true,
            signature_shares: Vec::new(),
            signer_executable: None,
            signer_config: None,
            signer_timeout_seconds: 120,
            version: 1,
            issued_at: ts_issued.clone(),
            expires: ts_expires.clone(),
            output: ts_req_path.clone(),
        }),
        &fixture.printer,
    )
    .await?;

    let ts_req = sign_share::read_canonical_request(&ts_req_path)?;
    let ts_s1_path = fixture.temp.path().join("timestamp-share-1.json");
    let ts_s3_path = fixture.temp.path().join("timestamp-share-3.json");
    sign_share::write_new_canonical(
        &ts_s1_path,
        &fixture.ts1.sign_threshold_request(&ts_req, 0x81)?,
        "timestamp share 1",
    )?;
    sign_share::write_new_canonical(
        &ts_s3_path,
        &fixture.ts3.sign_threshold_request(&ts_req, 0x83)?,
        "timestamp share 3",
    )?;

    let ts_output = fixture.temp.path().join("timestamp.json");
    // Below-threshold timestamp fails closed.
    assert!(
        timestamp::run(
            &ReleaseTimestampCommand::Refresh(ReleaseTimestampRefreshArgs {
                to: "staging/edge".to_owned(),
                plan: fixture.work.plan(),
                root: tuf_output.join("1.root.json"),
                snapshot: tuf_output.join("1.snapshot.json"),
                previous_timestamp: None,
                trusted_root_keys: vec![fixture.root1.spec(), fixture.root2.spec()],
                trusted_root_threshold: 2,
                signing_keys: vec![fixture.ts1.spec(), fixture.ts2.spec(), fixture.ts3.spec()],
                prepare_only: false,
                signature_shares: vec![ts_s1_path.clone()],
                signer_executable: None,
                signer_config: None,
                signer_timeout_seconds: 120,
                version: 1,
                issued_at: ts_issued.clone(),
                expires: ts_expires.clone(),
                output: ts_output.clone(),
            }),
            &fixture.printer,
        )
        .await
        .is_err()
    );

    // 2-of-3 timestamp succeeds and passes independent verification.
    timestamp::run(
        &ReleaseTimestampCommand::Refresh(ReleaseTimestampRefreshArgs {
            to: "staging/edge".to_owned(),
            plan: fixture.work.plan(),
            root: tuf_output.join("1.root.json"),
            snapshot: tuf_output.join("1.snapshot.json"),
            previous_timestamp: None,
            trusted_root_keys: vec![fixture.root1.spec(), fixture.root2.spec()],
            trusted_root_threshold: 2,
            signing_keys: vec![fixture.ts1.spec(), fixture.ts2.spec(), fixture.ts3.spec()],
            prepare_only: false,
            signature_shares: vec![ts_s3_path, ts_s1_path],
            signer_executable: None,
            signer_config: None,
            signer_timeout_seconds: 120,
            version: 1,
            issued_at: ts_issued,
            expires: ts_expires,
            output: ts_output.clone(),
        }),
        &fixture.printer,
    )
    .await?;

    let signed_ts: TufEnvelopeV1<TimestampMetadataV1> =
        canonical::from_slice(&fs::read(&ts_output)?, "timestamp")?;
    verify_timestamp(&signed_ts, &set.root.signed, &set.snapshot, None, now)?;
    assert_eq!(signed_ts.signatures.len(), 2);
    assert_eq!(signed_ts.signatures[0].request.key_id, "timestamp-1");
    assert_eq!(signed_ts.signatures[1].request.key_id, "timestamp-3");
    Ok(())
}
