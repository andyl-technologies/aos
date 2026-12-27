//! Keypair and release-plan fixtures for threshold-signing workflow tests.

use super::*;

pub(super) struct TestKey {
    pub(super) key_id: String,
    pub(super) signing: SigningKey,
    pub(super) public_path: PathBuf,
    pub(super) verification_identity: String,
}

impl TestKey {
    pub(super) fn create(dir: &Path, key_id: &str, seed: u8) -> Result<Self> {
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

    pub(super) fn spec(&self) -> String {
        format!("{}={}", self.key_id, self.public_path.display())
    }

    pub(super) fn identity_spec(&self) -> String {
        format!("{}={}", self.key_id, self.verification_identity)
    }

    pub(super) fn trusted(&self) -> TrustedEd25519Key {
        TrustedEd25519Key {
            key_id: self.key_id.clone(),
            public_key: self.signing.verifying_key().to_bytes(),
        }
    }

    pub(super) fn tuf_key(&self) -> TufKeyV1 {
        TufKeyV1 {
            key_id: self.key_id.clone(),
            public_key_base64: base64::engine::general_purpose::STANDARD
                .encode(self.signing.verifying_key().to_bytes()),
            verification_identity: self.verification_identity.clone(),
        }
    }

    pub(super) fn sign_threshold_request(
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

pub(super) fn sign_root_envelope(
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

pub(super) fn build_plan_and_manifest(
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
        registry_tier: None,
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
        containers: Vec::new(),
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
