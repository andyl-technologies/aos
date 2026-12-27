//! Fleet candidate plan, bundle surface, predecessor snapshot, and journal generation.

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, bail};
use aos_nar::cache::{
    NarCompression, NarInfoSigner, StaticNarInfoInput, nar_url, render_static_narinfo,
};
use aos_release_format::artifact::{
    ArtifactKind, ArtifactRecord, ArtifactRelation, ArtifactRelationship, BundlePath, Compression,
    ImageArtifactIdentity,
};
use aos_release_format::canonical;
use aos_release_format::digest::Sha256Digest;
use aos_release_format::inventory::PackagePublicationMetadata;
use aos_release_format::manifest::{
    FinalArtifactSet, MANIFEST_DOMAIN, MANIFEST_ENVELOPE_V1, ManifestEnvelopeV1, ManifestSignature,
    PackageResult, ReleaseManifestV1,
};
use aos_release_format::plan::{
    PackagePlan, PlannedArtifact, PlannedArtifactSet, PlannedSurface, PlatformCell, ReleaseClass,
    ReleasePlan, ReleasePlanRequest, RequestedDestination, RetentionPolicy, SourceIdentity,
    SurfaceKind, SurfaceRole, planned_destinations,
};
use aos_release_format::platform::{MatrixCell, Platform};
use aos_release_format::qualification::ChangeScope;
use aos_release_format::signing::{SignatureAlgorithm, SignerRequirement, SignerRole};
use aos_release_format::state::{JournalEntry, ReleaseState};
use aos_release_format::test_support::qualification as qualification_fixture;
use base64::Engine as _;
use ed25519_dalek::SigningKey;

use super::{
    CHANNEL, PRODUCTION_DEPLOYMENT, PRODUCTION_ORIGIN, PROVIDER_REVISION, QUALIFICATION_KEY_ID,
    QUALIFICATION_SEED, RELEASE_ID, RELEASE_KEY_ID, RELEASE_SEED, RELEASE_VERSION,
    STAGING_DEPLOYMENT, STAGING_ORIGIN, SigningRequestSpec, TIME, copy_tree, digest,
    signature_response, signing_request, write_new, write_public_key,
};

/// Writes the contract the fixture plans with, as `new` would export it.
pub(crate) fn write_contract(arguments: &[String]) -> Result<()> {
    if arguments.len() != 1 {
        bail!("usage: aos-release-fleet-fixture contract OUTPUT");
    }
    write_new(
        PathBuf::from(&arguments[0]),
        &canonical::to_vec(&fleet_contract()?)?,
    )
}

/// Returns the shared contract with the fleet package as its only catalog rule.
pub(crate) fn fleet_contract() -> Result<aos_release_format::qualification::QualificationContract> {
    let mut contract = qualification_fixture::contract()?;
    contract.package_rules = vec![aos_release_format::qualification::PackageRule {
        name: "fleet-package".into(),
        role: aos_release_format::qualification::PackageRole::GeneralCatalog,
        inherit_dependency_obligations: true,
        execution: None,
    }];
    Ok(contract)
}

/// Reads the first-release request `new` derived and checks it fits the fleet.
///
/// The fixture keeps the request's registry base, generation, surfaces,
/// destinations, and policy binding, and substitutes only what the
/// Nix-evaluated planner would add: the package matrix and source identity.
pub(crate) fn first_release_request(path: &Path) -> Result<ReleasePlanRequest> {
    let request: ReleasePlanRequest =
        canonical::from_slice(&fs::read(path)?, "first-release plan request")?;
    if !request.first_release {
        bail!("the fleet plans a registry's first release; the request is an ordinary one");
    }
    if request.registry != aos_release_format::registry::MAIN_REGISTRY
        || request.release_id != RELEASE_ID
        || request.version != RELEASE_VERSION
        || request.surfaces != fleet_surfaces()
    {
        bail!("the request does not describe the fleet's andyl/main candidate on its two Hubs");
    }
    if request.public_evidence_policy_digest != fleet_contract()?.digest()? {
        bail!("the request binds a different qualification contract than the fixture plans with");
    }
    let mut requested: Vec<String> = request
        .destinations
        .iter()
        .map(|destination| format!("{}/{}", destination.surface, destination.channel))
        .collect();
    requested.sort();
    if requested != ["production/candidate", "staging/candidate"] {
        bail!("the request plans {requested:?}, not the fleet's candidate destinations");
    }
    Ok(request)
}

pub(crate) fn prepare(arguments: &[String]) -> Result<()> {
    if arguments.len() != 9 {
        bail!(
            "usage: aos-release-fleet-fixture prepare BASE_SURFACE OUTPUT PREDECESSOR TRUST_DIR REQUEST X86_LINUX AARCH64_LINUX X86_DARWIN AARCH64_DARWIN"
        );
    }
    let base = Path::new(&arguments[0]);
    let output = Path::new(&arguments[1]);
    let predecessor = Path::new(&arguments[2]);
    let trust = Path::new(&arguments[3]);
    let request = first_release_request(Path::new(&arguments[4]))?;
    let base_commit = &request.registry_base_commit;
    if output.exists() || predecessor.exists() || trust.exists() {
        bail!("fixture outputs must not already exist");
    }

    fs::create_dir_all(output)?;
    copy_tree(base, &output.join("registry"))?;
    fs::create_dir_all(trust)?;
    write_public_key(
        trust.join("release.pub"),
        &SigningKey::from_bytes(&RELEASE_SEED),
    )?;
    write_public_key(
        trust.join("qualification.pub"),
        &SigningKey::from_bytes(&QUALIFICATION_SEED),
    )?;

    let package_inputs = Platform::ALL
        .into_iter()
        .zip(arguments[5..].iter().map(PathBuf::from))
        .collect::<Vec<_>>();
    let package_cells = package_inputs
        .iter()
        .map(|(platform, _)| PlatformCell {
            platform: *platform,
            decision: MatrixCell::Artifact {
                artifact: PlannedArtifactSet {
                    artifacts: vec![PlannedArtifact {
                        id: package_id(*platform),
                        derivation: None,
                        output: None,
                        store_path: None,
                        source_store_paths: Vec::new(),
                    }],
                },
            },
        })
        .collect::<Vec<_>>();
    let mut plan = release_plan(&request, package_cells.clone())?;
    plan.validate()?;
    let mut plan_bytes = canonical::to_vec(&plan)?;
    write_new(output.join("release-plan.json"), &plan_bytes)?;

    let mut artifacts = Vec::new();
    inventory_tree(output, output, &mut artifacts)?;
    for (platform, source) in &package_inputs {
        let package_bytes = fs::read(source)
            .with_context(|| format!("reading mounted package NAR {}", source.display()))?;
        let relative = fixture_nar_url(*platform, &package_bytes)?;
        let destination = output.join(&relative);
        if let Some(parent) = destination.parent() {
            fs::create_dir_all(parent)?;
        }
        write_new(destination, &package_bytes)?;

        let narinfo_bytes = fixture_narinfo(*platform, &package_bytes)?.into_bytes();
        let narinfo_relative = format!("cache/narinfo/{}.narinfo", fixture_store_hash(*platform));
        write_new(output.join(&narinfo_relative), &narinfo_bytes)?;
        artifacts.push(record(
            narinfo_id(*platform),
            ArtifactKind::NarInfo,
            Some(*platform),
            &narinfo_relative,
            &narinfo_bytes,
        )?);

        let mut package = record(
            package_id(*platform),
            ArtifactKind::PackageNar,
            Some(*platform),
            &relative,
            &package_bytes,
        )?;
        package.relationships.push(ArtifactRelationship {
            relation: ArtifactRelation::AuthenticatedBy,
            target: narinfo_id(*platform),
        });
        artifacts.push(package);
    }
    for platform in Platform::LINUX {
        let contract_id = format!("provenance/image/server/{platform}/provider-contract");
        let contract_path = format!("releases/candidate/{RELEASE_VERSION}/fixtures/{contract_id}");
        let contract_bytes =
            format!("synthetic image provider contract: {platform}\n").into_bytes();
        write_new(output.join(&contract_path), &contract_bytes)?;
        artifacts.push(record(
            contract_id.clone(),
            ArtifactKind::Provenance,
            Some(platform),
            &contract_path,
            &contract_bytes,
        )?);

        for (suffix, role, bytes) in [
            (
                "payload",
                "aos.test.image-artifact.payload/v1",
                format!("synthetic release protocol fixture: image/server/{platform}\n")
                    .into_bytes(),
            ),
            (
                "metadata",
                "aos.test.image-artifact.metadata/v1",
                canonical::canonical_json(&qualification_fixture::metadata()?)?,
            ),
        ] {
            let id = if suffix == "payload" {
                format!("image/server/{platform}")
            } else {
                format!("image/server/{platform}/{suffix}")
            };
            // Payload and metadata are siblings even though the payload's
            // logical artifact id names the image itself.
            let path = format!(
                "releases/candidate/{RELEASE_VERSION}/fixtures/image/server/{platform}/{suffix}"
            );
            write_new(output.join(&path), &bytes)?;
            let mut artifact = record(id, ArtifactKind::Image, Some(platform), &path, &bytes)?;
            artifact.system_variant = Some("server".into());
            artifact.image = Some(ImageArtifactIdentity {
                contract_schema: "aos.test.image-provider/v1".into(),
                contract_artifact: contract_id.clone(),
                role: role.into(),
            });
            artifact.relationships.push(ArtifactRelationship {
                relation: ArtifactRelation::Documents,
                target: contract_id.clone(),
            });
            artifacts.push(artifact);
        }

        let id = format!("oci/{platform}");
        let path = format!("releases/candidate/{RELEASE_VERSION}/fixtures/{id}");
        let bytes = format!("synthetic release protocol fixture: {id}\n").into_bytes();
        write_new(output.join(&path), &bytes)?;
        artifacts.push(record(
            id,
            ArtifactKind::OciManifest,
            Some(platform),
            &path,
            &bytes,
        )?);
    }
    let index_path = format!("releases/candidate/{RELEASE_VERSION}/fixtures/oci/index");
    let index_bytes = b"synthetic release protocol fixture: oci/index\n";
    write_new(output.join(&index_path), index_bytes)?;
    artifacts.push(record(
        "oci/index".into(),
        ArtifactKind::OciIndex,
        None,
        &index_path,
        index_bytes,
    )?);
    artifacts.sort_by(|left, right| left.id.cmp(&right.id));

    let mut manifest = ReleaseManifestV1 {
        schema_version: aos_release_format::RELEASE_MANIFEST_V2.into(),
        release_id: RELEASE_ID.into(),
        version: RELEASE_VERSION.into(),
        release_class: ReleaseClass::Candidate,
        registry: aos_release_format::registry::MAIN_REGISTRY.into(),
        plan_digest: Sha256Digest::of_bytes(&plan_bytes),
        source_commit: base_commit.clone(),
        packages: vec![PackageResult {
            name: "fleet-package".into(),
            platforms: package_cells
                .into_iter()
                .map(|cell| PlatformCell {
                    platform: cell.platform,
                    decision: MatrixCell::Artifact {
                        artifact: FinalArtifactSet {
                            artifact_ids: vec![package_id(cell.platform)],
                        },
                    },
                })
                .collect(),
        }],
        images: vec![aos_release_format::manifest::ImageResult {
            system_variant: "server".into(),
            platforms: Platform::LINUX
                .into_iter()
                .map(|platform| PlatformCell {
                    platform,
                    decision: MatrixCell::Artifact {
                        artifact: FinalArtifactSet {
                            artifact_ids: vec![
                                format!("image/server/{platform}"),
                                format!("image/server/{platform}/metadata"),
                            ],
                        },
                    },
                })
                .collect(),
        }],
        artifacts,
    };
    let predecessor = prepare_predecessor(output, predecessor, &plan, &manifest)?;
    plan.qualification_predecessor = Some(predecessor);
    plan.validate()?;
    plan_bytes = canonical::to_vec(&plan)?;
    fs::write(output.join("release-plan.json"), &plan_bytes)?;
    bind_plan_artifact(&mut manifest, &plan_bytes)?;
    manifest.plan_digest = Sha256Digest::of_bytes(&plan_bytes);
    manifest.validate(&plan)?;
    let envelope = signed_manifest(&plan_bytes, manifest)?;
    let manifest_digest = envelope.payload_digest;
    write_new(
        output.join("release-manifest.json"),
        &canonical::to_vec(&envelope)?,
    )?;
    write_journal(
        trust.join("release-journal.jsonl"),
        Sha256Digest::of_bytes(&plan_bytes),
        manifest_digest,
    )?;
    Ok(())
}

fn prepare_predecessor(
    source: &Path,
    output: &Path,
    release_plan: &ReleasePlan,
    release_manifest: &ReleaseManifestV1,
) -> Result<aos_release_format::release_tests::QualificationPredecessor> {
    let mut plan = release_plan.clone();
    plan.qualification_predecessor = None;
    plan.release_id = format!(
        "{}{}",
        aos_release_format::plan::QUALIFICATION_SNAPSHOT_RELEASE_PREFIX,
        plan.version
    );
    plan.source.source_tag = format!(
        "{}{}",
        aos_release_format::plan::QUALIFICATION_SNAPSHOT_TAG_PREFIX,
        plan.version
    );
    // A qualification snapshot is never published, so it plans no destination.
    plan.destinations.clear();
    plan.profile_overrides.clear();
    plan.validate()?;
    let plan_bytes = canonical::to_vec(&plan)?;

    copy_tree(source, output)?;
    fs::write(output.join("release-plan.json"), &plan_bytes)?;

    let mut manifest = release_manifest.clone();
    manifest.release_id.clone_from(&plan.release_id);
    manifest.plan_digest = Sha256Digest::of_bytes(&plan_bytes);
    bind_plan_artifact(&mut manifest, &plan_bytes)?;
    manifest.validate(&plan)?;

    let envelope = signed_manifest(&plan_bytes, manifest)?;
    let manifest_digest = envelope.payload_digest;
    write_new(
        output.join("release-manifest.json"),
        &canonical::to_vec(&envelope)?,
    )?;
    Ok(
        aos_release_format::release_tests::QualificationPredecessor {
            registry: plan.registry,
            release_id: plan.release_id,
            manifest_digest,
        },
    )
}

fn bind_plan_artifact(manifest: &mut ReleaseManifestV1, plan_bytes: &[u8]) -> Result<()> {
    let artifact = manifest
        .artifacts
        .iter_mut()
        .find(|artifact| artifact.id == "control/release-plan")
        .context("release fixture lacks its plan artifact")?;
    artifact.size_bytes = u64::try_from(plan_bytes.len())?;
    artifact.sha256 = Sha256Digest::of_bytes(plan_bytes);
    Ok(())
}

fn signed_manifest(plan_bytes: &[u8], manifest: ReleaseManifestV1) -> Result<ManifestEnvelopeV1> {
    let manifest_digest = Sha256Digest::of_canonical(MANIFEST_DOMAIN, &manifest)?;
    let signing_key = SigningKey::from_bytes(&RELEASE_SEED);
    let request = signing_request(&SigningRequestSpec {
        role: SignerRole::ReleaseEvidence,
        key_id: RELEASE_KEY_ID,
        artifact_kind: "release-manifest",
        registry: &manifest.registry,
        release_id: &manifest.release_id,
        plan_digest: Sha256Digest::of_bytes(plan_bytes),
        manifest_digest: Some(manifest_digest),
        payload_digest: manifest_digest,
        algorithm: SignatureAlgorithm::Ed25519,
    });
    let response = signature_response(&request, &signing_key, request.digest()?.as_bytes())?;
    Ok(ManifestEnvelopeV1 {
        schema_version: MANIFEST_ENVELOPE_V1.into(),
        payload: manifest,
        payload_digest: manifest_digest,
        signatures: vec![ManifestSignature { request, response }],
    })
}

/// Builds the candidate plan for both Hub surfaces and both candidate destinations.
///
/// Destinations are filled by [`planned_destinations`], the same derivation
/// `aos maintain release step plan` applies to a request, so their profiles, gates,
/// soak, and rings are exactly the contract's.
fn release_plan(
    request: &ReleasePlanRequest,
    platforms: Vec<PlatformCell<PlannedArtifactSet>>,
) -> Result<ReleasePlan> {
    let base_commit = request.registry_base_commit.as_str();
    // Two Hub surfaces need no surface-receipt signer; a planned channel
    // needs the channel signer.
    let roles = [
        SignerRole::Registry,
        SignerRole::Cache,
        SignerRole::Provenance,
        SignerRole::ReleaseEvidence,
        SignerRole::Qualification,
        SignerRole::TufRoot,
        SignerRole::TufTargets,
        SignerRole::TufCandidate,
        SignerRole::TufSnapshot,
        SignerRole::TufTimestamp,
        SignerRole::Channel,
    ];
    let contract = fleet_contract()?;

    let mut plan = ReleasePlan {
        schema_version: aos_release_format::RELEASE_PLAN.into(),
        public_evidence_policy_digest: contract.digest()?,
        qualification: contract,
        qualification_predecessor: Some(
            aos_release_format::release_tests::QualificationPredecessor {
                registry: aos_release_format::registry::MAIN_REGISTRY.into(),
                release_id: "fleet-predecessor".into(),
                manifest_digest: digest("fleet-predecessor"),
            },
        ),
        release_id: RELEASE_ID.into(),
        version: RELEASE_VERSION.into(),
        release_class: ReleaseClass::Candidate,
        registry: aos_release_format::registry::MAIN_REGISTRY.into(),
        registry_tier: None,
        registry_base_commit: base_commit.into(),
        registry_base_generation: request.registry_base_generation,
        first_release: false,
        source: SourceIdentity {
            commit: base_commit.into(),
            tree_digest: digest("fleet-source-tree"),
            protected_branch: "master".into(),
            source_tag: "release/2026.9.0-rc.1".into(),
            contributor_authorization_digest: digest("fleet-contributor-authorization"),
        },
        packages: vec![PackagePlan {
            platform_versions: Default::default(),
            name: "fleet-package".into(),
            publication: Some(PackagePublicationMetadata {
                output_packages: Default::default(),
                version: "1.0.0".into(),
                description: "Four-platform release fleet fixture".into(),
                homepage: None,
                license_expression: "Apache-2.0".into(),
                maintainers: vec!["AOS release fleet".into()],
            }),
            platforms,
        }],
        images: vec![aos_release_format::plan::ImagePlan {
            system_variant: "server".into(),
            platforms: Platform::LINUX
                .into_iter()
                .map(|platform| PlatformCell {
                    platform,
                    decision: MatrixCell::Artifact {
                        artifact: PlannedArtifactSet {
                            artifacts: [
                                format!("image/server/{platform}"),
                                format!("image/server/{platform}/metadata"),
                            ]
                            .into_iter()
                            .map(|id| PlannedArtifact {
                                id,
                                derivation: None,
                                output: None,
                                store_path: None,
                                source_store_paths: Vec::new(),
                            })
                            .collect(),
                        },
                    },
                })
                .collect(),
        }],
        containers: Vec::new(),
        signers: roles
            .into_iter()
            .map(|role| SignerRequirement {
                role,
                key_ids: vec![match role {
                    SignerRole::ReleaseEvidence => RELEASE_KEY_ID.into(),
                    SignerRole::Qualification => QUALIFICATION_KEY_ID.into(),
                    _ => format!("fleet-{role:?}").to_ascii_lowercase(),
                }],
                threshold: 1,
                provider_revision: PROVIDER_REVISION.into(),
            })
            .collect(),
        surfaces: fleet_surfaces(),
        destinations: Vec::new(),
        change_scope: None,
        profile_overrides: Vec::new(),
        retention: RetentionPolicy {
            policy_id: "fleet-retention-v1".into(),
            policy_digest: digest("fleet-retention-policy"),
            require_corresponding_source: true,
        },
        restricted_operator_policy_digest: digest("fleet-restricted-operator-policy"),
    };

    // The fleet has no predecessor manifest to compare, so every population
    // is affecting (the fail-closed scope).
    plan.change_scope = Some(ChangeScope::everything_planned(
        &plan,
        "fleet fixture: no predecessor manifest; every population is affecting",
    ));
    let requested =
        [SurfaceRole::Staging, SurfaceRole::Production].map(|surface| RequestedDestination {
            surface,
            channel: CHANNEL.into(),
            effective: None,
        });
    plan.destinations = planned_destinations(
        &plan.qualification,
        &plan.registry,
        &requested,
        plan.change_scope.as_ref(),
    )?;
    Ok(plan)
}

/// Returns the fleet's staging and production Hub surfaces.
pub(crate) fn fleet_surfaces() -> Vec<PlannedSurface> {
    [
        (SurfaceRole::Staging, STAGING_ORIGIN, STAGING_DEPLOYMENT),
        (
            SurfaceRole::Production,
            PRODUCTION_ORIGIN,
            PRODUCTION_DEPLOYMENT,
        ),
    ]
    .into_iter()
    .map(|(role, origin, identity)| PlannedSurface {
        role,
        kind: SurfaceKind::Hub,
        origin: origin.into(),
        readback_origin: None,
        identity: identity.into(),
    })
    .collect()
}

fn inventory_tree(
    root: &Path,
    directory: &Path,
    artifacts: &mut Vec<ArtifactRecord>,
) -> Result<()> {
    let mut entries = fs::read_dir(directory)?.collect::<std::io::Result<Vec<_>>>()?;
    entries.sort_by_key(std::fs::DirEntry::file_name);
    for entry in entries {
        let path = entry.path();
        let metadata = fs::symlink_metadata(&path)?;
        if metadata.is_dir() {
            inventory_tree(root, &path, artifacts)?;
        } else if metadata.is_file() {
            let relative = path
                .strip_prefix(root)?
                .to_string_lossy()
                .replace('\\', "/");
            if relative == "release-manifest.json" {
                continue;
            }
            let kind = if relative == "release-plan.json" {
                ArtifactKind::ReleasePlan
            } else {
                ArtifactKind::RegistryObject
            };
            let id = if kind == ArtifactKind::ReleasePlan {
                "control/release-plan".into()
            } else {
                format!("surface/{:04}", artifacts.len())
            };
            artifacts.push(record(id, kind, None, &relative, &fs::read(path)?)?);
        } else {
            bail!("release fixture surface contains a non-regular entry");
        }
    }
    Ok(())
}

fn record(
    id: String,
    kind: ArtifactKind,
    platform: Option<Platform>,
    path: &str,
    bytes: &[u8],
) -> Result<ArtifactRecord> {
    Ok(ArtifactRecord {
        id,
        kind,
        platform,
        system_variant: None,
        image: None,
        path: BundlePath::parse(path)?,
        size_bytes: u64::try_from(bytes.len())?,
        sha256: Sha256Digest::of_bytes(bytes),
        media_type: "application/octet-stream".into(),
        compression: Compression::None,
        derivation: None,
        output: None,
        store_path: None,
        nar_hash: None,
        relationships: Vec::new(),
    })
}

fn write_journal(path: PathBuf, plan: Sha256Digest, manifest: Sha256Digest) -> Result<()> {
    // Only the global build lifecycle is prepared; every destination entry is
    // appended by the `aos maintain release step` commands under test.
    let mut entries: Vec<JournalEntry> = Vec::new();
    for state in [
        ReleaseState::Planned,
        ReleaseState::Built,
        ReleaseState::Finalized,
    ] {
        let prior = entries.last();
        entries.push(JournalEntry {
            schema_version: aos_release_format::RELEASE_JOURNAL_ENTRY.into(),
            sequence: u64::try_from(entries.len() + 1)?,
            previous_entry_digest: prior.map(JournalEntry::digest).transpose()?,
            plan_digest: plan,
            manifest_digest: (state >= ReleaseState::Finalized).then_some(manifest),
            prior_state: prior.map(|entry| entry.new_state),
            new_state: state,
            destination: None,
            operation_ids: vec![format!("fleet-{state:?}").to_ascii_lowercase()],
            attachments: Vec::new(),
            recorded_at: TIME.into(),
        });
    }
    let mut bytes = Vec::new();
    for entry in entries {
        bytes.extend(canonical::to_vec(&entry)?);
        bytes.push(b'\n');
    }
    write_new(path, &bytes)
}

fn package_id(platform: Platform) -> String {
    format!("package/fleet-package/{platform}")
}

fn narinfo_id(platform: Platform) -> String {
    format!("narinfo/fleet-package/{platform}")
}

fn fixture_narinfo(platform: Platform, nar_bytes: &[u8]) -> Result<String> {
    let digest = Sha256Digest::of_bytes(nar_bytes).to_string();
    let store_path = fixture_store_path(platform);
    let mut secret = [0_u8; 64];
    secret[..RELEASE_SEED.len()].copy_from_slice(&RELEASE_SEED);
    let encoded = base64::engine::general_purpose::STANDARD.encode(secret);
    let signer = NarInfoSigner::from_key_content(&format!("fleet-cache-v1:{encoded}"))?;

    render_static_narinfo(
        &StaticNarInfoInput {
            store_path: &store_path,
            nar_hash: &digest,
            nar_size: u64::try_from(nar_bytes.len())?,
            references: &[],
            deriver: None,
            signatures: &[],
            file_hash: &digest,
            file_size: u64::try_from(nar_bytes.len())?,
            compression: NarCompression::None,
        },
        "/nix/store",
        Some(&signer),
    )
}

fn fixture_nar_url(platform: Platform, nar_bytes: &[u8]) -> Result<String> {
    let digest = Sha256Digest::of_bytes(nar_bytes).to_string();
    nar_url(&fixture_store_path(platform), &digest, NarCompression::None)
}

fn fixture_store_hash(platform: Platform) -> &'static str {
    match platform {
        Platform::X86_64Linux => "00000000000000000000000000000001",
        Platform::Aarch64Linux => "00000000000000000000000000000002",
        Platform::X86_64Darwin => "00000000000000000000000000000003",
        Platform::Aarch64Darwin => "00000000000000000000000000000004",
    }
}

fn fixture_store_path(platform: Platform) -> String {
    format!(
        "/nix/store/{}-release-fleet-{platform}",
        fixture_store_hash(platform)
    )
}
