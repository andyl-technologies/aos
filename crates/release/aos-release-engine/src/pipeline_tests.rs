//! End-to-end regression test exercising native companions and retained source
//! artifacts across `prepare-registry` -> `finalize-registry` ->
//! `finalize-cache` (entry verification) -> `assemble` -> `finalize` -> `verify`.

use std::collections::BTreeMap;
use std::fs;
use std::io::Write as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context as _, Result, bail};
use aos_cli_ui::output::Printer;
use aos_nar::cache::{NarCompression, NarInfoSigner, nar_url};
use aos_nar::info::{self, NarInfo};
use aos_registry_authoring::registry::release::{
    RegistryCommitIdentity, RegistryEntryAuthor, RegistryGitSignature, RegistryGitSigningRequest,
    RegistryObjectSigner,
};
use aos_registry_authoring::registry::tuf::{
    MetadataSigningIdentity, MetadataSigningRequest, RegistryMetadataSigner,
};
use aos_registry_authoring::security::sign_payload_signature;
use aos_registry_authoring::sshkey::Ed25519Keypair;
use aos_registry_format::release::RegistryReleaseEntry;
use aos_registry_format::tuf::REGISTRY_METADATA_SIGNATURE_NAMESPACE;
use aos_release_format::advisory::{
    ADVISORY_DISPOSITION_V1, AdvisoryDispositionV1, AdvisorySource,
};
use aos_release_format::artifact::{ArtifactKind, ArtifactRelation};
use aos_release_format::build::{
    BUILD_REPORT_V1, BuildOutputEvidence, BuildReportV1, BuildSourceEvidence, ReproducibilityResult,
};
use aos_release_format::canonical;
use aos_release_format::digest::Sha256Digest;
use aos_release_format::inventory::PackagePublicationMetadata;
use aos_release_format::manifest::ReleaseManifestV1;
use aos_release_format::multiparty::{SIGNATURE_SHARE_V1, SignatureShareV1, SigningRequestV1};
use aos_release_format::plan::{
    ImagePlan, PackagePlan, PlannedArtifact, PlannedArtifactSet, PlannedSurface, PlatformCell,
    ReleaseClass, ReleasePlan, RequestedDestination, RetentionPolicy, SourceIdentity, SurfaceKind,
    SurfaceRole, planned_destinations,
};
use aos_release_format::platform::{MatrixCell, Platform};
use aos_release_format::qualification::change_scope::{
    CHANGE_SCOPE, ChangeScope, ChangedPackageCell,
};
use aos_release_format::sbom::SpdxDocument;
use aos_release_format::signing::{
    SignatureAlgorithm, SignatureResponse, SignerRequirement, SignerRole,
};
use aos_release_format::state::{JournalEntry, ReleaseState};
use base64::Engine as _;
use ed25519_dalek::{Signer as _, SigningKey};

use crate::options::{ReleaseAssembleArgs, ReleaseFinalizeArgs, ReleaseVerifyArgs};
use crate::{assemble, finalize, finalize_cache, finalize_registry, sign_share, verify, workflow};

const REGISTRY_NAME: &str = "andyl/experimental";
const AUTHORING_REGISTRY: &str = "andyl-experimental";
const RELEASE_VERSION: &str = "2026.9.0-dev.20261221.1";
const RELEASE_ID: &str = "release-2026.9.0-dev.20261221.1";
const PROVIDER_REVISION: &str = "provider-v1";

const SOURCE_STORE_PATH: &str = "/nix/store/11111111111111111111111111111111-example-source";
const OUT_STORE_PATH: &str = "/nix/store/22222222222222222222222222222222-example-1.0.0";
const DEPLOY_STORE_PATH: &str = "/nix/store/33333333333333333333333333333333-example-deployment";
const DOCS_STORE_PATH: &str = "/nix/store/44444444444444444444444444444444-example-docs";
const QUAL_STORE_PATH: &str = "/nix/store/55555555555555555555555555555555-example-qualification";

struct SshTestSigner {
    key_id: String,
    key_path: PathBuf,
    trust_line: String,
}

impl SshTestSigner {
    fn create(dir: &Path, key_id: &str, seed: [u8; 32]) -> Result<Self> {
        let keypair = Ed25519Keypair::from_seed(seed);
        let key_path = dir.join(format!("{key_id}.key"));
        fs::write(&key_path, keypair.to_openssh_private_key(key_id))?;
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600))?;
        let trust_line = format!(
            "{AUTHORING_REGISTRY}:Ed25519:{}",
            keypair.public_key_base64()
        );
        Ok(Self {
            key_id: key_id.to_owned(),
            key_path,
            trust_line,
        })
    }
}

#[async_trait::async_trait]
impl RegistryMetadataSigner for SshTestSigner {
    fn signing_identities(&self) -> Vec<MetadataSigningIdentity> {
        vec![MetadataSigningIdentity {
            key_id: self.key_id.clone(),
            key: self.trust_line.clone(),
            role_key: true,
        }]
    }

    async fn sign_metadata(&mut self, request: MetadataSigningRequest) -> Result<String> {
        sign_payload_signature(
            &self.key_path,
            REGISTRY_METADATA_SIGNATURE_NAMESPACE,
            &request.payload,
        )
    }
}

#[async_trait::async_trait]
impl RegistryObjectSigner for SshTestSigner {
    async fn sign_git_object(
        &mut self,
        request: RegistryGitSigningRequest,
    ) -> Result<RegistryGitSignature> {
        let armored_signature = sign_payload_signature(&self.key_path, "git", &request.payload)?;
        Ok(RegistryGitSignature {
            kind: request.kind,
            payload_digest: request.payload_digest,
            key_id: self.key_id.clone(),
            provider_operation_id: format!("op-git-{}", self.key_id),
            armored_signature,
        })
    }
}

/// Deterministic in-test entry author that writes `packages/e/example.toml`
/// with primary output + native companion `named_outputs`, mirroring
/// `CanonicalRegistryEntryAuthor` without requiring a live Nix store daemon.
struct NativeCompanionTestAuthor {
    nar_hashes: BTreeMap<String, (String, u64)>,
}

#[async_trait::async_trait]
impl RegistryEntryAuthor for NativeCompanionTestAuthor {
    async fn author_entry(
        &mut self,
        isolated_registry: &Path,
        entry: &RegistryReleaseEntry,
    ) -> Result<()> {
        let package_dir = isolated_registry.join("packages/e");
        fs::create_dir_all(&package_dir)?;
        let package_toml = package_dir.join(format!("{}.toml", entry.name));

        if entry.output == "out" {
            let (out_hash, out_size) = self
                .nar_hashes
                .get(&entry.store_path)
                .context("missing primary NAR identity")?;
            let (src_hash, _) = self
                .nar_hashes
                .get(SOURCE_STORE_PATH)
                .context("missing source NAR identity")?;
            fs::write(
                &package_toml,
                format!(
                    r#"[package]
name = "{}"
description = "Example native package with companions"
license = "Apache-2.0"
maintainer = "AOS test"

[[versions]]
version = "{}"

[versions.platforms.{}]
store_path = "{}"
nar_hash = "{out_hash}"
nar_size = {out_size}
closure_size = {out_size}
source_drv = "{SOURCE_STORE_PATH}"
source_nar_hash = "{src_hash}"
references = []
"#,
                    entry.name, entry.version, entry.platform, entry.store_path
                ),
            )?;
            return Ok(());
        }

        let mut current = fs::read_to_string(&package_toml)?;
        let section = format!("[versions.platforms.{}.named_outputs]\n", entry.platform);
        if !current.contains(&section) {
            current.push('\n');
            current.push_str(&section);
        }
        current.push_str(&format!(
            "{} = {{ store_path = \"{}\" }}\n",
            entry.output, entry.store_path
        ));
        fs::write(&package_toml, current)?;
        Ok(())
    }
}

fn git_stdout(dir: &Path, args: &[&str]) -> Result<String> {
    let output = Command::new("git")
        .current_dir(dir)
        .args(args)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .output()
        .with_context(|| format!("running git {:?}", args))?;
    if !output.status.success() {
        bail!(
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&output.stderr)
        );
    }
    Ok(String::from_utf8(output.stdout)?.trim().to_owned())
}

fn init_source_registry(dir: &Path, signer: &SshTestSigner) -> Result<String> {
    fs::create_dir_all(dir)?;
    git_stdout(dir, &["init", "--object-format=sha256", "-b", "main"])?;
    git_stdout(dir, &["config", "user.name", "AOS Test"])?;
    git_stdout(dir, &["config", "user.email", "test@aos.example"])?;
    git_stdout(dir, &["config", "commit.gpgsign", "false"])?;
    fs::write(
        dir.join("registry.toml"),
        format!(
            r#"[registry]
name = "{AUTHORING_REGISTRY}"
description = "Native companion pipeline test registry"

[caches]
endpoint = "https://cache.aos.example"
"#
        ),
    )?;
    fs::write(dir.join(".gitattributes"), "* text eol=lf\n")?;
    fs::write(
        dir.join("keys.toml"),
        format!(
            r#"schema = 1

[[keys]]
id = "{}"
key = "{}"
"#,
            signer.key_id, signer.trust_line
        ),
    )?;
    git_stdout(
        dir,
        &["add", "registry.toml", ".gitattributes", "keys.toml"],
    )?;
    git_stdout(dir, &["commit", "-m", "initial registry root"])?;
    git_stdout(dir, &["rev-parse", "HEAD"])
}

fn write_signed_nar_entry(
    cache_dir: &Path,
    store_path: &str,
    nar_bytes: &[u8],
    signer: &NarInfoSigner,
) -> Result<(String, u64)> {
    let mut encoder = zstd::stream::write::Encoder::new(Vec::new(), 3)?;
    encoder.write_all(nar_bytes)?;
    let compressed = encoder.finish()?;

    let nar_hash = Sha256Digest::of_bytes(nar_bytes).to_string();
    let nar_size = u64::try_from(nar_bytes.len())?;
    let file_hash = Sha256Digest::of_bytes(&compressed).to_string();
    let url = nar_url(store_path, &file_hash, NarCompression::Zstd)?;
    let nar_path = cache_dir.join(&url);
    fs::create_dir_all(nar_path.parent().context("nar path has no parent")?)?;
    fs::write(&nar_path, &compressed)?;

    let mut narinfo = NarInfo {
        store_path: store_path.to_owned(),
        url,
        compression: "zstd".to_owned(),
        file_hash: Some(file_hash),
        file_size: Some(u64::try_from(compressed.len())?),
        nar_hash: nar_hash.clone(),
        nar_size,
        references: Vec::new(),
        deriver: None,
        signatures: Vec::new(),
    };
    let fingerprint =
        NarInfoSigner::fingerprint(store_path, &nar_hash, i64::try_from(nar_size)?, &[]);
    narinfo.signatures.push(
        signer
            .sign(&fingerprint)
            .context("signing narinfo fingerprint")?,
    );
    let narinfo_name = format!("{}.narinfo", info::store_hash(store_path));
    fs::write(cache_dir.join(narinfo_name), info::format(&narinfo))?;
    Ok((nar_hash, nar_size))
}

fn sign_manifest_share(
    key_id: &str,
    signing_key: &SigningKey,
    verification_identity: &str,
    request: &SigningRequestV1,
    nonce_byte: u8,
) -> Result<SignatureShareV1> {
    let nonce = format!("{nonce_byte:02x}").repeat(32);
    let signer_request =
        request.build_signer_request(key_id, format!("op-{key_id}-{nonce_byte}"), nonce)?;
    let digest = signer_request.digest()?;
    let sig_b64 = base64::engine::general_purpose::STANDARD
        .encode(signing_key.sign(digest.as_bytes()).to_bytes());
    let signer_response = SignatureResponse {
        schema_version: "aos.release.signature-response/v1".to_owned(),
        request_digest: digest,
        role: signer_request.role,
        key_id: key_id.to_owned(),
        provider_revision: signer_request.provider_revision.clone(),
        algorithm: SignatureAlgorithm::Ed25519,
        provider_operation_id: format!("provider-op-{key_id}-{nonce_byte}"),
        verification_identity: verification_identity.to_owned(),
        verification_material_digest: Sha256Digest::of_bytes(
            signing_key.verifying_key().to_bytes(),
        ),
        output_digest: None,
        signature_base64: sig_b64.clone(),
    };
    Ok(SignatureShareV1 {
        schema_version: SIGNATURE_SHARE_V1.to_owned(),
        request_digest: request.digest()?,
        artifact_kind: request.artifact_kind,
        role: request.role,
        key_id: key_id.to_owned(),
        verification_identity: verification_identity.to_owned(),
        provider_revision: request.provider_revision.clone(),
        signature_base64: sig_b64,
        signer_request,
        signer_response,
        signed_at: "2026-12-21T01:00:00Z".to_owned(),
    })
}

#[tokio::test]
async fn native_companions_and_source_identity_flow_end_to_end() -> Result<()> {
    let workspace = tempfile::tempdir()?;
    let root = workspace.path();
    let printer = Printer::new(0, true, false);

    // 1. Create keys and source registry at a real SHA-256 base commit.
    let keys_dir = root.join("keys");
    fs::create_dir_all(&keys_dir)?;
    let mut registry_signer = SshTestSigner::create(&keys_dir, "registry-1", [31_u8; 32])?;
    let source_registry = root.join("source-registry");
    let base_commit = init_source_registry(&source_registry, &registry_signer)?;

    let cache_seed = [41_u8; 32];
    let cache_signing_key = SigningKey::from_bytes(&cache_seed);
    let cache_nar_signer = NarInfoSigner::from_key_content(&format!(
        "cache-1:{}",
        base64::engine::general_purpose::STANDARD.encode(cache_seed)
    ))?;
    let cache_pub_path = keys_dir.join("cache-1.pub");
    fs::write(
        &cache_pub_path,
        format!(
            "cache-1:{}\n",
            base64::engine::general_purpose::STANDARD
                .encode(cache_signing_key.verifying_key().to_bytes())
        ),
    )?;

    let evidence_signing_key = SigningKey::from_bytes(&[51_u8; 32]);
    let evidence_pub_path = keys_dir.join("evidence-1.pub");
    fs::write(
        &evidence_pub_path,
        base64::engine::general_purpose::STANDARD
            .encode(evidence_signing_key.verifying_key().to_bytes()),
    )?;

    // 2. Build a signed static cache covering the primary output, all three
    //    native companions (whose Nix derivation output is "out"), and the
    //    retained corresponding source store path.
    let cache_dir = root.join("cache");
    fs::create_dir_all(&cache_dir)?;
    fs::write(
        cache_dir.join("nix-cache-info"),
        b"StoreDir: /nix/store\nWantMassQuery: 1\nPriority: 40\n",
    )?;
    let mut nar_hashes = BTreeMap::new();
    for (store_path, payload) in [
        (SOURCE_STORE_PATH, b"example-source-tarball-nar".as_slice()),
        (OUT_STORE_PATH, b"example-binary-out-nar".as_slice()),
        (
            DEPLOY_STORE_PATH,
            b"example-deployment-envelope-nar".as_slice(),
        ),
        (DOCS_STORE_PATH, b"example-documentation-nar".as_slice()),
        (QUAL_STORE_PATH, b"example-qualification-nar".as_slice()),
    ] {
        let identity = write_signed_nar_entry(&cache_dir, store_path, payload, &cache_nar_signer)?;
        nar_hashes.insert(store_path.to_owned(), identity);
    }

    // 3. Construct canonical plan, build report, SBOM, advisory disposition, and auth.
    let authorization_bytes = br#"{"authorized":true}"#;
    let authorization_path = root.join("contributor-authorization.json");
    fs::write(&authorization_path, authorization_bytes)?;

    let mut contract = workflow::testing::contract()?;
    contract.package_rules.retain(|rule| rule.name == "example");
    if contract.package_rules.is_empty() {
        contract
            .package_rules
            .push(aos_release_format::qualification::PackageRule {
                name: "example".to_owned(),
                role: aos_release_format::qualification::PackageRole::GeneralCatalog,
                inherit_dependency_obligations: true,
                execution: None,
            });
    }

    let make_output = |logical_output: &str,
                       store_path: &str|
     -> Result<(PlannedArtifact, BuildOutputEvidence)> {
        let id = format!("package/example/x86_64-linux/{logical_output}");
        let derivation = format!("{store_path}.drv");
        let (nar_hash, nar_size) = nar_hashes
            .get(store_path)
            .context("missing test NAR identity")?
            .clone();
        Ok((
            PlannedArtifact {
                id: id.clone(),
                derivation: Some(derivation.clone()),
                output: Some("out".to_owned()),
                store_path: Some(store_path.to_owned()),
                source_store_paths: vec![SOURCE_STORE_PATH.to_owned()],
            },
            BuildOutputEvidence {
                id,
                package: "example".to_owned(),
                version: "1.0.0".to_owned(),
                license_expression: "Apache-2.0".to_owned(),
                source_store_paths: vec![SOURCE_STORE_PATH.to_owned()],
                platform: Platform::X86_64Linux,
                derivation,
                output: "out".to_owned(),
                store_path: store_path.to_owned(),
                nar_hash,
                nar_size,
                closure_size: nar_size,
                references: Vec::new(),
                reproducibility: ReproducibilityResult::Reproduced,
            },
        ))
    };

    let (p_deploy, b_deploy) = make_output("deploymentArtifact", DEPLOY_STORE_PATH)?;
    let (p_docs, b_docs) = make_output("documentationArtifact", DOCS_STORE_PATH)?;
    let (p_out, b_out) = make_output("out", OUT_STORE_PATH)?;
    let (p_qual, b_qual) = make_output("qualificationArtifact", QUAL_STORE_PATH)?;

    let platforms = Platform::ALL
        .into_iter()
        .map(|platform| PlatformCell {
            platform,
            decision: if platform == Platform::X86_64Linux {
                MatrixCell::Artifact {
                    artifact: PlannedArtifactSet {
                        artifacts: vec![
                            p_deploy.clone(),
                            p_docs.clone(),
                            p_out.clone(),
                            p_qual.clone(),
                        ],
                    },
                }
            } else {
                MatrixCell::NotApplicable {
                    rule: "package-host-constraint/v1".to_owned(),
                    reason: "test fixture targets x86_64-linux".to_owned(),
                }
            },
        })
        .collect();

    let signers = [
        (SignerRole::Registry, "registry-1"),
        (SignerRole::Cache, "cache-1"),
        (SignerRole::Provenance, "provenance-1"),
        (SignerRole::ReleaseEvidence, "evidence-1"),
        (SignerRole::Qualification, "qualification-1"),
        (SignerRole::Channel, "channel-1"),
        (SignerRole::SurfaceReceipt, "receipt-1"),
        (SignerRole::TufRoot, "tuf-root-1"),
        (SignerRole::TufTargets, "tuf-targets-1"),
        (SignerRole::TufEdge, "tuf-edge-1"),
        (SignerRole::TufSnapshot, "tuf-snapshot-1"),
        (SignerRole::TufTimestamp, "tuf-timestamp-1"),
    ]
    .into_iter()
    .map(|(role, key_id)| SignerRequirement {
        role,
        threshold: 1,
        key_ids: vec![key_id.to_owned()],
        provider_revision: PROVIDER_REVISION.to_owned(),
    })
    .collect();

    let predecessor_digest = Sha256Digest::of_bytes(b"predecessor-manifest");
    let change_scope = ChangeScope {
        schema_version: CHANGE_SCOPE.to_owned(),
        predecessor_manifest_digest: Some(predecessor_digest),
        image_affecting: false,
        container_affecting: false,
        changed_package_cells: vec![ChangedPackageCell {
            package: "example".to_owned(),
            platform: Platform::X86_64Linux,
        }],
        reason: "native companion end-to-end test".to_owned(),
    };
    let requested =
        [SurfaceRole::Staging, SurfaceRole::Production].map(|surface| RequestedDestination {
            surface,
            channel: "edge".to_owned(),
            effective: None,
        });
    let destinations =
        planned_destinations(&contract, REGISTRY_NAME, &requested, Some(&change_scope))?;
    let contract_digest = contract.digest()?;

    let plan = ReleasePlan {
        schema_version: aos_release_format::RELEASE_PLAN.to_owned(),
        qualification: contract,
        qualification_predecessor: Some(
            aos_release_format::release_tests::QualificationPredecessor {
                registry: REGISTRY_NAME.to_owned(),
                release_id: "release-2026.9.0-dev.20261220.1".to_owned(),
                manifest_digest: Sha256Digest::of_bytes(b"predecessor-manifest"),
            },
        ),
        release_id: RELEASE_ID.to_owned(),
        version: RELEASE_VERSION.to_owned(),
        release_class: ReleaseClass::Edge,
        registry: REGISTRY_NAME.to_owned(),
        registry_tier: None,
        registry_base_commit: base_commit,
        registry_base_generation: 0,
        first_release: false,
        source: SourceIdentity {
            commit: "a".repeat(40),
            tree_digest: Sha256Digest::of_bytes(b"tree"),
            protected_branch: "master".to_owned(),
            source_tag: format!("release/{RELEASE_VERSION}"),
            contributor_authorization_digest: Sha256Digest::of_bytes(authorization_bytes),
        },
        packages: vec![PackagePlan {
            name: "example".to_owned(),
            publication: Some(PackagePublicationMetadata {
                output_packages: BTreeMap::new(),
                version: "1.0.0".to_owned(),
                description: "Example native package with companions".to_owned(),
                homepage: None,
                license_expression: "Apache-2.0".to_owned(),
                maintainers: vec!["AOS test".to_owned()],
            }),
            platform_versions: BTreeMap::new(),
            platforms,
        }],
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
                identity: "staging-test".to_owned(),
            },
            PlannedSurface {
                role: SurfaceRole::Production,
                kind: SurfaceKind::Static,
                origin: "file:///tmp/production".to_owned(),
                readback_origin: None,
                identity: "production-test".to_owned(),
            },
        ],
        destinations,
        change_scope: Some(change_scope),
        profile_overrides: Vec::new(),
        retention: RetentionPolicy {
            policy_id: "retention-test".to_owned(),
            policy_digest: Sha256Digest::of_bytes(b"retention"),
            require_corresponding_source: true,
        },
        public_evidence_policy_digest: contract_digest,
        restricted_operator_policy_digest: Sha256Digest::of_bytes(b"operator"),
    };
    plan.validate()?;

    let plan_bytes = canonical::to_vec(&plan)?;
    let plan_digest = Sha256Digest::of_bytes(&plan_bytes);
    let plan_path = root.join("plan.json");
    fs::write(&plan_path, &plan_bytes)?;

    let (src_nar_hash, src_nar_size) = nar_hashes[SOURCE_STORE_PATH].clone();
    let report = BuildReportV1 {
        schema_version: BUILD_REPORT_V1.to_owned(),
        plan_digest,
        source_commit: plan.source.commit.clone(),
        outputs: vec![b_deploy, b_docs, b_out, b_qual],
        sources: vec![BuildSourceEvidence {
            store_path: SOURCE_STORE_PATH.to_owned(),
            nar_hash: src_nar_hash,
            nar_size: src_nar_size,
        }],
        completed_at: "2026-12-21T00:10:00Z".to_owned(),
    };
    report.validate(&plan, plan_digest)?;
    let report_bytes = canonical::to_vec(&report)?;
    let report_path = root.join("build-report.json");
    fs::write(&report_path, &report_bytes)?;

    let sbom = SpdxDocument::from_build(&report);
    let sbom_bytes = canonical::to_vec(&sbom)?;
    let sbom_path = root.join("sbom.spdx.json");
    fs::write(&sbom_path, &sbom_bytes)?;

    let advisory = AdvisoryDispositionV1 {
        schema_version: ADVISORY_DISPOSITION_V1.to_owned(),
        plan_digest,
        sbom_digest: Sha256Digest::of_bytes(&sbom_bytes),
        reviewed_at: "2026-12-21T00:15:00Z".to_owned(),
        authority_id: "release-security-review".to_owned(),
        sources: vec![AdvisorySource {
            name: "osv".to_owned(),
            snapshot: "sha256:0".to_owned(),
        }],
        unresolved_advisories: Vec::new(),
    };
    let advisory_path = root.join("advisory-disposition.json");
    fs::write(&advisory_path, canonical::to_vec(&advisory)?)?;

    // 4. Stage 1: prepare-registry (deriving entries via registry_entries::from_build).
    let intent = finalize_registry::registry_intent(&plan, &report, plan_digest)?;
    assert_eq!(intent.entries.len(), 4);
    let prepared_registry = root.join("registry-prepared");
    let mut author = NativeCompanionTestAuthor {
        nar_hashes: nar_hashes.clone(),
    };
    let (transaction, _prepared) = intent
        .prepare_with_metadata_signer(
            &source_registry,
            &prepared_registry,
            &mut author,
            None,
            &mut registry_signer,
        )
        .await?;
    finalize_registry::validate_transaction_binding(&transaction, &plan, &report, plan_digest)?;

    // 5. Stage 2: finalize-registry (signed commit + signed release tag + result.json).
    let verified_prepared = transaction.verify_prepared(&prepared_registry)?;
    let finalized_registry = verified_prepared
        .finalize(
            &RegistryCommitIdentity {
                name: "AOS Release".to_owned(),
                email: "release@aos.example".to_owned(),
                unix_seconds: 1_797_811_200,
                offset_minutes: 0,
            },
            &mut registry_signer,
        )
        .await?;
    let registry_result_path = root.join("registry-result.json");
    fs::write(
        &registry_result_path,
        canonical::to_vec(&finalized_registry)?,
    )?;

    // 6. Stage 3: finalize-cache entry verification against the finalized registry.
    finalize_cache::verify_build_entries(&prepared_registry, &plan.packages, &report)?;

    // 7. Stage 4: assemble payload and unsigned release-manifest-payload.json.
    let assembled_dir = root.join("assembled");
    assemble::run_with_image_assembler(
        &ReleaseAssembleArgs {
            plan: plan_path.clone(),
            build_report: report_path,
            sbom: sbom_path,
            contributor_authorization: authorization_path,
            advisory_disposition: advisory_path,
            cache: cache_dir,
            cache_key: format!("cache-1={}", cache_pub_path.display()),
            registry: prepared_registry,
            registry_result: registry_result_path,
            image_sets: Vec::new(),
            container: None,
            completed_at: "2026-12-21T00:20:00Z".to_owned(),
            output: assembled_dir.clone(),
        },
        &printer,
        |_plan, payload| {
            for platform in Platform::LINUX {
                payload.stage_synthetic_image_artifact(platform, "server")?;
            }
            Ok(())
        },
    )?;

    let manifest_payload_path = assembled_dir.join("release-manifest-payload.json");
    let manifest_bytes = fs::read(&manifest_payload_path)?;
    let manifest: ReleaseManifestV1 = canonical::from_slice(&manifest_bytes, "assembled manifest")?;
    manifest.validate(&plan)?;

    let source_artifact = manifest
        .artifacts
        .iter()
        .find(|artifact| artifact.kind == ArtifactKind::Source)
        .context("assembled manifest lacks ArtifactKind::Source")?;
    assert_eq!(
        source_artifact.store_path.as_deref(),
        Some(SOURCE_STORE_PATH)
    );
    assert!(source_artifact.derivation.is_none());
    assert!(source_artifact.output.is_none());
    assert!(source_artifact.nar_hash.is_some());

    for logical_output in [
        "out",
        "deploymentArtifact",
        "documentationArtifact",
        "qualificationArtifact",
    ] {
        let artifact_id = format!("package/example/x86_64-linux/{logical_output}");
        let record = manifest
            .artifacts
            .iter()
            .find(|artifact| artifact.id == artifact_id)
            .with_context(|| format!("assembled manifest lacks {artifact_id}"))?;
        assert_eq!(record.kind, ArtifactKind::PackageNar);
        assert_eq!(record.output.as_deref(), Some("out"));
        assert!(record.derivation.is_some());
        assert!(record.store_path.is_some());
        assert!(record.nar_hash.is_some());
        assert!(
            record.relationships.iter().any(|rel| {
                rel.relation == ArtifactRelation::CorrespondingSource
                    && rel.target == source_artifact.id
            }),
            "{artifact_id} must link CorrespondingSource to {}",
            source_artifact.id
        );
    }

    // 8. Stage 5: finalize (prepare-only signing request -> threshold share -> seal bundle).
    let planned_entry = JournalEntry {
        schema_version: aos_release_format::RELEASE_JOURNAL_ENTRY.to_owned(),
        sequence: 1,
        previous_entry_digest: None,
        plan_digest,
        manifest_digest: None,
        prior_state: None,
        new_state: ReleaseState::Planned,
        destination: None,
        operation_ids: vec!["release-plan".to_owned()],
        attachments: Vec::new(),
        recorded_at: "2026-12-21T00:00:00Z".to_owned(),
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
        operation_ids: vec!["release-build".to_owned()],
        attachments: Vec::new(),
        recorded_at: "2026-12-21T00:10:00Z".to_owned(),
    };
    let mut build_journal_bytes = Vec::new();
    build_journal_bytes.extend(canonical::to_vec(&planned_entry)?);
    build_journal_bytes.push(b'\n');
    build_journal_bytes.extend(canonical::to_vec(&built_entry)?);
    build_journal_bytes.push(b'\n');
    let build_journal_path = root.join("build-journal.jsonl");
    fs::write(&build_journal_path, build_journal_bytes)?;

    let signing_request_path = root.join("manifest-signing-request.json");
    finalize::run(
        &ReleaseFinalizeArgs {
            plan: plan_path.clone(),
            payload: assembled_dir.join("payload"),
            manifest_payload: manifest_payload_path.clone(),
            journal: build_journal_path.clone(),
            signing_keys: Vec::new(),
            verification_identities: Vec::new(),
            prepare_only: true,
            signature_shares: Vec::new(),
            signer_executable: None,
            signer_config: None,
            signer_timeout_seconds: 60,
            recorded_at: "2026-12-21T00:25:00Z".to_owned(),
            output: signing_request_path.clone(),
        },
        &printer,
    )
    .await?;

    let signing_request: SigningRequestV1 = canonical::from_slice(
        &fs::read(&signing_request_path)?,
        "manifest signing request",
    )?;
    let share = sign_manifest_share(
        "evidence-1",
        &evidence_signing_key,
        "slot-evidence-1",
        &signing_request,
        0x77,
    )?;
    let share_path = root.join("share-evidence-1.json");
    sign_share::write_new_canonical(&share_path, &share, "manifest share")?;

    let finalized_dir = root.join("finalized");
    finalize::run(
        &ReleaseFinalizeArgs {
            plan: plan_path,
            payload: assembled_dir.join("payload"),
            manifest_payload: manifest_payload_path,
            journal: build_journal_path,
            signing_keys: vec![format!("evidence-1={}", evidence_pub_path.display())],
            verification_identities: vec!["evidence-1=slot-evidence-1".to_owned()],
            prepare_only: false,
            signature_shares: vec![share_path],
            signer_executable: None,
            signer_config: None,
            signer_timeout_seconds: 60,
            recorded_at: "2026-12-21T00:30:00Z".to_owned(),
            output: finalized_dir.clone(),
        },
        &printer,
    )
    .await?;

    // 9. Stage 6: verify (bundle + finalized journal passes, and tampering fails closed).
    let bundle_dir = finalized_dir.join("bundle");
    let finalized_journal = finalized_dir.join("release-journal.jsonl");
    let trusted = vec![format!("evidence-1={}", evidence_pub_path.display())];
    let verified_journal_digest = verify::run_with_journal_digest(
        &ReleaseVerifyArgs {
            bundle: bundle_dir.clone(),
            trusted_keys: trusted.clone(),
            journal: Some(finalized_journal.clone()),
        },
        &printer,
    )?;
    assert_eq!(
        verified_journal_digest,
        Some(Sha256Digest::of_bytes(fs::read(&finalized_journal)?))
    );

    // Tampering with the retained Source artifact NAR must fail offline verification.
    let source_bundle_file = bundle_dir.join(source_artifact.path.as_str());
    let mut tampered = fs::read(&source_bundle_file)?;
    tampered.push(0xff);
    fs::remove_file(&source_bundle_file)?;
    fs::write(&source_bundle_file, tampered)?;
    let verify_err = verify::run_with_journal_digest(
        &ReleaseVerifyArgs {
            bundle: bundle_dir,
            trusted_keys: trusted,
            journal: Some(finalized_journal),
        },
        &printer,
    )
    .expect_err("tampered retained source artifact must fail closed in verify");
    assert!(
        verify_err.to_string().contains("identity mismatch"),
        "unexpected verify failure: {verify_err:#}"
    );
    Ok(())
}
