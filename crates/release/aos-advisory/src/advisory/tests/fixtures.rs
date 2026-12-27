//! Shared temporary repository and release fixtures for advisory unit tests.

use super::*;

pub(super) struct AdvisoryFixture {
    _temp: tempfile::TempDir,
    pub(super) root: PathBuf,
    pub(super) patch_hash: String,
}

impl AdvisoryFixture {
    pub(super) fn new() -> Result<Self> {
        let temp = tempfile::TempDir::new()?;
        let root = temp.path().to_path_buf();
        fs::create_dir_all(root.join("security/advisories"))?;
        fs::create_dir_all(root.join("pkgs/networking"))?;
        fs::create_dir_all(root.join("crates"))?;

        let patch_bytes =
            b"--- a/src/transport.c\n+++ b/src/transport.c\n@@ -1 +1 @@\n-old\n+new\n";
        let patch_hash = hex::encode(Sha256::digest(patch_bytes));
        fs::write(root.join("pkgs/networking/libssh2-fix.patch"), patch_bytes)?;
        fs::write(
            root.join("pkgs/networking/libssh2.nix"),
            format!(
                "let\n  version = \"1.11.1\";\n  backports = [\n    {{\n      identity = \"aos/fix-1\";\n      file = ./libssh2-fix.patch;\n      sha256 = \"{patch_hash}\";\n    }}\n  ];\nin version\n"
            ),
        )?;
        fs::write(
            root.join("crates/Cargo.lock"),
            "version = 4\n\n[[package]]\nname = \"libgit2-sys\"\nversion = \"0.18.8+1.9.7\"\n",
        )?;

        let fixture = Self {
            _temp: temp,
            root,
            patch_hash,
        };
        fixture.write_snapshot("2026-10-22", Vec::new())?;
        fixture.write_exceptions(vec![AdvisoryExceptionFile {
            id: "RUSTSEC-2023-0071".to_string(),
            component: "rsa@0.9.10".to_string(),
            owner: "Hub maintainers".to_string(),
            reason: "Upstream fix unavailable".to_string(),
            remediation: "Migrate off RSA".to_string(),
            expires_on: "2026-12-15".to_string(),
        }])?;
        fixture.write_inventory(&fixture.patch_hash)?;
        Ok(fixture)
    }

    pub(super) fn write_snapshot(
        &self,
        generated_on: &str,
        native_findings: Vec<NativeFindingFile>,
    ) -> Result<()> {
        let snapshot = AdvisorySnapshotFile {
            schema: SNAPSHOT_SCHEMA.to_string(),
            generated_on: generated_on.to_string(),
            maximum_age_days: 31,
            rustsec_revision: "640bf5a9f06e66d8721e8772766531fe77c8630d".to_string(),
            native_findings,
        };
        fs::write(
            self.root.join(SNAPSHOT_REL_PATH),
            serde_json::to_vec_pretty(&snapshot)?,
        )?;
        Ok(())
    }

    pub(super) fn write_exceptions(&self, exceptions: Vec<AdvisoryExceptionFile>) -> Result<()> {
        let file = AdvisoryExceptionsFile {
            schema: EXCEPTIONS_SCHEMA.to_string(),
            exceptions,
        };
        fs::write(
            self.root.join(EXCEPTIONS_REL_PATH),
            serde_json::to_vec_pretty(&file)?,
        )?;
        Ok(())
    }

    pub(super) fn write_inventory(&self, patch_hash: &str) -> Result<()> {
        let inventory = NativeInventoryFile {
            schema: NATIVE_INVENTORY_SCHEMA.to_string(),
            components: vec![
                NativeComponentFile {
                    name: "libssh2".to_string(),
                    version: "1.11.1".to_string(),
                    kind: "nix-literal".to_string(),
                    path: Some("pkgs/networking/libssh2.nix".to_string()),
                    field: Some("version".to_string()),
                    occurrence: None,
                    lock: None,
                    package: None,
                    package_version: None,
                    patches: vec![NativePatchFile {
                        identity: "aos/fix-1".to_string(),
                        path: Some("pkgs/networking/libssh2-fix.patch".to_string()),
                        sha256: patch_hash.to_string(),
                    }],
                },
                NativeComponentFile {
                    name: "libgit2".to_string(),
                    version: "1.9.7".to_string(),
                    kind: "cargo-package".to_string(),
                    path: None,
                    field: None,
                    occurrence: None,
                    lock: Some("crates/Cargo.lock".to_string()),
                    package: Some("libgit2-sys".to_string()),
                    package_version: Some("0.18.8+1.9.7".to_string()),
                    patches: Vec::new(),
                },
            ],
        };
        fs::write(
            self.root.join(NATIVE_INVENTORY_REL_PATH),
            serde_json::to_vec_pretty(&inventory)?,
        )?;
        Ok(())
    }
}

pub(super) fn test_plan_and_sbom(
    dir: &Path,
    registry: &str,
) -> Result<(PathBuf, PathBuf, Sha256Digest, Sha256Digest)> {
    let oid = "1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef".to_string();
    let d = |label: &str| Sha256Digest::of_bytes(label.as_bytes());
    let planned = |ids: &[String]| PlannedArtifactSet {
        artifacts: ids
            .iter()
            .map(|id| PlannedArtifact {
                id: id.clone(),
                derivation: None,
                output: None,
                store_path: None,
                source_store_paths: Vec::new(),
            })
            .collect(),
    };
    let package_cells: Vec<PlatformCell<PlannedArtifactSet>> = Platform::ALL
        .into_iter()
        .map(|platform| {
            let ids = vec![format!("package/example/{platform}")];
            PlatformCell {
                platform,
                decision: MatrixCell::Artifact {
                    artifact: planned(&ids),
                },
            }
        })
        .collect();
    let image_cells: Vec<PlatformCell<PlannedArtifactSet>> = Platform::LINUX
        .into_iter()
        .map(|platform| {
            let ids = [
                "logical-disk",
                "raw",
                "qcow2",
                "vmdk",
                "vhd",
                "uki",
                "recovery-uki",
                "recovery-bundle",
                "metadata",
            ]
            .into_iter()
            .map(|kind| format!("image/server/{platform}/{kind}"))
            .collect::<Vec<_>>();
            PlatformCell {
                platform,
                decision: MatrixCell::Artifact {
                    artifact: planned(&ids),
                },
            }
        })
        .collect();

    let mut qualification = qualification_fixture::contract()?;
    qualification.package_rules = vec![PackageRule {
        name: "example".to_string(),
        role: aos_release_format::qualification::PackageRole::GeneralCatalog,
        inherit_dependency_obligations: true,
        execution: None,
    }];

    let is_main = registry == MAIN_REGISTRY;
    let release_class = if is_main {
        ReleaseClass::Stable
    } else {
        ReleaseClass::Edge
    };
    let version = if is_main {
        "2026.10.0".to_string()
    } else {
        "2026.10.0-dev.20261022.1".to_string()
    };
    let change_scope = if is_main {
        None
    } else {
        Some(ChangeScope {
            schema_version: CHANGE_SCOPE.to_string(),
            predecessor_manifest_digest: Some(d("predecessor")),
            image_affecting: false,
            container_affecting: true,
            changed_package_cells: vec![ChangedPackageCell {
                package: "example".to_string(),
                platform: Platform::X86_64Linux,
            }],
            reason: "fixture: one package cell changed".to_string(),
        })
    };
    let tier = registry_policy(registry)?.tier();
    let requested = qualification
        .destinations_for(tier)
        .filter(|cell| {
            if is_main {
                cell.channel == "candidate" || cell.channel == "stable"
            } else {
                cell.channel == "edge"
            }
        })
        .map(|cell| aos_release_format::plan::RequestedDestination {
            surface: cell.surface,
            channel: cell.channel.clone(),
            effective: None,
        })
        .collect::<Vec<_>>();
    let destinations = aos_release_format::plan::planned_destinations(
        &qualification,
        registry,
        &requested,
        change_scope.as_ref(),
    )?;
    let channel_tuf_role = if is_main {
        SignerRole::TufStable
    } else {
        SignerRole::TufEdge
    };
    let signers = [
        SignerRole::Registry,
        SignerRole::Cache,
        SignerRole::Provenance,
        SignerRole::ReleaseEvidence,
        SignerRole::Qualification,
        SignerRole::TufRoot,
        SignerRole::TufTargets,
        channel_tuf_role,
        SignerRole::TufSnapshot,
        SignerRole::TufTimestamp,
        SignerRole::SecureBootDb,
        SignerRole::KernelModule,
        SignerRole::PcrPolicy,
        SignerRole::Channel,
    ]
    .into_iter()
    .map(|role| SignerRequirement {
        role,
        threshold: 1,
        key_ids: vec![format!("key-{role:?}").to_ascii_lowercase()],
        provider_revision: "provider-v1".to_string(),
    })
    .collect();
    let surfaces = vec![
        PlannedSurface {
            role: SurfaceRole::Staging,
            kind: SurfaceKind::Hub,
            origin: "https://aos.staging.andyl.org".to_string(),
            readback_origin: None,
            identity: "hub-staging-v1".to_string(),
        },
        PlannedSurface {
            role: SurfaceRole::Production,
            kind: SurfaceKind::Hub,
            origin: "https://aos.andyl.org".to_string(),
            readback_origin: None,
            identity: "hub-production-v1".to_string(),
        },
    ];

    let public_evidence_policy_digest = qualification.digest()?;
    let plan = ReleasePlan {
        schema_version: aos_release_format::RELEASE_PLAN.to_string(),
        qualification,
        qualification_predecessor: Some(
            aos_release_format::release_tests::QualificationPredecessor {
                registry: registry.to_string(),
                release_id: "preceding-snapshot".to_string(),
                manifest_digest: d("predecessor"),
            },
        ),
        release_id: format!("release-{version}"),
        version: version.clone(),
        release_class,
        registry: registry.to_string(),
        registry_tier: None,
        registry_base_commit: oid.clone(),
        registry_base_generation: 1,
        first_release: false,
        source: SourceIdentity {
            commit: oid.clone(),
            tree_digest: d("tree"),
            protected_branch: "master".to_string(),
            source_tag: format!("release/{version}"),
            contributor_authorization_digest: d("authorization"),
        },
        packages: vec![PackagePlan {
            platform_versions: BTreeMap::new(),
            name: "example".to_string(),
            publication: Some(PackagePublicationMetadata {
                output_packages: BTreeMap::new(),
                version: "1.0.0".to_string(),
                description: "Example package".to_string(),
                homepage: None,
                license_expression: "Apache-2.0".to_string(),
                maintainers: vec!["Maintainer".to_string()],
            }),
            platforms: package_cells,
        }],
        images: vec![ImagePlan {
            system_variant: "server".to_string(),
            platforms: image_cells,
        }],
        containers: Vec::new(),
        signers,
        surfaces,
        destinations,
        change_scope,
        profile_overrides: Vec::new(),
        retention: RetentionPolicy {
            policy_id: "retention-v1".to_string(),
            policy_digest: d("retention"),
            require_corresponding_source: true,
        },
        public_evidence_policy_digest,
        restricted_operator_policy_digest: d("operator-policy"),
    };
    plan.validate()?;
    let plan_bytes = canonical::to_vec(&plan)?;
    let plan_digest = Sha256Digest::of_bytes(&plan_bytes);
    let plan_path = dir.join("plan.json");
    fs::write(&plan_path, &plan_bytes)?;

    let report = aos_release_format::build::BuildReportV1 {
        schema_version: BUILD_REPORT_V1.to_string(),
        plan_digest,
        source_commit: oid,
        outputs: vec![BuildOutputEvidence {
            id: "package/example/x86_64-linux".to_string(),
            package: "example".to_string(),
            version: "1.0.0".to_string(),
            license_expression: "Apache-2.0".to_string(),
            source_store_paths: Vec::new(),
            platform: Platform::X86_64Linux,
            derivation: "/nix/store/22222222222222222222222222222222-example.drv".to_string(),
            output: "out".to_string(),
            store_path: "/nix/store/11111111111111111111111111111111-example".to_string(),
            nar_hash: format!("sha256:{}", "a".repeat(64)),
            nar_size: 128,
            closure_size: 128,
            references: Vec::new(),
            reproducibility: ReproducibilityResult::Reproduced,
        }],
        sources: Vec::new(),
        completed_at: "2026-10-22T00:00:00Z".to_string(),
    };
    let sbom = SpdxDocument::from_build(&report);
    sbom.validate()?;
    let sbom_bytes = canonical::to_vec(&sbom)?;
    let sbom_digest = Sha256Digest::of_bytes(&sbom_bytes);
    let sbom_path = dir.join("sbom.spdx.json");
    fs::write(&sbom_path, &sbom_bytes)?;

    Ok((plan_path, sbom_path, plan_digest, sbom_digest))
}
