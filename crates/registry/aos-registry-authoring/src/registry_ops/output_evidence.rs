//! Output-specific native envelope measurements and signed publication evidence.
//!
//! Every selectable payload receives its own root digest, native companion
//! commitment, DSSE statement, and entry in the existing provenance hash chain.

use std::path::Path;

use anyhow::{Context as _, Result, ensure};
use aos_registry_format::manifest::parse_package_file;

use super::attestation::package_nar_root_digest;
use super::provenance::{
    PendingTransparencyRecord, PublishProvenanceArtifact,
    append_package_provenance_transparency_log, publish_provenance_ref,
    publish_provenance_statement, validate_external_provenance_signer,
};
use super::publish::BatchAuthoringContext;
use super::store_paths::{StoreQueries, first_letter};
use crate::provenance::{ProvenanceSigner, sign_statement_dsse_jsonl_external};
use aos_registry_format::consumer::{AttestationMeta, NativeArtifactMeta};

const MAX_PACKAGE_TOML_BYTES: usize = 4 * 1024 * 1024;

/// Updates exact output facts without copying another output's authority.
///
/// # Errors
/// Rejects missing or repeated coordinates, invalid native locators, malformed
/// metadata tables, and serialization failures.
pub(super) fn record_output_facts(
    existing: &str,
    name: &str,
    version: &str,
    platform: &str,
    output: &str,
    deployment: Option<&NativeArtifactMeta>,
    attestation: Option<&AttestationMeta>,
) -> Result<String> {
    let mut document: toml::Value = toml::from_str(existing)?;
    ensure!(
        document
            .get("package")
            .and_then(|value| value.get("name"))
            .and_then(toml::Value::as_str)
            == Some(name),
        "output evidence package mismatch"
    );
    let versions = document
        .get_mut("versions")
        .and_then(toml::Value::as_array_mut)
        .context("package lacks versions")?;
    let matches = versions
        .iter()
        .filter(|entry| entry.get("version").and_then(toml::Value::as_str) == Some(version))
        .count();
    ensure!(
        matches == 1,
        "output evidence requires one exact package version"
    );
    let entry = versions
        .iter_mut()
        .find(|entry| entry.get("version").and_then(toml::Value::as_str) == Some(version))
        .context("package version absent")?
        .get_mut("platforms")
        .and_then(|platforms| platforms.get_mut(platform))
        .context("package platform absent")?;
    let selected = if output == "out" {
        &mut *entry
    } else {
        entry
            .get_mut("named_outputs")
            .and_then(|outputs| outputs.get_mut(output))
            .context("named output absent")?
    };
    let table = selected
        .as_table_mut()
        .context("output metadata is not a table")?;
    if let Some(deployment) = deployment {
        deployment.validate()?;
        table.insert("deployment".into(), toml::Value::try_from(deployment)?);
    }
    if let Some(attestation) = attestation {
        if output == "out" {
            let facts = toml::Value::try_from(attestation)?;
            for field in [
                "root_digest",
                "root_hash",
                "root_hash_sig",
                "provenance",
                "measurement",
            ] {
                table.remove(field);
                if let Some(value) = facts.get(field) {
                    table.insert(field.into(), value.clone());
                }
            }
        } else {
            table.insert("attestation".into(), toml::Value::try_from(attestation)?);
        }
    }
    if attestation.is_some() {
        // Readers must reject unsupported evidence before selecting any output.
        super::metadata::record_feature_gate(
            entry
                .as_table_mut()
                .context("platform metadata is not a table")?,
            aos_registry_format::consumer::FEATURE_ATTESTATION_V1,
        )?;
    }
    Ok(toml::to_string_pretty(&document)?)
}

/// Registry directory and package output coordinate for signed output evidence.
pub(crate) struct OutputEvidenceTarget<'a> {
    pub directory: &'a Path,
    pub registry: &'a str,
    pub coordinate: crate::registry_ops::PackageCoordinate<'a>,
    pub output: &'a str,
}

/// Signs an output's exact native binding and appends its audit evidence.
///
/// # Errors
/// Rejects missing native companions, unavailable NARs, untrusted signers,
/// conflicting output identities, and failed statement or catalog writes.
pub(crate) async fn publish_output_evidence(
    target: &OutputEvidenceTarget<'_>,
    signer: &dyn ProvenanceSigner,
    store: &StoreQueries,
) -> Result<()> {
    let companion_output = if target.output == "out" {
        "deploymentArtifact".to_owned()
    } else {
        format!("deploymentArtifact.{}", target.output)
    };
    publish_output_evidence_with_batch(target, signer, store, &companion_output, None).await
}

/// Signs an output's exact native binding, deferring transparency-log chaining
/// into `batch` when authoring concurrently.
pub(crate) async fn publish_output_evidence_with_batch(
    target: &OutputEvidenceTarget<'_>,
    signer: &dyn ProvenanceSigner,
    store: &StoreQueries,
    companion_output: &str,
    batch: Option<&BatchAuthoringContext<'_>>,
) -> Result<()> {
    let OutputEvidenceTarget {
        directory,
        registry,
        coordinate:
            crate::registry_ops::PackageCoordinate {
                name,
                version,
                platform,
            },
        output,
    } = *target;
    if !batch.is_some_and(|ctx| ctx.signer_prevalidated) {
        validate_external_provenance_signer(directory, signer)?;
    }
    let catalog_path = directory
        .join("packages")
        .join(first_letter(name))
        .join(format!("{name}.toml"));
    let read_path = catalog_path.clone();
    let content = tokio::task::spawn_blocking(move || {
        aos_fs::read_regular_to_string(
            &read_path,
            aos_fs::RegularReadOptions::nofollow(MAX_PACKAGE_TOML_BYTES),
        )
        .with_context(|| format!("reading {}", read_path.display()))
    })
    .await
    .context("catalog reader worker panicked")??;
    let package = parse_package_file(&content)?;
    let entry = package
        .versions
        .iter()
        .find(|entry| entry.version == version)
        .and_then(|version| version.platforms.get(platform))
        .context("publication coordinate absent")?;
    let (payload, deployment) = if output == "out" {
        (&entry.store_path, entry.deployment.as_ref())
    } else {
        let selected = entry
            .named_outputs
            .get(output)
            .context("named output absent")?;
        (&selected.store_path, selected.deployment.as_ref())
    };
    let deployment = deployment.context("selectable output lacks its own native envelope")?;
    let (actual, bytes) = super::native_artifacts::inspect_native_artifact(
        store,
        &deployment.store_path,
        "deployment.json",
    )?;
    ensure!(
        &actual == deployment,
        "output envelope NAR identity differs from catalog commitment"
    );
    let envelope = aos_deployment_format::model::Envelope::decode(&bytes)?;
    ensure!(
        envelope.package.path == *payload
            && envelope.package.name == name
            && envelope.package.version == version
            && envelope.system == platform,
        "output envelope identity differs from signed publication"
    );
    let binding = aos_registry_format::measurement::native_package_binding_digest(
        deployment,
        entry.module_documentation.as_ref(),
        entry.qualification.as_ref(),
    )?;
    let info = store.introspect(payload)?;
    let source = store.introspect(&entry.source_drv)?;
    ensure!(
        aos_registry_format::store::canonical_digest_hex(&source.nar_hash)?
            == aos_registry_format::store::canonical_digest_hex(&entry.source_nar_hash)?,
        "publication source NAR differs from catalog commitment"
    );
    let root_digest = package_nar_root_digest(&info.nar_hash)?;
    let measurement = aos_registry_format::measurement::package_measurement_digest(
        name,
        version,
        &root_digest,
        &binding,
    );
    let provenance = publish_provenance_ref(name, platform, &measurement)?;
    let attestation = AttestationMeta {
        root_digest: Some(root_digest),
        measurement: Some(measurement),
        provenance: Some(provenance.clone()),
        ..AttestationMeta::default()
    };
    let statement = publish_provenance_statement(
        registry,
        target.coordinate,
        &info,
        Some(&source),
        &binding,
        &attestation,
        signer.key_id(),
    )?;
    let jsonl = sign_statement_dsse_jsonl_external(&statement, signer).await?;
    let artifact = PublishProvenanceArtifact {
        path: provenance.clone(),
        jsonl,
        attestation: attestation.clone(),
    };
    let statement_path = directory.join(&provenance);
    let write_statement_path = statement_path.clone();
    let statement_bytes = artifact.jsonl.as_bytes().to_vec();
    tokio::task::spawn_blocking(move || {
        aos_fs::write_atomic(
            &write_statement_path,
            &statement_bytes,
            aos_fs::AtomicWriteOptions::new()
                .mode(0o644)
                .create_parents(true),
        )
        .with_context(|| format!("writing {}", write_statement_path.display()))
    })
    .await
    .context("joining provenance statement writer task")??;
    if let Some(batch) = batch {
        let pending = PendingTransparencyRecord::from_publication(
            directory,
            target.coordinate,
            companion_output,
            &info,
            Some(&source),
            &artifact,
            &statement_path,
        )?;
        batch.transparency_batch.push(pending);
    } else {
        append_package_provenance_transparency_log(
            directory,
            target.coordinate,
            &info,
            Some(&source),
            &artifact,
            &statement_path,
        )?;
    }
    let updated_catalog = record_output_facts(
        &content,
        name,
        version,
        platform,
        output,
        None,
        Some(&attestation),
    )?;
    let write_catalog_path = catalog_path.clone();
    tokio::task::spawn_blocking(move || {
        aos_fs::write_atomic(
            &write_catalog_path,
            updated_catalog.as_bytes(),
            aos_fs::AtomicWriteOptions::new().mode(0o644),
        )
        .with_context(|| format!("writing {}", write_catalog_path.display()))
    })
    .await
    .context("joining catalog writer task")??;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn catalog() -> &'static str {
        r#"
[package]
name = "example"
description = "Selected-output evidence fixture"
license = "Apache-2.0"
maintainer = "Example Maintainer"
[[versions]]
version = "1"
[versions.platforms.x86_64-linux]
store_path = "/nix/store/11111111111111111111111111111111-example"
closure_size = 1
source_drv = ""
source_nar_hash = ""
root_digest = "sha256:primary"
measurement = "sha256:primary-measurement"
[versions.platforms.x86_64-linux.named_outputs.tools]
store_path = "/nix/store/22222222222222222222222222222222-example-tools"
"#
    }

    #[test]
    fn output_evidence_declares_features_required_by_strict_catalog_readers() {
        let deployment = NativeArtifactMeta {
            store_path: "/nix/store/33333333333333333333333333333333-envelope".into(),
            nar_hash: format!("sha256:{}", "a".repeat(64)),
            nar_size: 512,
            references: vec![],
            document_sha256: format!("sha256:{}", "b".repeat(64)),
            document_size: 256,
        };
        let attestation = AttestationMeta {
            root_digest: Some(format!("sha256:{}", "c".repeat(64))),
            measurement: Some(format!("sha256:{}", "d".repeat(64))),
            provenance: Some("provenance/e/example/x86_64-linux/output.intoto.jsonl".into()),
            ..AttestationMeta::default()
        };
        let clean = catalog()
            .replace("root_digest = \"sha256:primary\"\n", "")
            .replace("measurement = \"sha256:primary-measurement\"\n", "");
        let native = super::super::metadata::record_native_artifacts(
            &clean,
            crate::registry_ops::PackageCoordinate {
                name: "example",
                version: "1",
                platform: "x86_64-linux",
            },
            &super::super::metadata::NativeArtifactsRecord {
                deployment: &deployment,
                documentation: None,
                qualification: None,
                version_requirement: None,
                os_version: None,
                dependencies: &[],
            },
        )
        .unwrap();

        for output in ["out", "tools"] {
            let encoded = record_output_facts(
                &native,
                "example",
                "1",
                "x86_64-linux",
                output,
                Some(&deployment),
                Some(&attestation),
            )
            .unwrap();
            let meta =
                aos_registry_client::registry::parse::parse_package_toml(&encoded, "x86_64-linux")
                    .unwrap()
                    .unwrap();
            aos_registry_format::consumer::validate_supported_package_meta(&meta).unwrap();
            let expected = vec![
                aos_registry_format::consumer::FEATURE_ATTESTATION_V1.to_string(),
                aos_registry_format::consumer::FEATURE_NATIVE_PACKAGE_MODULES_V1.to_string(),
            ];
            assert_eq!(meta.requires_features, expected);
            let parsed = parse_package_file(&encoded).unwrap();
            let platform = &parsed.versions[0].platforms["x86_64-linux"];
            assert_eq!(platform.requires_features, expected);
            assert_eq!(platform.references.requires_features(), expected);
            assert_eq!(platform.deployment.as_ref(), Some(&deployment));
        }
    }

    #[test]
    fn named_output_evidence_preserves_the_primary_and_its_own_envelope() {
        let deployment = NativeArtifactMeta {
            store_path: "/nix/store/33333333333333333333333333333333-tools-envelope".into(),
            nar_hash: format!("sha256:{}", "a".repeat(64)),
            nar_size: 512,
            references: vec![],
            document_sha256: format!("sha256:{}", "b".repeat(64)),
            document_size: 256,
        };
        let attestation = AttestationMeta {
            root_digest: Some("sha256:tools".into()),
            measurement: Some("sha256:tools-measurement".into()),
            provenance: Some("provenance/e/example/x86_64-linux/tools.intoto.jsonl".into()),
            ..AttestationMeta::default()
        };

        let primary = super::super::metadata::record_native_artifacts(
            catalog(),
            crate::registry_ops::PackageCoordinate {
                name: "example",
                version: "1",
                platform: "x86_64-linux",
            },
            &super::super::metadata::NativeArtifactsRecord {
                deployment: &deployment,
                documentation: None,
                qualification: None,
                version_requirement: None,
                os_version: None,
                dependencies: &[],
            },
        )
        .unwrap();
        let encoded = record_output_facts(
            &primary,
            "example",
            "1",
            "x86_64-linux",
            "tools",
            Some(&deployment),
            Some(&attestation),
        )
        .unwrap();
        let parsed = parse_package_file(&encoded).unwrap();
        let platform = &parsed.versions[0].platforms["x86_64-linux"];
        let tools = &platform.named_outputs["tools"];

        assert_eq!(platform.root_digest.as_deref(), Some("sha256:primary"));
        assert_eq!(tools.deployment.as_ref(), Some(&deployment));
        assert_eq!(tools.attestation, attestation);
        assert_eq!(platform.deployment.as_ref(), Some(&deployment));
        assert!(
            record_output_facts(
                &encoded,
                "other",
                "1",
                "x86_64-linux",
                "tools",
                None,
                Some(&attestation)
            )
            .is_err()
        );
        assert!(
            record_output_facts(
                &encoded,
                "example",
                "1",
                "x86_64-linux",
                "missing",
                None,
                Some(&attestation)
            )
            .is_err()
        );
    }

    #[tokio::test]
    #[ignore = "requires the explicitly source-built selected-output fixture and primary companion"]
    async fn source_built_named_outputs_receive_distinct_signed_evidence() {
        use super::super::metadata::{PackageTomlInput, build_package_toml, record_named_output};
        use super::super::native_artifacts::{NativeDocumentsInput, publish_native_documents};
        use super::super::test_support::{init_test_transparency_repo, test_provenance_signer};
        use crate::registry_ops::git::{commit_index_unsigned, stage_paths};

        let fixture =
            std::env::var("AOS_TEST_SELECTED_OUTPUT_FIXTURE").expect("built fixture root");
        let primary = std::env::var("AOS_TEST_SELECTED_OUTPUT_PRIMARY_ENVELOPE")
            .expect("built primary companion");
        let fixture: serde_json::Value =
            serde_json::from_slice(&fs::read(Path::new(&fixture).join("fixture.json")).unwrap())
                .unwrap();
        let qualification = fixture
            .get("qualificationArtifact")
            .and_then(serde_json::Value::as_str);
        let available: aos_deployment_format::model::Artifact =
            serde_json::from_value(fixture["available"].clone()).unwrap();
        let tools_envelope = Path::new(fixture["envelope"].as_str().unwrap())
            .parent()
            .unwrap()
            .to_str()
            .unwrap();
        let documentation = Path::new(fixture["documentation"].as_str().unwrap())
            .parent()
            .unwrap()
            .to_str()
            .unwrap();
        let info = StoreQueries::new().introspect(&available.path).unwrap();
        let source = super::super::store_paths::introspect_deriver(
            &super::super::store_paths::StoreQueries::new(),
            &available.path,
        )
        .unwrap()
        .unwrap();
        let directory = tempfile::TempDir::new().unwrap();
        init_test_transparency_repo(directory.path());
        stage_paths(directory.path(), &["registry.toml", "keys.toml"]).unwrap();
        commit_index_unsigned(directory.path(), "Initialize publication fixture").unwrap();
        let catalog_path = directory.path().join("packages/s/selected-handler.toml");
        fs::create_dir_all(catalog_path.parent().unwrap()).unwrap();
        let coordinate = crate::registry_ops::PackageCoordinate {
            name: &available.name,
            version: &available.version,
            platform: "x86_64-linux",
        };
        let mut catalog = build_package_toml(
            "",
            &PackageTomlInput {
                coordinate,
                info: &info,
                description: Some("Selected output integration fixture"),
                homepage: None,
                license: Some("Apache-2.0"),
                maintainer: Some("Example Maintainer"),
                sysroot: false,
                previous: None,
                image_infos: &[],
                source_info: Some(&source),
            },
        )
        .unwrap();
        for (output, path) in &available.outputs {
            if output != "out" {
                catalog = record_named_output(
                    &catalog,
                    &available.name,
                    &available.version,
                    "x86_64-linux",
                    output,
                    path,
                )
                .unwrap();
            }
        }
        fs::write(&catalog_path, catalog).unwrap();
        let printer = aos_cli_ui::output::Printer::new(0, true, false);
        for envelope in [primary.as_str(), tools_envelope] {
            publish_native_documents(
                directory.path(),
                &NativeDocumentsInput {
                    coordinate,
                    outputs: &available.outputs,
                    deployment_path: envelope,
                    documentation_path: Some(documentation),
                    qualification_path: qualification,
                },
                &super::super::store_paths::StoreQueries::new(),
                &printer,
            )
            .unwrap();
        }
        let signer = test_provenance_signer();
        for output in ["out", "tools"] {
            publish_output_evidence(
                &OutputEvidenceTarget {
                    directory: directory.path(),
                    registry: "test",
                    coordinate,
                    output,
                },
                &signer.signer,
                &StoreQueries::new(),
            )
            .await
            .unwrap();
        }

        let parsed = parse_package_file(&fs::read_to_string(&catalog_path).unwrap()).unwrap();
        let platform = &parsed.versions[0].platforms["x86_64-linux"];
        let tools = &platform.named_outputs["tools"];
        assert_ne!(platform.root_digest, tools.attestation.root_digest);
        assert_ne!(platform.measurement, tools.attestation.measurement);
        assert_ne!(platform.provenance, tools.attestation.provenance);
        assert_ne!(platform.deployment, tools.deployment);
        let (_, trusted) =
            super::super::provenance::package_provenance_trusted_keys(directory.path()).unwrap();
        for (path, evidence, envelope) in [
            (
                &platform.store_path,
                platform.attestation(),
                platform.deployment.as_ref().unwrap(),
            ),
            (
                &tools.store_path,
                tools.attestation.clone(),
                tools.deployment.as_ref().unwrap(),
            ),
        ] {
            let jsonl =
                fs::read_to_string(directory.path().join(evidence.provenance.as_ref().unwrap()))
                    .unwrap();
            let (statement, key) =
                aos_registry_client::provenance::verify_statement_dsse_jsonl(&jsonl, &trusted)
                    .unwrap();
            assert_eq!(key, "builder");
            assert_eq!(statement["subject"][0]["name"], *path);
            assert_eq!(
                statement["predicate"]["buildDefinition"]["resolvedDependencies"][0]["uri"],
                format!("nix:{}", source.path)
            );
            let binding = aos_registry_format::measurement::native_package_binding_digest(
                envelope,
                platform.module_documentation.as_ref(),
                platform.qualification.as_ref(),
            )
            .unwrap();
            assert_eq!(
                statement["subject"][1]["digest"]["sha256"],
                binding.trim_start_matches("sha256:")
            );
        }
        stage_paths(
            directory.path(),
            &["packages", "store", "provenance", "transparency"],
        )
        .unwrap();
        super::super::provenance::staged::validate_staged_transparency_log(directory.path())
            .unwrap();

        let original = fs::read_to_string(&catalog_path).unwrap();
        let mut document: toml::Value = toml::from_str(&original).unwrap();
        document["versions"][0]["platforms"]["x86_64-linux"]["named_outputs"]["tools"]["attestation"] =
            toml::Value::try_from(platform.attestation()).unwrap();
        fs::write(&catalog_path, toml::to_string_pretty(&document).unwrap()).unwrap();
        stage_paths(directory.path(), &["packages"]).unwrap();
        assert!(
            super::super::provenance::staged::validate_staged_transparency_log(directory.path())
                .is_err()
        );

        fs::write(&catalog_path, &original).unwrap();
        stage_paths(directory.path(), &["packages"]).unwrap();
        commit_index_unsigned(directory.path(), "Publish exact output evidence").unwrap();
        let mut document: toml::Value = toml::from_str(&original).unwrap();
        document["versions"][0]["platforms"]["x86_64-linux"]["named_outputs"]["tools"]
            .as_table_mut()
            .unwrap()
            .remove("attestation");
        fs::write(&catalog_path, toml::to_string_pretty(&document).unwrap()).unwrap();
        stage_paths(directory.path(), &["packages"]).unwrap();
        assert!(
            super::super::provenance::staged::validate_staged_transparency_log(directory.path())
                .is_err()
        );
    }
}
