//! Authenticated publication of native deployment envelopes and module references.
//!
//! Native artifacts keep their evaluator-produced JSON inside immutable directory
//! roots. The catalog binds the JSON bytes; the signed store graph retains the
//! source and payload closure without translating it into another schema.

use std::collections::BTreeMap;
use std::path::Path;

use anyhow::{Context as _, Result, ensure};
use aos_cli_ui::output::Printer;
use aos_module_docs::runtime::RuntimeDocument;
use aos_release_format::inventory::DerivationPackage;

use crate::registry::store::StoreGraphBatch;

use super::PackageCoordinate;
use super::metadata::{NativeArtifactsRecord, record_native_artifacts};
use super::sha256_hex;
use super::store_paths::{
    StoreQueries, first_letter, validate_package_release_policy_for_roots,
    validate_store_path_release_policy, write_store_files_with_batch,
};
use aos_deployment_format::model::Envelope;
use aos_registry_format::consumer::NativeArtifactMeta;

const MAX_PACKAGE_TOML_BYTES: usize = 4 * 1024 * 1024;
const MAX_NIX_REALISE_STDOUT_BYTES: usize = 1024 * 1024;
const MAX_NIX_REALISE_STDERR_BYTES: usize = 256 * 1024;

/// Retains evaluator-owned deployment and documentation beside one package entry.
///
/// # Errors
/// Returns an error for unavailable artifacts, mismatched coordinates or payloads,
/// malformed native documents, incomplete retention, or catalog writes.
pub(super) fn publish_native_artifacts(
    directory: &Path,
    package: &DerivationPackage,
    platform: &str,
    store: &StoreQueries,
    printer: &Printer,
) -> Result<()> {
    let version = &package
        .publication
        .as_ref()
        .context("package lacks publication identity")?
        .version;
    let deployment = package
        .deployment
        .as_ref()
        .context("evaluated package lacks its native deployment artifact")?;
    for artifact in std::iter::once(deployment)
        .chain(
            package
                .outputs
                .iter()
                .filter_map(|output| output.deployment.as_ref()),
        )
        .chain(package.module_documentation.iter())
        .chain(package.qualification.iter())
    {
        let mut command = super::store_paths::nix_command("nix-store")?;
        command.args(["--realise", &artifact.derivation]);
        let result = aos_nix::run_nix_bounded(
            command,
            None,
            MAX_NIX_REALISE_STDOUT_BYTES,
            MAX_NIX_REALISE_STDERR_BYTES,
            &format!(
                "realising native publication artifact {}",
                artifact.derivation
            ),
        )?;
        ensure!(
            result.status.success(),
            "building native publication artifact failed: {}",
            String::from_utf8_lossy(&result.stderr)
        );
        ensure!(
            String::from_utf8_lossy(&result.stdout)
                .lines()
                .any(|path| path == artifact.store_path),
            "native publication build returned another artifact root"
        );
    }
    let outputs = package
        .outputs
        .iter()
        .map(|output| (output.name.clone(), output.store_path.clone()))
        .collect();
    let coordinate = PackageCoordinate {
        name: &package.name,
        version,
        platform,
    };
    let documentation_path = package
        .module_documentation
        .as_ref()
        .map(|artifact| artifact.store_path.as_str());
    let qualification_path = package
        .qualification
        .as_ref()
        .map(|artifact| artifact.store_path.as_str());
    publish_native_documents(
        directory,
        &NativeDocumentsInput {
            coordinate,
            outputs: &outputs,
            deployment_path: &deployment.store_path,
            documentation_path,
            qualification_path,
        },
        store,
        printer,
    )?;
    for output in &package.outputs {
        if let Some(companion) = &output.deployment {
            if companion.store_path == deployment.store_path {
                continue;
            }
            publish_native_documents(
                directory,
                &NativeDocumentsInput {
                    coordinate,
                    outputs: &outputs,
                    deployment_path: &companion.store_path,
                    documentation_path,
                    qualification_path,
                },
                store,
                printer,
            )?;
        }
    }
    Ok(())
}

// Qualification selectors name packages. Runtime dependency map keys are local
// roles, so they cannot authenticate a package coordinate. Build-only bindings
// remain authorized by the companion's exact signed NAR reference edges above.
fn check_qualification_runtime_binding(
    envelope: &Envelope,
    binding: &aos_release_format::qualification_document::QualificationBinding,
) -> Result<()> {
    for dependency in envelope.runtime_dependencies.values() {
        if dependency.name == binding.selector.package {
            ensure!(
                dependency.outputs.get(&binding.selector.output) == Some(&binding.path),
                "qualification dependency binding differs from native envelope"
            );
        }
    }
    Ok(())
}

/// Frozen native companion paths and outputs for one package coordinate.
pub(crate) struct NativeDocumentsInput<'a> {
    pub coordinate: crate::registry_ops::PackageCoordinate<'a>,
    pub outputs: &'a BTreeMap<String, String>,
    pub deployment_path: &'a str,
    pub documentation_path: Option<&'a str>,
    pub qualification_path: Option<&'a str>,
}

/// Binds built native artifacts to exact frozen release outputs.
///
/// # Errors
/// Returns an error when artifact bytes, package coordinates, or retained store
/// roots differ from the frozen release inputs.
pub(crate) fn publish_native_documents(
    directory: &Path,
    input: &NativeDocumentsInput<'_>,
    store: &StoreQueries,
    printer: &Printer,
) -> Result<()> {
    publish_native_documents_with_batch(directory, input, store, None, printer)
}

/// Binds built native artifacts to exact frozen release outputs, routing
/// `store/` graph upserts into `store_batch` when provided.
pub(crate) fn publish_native_documents_with_batch(
    directory: &Path,
    input: &NativeDocumentsInput<'_>,
    store: &StoreQueries,
    store_batch: Option<&StoreGraphBatch>,
    printer: &Printer,
) -> Result<()> {
    let (deployment_meta, envelope, mut roots) = decode_verified_envelope_and_roots(store, input)?;
    let documentation = inspect_documentation_companion(store, input, &envelope, &mut roots)?;
    let qualification = inspect_qualification_companion(store, input, &envelope, &mut roots)?;
    retain_native_roots(
        store,
        directory,
        &envelope.package.path,
        roots,
        store_batch,
        printer,
    )?;
    record_native_catalog_entry(
        directory,
        input,
        &envelope,
        &deployment_meta,
        documentation.as_ref(),
        qualification.as_ref(),
    )
}

/// Inspects the deployment companion, validates its release coordinates and
/// frozen outputs, and collects the store roots embedded in its JSON payload.
fn decode_verified_envelope_and_roots(
    store: &StoreQueries,
    input: &NativeDocumentsInput<'_>,
) -> Result<(NativeArtifactMeta, Envelope, Vec<String>)> {
    let PackageCoordinate {
        name,
        version,
        platform,
    } = input.coordinate;
    let (deployment_meta, deployment_bytes) =
        inspect_native_artifact(store, input.deployment_path, "deployment.json")?;
    let envelope = Envelope::decode(&deployment_bytes)?;
    ensure!(
        envelope.package.name == name
            && envelope.package.version == version
            && envelope.system == platform,
        "native envelope differs from its authenticated release coordinate"
    );
    ensure!(
        &envelope.package.outputs == input.outputs,
        "native envelope differs from evaluated payload outputs"
    );
    ensure!(
        input
            .outputs
            .values()
            .any(|path| path == &envelope.package.path),
        "native envelope selection differs from authenticated payload outputs"
    );

    // Roots embedded in JSON are retained explicitly even when the artifact
    // builder's text serialization does not preserve every Nix string context.
    let mut roots = envelope
        .package
        .outputs
        .values()
        .cloned()
        .collect::<Vec<_>>();
    roots.extend(
        envelope
            .runtime_dependencies
            .values()
            .flat_map(|artifact| artifact.outputs.values().cloned()),
    );
    roots.extend(
        envelope
            .module
            .iter()
            .chain(
                envelope
                    .module_dependencies
                    .iter()
                    .map(|dependency| dependency.seed()),
            )
            .map(|module| module.source.clone()),
    );
    roots.push(input.deployment_path.to_owned());

    Ok((deployment_meta, envelope, roots))
}

/// Validates an optional module documentation companion against the envelope.
fn inspect_documentation_companion(
    store: &StoreQueries,
    input: &NativeDocumentsInput<'_>,
    envelope: &Envelope,
    roots: &mut Vec<String>,
) -> Result<Option<NativeArtifactMeta>> {
    let Some(artifact) = input.documentation_path else {
        ensure!(
            envelope.module.is_none(),
            "module package lacks generated reference documentation"
        );
        return Ok(None);
    };
    let PackageCoordinate {
        name,
        version,
        platform,
    } = input.coordinate;
    let (metadata, bytes) = inspect_native_artifact(store, artifact, "options.json")?;
    let reference = RuntimeDocument::from_json(&bytes)?;
    reference.verify_package_identity(name, version, platform)?;
    verify_documented_resolution(envelope, &reference)?;
    roots.push(artifact.to_owned());
    Ok(Some(metadata))
}

/// Validates an optional qualification companion and appends its bound payloads.
fn inspect_qualification_companion(
    store: &StoreQueries,
    input: &NativeDocumentsInput<'_>,
    envelope: &Envelope,
    roots: &mut Vec<String>,
) -> Result<Option<NativeArtifactMeta>> {
    let Some(artifact) = input.qualification_path else {
        return Ok(None);
    };
    let PackageCoordinate { name, version, .. } = input.coordinate;
    let (metadata, bytes) = inspect_native_artifact(store, artifact, "qualification.json")?;
    let document = aos_release_format::qualification_document::QualificationDocument::decode(
        &bytes, name, version,
    )?;
    for binding in document.artifacts() {
        ensure!(
            metadata.references.contains(
                &aos_registry_client::registry::store_path_hash(&binding.path).to_owned()
            ),
            "qualification payload is absent from artifact NAR references"
        );
        if binding.selector.package == name {
            ensure!(
                input.outputs.get(&binding.selector.output) == Some(&binding.path),
                "qualification owner binding differs from frozen output"
            );
        } else {
            check_qualification_runtime_binding(envelope, binding)?;
        }
        roots.push(binding.path.clone());
    }
    roots.push(artifact.to_owned());
    Ok(Some(metadata))
}

/// Deduplicates, policy-checks, and writes store graph records for all roots.
///
/// Release policy is evaluated against `publication_root` over the union of all
/// co-retained closures so an aggregate suite's internal runtime dependencies
/// are authorized by the suite's own aggregate policy without allowing unmarked
/// publication roots or uncovered restricted components.
fn retain_native_roots(
    store: &StoreQueries,
    directory: &Path,
    publication_root: &str,
    mut roots: Vec<String>,
    store_batch: Option<&StoreGraphBatch>,
    printer: &Printer,
) -> Result<()> {
    roots.push(publication_root.to_owned());
    roots.sort();
    roots.dedup();
    let root_paths = roots.iter().map(String::as_str).collect::<Vec<_>>();
    store.load_closures(&root_paths)?;
    let publication_root_info = store.introspect(publication_root)?;
    validate_package_release_policy_for_roots(store, &publication_root_info, &roots)?;
    for root in roots {
        write_store_files_with_batch(store, directory, &root, false, false, store_batch, printer)?;
    }
    Ok(())
}

/// Records the validated native artifacts into the package's catalog TOML file.
fn record_native_catalog_entry(
    directory: &Path,
    input: &NativeDocumentsInput<'_>,
    envelope: &Envelope,
    deployment_meta: &NativeArtifactMeta,
    documentation: Option<&NativeArtifactMeta>,
    qualification: Option<&NativeArtifactMeta>,
) -> Result<()> {
    let PackageCoordinate {
        name,
        version,
        platform,
    } = input.coordinate;
    let path = directory
        .join("packages")
        .join(first_letter(name))
        .join(format!("{name}.toml"));
    let content = aos_fs::read_regular_to_string(
        &path,
        aos_fs::RegularReadOptions::nofollow(MAX_PACKAGE_TOML_BYTES),
    )
    .with_context(|| format!("reading {}", path.display()))?;

    let updated = if input.outputs.get("out") != Some(&envelope.package.path) {
        let catalog = aos_registry_client::registry::parse::parse_package_file(&content)?;
        let primary = catalog
            .versions
            .iter()
            .find(|candidate| candidate.version == version)
            .and_then(|candidate| candidate.platforms.get(platform))
            .context("named output lacks its primary native catalog")?;
        envelope.verify_catalog_resolution(
            primary.version_requirement.as_deref(),
            primary.os_version.as_deref(),
            &primary.module_dependencies,
        )?;
        let output = input
            .outputs
            .iter()
            .find(|(_, path)| *path == &envelope.package.path)
            .map(|(name, _)| name)
            .context("native selected output is absent")?;
        super::output_evidence::record_output_facts(
            &content,
            name,
            version,
            platform,
            output,
            Some(deployment_meta),
            None,
        )?
    } else {
        record_native_artifacts(
            &content,
            input.coordinate,
            &NativeArtifactsRecord {
                deployment: deployment_meta,
                documentation,
                qualification,
                version_requirement: envelope.version_requirement.as_deref(),
                os_version: envelope.os_version.as_deref(),
                dependencies: &envelope.module_dependencies,
            },
        )?
    };

    aos_fs::write_atomic(
        &path,
        updated.as_bytes(),
        aos_fs::AtomicWriteOptions::new().mode(0o644),
    )
    .with_context(|| format!("writing {}", path.display()))
}

// The reference and discovery index come from the same native declarations.
// Checking their owned projections prevents a signed, stale companion from
// advertising a contract that the published module no longer declares.
fn verify_documented_resolution(envelope: &Envelope, document: &RuntimeDocument) -> Result<()> {
    use aos_deployment_format::model::{ModuleDependency, ModuleRequirement};

    let reference = document
        .reference()
        .context("native module reference is absent")?;
    let identities = reference
        .packages
        .iter()
        .filter(|package| package.name == envelope.package.name)
        .collect::<Vec<_>>();
    ensure!(
        identities.len() == 1
            && identities[0].version == envelope.package.version
            && identities[0].version_requirement == envelope.version_requirement,
        "module documentation package requirement differs from native envelope"
    );

    let declared_os =
        envelope
            .os_version
            .as_ref()
            .map(|requirement| aos_module_docs::runtime::OsRequirement {
                owner: envelope.package.name.clone(),
                os_version: requirement.clone(),
            });
    let documented_os = reference
        .os_requirements
        .iter()
        .filter(|requirement| requirement.owner == envelope.package.name)
        .collect::<Vec<_>>();
    ensure!(
        documented_os == declared_os.as_ref().into_iter().collect::<Vec<_>>(),
        "module documentation OS requirement differs from native envelope"
    );

    let mut documented = reference
        .module_requirements
        .iter()
        .filter(|requirement| requirement.owner == envelope.package.name)
        .map(|requirement| ModuleRequirement {
            package: requirement.package.clone(),
            package_version: requirement.package_version.clone(),
        })
        .collect::<Vec<_>>();
    let mut declared = envelope
        .module_dependencies
        .iter()
        .filter_map(ModuleDependency::requirement)
        .collect::<Vec<_>>();
    documented.sort_by(|left, right| left.package.cmp(&right.package));
    declared.sort_by(|left, right| left.package.cmp(&right.package));
    ensure!(
        documented == declared,
        "module documentation requirements differ from native envelope"
    );
    Ok(())
}

pub(super) fn inspect_native_artifact(
    store: &StoreQueries,
    store_path: &str,
    filename: &str,
) -> Result<(NativeArtifactMeta, Vec<u8>)> {
    let info = store.introspect(store_path)?;
    validate_store_path_release_policy(store, &info)?;
    let path = Path::new(store_path).join(filename);
    let bytes = aos_fs::read_regular(
        &path,
        aos_fs::RegularReadOptions::nofollow(aos_module_docs::runtime::MAX_RUNTIME_DOCUMENT_BYTES)
            .require_unchanged(),
    )
    .with_context(|| format!("reading native artifact {}", path.display()))?;
    ensure!(
        !bytes.is_empty(),
        "native artifact must contain a bounded regular JSON file"
    );
    let mut references = info.references.clone();
    references.sort();
    references.dedup();
    let artifact = NativeArtifactMeta {
        store_path: info.path,
        nar_hash: info.nar_hash,
        nar_size: info.nar_size,
        references,
        document_sha256: format!("sha256:{}", sha256_hex(&bytes)),
        document_size: bytes.len() as u64,
    };
    artifact.validate()?;
    Ok((artifact, bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_reference_versions_and_requirements_match_the_exact_envelope() {
        use serde_json::json;

        let path = "/nix/store/00000000000000000000000000000000-example";
        let envelope = Envelope::decode(&serde_json::to_vec(&json!({
            "schema":"aos.package.deployment","system":"x86_64-linux",
            "package":{"name":"example","version":"7.0.0","path":path,"outputs":{"out":path},"mainProgram":null},
            "module":{"name":"example","version":"7.0.0","source":"/nix/store/11111111111111111111111111111111-example-source","entrypoint":"module.nix"},
            "versionRequirement":"~7.0.0","osVersion":"^1.0","runtimeDependencies":{},
            "moduleDependencies":[{"package":{"name":"interfaces","version":"9","source":"/nix/store/22222222222222222222222222222222-interfaces","entrypoint":"module.nix"},"packageVersion":"^9.0"}]
        })).unwrap()).unwrap();
        let mut reference = json!({"schema":"aos.module.documentation","scope":["package","example"],
            "system":"x86_64-linux","packages":[{"name":"example","version":"7.0.0","versionRequirement":"~7.0.0"}],"options":[],"abilities":{},
            "osRequirements":[{"owner":"example","osVersion":"^1.0"}],
            "moduleRequirements":[{"owner":"example","package":"interfaces","packageVersion":"^9.0"}]});
        let decode = |value: &serde_json::Value| {
            RuntimeDocument::from_json(&serde_json::to_vec(value).unwrap()).unwrap()
        };

        verify_documented_resolution(&envelope, &decode(&reference)).unwrap();

        reference["packages"][0]["versionRequirement"] = json!("^7.0.0");
        assert!(verify_documented_resolution(&envelope, &decode(&reference)).is_err());
        reference["packages"][0]["versionRequirement"] = json!("~7.0.0");
        reference["osRequirements"][0]["osVersion"] = json!("^2.0");
        assert!(verify_documented_resolution(&envelope, &decode(&reference)).is_err());
        reference["osRequirements"][0]["osVersion"] = json!("^1.0");
        reference["moduleRequirements"][0]["packageVersion"] = json!("^10.0");
        assert!(verify_documented_resolution(&envelope, &decode(&reference)).is_err());
    }

    #[test]
    fn qualification_package_coordinates_do_not_borrow_runtime_role_names() {
        use aos_deployment_format::model::Artifact;
        use aos_release_format::qualification_document::{
            QualificationBinding, QualificationSelector,
        };

        let path = "/nix/store/11111111111111111111111111111111-tool".to_owned();
        let dependency = Artifact {
            name: "actual-tool".into(),
            version: "1".into(),
            path: path.clone(),
            outputs: BTreeMap::from([("out".into(), path.clone())]),
            main_program: None,
        };
        let mut envelope = Envelope {
            schema: "aos.package.deployment".into(),
            system: "x86_64-linux".into(),
            package: dependency.clone(),
            module: None,
            version_requirement: None,
            os_version: None,
            runtime_dependencies: BTreeMap::from([("lexical-role".into(), dependency.clone())]),
            module_dependencies: Vec::new(),
        };
        let mut binding = QualificationBinding {
            selector: QualificationSelector {
                package: "actual-tool".into(),
                output: "out".into(),
            },
            path,
        };
        check_qualification_runtime_binding(&envelope, &binding).unwrap();

        binding.path = "/nix/store/22222222222222222222222222222222-other-tool".into();
        assert!(check_qualification_runtime_binding(&envelope, &binding).is_err());
        let mut conflicting = dependency;
        conflicting
            .outputs
            .insert("out".into(), binding.path.clone());
        envelope
            .runtime_dependencies
            .insert("second-role".into(), conflicting);
        assert!(check_qualification_runtime_binding(&envelope, &binding).is_err());
    }

    #[test]
    fn native_catalog_binding_retires_legacy_projection_and_gates_consumption() {
        use aos_deployment_format::model::{ModuleDependency, ModuleSource};

        let dependencies = vec![ModuleDependency::Ranged {
            package: ModuleSource {
                name: "interfaces".into(),
                version: "7.0.0".into(),
                source: "/nix/store/22222222222222222222222222222222-interfaces".into(),
                entrypoint: "module.nix".into(),
            },
            package_version: "^7.0".into(),
        }];
        let artifact = NativeArtifactMeta {
            store_path: "/nix/store/00000000000000000000000000000000-reference".to_owned(),
            nar_hash: format!("sha256:{}", "1".repeat(64)),
            nar_size: 512,
            references: Vec::new(),
            document_sha256: format!("sha256:{}", "2".repeat(64)),
            document_size: 128,
        };
        let content = r#"
[package]
name = "example"

[[versions]]
version = "1.0.0"

[versions.platforms.x86_64-linux]
store_path = "/nix/store/11111111111111111111111111111111-example"
references = []
documentation = { legacy = true }
contract = { legacy = true }
"#;

        let encoded = record_native_artifacts(
            content,
            PackageCoordinate {
                name: "example",
                version: "1.0.0",
                platform: "x86_64-linux",
            },
            &NativeArtifactsRecord {
                deployment: &artifact,
                documentation: Some(&artifact),
                qualification: Some(&artifact),
                version_requirement: Some("^1.0.0"),
                os_version: Some("^1.0"),
                dependencies: &dependencies,
            },
        )
        .unwrap();
        let document: toml::Value = toml::from_str(&encoded).unwrap();
        let platform = &document["versions"][0]["platforms"]["x86_64-linux"];
        assert!(platform.get("documentation").is_none());
        assert!(platform.get("contract").is_none());
        assert_eq!(
            platform["deployment"]["store_path"].as_str(),
            Some(artifact.store_path.as_str())
        );
        assert_eq!(
            platform["module_documentation"]["document_sha256"].as_str(),
            Some(artifact.document_sha256.as_str())
        );
        assert_eq!(
            platform["requires-features"][0].as_str(),
            Some("native-package-modules-v1")
        );
        assert_eq!(
            platform["references"]["requires-features"][0].as_str(),
            Some("native-package-modules-v1")
        );
        assert_eq!(platform["version_requirement"].as_str(), Some("^1.0.0"));
        assert_eq!(platform["osVersion"].as_str(), Some("^1.0"));
        let decoded: Vec<ModuleDependency> =
            platform["module_dependencies"].clone().try_into().unwrap();
        assert_eq!(decoded, dependencies);

        let rewritten = record_native_artifacts(
            &encoded,
            PackageCoordinate {
                name: "example",
                version: "1.0.0",
                platform: "x86_64-linux",
            },
            &NativeArtifactsRecord {
                deployment: &artifact,
                documentation: Some(&artifact),
                qualification: Some(&artifact),
                version_requirement: None,
                os_version: None,
                dependencies: &[],
            },
        )
        .unwrap();
        let rewritten: toml::Value = toml::from_str(&rewritten).unwrap();
        let rewritten = &rewritten["versions"][0]["platforms"]["x86_64-linux"];
        assert!(rewritten.get("version_requirement").is_none());
        assert!(rewritten.get("osVersion").is_none());
        assert!(rewritten.get("module_dependencies").is_none());
        assert!(
            record_native_artifacts(
                content,
                PackageCoordinate {
                    name: "different",
                    version: "1.0.0",
                    platform: "x86_64-linux",
                },
                &NativeArtifactsRecord {
                    deployment: &artifact,
                    documentation: None,
                    qualification: None,
                    version_requirement: None,
                    os_version: None,
                    dependencies: &[],
                },
            )
            .is_err()
        );
    }
}

#[cfg(test)]
mod publication_tests {
    use std::fs;

    use super::super::metadata::{PackageTomlInput, build_package_toml};
    use super::super::test_support::init_authoring_clone;
    use super::*;

    #[test]
    fn evaluated_native_publication_retains_exact_artifacts_and_module_sources() {
        let Ok(fixture) = std::env::var("AOS_TEST_NATIVE_PUBLICATION_FIXTURE") else {
            return;
        };
        let fixture: serde_json::Value =
            serde_json::from_slice(&fs::read(fixture).unwrap()).unwrap();
        let registry = tempfile::tempdir().unwrap();
        init_authoring_clone(registry.path());
        let publications = fixture["publications"].as_array().unwrap();
        assert!(!publications.is_empty());

        for publication in publications {
            let envelope_path = Path::new(publication["envelope"].as_str().unwrap());
            let documentation_path = publication["documentation"].as_str().map(Path::new);
            let qualification_path = publication["qualification"].as_str().map(Path::new);
            let envelope = Envelope::decode(&fs::read(envelope_path).unwrap()).unwrap();
            let runtime = StoreQueries::new()
                .introspect(&envelope.package.path)
                .unwrap();
            let coordinate = PackageCoordinate {
                name: &envelope.package.name,
                version: &envelope.package.version,
                platform: &envelope.system,
            };
            let encoded = build_package_toml(
                "",
                &PackageTomlInput {
                    coordinate,
                    info: &runtime,
                    description: Some("Native publication fixture"),
                    homepage: None,
                    license: Some("Apache-2.0"),
                    maintainer: Some("AOS test"),
                    sysroot: false,
                    previous: None,
                    image_infos: &[],
                    source_info: None,
                },
            )
            .unwrap();
            let directory = registry
                .path()
                .join("packages")
                .join(first_letter(&envelope.package.name));
            fs::create_dir_all(&directory).unwrap();
            let catalog_path = directory.join(format!("{}.toml", envelope.package.name));
            fs::write(&catalog_path, encoded).unwrap();

            publish_native_documents(
                registry.path(),
                &NativeDocumentsInput {
                    coordinate,
                    outputs: &envelope.package.outputs,
                    deployment_path: envelope_path.parent().unwrap().to_str().unwrap(),
                    documentation_path: documentation_path
                        .map(|path| path.parent().unwrap().to_str().unwrap()),
                    qualification_path: qualification_path
                        .map(|path| path.parent().unwrap().to_str().unwrap()),
                },
                &StoreQueries::new(),
                &Printer::new(0, true, false),
            )
            .unwrap();

            let package = aos_registry_client::registry::parse::parse_package_file(
                &fs::read_to_string(&catalog_path).unwrap(),
            )
            .unwrap();
            let platform = &package.versions[0].platforms[&envelope.system];
            let deployment = platform.deployment.as_ref().unwrap();
            assert_eq!(
                aos_deployment::artifact::read_envelope(
                    deployment,
                    &envelope.package.name,
                    &envelope.package.version,
                    &envelope.system
                )
                .unwrap(),
                envelope
            );
            if let Some(path) = documentation_path {
                let documentation = platform.module_documentation.as_ref().unwrap();
                assert_eq!(
                    aos_deployment::artifact::read_document(documentation, "options.json").unwrap(),
                    fs::read(path).unwrap()
                );
            }
            if qualification_path.is_some() {
                let qualification = platform.qualification.as_ref().unwrap();
                let document = aos_deployment::artifact::read_qualification(
                    qualification,
                    &envelope.package.name,
                    &envelope.package.version,
                )
                .unwrap();
                for binding in document.artifacts() {
                    assert!(qualification.references.contains(
                        &aos_registry_client::registry::store_path_hash(&binding.path).to_owned()
                    ));
                }
            }
            let graph =
                aos_registry_client::registry::store::StoreMap::load(registry.path()).unwrap();
            for root in std::iter::once(&deployment.store_path)
                .chain(
                    platform
                        .module_documentation
                        .iter()
                        .map(|artifact| &artifact.store_path),
                )
                .chain(platform.qualification.iter().flat_map(|artifact| {
                    std::iter::once(&artifact.store_path).chain(artifact.references.iter())
                }))
                .chain(envelope.module.iter().map(|module| &module.source))
                .chain(
                    envelope
                        .module_dependencies
                        .iter()
                        .map(|dependency| &dependency.seed().source),
                )
            {
                assert!(
                    graph
                        .get(aos_registry_client::registry::store_path_hash(root))
                        .is_some(),
                    "unretained root {root}"
                );
            }
        }
    }
}
