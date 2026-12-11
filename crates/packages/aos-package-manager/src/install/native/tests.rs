//! Unit tests for native module realization, scope payload selection, and lock comparison.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use anyhow::Result;
use aos_deployment::evaluation::PackageResolver;
use aos_deployment_format::model::{Artifact, Envelope, ModuleDependency, ModuleSource};
use aos_registry_client::config::ApmConfig;
use aos_registry_client::registry::RegistrySet;
use aos_registry_format::consumer::PackageMeta;

use super::discovery;
use super::module_upgrade::module_selection_changed;
use super::prepare::{resolve_scope_packages, select_payload, select_scope_payloads};
use super::realize::{discover_modules, selected_artifact_matches};

struct NoModuleDependencies;

impl PackageResolver for NoModuleDependencies {
    fn resolve(&mut self, _: &ModuleDependency) -> Result<Envelope> {
        anyhow::bail!("test package has no module dependency")
    }
}

fn package(name: &str, hash: char) -> Envelope {
    let root = format!("/nix/store/{}-{name}", hash.to_string().repeat(32));
    Envelope {
        schema: "aos.package.deployment".into(),
        system: "x86_64-linux".into(),
        package: Artifact {
            name: name.into(),
            version: "1.0.0".into(),
            path: root.clone(),
            outputs: BTreeMap::from([("out".into(), root)]),
            main_program: None,
        },
        module: Some(ModuleSource {
            name: name.into(),
            version: "1.0.0".into(),
            source: format!("/nix/store/{}-{name}-module", "f".repeat(32)),
            entrypoint: "module.nix".into(),
        }),
        runtime_dependencies: BTreeMap::new(),
        version_requirement: None,
        os_version: None,
        module_dependencies: Vec::new(),
    }
}

#[test]
fn retained_runtime_catalog_matches_without_current_registry_discovery() {
    let original = package("library", 'b');
    let mut different_build = original.package.clone();
    different_build.path = format!("/nix/store/{}-other-library", "c".repeat(32));
    different_build
        .outputs
        .insert("out".into(), different_build.path.clone());
    assert!(selected_artifact_matches(
        &original.package,
        &original.package
    ));
    assert!(!selected_artifact_matches(
        &original.package,
        &different_build
    ));
    let mut changed_catalog = original.package.clone();
    changed_catalog.main_program = Some("other-tool".into());
    assert!(!selected_artifact_matches(
        &original.package,
        &changed_catalog
    ));
}

async fn discover_retained_runtime(
    requester: aos_deployment_format::model::Envelope,
    retained: &[aos_deployment_format::model::Artifact],
) -> Result<Vec<(String, PackageMeta)>> {
    let config = ApmConfig {
        settings: Default::default(),
        registries: Vec::new(),
        scope: aos_registry_client::types::ProfileScope::User,
    };
    let registries = RegistrySet::new(Vec::new());
    let envelopes = [requester];
    discover_modules(
        &super::ModuleDiscoveryRequest {
            config: &config,
            registries: &registries,
            closures: &[],
            original_envelopes: &envelopes,
            retained_artifacts: retained,
            download_only: false,
        },
        &aos_cli_ui::output::Printer::new(0, true, false),
        &mut None,
    )
    .await
}

#[tokio::test]
async fn exact_retained_runtime_satisfies_discovery_without_a_registry() {
    let runtime = package("runtime", 'b').package;
    let mut requester = package("requester", 'a');
    requester
        .runtime_dependencies
        .insert("runtime".into(), runtime.clone());
    let mut retained = Vec::new();
    discovery::extend_runtime_artifacts(&mut retained, &[requester.clone()], |artifact| {
        Ok(artifact == &runtime)
    })
    .unwrap();

    assert!(
        discover_retained_runtime(requester, &retained)
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn runtime_discovery_rejects_different_outputs_and_missing_authority() {
    let runtime = package("runtime", 'b').package;
    let mut requester = package("requester", 'a');
    requester
        .runtime_dependencies
        .insert("runtime".into(), runtime.clone());
    let mut retained = Vec::new();
    discovery::extend_runtime_artifacts(&mut retained, &[requester.clone()], |_| Ok(false))
        .unwrap();
    let error = discover_retained_runtime(requester.clone(), &retained)
        .await
        .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("lacks an authenticated exact envelope")
    );

    let mut different_output = runtime.clone();
    different_output.path = format!("/nix/store/{}-runtime", "c".repeat(32));
    different_output
        .outputs
        .insert("out".into(), different_output.path.clone());
    let error = discover_retained_runtime(requester, &[different_output])
        .await
        .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("lacks an authenticated exact envelope")
    );
}

#[test]
fn equivalent_lock_order_does_not_publish_an_interface_generation() {
    let provider = package("provider", 'b');
    let other = package("other", 'c');
    let application = package("application", 'a');
    let edge = |dependency: &Envelope| aos_deployment_format::resolution_lock::LockedEdge {
        requester: application.package.clone(),
        requirement: ModuleDependency::Exact(dependency.module.clone().unwrap()),
        selected: dependency.module.clone().unwrap(),
    };
    let original = Some(aos_deployment_format::resolution_lock::ResolutionLock {
        schema: "aos.package.resolution-lock".into(),
        edges: vec![edge(&provider), edge(&other)],
        requesters: BTreeMap::from([(
            application.package.path.clone(),
            PathBuf::from(format!(
                "/nix/store/{}-application-envelope",
                "d".repeat(32)
            )),
        )]),
    });
    let mut reordered = original.clone();
    reordered.as_mut().unwrap().edges.reverse();
    let packages = aos_deployment_format::model::ResolvedPackages {
        system: "x86_64-linux".into(),
        modules: vec![
            application.module_record().unwrap(),
            provider.module_record().unwrap(),
            other.module_record().unwrap(),
        ],
        artifacts: vec![application.package],
    };
    assert!(!module_selection_changed(&packages, &original, &packages, &reordered).unwrap());
    reordered.as_mut().unwrap().edges[0].selected.source =
        format!("/nix/store/{}-changed-module", "f".repeat(32));
    assert!(module_selection_changed(&packages, &original, &packages, &reordered).unwrap());
}

#[test]
fn interface_upgrade_changes_modules_without_selecting_provider_payloads() {
    let provider = package("provider", 'b');
    let mut newer = provider.clone();
    newer.package.version = "2.0.0".into();
    newer.package.path = format!("/nix/store/{}-provider-2", "c".repeat(32));
    newer
        .package
        .outputs
        .insert("out".into(), newer.package.path.clone());
    let source = newer.module.as_mut().unwrap();
    source.version = "2.0.0".into();
    source.source = format!("/nix/store/{}-provider-2-module", "d".repeat(32));
    let mut application = package("application", 'a');
    application
        .module_dependencies
        .push(ModuleDependency::Ranged {
            package: provider.module.clone().unwrap(),
            package_version: ">=1, <3".into(),
        });
    let cancellation = aos_activation::adapter::CancellationToken::default();
    let refreshed = BTreeSet::from(["application".to_owned()]);
    let solution = crate::native_registry::solver::solve(
        &[application.clone()],
        &[newer.clone(), provider],
        None,
        &[],
        Some(&refreshed),
        &cancellation,
        None,
    )
    .unwrap();
    assert_eq!(
        solution
            .envelopes
            .iter()
            .find(|envelope| envelope.package.name == "provider")
            .unwrap()
            .package
            .version,
        "2.0.0"
    );
    let modules = solution
        .envelopes
        .iter()
        .filter_map(Envelope::module_record)
        .collect();
    let resolved = aos_deployment_format::model::ResolvedPackages {
        system: "x86_64-linux".into(),
        modules,
        artifacts: vec![application.package.clone()],
    };
    let selected = select_scope_payloads(resolved, vec![application.package.clone()]).unwrap();
    assert_eq!(selected.artifacts, vec![application.package]);
    assert!(
        !module_selection_changed(&selected, &solution.lock, &selected, &solution.lock).unwrap()
    );
    let mut reordered = solution.lock.clone();
    reordered.as_mut().unwrap().edges.reverse();
    assert!(!module_selection_changed(&selected, &solution.lock, &selected, &reordered).unwrap());
    let mut original = selected.clone();
    original
        .modules
        .iter_mut()
        .find(|module| module.name == "provider")
        .unwrap()
        .version = "1.0.0".into();
    assert!(
        module_selection_changed(&original, &solution.lock, &selected, &solution.lock).unwrap()
    );
}

#[test]
fn runtime_payload_with_optional_module_requires_explicit_module_selection() {
    let dependency = package("optional-service", 'b');
    let mut selected = package("application", 'a');
    selected
        .runtime_dependencies
        .insert("helper".into(), dependency.package.clone());
    let payloads = vec![selected.package.clone(), dependency.package.clone()];
    let mut resolver = NoModuleDependencies;

    let resolved = resolve_scope_packages(
        "x86_64-linux",
        vec![selected.clone()],
        payloads.clone(),
        &mut resolver,
    )
    .unwrap();
    assert_eq!(resolved.artifacts.len(), 2);
    assert_eq!(
        resolved
            .modules
            .iter()
            .map(|module| module.name.as_str())
            .collect::<Vec<_>>(),
        vec!["application"]
    );

    let explicit = resolve_scope_packages(
        "x86_64-linux",
        vec![selected, dependency],
        payloads,
        &mut resolver,
    )
    .unwrap();
    assert_eq!(
        explicit
            .modules
            .iter()
            .map(|module| module.name.as_str())
            .collect::<Vec<_>>(),
        vec!["application", "optional-service"]
    );
}

#[test]
fn selected_named_output_preserves_module_context_without_selecting_other_outputs() {
    let mut envelope = package("library", 'a');
    let development = format!("/nix/store/{}-library-dev", "b".repeat(32));
    envelope
        .package
        .outputs
        .insert("dev".into(), development.clone());
    let original = envelope.clone();
    let mut selected = envelope.package.clone();
    selected.path.clone_from(&development);
    assert!(selected_artifact_matches(&envelope.package, &selected));
    selected.version = "2.0.0".into();
    assert!(!selected_artifact_matches(&envelope.package, &selected));

    let mut payloads = Vec::new();
    select_payload(&mut payloads, &envelope, &development).unwrap();

    let resolved = resolve_scope_packages(
        "x86_64-linux",
        vec![envelope.clone()],
        payloads,
        &mut NoModuleDependencies,
    )
    .unwrap();
    assert_eq!(envelope, original);
    assert_eq!(resolved.artifacts.len(), 1);
    assert!(
        resolved
            .artifacts
            .iter()
            .any(|artifact| artifact.path == development)
    );
    assert!(
        !resolved
            .artifacts
            .iter()
            .any(|artifact| artifact.path == original.package.path)
    );
    assert_eq!(resolved.modules.len(), 1);
}
