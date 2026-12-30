//! Unit tests for native registry admission evidence and envelope resolution.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use aos_core::Sha256Digest;
use aos_deployment::evaluation::PackageResolver;
use aos_deployment_format::model::{Envelope, ModuleDependency, ModuleSource};
use aos_registry_client::registry::RegistrySet;

use super::admission::{RootIdentity, VerifiedRegistryRoots, catalog_nar_hash};
use super::resolver::{NativeRegistry, envelope_key};

#[test]
fn catalog_admission_normalizes_nix_hashes_without_changing_identity() {
    // Captured from the source-built acquired fixture's deployment NAR.
    let nix_hash = "sha256:0sl85qninq6dgnc7g3yba4i56hxwis72c1k96c4gmc47dimnwxx9";
    let expected = Sha256Digest::parse(
        "sha256:a9776e6b6c87b0fa08336906268e8ebc43532251cb8f77987dcd601b2d2e886a",
    )
    .unwrap();

    for artifact in ["deployment envelope", "module documentation"] {
        assert_eq!(catalog_nar_hash(nix_hash, artifact).unwrap(), expected);
        assert_eq!(
            catalog_nar_hash(&expected.to_string(), artifact).unwrap(),
            expected
        );
        assert_ne!(
            catalog_nar_hash(nix_hash, artifact).unwrap(),
            Sha256Digest::of_bytes(b"tampered NAR")
        );
        for invalid in [
            "sha512:deadbeef",
            "sha256:invalid",
            "sha256:eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
        ] {
            let error = catalog_nar_hash(invalid, artifact).unwrap_err();
            assert!(error.to_string().contains(artifact));
        }
    }
}

fn empty_admission() -> VerifiedRegistryRoots {
    let executable = PathBuf::from("/nix/store/pinned/bin/nix-store");
    VerifiedRegistryRoots {
        image: crate::native_deployment::TrustedRoots::new(executable.clone()).unwrap(),
        executable,
        identities: BTreeMap::new(),
        available: BTreeMap::new(),
        verified: BTreeSet::new(),
    }
}

fn envelope(payload: &str, module: Option<ModuleSource>) -> Envelope {
    let path = format!("/nix/store/{}-{payload}", "a".repeat(32));
    Envelope {
        schema: "aos.package.deployment".into(),
        system: "x86_64-linux".into(),
        package: aos_deployment_format::model::Artifact {
            name: "system-image".into(),
            version: "1".into(),
            path: path.clone(),
            outputs: BTreeMap::from([("out".into(), path)]),
            main_program: None,
        },
        module,
        runtime_dependencies: BTreeMap::new(),
        version_requirement: None,
        os_version: None,
        module_dependencies: Vec::new(),
    }
}

#[test]
fn runtime_artifact_cache_preserves_same_coordinate_distinct_payloads() {
    let registries = RegistrySet::new(Vec::new());
    let admission = empty_admission();
    let mut resolver = NativeRegistry::new(&registries, admission);
    resolver
        .cache_envelope(envelope("predecessor", None))
        .unwrap();
    resolver
        .cache_envelope(envelope("candidate", None))
        .unwrap();
    assert_eq!(resolver.envelopes.len(), 2);
}

#[test]
fn module_resolution_rejects_ambiguous_artifact_contexts() {
    let registries = RegistrySet::new(Vec::new());
    let admission = empty_admission();
    let mut resolver = NativeRegistry::new(&registries, admission);
    let source = ModuleSource {
        name: "system-image".into(),
        version: "1".into(),
        source: format!("/nix/store/{}-module", "b".repeat(32)),
        entrypoint: "module.nix".into(),
    };
    resolver
        .cache_envelope(envelope("predecessor", Some(source.clone())))
        .unwrap();
    assert_eq!(
        resolver
            .resolve(&ModuleDependency::Exact(source.clone()))
            .unwrap()
            .package
            .path,
        envelope("predecessor", None).package.path
    );
    resolver
        .cache_envelope(envelope("candidate", Some(source.clone())))
        .unwrap();
    assert!(
        resolver
            .resolve(&ModuleDependency::Exact(source.clone()))
            .unwrap_err()
            .to_string()
            .contains("ambiguous")
    );
}

#[test]
fn companion_catalog_preserves_the_exact_selected_module_source() {
    let registries = RegistrySet::new(Vec::new());
    let mut resolver = NativeRegistry::new(&registries, empty_admission());
    let source = ModuleSource {
        name: "system-image".into(),
        version: "1".into(),
        source: format!("/nix/store/{}-first-module", "b".repeat(32)),
        entrypoint: "module.nix".into(),
    };
    let first = envelope("first", Some(source.clone()));
    let mut other_source = source.clone();
    other_source.source = format!("/nix/store/{}-second-module", "c".repeat(32));
    let second = envelope("second", Some(other_source));
    let first_companion = PathBuf::from(format!("/nix/store/{}-first-envelope", "d".repeat(32)));
    let second_companion = PathBuf::from(format!("/nix/store/{}-second-envelope", "f".repeat(32)));
    resolver
        .module_envelopes
        .insert(envelope_key(&first), first_companion.clone());
    resolver
        .module_envelopes
        .insert(envelope_key(&second), second_companion);
    resolver.cache_envelope(first.clone()).unwrap();
    resolver.cache_envelope(second).unwrap();

    let resolved = aos_deployment::evaluation::resolve_packages(
        "x86_64-linux",
        vec![first],
        &mut resolver,
    )
    .unwrap();
    let companions = resolver.module_envelopes(&resolved).unwrap();

    assert_eq!(companions["system-image"], first_companion);
    assert_eq!(
        resolver
            .resolve(&ModuleDependency::Exact(source.clone()))
            .unwrap()
            .module
            .as_ref(),
        Some(&source)
    );
}

#[test]
fn repeated_observation_preserves_original_source_authority() {
    let executable = PathBuf::from("/nix/store/pinned/bin/nix-store");
    let mut admission = VerifiedRegistryRoots {
        image: crate::native_deployment::TrustedRoots::new(executable.clone()).unwrap(),
        executable,
        identities: BTreeMap::new(),
        available: BTreeMap::new(),
        verified: BTreeSet::new(),
    };
    let root = format!("/nix/store/{}-source", "a".repeat(32));
    let authority = crate::native_deployment::SourceAuthorization {
        kind: "aos.boot.authenticated-source".into(),
        proof: PathBuf::from(format!("/nix/store/{}-proof.json", "b".repeat(32))),
        digest: Sha256Digest::of_bytes(b"original proof"),
    };
    let mut evidence = RootIdentity {
        nar_hash: Sha256Digest::of_bytes(b"original NAR"),
        nar_size: 128,
        references: Vec::new(),
        release: None,
        source_authority: Some(authority.clone()),
    };
    admission.insert(root.clone(), evidence.clone()).unwrap();

    evidence.source_authority = None;
    admission.insert(root.clone(), evidence.clone()).unwrap();
    assert!(admission.has_source_authority(Path::new(&root), &authority));

    evidence.source_authority = Some(crate::native_deployment::SourceAuthorization {
        digest: Sha256Digest::of_bytes(b"different proof"),
        ..authority.clone()
    });
    assert!(admission.insert(root.clone(), evidence).is_err());
    assert!(admission.has_source_authority(Path::new(&root), &authority));
}
