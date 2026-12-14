//! Unit tests for native generation attestation verification and PCR validation.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::Result;
use aos_core::Sha256Digest;
use aos_deployment_format::input::EvaluationInput;
use aos_registry_client::registry::ReleaseTrustReceipt;

use super::collect::validate_image_pcr11;
use super::verify::trusted_receipt_root;
use super::*;
use crate::attestation;

#[test]
fn live_image_pcr11_accepts_the_readers_algorithm_qualified_digest() {
    let expected = Sha256Digest::of_bytes(b"authenticated image measurement");
    validate_image_pcr11(&expected.to_string(), expected).unwrap();

    let changed = Sha256Digest::of_bytes(b"different running image");
    let error = validate_image_pcr11(&changed.to_string(), expected).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("differs from its authenticated measurement")
    );
}

#[test]
fn live_image_pcr11_rejects_noncanonical_reader_output() {
    let expected = Sha256Digest::of_bytes(b"authenticated image measurement");
    for invalid in [
        expected.hex(),
        expected.to_string().to_uppercase(),
        "sha256:00".into(),
    ] {
        assert!(validate_image_pcr11(&invalid, expected).is_err());
    }
}

struct CheckedQuote(attestation::QuotedPcrs);

impl attestation::QuoteChecker for CheckedQuote {
    fn check(&self, _quote: &[u8], _nonce: &[u8]) -> Result<attestation::QuotedPcrs> {
        Ok(self.0.clone())
    }
}

fn fixture() -> (GenerationRecord, VerifierPolicy, CheckedQuote) {
    let library = format!("/nix/store/{}-library", "a".repeat(32));
    let descriptor = format!("/nix/store/{}-evaluation.json", "b".repeat(32));
    let baseline = format!("/nix/store/{}-baseline", "c".repeat(32));
    let image = MeasuredImageEvidence {
        toplevel: format!("/nix/store/{}-image", "d".repeat(32)),
        boot_artifact_contract: "signed-uki-contract".into(),
        expected_pcr11: Some(Sha256Digest::of_bytes(b"signed image measurement")),
        root_verity_roothash: Some("e".repeat(64)),
        root_verity_uuid: None,
    };
    let receipt = ImageCatalogRef {
        path: PathBuf::from(format!("/nix/store/{}-receipt.json", "f".repeat(32))),
        digest: Sha256Digest::of_bytes(b"authenticated image receipt"),
    };
    let library_hash = Sha256Digest::of_bytes(b"library NAR");
    let evidence = |path: &str, hash, image| InputIdentity {
        store_path: path.into(),
        nar_hash: hash,
        nar_size: 128,
        references: Vec::new(),
        release: None,
        image,
        source_authority: None,
    };
    let baseline_evidence = evidence(
        &baseline,
        Sha256Digest::of_bytes(b"baseline NAR"),
        Some(receipt.clone()),
    );
    let inputs = BTreeMap::from([
        (library.clone(), evidence(&library, library_hash, None)),
        (
            descriptor.clone(),
            evidence(&descriptor, Sha256Digest::of_bytes(b"descriptor NAR"), None),
        ),
        (baseline.clone(), baseline_evidence.clone()),
    ]);
    let record = GenerationRecord {
        schema: GENERATION_SCHEMA.into(),
        activation_id: Sha256Digest::of_bytes(b"activation"),
        profile_generation: 3,
        sequence: 2,
        content: "committed-content".into(),
        evaluation_input: PathBuf::from(&descriptor),
        evaluation_sha256: Sha256Digest::of_bytes(b"descriptor bytes"),
        evaluation: EvaluationInput {
            os_release: None,
            package_envelopes: Default::default(),
            schema: "aos.package.evaluation-input".into(),
            library: PathBuf::from(format!("{library}/default.nix")),
            library_nar_hash: library_hash,
            scope: vec!["profile".into(), "system".into()],
            packages: aos_deployment_format::model::ResolvedPackages {
                system: "x86_64-linux".into(),
                artifacts: Vec::new(),
                modules: Vec::new(),
            },
            configuration: vec![PathBuf::from(format!("{baseline}/host.nix"))],
            module_envelopes: Default::default(),
            resolution_lock: None,
            runtime_configuration: Vec::new(),
            supplemental_inputs: Vec::new(),
        },
        deployment_inputs: vec![library, descriptor, baseline.clone()],
        inputs,
        outputs: BTreeMap::new(),
        image: image.clone(),
        quote_status: attestation::QUOTE_STATUS_QUOTED.into(),
        quote: "ab".into(),
    };
    let digest = record_hash(&record).unwrap();
    let checker = CheckedQuote(attestation::QuotedPcrs {
        pcr7: "1".repeat(64),
        pcr11: image.expected_pcr11.unwrap().hex(),
        pcr12: "2".repeat(64),
        pcr15: attestation::expected_app_pcr_after(None, &[], digest.as_bytes()).unwrap(),
    });
    let policy = VerifierPolicy {
        image,
        expected_pcr7: "1".repeat(64),
        expected_pcr12: "2".repeat(64),
        library_nar_hash: library_hash,
        pcr15_baseline: None,
        prior_pcr15_event_digests: Vec::new(),
        roster_fingerprints: Vec::new(),
        revoked_roster_fingerprints: Vec::new(),
        releases: Vec::new(),
        image_roots: vec![(receipt, BTreeMap::from([(baseline, baseline_evidence)]))],
        allow_local_root_runtime_modules: false,
        source_authorities: Vec::new(),
    };
    (record, policy, checker)
}

#[test]
fn domain_proof_pin_cannot_authorize_foreign_roots_or_changed_nars() {
    let (mut record, mut policy, _) = fixture();
    let baseline = record.evaluation.configuration[0]
        .parent()
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    let authority = crate::native_deployment::SourceAuthorization {
        kind: "aos.boot.authenticated-source".into(),
        proof: PathBuf::from(format!("/nix/store/{}-proof.json", "g".repeat(32))),
        digest: Sha256Digest::of_bytes(b"independently checked proof"),
    };
    record.inputs.get_mut(&baseline).unwrap().source_authority = Some(authority.clone());
    let digest = record_hash(&record).unwrap();
    let checker = CheckedQuote(attestation::QuotedPcrs {
        pcr7: policy.expected_pcr7.clone(),
        pcr11: policy.image.expected_pcr11.unwrap().hex(),
        pcr12: policy.expected_pcr12.clone(),
        pcr15: attestation::expected_app_pcr_after(None, &[], digest.as_bytes()).unwrap(),
    });
    // Existing image/operator trust cannot bypass explicit source-authority checks.
    policy.allow_local_root_runtime_modules = true;
    let rejected = |policy: &VerifierPolicy| {
        let error = verify(&record, &checker, policy, b"nonce", &|record| {
            Ok(record.content.clone())
        })
        .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("source authority is unpinned or unknown"),
            "{error:#}"
        );
    };
    rejected(&policy);

    policy.source_authorities.push(VerifiedSourceAuthorization {
        authority,
        roots: BTreeMap::from([("foreign-root".into(), record.inputs[&baseline].clone())]),
    });
    rejected(&policy);

    let mut expected = record.inputs[&baseline].clone();
    expected.nar_hash = Sha256Digest::of_bytes(b"another NAR");
    policy.source_authorities[0].roots = BTreeMap::from([(baseline.clone(), expected)]);
    rejected(&policy);

    let mut expected = record.inputs[&baseline].clone();
    expected.references.push("foreign-reference".into());
    policy.source_authorities[0].roots = BTreeMap::from([(baseline, expected)]);
    rejected(&policy);
}

#[test]
fn receipt_root_exception_requires_original_pin_and_exact_root_file() {
    let (_, mut policy, _) = fixture();
    let receipt = policy.image_roots[0].0.clone();
    let (root, _) = aos_deployment::nix::store_root_and_suffix(&receipt.path).unwrap();
    let root = root.to_str().unwrap();
    let mut evidence = InputIdentity {
        store_path: root.into(),
        nar_hash: Sha256Digest::of_bytes(b"receipt NAR"),
        nar_size: 128,
        references: Vec::new(),
        release: None,
        image: Some(receipt.clone()),
        source_authority: None,
    };

    policy.image_roots.clear();
    assert!(!trusted_receipt_root(root, &evidence, &policy).unwrap());

    let invalid = ImageCatalogRef {
        path: Path::new(root).join("other.json"),
        ..receipt
    };
    evidence.image = Some(invalid.clone());
    policy.image_roots.push((invalid, BTreeMap::new()));
    assert!(trusted_receipt_root(root, &evidence, &policy).is_err());
}

#[test]
fn native_quote_requires_original_image_authority_and_source_replay() {
    let (record, mut policy, checker) = fixture();
    verify(&record, &checker, &policy, b"nonce", &|record| {
        Ok(record.content.clone())
    })
    .unwrap();
    assert!(
        verify(&record, &checker, &policy, b"nonce", &|_| Ok(
            "different-content".into()
        ))
        .is_err()
    );

    policy.image_roots.clear();
    assert!(
        verify(&record, &checker, &policy, b"nonce", &|record| Ok(record
            .content
            .clone()))
        .is_err()
    );
}

#[test]
fn native_quote_rejects_changed_physical_pins_and_pcr_binding() {
    let (record, mut policy, mut checker) = fixture();
    checker.0.pcr15 = "0".repeat(64);
    assert!(
        verify(&record, &checker, &policy, b"nonce", &|record| Ok(record
            .content
            .clone()))
        .is_err()
    );

    policy.image.root_verity_roothash = None;
    assert!(
        verify(&record, &checker, &policy, b"nonce", &|record| Ok(record
            .content
            .clone()))
        .is_err()
    );
}

#[test]
fn native_quote_rejects_revoked_release_signer_even_with_matching_catalog() {
    let (mut record, mut policy, _) = fixture();
    let baseline = record.evaluation.configuration[0]
        .parent()
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    let release = ReleaseTrustReceipt {
        schema: "aos.registry-release-trust/v1".into(),
        registry: "test".into(),
        release_tag: "1.0.0".into(),
        commit: "a".repeat(40),
        tag_signer_key: "signer".into(),
    };
    let evidence = record.inputs.get_mut(&baseline).unwrap();
    evidence.image = None;
    evidence.release = Some(release.clone());
    policy.image_roots.clear();
    policy.roster_fingerprints.push("signer".into());
    policy.releases.push(VerifiedRelease {
        receipt: release,
        roots: BTreeMap::from([(baseline, evidence.clone())]),
    });
    let digest = record_hash(&record).unwrap();
    let checker = CheckedQuote(attestation::QuotedPcrs {
        pcr7: policy.expected_pcr7.clone(),
        pcr11: policy.image.expected_pcr11.unwrap().hex(),
        pcr12: policy.expected_pcr12.clone(),
        pcr15: attestation::expected_app_pcr_after(None, &[], digest.as_bytes()).unwrap(),
    });
    verify(&record, &checker, &policy, b"nonce", &|record| {
        Ok(record.content.clone())
    })
    .unwrap();

    policy.revoked_roster_fingerprints.push("signer".into());
    assert!(
        verify(&record, &checker, &policy, b"nonce", &|record| Ok(record
            .content
            .clone()))
        .is_err()
    );
}
