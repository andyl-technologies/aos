//! Unit tests for `aos-package-manager` CLI, dispatch, runtime config, and attestation helpers.

use std::fs;
use std::path::PathBuf;

use aos_cli_ui::output::Printer;

use crate::attestation_cli::*;
use crate::runtime_config::*;
use super::*;
use aos_registry_format::consumer::{AttestationMeta, PACKAGE_META_FORMAT, PackageMeta};
use tempfile::TempDir;

#[test]
fn runtime_module_publication_is_private_under_any_umask() {
    use std::os::unix::fs::PermissionsExt;

    const CHILD_ENV: &str = "AOS_TEST_RUNTIME_MODULE_PUBLICATION_CHILD";
    if std::env::var_os(CHILD_ENV).is_none() {
        // A separate test process isolates the process-wide umask from
        // concurrently running tests.
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "tests::runtime_module_publication_is_private_under_any_umask",
                "--test-threads=1",
            ])
            .env(CHILD_ENV, "1")
            .status()
            .unwrap();
        assert!(status.success());
        return;
    }

    let directory = TempDir::new().unwrap();
    let source = directory.path().join("source.nix");
    let destination = directory.path().join("module.nix");
    std::fs::write(&source, "{ ... }: {}\n").unwrap();
    std::fs::set_permissions(&source, std::fs::Permissions::from_mode(0o644)).unwrap();

    for mask in [0, 0o777] {
        let previous = rustix::process::umask(rustix::fs::Mode::from_raw_mode(mask));
        publish_runtime_module(&source, &destination, false).unwrap();
        assert_eq!(
            std::fs::metadata(&destination)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );

        std::fs::set_permissions(&destination, std::fs::Permissions::from_mode(0o666)).unwrap();
        std::fs::write(&source, "{ ... }: { services.nginx.enable = true; }\n").unwrap();
        publish_runtime_module(&source, &destination, true).unwrap();
        assert_eq!(
            std::fs::metadata(&destination)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert_eq!(
            std::fs::read(&destination).unwrap(),
            std::fs::read(&source).unwrap()
        );

        rustix::process::umask(previous);
        std::fs::remove_file(&destination).unwrap();
    }
}

fn preverified_generation_quote() -> (PreverifiedGenerationQuote, [u8; 32]) {
    (
        PreverifiedGenerationQuote {
            pcrs: attestation::QuotedPcrs {
                pcr7: "11".repeat(32),
                pcr11: "22".repeat(32),
                pcr12: "00".repeat(32),
                pcr15: "33".repeat(32),
            },
            bundle: package_attestation::PackageQuoteBundleBinding {
                ak_public: "aa".repeat(8),
                quote_message: "bb".repeat(8),
                quote_signature: "cc".repeat(8),
                quote_pcrs: "dd".repeat(8),
            },
        },
        [0x44; 32],
    )
}

fn embedded_generation_quote(
    checker: &PreverifiedGenerationQuote,
    nonce: &[u8],
) -> serde_json::Value {
    serde_json::json!({
        "schema": "aos.gen-attestation-quote/v1",
        "nonce": hex::encode(nonce),
        "pcr_selection": "sha256:7,11,12,15",
        "quoted_pcr15": checker.pcrs.pcr15,
        "ak_public": checker.bundle.ak_public,
        "quote_message": checker.bundle.quote_message,
        "quote_signature": checker.bundle.quote_signature,
        "quote_pcrs": checker.bundle.quote_pcrs,
    })
}

#[test]
fn generation_quote_adapter_rejects_tampered_embedded_quote() {
    let (checker, nonce) = preverified_generation_quote();
    let exact = serde_json::to_vec(&embedded_generation_quote(&checker, &nonce)).unwrap();
    assert!(attestation::QuoteChecker::check(&checker, &exact, &nonce).is_ok());

    let mut tampered = embedded_generation_quote(&checker, &nonce);
    tampered["quote_signature"] = serde_json::json!("00".repeat(8));
    let tampered = serde_json::to_vec(&tampered).unwrap();
    assert!(attestation::QuoteChecker::check(&checker, &tampered, &nonce).is_err());
}

#[test]
fn generation_quote_adapter_rejects_unrelated_bundle_and_nonce() {
    let (checker, nonce) = preverified_generation_quote();
    let mut unrelated = embedded_generation_quote(&checker, &nonce);
    unrelated["ak_public"] = serde_json::json!("99".repeat(8));
    let unrelated = serde_json::to_vec(&unrelated).unwrap();
    assert!(attestation::QuoteChecker::check(&checker, &unrelated, &nonce).is_err());

    let exact = serde_json::to_vec(&embedded_generation_quote(&checker, &nonce)).unwrap();
    assert!(attestation::QuoteChecker::check(&checker, &exact, &[0x55; 32]).is_err());
}

fn attested_package_meta(
    name: &str,
    version: &str,
    root_digest: &str,
    measurement: &str,
) -> PackageMeta {
    PackageMeta {
        name: name.into(),
        version: version.into(),
        description: String::new(),
        homepage: None,
        license: String::new(),
        maintainer: String::new(),
        platform: "x86_64-linux".into(),
        store_path: format!("/nix/store/hash-{name}-{version}"),
        nar_hash: String::new(),
        nar_size: 0,
        references: Vec::new(),
        source_drv: String::new(),
        source_nar_hash: String::new(),
        named_outputs: std::collections::BTreeMap::new(),
        version_requirement: None,
        os_version: None,
        module_dependencies: Vec::new(),
        closure_size: 0,
        sysroot: false,
        previous: None,
        images: Vec::new(),
        min_format: Some(PACKAGE_META_FORMAT),
        requires_features: vec!["attestation-v1".into()],
        deployment: None,
        module_documentation: None,
        qualification: None,
        attestation: AttestationMeta {
            root_digest: Some(root_digest.into()),
            root_hash: Some(root_digest.into()),
            root_hash_sig: Some("root.roothash.p7s".into()),
            provenance: None,
            measurement: Some(measurement.into()),
        },
    }
}

fn write_catalog_file(
    path: &Path,
    name: &str,
    version: &str,
    root_digest: &str,
    measurement: &str,
) {
    let content = serde_json::json!([{
        "name": name,
        "version": version,
        "root_digest": root_digest,
        "measurement": measurement,
    }]);
    fs::write(path, serde_json::to_vec(&content).expect("catalog JSON"))
        .expect("write catalog");
}

#[test]
fn query_commands_honor_system_flag() {
    // Query subcommands now select scope via --system, just like the
    // mutating ones.
    let list_system = PackageCommand::List {
        installed: false,
        upgradable: false,
        held: false,
        registry: None,
        system: true,
    };
    assert!(list_system.is_system());

    let list_user = PackageCommand::List {
        installed: false,
        upgradable: false,
        held: false,
        registry: None,
        system: false,
    };
    assert!(!list_user.is_system());

    assert!(PackageCommand::Orphans { system: true }.is_system());
    assert!(!PackageCommand::Held { system: false }.is_system());
    assert!(
        PackageCommand::Clean {
            generations: true,
            keep: 3,
            system: true,
        }
        .is_system()
    );
    assert!(
        !PackageCommand::Clean {
            generations: true,
            keep: 3,
            system: false,
        }
        .is_system()
    );
    assert!(
        PackageCommand::Show {
            package: "curl".into(),
            registry: None,
            system: true,
        }
        .is_system()
    );
    assert!(
        PackageCommand::Attest {
            command: AttestCommand::Verify {
                system: true,
                event_log: "/run/log/aos-packages.cel".into(),
                pcr15: Some("00".repeat(32)),
                quote_dir: None,
                nonce: None,
                nonce_file: None,
                quote_identity_files: Vec::new(),
                catalog_files: Vec::new(),
                pcr15_baseline: None,
                pcr15_baseline_file: None,
                result_file: None,
                generation_attestation: None,
                generation_policy_file: None,
            },
        }
        .is_system()
    );
    assert!(
        !PackageCommand::Attest {
            command: AttestCommand::Quote {
                nonce: Some("00".into()),
                nonce_file: None,
                output_dir: "/tmp/aos-quote".into(),
            },
        }
        .is_system()
    );
    assert!(
        !PackageCommand::Attest {
            command: AttestCommand::Enroll {
                quote_dir: "/tmp/aos-quote".into(),
                label: "node-a".into(),
                method: AttestEnrollmentMethod::OutOfBand,
                evidence_file: "/tmp/evidence.txt".into(),
                catalog_file: "/tmp/quote-identity.json".into(),
            },
        }
        .is_system()
    );
    assert!(
        PackageCommand::Attest {
            command: AttestCommand::Catalog {
                system: true,
                catalog_files: Vec::new(),
            },
        }
        .is_system()
    );
}

#[tokio::test]
async fn attest_quote_dispatches_before_registry_configuration() {
    let temporary = TempDir::new().expect("private quote test directory");
    let output_dir = temporary.path().join("quote-output");
    let command = PackageCommand::Attest {
        command: AttestCommand::Quote {
            nonce: None,
            nonce_file: None,
            output_dir: output_dir.clone(),
        },
    };

    let error = run(&command, false, false, &Printer::new(0, true, false))
        .await
        .expect_err("quoting requires its explicit nonce");

    assert!(format!("{error:#}").contains("requires --nonce or --nonce-file"));
    assert!(!output_dir.exists());
}

#[tokio::test]
async fn attest_enroll_dispatches_before_registry_configuration() {
    let temporary = TempDir::new().expect("private enrollment test directory");
    let quote_dir = temporary.path().join("missing-quote-bundle");
    let catalog_file = temporary.path().join("verifier-catalog.json");
    let command = PackageCommand::Attest {
        command: AttestCommand::Enroll {
            quote_dir: quote_dir.clone(),
            label: "test-node".into(),
            method: AttestEnrollmentMethod::OutOfBand,
            evidence_file: temporary.path().join("enrollment-proof"),
            catalog_file: catalog_file.clone(),
        },
    };

    let error = run(&command, false, false, &Printer::new(0, true, false))
        .await
        .expect_err("enrollment requires its explicit quote bundle");

    assert!(format!("{error:#}").contains(&quote_dir.display().to_string()));
    assert!(!catalog_file.exists());
}

#[test]
fn attest_nonce_reader_accepts_inline_or_file() {
    assert_eq!(
        read_attestation_nonce(&Some("0011".into()), &None).expect("inline nonce"),
        "0011"
    );

    let tmp = TempDir::new().expect("tempdir");
    let nonce_file = tmp.path().join("nonce");
    fs::write(&nonce_file, "aabb\n").expect("nonce file");
    assert_eq!(
        read_attestation_nonce(&None, &Some(nonce_file)).expect("file nonce"),
        "aabb"
    );

    let conflict =
        read_attestation_nonce(&Some("0011".into()), &Some(tmp.path().join("nonce")))
            .unwrap_err();
    assert!(format!("{conflict:#}").contains("either --nonce or --nonce-file"));
}

#[test]
fn attest_verify_measurement_args_require_one_source() {
    let pcr15 = Some("00".repeat(32));
    let quote_dir = Some(PathBuf::from("/run/aos-attest/quote"));
    let nonce = Some("0011".to_string());
    let no_nonce = None;
    let no_nonce_file = None;

    let pcr = read_attestation_measurement(&pcr15, &None, &no_nonce, &no_nonce_file, &[])
        .expect("pcr15 source");
    assert!(matches!(pcr, AttestationMeasurement::Pcr15(_)));

    let quote = read_attestation_measurement(&None, &quote_dir, &nonce, &no_nonce_file, &[])
        .expect("quote source");
    assert!(matches!(quote, AttestationMeasurement::Quote { .. }));

    let conflict =
        read_attestation_measurement(&pcr15, &quote_dir, &nonce, &no_nonce_file, &[])
            .unwrap_err();
    assert!(format!("{conflict:#}").contains("either --pcr15 or --quote-dir"));

    let missing =
        read_attestation_measurement(&None, &None, &no_nonce, &no_nonce_file, &[]).unwrap_err();
    assert!(format!("{missing:#}").contains("requires --pcr15 or --quote-dir"));

    let stray_nonce =
        read_attestation_measurement(&pcr15, &None, &nonce, &no_nonce_file, &[]).unwrap_err();
    assert!(format!("{stray_nonce:#}").contains("require --quote-dir"));

    let identity_files = vec![PathBuf::from("/etc/aos/attestation-identity.json")];
    let stray_trust =
        read_attestation_measurement(&pcr15, &None, &no_nonce, &no_nonce_file, &identity_files)
            .unwrap_err();
    assert!(format!("{stray_trust:#}").contains("--quote-identity-file"));
}

#[test]
fn package_attestation_catalog_file_parses_entries() {
    let tmp = TempDir::new().expect("tempdir");
    let path = tmp.path().join("catalog.json");
    fs::write(
        &path,
        r#"[{"name":"web","version":"1.0","root_digest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","measurement":"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}]"#,
    )
    .expect("catalog file");

    let entries = read_package_attestation_catalog(&path).expect("read catalog");

    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].name, "web");
    assert_eq!(entries[0].version, "1.0");
}

#[test]
fn package_attestation_catalog_sources_merge_registry_embedded_and_files() {
    let tmp = TempDir::new().expect("tempdir");
    let explicit = tmp.path().join("explicit-catalog.json");
    let root_digest = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let web_measurement =
        "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let seed_measurement =
        "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
    let explicit_measurement =
        "sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";
    write_catalog_file(&explicit, "extra", "2.0", root_digest, explicit_measurement);
    let registry = attested_package_meta("web", "1.0", root_digest, web_measurement);
    let embedded = package_attestation::PackageMeasurementCatalogEntry {
        name: "embedded".to_string(),
        version: "1.0".to_string(),
        root_digest: root_digest.to_string(),
        measurement: seed_measurement.to_string(),
    };

    let catalog =
        package_attestation_catalog_from_sources(&[registry], &[embedded], &[explicit])
            .expect("merged catalog");

    let names = catalog
        .iter()
        .map(|entry| entry.name.as_str())
        .collect::<Vec<_>>();
    assert_eq!(names, vec!["embedded", "extra", "web"]);
    assert_eq!(catalog[0].measurement, seed_measurement);
    assert_eq!(catalog[1].measurement, explicit_measurement);
    assert_eq!(catalog[2].measurement, web_measurement);
}

#[test]
fn package_attestation_catalog_sources_reject_conflicting_explicit_file() {
    let tmp = TempDir::new().expect("tempdir");
    let explicit = tmp.path().join("explicit-catalog.json");
    let root_digest = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let registry_measurement =
        "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let explicit_measurement =
        "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
    write_catalog_file(&explicit, "web", "1.0", root_digest, explicit_measurement);
    let registry = attested_package_meta("web", "1.0", root_digest, registry_measurement);

    let err =
        package_attestation_catalog_from_sources(&[registry], &[], &[explicit]).unwrap_err();

    assert!(format!("{err:#}").contains("conflicting golden measurements"));
}

#[test]
fn attestation_baseline_file_requires_bytes_and_trims_line_endings() {
    let tmp = TempDir::new().unwrap();
    let baseline = tmp.path().join("baseline");

    fs::write(&baseline, "sha256:abcd\r\n").unwrap();
    assert_eq!(read_attestation_baseline(&baseline).unwrap(), "sha256:abcd");

    fs::write(&baseline, "").unwrap();
    assert!(read_attestation_baseline(&baseline).is_err());

    fs::write(&baseline, " \r\n\t").unwrap();
    assert!(read_attestation_baseline(&baseline).is_err());
}

#[test]
fn attestation_result_atomically_replaces_complete_json() {
    let tmp = TempDir::new().unwrap();
    let result = tmp.path().join("result.json");
    fs::write(&result, "stale").unwrap();

    write_attestation_result(&result, &serde_json::json!({"verified": true})).unwrap();

    assert_eq!(
        fs::read_to_string(&result).unwrap(),
        "{\"verified\":true}\n"
    );
}

#[test]
fn attestation_result_invalidation_removes_stale_success() {
    let tmp = TempDir::new().unwrap();
    let result = tmp.path().join("result.json");
    fs::write(&result, "{\"verified\":true}\n").unwrap();

    clear_attestation_result(&result).unwrap();

    assert!(!result.exists());
}
