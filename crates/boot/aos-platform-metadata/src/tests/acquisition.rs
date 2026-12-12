//! End-to-end typed metadata acquisition and bundle-pointer tests.

use tempfile::tempdir;

use super::block_on;
use crate::detect::{AcquisitionContext, PlatformId};
use crate::fetcher::{Facts, UserData};
use crate::http::{MAX_SIGNATURE_BYTES, RecordedHttp, RecordedMethod};
use crate::offline::{AosMetadataFetcher, ConfigDriveFetcher};

#[test]
fn acquisition_context_carries_network_requirement_as_typed_data() {
    let context = AcquisitionContext {
        platform: PlatformId::Aws,
        metadata_dir: None,
    };
    assert!(context.needs_network());
}

#[test]
fn fetch_metadata_offline_returns_exact_typed_result() {
    let media = tempdir().unwrap();
    let os = media.path().join("openstack/latest");
    std::fs::create_dir_all(&os).unwrap();
    std::fs::write(os.join("user_data"), b"{ ok = true; }").unwrap();
    std::fs::write(os.join("user_data.sig"), "-----BEGIN SSH SIGNATURE-----\n").unwrap();
    std::fs::write(
        os.join("meta_data.json"),
        r#"{"hostname":"os-1","uuid":"u-1"}"#,
    )
    .unwrap();
    std::fs::write(
        os.join("network_data.json"),
        r#"{"links":[{"id":"e0","ethernet_mac_address":"0a:00:00:00:00:01"}],"networks":[{"link":"e0","ip_address":"10.1.1.5","netmask":"255.255.255.0","gateway":"10.1.1.1"}]}"#,
    )
    .unwrap();

    let fetcher = ConfigDriveFetcher::new(media.path());
    let http = RecordedHttp::new();
    let acquired = block_on(crate::fetch_metadata_with(&fetcher, &http)).unwrap();

    assert_eq!(acquired.host_module.as_deref(), Some("{ ok = true; }"));
    assert_eq!(
        acquired.host_module_signature.as_deref(),
        Some("-----BEGIN SSH SIGNATURE-----")
    );
    assert_eq!(acquired.facts.hostname.as_deref(), Some("os-1"));
    assert_eq!(acquired.facts.instance_id.as_deref(), Some("u-1"));
}

#[test]
fn fetch_metadata_rejects_oversized_offline_signature_during_acquisition() {
    let media = tempdir().unwrap();
    let os = media.path().join("openstack/latest");
    std::fs::create_dir_all(&os).unwrap();
    std::fs::write(os.join("user_data"), b"{ ok = true; }").unwrap();
    std::fs::write(
        os.join("user_data.sig"),
        vec![b'x'; MAX_SIGNATURE_BYTES as usize + 1],
    )
    .unwrap();

    let fetcher = ConfigDriveFetcher::new(media.path());
    let http = RecordedHttp::new();
    let error = block_on(crate::fetch_metadata_with(&fetcher, &http)).unwrap_err();
    let error_chain = format!("{error:#}");

    assert!(error_chain.contains("fetching user-data"), "{error_chain}");
    assert!(error_chain.contains("byte limit"), "{error_chain}");
}

#[test]
fn fetch_metadata_without_user_data_returns_facts_only() {
    let media = tempdir().unwrap(); // empty: no host.nix
    let fetcher = AosMetadataFetcher::new(media.path());
    let http = RecordedHttp::new();
    let acquired = block_on(crate::fetch_metadata_with(&fetcher, &http)).unwrap();

    assert_eq!(acquired.host_module, None);
    assert_eq!(acquired.host_module_signature, None);
    assert_eq!(acquired.facts, Facts::default());
}

#[test]
fn shared_bundle_pointer_checks_pin_and_entrypoint() {
    let bytes =
        br#"{"schema":"aos.config-bundle/v1","entrypoint":"host.nix","files":{"host.nix":"e30K"}}"#;
    let pointer = |entrypoint: &str, digest: &str| UserData::Inline {
        payload: serde_json::to_vec(&serde_json::json!({
            "schema":"aos.config-bundle-pointer/v1", "url":"https://config.example/bundle",
            "sha256":digest, "entrypoint":entrypoint
        }))
        .unwrap(),
        sig: None,
    };
    let http = RecordedHttp::new().on(
        RecordedMethod::Get,
        "https://config.example/bundle",
        200,
        bytes,
    );
    let digest = aos_core::digest::sha256_hex(bytes);
    assert_eq!(
        block_on(pointer("host.nix", &digest).resolve(&http))
            .unwrap()
            .payload,
        bytes
    );
    assert!(block_on(pointer("other.nix", &digest).resolve(&http)).is_err());
    assert!(block_on(pointer("host.nix", &"0".repeat(64)).resolve(&http)).is_err());
}
