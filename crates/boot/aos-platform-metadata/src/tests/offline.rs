//! Unit tests for offline metadata fetchers (`AOS-META`, NoCloud, config-drive, QEMU `fw_cfg`).

use tempfile::tempdir;

use super::block_on;
use crate::fetcher::{Facts, PlatformFetcher, UserData};
use crate::http::RecordedHttp;
use crate::offline::{AosMetadataFetcher, ConfigDriveFetcher, NoCloudFetcher, QemuFwCfgFetcher};

#[test]
fn aos_metadata_fetcher_reads_host_nix_and_sig() {
    let dir = tempdir().unwrap();
    std::fs::write(
        dir.path().join("host.nix"),
        b"{ services.x.enable = true; }",
    )
    .unwrap();
    std::fs::write(
        dir.path().join("host.nix.sig"),
        "-----BEGIN SSH SIGNATURE-----\n",
    )
    .unwrap();

    let f = AosMetadataFetcher::new(dir.path());
    let http = RecordedHttp::new();
    let ud = block_on(f.fetch_user_data(&http)).unwrap().unwrap();
    match ud {
        UserData::Inline { payload, sig } => {
            assert_eq!(payload, b"{ services.x.enable = true; }");
            assert!(sig.unwrap().starts_with("-----BEGIN SSH SIGNATURE"));
        }
        _ => panic!("expected inline"),
    }
}

#[test]
fn aos_metadata_fetcher_absent_user_data_is_none() {
    let dir = tempdir().unwrap();
    let f = AosMetadataFetcher::new(dir.path());
    let http = RecordedHttp::new();
    assert!(block_on(f.fetch_user_data(&http)).unwrap().is_none());
    assert_eq!(block_on(f.fetch_facts(&http)).unwrap(), Facts::default());
}

#[test]
fn nocloud_fetcher_user_data_is_literal_host_nix() {
    let dir = tempdir().unwrap();
    std::fs::write(
        dir.path().join("user-data"),
        b"#cloud-config-not-interpreted\n{ }",
    )
    .unwrap();
    std::fs::write(
        dir.path().join("meta-data"),
        "local-hostname: web-1\ninstance-id: i-123\n",
    )
    .unwrap();

    let f = NoCloudFetcher::new(dir.path());
    let http = RecordedHttp::new();
    let ud = block_on(f.fetch_user_data(&http)).unwrap().unwrap();
    match ud {
        UserData::Inline { payload, .. } => {
            assert!(payload.starts_with(b"#cloud-config-not-interpreted"));
        }
        _ => panic!("expected inline"),
    }
    let facts = block_on(f.fetch_facts(&http)).unwrap();
    assert_eq!(facts.hostname.as_deref(), Some("web-1"));
    assert_eq!(facts.instance_id.as_deref(), Some("i-123"));
}

#[test]
fn nocloud_fetcher_parses_netplan_network_config() {
    let dir = tempdir().unwrap();
    std::fs::write(dir.path().join("user-data"), b"{ }").unwrap();
    std::fs::write(
        dir.path().join("network-config"),
        "network:\n  version: 2\n  ethernets:\n    eth0:\n      addresses: [10.0.0.5/24]\n      gateway4: 10.0.0.1\n      nameservers:\n        addresses: [1.1.1.1]\n      match:\n        macaddress: 0A:1B:2C:3D:4E:5F\n",
    )
    .unwrap();

    let f = NoCloudFetcher::new(dir.path());
    let http = RecordedHttp::new();
    let facts = block_on(f.fetch_facts(&http)).unwrap();
    let net = facts.network.expect("network seeded");
    assert_eq!(net.addresses, vec!["10.0.0.5/24"]);
    assert_eq!(net.gateway.as_deref(), Some("10.0.0.1"));
    assert_eq!(net.dns, vec!["1.1.1.1"]);
    assert_eq!(net.mac.as_deref(), Some("0a:1b:2c:3d:4e:5f"));
    assert_eq!(net.interface_name.as_deref(), Some("eth0"));
}

#[test]
fn nocloud_fixtures_support_common_flow_mappings_and_fail_closed() {
    let dir = tempdir().unwrap();
    std::fs::write(
        dir.path().join("meta-data"),
        include_bytes!("../../tests/fixtures/metadata/nocloud/meta-data.yaml"),
    )
    .unwrap();
    std::fs::write(
        dir.path().join("network-config"),
        include_bytes!("../../tests/fixtures/metadata/nocloud/network-config-flow.yaml"),
    )
    .unwrap();
    let fetcher = NoCloudFetcher::new(dir.path());
    let facts = block_on(fetcher.fetch_facts(&RecordedHttp::new())).unwrap();
    assert_eq!(facts.hostname.as_deref(), Some("flow-node"));
    assert_eq!(facts.instance_id.as_deref(), Some("iid-flow-001"));
    let network = facts.network.expect("flow fixture must be seedable");
    assert_eq!(network.interface_name.as_deref(), Some("ens3"));
    assert_eq!(network.mac.as_deref(), Some("52:54:00:12:34:56"));
    assert_eq!(network.addresses, ["192.0.2.22/24", "2001:db8::22/64"]);
    assert_eq!(network.gateway.as_deref(), Some("192.0.2.1"));
    assert_eq!(network.dns, ["1.1.1.1", "2606:4700:4700::1111"]);

    std::fs::write(
        dir.path().join("network-config"),
        include_bytes!("../../tests/fixtures/metadata/nocloud/network-config-malformed-flow.yaml"),
    )
    .unwrap();
    let error = block_on(fetcher.fetch_facts(&RecordedHttp::new()))
        .expect_err("malformed flow mapping must fail closed");
    assert!(error.to_string().contains("NoCloud network-config"));
}

#[test]
fn config_drive_fetcher_parses_openstack_metadata() {
    let dir = tempdir().unwrap();
    let os = dir.path().join("openstack/latest");
    std::fs::create_dir_all(&os).unwrap();
    std::fs::write(os.join("user_data"), b"{ services.y.enable = true; }").unwrap();
    std::fs::write(
        os.join("meta_data.json"),
        r#"{"hostname":"os-1","uuid":"u-9","public_keys":{"default":"ssh-ed25519 AAAA op@h"},"devices":[{"serial":"vol-abc"}]}"#,
    )
    .unwrap();
    std::fs::write(
        os.join("network_data.json"),
        r#"{"links":[{"id":"eth0","ethernet_mac_address":"0A:bb:cc:dd:ee:ff"}],"networks":[{"link":"eth0","ip_address":"203.0.113.10","netmask":"255.255.255.0","gateway":"203.0.113.1"}],"services":[{"type":"dns","address":"67.207.67.2"}]}"#,
    )
    .unwrap();

    let f = ConfigDriveFetcher::new(dir.path());
    let http = RecordedHttp::new();
    let facts = block_on(f.fetch_facts(&http)).unwrap();
    assert_eq!(facts.hostname.as_deref(), Some("os-1"));
    assert_eq!(facts.instance_id.as_deref(), Some("u-9"));
    assert_eq!(facts.ssh_authorized_keys, vec!["ssh-ed25519 AAAA op@h"]);
    assert_eq!(facts.disk_ids, vec!["vol-abc"]);
    let net = facts.network.unwrap();
    assert_eq!(net.addresses, vec!["203.0.113.10/24"]);
    assert_eq!(net.gateway.as_deref(), Some("203.0.113.1"));
    assert_eq!(net.dns, vec!["67.207.67.2"]);
    assert_eq!(net.mac.as_deref(), Some("0a:bb:cc:dd:ee:ff"));
}

#[test]
fn qemu_fwcfg_reads_blob() {
    let root = tempdir().unwrap();
    let blob = root.path().join("opt/org.andyl/host-nix");
    std::fs::create_dir_all(&blob).unwrap();
    std::fs::write(blob.join("raw"), b"{ qemu = true; }").unwrap();

    let f = QemuFwCfgFetcher::new(root.path());
    let http = RecordedHttp::new();
    let ud = block_on(f.fetch_user_data(&http)).unwrap().unwrap();
    match ud {
        UserData::Inline { payload, .. } => assert_eq!(payload, b"{ qemu = true; }"),
        _ => panic!("expected inline"),
    }
}
