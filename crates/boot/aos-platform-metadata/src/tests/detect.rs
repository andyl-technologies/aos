//! Unit tests for DMI classification, platform capabilities, and config-drive detection.

use std::path::Path;

use tempfile::tempdir;

use crate::detect::{
    PlatformCapability, PlatformId, classify_dmi, detect, needs_network, platform_capability,
};
use crate::mount::{CONFIG_DRIVE_LABELS, FakeProbe};

#[test]
fn dmi_table_matches_nix_decision_order() {
    // (sys_vendor, bios_vendor, product, asset_tag) -> platform
    let cases: &[(&str, &str, &str, &str, &str)] = &[
        // Asset tag wins over everything.
        ("", "", "", "7783-7084-3265-9085-8269-3286-77", "azure"),
        ("Amazon EC2", "", "", "OracleCloud.com", "aws"),
        // sys_vendor.
        ("Amazon EC2", "", "", "", "aws"),
        ("Google", "", "", "", "gcp"),
        ("Microsoft Corporation", "", "Virtual Machine", "", "hyperv"),
        ("Microsoft Corporation", "", "Other", "", "metal"),
        ("DigitalOcean", "", "", "", "digitalocean"),
        ("OpenStack Foundation", "", "", "", "openstack"),
        // Vendors without a native, recorded contract are not advertised.
        ("Hetzner", "", "", "", "metal"),
        ("Vultr", "", "", "", "metal"),
        ("Scaleway", "", "", "", "metal"),
        ("VMware, Inc.", "", "", "", "vmware"),
        ("innotek GmbH", "", "", "", "virtualbox"),
        ("QEMU", "", "", "", "qemu"),
        // bios_vendor (Nitro bare-metal).
        ("Dell Inc.", "Amazon EC2", "", "", "aws"),
        // product_name.
        ("", "", "Google Compute Engine", "", "gcp"),
        ("", "", "Standard PC (Q35 + ICH9, 2009)", "", "qemu"),
        // Fallback.
        ("", "", "", "", "metal"),
    ];
    for (sv, bv, prod, tag, want) in cases {
        let got = classify_dmi(sv, bv, prod, tag);
        assert_eq!(&got, want, "DMI({sv:?},{bv:?},{prod:?},{tag:?})");
    }
}

#[test]
fn network_platforms_gated() {
    assert!(needs_network("aws"));
    assert!(needs_network("azure"));
    assert!(!needs_network("qemu"));
    assert!(!needs_network("metal"));
    assert!(!needs_network("aos-metadata"));
    assert_eq!(
        platform_capability("config-drive"),
        Some(PlatformCapability::LocalMetadata)
    );
    assert_eq!(
        platform_capability("openstack"),
        Some(PlatformCapability::NetworkMetadata)
    );
    assert_eq!(platform_capability("hetzner"), None);
    assert!(PlatformId::parse("hetzner").is_err());
}

#[test]
fn detect_reads_fake_sysfs() {
    let dir = tempdir().unwrap();
    let dmi = dir.path().join("sys/class/dmi/id");
    std::fs::create_dir_all(&dmi).unwrap();
    std::fs::write(dmi.join("sys_vendor"), "Amazon EC2\n").unwrap();

    let probe = FakeProbe::new(); // no config-drive present
    let env = detect(dir.path(), &probe, &dir.path().join("media")).unwrap();
    assert_eq!(env.platform, PlatformId::Aws);
    assert!(env.needs_network());
    assert!(env.metadata_dir.is_none());
}

#[test]
fn detect_config_drive_short_circuits_cloud() {
    let dir = tempdir().unwrap();
    // Even with cloud DMI present, an offline drive wins.
    let dmi = dir.path().join("sys/class/dmi/id");
    std::fs::create_dir_all(&dmi).unwrap();
    std::fs::write(dmi.join("sys_vendor"), "Amazon EC2").unwrap();

    let media = tempdir().unwrap();
    let probe = FakeProbe::new().with("cidata", media.path());
    let env = detect(dir.path(), &probe, Path::new("/unused")).unwrap();
    assert_eq!(env.platform, PlatformId::Nocloud);
    assert!(!env.needs_network());
    assert_eq!(env.metadata_dir.as_deref(), Some(media.path()));
}

#[test]
fn config_drive_labels_priority() {
    assert_eq!(CONFIG_DRIVE_LABELS, &["AOS-META", "cidata", "config-2"]);
}
