//! Unit tests for static-network parsing, fact canonicalization, and `host-facts.nix` rendering.

use super::sha256_hex;
use crate::facts_render::{canonicalize_host_facts, render_host_facts_nix};
use crate::fetcher::{Facts, MacIface, StaticNetwork};
use crate::staticnet::{parse_netplan_network_config, parse_openstack_network_data};

#[test]
fn openstack_network_data_is_normalized() {
    let json = br#"{"links":[{"id":"tap0","ethernet_mac_address":"0a:1b:2c:3d:4e:5f"}],"networks":[{"link":"tap0","ip_address":"203.0.113.10","netmask":"255.255.255.0","gateway":"203.0.113.1"}],"services":[{"type":"dns","address":"67.207.67.2"}]}"#;
    let net = parse_openstack_network_data(json).unwrap();
    assert_eq!(net.mac.as_deref(), Some("0a:1b:2c:3d:4e:5f"));
    assert_eq!(net.addresses, ["203.0.113.10/24"]);
    assert_eq!(net.gateway.as_deref(), Some("203.0.113.1"));
    assert_eq!(net.dns, ["67.207.67.2"]);
}

#[test]
fn netplan_v2_cidr_addresses() {
    let yaml = b"network:\n  version: 2\n  ethernets:\n    en0:\n      addresses:\n        - 192.0.2.5/25\n      gateway4: 192.0.2.1\n";
    let net = parse_netplan_network_config(yaml).unwrap();
    assert_eq!(net.addresses, vec!["192.0.2.5/25"]);
    assert_eq!(net.gateway.as_deref(), Some("192.0.2.1"));
}

#[test]
fn facts_render_is_deterministic_and_typed() {
    let facts = Facts {
        hostname: Some("ip-10-0-1-22".into()),
        instance_id: Some("i-0abc".into()),
        region: Some("us-east-1".into()),
        availability_zone: Some("us-east-1a".into()),
        ssh_authorized_keys: vec!["ssh-ed25519 AAAA op@host".into()],
        mac_to_iface: vec![MacIface {
            mac: "0a:1b:2c:3d:4e:5f".into(),
            iface: "ens5".into(),
        }],
        disk_ids: vec!["nvme-Amazon_EBS_vol0abc".into()],
        network: Some(StaticNetwork {
            mac: Some("0A:1B:2C:3D:4E:5F".into()),
            interface_name: Some("ens5".into()),
            addresses: vec!["10.0.1.22/24".into()],
            gateway: Some("10.0.1.1".into()),
            dns: vec!["1.1.1.1".into()],
        }),
    };
    let a = render_host_facts_nix(&facts);
    let b = render_host_facts_nix(&facts);
    assert_eq!(a, b, "render must be deterministic");
    assert!(a.contains("hostname = \"ip-10-0-1-22\";"));
    assert!(a.contains("instance_id = \"i-0abc\";"));
    assert!(a.contains("ssh_authorized_keys = [ \"ssh-ed25519 AAAA op@host\" ];"));
    assert!(a.contains(
        "\"0a:1b:2c:3d:4e:5f\" = { names = [ \"ens5\" ]; addresses = [ \"10.0.1.22/24\" ]; };"
    ));
    assert!(a.contains("static_network = {"));
    assert!(a.contains("gateway = \"10.0.1.1\";"));
    assert!(a.contains("\"nvme-Amazon_EBS_vol0abc\" = { };"));
}

#[test]
fn facts_identity_is_canonical_and_includes_static_network() {
    let first = Facts {
        mac_to_iface: vec![
            MacIface {
                mac: "AA:BB:CC:DD:EE:FF".into(),
                iface: "ens5".into(),
            },
            MacIface {
                mac: "aa:bb:cc:dd:ee:ff".into(),
                iface: "eth0".into(),
            },
        ],
        network: Some(StaticNetwork {
            mac: Some("AA:BB:CC:DD:EE:FF".into()),
            interface_name: Some("ens5".into()),
            addresses: vec!["2001:db8::2/64".into(), "192.0.2.2/24".into()],
            gateway: Some("192.0.2.1".into()),
            dns: vec!["9.9.9.9".into(), "1.1.1.1".into()],
        }),
        ..Facts::default()
    };
    let mut reordered = first.clone();
    reordered.mac_to_iface.reverse();
    let network = reordered.network.as_mut().unwrap();
    network.addresses.reverse();
    network.dns.reverse();

    assert_eq!(
        canonicalize_host_facts(&first).expect("canonical first facts"),
        canonicalize_host_facts(&reordered).expect("canonical reordered facts"),
        "protected fact transport is independent of collection order"
    );

    let first_canonical = canonicalize_host_facts(&first).unwrap();
    let reordered_canonical = canonicalize_host_facts(&reordered).unwrap();
    let first_hash = sha256_hex(&serde_json::to_vec(&first_canonical).unwrap());
    let second_hash = sha256_hex(&serde_json::to_vec(&reordered_canonical).unwrap());
    assert_eq!(
        first_hash, second_hash,
        "fact collection order is not identity"
    );

    let mut changed = first;
    changed.network.as_mut().unwrap().gateway = Some("192.0.2.254".into());
    let changed = canonicalize_host_facts(&changed).unwrap();
    let changed_hash = sha256_hex(&serde_json::to_vec(&changed).unwrap());
    assert_ne!(
        first_hash, changed_hash,
        "static network facts affect facts_hash"
    );
}

#[test]
fn facts_render_escapes_hostile_input() {
    // A hostile hostname must not break out of the Nix string literal: every
    // embedded quote is backslash-escaped, so the payload stays inert data.
    let facts = Facts {
        hostname: Some("\"; system.evil = true; x = \"".into()),
        ..Facts::default()
    };
    let rendered = render_host_facts_nix(&facts);
    // The full line carries the value with both quotes escaped.
    assert!(
        rendered.contains("hostname = \"\\\"; system.evil = true; x = \\\"\";"),
        "hostile value must be fully escaped; got:\n{rendered}"
    );
}

#[test]
fn facts_render_antiquotation_neutralized() {
    let facts = Facts {
        hostname: Some("${builtins.exec [\"/bin/sh\"]}".into()),
        ..Facts::default()
    };
    let rendered = render_host_facts_nix(&facts);
    assert!(
        rendered.contains("\\$"),
        "dollar must be escaped to neutralize ${{}}"
    );
}
