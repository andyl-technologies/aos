//! Unit tests for AWS IMDSv2 and native cloud metadata fetchers.

use super::{block_on, sha256_hex};
use crate::aws::AwsImdsFetcher;
use crate::cloud::{AzureFetcher, DigitalOceanFetcher, GcpFetcher, OpenStackImdsFetcher};
use crate::fetcher::{MacIface, PlatformFetcher, PointerDoc, UserData};
use crate::http::{MAX_SIGNATURE_BYTES, RecordedHttp, RecordedMethod};

fn aws_recorded() -> RecordedHttp {
    RecordedHttp::new()
        .on(
            RecordedMethod::Put,
            "http://169.254.169.254/latest/api/token",
            200,
            b"TOKEN123",
        )
        .on(
            RecordedMethod::Get,
            "http://169.254.169.254/latest/user-data",
            200,
            b"{ services.web.enable = true; }",
        )
        .on(
            RecordedMethod::Get,
            "http://169.254.169.254/latest/meta-data/instance-id",
            200,
            b"i-0abc",
        )
        .on(
            RecordedMethod::Get,
            "http://169.254.169.254/latest/meta-data/placement/region",
            200,
            b"us-east-1",
        )
        .on(
            RecordedMethod::Get,
            "http://169.254.169.254/latest/meta-data/placement/availability-zone",
            200,
            b"us-east-1a",
        )
        .on(
            RecordedMethod::Get,
            "http://169.254.169.254/latest/meta-data/local-hostname",
            200,
            b"ip-10-0-1-22",
        )
        .on(
            RecordedMethod::Get,
            "http://169.254.169.254/latest/meta-data/public-keys/",
            200,
            b"0=my-key",
        )
        .on(
            RecordedMethod::Get,
            "http://169.254.169.254/latest/meta-data/public-keys/0/openssh-key",
            200,
            b"ssh-ed25519 AAAA op@host",
        )
        .on(
            RecordedMethod::Get,
            "http://169.254.169.254/latest/meta-data/network/interfaces/macs/",
            200,
            b"0a:1b:2c:3d:4e:5f/",
        )
        .on(
            RecordedMethod::Get,
            "http://169.254.169.254/latest/meta-data/network/interfaces/macs/0a:1b:2c:3d:4e:5f/device-number",
            200,
            b"0",
        )
}

#[test]
fn aws_imdsv2_token_dance_and_facts() {
    let f = AwsImdsFetcher::default();
    let http = aws_recorded();

    let ud = block_on(f.fetch_user_data(&http)).unwrap().unwrap();
    match ud {
        UserData::Inline { payload, .. } => {
            assert_eq!(payload, b"{ services.web.enable = true; }");
        }
        _ => panic!("expected inline host.nix"),
    }

    let facts = block_on(f.fetch_facts(&http)).unwrap();
    assert_eq!(facts.instance_id.as_deref(), Some("i-0abc"));
    assert_eq!(facts.region.as_deref(), Some("us-east-1"));
    assert_eq!(facts.availability_zone.as_deref(), Some("us-east-1a"));
    assert_eq!(facts.hostname.as_deref(), Some("ip-10-0-1-22"));
    assert_eq!(facts.ssh_authorized_keys, vec!["ssh-ed25519 AAAA op@host"]);
    assert_eq!(
        facts.mac_to_iface,
        vec![MacIface {
            mac: "0a:1b:2c:3d:4e:5f".into(),
            iface: "eth0".into()
        }]
    );
}

#[test]
fn aws_imdsv2_404_user_data_is_none() {
    let http = RecordedHttp::new()
        .on(
            RecordedMethod::Put,
            "http://169.254.169.254/latest/api/token",
            200,
            b"T",
        )
        .on(
            RecordedMethod::Get,
            "http://169.254.169.254/latest/user-data",
            404,
            b"",
        );
    let f = AwsImdsFetcher::default();
    assert!(block_on(f.fetch_user_data(&http)).unwrap().is_none());
}

#[test]
fn aws_imdsv2_rejects_oversized_fact_listings_before_expansion() {
    let base = "http://169.254.169.254/latest";
    let listing = (0..=1024)
        .map(|index| format!("{index}=key-{index}"))
        .collect::<Vec<_>>()
        .join("\n");
    let mut http =
        RecordedHttp::new().on(RecordedMethod::Put, &format!("{base}/api/token"), 200, b"T");
    for path in [
        "meta-data/instance-id",
        "meta-data/placement/region",
        "meta-data/placement/availability-zone",
        "meta-data/local-hostname",
    ] {
        http = http.on(RecordedMethod::Get, &format!("{base}/{path}"), 404, b"");
    }
    http = http.on(
        RecordedMethod::Get,
        &format!("{base}/meta-data/public-keys/"),
        200,
        listing.as_bytes(),
    );

    let error = block_on(AwsImdsFetcher::default().fetch_facts(&http)).unwrap_err();

    assert!(error.to_string().contains("entry limit"), "{error:#}");
}

#[test]
fn aws_imdsv2_host_pointer_resolved_with_pin() {
    let pin = sha256_hex(b"{ big = true; }");
    let pointer = format!(
        r#"{{"host_nix_url":"https://cfg.example/host.nix","sha256":"{pin}","sig_url":"https://cfg.example/host.nix.sig"}}"#
    );
    let http = RecordedHttp::new()
        .on(
            RecordedMethod::Put,
            "http://169.254.169.254/latest/api/token",
            200,
            b"T",
        )
        .on(
            RecordedMethod::Get,
            "http://169.254.169.254/latest/user-data",
            200,
            pointer.as_bytes(),
        )
        .on(
            RecordedMethod::Get,
            "https://cfg.example/host.nix",
            200,
            b"{ big = true; }",
        )
        .on(
            RecordedMethod::Get,
            "https://cfg.example/host.nix.sig",
            200,
            b"SIG",
        );

    let f = AwsImdsFetcher::default();
    let ud = block_on(f.fetch_user_data(&http)).unwrap().unwrap();
    let resolved = block_on(ud.resolve(&http)).unwrap();
    assert_eq!(resolved.payload, b"{ big = true; }");
    assert_eq!(resolved.sig.as_deref(), Some("SIG"));
}

#[test]
fn pointer_signature_response_is_bounded() {
    let payload = b"{ bounded = true; }";
    let digest = sha256_hex(payload);
    let signature = vec![b'x'; MAX_SIGNATURE_BYTES as usize + 1];
    let http = RecordedHttp::new()
        .on(
            RecordedMethod::Get,
            "https://cfg.example/host.nix",
            200,
            payload,
        )
        .on(
            RecordedMethod::Get,
            "https://cfg.example/host.nix.sig",
            200,
            &signature,
        );
    let pointer = PointerDoc {
        host_nix_url: "https://cfg.example/host.nix".into(),
        sha256: digest,
        sig_url: Some("https://cfg.example/host.nix.sig".into()),
    };

    let error = block_on(UserData::Pointer(pointer).resolve(&http)).unwrap_err();

    assert!(error.to_string().contains("signature download failed"));
}

#[test]
fn pointer_doc_rejects_disallowed_urls_and_malformed_sha256() {
    let payload = b"{ valid = true; }";
    let valid_sha = sha256_hex(payload);
    let http = RecordedHttp::new().on(
        RecordedMethod::Get,
        "https://cfg.example/host.nix",
        200,
        payload,
    );

    for bad_url in [
        "http://cfg.example/host.nix",
        "file:///etc/shadow",
        "s3://bucket/host.nix",
        "https://user:pass@cfg.example/host.nix",
        "https://cfg.example/host.nix#frag",
        "not-a-url",
    ] {
        let bad_host = PointerDoc {
            host_nix_url: bad_url.into(),
            sha256: valid_sha.clone(),
            sig_url: None,
        };
        assert!(
            block_on(UserData::Pointer(bad_host).resolve(&http)).is_err(),
            "expected host_nix_url {bad_url:?} to be rejected"
        );

        let bad_sig = PointerDoc {
            host_nix_url: "https://cfg.example/host.nix".into(),
            sha256: valid_sha.clone(),
            sig_url: Some(bad_url.into()),
        };
        assert!(
            block_on(UserData::Pointer(bad_sig).resolve(&http)).is_err(),
            "expected sig_url {bad_url:?} to be rejected"
        );
    }

    for bad_sha in [
        "",
        "abcd",
        &valid_sha.to_uppercase(),
        &format!("sha256:{valid_sha}"),
        &"g".repeat(64),
        &"0".repeat(63),
        &"0".repeat(65),
    ] {
        let pointer = PointerDoc {
            host_nix_url: "https://cfg.example/host.nix".into(),
            sha256: bad_sha.into(),
            sig_url: None,
        };
        let error = block_on(UserData::Pointer(pointer).resolve(&http)).unwrap_err();
        assert!(
            error.to_string().contains("64 lowercase hexadecimal"),
            "unexpected error for sha256 {bad_sha:?}: {error:#}"
        );
    }
}

#[test]
fn native_cloud_fetchers_acquire_provider_user_data() {
    let cases: Vec<(Box<dyn PlatformFetcher>, &str, &[u8])> = vec![
        (
            Box::new(GcpFetcher),
            "http://169.254.169.254/computeMetadata/v1/instance/attributes/user-data",
            b"{ gcp = true; }",
        ),
        (
            Box::new(AzureFetcher),
            "http://169.254.169.254/metadata/instance/compute/userData?api-version=2021-02-01&format=text",
            b"eyBhenVyZSA9IHRydWU7IH0=",
        ),
        (
            Box::new(DigitalOceanFetcher),
            "http://169.254.169.254/metadata/v1/user-data",
            b"{ digitalocean = true; }",
        ),
        (
            Box::new(OpenStackImdsFetcher),
            "http://169.254.169.254/openstack/latest/user_data",
            b"{ openstack = true; }",
        ),
    ];

    for (fetcher, url, body) in cases {
        let mut http = RecordedHttp::new().on(RecordedMethod::Get, url, 200, body);
        if fetcher.platform_id() == "gcp" {
            http = http.on(
                RecordedMethod::Get,
                "http://169.254.169.254/computeMetadata/v1/instance/attributes/user-data-sig",
                404,
                b"",
            );
        }
        let user_data = block_on(fetcher.fetch_user_data(&http)).unwrap().unwrap();
        let UserData::Inline { payload, sig } = user_data else {
            panic!("{} returned a pointer unexpectedly", fetcher.platform_id());
        };
        assert!(
            payload.starts_with(b"{ "),
            "{} did not return decoded literal input: {:?}",
            fetcher.platform_id(),
            payload
        );
        assert!(sig.is_none());
    }
}

#[test]
fn gcp_fetcher_reads_optional_detached_user_data_sig_and_pointer_preserves_outer_sig() {
    let base = "http://169.254.169.254/computeMetadata/v1/instance/attributes";
    let http_with_sig = RecordedHttp::new()
        .on(
            RecordedMethod::Get,
            &format!("{base}/user-data"),
            200,
            b"{ gcp = true; }",
        )
        .on(
            RecordedMethod::Get,
            &format!("{base}/user-data-sig"),
            200,
            b"-----BEGIN SSH SIGNATURE-----\nGCP-SIG\n-----END SSH SIGNATURE-----\n",
        );

    let ud = block_on(GcpFetcher.fetch_user_data(&http_with_sig))
        .unwrap()
        .unwrap();
    assert_eq!(
        ud,
        UserData::Inline {
            payload: b"{ gcp = true; }".to_vec(),
            sig: Some(
                "-----BEGIN SSH SIGNATURE-----\nGCP-SIG\n-----END SSH SIGNATURE-----\n".to_string()
            ),
        }
    );

    // 404 on user-data-sig yields sig: None.
    let http_without_sig = RecordedHttp::new()
        .on(
            RecordedMethod::Get,
            &format!("{base}/user-data"),
            200,
            b"{ gcp = true; }",
        )
        .on(
            RecordedMethod::Get,
            &format!("{base}/user-data-sig"),
            404,
            b"",
        );
    let ud_unsigned = block_on(GcpFetcher.fetch_user_data(&http_without_sig))
        .unwrap()
        .unwrap();
    assert_eq!(
        ud_unsigned,
        UserData::Inline {
            payload: b"{ gcp = true; }".to_vec(),
            sig: None,
        }
    );

    // When inline user-data is a PointerDoc without sig_url, resolve() preserves the outer sig.
    let target_body = b"{ from_pointer = true; }";
    let pin = sha256_hex(target_body);
    let pointer_json =
        format!(r#"{{"host_nix_url":"https://cfg.example/host.nix","sha256":"{pin}"}}"#);
    let http_pointer = RecordedHttp::new()
        .on(
            RecordedMethod::Get,
            &format!("{base}/user-data"),
            200,
            pointer_json.as_bytes(),
        )
        .on(
            RecordedMethod::Get,
            &format!("{base}/user-data-sig"),
            200,
            b"OUTER-GCP-SIG",
        )
        .on(
            RecordedMethod::Get,
            "https://cfg.example/host.nix",
            200,
            target_body,
        );
    let ud_pointer = block_on(GcpFetcher.fetch_user_data(&http_pointer))
        .unwrap()
        .unwrap();
    let resolved = block_on(ud_pointer.resolve(&http_pointer)).unwrap();
    assert_eq!(resolved.payload, target_body);
    assert_eq!(resolved.sig.as_deref(), Some("OUTER-GCP-SIG"));

    // GcpFetcher::fetch_facts also queries link-local 169.254.169.254 without DNS.
    let instance_base = "http://169.254.169.254/computeMetadata/v1/instance";
    let http_facts = RecordedHttp::new()
        .on(
            RecordedMethod::Get,
            &format!("{instance_base}/zone"),
            200,
            b"projects/123456/zones/us-central1-a",
        )
        .on(
            RecordedMethod::Get,
            &format!("{instance_base}/hostname"),
            200,
            b"aos-gce-node.c.proj.internal",
        )
        .on(
            RecordedMethod::Get,
            &format!("{instance_base}/id"),
            200,
            b"9876543210",
        );
    let facts = block_on(GcpFetcher.fetch_facts(&http_facts)).unwrap();
    assert_eq!(
        facts.hostname.as_deref(),
        Some("aos-gce-node.c.proj.internal")
    );
    assert_eq!(facts.instance_id.as_deref(), Some("9876543210"));
    assert_eq!(facts.availability_zone.as_deref(), Some("us-central1-a"));
    assert_eq!(facts.region.as_deref(), Some("us-central1"));
}

#[test]
fn digitalocean_facts_include_static_and_anchor_networks() {
    let base = "http://169.254.169.254/metadata/v1";
    let interface = format!("{base}/interfaces/public/0");
    let http = RecordedHttp::new()
        .on(
            RecordedMethod::Get,
            &format!("{interface}/ipv4/address"),
            200,
            b"203.0.113.10",
        )
        .on(
            RecordedMethod::Get,
            &format!("{interface}/ipv4/netmask"),
            200,
            b"255.255.255.0",
        )
        .on(
            RecordedMethod::Get,
            &format!("{interface}/ipv4/gateway"),
            200,
            b"203.0.113.1",
        )
        .on(
            RecordedMethod::Get,
            &format!("{interface}/anchor_ipv4/address"),
            200,
            b"10.10.0.2",
        )
        .on(
            RecordedMethod::Get,
            &format!("{interface}/anchor_ipv4/netmask"),
            200,
            b"255.255.0.0",
        )
        .on(
            RecordedMethod::Get,
            &format!("{interface}/mac"),
            200,
            b"0A:1B:2C:3D:4E:5F",
        )
        .on(
            RecordedMethod::Get,
            &format!("{base}/dns/nameservers"),
            200,
            b"67.207.67.2\n67.207.67.3\n",
        )
        .on(
            RecordedMethod::Get,
            &format!("{base}/hostname"),
            200,
            b"do-1",
        )
        .on(RecordedMethod::Get, &format!("{base}/id"), 200, b"1001")
        .on(RecordedMethod::Get, &format!("{base}/region"), 200, b"nyc3");
    let facts = block_on(DigitalOceanFetcher.fetch_facts(&http)).unwrap();
    let network = facts.network.expect("DigitalOcean static network");
    assert_eq!(network.addresses, ["203.0.113.10/24", "10.10.0.2/16"]);
    assert_eq!(network.gateway.as_deref(), Some("203.0.113.1"));
    assert_eq!(network.dns, ["67.207.67.2", "67.207.67.3"]);
    assert_eq!(network.mac.as_deref(), Some("0a:1b:2c:3d:4e:5f"));
}

#[test]
fn openstack_imds_facts_include_network_data() {
    let base = "http://169.254.169.254/openstack/latest";
    let http = RecordedHttp::new()
        .on(
            RecordedMethod::Get,
            &format!("{base}/meta_data.json"),
            200,
            br#"{"hostname":"os-1","uuid":"u-1"}"#,
        )
        .on(
            RecordedMethod::Get,
            &format!("{base}/network_data.json"),
            200,
            br#"{"links":[{"id":"e0","ethernet_mac_address":"0A:00:00:00:00:01"}],"networks":[{"link":"e0","ip_address":"10.1.1.5","netmask":"255.255.255.0","gateway":"10.1.1.1"}]}"#,
        );
    let facts = block_on(OpenStackImdsFetcher.fetch_facts(&http)).unwrap();
    let network = facts.network.expect("OpenStack static network");
    assert_eq!(network.addresses, ["10.1.1.5/24"]);
    assert_eq!(network.gateway.as_deref(), Some("10.1.1.1"));
}
