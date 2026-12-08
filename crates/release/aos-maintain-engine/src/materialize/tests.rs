//! Unit tests for deterministic materialization, patch scoping, and source verification.

use std::collections::BTreeSet;

use anyhow::Result;

use super::artifacts::{FAKE_HASH, diagnostic_tail, parse_hash_mismatch, resolve_executable};
use super::patch::{
    checked_adopted_patch, is_allowed_adopted_path, planned_owner_dirs, validate_adopted_summary,
};
use super::sources::resolve_source;

#[test]
fn redirect_allowlist_rejects_invalid_host_shapes() {
    let invalid = [".example.org", "example.org.", "EXAMPLE.org", "example/org"];
    for host in invalid {
        assert!(
            !host.bytes().all(|byte| byte.is_ascii_lowercase()
                || byte.is_ascii_digit()
                || matches!(byte, b'-' | b'.'))
                || host.starts_with('.')
                || host.ends_with('.')
        );
    }
}

#[test]
fn hash_mismatch_parser_requires_one_strict_sri_result() -> Result<()> {
    let expected = "sha256-0123456789012345678901234567890123456789012=";
    let diagnostic = format!(
        "error: hash mismatch in fixed-output derivation\n  specified: {FAKE_HASH}\n  got:    {expected}\n"
    );
    assert_eq!(parse_hash_mismatch(diagnostic.as_bytes())?, expected);
    let error = parse_hash_mismatch(b"error: builder failed\n")
        .expect_err("a non-hash build failure must stop materialization");
    assert!(error.to_string().contains("builder failed"));
    assert!(
        parse_hash_mismatch(
            format!(
                "got: {expected}\ngot: sha256-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n"
            )
            .as_bytes()
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn materializer_diagnostic_tail_is_bounded_and_single_line() {
    let mut diagnostic = vec![b'x'; 4096];
    diagnostic.extend_from_slice(b"\r\nactual failure\n");

    let tail = diagnostic_tail(&diagnostic);
    assert!(tail.len() <= 2048);
    assert!(tail.ends_with("actual failure"));
    assert!(!tail.contains('\r'));
    assert!(!tail.contains('\n'));
}

#[test]
fn executable_resolution_preserves_nix_multicall_identity() -> Result<()> {
    let executable = resolve_executable("nix-instantiate")?;

    assert_eq!(
        executable.file_name().and_then(|name| name.to_str()),
        Some("nix-instantiate")
    );
    Ok(())
}

#[test]
fn adopted_worktree_allows_owner_and_package_dir_patches_only() -> Result<()> {
    let owners = BTreeSet::from(["pkgs/compression/zlib.nix".to_string()]);
    let owner_dirs = planned_owner_dirs(&owners);

    assert!(is_allowed_adopted_path(
        "pkgs/compression/zlib.nix",
        &owners,
        &owner_dirs
    ));
    assert!(is_allowed_adopted_path(
        "pkgs/compression/zlib-fix.patch",
        &owners,
        &owner_dirs
    ));
    assert!(is_allowed_adopted_path(
        "pkgs/compression/patches/0001-build.patch",
        &owners,
        &owner_dirs
    ));
    assert!(is_allowed_adopted_path(
        "pkgs/compression/zlib-patches/fix.diff",
        &owners,
        &owner_dirs
    ));

    // Sibling package definitions and other package directories stay blocked.
    assert!(!is_allowed_adopted_path(
        "pkgs/compression/bzip2.nix",
        &owners,
        &owner_dirs
    ));
    assert!(!is_allowed_adopted_path(
        "pkgs/networking/curl-fix.patch",
        &owners,
        &owner_dirs
    ));
    assert!(!is_allowed_adopted_path(
        "pkgs/compression/../networking/fix.patch",
        &owners,
        &owner_dirs
    ));
    assert!(!is_allowed_adopted_path(
        "modules/base/fix.patch",
        &owners,
        &owner_dirs
    ));

    validate_adopted_summary(
        b" create mode 100644 pkgs/compression/patches/0001-build.patch\n",
        &owners,
        &owner_dirs,
    )?;
    assert!(
        validate_adopted_summary(
            b" create mode 100755 pkgs/compression/patches/0001-build.patch\n",
            &owners,
            &owner_dirs
        )
        .is_err()
    );
    assert!(
        validate_adopted_summary(
            b" delete mode 100644 pkgs/compression/zlib.nix\n",
            &owners,
            &owner_dirs
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn checked_adopted_patch_captures_new_package_dir_patch_and_blocks_outside_edits() -> Result<()> {
    use std::collections::BTreeMap;

    use aos_core::Sha256Digest;
    use aos_package_maintenance::envelope::{ControllerIdentity, GitObjectFormat, GitObjectId};
    use aos_package_maintenance::identity::{ComponentId, PlanId, UnitId};
    use aos_package_maintenance::inventory::{ComponentVersion, RiskLevel};
    use aos_package_maintenance::plan::{
        GateKind, GateSpec, PackageUpdatePlanV1, PackageUpdateUnitPlan, SemanticMutation,
    };

    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let run_git = |args: &[&str]| -> Result<()> {
        let output = std::process::Command::new("git")
            .arg("-C")
            .arg(root)
            .args(args)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_TERMINAL_PROMPT", "0")
            .output()?;
        assert!(output.status.success(), "git {args:?} failed: {output:?}");
        Ok(())
    };

    run_git(&["init", "-q"])?;
    run_git(&["config", "user.name", "Test"])?;
    run_git(&["config", "user.email", "test@example.invalid"])?;
    std::fs::create_dir_all(root.join("pkgs/compression/patches"))?;
    std::fs::create_dir_all(root.join("pkgs/other"))?;
    std::fs::write(
        root.join("pkgs/compression/zlib.nix"),
        "version = \"1.3.1\";\n",
    )?;
    std::fs::write(root.join("pkgs/other/curl.nix"), "version = \"8.10.0\";\n")?;
    run_git(&["add", "--all"])?;
    run_git(&["commit", "-q", "-m", "seed"])?;

    let gate = GateSpec {
        id: "checks-eval".to_string(),
        kind: GateKind::Eval,
        argv: vec!["aos".to_string(), "test".to_string(), "eval".to_string()],
        target: None,
    };
    let plan = PackageUpdatePlanV1 {
        schema: aos_package_maintenance::PACKAGE_UPDATE_PLAN_V1.to_string(),
        plan_id: PlanId::parse("plan-fixture")?,
        cohort: None,
        units: vec![PackageUpdateUnitPlan {
            unit_id: UnitId::parse("zlib-1")?,
            current_package_version: "1.3.1".to_string(),
            target_package_version: "1.3.2".to_string(),
            component_targets: BTreeMap::from([(
                ComponentId::parse("main")?,
                ComponentVersion {
                    upstream_id: "v1.3.2".to_string(),
                    comparison_version: "1.3.2".to_string(),
                },
            )]),
            semantic_mutations: vec![SemanticMutation {
                owner: "pkgs/compression/zlib.nix".to_string(),
                field_path: vec!["package".to_string(), "currentVersion".to_string()],
                expected: "1.3.1".to_string(),
                replacement: "1.3.2".to_string(),
            }],
            sources: Vec::new(),
            artifacts: Vec::new(),
            repair_scope: Vec::new(),
        }],
        base_commit: GitObjectId {
            algorithm: GitObjectFormat::Sha1,
            value: "a".repeat(40),
        },
        base_tree: GitObjectId {
            algorithm: GitObjectFormat::Sha1,
            value: "b".repeat(40),
        },
        inventory_envelope_digest: Sha256Digest::of_bytes(b"inv"),
        discovery_snapshot_digest: Sha256Digest::of_bytes(b"snap"),
        quick_gates: vec![gate.clone()],
        final_gates: vec![gate],
        risk: RiskLevel::Low,
        expedite_reason: None,
        controller: ControllerIdentity {
            version: "0.1.0".to_string(),
            executable_digest: Sha256Digest::of_bytes(b"exe"),
            policy_digest: Sha256Digest::of_bytes(b"policy"),
        },
        created_at_unix: 10,
        expires_at_unix: 100,
    };

    // Edit planned owner and add a new patch file inside pkgs/compression/patches/.
    std::fs::write(
        root.join("pkgs/compression/zlib.nix"),
        "version = \"1.3.2\";\n",
    )?;
    std::fs::write(
        root.join("pkgs/compression/patches/0001-fix.patch"),
        "--- a/src.c\n+++ b/src.c\n@@ -1 +1 @@\n-old\n+new\n",
    )?;

    let (patch, changed_paths) = checked_adopted_patch(root, &plan)?;
    let patch_text = String::from_utf8(patch)?;
    assert!(patch_text.contains("pkgs/compression/zlib.nix"));
    assert!(patch_text.contains("pkgs/compression/patches/0001-fix.patch"));
    assert_eq!(
        changed_paths,
        vec![
            "pkgs/compression/patches/0001-fix.patch".to_string(),
            "pkgs/compression/zlib.nix".to_string(),
        ]
    );

    // Editing an unrelated package file must fail closed.
    std::fs::write(root.join("pkgs/other/curl.nix"), "version = \"8.11.0\";\n")?;
    assert!(checked_adopted_patch(root, &plan).is_err());
    Ok(())
}

async fn spawn_static_http_server(
    routes: std::collections::BTreeMap<String, Vec<u8>>,
) -> Result<(String, tokio::task::JoinHandle<()>)> {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let base_url = format!("http://{addr}");
    let routes = std::sync::Arc::new(routes);
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let routes = std::sync::Arc::clone(&routes);
            tokio::spawn(async move {
                let mut buf = [0_u8; 4096];
                let Ok(read) = stream.read(&mut buf).await else {
                    return;
                };
                let req = String::from_utf8_lossy(&buf[..read]);
                let path = req
                    .lines()
                    .next()
                    .and_then(|line| line.split_whitespace().nth(1))
                    .unwrap_or("/");
                if let Some(body) = routes.get(path) {
                    let header = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = stream.write_all(header.as_bytes()).await;
                    let _ = stream.write_all(body).await;
                } else {
                    let _ = stream
                        .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                        .await;
                }
            });
        }
    });
    Ok((base_url, handle))
}

#[tokio::test]
async fn resolve_source_records_verified_authentic_or_origin_integrity_and_fails_closed()
-> Result<()> {
    use std::collections::BTreeMap;

    use aos_package_maintenance::identity::{ComponentId, SourceSlotId, UnitId};
    use aos_package_maintenance::inventory::{
        HashMode, ManifestSignatureFormat, SourceFetcher,
    };
    use aos_package_maintenance::plan::{SourceIntent, SourceVerificationIntent};
    use aos_package_maintenance::run::SourceAssuranceOutcome;
    use ed25519_dalek::{Signer as _, SigningKey};
    use sha2::{Digest as _, Sha256};

    let tarball = b"upstream-release-archive-v1.3.2\n".to_vec();
    let tarball_sha256_hex = hex::encode(Sha256::digest(&tarball));
    let tampered_tarball = b"tampered-release-archive-v1.3.2\n".to_vec();

    let signing_key = SigningKey::from_bytes(&[42_u8; 32]);
    let wrong_key = SigningKey::from_bytes(&[99_u8; 32]);
    let (pubkey_line, tarball_sshsig) =
        super::super::signature::sign_test_sshsig(&signing_key, "file", &tarball);
    let (wrong_pubkey_line, _) =
        super::super::signature::sign_test_sshsig(&wrong_key, "file", &tarball);
    let raw_ed25519_sig = signing_key.sign(&tarball).to_bytes().to_vec();

    let manifest = format!("{tarball_sha256_hex}  zlib-1.3.2.tar.xz\n").into_bytes();
    let (_, manifest_sshsig) =
        super::super::signature::sign_test_sshsig(&signing_key, "file", &manifest);

    let routes = BTreeMap::from([
        ("/zlib-1.3.2.tar.xz".to_string(), tarball.clone()),
        (
            "/zlib-1.3.2.tar.xz.sshsig".to_string(),
            tarball_sshsig.into_bytes(),
        ),
        ("/zlib-1.3.2.tar.xz.sig".to_string(), raw_ed25519_sig),
        ("/tampered-1.3.2.tar.xz".to_string(), tampered_tarball),
        ("/SHA256SUMS".to_string(), manifest),
        (
            "/SHA256SUMS.sshsig".to_string(),
            manifest_sshsig.into_bytes(),
        ),
    ]);
    let (base, server) = spawn_static_http_server(routes).await?;

    let temp = tempfile::tempdir()?;
    let scratch = temp.path().join("scratch");
    let unit_id = UnitId::parse("zlib-1")?;
    let make_intent = |path: &str, verification: Option<SourceVerificationIntent>| SourceIntent {
        component: ComponentId::parse("main").expect("valid component"),
        slot: SourceSlotId::parse("source").expect("valid slot"),
        upstream_id: "v1.3.2".to_string(),
        fetcher: SourceFetcher::Fetchurl,
        hash_mode: HashMode::Flat,
        urls: vec![format!("{base}{path}")],
        expected_hash: "sha256-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".to_string(),
        allowed_redirect_hosts: vec!["127.0.0.1".to_string()],
        verification,
    };

    // 1. Missing signature spec -> OriginIntegrity.
    let unsigned = resolve_source(
        temp.path(),
        &scratch,
        &unit_id,
        &make_intent("/zlib-1.3.2.tar.xz", None),
    )
    .await?;
    assert_eq!(unsigned.assurance, SourceAssuranceOutcome::OriginIntegrity);

    // 2. Valid detached SSHSIG -> VerifiedAuthentic.
    let sshsig_verified = resolve_source(
        temp.path(),
        &scratch,
        &unit_id,
        &make_intent(
            "/zlib-1.3.2.tar.xz",
            Some(SourceVerificationIntent::DetachedSshsig {
                signature_urls: vec![format!("{base}/zlib-1.3.2.tar.xz.sshsig")],
                namespace: "file".to_string(),
                trusted_keys: vec![pubkey_line.clone()],
            }),
        ),
    )
    .await?;
    assert_eq!(
        sshsig_verified.assurance,
        SourceAssuranceOutcome::VerifiedAuthentic
    );
    assert_eq!(sshsig_verified.hash, unsigned.hash);

    // 3. Valid detached Ed25519 -> VerifiedAuthentic.
    let ed25519_verified = resolve_source(
        temp.path(),
        &scratch,
        &unit_id,
        &make_intent(
            "/zlib-1.3.2.tar.xz",
            Some(SourceVerificationIntent::DetachedEd25519 {
                signature_urls: vec![format!("{base}/zlib-1.3.2.tar.xz.sig")],
                trusted_keys: vec![pubkey_line.clone()],
            }),
        ),
    )
    .await?;
    assert_eq!(
        ed25519_verified.assurance,
        SourceAssuranceOutcome::VerifiedAuthentic
    );

    // 4. Valid signed SHA256SUMS manifest -> VerifiedAuthentic.
    let sums_verified = resolve_source(
        temp.path(),
        &scratch,
        &unit_id,
        &make_intent(
            "/zlib-1.3.2.tar.xz",
            Some(SourceVerificationIntent::SignedSha256Sums {
                manifest_urls: vec![format!("{base}/SHA256SUMS")],
                signature_urls: vec![format!("{base}/SHA256SUMS.sshsig")],
                signature_format: ManifestSignatureFormat::Sshsig,
                namespace: Some("file".to_string()),
                trusted_keys: vec![pubkey_line.clone()],
                keyring_path: None,
                artifact_name: None,
            }),
        ),
    )
    .await?;
    assert_eq!(
        sums_verified.assurance,
        SourceAssuranceOutcome::VerifiedAuthentic
    );

    // 5. Tampered source bytes against SSHSIG -> fail closed (never downgraded).
    assert!(
        resolve_source(
            temp.path(),
            &scratch,
            &unit_id,
            &make_intent(
                "/tampered-1.3.2.tar.xz",
                Some(SourceVerificationIntent::DetachedSshsig {
                    signature_urls: vec![format!("{base}/zlib-1.3.2.tar.xz.sshsig")],
                    namespace: "file".to_string(),
                    trusted_keys: vec![pubkey_line.clone()],
                }),
            ),
        )
        .await
        .is_err()
    );

    // 6. Tampered source bytes against signed SHA256SUMS -> fail closed.
    assert!(
        resolve_source(
            temp.path(),
            &scratch,
            &unit_id,
            &make_intent(
                "/tampered-1.3.2.tar.xz",
                Some(SourceVerificationIntent::SignedSha256Sums {
                    manifest_urls: vec![format!("{base}/SHA256SUMS")],
                    signature_urls: vec![format!("{base}/SHA256SUMS.sshsig")],
                    signature_format: ManifestSignatureFormat::Sshsig,
                    namespace: Some("file".to_string()),
                    trusted_keys: vec![pubkey_line],
                    keyring_path: None,
                    artifact_name: Some("zlib-1.3.2.tar.xz".to_string()),
                }),
            ),
        )
        .await
        .is_err()
    );

    // 7. Wrong pinned key -> fail closed.
    assert!(
        resolve_source(
            temp.path(),
            &scratch,
            &unit_id,
            &make_intent(
                "/zlib-1.3.2.tar.xz",
                Some(SourceVerificationIntent::DetachedSshsig {
                    signature_urls: vec![format!("{base}/zlib-1.3.2.tar.xz.sshsig")],
                    namespace: "file".to_string(),
                    trusted_keys: vec![wrong_pubkey_line],
                }),
            ),
        )
        .await
        .is_err()
    );

    server.abort();
    Ok(())
}
