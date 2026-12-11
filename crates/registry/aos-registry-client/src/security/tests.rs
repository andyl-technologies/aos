//! Unit tests for registry signing keys, trust stores, and SSH signature verification.

use super::*;
use aos_nar::cache::{
    NarCompression, NarInfoSigner, StaticNarInfoInput, render_static_narinfo,
};
use aos_nar::info;
use tempfile::TempDir;

// -- parse_signing_key --------------------------------------------------

#[test]
fn parse_signing_key_valid() {
    let (reg, algo, key) = parse_signing_key("aos-core:Ed25519:Xk9m2base64Qp4=").unwrap();
    assert_eq!(reg, "aos-core");
    assert_eq!(algo, "Ed25519");
    assert_eq!(key, "Xk9m2base64Qp4=");
}

#[test]
fn parse_signing_key_invalid_algorithm() {
    let result = parse_signing_key("aos-core:RSA2048:AAAA");
    assert!(result.is_err());
    let err = result.unwrap_err().to_string();
    assert!(err.contains("unsupported signing algorithm"), "got: {err}");
}

#[test]
fn parse_signing_key_malformed() {
    // Too few colons.
    assert!(parse_signing_key("aos-core:Ed25519").is_err());
    // No colons at all.
    assert!(parse_signing_key("justonestring").is_err());
    // Empty string.
    assert!(parse_signing_key("").is_err());
}

#[test]
fn same_ed25519_key_material_verifies_git_tag_and_narinfo_sig() {
    let registry = "registry";
    let seed = [7_u8; 32];
    let keypair = crate::sshkey::Ed25519Keypair::from_seed(seed);
    let signing_key = ed25519_dalek::SigningKey::from_bytes(&seed);
    let raw_public_key = signing_key.verifying_key().to_bytes();
    let ssh_public_b64 = keypair.public_key_base64();
    let nix_public_b64 = base64::engine::general_purpose::STANDARD.encode(raw_public_key);

    let aos_trust_key = keypair.trust_key_line(registry);
    let nix_trusted_public_key = format!("{registry}:{nix_public_b64}");
    let (parsed_registry, algorithm, parsed_ssh_public_b64) =
        parse_signing_key(&aos_trust_key).unwrap();
    assert_eq!(parsed_registry, registry);
    assert_eq!(algorithm, "Ed25519");
    assert_eq!(parsed_ssh_public_b64, ssh_public_b64);
    assert_ne!(parsed_ssh_public_b64, nix_public_b64);
    assert!(nix_trusted_public_key.starts_with("registry:"));

    let temp = TempDir::new().unwrap();
    let repo = temp.path().join("repo");
    fs::create_dir(&repo).unwrap();
    git(&repo, &["init"]);
    git(&repo, &["config", "user.name", registry]);
    git(&repo, &["config", "user.email", registry]);
    git(&repo, &["config", "commit.gpgsign", "false"]);
    fs::write(
        repo.join("registry.toml"),
        "[registry]\nname = \"registry\"\n",
    )
    .unwrap();
    git(&repo, &["add", "registry.toml"]);
    git(&repo, &["commit", "-m", "init"]);

    let private_key_path = temp.path().join("registry_signing_key");
    fs::write(&private_key_path, keypair.to_openssh_private_key(registry)).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&private_key_path, fs::Permissions::from_mode(0o600)).unwrap();
    }
    git(
        &repo,
        &[
            "-c",
            "gpg.format=ssh",
            "-c",
            &format!("user.signingkey={}", private_key_path.display()),
            "tag",
            "-s",
            "1.0.0",
            "-m",
            "release 1.0.0",
        ],
    );
    assert!(
        verify_tag_signature(&repo, "1.0.0", std::slice::from_ref(&aos_trust_key)).unwrap()
    );

    let signer_secret_b64 = base64::engine::general_purpose::STANDARD.encode(seed);
    let signer =
        NarInfoSigner::from_key_content(&format!("{registry}:{signer_secret_b64}")).unwrap();
    let refs = vec!["/nix/store/ref111-libc".to_string()];
    let input = StaticNarInfoInput {
        store_path: "/nix/store/abc123-hello",
        nar_hash: "sha256-ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0=",
        nar_size: 42,
        references: &refs,
        deriver: None,
        signatures: &[],
        file_hash: "sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=",
        file_size: 24,
        compression: NarCompression::Zstd,
    };
    let rendered = render_static_narinfo(&input, "/nix/store", Some(&signer)).unwrap();
    let parsed = info::parse(&rendered).unwrap();
    let (sig_name, sig_b64) = parsed.signatures[0].split_once(':').unwrap();
    assert_eq!(sig_name, registry);

    let signature_bytes = base64::engine::general_purpose::STANDARD
        .decode(sig_b64)
        .unwrap();
    let signature = ed25519_dalek::Signature::try_from(signature_bytes.as_slice()).unwrap();
    let verifying_key = ed25519_dalek::VerifyingKey::from_bytes(&raw_public_key).unwrap();
    let fingerprint_refs = vec!["/nix/store/ref111-libc".to_string()];
    let fingerprint = NarInfoSigner::fingerprint(
        &parsed.store_path,
        &parsed.nar_hash,
        parsed.nar_size as i64,
        &fingerprint_refs,
    );
    use ed25519_dalek::Verifier as _;
    verifying_key
        .verify(fingerprint.as_bytes(), &signature)
        .unwrap();
}

// -- key_fingerprint ----------------------------------------------------

#[test]
fn key_fingerprint_deterministic() {
    let fp1 = key_fingerprint("Xk9m2base64Qp4=");
    let fp2 = key_fingerprint("Xk9m2base64Qp4=");
    assert_eq!(fp1, fp2);
    assert_eq!(fp1.len(), 8);
}

#[test]
fn key_fingerprint_different_keys() {
    let fp1 = key_fingerprint("AAAAAAAAAA==");
    let fp2 = key_fingerprint("BBBBBBBBBB==");
    assert_ne!(fp1, fp2);
}

// -- KeyStore -----------------------------------------------------------

#[test]
fn key_store_lookup_found() {
    let tmp = TempDir::new().unwrap();
    let dir = tmp.path().join("keys");
    fs::create_dir_all(&dir).unwrap();
    fs::write(
        dir.join("aos-core.pub"),
        "aos-core:Ed25519:Xk9m2base64Qp4=\n",
    )
    .unwrap();

    let store = KeyStore::new(vec![dir]);
    let key = store.lookup("aos-core").expect("key should be found");
    assert_eq!(key.registry, "aos-core");
    assert_eq!(key.algorithm, "Ed25519");
    assert_eq!(key.public_key, "Xk9m2base64Qp4=");
}

#[test]
fn key_store_lookup_not_found() {
    let tmp = TempDir::new().unwrap();
    let store = KeyStore::new(vec![tmp.path().to_path_buf()]);
    assert!(store.lookup("nonexistent").is_none());
}

#[test]
fn key_store_store_and_lookup() {
    let tmp = TempDir::new().unwrap();
    let dir = tmp.path().join("keys");
    let store = KeyStore::new(vec![dir.clone()]);

    let key = TrustedKey {
        registry: "my-reg".into(),
        algorithm: "Ed25519".into(),
        public_key: "AAAAAAAAAA==".into(),
        fingerprint: key_fingerprint("AAAAAAAAAA=="),
        source: KeySource::Tofu,
    };

    store.store(&key).unwrap();

    // The key should now be discoverable.
    let found = store.lookup("my-reg").expect("key should be found");
    assert_eq!(found.registry, "my-reg");
    assert_eq!(found.public_key, "AAAAAAAAAA==");
}

#[test]
fn key_store_stores_multiple_rotation_keys() {
    let tmp = TempDir::new().unwrap();
    let dir = tmp.path().join("keys");
    let store = KeyStore::new(vec![dir]);

    for public_key in ["AAAAAAAAAA==", "BBBBBBBBBB=="] {
        store
            .store(&TrustedKey {
                registry: "my-reg".into(),
                algorithm: "Ed25519".into(),
                public_key: public_key.into(),
                fingerprint: key_fingerprint(public_key),
                source: KeySource::Tofu,
            })
            .unwrap();
    }

    let keys = store.lookup_all("my-reg");
    assert_eq!(keys.len(), 2);
    assert!(keys.iter().any(|key| key.public_key == "AAAAAAAAAA=="));
    assert!(keys.iter().any(|key| key.public_key == "BBBBBBBBBB=="));
}

#[test]
fn key_store_remove() {
    let tmp = TempDir::new().unwrap();
    let dir = tmp.path().join("keys");
    fs::create_dir_all(&dir).unwrap();
    fs::write(
        dir.join("aos-core.pub"),
        "aos-core:Ed25519:Xk9m2base64Qp4=\n",
    )
    .unwrap();

    let store = KeyStore::new(vec![dir]);
    assert!(store.remove("aos-core").unwrap());
    assert!(store.lookup("aos-core").is_none());
    assert!(store.bootstrap_disabled("aos-core").unwrap());
    // Removing again should return false.
    assert!(!store.remove("aos-core").unwrap());
}

#[test]
fn key_store_remove_masks_anchor_keys() {
    let tmp = TempDir::new().unwrap();
    let writable = tmp.path().join("writable");
    let anchors = tmp.path().join("anchors");
    fs::create_dir_all(&writable).unwrap();
    fs::create_dir_all(&anchors).unwrap();
    fs::write(anchors.join("core.pub"), "core:Ed25519:AAAA\n").unwrap();

    let store = KeyStore::new(vec![writable.clone(), anchors.clone()]);
    assert!(store.remove("core").unwrap());
    assert_eq!(
        fs::read_to_string(anchors.join("core.pub")).unwrap(),
        "core:Ed25519:AAAA\n"
    );
    assert_eq!(
        fs::read_to_string(writable.join("core.pub")).unwrap(),
        "# bootstrap disabled\n# revoked: core:Ed25519:AAAA\n"
    );
    assert!(store.lookup_all("core").is_empty());
    assert!(store.bootstrap_disabled("core").unwrap());
    assert!(!store.remove("core").unwrap());
}

#[test]
fn key_store_remove_records_configuration_only_bootstrap_key() {
    let tmp = TempDir::new().unwrap();
    let writable = tmp.path().join("writable");
    let store = KeyStore::new(vec![writable.clone()]);
    let configured = vec!["core:Ed25519:AAAA".to_string()];

    assert!(
        store
            .remove_with_bootstrap_keys("core", &configured)
            .unwrap()
    );

    assert!(store.bootstrap_disabled("core").unwrap());
    assert_eq!(
        fs::read_to_string(writable.join("core.pub")).unwrap(),
        "# bootstrap disabled\n# revoked: core:Ed25519:AAAA\n"
    );

    store
        .store(&TrustedKey {
            registry: "core".into(),
            algorithm: "Ed25519".into(),
            public_key: "AAAA".into(),
            fingerprint: key_fingerprint("AAAA"),
            source: KeySource::Tofu,
        })
        .unwrap();

    assert!(!store.bootstrap_disabled("core").unwrap());
    assert_eq!(store.lookup_all("core").len(), 1);
}

// -- multi-key verification ----------------------------------------------

/// Build a `registry:Ed25519:<base64>` trust key line and write the
/// matching OpenSSH private key file, returning `(trust_key, key_path)`.
fn test_keypair(dir: &Path, registry: &str, seed: [u8; 32], name: &str) -> (String, PathBuf) {
    let keypair = crate::sshkey::Ed25519Keypair::from_seed(seed);
    let trust_key = keypair.trust_key_line(registry);

    let key_path = dir.join(name);
    fs::write(&key_path, keypair.to_openssh_private_key(registry)).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();
    }
    (trust_key, key_path)
}

#[test]
fn verify_tag_signature_accepts_any_key_in_set() {
    let temp = TempDir::new().unwrap();
    let repo = temp.path().join("repo");
    fs::create_dir(&repo).unwrap();
    git(&repo, &["init"]);
    git(&repo, &["config", "user.name", "registry"]);
    git(&repo, &["config", "user.email", "registry"]);
    git(&repo, &["config", "commit.gpgsign", "false"]);
    fs::write(repo.join("file"), "content").unwrap();
    git(&repo, &["add", "file"]);
    git(&repo, &["commit", "-m", "init"]);

    let (key_a, _path_a) = test_keypair(temp.path(), "registry", [1_u8; 32], "key_a");
    let (key_b, path_b) = test_keypair(temp.path(), "registry", [2_u8; 32], "key_b");

    // Tag signed by B.
    git(
        &repo,
        &[
            "-c",
            "gpg.format=ssh",
            "-c",
            &format!("user.signingkey={}", path_b.display()),
            "tag",
            "-s",
            "1.0.0",
            "-m",
            "release 1.0.0",
        ],
    );

    // Verifies when B is anywhere in the trusted set.
    assert!(verify_tag_signature(&repo, "1.0.0", &[key_a.clone(), key_b.clone()]).unwrap());
    assert!(verify_tag_signature(&repo, "1.0.0", std::slice::from_ref(&key_b)).unwrap());
    // Fails when the set lacks B.
    assert!(!verify_tag_signature(&repo, "1.0.0", std::slice::from_ref(&key_a)).unwrap());
    // An empty trusted set is a hard error, never a pass.
    let err = verify_tag_signature(&repo, "1.0.0", &[]).unwrap_err();
    assert!(
        format!("{err:#}").contains("empty trusted key set"),
        "{err:#}"
    );
}

#[test]
fn verify_commit_signature_accepts_any_key_in_set() {
    let temp = TempDir::new().unwrap();
    let repo = temp.path().join("repo");
    fs::create_dir(&repo).unwrap();
    // SHA-256 repo, matching the registry's object format.
    git(&repo, &["init", "--object-format=sha256"]);
    git(&repo, &["config", "user.name", "registry"]);
    git(&repo, &["config", "user.email", "registry"]);

    let (key_a, _path_a) = test_keypair(temp.path(), "registry", [1_u8; 32], "key_a");
    let (key_b, path_b) = test_keypair(temp.path(), "registry", [2_u8; 32], "key_b");

    fs::write(repo.join("file"), "content").unwrap();
    git(&repo, &["add", "file"]);
    // Commit signed by B with an SSH key (gpg.format=ssh), the same way the
    // registry head commit is signed.
    git(
        &repo,
        &[
            "-c",
            "gpg.format=ssh",
            "-c",
            &format!("user.signingkey={}", path_b.display()),
            "-c",
            "commit.gpgsign=true",
            "commit",
            "-m",
            "signed commit",
        ],
    );
    let out = std::process::Command::new("git")
        .args(["rev-parse", "HEAD"])
        .current_dir(&repo)
        .output()
        .unwrap();
    let head = String::from_utf8(out.stdout).unwrap().trim().to_string();

    assert!(
        verify_commit_signature(&repo, &head, &[key_a.clone(), key_b.clone()]).unwrap(),
        "commit signed by B must verify when B is in the trusted set"
    );
    assert!(
        !verify_commit_signature(&repo, &head, std::slice::from_ref(&key_a)).unwrap(),
        "must not verify when the signing key is absent"
    );
}

// -- revoked-key exclusions ----------------------------------------------

#[test]
fn lookup_all_filters_revoked_exclusions_across_dirs() {
    let tmp = TempDir::new().unwrap();
    let writable = tmp.path().join("writable");
    let anchors = tmp.path().join("anchors");
    fs::create_dir_all(&writable).unwrap();
    fs::create_dir_all(&anchors).unwrap();

    // Read-only anchor still lists a revoked key A alongside B.
    fs::write(
        anchors.join("core.pub"),
        "core:Ed25519:AAAA\ncore:Ed25519:BBBB\n",
    )
    .unwrap();
    // The writable store pins B and masks A.
    fs::write(
        writable.join("core.pub"),
        "core:Ed25519:BBBB\n# revoked: core:Ed25519:AAAA\n",
    )
    .unwrap();

    let store = KeyStore::new(vec![writable, anchors]);
    let keys = store.lookup_all("core");
    let lines: Vec<String> = keys.iter().map(TrustedKey::key_line).collect();
    assert!(
        !lines.contains(&"core:Ed25519:AAAA".to_string()),
        "{lines:?}"
    );
    assert!(lines.contains(&"core:Ed25519:BBBB".to_string()));
    assert_eq!(
        store.revoked_fingerprints("core"),
        vec![key_fingerprint("AAAA")]
    );
}

#[test]
fn store_preserves_exclusion_lines() {
    let tmp = TempDir::new().unwrap();
    let writable = tmp.path().join("writable");
    fs::create_dir_all(&writable).unwrap();
    fs::write(
        writable.join("core.pub"),
        "core:Ed25519:BBBB\n# revoked: core:Ed25519:AAAA\n",
    )
    .unwrap();

    let store = KeyStore::new(vec![writable.clone()]);
    store
        .store(&TrustedKey {
            registry: "core".into(),
            algorithm: "Ed25519".into(),
            public_key: "CCCC".into(),
            fingerprint: key_fingerprint("CCCC"),
            source: KeySource::Tofu,
        })
        .unwrap();

    let content = fs::read_to_string(writable.join("core.pub")).unwrap();
    assert!(
        content.contains("# revoked: core:Ed25519:AAAA"),
        "{content}"
    );
    assert!(content.contains("core:Ed25519:CCCC"));
}

#[test]
fn store_unrevokes_explicitly_pinned_key() {
    let tmp = TempDir::new().unwrap();
    let writable = tmp.path().join("writable");
    fs::create_dir_all(&writable).unwrap();
    fs::write(writable.join("core.pub"), "# revoked: core:Ed25519:AAAA\n").unwrap();

    let store = KeyStore::new(vec![writable.clone()]);
    store
        .store(&TrustedKey {
            registry: "core".into(),
            algorithm: "Ed25519".into(),
            public_key: "AAAA".into(),
            fingerprint: key_fingerprint("AAAA"),
            source: KeySource::Tofu,
        })
        .unwrap();

    let content = fs::read_to_string(writable.join("core.pub")).unwrap();
    assert!(!content.contains("# revoked:"), "{content}");
    let keys = store.lookup_all("core");
    assert_eq!(keys.len(), 1);
    assert_eq!(keys[0].public_key, "AAAA");
}

#[test]
fn sync_registry_keys_pins_unpins_and_masks() {
    let tmp = TempDir::new().unwrap();
    let writable = tmp.path().join("writable");
    let anchors = tmp.path().join("anchors");
    fs::create_dir_all(&writable).unwrap();
    fs::create_dir_all(&anchors).unwrap();

    // Image anchor ships A; the writable store pinned A earlier.
    fs::write(anchors.join("core.pub"), "core:Ed25519:AAAA\n").unwrap();
    fs::write(writable.join("core.pub"), "core:Ed25519:AAAA\n").unwrap();

    let store = KeyStore::new(vec![writable.clone(), anchors]);
    // Roster rotated to B only: A must be unpinned and masked.
    let active = vec![TrustedKey {
        registry: "core".into(),
        algorithm: "Ed25519".into(),
        public_key: "BBBB".into(),
        fingerprint: key_fingerprint("BBBB"),
        source: KeySource::Tofu,
    }];
    let report = store.sync_registry_keys("core", &active).unwrap();
    assert_eq!(report.pinned, 1);
    assert_eq!(report.unpinned, 1);
    assert_eq!(report.masked, 1);

    let keys = store.lookup_all("core");
    let lines: Vec<String> = keys.iter().map(TrustedKey::key_line).collect();
    assert_eq!(lines, vec!["core:Ed25519:BBBB".to_string()]);
    let masked_content = fs::read_to_string(writable.join("core.pub")).unwrap();

    let report = store.sync_registry_keys("core", &active).unwrap();
    assert!(report.is_noop(), "{report:?}");
    let repeat_content = fs::read_to_string(writable.join("core.pub")).unwrap();
    assert_eq!(repeat_content, masked_content);

    // Re-enrolling A drops its exclusion and reports the pin.
    let active = vec![
        active[0].clone(),
        TrustedKey {
            registry: "core".into(),
            algorithm: "Ed25519".into(),
            public_key: "AAAA".into(),
            fingerprint: key_fingerprint("AAAA"),
            source: KeySource::Tofu,
        },
    ];
    let report = store.sync_registry_keys("core", &active).unwrap();
    assert_eq!(report.pinned, 1);
    assert_eq!(report.unpinned, 0);
    assert_eq!(report.masked, 0);
    let content = fs::read_to_string(writable.join("core.pub")).unwrap();
    assert!(!content.contains("# revoked:"), "{content}");
    assert_eq!(store.lookup_all("core").len(), 2);
}

fn git(repo: &Path, args: &[&str]) {
    crate::testutil::git(repo, args);
}
