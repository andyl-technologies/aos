//! Unit tests for TUF metadata signing, threshold verification, and root rotation.

use super::*;
use crate::security::sign_payload_signature;
use crate::sshkey::Ed25519Keypair;
use crate::testutil;
use aos_registry_format::consumer::RegistryState;
use std::path::PathBuf;
use tempfile::TempDir;

struct TestKey {
    id: String,
    trust: String,
    private: PathBuf,
}

#[test]
fn threshold_verification_requires_enough_distinct_signatures() {
    let tmp = TempDir::new().unwrap();
    let a = write_test_key(tmp.path(), "core", "a", [1; 32]);
    let b = write_test_key(tmp.path(), "core", "b", [2; 32]);
    let (keys, roles) = two_key_policy(&a, &b, 2);
    let signed = RootSigned {
        schema: SCHEMA_ROOT.to_string(),
        spec_version: SPEC_VERSION.to_string(),
        registry: "core".to_string(),
        version: 1,
        expires: "2030-01-01T00:00:00Z".to_string(),
        keys,
        roles,
    };
    let payload = signed_payload_bytes(&signed).unwrap();
    let sig_a = sign_payload_signature(&a.private, SIGNATURE_NAMESPACE, &payload).unwrap();
    let mut envelope = Envelope {
        signed,
        signatures: vec![TufSignature {
            key_id: a.id.clone(),
            sig: sig_a,
        }],
    };

    let err = verify_envelope(
        &envelope,
        ROLE_ROOT,
        &envelope.signed.keys,
        &envelope.signed.roles,
        None,
    )
    .unwrap_err();
    assert!(format!("{err:#}").contains("1/2 required"));

    let sig_b = sign_payload_signature(&b.private, SIGNATURE_NAMESPACE, &payload).unwrap();
    envelope.signatures.push(TufSignature {
        key_id: b.id.clone(),
        sig: sig_b,
    });
    verify_envelope(
        &envelope,
        ROLE_ROOT,
        &envelope.signed.keys,
        &envelope.signed.roles,
        None,
    )
    .unwrap();
}

#[test]
fn commit_metadata_verification_rejects_catalog_mix_and_match() {
    let tmp = TempDir::new().unwrap();
    let repo = init_repo(tmp.path());
    let key = write_test_key(tmp.path(), "core", "a", [3; 32]);
    fs::write(repo.join("registry.toml"), "[registry]\nname = \"core\"\n").unwrap();
    fs::create_dir_all(repo.join("packages/w")).unwrap();
    fs::write(repo.join("packages/w/web.toml"), "name = \"web\"\n").unwrap();
    testutil::git(&repo, &["add", "."]);
    testutil::git(&repo, &["commit", "-m", "package"]);
    write_release_metadata_worktree(
        &repo,
        "core",
        &semver::Version::new(1, 0, 0),
        &[metadata_signer(&key)],
    )
    .unwrap();
    testutil::git(&repo, &["add", "."]);
    testutil::git(&repo, &["commit", "-m", "release"]);
    let commit = testutil::git(&repo, &["rev-parse", "HEAD"]);
    let state = RegistryState::default();
    verify_commit_metadata(
        &aos_registry_client::registry::tuf::CommitMetadataVerification {
            repo_dir: &repo,
            registry: "core",
            commit: &commit,
            previous_commit: None,
            trusted_keys: std::slice::from_ref(&key.trust),
            state: &state,
            now_secs: parse_iso8601_utc_secs("2026-01-01T00:00:00Z").unwrap(),
            enforce_expiry: true,
        },
    )
    .unwrap();
    verify_commit_metadata(
        &aos_registry_client::registry::tuf::CommitMetadataVerification {
            repo_dir: &repo,
            registry: "core",
            commit: &commit,
            previous_commit: None,
            trusted_keys: std::slice::from_ref(&key.trust),
            state: &state,
            now_secs: parse_iso8601_utc_secs("2100-01-01T00:00:00Z").unwrap(),
            enforce_expiry: false,
        },
    )
    .unwrap();
    let expired = verify_commit_metadata(
        &aos_registry_client::registry::tuf::CommitMetadataVerification {
            repo_dir: &repo,
            registry: "core",
            commit: &commit,
            previous_commit: None,
            trusted_keys: std::slice::from_ref(&key.trust),
            state: &state,
            now_secs: parse_iso8601_utc_secs("2100-01-01T00:00:00Z").unwrap(),
            enforce_expiry: true,
        },
    )
    .unwrap_err();
    assert!(format!("{expired:#}").contains("expired"));

    fs::write(repo.join("packages/w/web.toml"), "name = \"tampered\"\n").unwrap();
    testutil::git(&repo, &["add", "packages/w/web.toml"]);
    testutil::git(&repo, &["commit", "-m", "tamper"]);
    let tampered = testutil::git(&repo, &["rev-parse", "HEAD"]);
    let err = verify_commit_metadata(
        &aos_registry_client::registry::tuf::CommitMetadataVerification {
            repo_dir: &repo,
            registry: "core",
            commit: &tampered,
            previous_commit: Some(&commit),
            trusted_keys: std::slice::from_ref(&key.trust),
            state: &state,
            now_secs: parse_iso8601_utc_secs("2026-01-01T00:00:00Z").unwrap(),
            enforce_expiry: true,
        },
    )
    .unwrap_err();
    assert!(format!("{err:#}").contains("catalog does not match"));
}

#[test]
fn moving_ref_requires_tuf_metadata_on_first_sync() {
    let tmp = TempDir::new().unwrap();
    let repo = init_repo(tmp.path());
    let key = write_test_key(tmp.path(), "core", "a", [10; 32]);
    fs::write(repo.join("registry.toml"), "[registry]\nname = \"core\"\n").unwrap();
    testutil::git(&repo, &["add", "."]);
    testutil::git(&repo, &["commit", "-m", "legacy release"]);
    let commit = testutil::git(&repo, &["rev-parse", "HEAD"]);
    let state = RegistryState::default();

    let err = verify_commit_metadata(
        &aos_registry_client::registry::tuf::CommitMetadataVerification {
            repo_dir: &repo,
            registry: "core",
            commit: &commit,
            previous_commit: None,
            trusted_keys: std::slice::from_ref(&key.trust),
            state: &state,
            now_secs: parse_iso8601_utc_secs("2026-01-01T00:00:00Z").unwrap(),
            enforce_expiry: true,
        },
    )
    .unwrap_err();
    assert!(format!("{err:#}").contains("missing required TUF metadata"));

    assert!(
        verify_commit_metadata(
            &aos_registry_client::registry::tuf::CommitMetadataVerification {
                repo_dir: &repo,
                registry: "core",
                commit: &commit,
                previous_commit: None,
                trusted_keys: std::slice::from_ref(&key.trust),
                state: &state,
                now_secs: parse_iso8601_utc_secs("2026-01-01T00:00:00Z").unwrap(),
                enforce_expiry: false,
            },
        )
        .unwrap()
        .is_none()
    );
}

#[test]
fn accepted_tuf_state_requires_previous_metadata() {
    let tmp = TempDir::new().unwrap();
    let repo = init_repo(tmp.path());
    let key = write_test_key(tmp.path(), "core", "a", [11; 32]);
    fs::write(repo.join("registry.toml"), "[registry]\nname = \"core\"\n").unwrap();
    testutil::git(&repo, &["add", "."]);
    testutil::git(&repo, &["commit", "-m", "catalog"]);
    write_release_metadata_worktree(
        &repo,
        "core",
        &semver::Version::new(1, 0, 0),
        &[metadata_signer(&key)],
    )
    .unwrap();
    testutil::git(&repo, &["add", "."]);
    testutil::git(&repo, &["commit", "-m", "release"]);
    let commit = testutil::git(&repo, &["rev-parse", "HEAD"]);
    let state = RegistryState {
        tuf_root_version: Some(1),
        tuf_targets_version: Some(1),
        tuf_snapshot_version: Some(1),
        tuf_timestamp_version: Some(1),
        ..RegistryState::default()
    };

    let err = verify_commit_metadata(
        &aos_registry_client::registry::tuf::CommitMetadataVerification {
            repo_dir: &repo,
            registry: "core",
            commit: &commit,
            previous_commit: None,
            trusted_keys: std::slice::from_ref(&key.trust),
            state: &state,
            now_secs: parse_iso8601_utc_secs("2026-01-01T00:00:00Z").unwrap(),
            enforce_expiry: true,
        },
    )
    .unwrap_err();
    assert!(format!("{err:#}").contains("previous accepted TUF metadata is unavailable"));
}

#[test]
fn producer_writes_threshold_signatures_for_available_keys() {
    let tmp = TempDir::new().unwrap();
    let repo = init_repo(tmp.path());
    let a = write_test_key(tmp.path(), "core", "a", [8; 32]);
    let b = write_test_key(tmp.path(), "core", "b", [9; 32]);
    fs::write(repo.join("registry.toml"), "[registry]\nname = \"core\"\n").unwrap();
    testutil::git(&repo, &["add", "."]);
    testutil::git(&repo, &["commit", "-m", "catalog"]);

    write_release_metadata_worktree(
        &repo,
        "core",
        &semver::Version::new(1, 0, 0),
        &[metadata_signer(&a), metadata_signer(&b)],
    )
    .unwrap();

    let root_bytes = fs::read(repo.join(ROOT_JSON)).unwrap();
    let root: Envelope<RootSigned> = parse_envelope(&root_bytes, ROOT_JSON).unwrap();
    assert_eq!(root.signed.roles[ROLE_ROOT].threshold, 2);
    assert_eq!(root.signatures.len(), 2);
    let targets_bytes = fs::read(repo.join(TARGETS_JSON)).unwrap();
    let targets: Envelope<TargetsSigned> = parse_envelope(&targets_bytes, TARGETS_JSON).unwrap();
    assert_eq!(targets.signatures.len(), 2);
}

#[test]
fn producer_updates_roles_for_available_signers() {
    let tmp = TempDir::new().unwrap();
    let repo = init_repo(tmp.path());
    let a = write_test_key(tmp.path(), "core", "a", [12; 32]);
    let b = write_test_key(tmp.path(), "core", "b", [13; 32]);
    fs::write(repo.join("registry.toml"), "[registry]\nname = \"core\"\n").unwrap();
    testutil::git(&repo, &["add", "."]);
    testutil::git(&repo, &["commit", "-m", "catalog"]);

    write_release_metadata_worktree(
        &repo,
        "core",
        &semver::Version::new(1, 0, 0),
        &[metadata_signer(&a)],
    )
    .unwrap();
    write_release_metadata_worktree(
        &repo,
        "core",
        &semver::Version::new(1, 1, 0),
        &[metadata_signer(&a), metadata_signer(&b)],
    )
    .unwrap();

    let root_bytes = fs::read(repo.join(ROOT_JSON)).unwrap();
    let root: Envelope<RootSigned> = parse_envelope(&root_bytes, ROOT_JSON).unwrap();
    assert_eq!(root.signed.roles[ROLE_ROOT].threshold, 2);
    assert_eq!(
        root.signed.roles[ROLE_ROOT].key_ids,
        vec!["a".to_string(), "b".to_string()]
    );
    assert_eq!(root.signatures.len(), 2);

    let err = write_release_metadata_worktree(
        &repo,
        "core",
        &semver::Version::new(1, 2, 0),
        &[metadata_signer(&b)],
    )
    .unwrap_err();
    assert!(format!("{err:#}").contains("verifying rotated root metadata"));

    let mut transition_a = metadata_signer(&a);
    transition_a.role_key = false;
    write_release_metadata_worktree(
        &repo,
        "core",
        &semver::Version::new(1, 2, 0),
        &[transition_a, metadata_signer(&b)],
    )
    .unwrap();
    let root_bytes = fs::read(repo.join(ROOT_JSON)).unwrap();
    let root: Envelope<RootSigned> = parse_envelope(&root_bytes, ROOT_JSON).unwrap();
    assert_eq!(root.signed.roles[ROLE_ROOT].threshold, 1);
    assert_eq!(root.signed.roles[ROLE_ROOT].key_ids, vec!["b".to_string()]);
    assert_eq!(root.signatures.len(), 2);
}

#[test]
fn root_policy_rejects_duplicate_key_material() {
    let tmp = TempDir::new().unwrap();
    let a = write_test_key(tmp.path(), "core", "a", [4; 32]);
    let mut keys = BTreeMap::new();
    keys.insert(
        "a".to_string(),
        TufKey {
            key: a.trust.clone(),
        },
    );
    keys.insert(
        "alias".to_string(),
        TufKey {
            key: a.trust.clone(),
        },
    );
    let mut roles = BTreeMap::new();
    roles.insert(
        ROLE_ROOT.to_string(),
        TufRoleSpec {
            key_ids: vec!["a".to_string(), "alias".to_string()],
            threshold: 2,
        },
    );
    for role in [ROLE_TARGETS, ROLE_SNAPSHOT, ROLE_TIMESTAMP] {
        roles.insert(
            role.to_string(),
            TufRoleSpec {
                key_ids: vec!["a".to_string()],
                threshold: 1,
            },
        );
    }
    let err = validate_root_policy(&keys, &roles).unwrap_err();
    assert!(format!("{err:#}").contains("duplicate public key material"));
}

#[test]
fn synchronous_metadata_binds_an_uncommitted_container_sidecar() -> Result<()> {
    let temporary = TempDir::new()?;
    let repo = init_repo(temporary.path());
    fs::write(repo.join("registry.toml"), "[registry]\nname = \"core\"\n")?;
    testutil::git(&repo, &["add", "registry.toml"]);
    testutil::git(&repo, &["commit", "-m", "initial catalog"]);
    let base = git2::Repository::open(&repo)?
        .head()?
        .peel_to_commit()?
        .id();

    let sidecar_path = aos_oci_types::CONTAINER_RELEASE_SIDECAR_PATH;
    let sidecar_bytes = b"exact uncommitted container sidecar\n";
    fs::create_dir_all(repo.join(sidecar_path).parent().context("sidecar parent")?)?;
    fs::write(repo.join(sidecar_path), sidecar_bytes)?;
    let key = write_test_key(temporary.path(), "core", "maintainer", [34; 32]);
    write_release_metadata_worktree(
        &repo,
        "core",
        &semver::Version::new(1, 0, 0),
        &[metadata_signer(&key)],
    )?;

    let targets: Envelope<TargetsSigned> =
        parse_envelope(&fs::read(repo.join(TARGETS_JSON))?, TARGETS_JSON)?;
    assert_eq!(
        targets.signed.targets[sidecar_path].length,
        sidecar_bytes.len() as u64
    );
    assert_eq!(
        targets.signed.targets[sidecar_path].sha256,
        sha256_digest(sidecar_bytes)
    );
    assert!(verify_worktree_metadata(&repo, "core", &[key.trust])?.is_some());
    assert_eq!(
        git2::Repository::open(&repo)?
            .head()?
            .peel_to_commit()?
            .id(),
        base
    );
    assert!(
        git2::Repository::open(&repo)?
            .find_reference("refs/tags/1.0.0")
            .is_err()
    );
    Ok(())
}

#[tokio::test]
async fn prepared_catalog_regenerates_apr_metadata_without_moving_refs() -> Result<()> {
    let tmp = TempDir::new()?;
    let repo = init_repo(tmp.path());
    let key = write_test_key(tmp.path(), "core", "maintainer", [31; 32]);
    fs::write(repo.join("registry.toml"), "[registry]\nname = \"core\"\n")?;
    testutil::git(&repo, &["add", "."]);
    testutil::git(&repo, &["commit", "-m", "base catalog"]);
    let signing_keys = vec![metadata_signer(&key)];
    write_release_metadata_worktree(&repo, "core", &semver::Version::new(1, 0, 0), &signing_keys)?;
    testutil::git(&repo, &["add", "tuf"]);
    testutil::git(&repo, &["commit", "-m", "APR catalog metadata"]);
    let base = git2::Repository::open(&repo)?
        .head()?
        .peel_to_commit()?
        .id();

    fs::create_dir_all(repo.join("packages/z"))?;
    fs::write(
        repo.join("packages/z/zlib.toml"),
        "new exact catalog bytes\n",
    )?;
    let stale = verify_worktree_metadata(&repo, "core", &[key.trust.clone()]).unwrap_err();
    assert!(format!("{stale:#}").contains("catalog does not match"));
    assert_eq!(
        git2::Repository::open(&repo)?
            .head()?
            .peel_to_commit()?
            .id(),
        base
    );
    assert!(
        git2::Repository::open(&repo)?
            .find_reference("refs/tags/1.1.0")
            .is_err()
    );

    let mut signer = FileMetadataSigner {
        keys: &signing_keys,
    };
    write_release_metadata_worktree_with_signer(
        &repo,
        "core",
        &semver::Version::new(1, 1, 0),
        &mut signer,
    )
    .await?;
    let verified = verify_worktree_metadata(&repo, "core", &[key.trust])?
        .context("prepared candidate metadata was not verified")?;

    assert_eq!(verified.root_version, 2);
    assert_eq!(verified.targets_version, 2);
    assert_eq!(verified.snapshot_version, 2);
    assert_eq!(verified.timestamp_version, 2);
    assert_eq!(
        git2::Repository::open(&repo)?
            .head()?
            .peel_to_commit()?
            .id(),
        base
    );
    assert!(
        git2::Repository::open(&repo)?
            .find_reference("refs/tags/1.1.0")
            .is_err()
    );
    Ok(())
}

#[tokio::test]
async fn stale_workspace_uses_latest_published_catalog_floor() -> Result<()> {
    let temporary = TempDir::new()?;
    let repo = init_repo(temporary.path());
    fs::write(repo.join("registry.toml"), "[registry]\nname = \"core\"\n")?;
    testutil::git(&repo, &["add", "registry.toml"]);
    testutil::git(&repo, &["commit", "-m", "initial catalog"]);

    let key = write_test_key(temporary.path(), "core", "maintainer", [32; 32]);
    let signing_keys = vec![metadata_signer(&key)];
    write_release_metadata_worktree(&repo, "core", &semver::Version::new(1, 4, 0), &signing_keys)?;
    testutil::git(&repo, &["add", "tuf"]);
    testutil::git(&repo, &["commit", "-m", "first published metadata"]);
    testutil::git(&repo, &["tag", "-a", "1.4.0", "-m", "first release"]);
    let old_base = git2::Repository::open(&repo)?
        .head()?
        .peel_to_commit()?
        .id()
        .to_string();

    write_release_metadata_worktree(&repo, "core", &semver::Version::new(1, 6, 5), &signing_keys)?;
    testutil::git(&repo, &["add", "tuf"]);
    testutil::git(&repo, &["commit", "-m", "second published metadata"]);
    testutil::git(&repo, &["tag", "-a", "1.6.5", "-m", "second release"]);
    let rotated_key = write_test_key(temporary.path(), "core", "rotated", [33; 32]);
    let mut transition_key = metadata_signer(&key);
    transition_key.role_key = false;
    write_release_metadata_worktree(
        &repo,
        "core",
        &semver::Version::new(1, 5, 8),
        &[transition_key, metadata_signer(&rotated_key)],
    )?;
    testutil::git(&repo, &["add", "tuf"]);
    testutil::git(
        &repo,
        &[
            "commit",
            "-m",
            "older-line hotfix rotates metadata authority",
        ],
    );
    testutil::git(&repo, &["tag", "-a", "1.5.8", "-m", "hotfix release"]);
    testutil::git(
        &repo,
        &["checkout", "-b", "dplecki/stale-workspace", &old_base],
    );
    let rotated_signers = vec![metadata_signer(&rotated_key)];

    let mut signer = FileMetadataSigner {
        keys: &rotated_signers,
    };
    write_release_metadata_worktree_with_signer(
        &repo,
        "core",
        &semver::Version::new(1, 5, 9),
        &mut signer,
    )
    .await?;
    let verified = verify_worktree_metadata(&repo, "core", &[rotated_key.trust])?
        .context("stale workspace candidate metadata was not verified")?;

    assert_eq!(verified.root_version, 4);
    assert_eq!(verified.targets_version, 4);
    assert_eq!(verified.snapshot_version, 4);
    assert_eq!(verified.timestamp_version, 4);
    assert_eq!(
        git2::Repository::open(&repo)?
            .head()?
            .peel_to_commit()?
            .id()
            .to_string(),
        old_base
    );
    Ok(())
}

#[test]
fn changed_metadata_requires_version_increase() {
    let err = ensure_replaced_metadata_version_advances(
        TARGETS_JSON,
        2,
        br#"{"version":2,"targets":{"a":1}}"#,
        2,
        br#"{"version":2,"targets":{"a":2}}"#,
    )
    .unwrap_err();
    assert!(format!("{err:#}").contains("changed without a version increase"));
}

#[test]
fn expired_timestamp_is_rejected() {
    let err = ensure_not_expired(
        TIMESTAMP_JSON,
        "2026-01-01T00:00:00Z",
        parse_iso8601_utc_secs("2026-01-01T00:00:01Z").unwrap(),
    )
    .unwrap_err();
    assert!(format!("{err:#}").contains("expired"));
}

fn two_key_policy(
    a: &TestKey,
    b: &TestKey,
    threshold: u32,
) -> (BTreeMap<String, TufKey>, BTreeMap<String, TufRoleSpec>) {
    let mut keys = BTreeMap::new();
    keys.insert(
        a.id.clone(),
        TufKey {
            key: a.trust.clone(),
        },
    );
    keys.insert(
        b.id.clone(),
        TufKey {
            key: b.trust.clone(),
        },
    );
    let mut roles = BTreeMap::new();
    for role in [ROLE_ROOT, ROLE_TARGETS, ROLE_SNAPSHOT, ROLE_TIMESTAMP] {
        roles.insert(
            role.to_string(),
            TufRoleSpec {
                key_ids: vec![a.id.clone(), b.id.clone()],
                threshold,
            },
        );
    }
    (keys, roles)
}

fn init_repo(root: &Path) -> PathBuf {
    let repo = root.join("repo");
    testutil::git(
        root,
        &["init", "--initial-branch=main", repo.to_str().unwrap()],
    );
    testutil::git(&repo, &["config", "user.name", "AOS Test"]);
    testutil::git(&repo, &["config", "user.email", "test@example.com"]);
    repo
}

fn write_test_key(root: &Path, registry: &str, id: &str, seed: [u8; 32]) -> TestKey {
    let dir = root.join("keys");
    fs::create_dir_all(&dir).unwrap();
    let keypair = Ed25519Keypair::from_seed(seed);
    let private = dir.join(id);
    fs::write(&private, keypair.to_openssh_private_key(id)).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&private, fs::Permissions::from_mode(0o600)).unwrap();
    }
    TestKey {
        id: id.to_string(),
        trust: keypair.trust_key_line(registry),
        private,
    }
}

fn metadata_signer(key: &TestKey) -> MetadataSigningKey {
    MetadataSigningKey {
        key_id: key.id.clone(),
        key_path: key.private.clone(),
        key: key.trust.clone(),
        role_key: true,
    }
}

#[test]
fn worktree_root_role_keys_returns_role_pairs() {
    let tmp = TempDir::new().unwrap();
    let repo = init_repo(tmp.path());
    let a = write_test_key(tmp.path(), "core", "a", [20; 32]);
    fs::write(repo.join("registry.toml"), "[registry]\nname = \"core\"\n").unwrap();
    testutil::git(&repo, &["add", "."]);
    testutil::git(&repo, &["commit", "-m", "catalog"]);
    write_release_metadata_worktree(
        &repo,
        "core",
        &semver::Version::new(1, 0, 0),
        &[metadata_signer(&a)],
    )
    .unwrap();

    let role_keys = worktree_root_role_keys(&repo).unwrap();
    assert_eq!(role_keys, vec![("a".to_string(), a.trust.clone())]);
}

#[test]
fn root_rotation_requires_matching_previous_root_key_id() {
    let tmp = TempDir::new().unwrap();
    let repo = init_repo(tmp.path());
    let a = write_test_key(tmp.path(), "core", "a", [21; 32]);
    let b = write_test_key(tmp.path(), "core", "b", [22; 32]);
    fs::write(repo.join("registry.toml"), "[registry]\nname = \"core\"\n").unwrap();
    testutil::git(&repo, &["add", "."]);
    testutil::git(&repo, &["commit", "-m", "catalog"]);
    write_release_metadata_worktree(
        &repo,
        "core",
        &semver::Version::new(1, 0, 0),
        &[metadata_signer(&a)],
    )
    .unwrap();

    // A transition co-signer carrying the previous root key material but an
    // id that is NOT the previous root-role key id cannot authorize the
    // rotation: `authorized_by_previous` matches on the role's key id.
    let mut wrong_id_transition = metadata_signer(&a);
    wrong_id_transition.key_id = "not-the-root-id".to_string();
    wrong_id_transition.role_key = false;
    let err = write_release_metadata_worktree(
        &repo,
        "core",
        &semver::Version::new(2, 0, 0),
        &[wrong_id_transition, metadata_signer(&b)],
    )
    .unwrap_err();
    assert!(
        format!("{err:#}").contains("verifying rotated root metadata"),
        "expected rotation rejection, got: {err:#}"
    );

    // With the correct previous root-role id ("a") the rotation succeeds and
    // the new policy is the rotated-to key only.
    let mut correct_transition = metadata_signer(&a);
    correct_transition.role_key = false;
    write_release_metadata_worktree(
        &repo,
        "core",
        &semver::Version::new(2, 0, 0),
        &[correct_transition, metadata_signer(&b)],
    )
    .unwrap();
    let root_bytes = fs::read(repo.join(ROOT_JSON)).unwrap();
    let root: Envelope<RootSigned> = parse_envelope(&root_bytes, ROOT_JSON).unwrap();
    assert_eq!(root.signed.roles[ROLE_ROOT].key_ids, vec!["b".to_string()]);
}
