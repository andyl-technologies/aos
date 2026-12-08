//! Tests for signed rollout channel partitions and fix-forward channel advancement.

use crate::registry_ops::git::{commit_index_unsigned, rev_parse_oid, stage_paths};
use crate::registry_ops::tags::sign_tag;
use crate::registry_ops::test_support::{init_test_sha256_repo, write_seeded_signing_key};
use std::fs;
use tempfile::TempDir;

#[test]
fn partition_signing_preserves_existing_tag_named_after_channel() {
    let tmp = TempDir::new().unwrap();
    let repo = tmp.path().join("repo");
    init_test_sha256_repo(&repo, "AOS Registry", "registry@example.com");
    fs::write(
        repo.join("registry.toml"),
        "[registry]\nname = \"aos-core\"\n",
    )
    .unwrap();
    stage_paths(&repo, &["*"]).unwrap();
    commit_index_unsigned(&repo, "init").unwrap();
    let key = write_seeded_signing_key(tmp.path(), "aos-core", [18u8; 32], "maintainer");
    let key_path = key.private_key.to_str().unwrap();
    sign_tag(&repo, "1.0.0", "HEAD", None, key_path, false).unwrap();
    sign_tag(
        &repo,
        "stable",
        "HEAD",
        Some("maintenance tag"),
        key_path,
        false,
    )
    .unwrap();
    let maintenance_before = rev_parse_oid(&repo, "refs/tags/stable").unwrap();
    let release_before = rev_parse_oid(&repo, "refs/tags/1.0.0").unwrap();

    super::write_channel_partition_tag(
        &repo,
        "stable",
        10,
        &semver::Version::new(1, 0, 0),
        key_path,
    )
    .unwrap();

    assert_eq!(
        rev_parse_oid(&repo, "refs/tags/stable").unwrap(),
        maintenance_before
    );
    let payload = fs::read(repo.join(".git/channels/stable/0a")).unwrap();
    let verified =
        aos_registry_format::tag::verify_signed_tag(&payload, "stable", &[key.trusted_key])
            .unwrap();
    assert_eq!(verified.tag.object, release_before);
    assert_eq!(
        super::read_channel_partition_map(&repo, "stable")
            .unwrap()
            .get(10),
        Some(&semver::Version::new(1, 0, 0))
    );
}
