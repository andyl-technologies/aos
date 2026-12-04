//! Tests for registry status, changes, branches, commits, and remote synchronization.

use super::{git_ref_exists, remote_diff_base};
use crate::registry_ops::git::{
    add_remote, commit_index_unsigned, init_repo, push_branch, stage_paths,
};
use crate::registry_ops::test_support::init_test_sha256_repo;
use std::fs;
use tempfile::TempDir;

#[test]
fn remote_diff_base_uses_pushed_current_branch_without_origin_head() {
    let tmp = TempDir::new().unwrap();
    let repo = tmp.path().join("repo");
    let origin = tmp.path().join("origin.git");
    init_test_sha256_repo(&repo, "AOS Registry", "registry@example.com");
    fs::write(
        repo.join("registry.toml"),
        "[registry]\nname = \"aos-core\"\n",
    )
    .unwrap();
    stage_paths(&repo, &["*"]).unwrap();
    commit_index_unsigned(&repo, "init").unwrap();
    init_repo(&origin, true, true, None).unwrap();
    add_remote(&repo, "origin", origin.to_str().unwrap()).unwrap();
    push_branch(&repo, "origin", Some("main"), false).unwrap();

    assert!(!git_ref_exists(&repo, "origin/HEAD").unwrap());
    assert_eq!(remote_diff_base(&repo).unwrap(), "origin/main");
}
