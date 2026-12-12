//! Tests for registry Git commands, commit identities, signed commits, and index refresh.

use super::{
    add_remote, commit_index_unsigned, commit_registry_paths, config_set, create_branch,
    current_git_head, delete_branch, init_repo, list_refs, log_commits, merge_branch, pull_origin,
    push_branch, reset_worktree_to_tree, semver_versions_from_tag_names, set_head_symbolic,
    stage_paths, staged_changed_paths, switch_branch, update_ref,
};
use crate::registry_ops::PackageCoordinate;
use crate::registry_ops::provenance::{
    PACKAGE_PROVENANCE_TRANSPARENCY_LOG, append_package_provenance_transparency_log,
};
use crate::registry_ops::publish::RegistryPublishLock;
use crate::registry_ops::store_paths::StorePathInfo;
use crate::registry_ops::test_support::{
    init_test_transparency_repo, sample_transparency_provenance, write_sample_package_toml,
    write_sample_provenance_artifact, write_sample_store_record,
    write_sample_store_record_with_deps,
};
use std::fs;
use tempfile::TempDir;

#[test]
fn semver_tag_list_filters_and_sorts_registry_releases() {
    let versions =
        semver_versions_from_tag_names(["not-a-release", "1.2.0", "v1.3.0", "1.1.9", "1.2.0"]);
    assert_eq!(
        versions,
        vec![
            semver::Version::parse("1.1.9").unwrap(),
            semver::Version::parse("1.2.0").unwrap(),
        ],
    );
}

#[test]
fn commit_registry_paths_rejects_prestaged_statement_change_without_log_change() {
    let tmp = TempDir::new().unwrap();
    let repo = tmp.path().join("repo");
    fs::create_dir(&repo).unwrap();
    init_test_transparency_repo(&repo);
    let (info, source, artifact) = sample_transparency_provenance();
    let provenance_path = write_sample_provenance_artifact(&repo, &artifact);
    append_package_provenance_transparency_log(
        &repo,
        PackageCoordinate {
            name: "webapp",
            version: "1.0.0",
            platform: "x86_64-linux",
        },
        &info,
        Some(&source),
        &artifact,
        &provenance_path,
    )
    .unwrap();
    stage_paths(
        &repo,
        &[PACKAGE_PROVENANCE_TRANSPARENCY_LOG, artifact.path.as_str()],
    )
    .unwrap();
    commit_index_unsigned(&repo, "publish webapp").unwrap();

    fs::write(&provenance_path, "{}\n").unwrap();
    stage_paths(&repo, &[artifact.path.as_str()]).unwrap();
    let registry_toml = repo.join("registry.toml");
    fs::write(&registry_toml, "[registry]\nname = \"test\"\n").unwrap();

    let err = commit_registry_paths(&repo, "metadata change", &[registry_toml], None).unwrap_err();

    assert!(format!("{err:#}").contains("digest mismatch"));
}

#[test]
fn commit_registry_paths_rejects_first_provenance_statement_without_log() {
    let tmp = TempDir::new().unwrap();
    let repo = tmp.path().join("repo");
    fs::create_dir(&repo).unwrap();
    init_test_transparency_repo(&repo);
    let (_, _, artifact) = sample_transparency_provenance();
    write_sample_provenance_artifact(&repo, &artifact);
    stage_paths(&repo, &[artifact.path.as_str()]).unwrap();
    let registry_toml = repo.join("registry.toml");
    fs::write(&registry_toml, "[registry]\nname = \"test\"\n").unwrap();

    let err = commit_registry_paths(&repo, "metadata change", &[registry_toml], None).unwrap_err();

    assert!(format!("{err:#}").contains("transparency log is missing"));
}

#[test]
fn commit_registry_paths_allows_package_toml_without_versions() {
    let tmp = TempDir::new().unwrap();
    let repo = tmp.path().join("repo");
    fs::create_dir(&repo).unwrap();
    init_test_transparency_repo(&repo);
    let package_toml = repo.join("packages").join("s").join("stub.toml");
    fs::create_dir_all(package_toml.parent().unwrap()).unwrap();
    fs::write(
        &package_toml,
        "[package]\n\
         name = \"stub\"\n\
         description = \"\"\n\
         license = \"MIT\"\n\
         maintainer = \"aos-team\"\n",
    )
    .unwrap();

    commit_registry_paths(&repo, "publish stub", &[package_toml], None).unwrap();

    assert!(current_git_head(&repo).is_ok());
}

#[test]
fn commit_registry_paths_allows_semantically_empty_permission_tables_without_provenance() {
    let tmp = TempDir::new().unwrap();
    let repo = tmp.path().join("repo");
    fs::create_dir(&repo).unwrap();
    init_test_transparency_repo(&repo);
    let package_toml = repo.join("packages").join("w").join("webapp.toml");
    fs::create_dir_all(package_toml.parent().unwrap()).unwrap();
    fs::write(
        &package_toml,
        "[package]\n\
         name = \"webapp\"\n\
         description = \"\"\n\
         license = \"MIT\"\n\
         maintainer = \"aos-team\"\n\
         \n\
         [[versions]]\n\
         version = \"1.0.0\"\n\
         \n\
         [versions.platforms.x86_64-linux]\n\
         store_path = \"/nix/store/abc123-webapp-1.0.0\"\n\
         closure_size = 1\n\
         source_drv = \"\"\n\
         source_nar_hash = \"\"\n\
         \n\
         [versions.platforms.x86_64-linux.permissions]\n\
         capabilities = []\n\
         cgroup-delegate = false\n",
    )
    .unwrap();

    commit_registry_paths(&repo, "publish webapp", &[package_toml], None).unwrap();

    assert!(current_git_head(&repo).is_ok());
}

#[test]
fn commit_registry_paths_joins_current_process_publish_lock() {
    let tmp = TempDir::new().unwrap();
    let repo = tmp.path().join("repo");
    fs::create_dir(&repo).unwrap();
    init_test_transparency_repo(&repo);
    let _publish_lock = RegistryPublishLock::acquire(&repo).unwrap();
    let registry_toml = repo.join("registry.toml");
    fs::write(&registry_toml, "[registry]\nname = \"test\"\n").unwrap();

    commit_registry_paths(&repo, "metadata change", &[registry_toml], None).unwrap();

    assert!(current_git_head(&repo).is_ok());
}

#[test]
fn commit_registry_paths_fails_before_staging_when_publish_lock_is_foreign() {
    let tmp = TempDir::new().unwrap();
    let repo = tmp.path().join("repo");
    fs::create_dir(&repo).unwrap();
    init_test_transparency_repo(&repo);
    let lock_file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .open(repo.join(".git").join("apr-publish.lock"))
        .unwrap();
    let _foreign_lock = aos_fs::FileLock::try_lock_exclusive(lock_file).unwrap();
    let registry_toml = repo.join("registry.toml");
    fs::write(&registry_toml, "[registry]\nname = \"test\"\n").unwrap();

    let err = commit_registry_paths(&repo, "metadata change", &[registry_toml], None).unwrap_err();

    assert!(format!("{err:#}").contains("another publisher may be running"));
    assert!(staged_changed_paths(&repo).unwrap().is_empty());
}

#[test]
fn commit_registry_paths_rejects_package_toml_provenance_removal() {
    let tmp = TempDir::new().unwrap();
    let repo = tmp.path().join("repo");
    fs::create_dir(&repo).unwrap();
    init_test_transparency_repo(&repo);
    let (info, source, artifact) = sample_transparency_provenance();
    let provenance_path = write_sample_provenance_artifact(&repo, &artifact);
    append_package_provenance_transparency_log(
        &repo,
        PackageCoordinate {
            name: "webapp",
            version: "1.0.0",
            platform: "x86_64-linux",
        },
        &info,
        Some(&source),
        &artifact,
        &provenance_path,
    )
    .unwrap();
    let package_toml = write_sample_package_toml(&repo, &info, &source, &artifact, None);
    stage_paths(
        &repo,
        &[
            PACKAGE_PROVENANCE_TRANSPARENCY_LOG,
            artifact.path.as_str(),
            package_toml.strip_prefix(&repo).unwrap().to_str().unwrap(),
        ],
    )
    .unwrap();
    commit_index_unsigned(&repo, "publish webapp").unwrap();

    let content = fs::read_to_string(&package_toml).unwrap();
    let without_provenance = content
        .lines()
        .filter(|line| !line.trim_start().starts_with("provenance = "))
        .collect::<Vec<_>>()
        .join("\n");
    fs::write(&package_toml, format!("{without_provenance}\n")).unwrap();
    stage_paths(
        &repo,
        &[package_toml.strip_prefix(&repo).unwrap().to_str().unwrap()],
    )
    .unwrap();
    let registry_toml = repo.join("registry.toml");
    fs::write(&registry_toml, "[registry]\nname = \"test\"\n").unwrap();

    let err = commit_registry_paths(&repo, "metadata change", &[registry_toml], None).unwrap_err();

    assert!(format!("{err:#}").contains("removes committed provenance"));
}

#[test]
fn commit_registry_paths_rejects_package_toml_provenance_type_change() {
    let tmp = TempDir::new().unwrap();
    let repo = tmp.path().join("repo");
    fs::create_dir(&repo).unwrap();
    init_test_transparency_repo(&repo);
    let (info, source, artifact) = sample_transparency_provenance();
    let provenance_path = write_sample_provenance_artifact(&repo, &artifact);
    append_package_provenance_transparency_log(
        &repo,
        PackageCoordinate {
            name: "webapp",
            version: "1.0.0",
            platform: "x86_64-linux",
        },
        &info,
        Some(&source),
        &artifact,
        &provenance_path,
    )
    .unwrap();
    let package_toml = write_sample_package_toml(&repo, &info, &source, &artifact, None);
    stage_paths(
        &repo,
        &[
            PACKAGE_PROVENANCE_TRANSPARENCY_LOG,
            artifact.path.as_str(),
            package_toml.strip_prefix(&repo).unwrap().to_str().unwrap(),
        ],
    )
    .unwrap();
    commit_index_unsigned(&repo, "publish webapp").unwrap();

    let provenance = artifact.attestation.provenance.as_deref().unwrap();
    let content = fs::read_to_string(&package_toml).unwrap();
    fs::write(
        &package_toml,
        content.replace(&format!("provenance = \"{provenance}\""), "provenance = []"),
    )
    .unwrap();
    stage_paths(
        &repo,
        &[package_toml.strip_prefix(&repo).unwrap().to_str().unwrap()],
    )
    .unwrap();
    let registry_toml = repo.join("registry.toml");
    fs::write(&registry_toml, "[registry]\nname = \"test\"\n").unwrap();

    let err = commit_registry_paths(&repo, "metadata change", &[registry_toml], None).unwrap_err();

    assert!(format!("{err:#}").contains("provenance must be a string"));
}

#[test]
fn commit_registry_paths_rejects_package_toml_source_nar_hash_mismatch() {
    let tmp = TempDir::new().unwrap();
    let repo = tmp.path().join("repo");
    fs::create_dir(&repo).unwrap();
    init_test_transparency_repo(&repo);
    let (info, source, artifact) = sample_transparency_provenance();
    let provenance_path = write_sample_provenance_artifact(&repo, &artifact);
    append_package_provenance_transparency_log(
        &repo,
        PackageCoordinate {
            name: "webapp",
            version: "1.0.0",
            platform: "x86_64-linux",
        },
        &info,
        Some(&source),
        &artifact,
        &provenance_path,
    )
    .unwrap();
    let package_toml = write_sample_package_toml(&repo, &info, &source, &artifact, None);
    stage_paths(
        &repo,
        &[
            PACKAGE_PROVENANCE_TRANSPARENCY_LOG,
            artifact.path.as_str(),
            package_toml.strip_prefix(&repo).unwrap().to_str().unwrap(),
        ],
    )
    .unwrap();
    commit_index_unsigned(&repo, "publish webapp").unwrap();

    let content = fs::read_to_string(&package_toml).unwrap();
    fs::write(
        &package_toml,
        content.replace(
            &format!("source_nar_hash = \"{}\"", source.nar_hash),
            &format!("source_nar_hash = \"sha256:{}\"", "f".repeat(64)),
        ),
    )
    .unwrap();
    stage_paths(
        &repo,
        &[package_toml.strip_prefix(&repo).unwrap().to_str().unwrap()],
    )
    .unwrap();
    let registry_toml = repo.join("registry.toml");
    fs::write(&registry_toml, "[registry]\nname = \"test\"\n").unwrap();

    let err = commit_registry_paths(&repo, "metadata change", &[registry_toml], None).unwrap_err();

    assert!(format!("{err:#}").contains("source_nar_hash mismatch"));
}

#[test]
fn commit_registry_paths_rejects_unlogged_provenanced_store_bytes() {
    let tmp = TempDir::new().unwrap();
    let repo = tmp.path().join("repo");
    fs::create_dir(&repo).unwrap();
    init_test_transparency_repo(&repo);
    let (info, source, artifact) = sample_transparency_provenance();
    let provenance_path = write_sample_provenance_artifact(&repo, &artifact);
    append_package_provenance_transparency_log(
        &repo,
        PackageCoordinate {
            name: "webapp",
            version: "1.0.0",
            platform: "x86_64-linux",
        },
        &info,
        Some(&source),
        &artifact,
        &provenance_path,
    )
    .unwrap();
    let package_toml = write_sample_package_toml(&repo, &info, &source, &artifact, None);
    let store_record = write_sample_store_record(&repo, &info, None);
    stage_paths(
        &repo,
        &[
            PACKAGE_PROVENANCE_TRANSPARENCY_LOG,
            artifact.path.as_str(),
            package_toml.strip_prefix(&repo).unwrap().to_str().unwrap(),
            store_record.strip_prefix(&repo).unwrap().to_str().unwrap(),
        ],
    )
    .unwrap();
    commit_index_unsigned(&repo, "publish webapp").unwrap();

    let bad_nar_hash = format!("sha256:{}", "e".repeat(64));
    write_sample_store_record(&repo, &info, Some(&bad_nar_hash));
    stage_paths(
        &repo,
        &[store_record.strip_prefix(&repo).unwrap().to_str().unwrap()],
    )
    .unwrap();
    let registry_toml = repo.join("registry.toml");
    fs::write(&registry_toml, "[registry]\nname = \"test\"\n").unwrap();

    let err = commit_registry_paths(&repo, "metadata change", &[registry_toml], None).unwrap_err();

    assert!(format!("{err:#}").contains("blesses NAR"));
}

#[test]
fn commit_registry_paths_rejects_provenanced_store_nar_size_mismatch() {
    let tmp = TempDir::new().unwrap();
    let repo = tmp.path().join("repo");
    fs::create_dir(&repo).unwrap();
    init_test_transparency_repo(&repo);
    let (info, source, artifact) = sample_transparency_provenance();
    let provenance_path = write_sample_provenance_artifact(&repo, &artifact);
    append_package_provenance_transparency_log(
        &repo,
        PackageCoordinate {
            name: "webapp",
            version: "1.0.0",
            platform: "x86_64-linux",
        },
        &info,
        Some(&source),
        &artifact,
        &provenance_path,
    )
    .unwrap();
    let package_toml = write_sample_package_toml(&repo, &info, &source, &artifact, None);
    let store_record = write_sample_store_record(&repo, &info, None);
    stage_paths(
        &repo,
        &[
            PACKAGE_PROVENANCE_TRANSPARENCY_LOG,
            artifact.path.as_str(),
            package_toml.strip_prefix(&repo).unwrap().to_str().unwrap(),
            store_record.strip_prefix(&repo).unwrap().to_str().unwrap(),
        ],
    )
    .unwrap();
    commit_index_unsigned(&repo, "publish webapp").unwrap();

    write_sample_store_record(&repo, &info, Some(&info.nar_hash));
    stage_paths(
        &repo,
        &[store_record.strip_prefix(&repo).unwrap().to_str().unwrap()],
    )
    .unwrap();
    let registry_toml = repo.join("registry.toml");
    fs::write(&registry_toml, "[registry]\nname = \"test\"\n").unwrap();

    let err = commit_registry_paths(&repo, "metadata change", &[registry_toml], None).unwrap_err();

    assert!(format!("{err:#}").contains("blesses NAR"));
}

#[test]
fn commit_registry_paths_rejects_reachable_dependency_store_change() {
    let tmp = TempDir::new().unwrap();
    let repo = tmp.path().join("repo");
    fs::create_dir(&repo).unwrap();
    init_test_transparency_repo(&repo);
    let (info, source, artifact) = sample_transparency_provenance();
    let dep = StorePathInfo {
        path: "/nix/store/lib123-runtime-1.0".into(),
        nar_hash: format!("sha256:{}", "1".repeat(64)),
        nar_size: 4096,
        references: vec![],
        closure_size: 4096,
    };
    let provenance_path = write_sample_provenance_artifact(&repo, &artifact);
    append_package_provenance_transparency_log(
        &repo,
        PackageCoordinate {
            name: "webapp",
            version: "1.0.0",
            platform: "x86_64-linux",
        },
        &info,
        Some(&source),
        &artifact,
        &provenance_path,
    )
    .unwrap();
    let package_toml = write_sample_package_toml(&repo, &info, &source, &artifact, None);
    let root_record = write_sample_store_record_with_deps(&repo, &info, &[&dep.path], None);
    let dep_record = write_sample_store_record(&repo, &dep, None);
    stage_paths(
        &repo,
        &[
            PACKAGE_PROVENANCE_TRANSPARENCY_LOG,
            artifact.path.as_str(),
            package_toml.strip_prefix(&repo).unwrap().to_str().unwrap(),
            root_record.strip_prefix(&repo).unwrap().to_str().unwrap(),
            dep_record.strip_prefix(&repo).unwrap().to_str().unwrap(),
        ],
    )
    .unwrap();
    commit_index_unsigned(&repo, "publish webapp").unwrap();

    let bad_nar_hash = format!("sha256:{}", "2".repeat(64));
    write_sample_store_record(&repo, &dep, Some(&bad_nar_hash));
    stage_paths(
        &repo,
        &[dep_record.strip_prefix(&repo).unwrap().to_str().unwrap()],
    )
    .unwrap();
    let registry_toml = repo.join("registry.toml");
    fs::write(&registry_toml, "[registry]\nname = \"test\"\n").unwrap();

    let err = commit_registry_paths(&repo, "metadata change", &[registry_toml], None).unwrap_err();

    assert!(format!("{err:#}").contains("reachable dependency"));
}

fn repo_with_remote_ref() -> (TempDir, String) {
    let tmp = TempDir::new().unwrap();
    let repo = git2::Repository::init(tmp.path()).unwrap();
    let sig = git2::Signature::now("Test", "test@test").unwrap();
    let tree_oid = repo.treebuilder(None).unwrap().write().unwrap();
    let tree = repo.find_tree(tree_oid).unwrap();
    let commit = repo
        .commit(Some("refs/heads/stable"), &sig, &sig, "init", &tree, &[])
        .unwrap();
    repo.set_head("refs/heads/stable").unwrap();
    repo.reference("refs/remotes/origin/stable", commit, true, "")
        .unwrap();
    repo.reference_symbolic(
        "refs/remotes/origin/HEAD",
        "refs/remotes/origin/stable",
        true,
        "",
    )
    .unwrap();
    (tmp, commit.to_string())
}

#[test]
fn list_refs_shortens_origin_head_and_handles_trailing_slash_prefixes() {
    let (tmp, oid) = repo_with_remote_ref();
    let refs = list_refs(tmp.path(), &["refs/heads", "refs/remotes"]).unwrap();
    assert_eq!(
        refs.iter()
            .map(|r| (r.refname.as_str(), r.short_name.as_str(), r.oid.as_str()))
            .collect::<Vec<_>>(),
        vec![
            ("refs/heads/stable", "stable", oid.as_str()),
            ("refs/remotes/origin/HEAD", "origin", oid.as_str()),
            ("refs/remotes/origin/stable", "origin/stable", oid.as_str()),
        ]
    );
    assert!(list_refs(tmp.path(), &["refs/tags"]).unwrap().is_empty());

    let repo = git2::Repository::open(tmp.path()).unwrap();
    repo.reference(
        "refs/hub/changes/change-001",
        oid.parse().unwrap(),
        true,
        "",
    )
    .unwrap();
    let changes = list_refs(tmp.path(), &["refs/hub/changes/"]).unwrap();
    assert_eq!(changes.len(), 1);
    assert_eq!(changes[0].refname, "refs/hub/changes/change-001");
    assert_eq!(changes[0].oid, oid);
}

#[test]
fn log_commits_reads_named_older_revision_body() {
    let tmp = TempDir::new().unwrap();
    let repo = git2::Repository::init(tmp.path()).unwrap();
    let sig = git2::Signature::now("Test", "test@test").unwrap();
    let tree_oid = repo.treebuilder(None).unwrap().write().unwrap();
    let tree = repo.find_tree(tree_oid).unwrap();
    let first = repo
        .commit(
            Some("refs/heads/main"),
            &sig,
            &sig,
            "first subject\n\nfirst body line\n",
            &tree,
            &[],
        )
        .unwrap();
    let first_commit = repo.find_commit(first).unwrap();
    repo.commit(
        Some("refs/heads/main"),
        &sig,
        &sig,
        "second subject\n\nsecond body line\n",
        &tree,
        &[&first_commit],
    )
    .unwrap();
    repo.set_head("refs/heads/main").unwrap();

    let records = log_commits(tmp.path(), Some(&first.to_string()), None, Some(1)).unwrap();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].subject, "first subject");
    assert_eq!(records[0].message, "first subject\n\nfirst body line\n");
    assert!(!records[0].message.contains("second"));
}

#[test]
fn dry_run_write_barrier_refuses_mutating_git_ops() {
    let (tmp, oid) = repo_with_remote_ref();
    let _guard = aos_registry_client::dry_run::ScopedDryRun::enter();
    let new_dir = tmp.path().join("nested");

    assert!(init_repo(&new_dir, true, false, Some("main")).is_err());
    assert!(set_head_symbolic(tmp.path(), "refs/heads/stable").is_err());
    assert!(config_set(tmp.path(), "user.name", "Dry Run").is_err());
    assert!(add_remote(tmp.path(), "upstream", "https://example.invalid").is_err());
    assert!(stage_paths(tmp.path(), &["*"]).is_err());
    assert!(commit_index_unsigned(tmp.path(), "blocked").is_err());
    assert!(update_ref(tmp.path(), "refs/heads/blocked", &oid).is_err());
    assert!(reset_worktree_to_tree(tmp.path(), "HEAD").is_err());
    assert!(create_branch(tmp.path(), "blocked").is_err());
    assert!(switch_branch(tmp.path(), "stable").is_err());
    assert!(delete_branch(tmp.path(), "stable", false).is_err());
    assert!(merge_branch(tmp.path(), "stable", false, false).is_err());
    assert!(push_branch(tmp.path(), "origin", Some("stable"), false).is_err());
    assert!(pull_origin(tmp.path(), false).is_err());

    // Read-only queries remain permitted under dry run.
    assert_eq!(current_git_head(tmp.path()).unwrap(), oid);
}
