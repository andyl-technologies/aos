//! Package, store, provenance extraction, and fast-forward commit tests.

use super::*;

#[tokio::test]
async fn extract_packages_from_real_git_repo() {
    let tmp = tempfile::TempDir::new().unwrap();
    let repo_dir = tmp.path().join("registry.git");

    // Create a non-bare repo, add some package files, commit, then
    // test extraction.
    let work_dir = tmp.path().join("work");
    tokio::fs::create_dir_all(&work_dir).await.unwrap();

    // Init a regular repo.
    let output = git(&work_dir).args(["init"]).output().await.unwrap();
    assert!(output.status.success());

    // Configure git user for commit.
    let _ = git(&work_dir)
        .args(["config", "user.email", "test@test.com"])
        .output()
        .await;
    let _ = git(&work_dir)
        .args(["config", "user.name", "Test"])
        .output()
        .await;

    // Create package files.
    let pkg_dir = work_dir.join("packages").join("c");
    tokio::fs::create_dir_all(&pkg_dir).await.unwrap();
    tokio::fs::write(pkg_dir.join("curl.toml"), "[package]\nname = \"curl\"\n")
        .await
        .unwrap();
    tokio::fs::write(work_dir.join("keys.toml"), "schema = 1\n")
        .await
        .unwrap();
    let manifest = "[registry]\nname = \"canonical-registry\"\n";
    tokio::fs::write(work_dir.join("registry.toml"), manifest)
        .await
        .unwrap();

    // Add and commit.
    let _ = git(&work_dir).args(["add", "."]).output().await;
    let _ = git(&work_dir)
        .args(["commit", "-m", "initial"])
        .output()
        .await;

    // Clone as bare repo.
    let output = git(&work_dir)
        .args([
            "clone",
            "--bare",
            &work_dir.to_string_lossy(),
            &repo_dir.to_string_lossy(),
        ])
        .output()
        .await
        .unwrap();
    assert!(output.status.success());

    // Get the commit SHA.
    let output = git(&repo_dir)
        .args(["rev-parse", "HEAD"])
        .output()
        .await
        .unwrap();
    let commit = String::from_utf8_lossy(&output.stdout).trim().to_string();

    // Extract into output directory.
    let output_dir = tmp.path().join("extracted");
    extract_packages(&repo_dir, &commit, &output_dir)
        .await
        .unwrap();

    // The caller must preserve the cache long enough for verified reuse.
    let before = std::fs::metadata(output_dir.join("c/curl.toml")).unwrap();
    extract_packages(&repo_dir, &commit, &output_dir)
        .await
        .unwrap();
    let after = std::fs::metadata(output_dir.join("c/curl.toml")).unwrap();
    assert_eq!(before.ino(), after.ino());
    assert_eq!(before.modified().unwrap(), after.modified().unwrap());

    // Verify extracted files.
    assert!(output_dir.join("c").join("curl.toml").exists());
    let content = tokio::fs::read_to_string(output_dir.join("c").join("curl.toml"))
        .await
        .unwrap();
    assert!(content.contains("curl"));

    let cache_dir = tmp.path().join("authenticated-cache");
    tokio::fs::create_dir_all(&cache_dir).await.unwrap();
    let outside = tmp.path().join("outside-registry.toml");
    tokio::fs::write(&outside, "must remain unchanged")
        .await
        .unwrap();
    std::os::unix::fs::symlink(&outside, cache_dir.join("registry.toml")).unwrap();

    extract_registry_cache_trust(&repo_dir, &commit, &cache_dir)
        .await
        .unwrap();
    assert_eq!(
        tokio::fs::read_to_string(cache_dir.join("keys.toml"))
            .await
            .unwrap(),
        "schema = 1\n"
    );
    assert_eq!(
        tokio::fs::read_to_string(cache_dir.join("registry.toml"))
            .await
            .unwrap(),
        manifest
    );
    assert_eq!(
        tokio::fs::read_to_string(&outside).await.unwrap(),
        "must remain unchanged"
    );

    tokio::fs::remove_file(work_dir.join("registry.toml"))
        .await
        .unwrap();
    let removed_commit = commit_all(&work_dir, "remove registry identity").await;
    extract_registry_cache_trust(&work_dir, &removed_commit, &cache_dir)
        .await
        .unwrap();
    assert!(!cache_dir.join("registry.toml").exists());
    assert!(cache_dir.join("keys.toml").is_file());
}

#[tokio::test]
async fn extract_packages_verifies_sha256_full_pack_with_loose_floor() {
    let tmp = tempfile::TempDir::new().unwrap();
    let work_dir = tmp.path().join("work");
    let cache_dir = tmp.path().join("cache.git");
    let pack_dir = tmp.path().join("packs");
    let output_dir = tmp.path().join("extracted");
    tokio::fs::create_dir_all(&work_dir).await.unwrap();

    assert!(
        git(&work_dir)
            .args(["init", "--object-format=sha256"])
            .output()
            .await
            .unwrap()
            .status
            .success()
    );
    let _ = git(&work_dir)
        .args(["config", "user.email", "test@test.com"])
        .output()
        .await;
    let _ = git(&work_dir)
        .args(["config", "user.name", "Test"])
        .output()
        .await;
    assert!(
        git(&work_dir)
            .args(["checkout", "-b", "stable"])
            .output()
            .await
            .unwrap()
            .status
            .success()
    );

    let package_dir = work_dir.join("packages").join("a");
    tokio::fs::create_dir_all(&package_dir).await.unwrap();
    let package_path = package_dir.join("aos.toml");
    tokio::fs::write(
        &package_path,
        "[package]\nname = \"aos\"\n[[versions]]\nversion = \"test-1\"\n",
    )
    .await
    .unwrap();
    let _ = commit_all(&work_dir, "publish test-1").await;
    let expected =
        "[package]\nname = \"aos\"\n[[versions]]\nprevious = \"test-1\"\nversion = \"test-2\"\n";
    tokio::fs::write(&package_path, expected).await.unwrap();
    let expected_commit = commit_all(&work_dir, "publish test-2").await;

    let pack = crate::registry::pack::full_pack(&work_dir, &expected_commit, &pack_dir)
        .await
        .unwrap();
    ensure_repo(&cache_dir, "unused").await.unwrap();
    crate::registry::pack::index_pack(&cache_dir, &pack)
        .await
        .unwrap();

    // AOS dumb-HTTP origins retain every object loose. The consumer's
    // graph walk must identify any packed object that libgit2 reconstructed
    // under the wrong SHA-256 identity and replace it from that floor.
    let source_objects = repo::objects_dir(&work_dir).unwrap();
    let cache_objects = repo::objects_dir(&cache_dir).unwrap();
    loop {
        let missing =
            repo::missing_objects_blocking(&cache_dir, std::slice::from_ref(&expected_commit))
                .unwrap();
        if missing.is_empty() {
            break;
        }
        for oid in missing {
            let relative = Path::new(&oid[..2]).join(&oid[2..]);
            let target = cache_objects.join(&relative);
            tokio::fs::create_dir_all(target.parent().unwrap())
                .await
                .unwrap();
            tokio::fs::copy(source_objects.join(relative), target)
                .await
                .unwrap();
        }
    }

    extract_packages(&cache_dir, &expected_commit, &output_dir)
        .await
        .unwrap();
    assert_eq!(
        tokio::fs::read_to_string(output_dir.join("a").join("aos.toml"))
            .await
            .unwrap(),
        expected,
    );
}

#[tokio::test]
async fn extract_store_preserves_presence_semantics() {
    let tmp = tempfile::TempDir::new().unwrap();
    let work_dir = tmp.path().join("work");
    init_repo(&work_dir).await;

    // Commit 1: a registry WITHOUT a store/ tree (legacy).
    tokio::fs::create_dir_all(work_dir.join("packages").join("c"))
        .await
        .unwrap();
    tokio::fs::write(
        work_dir.join("packages").join("c").join("curl.toml"),
        "[package]\nname = \"curl\"\n",
    )
    .await
    .unwrap();
    let legacy_commit = commit_all(&work_dir, "legacy").await;

    // Commit 2: add a sharded store/ record.
    tokio::fs::create_dir_all(work_dir.join("store").join("r4"))
        .await
        .unwrap();
    tokio::fs::write(
        work_dir.join("store").join("r4").join("r4q1m2kp8v3x"),
        "nar:sha256:1b8m6vizwgzrbq6ks7yk3pnjnj91xbcrz0v6dyqgxqkj3ka2lkfy:10\n",
    )
    .await
    .unwrap();
    let mapped_commit = commit_all(&work_dir, "add store").await;

    // Commit 3: remove the store/ tree again.
    tokio::fs::remove_dir_all(work_dir.join("store"))
        .await
        .unwrap();
    let removed_commit = commit_all(&work_dir, "drop store").await;

    let store_dir = tmp.path().join("out-store");

    // Absent tree → NO local store/ directory (StoreMap reads not-present).
    extract_store(&work_dir, &legacy_commit, &store_dir)
        .await
        .unwrap();
    assert!(!store_dir.exists(), "absent store/ must leave no directory");

    // Present tree → extracted.
    extract_store(&work_dir, &mapped_commit, &store_dir)
        .await
        .unwrap();
    assert!(
        store_dir.join("r4").join("r4q1m2kp8v3x").exists(),
        "present store/ must be extracted"
    );

    // Dropped between syncs → stale local store/ is removed.
    extract_store(&work_dir, &removed_commit, &store_dir)
        .await
        .unwrap();
    assert!(
        !store_dir.exists(),
        "dropping store/ upstream must remove the stale local directory"
    );
}

#[tokio::test]
async fn extract_provenance_preserves_presence_semantics() {
    let tmp = tempfile::TempDir::new().unwrap();
    let work_dir = tmp.path().join("work");
    init_repo(&work_dir).await;

    // Commit 1: a legacy registry WITHOUT a provenance/ tree.
    tokio::fs::create_dir_all(work_dir.join("packages").join("w"))
        .await
        .unwrap();
    tokio::fs::write(
        work_dir.join("packages").join("w").join("web.toml"),
        "[package]\nname = \"web\"\n",
    )
    .await
    .unwrap();
    let legacy_commit = commit_all(&work_dir, "legacy").await;

    // Commit 2: add a generated provenance statement.
    let statement_dir = work_dir
        .join("provenance")
        .join("w")
        .join("web")
        .join("x86_64-linux");
    tokio::fs::create_dir_all(&statement_dir).await.unwrap();
    tokio::fs::write(statement_dir.join("abc.intoto.jsonl"), "statement v1\n")
        .await
        .unwrap();
    let provenance_commit = commit_all(&work_dir, "add provenance").await;

    // Commit 3: remove the provenance/ tree again.
    tokio::fs::remove_dir_all(work_dir.join("provenance"))
        .await
        .unwrap();
    let removed_commit = commit_all(&work_dir, "drop provenance").await;

    let provenance_dir = tmp.path().join("out-provenance");
    let extracted_statement = provenance_dir
        .join("w")
        .join("web")
        .join("x86_64-linux")
        .join("abc.intoto.jsonl");

    extract_provenance_tree(&work_dir, &legacy_commit, &provenance_dir)
        .await
        .unwrap();
    assert!(
        !provenance_dir.exists(),
        "absent provenance/ must leave no directory"
    );

    extract_provenance_tree(&work_dir, &provenance_commit, &provenance_dir)
        .await
        .unwrap();
    assert!(
        extracted_statement.exists(),
        "present provenance/ must be extracted"
    );
    let content = tokio::fs::read_to_string(&extracted_statement)
        .await
        .unwrap();
    assert_eq!(content, "statement v1\n");

    extract_provenance_tree(&work_dir, &removed_commit, &provenance_dir)
        .await
        .unwrap();
    assert!(
        !provenance_dir.exists(),
        "dropping provenance/ upstream must remove stale local statements"
    );
}

#[tokio::test]
async fn extract_provenance_materializes_declared_artifacts_at_cache_paths() {
    let tmp = tempfile::TempDir::new().unwrap();
    let work_dir = tmp.path().join("work");
    init_repo(&work_dir).await;

    let package_toml = |provenance: &str| {
        format!(
            r#"[package]
name = "web"
description = "web"
license = "MIT"
maintainer = "aos-team"

[[versions]]
version = "1.0.0"

[versions.platforms.x86_64-linux]
store_path = "/var/lib/store/hash-web"
closure_size = 1
source_drv = ""
source_nar_hash = ""
provenance = "{provenance}"
"#
        )
    };

    let package_dir = work_dir.join("packages").join("w");
    tokio::fs::create_dir_all(&package_dir).await.unwrap();
    let package_path = package_dir.join("web.toml");
    let custom_ref = "attestation/web.provenance.jsonl";
    tokio::fs::write(&package_path, package_toml(custom_ref))
        .await
        .unwrap();
    let custom_path = work_dir.join(custom_ref);
    tokio::fs::create_dir_all(custom_path.parent().unwrap())
        .await
        .unwrap();
    tokio::fs::write(&custom_path, "custom statement\n")
        .await
        .unwrap();
    write_empty_transparency_log(&work_dir).await;
    let custom_commit = commit_all(&work_dir, "custom provenance").await;

    let registry_cache_dir = tmp.path().join("cache").join("test-reg");
    let packages_dir = registry_cache_dir.join("packages");
    extract_packages(&work_dir, &custom_commit, &packages_dir)
        .await
        .unwrap();
    extract_provenance(
        &work_dir,
        &custom_commit,
        &packages_dir,
        &registry_cache_dir,
    )
    .await
    .unwrap();
    assert_eq!(
        tokio::fs::read_to_string(registry_cache_dir.join(custom_ref))
            .await
            .unwrap(),
        "custom statement\n",
    );

    let artifact_path = registry_cache_dir.join(custom_ref);
    let before = std::fs::metadata(&artifact_path).unwrap();
    extract_provenance(
        &work_dir,
        &custom_commit,
        &packages_dir,
        &registry_cache_dir,
    )
    .await
    .unwrap();
    let after = std::fs::metadata(&artifact_path).unwrap();
    assert_eq!(before.ino(), after.ino());
    assert_eq!(before.modified().unwrap(), after.modified().unwrap());

    std::fs::write(&artifact_path, "changed statement\n").unwrap();
    extract_provenance(
        &work_dir,
        &custom_commit,
        &packages_dir,
        &registry_cache_dir,
    )
    .await
    .unwrap();
    assert_eq!(
        std::fs::read_to_string(&artifact_path).unwrap(),
        "custom statement\n"
    );

    let generated_ref = "provenance/w/web/x86_64-linux/abc.intoto.jsonl";
    tokio::fs::write(&package_path, package_toml(generated_ref))
        .await
        .unwrap();
    tokio::fs::remove_dir_all(work_dir.join("attestation"))
        .await
        .unwrap();
    let generated_path = work_dir.join(generated_ref);
    tokio::fs::create_dir_all(generated_path.parent().unwrap())
        .await
        .unwrap();
    tokio::fs::write(&generated_path, "generated statement\n")
        .await
        .unwrap();
    write_empty_transparency_log(&work_dir).await;
    let generated_commit = commit_all(&work_dir, "generated provenance").await;

    extract_packages(&work_dir, &generated_commit, &packages_dir)
        .await
        .unwrap();
    extract_provenance(
        &work_dir,
        &generated_commit,
        &packages_dir,
        &registry_cache_dir,
    )
    .await
    .unwrap();
    assert!(
        !registry_cache_dir.join(custom_ref).exists(),
        "dropping a custom provenance ref must remove the stale cached artifact"
    );
    assert_eq!(
        tokio::fs::read_to_string(registry_cache_dir.join(generated_ref))
            .await
            .unwrap(),
        "generated statement\n",
    );
}

#[tokio::test]
async fn extract_provenance_rejects_missing_declared_artifact() {
    let tmp = tempfile::TempDir::new().unwrap();
    let work_dir = tmp.path().join("work");
    init_repo(&work_dir).await;

    let missing_ref = "attestation/a-missing.jsonl";
    let later_ref = "attestation/z-stale.jsonl";
    let package_dir = work_dir.join("packages").join("w");
    tokio::fs::create_dir_all(&package_dir).await.unwrap();
    tokio::fs::write(
        package_dir.join("web.toml"),
        format!(
            r#"[package]
name = "web"
description = "web"
license = "MIT"
maintainer = "aos-team"

[[versions]]
version = "1.0.0"

[versions.platforms.x86_64-linux]
store_path = "/var/lib/store/hash-web"
closure_size = 1
source_drv = ""
source_nar_hash = ""
provenance = "{missing_ref}"

[versions.platforms.aarch64-linux]
store_path = "/var/lib/store/hash-web-aarch64"
closure_size = 1
source_drv = ""
source_nar_hash = ""
provenance = "{later_ref}"
"#
        ),
    )
    .await
    .unwrap();
    write_empty_transparency_log(&work_dir).await;
    let commit = commit_all(&work_dir, "missing provenance").await;

    let registry_cache_dir = tmp.path().join("cache").join("test-reg");
    let packages_dir = registry_cache_dir.join("packages");
    let stale_path = registry_cache_dir.join(missing_ref);
    let later_stale_path = registry_cache_dir.join(later_ref);
    tokio::fs::create_dir_all(stale_path.parent().unwrap())
        .await
        .unwrap();
    tokio::fs::write(&stale_path, "stale statement\n")
        .await
        .unwrap();
    tokio::fs::write(&later_stale_path, "later stale statement\n")
        .await
        .unwrap();
    extract_packages(&work_dir, &commit, &packages_dir)
        .await
        .unwrap();
    let err = extract_provenance(&work_dir, &commit, &packages_dir, &registry_cache_dir)
        .await
        .unwrap_err();

    assert!(
        format!("{err:#}").contains("declared by package metadata is missing"),
        "{err:#}",
    );
    assert!(
        !stale_path.exists(),
        "missing declared provenance must remove stale bytes at the same cache path"
    );
    assert!(
        !later_stale_path.exists(),
        "a failed earlier provenance ref must still remove stale bytes for later declared refs"
    );
}

#[tokio::test]
async fn extract_provenance_rejects_cache_owned_declared_artifact() {
    let tmp = tempfile::TempDir::new().unwrap();
    let work_dir = tmp.path().join("work");
    init_repo(&work_dir).await;

    let package_dir = work_dir.join("packages").join("w");
    tokio::fs::create_dir_all(&package_dir).await.unwrap();
    tokio::fs::write(
        package_dir.join("web.toml"),
        r#"[package]
name = "web"
description = "web"
license = "MIT"
maintainer = "aos-team"

[[versions]]
version = "1.0.0"

[versions.platforms.x86_64-linux]
store_path = "/var/lib/store/hash-web"
closure_size = 1
source_drv = ""
source_nar_hash = ""
provenance = "store/aa/bad.jsonl"
"#,
    )
    .await
    .unwrap();
    let commit = commit_all(&work_dir, "owned provenance target").await;

    let registry_cache_dir = tmp.path().join("cache").join("test-reg");
    let packages_dir = registry_cache_dir.join("packages");
    extract_packages(&work_dir, &commit, &packages_dir)
        .await
        .unwrap();
    let err = extract_provenance(&work_dir, &commit, &packages_dir, &registry_cache_dir)
        .await
        .unwrap_err();

    assert!(
        format!("{err:#}").contains("must not target a cache-owned subtree"),
        "{err:#}",
    );
}

#[tokio::test]
async fn fast_forward_with_real_commits() {
    let tmp = tempfile::TempDir::new().unwrap();
    let work_dir = tmp.path().join("work");
    tokio::fs::create_dir_all(&work_dir).await.unwrap();

    // Init repo.
    let _ = git(&work_dir).args(["init"]).output().await.unwrap();
    let _ = git(&work_dir)
        .args(["config", "user.email", "test@test.com"])
        .output()
        .await;
    let _ = git(&work_dir)
        .args(["config", "user.name", "Test"])
        .output()
        .await;

    // First commit.
    tokio::fs::write(work_dir.join("a.txt"), "a").await.unwrap();
    let _ = git(&work_dir).args(["add", "."]).output().await;
    let _ = git(&work_dir)
        .args(["commit", "-m", "first"])
        .output()
        .await;

    let output = git(&work_dir)
        .args(["rev-parse", "HEAD"])
        .output()
        .await
        .unwrap();
    let commit1 = String::from_utf8_lossy(&output.stdout).trim().to_string();

    // Second commit.
    tokio::fs::write(work_dir.join("b.txt"), "b").await.unwrap();
    let _ = git(&work_dir).args(["add", "."]).output().await;
    let _ = git(&work_dir)
        .args(["commit", "-m", "second"])
        .output()
        .await;

    let output = git(&work_dir)
        .args(["rev-parse", "HEAD"])
        .output()
        .await
        .unwrap();
    let commit2 = String::from_utf8_lossy(&output.stdout).trim().to_string();

    // Fast-forward: commit1 -> commit2 should pass.
    enforce_fast_forward(&work_dir, &commit1, &commit2)
        .await
        .unwrap();

    // Reverse: commit2 -> commit1 should fail (downgrade).
    let result = enforce_fast_forward(&work_dir, &commit2, &commit1).await;
    assert!(result.is_err());
    let err = result.unwrap_err().to_string();
    assert!(err.contains("downgrade"), "got: {err}");
}
