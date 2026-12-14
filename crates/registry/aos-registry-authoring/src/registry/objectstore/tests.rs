//! Unit tests for bare SHA-256 object-store layout, pack advertisements, index bundles, and dumb-HTTP clone.

use std::io::Read as _;
use tempfile::TempDir;

use super::*;

fn v(s: &str) -> semver::Version {
    semver::Version::parse(s).unwrap()
}

/// Run a git CLI command with `--git-dir <git_dir>` (test-only helper).
fn run_git_dir(git_dir: &Path, args: &[&str]) -> Result<String> {
    let output = crate::testutil::git_command(git_dir)
        .arg("--git-dir")
        .arg(git_dir)
        .args(args)
        .output()
        .with_context(|| format!("running git {} in {}", args.join(" "), git_dir.display()))?;
    if !output.status.success() {
        bail!(
            "git {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr).trim(),
        );
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

#[test]
fn release_object_dir_mapping() {
    assert_eq!(
        release_object_dir(&v("1.0.0")),
        PathBuf::from("1/0/0/objects")
    );
    assert_eq!(
        release_object_dir(&v("1.1.2")),
        PathBuf::from("1/1/2/objects")
    );
    assert_eq!(
        release_object_dir(&v("1.1.0-alpha.1")),
        PathBuf::from("1/1/0-alpha.1/objects"),
    );
    assert_eq!(
        release_object_dir(&v("1.0.0-beta+exp.sha.5114f85")),
        PathBuf::from("1/0/0-beta+exp.sha.5114f85/objects"),
    );
}

#[test]
fn loose_object_path_split() {
    let oid = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    assert_eq!(
        loose_object_path(oid).unwrap(),
        PathBuf::from("01/23456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"),
    );
    assert!(loose_object_path("abc").is_err());
    assert!(
        loose_object_path("zz23456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
            .is_err()
    );
}

#[test]
fn alternates_are_relative_and_newest_first() {
    let tmp = TempDir::new().unwrap();
    let repo = tmp.path().join("repo.git");
    init_bare_sha256(&repo, "stable").unwrap();
    write_alternates(&repo, &[v("1.0.0"), v("1.2.0"), v("1.1.2")]).unwrap();
    let content = fs::read_to_string(repo.join("objects/info/alternates")).unwrap();
    assert_eq!(
        content,
        "../releases/1/2/0/objects/\n../releases/1/1/2/objects/\n../releases/1/0/0/objects/\n",
    );
    assert!(!content.contains("://"));
}

#[test]
fn assert_sha256_rejects_sha1() {
    let tmp = TempDir::new().unwrap();
    let sha1 = tmp.path().join("sha1.git");
    let sha256 = tmp.path().join("sha256.git");
    let sha256_worktree = tmp.path().join("sha256-worktree");

    let sha1_status = crate::testutil::git_command(tmp.path())
        .args(["init", "--bare"])
        .arg(&sha1)
        .status()
        .unwrap();
    assert!(sha1_status.success());
    assert!(assert_sha256(&sha1).is_err());

    init_bare_sha256(&sha256, "stable").unwrap();
    assert_eq!(repo_git_dir(&sha256).unwrap(), sha256);
    assert_sha256(&sha256).unwrap();
    assert_eq!(
        fs::read_to_string(sha256.join("HEAD")).unwrap(),
        "ref: refs/heads/stable\n"
    );

    let worktree_status = crate::testutil::git_command(tmp.path())
        .args(["init", "--object-format=sha256"])
        .arg(&sha256_worktree)
        .status()
        .unwrap();
    assert!(worktree_status.success());
    assert_sha256(&sha256_worktree).unwrap();
    assert!(repo_git_dir(&sha256_worktree).unwrap().ends_with(".git"));
}

#[test]
fn write_release_objects_creates_pack_scaffold() {
    let tmp = TempDir::new().unwrap();
    let repo = tmp.path().join("repo.git");
    init_bare_sha256(&repo, "stable").unwrap();

    write_release_objects(&repo, &v("1.2.3"), "").unwrap();
    let dir = repo.join("releases/1/2/3/objects");
    assert!(dir.join("info").is_dir());
    assert!(dir.join("pack").is_dir());
}

#[test]
fn static_surface_bundle_backfill_requires_an_object_store() {
    let tmp = TempDir::new().unwrap();
    let error = write_index_bundles_for_surface(tmp.path()).unwrap_err();
    assert!(format!("{error:#}").contains("has no object store"));
}

#[test]
fn canonical_zlib_is_stable_and_handles_multiple_stored_blocks() {
    let content = (0..=u16::MAX)
        .flat_map(u16::to_le_bytes)
        .collect::<Vec<_>>();
    let encoded = canonical_zlib(&content);
    assert_eq!(&encoded[..2], &[0x78, 0x01]);
    assert_eq!(encoded, canonical_zlib(&content));

    let mut decoded = Vec::new();
    flate2::read::ZlibDecoder::new(encoded.as_slice())
        .read_to_end(&mut decoded)
        .unwrap();
    assert_eq!(decoded, content);
}

#[test]
fn loose_object_writer_rejects_bytes_above_the_whole_upload_limit() {
    let tmp = TempDir::new().unwrap();
    let data = vec![0_u8; aos_registry_format::object::MAX_PUBLISHED_LOOSE_OBJECT_BYTES as usize];

    let error =
        write_loose_object_file(&tmp.path().join("oversized"), git2::ObjectType::Blob, &data)
            .unwrap_err();
    assert!(format!("{error:#}").contains("publication limit"));
}

#[test]
fn ensure_loose_completeness_materializes_packed_reachable_objects() {
    let tmp = TempDir::new().unwrap();
    let repo = tmp.path().join("repo.git");
    let work = tmp.path().join("work");
    init_bare_sha256(&repo, "stable").unwrap();
    fs::create_dir_all(&work).unwrap();
    fs::write(work.join("registry.toml"), "[registry]\nname = \"test\"\n").unwrap();

    let add = crate::testutil::git_command(tmp.path())
        .arg("--git-dir")
        .arg(&repo)
        .arg("--work-tree")
        .arg(&work)
        .args(["add", "registry.toml"])
        .status()
        .unwrap();
    assert!(add.success());
    let commit = crate::testutil::git_command(tmp.path())
        .arg("--git-dir")
        .arg(&repo)
        .arg("--work-tree")
        .arg(&work)
        .args(["commit", "-m", "init"])
        .status()
        .unwrap();
    assert!(commit.success());

    run_git_dir(&repo, &["repack", "-ad"]).unwrap();
    run_git_dir(&repo, &["prune-packed"]).unwrap();

    let oids = run_git_dir(&repo, &["rev-list", "--objects", "--all"])
        .unwrap()
        .lines()
        .filter_map(|line| line.split_whitespace().next())
        .map(str::to_owned)
        .collect::<Vec<_>>();
    assert!(!oids.is_empty());
    assert!(
        oids.iter().any(|oid| {
            !repo
                .join("objects")
                .join(loose_object_path(oid).unwrap())
                .exists()
        }),
        "test setup should leave at least one reachable object packed only",
    );

    ensure_loose_completeness(&repo).unwrap();

    for oid in &oids {
        assert!(
            repo.join("objects")
                .join(loose_object_path(oid).unwrap())
                .exists(),
            "{oid} should have a root loose object copy",
        );
    }

    write_index_bundles(&repo).unwrap();
    let aggregate = fs::read(repo.join("objects/aos-index-v1/all")).unwrap();
    let aggregate_entries =
        aos_registry_format::object_bundle::decode_aggregate(&aggregate).unwrap();
    assert_eq!(aggregate_entries.len(), oids.len());
    for oid in oids {
        let shard = &oid[..2];
        let bundle = fs::read(repo.join("objects/aos-index-v1").join(shard)).unwrap();
        let entries = aos_registry_format::object_bundle::decode(shard, &bundle).unwrap();
        assert!(
            entries
                .iter()
                .any(|(entry_oid, _)| entry_oid.to_hex() == oid),
            "{oid} should be present in its index bundle",
        );
    }
}

#[test]
fn pack_advertisement_matches_git_with_and_without_packs() {
    let tmp = TempDir::new().unwrap();
    let repo = tmp.path().join("repo.git");
    init_bare_sha256(&repo, "stable").unwrap();

    let repository = open_git_dir(&repo).unwrap();
    let tree_id = repository.treebuilder(None).unwrap().write().unwrap();
    let tree = repository.find_tree(tree_id).unwrap();
    let author = git2::Signature::now("Registry Test", "registry@example.test").unwrap();
    repository
        .commit(Some("HEAD"), &author, &author, "initial", &tree, &[])
        .unwrap();

    let advertisement = repo.join("objects/info/packs");
    for packed in [false, true] {
        if packed {
            run_git_dir(&repo, &["repack", "-ad"]).unwrap();
        }

        refresh_server_info(&repo).unwrap();
        let actual = fs::read(&advertisement).unwrap();
        run_git_dir(&repo, &["update-server-info", "--force"]).unwrap();
        let expected = fs::read(&advertisement).unwrap();

        assert_eq!(
            actual, expected,
            "pack advertisement differs with packed={packed}"
        );
        assert!(!actual.is_empty());
        assert_eq!(
            actual
                .split(|byte| *byte == b'\n')
                .filter(|line| line.starts_with(b"P "))
                .count(),
            usize::from(packed),
        );
    }
}

#[tokio::test]
async fn dumb_http_clone_reads_static_sha256_repo() {
    let tmp = TempDir::new().unwrap();
    let repo = tmp.path().join("repo.git");
    let work = tmp.path().join("work");
    let clone = tmp.path().join("clone");
    init_bare_sha256(&repo, "stable").unwrap();
    fs::create_dir_all(&work).unwrap();
    fs::write(work.join("registry.toml"), "[registry]\nname = \"test\"\n").unwrap();

    let add = crate::testutil::git_command(tmp.path())
        .arg("--git-dir")
        .arg(&repo)
        .arg("--work-tree")
        .arg(&work)
        .args(["add", "registry.toml"])
        .status()
        .unwrap();
    assert!(add.success());
    let commit = crate::testutil::git_command(tmp.path())
        .arg("--git-dir")
        .arg(&repo)
        .arg("--work-tree")
        .arg(&work)
        .args(["commit", "-m", "init"])
        .status()
        .unwrap();
    assert!(commit.success());

    write_alternates(&repo, &[]).unwrap();
    ensure_loose_completeness(&repo).unwrap();
    refresh_server_info(&repo).unwrap();

    let server = match aos_http::test_server::TestHttpServer::serve_static_dir(repo).await {
        Ok(server) => server,
        Err(err)
            if err
                .downcast_ref::<std::io::Error>()
                .is_some_and(|io_err| io_err.kind() == std::io::ErrorKind::PermissionDenied) =>
        {
            eprintln!("skipping dumb-HTTP clone test: local TCP bind is unavailable");
            return;
        }
        Err(err) => panic!("binding local static test server failed: {err:#}"),
    };

    let tmp_dir = tmp.path().to_path_buf();
    let url = server.url("/");
    let clone_dir = clone.clone();
    // Run blocking `git clone` off the Tokio executor so the loopback server stays responsive.
    let output = tokio::task::spawn_blocking(move || {
        crate::testutil::git_command(&tmp_dir)
            .env("GIT_SMART_HTTP", "0")
            .arg("clone")
            .arg(&url)
            .arg(&clone_dir)
            .output()
    })
    .await
    .unwrap()
    .unwrap();
    assert!(
        output.status.success(),
        "git clone failed: {}",
        String::from_utf8_lossy(&output.stderr),
    );
    assert_eq!(
        fs::read_to_string(clone.join("registry.toml")).unwrap(),
        "[registry]\nname = \"test\"\n",
    );
}
