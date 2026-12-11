//! Unit tests for repository object verification, graph caching, and tree extraction.

use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;

use super::extract::{
    extract_tree_dir, validate_contained_symlink_target, validate_tree_entry_name,
};
use super::graph::{VerifiedObjectGraph, object_matches_oid};

mod object_identity_tests {
    use super::*;

    #[test]
    fn sha256_identity_rejects_empty_reconstruction_for_nonempty_blob() {
        let tmp = tempfile::TempDir::new().unwrap();
        let mut options = git2::RepositoryInitOptions::new();
        options.bare(true).object_format(git2::ObjectFormat::Sha256);
        let repo = git2::Repository::init_opts(tmp.path(), &options).unwrap();
        let odb = repo.odb().unwrap();
        let content = b"non-empty registry metadata\n";
        let oid = odb.write(git2::ObjectType::Blob, content).unwrap();

        assert!(object_matches_oid(oid, git2::ObjectType::Blob, content));
        assert!(!object_matches_oid(oid, git2::ObjectType::Blob, b""));
    }

    #[test]
    fn sha1_identity_remains_supported_for_legacy_repository_reads() {
        let tmp = tempfile::TempDir::new().unwrap();
        let repo = git2::Repository::init_bare(tmp.path()).unwrap();
        let odb = repo.odb().unwrap();
        let content = b"legacy registry metadata\n";
        let oid = odb.write(git2::ObjectType::Blob, content).unwrap();

        assert!(object_matches_oid(oid, git2::ObjectType::Blob, content));
        assert!(!object_matches_oid(oid, git2::ObjectType::Blob, b""));
    }
}

mod verified_graph_tests {
    use super::*;

    fn release(repo: &git2::Repository, data: &[u8]) -> (git2::Oid, git2::Oid) {
        let blob = repo.blob(data).unwrap();
        let mut builder = repo.treebuilder(None).unwrap();
        builder.insert("package.toml", blob, 0o100644).unwrap();
        let tree = repo.find_tree(builder.write().unwrap()).unwrap();
        let signature = git2::Signature::now("Test", "test@example.test").unwrap();
        let commit = repo
            .commit(None, &signature, &signature, "release", &tree, &[])
            .unwrap();
        (commit, blob)
    }

    fn remove_blob(repo_dir: &Path, blob: git2::Oid) {
        let hex = blob.to_string();
        std::fs::remove_file(repo_dir.join("objects").join(&hex[..2]).join(&hex[2..])).unwrap();
    }

    #[tokio::test]
    async fn persistent_graphs_require_identical_database_bytes() {
        let tmp = tempfile::tempdir().unwrap();
        let repository = git2::Repository::init_bare(tmp.path()).unwrap();
        let (commit, blob) = release(&repository, b"metadata");
        let targets = [commit.to_string()];
        let mut first = VerifiedObjectGraph::load(tmp.path()).await;
        assert!(first.verified.is_empty());
        assert!(first.missing_objects(&targets).await.unwrap().is_empty());
        first.persist().await;

        let warm = VerifiedObjectGraph::load(tmp.path()).await;
        assert_eq!(warm.verified, first.verified);

        let hex = blob.to_string();
        let path = tmp.path().join("objects").join(&hex[..2]).join(&hex[2..]);
        let original = std::fs::read(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let mut damaged = original.clone();
        let last = damaged.len() - 1;
        damaged[last] ^= 1;
        std::fs::write(&path, damaged).unwrap();
        assert!(
            VerifiedObjectGraph::load(tmp.path())
                .await
                .verified
                .is_empty()
        );
        std::fs::write(&path, original).unwrap();
        assert_eq!(
            VerifiedObjectGraph::load(tmp.path()).await.verified,
            first.verified
        );

        remove_blob(tmp.path(), blob);
        let mut missing = VerifiedObjectGraph::load(tmp.path()).await;
        assert!(missing.verified.is_empty());
        assert_eq!(
            missing.missing_objects(&targets).await.unwrap(),
            vec![blob.to_string()]
        );
        assert_eq!(repository.blob(b"metadata").unwrap(), blob);
        missing.invalidate();
        assert!(missing.missing_objects(&targets).await.unwrap().is_empty());
        missing.persist().await;
        assert_eq!(
            VerifiedObjectGraph::load(tmp.path()).await.verified,
            first.verified
        );
    }

    #[tokio::test]
    async fn database_changes_during_verification_are_not_persisted() {
        let tmp = tempfile::tempdir().unwrap();
        let repository = git2::Repository::init_bare(tmp.path()).unwrap();
        let (commit, _) = release(&repository, b"metadata");
        let mut cache = VerifiedObjectGraph::load(tmp.path()).await;
        assert!(
            cache
                .missing_objects(&[commit.to_string()])
                .await
                .unwrap()
                .is_empty()
        );

        repository.blob(b"concurrent write").unwrap();
        cache.persist().await;
        assert!(
            VerifiedObjectGraph::load(tmp.path())
                .await
                .verified
                .is_empty()
        );
    }

    #[tokio::test]
    async fn complete_graphs_are_reused_only_within_one_update() {
        let tmp = tempfile::tempdir().unwrap();
        let repo = git2::Repository::init_bare(tmp.path()).unwrap();
        let (commit, blob) = release(&repo, b"metadata");
        let targets = [commit.to_string()];
        let mut update = VerifiedObjectGraph::new(tmp.path());

        assert!(update.missing_objects(&targets).await.unwrap().is_empty());
        assert_eq!(update.verified.len(), 3);
        assert!(update.missing_objects(&targets).await.unwrap().is_empty());
        assert_eq!(update.verified.len(), 3);

        remove_blob(tmp.path(), blob);
        update.invalidate();
        assert_eq!(
            update.missing_objects(&targets).await.unwrap(),
            vec![blob.to_string()]
        );
        let mut next_update = VerifiedObjectGraph::new(tmp.path());
        assert_eq!(
            next_update.missing_objects(&targets).await.unwrap(),
            vec![blob.to_string()]
        );
        assert!(next_update.verified.is_empty());
    }

    #[tokio::test]
    async fn incomplete_graph_is_not_cached_and_can_be_repaired() {
        let tmp = tempfile::tempdir().unwrap();
        let repo = git2::Repository::init_bare(tmp.path()).unwrap();
        let (complete, _) = release(&repo, b"available");
        let (incomplete, blob) = release(&repo, b"missing");
        remove_blob(tmp.path(), blob);
        let mut update = VerifiedObjectGraph::new(tmp.path());
        assert!(
            update
                .missing_objects(&[complete.to_string()])
                .await
                .unwrap()
                .is_empty()
        );
        let verified_before = update.verified.clone();

        for _ in 0..2 {
            assert_eq!(
                update
                    .missing_objects(&[incomplete.to_string()])
                    .await
                    .unwrap(),
                vec![blob.to_string()]
            );
            assert_eq!(update.verified, verified_before);
        }

        assert_eq!(repo.blob(b"missing").unwrap(), blob);
        assert!(
            update
                .missing_objects(&[incomplete.to_string()])
                .await
                .unwrap()
                .is_empty()
        );
        assert!(update.verified.contains(&incomplete));
        assert!(update.verified.contains(&blob));
    }
}

mod cached_tree_tests {
    use super::*;

    fn fixture(repo_dir: &Path) -> String {
        let mut options = git2::RepositoryInitOptions::new();
        options.bare(true).object_format(git2::ObjectFormat::Sha256);
        let repo = git2::Repository::init_opts(repo_dir, &options).unwrap();
        let blob = repo.blob(b"original").unwrap();
        let link = repo.blob(b"nested/data").unwrap();
        let mut nested = repo.treebuilder(None).unwrap();
        nested.insert("data", blob, 0o100644).unwrap();
        let mut files = repo.treebuilder(None).unwrap();
        files
            .insert("nested", nested.write().unwrap(), 0o040000)
            .unwrap();
        files.insert("executable", blob, 0o100755).unwrap();
        files.insert("link", link, 0o120000).unwrap();
        let mut root = repo.treebuilder(None).unwrap();
        root.insert("packages", files.write().unwrap(), 0o040000)
            .unwrap();
        let tree = repo.find_tree(root.write().unwrap()).unwrap();
        let signature = git2::Signature::now("Test", "test@example.test").unwrap();
        repo.commit(None, &signature, &signature, "catalog", &tree, &[])
            .unwrap()
            .to_string()
    }

    #[tokio::test]
    async fn identical_extraction_preserves_existing_files() {
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().join("repo.git");
        let commit = fixture(&repo);
        let dest = tmp.path().join("out");
        extract_tree_dir(&repo, &commit, "packages", &dest, true)
            .await
            .unwrap();
        let metadata = std::fs::metadata(dest.join("executable")).unwrap();

        extract_tree_dir(&repo, &commit, "packages", &dest, true)
            .await
            .unwrap();

        let reused = std::fs::metadata(dest.join("executable")).unwrap();
        assert_eq!(reused.ino(), metadata.ino());
        assert_eq!(reused.modified().unwrap(), metadata.modified().unwrap());
        assert_eq!(
            std::fs::read_link(dest.join("link")).unwrap(),
            Path::new("nested/data")
        );
    }

    #[tokio::test]
    async fn changed_missing_extra_and_mode_modified_entries_are_repaired() {
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().join("repo.git");
        let commit = fixture(&repo);
        let dest = tmp.path().join("out");
        extract_tree_dir(&repo, &commit, "packages", &dest, true)
            .await
            .unwrap();

        std::fs::write(dest.join("nested/data"), b"tampered").unwrap();
        extract_tree_dir(&repo, &commit, "packages", &dest, true)
            .await
            .unwrap();
        assert_eq!(
            std::fs::read(dest.join("nested/data")).unwrap(),
            b"original"
        );

        std::fs::remove_file(dest.join("nested/data")).unwrap();
        extract_tree_dir(&repo, &commit, "packages", &dest, true)
            .await
            .unwrap();
        assert!(dest.join("nested/data").is_file());

        std::fs::write(dest.join("extra"), b"stale").unwrap();
        extract_tree_dir(&repo, &commit, "packages", &dest, true)
            .await
            .unwrap();
        assert!(!dest.join("extra").exists());

        std::fs::set_permissions(
            dest.join("executable"),
            std::fs::Permissions::from_mode(0o644),
        )
        .unwrap();
        extract_tree_dir(&repo, &commit, "packages", &dest, true)
            .await
            .unwrap();
        assert_ne!(
            std::fs::metadata(dest.join("executable"))
                .unwrap()
                .permissions()
                .mode()
                & 0o111,
            0
        );
    }

    #[tokio::test]
    async fn replaced_symlinks_and_directory_symlinks_are_not_reused() {
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().join("repo.git");
        let commit = fixture(&repo);
        let dest = tmp.path().join("out");
        extract_tree_dir(&repo, &commit, "packages", &dest, true)
            .await
            .unwrap();

        std::fs::remove_file(dest.join("link")).unwrap();
        std::os::unix::fs::symlink("executable", dest.join("link")).unwrap();
        extract_tree_dir(&repo, &commit, "packages", &dest, true)
            .await
            .unwrap();
        assert_eq!(
            std::fs::read_link(dest.join("link")).unwrap(),
            Path::new("nested/data")
        );

        let outside = tmp.path().join("outside");
        std::fs::rename(dest.join("nested"), &outside).unwrap();
        std::os::unix::fs::symlink(&outside, dest.join("nested")).unwrap();
        extract_tree_dir(&repo, &commit, "packages", &dest, true)
            .await
            .unwrap();
        assert!(!dest.join("nested").is_symlink());
        assert_eq!(std::fs::read(outside.join("data")).unwrap(), b"original");

        std::fs::remove_dir_all(&dest).unwrap();
        std::os::unix::fs::symlink(&outside, &dest).unwrap();
        extract_tree_dir(&repo, &commit, "packages", &dest, true)
            .await
            .unwrap();
        assert!(!dest.is_symlink());
        assert_eq!(std::fs::read(outside.join("data")).unwrap(), b"original");
    }

    #[test]
    fn tree_entry_and_symlink_validators_reject_escapes() {
        assert!(validate_tree_entry_name("normal.toml").is_ok());
        assert!(validate_tree_entry_name("..").is_err());
        assert!(validate_tree_entry_name(".").is_err());
        assert!(validate_tree_entry_name("a/b").is_err());
        assert!(validate_tree_entry_name("").is_err());

        let root = Path::new("/tmp/stage");
        let sub = root.join("nested");
        assert!(validate_contained_symlink_target(root, &sub, "../sibling").is_ok());
        assert!(validate_contained_symlink_target(root, &sub, "../../escape").is_err());
        assert!(validate_contained_symlink_target(root, &sub, "/etc/passwd").is_err());
    }
}
