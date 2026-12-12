//! Unit tests for recursive directory-tree helpers.

#![allow(clippy::unwrap_used)]

use std::fs;
use std::io;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _, symlink};
use std::path::{Path, PathBuf};

use tempfile::TempDir;

use crate::atomic::{Durability, FsError};

use super::*;

#[test]
fn sync_directory_tree_syncs_nested_dirs_and_rejects_symlinks() {
    let dir = TempDir::new().unwrap();
    fs::create_dir_all(dir.path().join("a/b")).unwrap();
    fs::write(dir.path().join("a/b/file.txt"), b"data").unwrap();

    sync_directory_tree(dir.path(), true).unwrap();
    sync_directory_tree(dir.path(), false).unwrap();

    symlink("file.txt", dir.path().join("a/b/link.txt")).unwrap();
    let err = sync_directory_tree(dir.path(), true).unwrap_err();
    assert!(matches!(err, FsError::UnsupportedEntry { kind: "symlink", .. }));

    sync_directory_tree_with(dir.path(), true, SymlinkPolicy::Skip).unwrap();
}

#[test]
fn copy_tree_respects_limits_modes_and_symlinks() {
    let src = TempDir::new().unwrap();
    let dst = TempDir::new().unwrap();

    fs::create_dir_all(src.path().join("sub")).unwrap();
    fs::write(src.path().join("a.txt"), b"hello").unwrap();
    fs::write(src.path().join("sub/b.txt"), b"world!").unwrap();
    fs::set_permissions(src.path().join("a.txt"), fs::Permissions::from_mode(0o640)).unwrap();

    let stats = copy_tree(
        src.path(),
        &dst.path().join("out"),
        CopyTreeOptions::new()
            .max_depth(2)
            .max_files(4)
            .max_bytes(32)
            .file_mode(FileModePolicy::Preserve),
    )
    .unwrap();
    assert_eq!(stats.files, 2);
    assert_eq!(stats.directories, 1);
    assert_eq!(stats.bytes, 11);
    assert_eq!(
        fs::symlink_metadata(dst.path().join("out/a.txt"))
            .unwrap()
            .mode()
            & 0o7777,
        0o640
    );

    // Exceed max_bytes fails closed.
    let bytes_err = copy_tree(
        src.path(),
        &dst.path().join("too-big"),
        CopyTreeOptions::new().max_bytes(8),
    )
    .unwrap_err();
    assert!(matches!(
        bytes_err,
        FsError::TreeLimitExceeded {
            limit: "max_bytes",
            ..
        }
    ));

    // Exceed max_files fails closed.
    let files_err = copy_tree(
        src.path(),
        &dst.path().join("too-many"),
        CopyTreeOptions::new().max_files(1),
    )
    .unwrap_err();
    assert!(matches!(
        files_err,
        FsError::TreeLimitExceeded {
            limit: "max_files",
            ..
        }
    ));

    // Exceed max_depth fails closed.
    let depth_err = copy_tree(
        src.path(),
        &dst.path().join("too-deep"),
        CopyTreeOptions::new().max_depth(0),
    )
    .unwrap_err();
    assert!(matches!(
        depth_err,
        FsError::TreeLimitExceeded {
            limit: "max_depth",
            ..
        }
    ));

    // Symlink policy enforcement.
    symlink("a.txt", src.path().join("alias.txt")).unwrap();
    let sym_err = copy_tree(
        src.path(),
        &dst.path().join("reject-sym"),
        CopyTreeOptions::new().symlinks(SymlinkPolicy::Reject),
    )
    .unwrap_err();
    assert!(matches!(
        sym_err,
        FsError::UnsupportedEntry {
            kind: "symlink",
            ..
        }
    ));

    let preserved = copy_tree(
        src.path(),
        &dst.path().join("preserve-sym"),
        CopyTreeOptions::new().symlinks(SymlinkPolicy::Preserve),
    )
    .unwrap();
    assert_eq!(preserved.symlinks, 1);
    assert_eq!(
        fs::read_link(dst.path().join("preserve-sym/alias.txt")).unwrap(),
        Path::new("a.txt")
    );
}

#[test]
fn copy_tree_preserves_readonly_directory_modes_in_post_order() {
    let src = TempDir::new().unwrap();
    let dst = TempDir::new().unwrap();
    let readonly_sub = src.path().join("ro");
    fs::create_dir(&readonly_sub).unwrap();
    fs::write(readonly_sub.join("payload"), b"immutable").unwrap();
    fs::set_permissions(
        readonly_sub.join("payload"),
        fs::Permissions::from_mode(0o444),
    )
    .unwrap();
    fs::set_permissions(&readonly_sub, fs::Permissions::from_mode(0o555)).unwrap();

    let target = dst.path().join("copied");
    copy_tree(
        src.path(),
        &target,
        CopyTreeOptions::new().file_mode(FileModePolicy::Preserve),
    )
    .unwrap();

    assert_eq!(fs::read(target.join("ro/payload")).unwrap(), b"immutable");
    assert_eq!(
        fs::symlink_metadata(target.join("ro")).unwrap().mode() & 0o7777,
        0o555
    );

    // Restore writable mode so TempDir cleanup succeeds cleanly.
    fs::set_permissions(&readonly_sub, fs::Permissions::from_mode(0o755)).unwrap();
    fs::set_permissions(target.join("ro"), fs::Permissions::from_mode(0o755)).unwrap();
}

#[test]
fn walk_files_is_sorted_and_symlink_aware() {
    let dir = TempDir::new().unwrap();
    fs::create_dir_all(dir.path().join("bin")).unwrap();
    fs::create_dir_all(dir.path().join("share")).unwrap();
    fs::write(dir.path().join("share/z.txt"), b"z").unwrap();
    fs::write(dir.path().join("bin/a"), b"a").unwrap();
    symlink("a", dir.path().join("bin/link")).unwrap();
    symlink(".", dir.path().join("share/self")).unwrap();

    assert!(walk_files(dir.path(), WalkOptions::new()).is_err());

    let preserved = walk_files(
        dir.path(),
        WalkOptions::new().symlinks(SymlinkPolicy::Preserve),
    )
    .unwrap();
    assert_eq!(
        preserved,
        vec![
            PathBuf::from("bin/a"),
            PathBuf::from("bin/link"),
            PathBuf::from("share/self"),
            PathBuf::from("share/z.txt"),
        ]
    );

    let skipped = walk_files(dir.path(), WalkOptions::new().symlinks(SymlinkPolicy::Skip))
        .unwrap();
    assert_eq!(
        skipped,
        vec![PathBuf::from("bin/a"), PathBuf::from("share/z.txt")]
    );
}

#[test]
fn persist_tree_publishes_atomically_and_rejects_invalid_or_existing() {
    let dir = TempDir::new().unwrap();
    let output = dir.path().join("evidence");

    persist_tree(
        &output,
        &[
            ("receipt.json", b"{}"),
            ("nested/log.txt", b"line1\n"),
        ],
        Durability::Full,
    )
    .unwrap();
    assert_eq!(fs::read(output.join("receipt.json")).unwrap(), b"{}");
    assert_eq!(fs::read(output.join("nested/log.txt")).unwrap(), b"line1\n");

    // Second publication to same destination fails without overwriting or leaking temp dirs.
    let err = persist_tree(&output, &[("receipt.json", b"other")], Durability::Full)
        .unwrap_err();
    assert!(matches!(
        err,
        FsError::Io { ref source, .. } if source.kind() == io::ErrorKind::AlreadyExists
    ));
    assert_eq!(fs::read(output.join("receipt.json")).unwrap(), b"{}");
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);

    // Invalid relative paths and duplicates are rejected cleanly.
    for bad in ["", "/abs", "../escape", "a/../b", "a//b", "a/"] {
        let bad_err =
            persist_tree(&dir.path().join("bad"), &[(bad, b"x")], Durability::None)
                .unwrap_err();
        assert!(matches!(bad_err, FsError::InvalidRelativePath { .. }));
    }
    let dup_err = persist_tree(
        &dir.path().join("dup"),
        &[("same.txt", b"1"), ("same.txt", b"2")],
        Durability::None,
    )
    .unwrap_err();
    assert!(matches!(dup_err, FsError::InvalidRelativePath { .. }));
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
}
