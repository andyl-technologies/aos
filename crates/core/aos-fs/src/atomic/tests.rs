//! Unit tests for atomic file publication, staged writes, and directory sync.

use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::{Cursor, Write};
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _, symlink};
use std::path::Path;

use rustix::fs::Mode;
use tempfile::TempDir;

use super::*;

#[test]
fn write_atomic_publishes_and_replaces_with_exact_mode() {
    let dir = TempDir::new().unwrap();
    let target = dir.path().join("state.json");

    write_atomic(&target, b"first", AtomicWriteOptions::new().mode(0o640)).unwrap();
    assert_eq!(fs::read(&target).unwrap(), b"first");
    assert_eq!(
        fs::symlink_metadata(&target).unwrap().mode() & 0o7777,
        0o640
    );

    write_atomic(&target, b"second", AtomicWriteOptions::new().mode(0o600)).unwrap();
    assert_eq!(fs::read(&target).unwrap(), b"second");
    assert_eq!(
        fs::symlink_metadata(&target).unwrap().mode() & 0o7777,
        0o600
    );
}

#[test]
fn write_atomic_fail_if_exists_preserves_target_and_cleans_temp() {
    let dir = TempDir::new().unwrap();
    let target = dir.path().join("immutable.bin");
    fs::write(&target, b"original").unwrap();

    let err = write_atomic(
        &target,
        b"overwrite",
        AtomicWriteOptions::new().overwrite(OverwritePolicy::FailIfExists),
    )
    .unwrap_err();
    assert!(matches!(err, FsError::Io { .. }));
    assert_eq!(fs::read(&target).unwrap(), b"original");

    // Ensure no temporary file leaked behind.
    let entries: Vec<_> = fs::read_dir(dir.path()).unwrap().collect();
    assert_eq!(entries.len(), 1);
}

#[test]
fn write_new_creates_with_exact_mode_and_refuses_overwrite() {
    let dir = TempDir::new().unwrap();
    let target = dir.path().join("sealed.bin");

    write_new(&target, b"sealed-v1", 0o640).unwrap();
    assert_eq!(fs::read(&target).unwrap(), b"sealed-v1");
    assert_eq!(
        fs::symlink_metadata(&target).unwrap().mode() & 0o7777,
        0o640
    );

    let err = write_new(&target, b"sealed-v2", 0o600).unwrap_err();
    assert!(err.is_already_exists());
    assert_eq!(fs::read(&target).unwrap(), b"sealed-v1");
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);

    let dir_fd = File::open(dir.path()).unwrap();
    write_new_at(&dir_fd, OsStr::new("sealed-at.bin"), b"at-v1", 0o600).unwrap();
    assert_eq!(
        fs::read(dir.path().join("sealed-at.bin")).unwrap(),
        b"at-v1"
    );
    assert!(
        write_new_at(&dir_fd, OsStr::new("sealed-at.bin"), b"at-v2", 0o600)
            .unwrap_err()
            .is_already_exists()
    );
}

#[test]
fn write_atomic_applies_ownership_before_permissions() {
    let dir = TempDir::new().unwrap();
    let target = dir.path().join("setgid-file");
    let uid = rustix::process::getuid().as_raw();
    let gid = rustix::process::getgid().as_raw();

    // Unprivileged user namespaces without CAP_FSETID can refuse S_ISGID on
    // chmod even for the file owner's own primary group; fall back to 0o640
    // when the kernel itself rejects setgid on a fresh probe file.
    let probe = dir.path().join("setgid-probe");
    fs::write(&probe, b"").unwrap();
    let requested_mode = match fs::set_permissions(&probe, fs::Permissions::from_mode(0o2640)) {
        Ok(()) => 0o2640,
        Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => 0o640,
        Err(error) => panic!("probing setgid support failed: {error}"),
    };
    fs::remove_file(&probe).unwrap();

    write_atomic(
        &target,
        b"secret",
        AtomicWriteOptions::new()
            .mode(requested_mode)
            .ownership(Some(uid), Some(gid)),
    )
    .unwrap();

    let meta = fs::symlink_metadata(&target).unwrap();
    assert_eq!(meta.uid(), uid);
    assert_eq!(meta.gid(), gid);
    assert_eq!(meta.mode() & 0o7777, requested_mode);
}

#[test]
fn read_bounded_enforces_exact_cap() {
    let mut exact = Cursor::new(b"abcd");
    assert_eq!(read_bounded(&mut exact, 4).unwrap(), b"abcd");

    let mut too_large = Cursor::new(b"abcde");
    assert!(matches!(
        read_bounded(&mut too_large, 4),
        Err(FsError::ExceedsLimit { max_bytes: 4 })
    ));
}

#[test]
fn open_regular_nofollow_at_rejects_symlinks_and_hardlinks() {
    let dir = TempDir::new().unwrap();
    let real = dir.path().join("real.txt");
    let link = dir.path().join("sym.txt");
    let hard = dir.path().join("hard.txt");
    fs::write(&real, b"hello").unwrap();
    symlink(&real, &link).unwrap();

    let dir_fd = File::open(dir.path()).unwrap();
    let mut file = open_regular_nofollow_at(&dir_fd, OsStr::new("real.txt"), true).unwrap();
    assert_eq!(read_bounded(&mut file, 16).unwrap(), b"hello");

    assert!(open_regular_nofollow_at(&dir_fd, OsStr::new("sym.txt"), false).is_err());

    fs::hard_link(&real, &hard).unwrap();
    assert!(matches!(
        open_regular_nofollow_at(&dir_fd, OsStr::new("real.txt"), true),
        Err(FsError::MultipleHardLinks { links: 2 })
    ));
    assert!(open_regular_nofollow_at(&dir_fd, OsStr::new("real.txt"), false).is_ok());
}

// rustix offers no `mknodat` on macOS, so the FIFO cannot be created there.
#[cfg(not(target_vendor = "apple"))]
#[test]
fn open_regular_nofollow_at_rejects_fifo_without_blocking() {
    let dir = TempDir::new().unwrap();
    let fifo = dir.path().join("pipe");
    rustix::fs::mknodat(
        rustix::fs::CWD,
        &fifo,
        rustix::fs::FileType::Fifo,
        Mode::RUSR | Mode::WUSR,
        0,
    )
    .unwrap();

    let dir_fd = File::open(dir.path()).unwrap();
    let err = open_regular_nofollow_at(&dir_fd, OsStr::new("pipe"), false).unwrap_err();
    assert!(matches!(err, FsError::NotRegularFile));
}

#[test]
fn write_atomic_create_parents_creates_nested_directories() {
    let dir = TempDir::new().unwrap();
    let target = dir.path().join("a/b/c/data.json");

    assert!(write_atomic(&target, b"hello", AtomicWriteOptions::new()).is_err());

    write_atomic(
        &target,
        b"hello",
        AtomicWriteOptions::new().create_parents(true).mode(0o644),
    )
    .unwrap();
    assert_eq!(fs::read(&target).unwrap(), b"hello");
    assert_eq!(
        fs::symlink_metadata(&target).unwrap().mode() & 0o7777,
        0o644
    );
}

#[test]
fn staged_file_streams_persists_and_cleans_up_on_drop() {
    let dir = TempDir::new().unwrap();
    let target = dir.path().join("streamed.bin");

    let mut aborted = StagedFile::new(&target, AtomicWriteOptions::new()).unwrap();
    aborted.write_all(b"partial").unwrap();
    drop(aborted);

    assert!(!target.exists());
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);

    let mut staged = StagedFile::new(&target, AtomicWriteOptions::new().mode(0o640)).unwrap();
    staged.write_all(b"chunk-1-").unwrap();
    staged.as_file_mut().write_all(b"chunk-2").unwrap();
    staged
        .persist(OverwritePolicy::Replace, Durability::Full)
        .unwrap();

    assert_eq!(fs::read(&target).unwrap(), b"chunk-1-chunk-2");
    assert_eq!(
        fs::symlink_metadata(&target).unwrap().mode() & 0o7777,
        0o640
    );

    let mut conflict = StagedFile::new(&target, AtomicWriteOptions::new()).unwrap();
    conflict.write_all(b"other").unwrap();
    let err = conflict
        .persist(OverwritePolicy::FailIfExists, Durability::Full)
        .unwrap_err();
    assert!(matches!(
        err,
        FsError::Io { ref source, .. } if source.kind() == io::ErrorKind::AlreadyExists
    ));
    assert_eq!(fs::read(&target).unwrap(), b"chunk-1-chunk-2");
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
}

#[test]
fn staged_file_new_in_publishes_across_sibling_directories() {
    let dir = TempDir::new().unwrap();
    let staging = dir.path().join("staging");
    let dest_dir = dir.path().join("published");
    fs::create_dir(&staging).unwrap();
    fs::create_dir(&dest_dir).unwrap();
    let dest = dest_dir.join("artifact.bin");

    let mut staged =
        StagedFile::new_in(&staging, &dest, AtomicWriteOptions::new().mode(0o644)).unwrap();
    staged.write_all(b"immutable").unwrap();
    staged
        .persist(OverwritePolicy::FailIfExists, Durability::Full)
        .unwrap();

    assert_eq!(fs::read(&dest).unwrap(), b"immutable");
    assert_eq!(fs::read_dir(&staging).unwrap().count(), 0);
}

#[test]
fn atomic_symlink_creates_replaces_and_respects_noreplace() {
    let dir = TempDir::new().unwrap();
    let link = dir.path().join("current");

    atomic_symlink(
        Path::new("gen-1"),
        &link,
        OverwritePolicy::FailIfExists,
        Durability::Full,
    )
    .unwrap();
    assert_eq!(fs::read_link(&link).unwrap(), Path::new("gen-1"));

    let err = atomic_symlink(
        Path::new("gen-2"),
        &link,
        OverwritePolicy::FailIfExists,
        Durability::Full,
    )
    .unwrap_err();
    assert!(matches!(
        err,
        FsError::Io { ref source, .. } if source.kind() == io::ErrorKind::AlreadyExists
    ));
    assert_eq!(fs::read_link(&link).unwrap(), Path::new("gen-1"));
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);

    atomic_symlink(
        Path::new("gen-2"),
        &link,
        OverwritePolicy::Replace,
        Durability::Full,
    )
    .unwrap();
    assert_eq!(fs::read_link(&link).unwrap(), Path::new("gen-2"));
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
}

#[test]
fn publish_dir_noreplace_installs_once_and_refuses_overwrite() {
    let dir = TempDir::new().unwrap();
    let staged1 = dir.path().join("staged-1");
    let staged2 = dir.path().join("staged-2");
    let dest = dir.path().join("release");
    fs::create_dir(&staged1).unwrap();
    fs::write(staged1.join("a.txt"), b"one").unwrap();
    fs::create_dir(&staged2).unwrap();
    fs::write(staged2.join("a.txt"), b"two").unwrap();

    publish_dir_noreplace(&staged1, &dest, Durability::Full).unwrap();
    assert_eq!(fs::read(dest.join("a.txt")).unwrap(), b"one");
    assert!(!staged1.exists());

    let err = publish_dir_noreplace(&staged2, &dest, Durability::Full).unwrap_err();
    assert!(matches!(
        err,
        FsError::Io { ref source, .. } if source.kind() == io::ErrorKind::AlreadyExists
    ));
    assert_eq!(fs::read(dest.join("a.txt")).unwrap(), b"one");
    assert!(staged2.exists());
}
