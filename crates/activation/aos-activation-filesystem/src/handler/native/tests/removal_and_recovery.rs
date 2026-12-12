//! Unit tests for guarded directory removal, quarantine cleanup, and crash recovery.

use std::fs;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

use aos_activation::activation::Action;

use super::super::{
    Claim, Sha256Digest, read_private_record, remove_directory_guarded, write_private_record,
};
use super::{call, fixture, invocation};

#[test]
fn interrupted_quarantine_cleanup_is_retryable_and_never_reported_absent() {
    let (temporary, handler) = fixture();
    let path = temporary.path().join("data");
    let mut invocation = invocation(&path);
    call(&handler, "apply", &invocation);
    let quarantine = path.with_file_name(format!(
        ".aos-native-release-{}",
        Sha256Digest::of_bytes(invocation.id.as_bytes()).hex()
    ));
    fs::rename(&path, &quarantine).unwrap();

    invocation.action = Action::Remove;
    assert_eq!(
        call(&handler, "observe", &invocation)["status"],
        "retry-safe"
    );
    call(&handler, "remove", &invocation);
    assert!(!quarantine.exists());
    assert_eq!(call(&handler, "observe", &invocation)["status"], "absent");
}

#[test]
fn guarded_directory_removal_preserves_symlink_targets() {
    let (temporary, _) = fixture();
    let path = temporary.path().join("owned");
    let external = temporary.path().join("external");
    fs::create_dir_all(path.join("nested")).unwrap();
    fs::create_dir(&external).unwrap();
    fs::write(path.join("nested/file"), b"owned data").unwrap();
    fs::write(external.join("file"), b"retained data").unwrap();
    std::os::unix::fs::symlink(&external, path.join("link")).unwrap();
    let metadata = fs::symlink_metadata(&path).unwrap();

    remove_directory_guarded(&path, (metadata.dev(), metadata.ino())).unwrap();

    assert!(!path.exists());
    assert_eq!(fs::read(external.join("file")).unwrap(), b"retained data");
}

#[test]
fn guarded_directory_removal_rejects_replaced_roots() {
    let (temporary, _) = fixture();
    let path = temporary.path().join("owned");
    fs::create_dir(&path).unwrap();
    let metadata = fs::symlink_metadata(&path).unwrap();
    let original = temporary.path().join("original");
    fs::rename(&path, &original).unwrap();
    fs::create_dir(&path).unwrap();
    fs::write(path.join("file"), b"replacement data").unwrap();

    assert!(remove_directory_guarded(&path, (metadata.dev(), metadata.ino())).is_err());

    assert!(original.is_dir());
    assert_eq!(fs::read(path.join("file")).unwrap(), b"replacement data");
}

#[test]
fn absent_directory_release_retains_claim_until_parent_sync_succeeds() {
    let (temporary, handler) = fixture();
    let parent = temporary.path().join("parent");
    let path = parent.join("owned");
    let mut removal = invocation(&path);
    call(&handler, "apply", &removal);
    let claim = handler.claim_path(&removal.id);

    fs::remove_dir(&path).unwrap();
    fs::remove_dir(&parent).unwrap();
    removal.action = Action::Remove;
    assert!(
        handler
            .handle("remove", &serde_json::to_vec(&removal).unwrap())
            .is_err()
    );
    assert!(claim.exists());

    fs::create_dir(&parent).unwrap();
    call(&handler, "remove", &removal);
    assert!(!claim.exists());
}

#[test]
fn pending_claim_recovers_after_crash_between_creation_and_finalization() {
    let (temporary, handler) = fixture();
    let path = temporary.path().join("allocated");
    let invocation = invocation(&path);
    fs::create_dir_all(&handler.state_root).unwrap();
    fs::create_dir(&path).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();

    // Simulate a crash after persisting the pending claim and creating the
    // live directory, before finalizing the claim or setting its final mode.
    let pending = Claim {
        id: invocation.id.clone(),
        revision: invocation.revision.clone(),
        path: path.clone(),
        kind: "directory".into(),
        mode: 0o700,
        uid: None,
        gid: None,
        digest: None,
        pending: true,
        previous_path: None,
        previous_kind: None,
    };
    write_private_record(
        &handler.state_root,
        &handler.claim_path(&invocation.id),
        &pending,
    )
    .unwrap();

    assert_eq!(
        call(&handler, "observe", &invocation)["status"],
        "retry-safe"
    );

    call(&handler, "apply", &invocation);
    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o7777,
        0o700
    );
    let finalized: Claim =
        read_private_record(&handler.claim_path(&invocation.id), "finalized claim")
            .unwrap()
            .unwrap();
    assert!(!finalized.pending);
    assert!(finalized.previous_path.is_none());
    assert_eq!(call(&handler, "observe", &invocation)["status"], "current");
}

#[test]
fn pending_move_claim_recovers_on_retry_and_retires_both_paths_on_remove() {
    for remove in [false, true] {
        let (temporary, handler) = fixture();
        let old = temporary.path().join("old-dir");
        let new = temporary.path().join("new-dir");
        let mut invocation = invocation(&new);
        invocation.revision = "revision-two".into();
        fs::create_dir_all(&handler.state_root).unwrap();
        fs::create_dir(&old).unwrap();
        fs::create_dir(&new).unwrap();

        let pending = Claim {
            id: invocation.id.clone(),
            revision: invocation.revision.clone(),
            path: new.clone(),
            kind: "directory".into(),
            mode: 0o700,
            uid: None,
            gid: None,
            digest: None,
            pending: true,
            previous_path: Some(old.clone()),
            previous_kind: Some("directory".into()),
        };
        write_private_record(
            &handler.state_root,
            &handler.claim_path(&invocation.id),
            &pending,
        )
        .unwrap();

        if remove {
            invocation.action = Action::Remove;
            assert_eq!(
                call(&handler, "observe", &invocation)["status"],
                "retry-safe"
            );
            call(&handler, "remove", &invocation);
            assert!(!old.exists());
            assert!(!new.exists());
            assert!(!handler.claim_path(&invocation.id).exists());
        } else {
            assert_eq!(
                call(&handler, "observe", &invocation)["status"],
                "retry-safe"
            );
            call(&handler, "apply", &invocation);
            assert!(!old.exists());
            assert!(new.is_dir());
            assert_eq!(call(&handler, "observe", &invocation)["status"], "current");
            let finalized: Claim =
                read_private_record(&handler.claim_path(&invocation.id), "finalized claim")
                    .unwrap()
                    .unwrap();
            assert!(!finalized.pending);
            assert!(finalized.previous_path.is_none());
        }
    }
}
