//! Unit tests for native directory claims, rematerialization, drift, and nested allocation.

use std::fs;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

use aos_activation::activation::Action;
use serde_json::json;

use super::super::{Claim, read_private_record};
use super::{call, fixture, invocation};

#[test]
fn native_directory_reconfigures_without_deleting_contents_and_removes_exact_claim() {
    let (temporary, handler) = fixture();
    let path = temporary.path().join("data");
    let mut invocation = invocation(&path);

    assert_eq!(
        call(&handler, "observe", &invocation)["status"],
        "retry-safe"
    );
    assert_eq!(
        call(&handler, "apply", &invocation)["resource"],
        "test-directory"
    );
    fs::write(path.join("payload"), b"retained contents").unwrap();
    assert_eq!(call(&handler, "observe", &invocation)["status"], "current");

    invocation.input["mode"] = "0750".into();
    invocation.revision = "revision-two".into();
    call(&handler, "apply", &invocation);
    assert_eq!(
        fs::read(path.join("payload")).unwrap(),
        b"retained contents"
    );
    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o7777,
        0o750
    );
    let outside = temporary.path().join("outside");
    fs::create_dir(&outside).unwrap();
    fs::write(outside.join("payload"), b"foreign contents").unwrap();
    std::os::unix::fs::symlink(&outside, path.join("outside-link")).unwrap();

    invocation.action = Action::Remove;
    call(&handler, "remove", &invocation);
    assert_eq!(call(&handler, "observe", &invocation)["status"], "absent");
    assert!(!path.exists());
    assert_eq!(
        fs::read(outside.join("payload")).unwrap(),
        b"foreign contents"
    );
}

#[test]
fn native_directory_refuses_unclaimed_paths_and_accepts_rematerialization() {
    let (temporary, handler) = fixture();
    let path = temporary.path().join("data");
    let mut invocation = invocation(&path);
    fs::create_dir(&path).unwrap();

    assert_eq!(
        call(&handler, "observe", &invocation)["status"],
        "indeterminate"
    );
    assert!(
        handler
            .handle("apply", &serde_json::to_vec(&invocation).unwrap())
            .is_err()
    );
    fs::remove_dir(&path).unwrap();
    call(&handler, "apply", &invocation);
    let original = fs::metadata(&path).unwrap();
    fs::rename(&path, temporary.path().join("original")).unwrap();
    fs::create_dir(&path).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
    let materialized = fs::metadata(&path).unwrap();

    assert_ne!(original.ino(), materialized.ino());
    assert_eq!(call(&handler, "observe", &invocation)["status"], "current");
    call(&handler, "apply", &invocation);

    invocation.action = Action::Remove;
    call(&handler, "remove", &invocation);
    assert!(!path.exists());
    assert!(temporary.path().join("original").is_dir());
}

#[test]
fn directory_claim_replays_after_rematerialization_and_reconfiguration() {
    let (temporary, handler) = fixture();
    let path = temporary.path().join("data");
    let mut invocation = invocation(&path);
    call(&handler, "apply", &invocation);
    let initial = fs::metadata(&path).unwrap();
    fs::rename(&path, temporary.path().join("original")).unwrap();
    fs::create_dir(&path).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
    fs::write(path.join("payload"), b"materialized contents").unwrap();

    assert_ne!(initial.ino(), fs::metadata(&path).unwrap().ino());
    assert_eq!(call(&handler, "observe", &invocation)["status"], "current");
    invocation.input["mode"] = "0750".into();
    invocation.revision = "revision-two".into();
    call(&handler, "apply", &invocation);

    assert_eq!(call(&handler, "observe", &invocation)["status"], "current");
    assert_eq!(
        fs::read(path.join("payload")).unwrap(),
        b"materialized contents"
    );
    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o7777,
        0o750
    );
    let claim: Claim = read_private_record(&handler.claim_path(&invocation.id), "test claim")
        .unwrap()
        .unwrap();
    assert_eq!(claim.revision, "revision-two");
    assert_eq!(claim.mode, 0o750);
}

#[test]
fn claimed_directory_metadata_drift_is_reconciled_at_the_same_path() {
    let (temporary, handler) = fixture();
    let path = temporary.path().join("data");
    let invocation = invocation(&path);
    call(&handler, "apply", &invocation);
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();

    assert_eq!(
        call(&handler, "observe", &invocation)["status"],
        "retry-safe"
    );
    call(&handler, "apply", &invocation);

    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o7777,
        0o700
    );
    assert_eq!(call(&handler, "observe", &invocation)["status"], "current");
}

#[test]
fn directory_claim_rejects_a_file_or_symlink_at_the_claimed_path() {
    for symlink in [false, true] {
        let (temporary, handler) = fixture();
        let path = temporary.path().join("data");
        let mut invocation = invocation(&path);
        call(&handler, "apply", &invocation);
        fs::rename(&path, temporary.path().join("original")).unwrap();
        let target = temporary.path().join("foreign");
        fs::write(&target, b"foreign contents").unwrap();
        if symlink {
            std::os::unix::fs::symlink(&target, &path).unwrap();
        } else {
            fs::write(&path, b"replacement contents").unwrap();
        }

        if let Ok(observed) = handler.handle("observe", &serde_json::to_vec(&invocation).unwrap()) {
            let observed: serde_json::Value = serde_json::from_slice(&observed).unwrap();
            assert_eq!(observed["status"], "indeterminate");
        }
        assert!(
            handler
                .handle("apply", &serde_json::to_vec(&invocation).unwrap())
                .is_err()
        );
        invocation.action = Action::Remove;
        assert!(
            handler
                .handle("remove", &serde_json::to_vec(&invocation).unwrap())
                .is_err()
        );
        assert_eq!(fs::read(&target).unwrap(), b"foreign contents");
        assert!(fs::symlink_metadata(&path).is_ok());
    }
}

#[test]
fn parent_ordering_alone_does_not_authorize_nested_allocation() {
    let (temporary, handler) = fixture();
    let parent_path = temporary.path().join("data");
    let parent = invocation(&parent_path);
    call(&handler, "apply", &parent);
    let mut child = invocation(&parent_path.join("child"));
    child.id = "child".into();
    child.effect.dependencies = vec![parent.id.clone()];

    assert!(
        handler
            .handle("apply", &serde_json::to_vec(&child).unwrap())
            .is_err()
    );
    child.input["parentResource"] = json!(parent.id);
    call(&handler, "apply", &child);
    assert!(parent_path.join("child").is_dir());
}

#[test]
fn nested_allocation_accepts_rematerialized_claimed_parent() {
    let (temporary, handler) = fixture();
    let path = temporary.path().join("data");
    let parent = invocation(&path);
    call(&handler, "apply", &parent);
    let mut child = invocation(&path.join("child"));
    child.id = "child".into();
    child.effect.dependencies = vec![parent.id.clone()];
    child.input["parentResource"] = json!(parent.id);
    fs::rename(&path, temporary.path().join("original")).unwrap();
    fs::create_dir(&path).unwrap();

    call(&handler, "apply", &child);
    assert!(path.join("child").is_dir());
    assert!(!temporary.path().join("original/child").exists());
}

#[test]
fn owned_directory_reconciles_and_reconfigures_with_claimed_children() {
    let (temporary, handler) = fixture();
    let path = temporary.path().join("data");
    let mut parent = invocation(&path);
    call(&handler, "apply", &parent);

    let child_path = path.join("child");
    let mut child = invocation(&child_path);
    child.id = "child".into();
    child.effect.identity[2] = "entry".into();
    child.effect.dependencies = vec![parent.id.clone()];
    child.input["parentResource"] = json!(parent.id);
    child.input["kind"] = json!("empty-file");
    call(&handler, "apply", &child);
    fs::write(&child_path, b"application state").unwrap();
    let child_claim = fs::read(handler.claim_path(&child.id)).unwrap();

    fs::set_permissions(&path, fs::Permissions::from_mode(0o777)).unwrap();
    assert_eq!(call(&handler, "observe", &parent)["status"], "retry-safe");
    call(&handler, "apply", &parent);
    assert_eq!(call(&handler, "observe", &parent)["status"], "current");

    parent.revision = "revision-two".into();
    parent.input["mode"] = json!("0750");
    call(&handler, "apply", &parent);
    assert_eq!(call(&handler, "observe", &parent)["status"], "current");
    assert_eq!(fs::read(&child_path).unwrap(), b"application state");
    assert_eq!(
        fs::read(handler.claim_path(&child.id)).unwrap(),
        child_claim
    );
    assert_eq!(call(&handler, "observe", &child)["status"], "current");

    let mut competing_parent = parent.clone();
    competing_parent.id = "unclaimed-parent".into();
    assert!(
        handler
            .handle("apply", &serde_json::to_vec(&competing_parent).unwrap())
            .is_err()
    );
    assert_eq!(fs::read(&child_path).unwrap(), b"application state");
}
