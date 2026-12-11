//! Native apply, observation, reconfiguration, and removal checks.

use std::fs;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

use aos_activation::activation::Action;
use serde_json::json;
use tempfile::TempDir;

use super::*;

fn fixture() -> (TempDir, NativeFilesystem) {
    let directory = tempfile::tempdir().unwrap();
    let handler = NativeFilesystem {
        state_root: directory.path().join("claims"),
        roots: vec![directory.path().to_path_buf()],
        immutable_roots: vec![directory.path().join("immutable")],
    };
    (directory, handler)
}

fn invocation(path: &Path) -> NativeInvocation {
    let input = json!({"path":path, "mode":"0700", "owner":null, "group":null});
    serde_json::from_value(json!({
        "id":"test-directory", "revision":"revision-one", "action":"apply", "previous":null,
        "input":input,
        "effect": {
            "owner":"filesystem", "identity":["test", "filesystem", "directory", "main"],
            "input":input, "inputs":{}, "input_type":{"kind":"submodule","open":true,"fields":{}},
            "after":[], "results":{"path":{"kind":"string"},"resource":{"kind":"string"}},
            "handler":{"kind":"process","artifact":"/nix/store/00000000000000000000000000000000-handler","executable":"/nix/store/00000000000000000000000000000000-handler/bin/handler"},
            "dependencies":[], "revision":"revision-one", "lifetime":"instance", "timeout_ms":1000
        }
    })).unwrap()
}

fn call(
    handler: &NativeFilesystem,
    action: &str,
    invocation: &NativeInvocation,
) -> serde_json::Value {
    serde_json::from_slice(
        &handler
            .handle(action, &serde_json::to_vec(invocation).unwrap())
            .unwrap(),
    )
    .unwrap()
}

fn assert_rejected(handler: &NativeFilesystem, invocation: &NativeInvocation) {
    let bytes = serde_json::to_vec(invocation).unwrap();
    if let Ok(observed) = handler.handle("observe", &bytes) {
        let observed: serde_json::Value = serde_json::from_slice(&observed).unwrap();
        assert_eq!(observed["status"], "indeterminate");
    }
    assert!(handler.handle("apply", &bytes).is_err());

    let mut removal = invocation.clone();
    removal.action = Action::Remove;
    assert!(
        handler
            .handle("remove", &serde_json::to_vec(&removal).unwrap())
            .is_err()
    );
}

#[test]
fn copied_file_claim_survives_rematerialization_and_reconciles_content() {
    let (temporary, handler) = fixture();
    let source = temporary.path().join("source");
    let path = temporary.path().join("destination");
    fs::write(&source, b"first").unwrap();
    let mut invocation = invocation(&path);
    invocation.effect.identity[2] = "entry".into();
    invocation.input["kind"] = "copied-file".into();
    invocation.input["sourcePath"] = json!(source);
    fs::write(&path, b"unclaimed contents").unwrap();
    assert_rejected(&handler, &invocation);
    assert_eq!(fs::read(&path).unwrap(), b"unclaimed contents");
    fs::remove_file(&path).unwrap();

    call(&handler, "apply", &invocation);
    let initial = fs::metadata(&path).unwrap();
    fs::rename(&path, temporary.path().join("original")).unwrap();
    fs::copy(&source, &path).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();

    assert_ne!(initial.ino(), fs::metadata(&path).unwrap().ino());
    assert_eq!(call(&handler, "observe", &invocation)["status"], "current");
    call(&handler, "apply", &invocation);
    fs::write(&path, b"drift").unwrap();
    assert_eq!(
        call(&handler, "observe", &invocation)["status"],
        "retry-safe"
    );
    call(&handler, "apply", &invocation);
    assert_eq!(fs::read(&path).unwrap(), b"first");

    fs::write(&source, b"second").unwrap();
    invocation.revision = "revision-two".into();
    invocation.input["mode"] = "0640".into();
    assert_eq!(
        call(&handler, "observe", &invocation)["status"],
        "retry-safe"
    );
    call(&handler, "apply", &invocation);
    assert_eq!(call(&handler, "observe", &invocation)["status"], "current");
    assert_eq!(fs::read(&path).unwrap(), b"second");
    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o7777,
        0o640
    );

    invocation.action = Action::Remove;
    call(&handler, "remove", &invocation);
    assert_eq!(call(&handler, "observe", &invocation)["status"], "absent");
    assert_eq!(fs::read(&source).unwrap(), b"second");
    assert_eq!(
        fs::read(temporary.path().join("original")).unwrap(),
        b"first"
    );
}

#[test]
fn tree_claim_survives_rematerialization_and_reconciles_target() {
    let (temporary, handler) = fixture();
    let immutable = temporary.path().join("immutable");
    let source = immutable.join("first");
    let replacement = immutable.join("second");
    fs::create_dir_all(&source).unwrap();
    fs::create_dir(&replacement).unwrap();
    fs::write(source.join("config"), b"first configuration").unwrap();
    fs::write(replacement.join("config"), b"second configuration").unwrap();
    let path = temporary.path().join("configuration");
    let mut invocation = invocation(&path);
    invocation.effect.identity[2] = "symlinkTree".into();
    invocation.input["mode"] = "0777".into();
    invocation.input["sourcePath"] = json!(source);
    std::os::unix::fs::symlink(&source, &path).unwrap();
    assert_rejected(&handler, &invocation);
    assert_eq!(fs::read_link(&path).unwrap(), source);
    fs::remove_file(&path).unwrap();

    call(&handler, "apply", &invocation);
    let initial = fs::symlink_metadata(&path).unwrap();
    fs::rename(&path, temporary.path().join("original")).unwrap();
    std::os::unix::fs::symlink(&source, &path).unwrap();

    assert_ne!(initial.ino(), fs::symlink_metadata(&path).unwrap().ino());
    assert_eq!(call(&handler, "observe", &invocation)["status"], "current");
    call(&handler, "apply", &invocation);
    fs::remove_file(&path).unwrap();
    std::os::unix::fs::symlink(&replacement, &path).unwrap();
    assert_eq!(
        call(&handler, "observe", &invocation)["status"],
        "retry-safe"
    );
    call(&handler, "apply", &invocation);
    assert_eq!(fs::read_link(&path).unwrap(), source);

    invocation.input["sourcePath"] = json!(replacement);
    invocation.revision = "revision-two".into();
    assert_eq!(
        call(&handler, "observe", &invocation)["status"],
        "retry-safe"
    );
    call(&handler, "apply", &invocation);
    assert_eq!(call(&handler, "observe", &invocation)["status"], "current");
    assert_eq!(fs::read_link(&path).unwrap(), replacement);

    invocation.action = Action::Remove;
    call(&handler, "remove", &invocation);
    assert_eq!(call(&handler, "observe", &invocation)["status"], "absent");
    assert_eq!(
        fs::read(source.join("config")).unwrap(),
        b"first configuration"
    );
    assert_eq!(
        fs::read(replacement.join("config")).unwrap(),
        b"second configuration"
    );
    assert_eq!(
        fs::read_link(temporary.path().join("original")).unwrap(),
        source
    );
}

#[test]
fn file_and_tree_claims_refuse_unclaimed_paths_and_wrong_entry_types() {
    for kind in ["empty-file", "copied-file", "symlink-tree"] {
        for replacement in ["directory", "file", "symlink"] {
            if (kind == "symlink-tree" && replacement == "symlink")
                || (kind != "symlink-tree" && replacement == "file")
            {
                continue;
            }
            let (temporary, handler) = fixture();
            let source = temporary.path().join("immutable");
            if kind == "symlink-tree" {
                fs::create_dir(&source).unwrap();
            } else {
                fs::write(&source, b"source contents").unwrap();
            }
            let path = temporary.path().join("entry");
            let mut invocation = invocation(&path);
            invocation.effect.identity[2] = if kind == "symlink-tree" {
                "symlinkTree"
            } else {
                "entry"
            }
            .into();
            invocation.input["kind"] = kind.into();
            if kind != "empty-file" {
                invocation.input["sourcePath"] = json!(source);
            }
            if kind == "symlink-tree" {
                invocation.input["mode"] = "0777".into();
            }
            call(&handler, "apply", &invocation);
            fs::rename(&path, temporary.path().join("original")).unwrap();
            match replacement {
                "directory" => fs::create_dir(&path).unwrap(),
                "file" => fs::write(&path, b"foreign contents").unwrap(),
                "symlink" => std::os::unix::fs::symlink(&source, &path).unwrap(),
                _ => unreachable!(),
            }

            assert_rejected(&handler, &invocation);
            assert!(fs::symlink_metadata(&path).is_ok());

            fs::remove_file(handler.claim_path(&invocation.id)).unwrap();
            assert_rejected(&handler, &invocation);
            assert!(fs::symlink_metadata(&path).is_ok());
        }
    }
}

#[test]
fn a_claim_at_another_path_does_not_authorize_an_existing_destination() {
    for kind in ["directory", "empty-file", "copied-file", "symlink-tree"] {
        let (temporary, handler) = fixture();
        let source = temporary.path().join("immutable");
        if kind == "symlink-tree" {
            fs::create_dir(&source).unwrap();
        } else {
            fs::write(&source, b"source contents").unwrap();
        }
        let original = temporary.path().join("owned");
        let foreign = temporary.path().join("foreign");
        let mut invocation = invocation(&original);
        invocation.effect.identity[2] = if kind == "symlink-tree" {
            "symlinkTree"
        } else {
            "entry"
        }
        .into();
        invocation.input["kind"] = kind.into();
        if matches!(kind, "copied-file" | "symlink-tree") {
            invocation.input["sourcePath"] = json!(source);
        }
        if kind == "symlink-tree" {
            invocation.input["mode"] = "0777".into();
        }
        call(&handler, "apply", &invocation);
        match kind {
            "directory" => fs::create_dir(&foreign).unwrap(),
            "symlink-tree" => std::os::unix::fs::symlink(&source, &foreign).unwrap(),
            _ => fs::write(&foreign, b"foreign contents").unwrap(),
        }
        invocation.input["path"] = json!(foreign);
        invocation.revision = "revision-two".into();

        assert_rejected(&handler, &invocation);
        assert!(fs::symlink_metadata(&foreign).is_ok());
        assert!(fs::symlink_metadata(&original).is_ok());
        if matches!(kind, "empty-file" | "copied-file") {
            assert_eq!(fs::read(&foreign).unwrap(), b"foreign contents");
        }
    }
}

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
fn native_file_copies_bounded_source_and_observes_content_drift() {
    let (temporary, handler) = fixture();
    let source = temporary.path().join("source");
    let destination = temporary.path().join("destination");
    fs::write(&source, b"first").unwrap();
    let mut invocation = invocation(&destination);
    invocation.effect.identity[2] = "entry".into();
    invocation.input["kind"] = "copied-file".into();
    invocation.input["sourcePath"] = json!(source);
    invocation.input["maxBytes"] = 5.into();

    call(&handler, "apply", &invocation);
    assert_eq!(fs::read(&destination).unwrap(), b"first");
    assert_eq!(call(&handler, "observe", &invocation)["status"], "current");
    fs::write(&destination, b"other").unwrap();
    assert_eq!(
        call(&handler, "observe", &invocation)["status"],
        "retry-safe"
    );
    fs::write(&source, b"too many bytes").unwrap();
    assert!(
        handler
            .handle("apply", &serde_json::to_vec(&invocation).unwrap())
            .is_err()
    );
    assert_eq!(fs::read(&destination).unwrap(), b"other");
}

#[test]
fn native_mutable_file_preserves_contents_and_inode_across_reconfiguration() {
    let (temporary, handler) = fixture();
    let path = temporary.path().join("application.log");
    let mut invocation = invocation(&path);
    invocation.effect.identity[2] = "entry".into();
    invocation.input["kind"] = "empty-file".into();
    invocation.input["mode"] = "0660".into();
    invocation.input["maxBytes"] = 1.into();

    call(&handler, "apply", &invocation);
    let initial = fs::metadata(&path).unwrap();
    assert_eq!(initial.len(), 0);
    fs::write(&path, b"application-owned log contents\n").unwrap();
    assert_eq!(call(&handler, "observe", &invocation)["status"], "current");

    invocation.input["mode"] = "0640".into();
    invocation.revision = "revision-two".into();
    call(&handler, "apply", &invocation);

    let updated = fs::metadata(&path).unwrap();
    assert_eq!(
        (initial.dev(), initial.ino()),
        (updated.dev(), updated.ino())
    );
    assert_eq!(updated.permissions().mode() & 0o7777, 0o640);
    assert_eq!(
        fs::read(&path).unwrap(),
        b"application-owned log contents\n"
    );
    assert_eq!(call(&handler, "observe", &invocation)["status"], "current");

    invocation.action = Action::Remove;
    call(&handler, "remove", &invocation);
    assert_eq!(call(&handler, "observe", &invocation)["status"], "absent");
}

#[test]
fn native_mutable_file_refuses_unclaimed_files_and_preserves_rematerialized_contents() {
    let (temporary, handler) = fixture();
    let path = temporary.path().join("application.log");
    let mut invocation = invocation(&path);
    invocation.effect.identity[2] = "entry".into();
    invocation.input["kind"] = "empty-file".into();
    fs::write(&path, b"operator-owned contents").unwrap();

    assert_rejected(&handler, &invocation);
    assert_eq!(fs::read(&path).unwrap(), b"operator-owned contents");

    fs::remove_file(&path).unwrap();
    call(&handler, "apply", &invocation);
    let initial = fs::metadata(&path).unwrap();
    fs::rename(&path, temporary.path().join("original")).unwrap();
    fs::write(&path, b"materialized log contents").unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();

    assert_ne!(initial.ino(), fs::metadata(&path).unwrap().ino());
    assert_eq!(call(&handler, "observe", &invocation)["status"], "current");
    invocation.input["mode"] = "0640".into();
    invocation.revision = "revision-two".into();
    call(&handler, "apply", &invocation);

    assert_eq!(call(&handler, "observe", &invocation)["status"], "current");
    assert_eq!(fs::read(&path).unwrap(), b"materialized log contents");
    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o7777,
        0o640
    );
    invocation.action = Action::Remove;
    call(&handler, "remove", &invocation);
    assert_eq!(call(&handler, "observe", &invocation)["status"], "absent");
    assert!(temporary.path().join("original").is_file());
}

#[test]
fn native_mutable_file_rejects_sources_and_symlinks_before_mutation() {
    let (temporary, handler) = fixture();
    let path = temporary.path().join("application.log");
    let target = temporary.path().join("target");
    fs::write(&target, b"untouched contents").unwrap();
    let mut invocation = invocation(&path);
    invocation.effect.identity[2] = "entry".into();
    invocation.input["kind"] = "empty-file".into();
    invocation.input["sourcePath"] = json!(target);

    assert!(
        handler
            .handle("apply", &serde_json::to_vec(&invocation).unwrap())
            .is_err()
    );
    assert!(!path.exists());

    invocation
        .input
        .as_object_mut()
        .unwrap()
        .remove("sourcePath");
    std::os::unix::fs::symlink(&target, &path).unwrap();
    assert!(
        handler
            .handle("apply", &serde_json::to_vec(&invocation).unwrap())
            .is_err()
    );
    assert_eq!(fs::read(&target).unwrap(), b"untouched contents");
    assert!(
        fs::symlink_metadata(&path)
            .unwrap()
            .file_type()
            .is_symlink()
    );
}

#[test]
fn native_tree_owns_only_link_and_retains_source_after_teardown() {
    let (temporary, handler) = fixture();
    let source = temporary.path().join("immutable");
    fs::create_dir(&source).unwrap();
    fs::write(source.join("config"), b"retained configuration").unwrap();
    let path = temporary.path().join("configuration");
    let mut invocation = invocation(&path);
    invocation.effect.identity[2] = "symlinkTree".into();
    invocation.input["mode"] = "0777".into();
    invocation.input["sourcePath"] = json!(source);

    call(&handler, "apply", &invocation);
    assert_eq!(fs::read_link(&path).unwrap(), source);
    assert_eq!(call(&handler, "observe", &invocation)["status"], "current");
    invocation.action = Action::Remove;
    call(&handler, "remove", &invocation);

    assert!(fs::symlink_metadata(&path).is_err());
    assert_eq!(
        fs::read(source.join("config")).unwrap(),
        b"retained configuration"
    );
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
fn production_policy_accepts_platform_entries_and_rejects_shared_or_immutable_paths() {
    let handler = NativeFilesystem::production();

    for path in [
        "/var/etc/ssh",
        "/var/empty",
        "/var/db/sudo",
        "/var/log/sudo-io",
        "/run/apm",
        "/etc/ssh/authorized_keys",
        "/nix/var/nix/gcroots/aos-profiles",
    ] {
        handler.validate_path(Path::new(path), false).unwrap();
    }

    for root in &handler.roots {
        assert!(handler.validate_path(root, false).is_err(), "{root:?}");
    }
    for path in [
        "/",
        "/nix",
        "/nix/store/unowned",
        "/usr/lib/unowned",
        "/home/unowned",
        "/var/../etc/unowned",
        "/var/lib/aos/native-filesystem",
        "/var/lib/aos/native-filesystem/claim.json",
        "/var/lib/aos",
    ] {
        assert!(
            handler.validate_path(Path::new(path), false).is_err(),
            "{path}"
        );
    }
}

#[test]
fn production_policy_realizes_var_and_gc_entries_without_adopting_existing_paths() {
    let temporary = tempfile::tempdir().unwrap();
    let production = NativeFilesystem::production();
    let relocated = |path: &Path| temporary.path().join(path.strip_prefix("/").unwrap());
    let handler = NativeFilesystem {
        state_root: relocated(&production.state_root),
        roots: production
            .roots
            .iter()
            .map(|root| relocated(root))
            .collect(),
        immutable_roots: production
            .immutable_roots
            .iter()
            .map(|root| relocated(root))
            .collect(),
    };
    for root in &handler.roots {
        fs::create_dir_all(root).unwrap();
    }
    fs::create_dir_all(relocated(Path::new("/var/db"))).unwrap();

    for path in [
        "/var/etc/ssh",
        "/var/empty",
        "/var/db/sudo",
        "/nix/var/nix/gcroots/aos-profiles",
    ] {
        let path = relocated(Path::new(path));
        let mut invocation = invocation(&path);

        call(&handler, "apply", &invocation);
        assert_eq!(call(&handler, "observe", &invocation)["status"], "current");
        invocation.action = Action::Remove;
        call(&handler, "remove", &invocation);
        assert!(!path.exists());

        fs::create_dir(&path).unwrap();
        invocation.action = Action::Apply;
        assert!(
            handler
                .handle("apply", &serde_json::to_vec(&invocation).unwrap())
                .is_err()
        );
        assert!(path.exists());
        fs::remove_dir(&path).unwrap();
    }

    let link = relocated(Path::new("/var/etc/redirect"));
    std::os::unix::fs::symlink(temporary.path(), &link).unwrap();
    let invocation = invocation(&link.join("unowned"));
    assert!(
        handler
            .handle("apply", &serde_json::to_vec(&invocation).unwrap())
            .is_err()
    );
    assert!(!temporary.path().join("unowned").exists());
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
