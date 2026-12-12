//! Unit tests for copied-file, mutable empty-file, and symlink-tree claims.

use std::fs;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

use aos_activation::activation::Action;
use serde_json::json;

use super::{assert_rejected, call, fixture, invocation};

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
