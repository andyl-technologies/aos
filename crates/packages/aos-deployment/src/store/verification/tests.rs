//! Real selected-store regressions for physical artifact verification.

use super::*;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

const CHILD_MARKER: &str = "AOS_VERIFICATION_TEST_CHILD";

#[test]
fn real_selected_store_checks_registration_references_and_physical_bytes() {
    if std::env::var_os(CHILD_MARKER).is_none() {
        // The child gives the production verifier its ordinary store-selection
        // environment without mutating the parallel test runner's environment.
        let store = tempfile::tempdir().unwrap();
        let output = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "store::verification::tests::real_selected_store_checks_registration_references_and_physical_bytes",
                "--nocapture",
            ])
            .env(CHILD_MARKER, store.path())
            .env("AOS_NIX_EVAL_STORE", format!("local?root={}", store.path().display()))
            .env_remove("AOS_TEST_ABILITY_NIX_STORE_DIR")
            .env_remove("AOS_TEST_ABILITY_NIX_STATE_DIR")
            .env_remove("AOS_TEST_ABILITY_NIX_LOG_DIR")
            .env_remove("AOS_TEST_ABILITY_NIX_REMOTE")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "selected-store test child failed:\n{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));
        return;
    }

    let executable = std::env::var_os("AOS_NIX_STORE")
        .map(PathBuf::from)
        .or_else(|| {
            std::env::split_paths(&std::env::var_os("PATH")?)
                .filter(|directory| directory.starts_with("/nix/store"))
                .map(|directory| directory.join("nix-store"))
                .find(|candidate| candidate.is_file())
        })
        .expect("source-built AOS Nix must be available");
    assert!(executable.is_absolute());
    assert!(
        std::fs::canonicalize(&executable)
            .unwrap()
            .starts_with("/nix/store")
    );
    let source = tempfile::tempdir().unwrap();
    let input = source.path().join("physical-input");
    std::fs::write(&input, b"original authenticated fixture bytes\n").unwrap();
    let output = live_store_command(Some(&executable))
        .unwrap()
        .args(["--add-fixed", "sha256"])
        .arg(&input)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let root = String::from_utf8(output.stdout).unwrap().trim().to_string();
    let (hash, size) = dump_store_path_identity_in(&root, Some(&executable)).unwrap();

    verify_store_object_in(&root, hash, size, &[], Some(&executable))
        .expect("registered original object verifies through the selected store");

    let error = verify_store_object_in(&root, hash, size + 1, &[], Some(&executable))
        .expect_err("correct physical digest does not excuse an incorrect NAR size");
    assert!(error.to_string().contains("NAR size mismatch"));

    let error = verify_store_object_in(&root, hash, size, &["a".repeat(32)], Some(&executable))
        .expect_err("wrong authenticated references");
    assert!(error.to_string().contains("direct references differ"));

    let private_root = PathBuf::from(std::env::var_os(CHILD_MARKER).unwrap());
    let unregistered = format!("/nix/store/{}-unregistered", "0".repeat(32));
    let unregistered_file = private_root.join(unregistered.trim_start_matches('/'));
    std::fs::write(&unregistered_file, std::fs::read(&input).unwrap()).unwrap();
    let error = verify_store_object_in(&unregistered, hash, size, &[], Some(&executable))
        .expect_err("physical presence does not establish registration");
    assert!(error.to_string().contains("--query --references"));
    assert!(unregistered_file.is_file());

    let physical_root = private_root.join(root.trim_start_matches('/'));
    std::fs::set_permissions(&physical_root, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::write(
        &physical_root,
        b"changed bytes under the original registered identity\n",
    )
    .unwrap();
    let error = verify_store_object_in(&root, hash, size, &[], Some(&executable))
        .expect_err("database validity cannot replace physical NAR verification");
    assert!(error.to_string().contains("NAR mismatch"));
}

const BATCH_CHILD_MARKER: &str = "AOS_VERIFICATION_BATCH_TEST_CHILD";

#[test]
fn local_store_parallel_batch_matches_nix_dump_and_rejects_tampering() {
    if std::env::var_os(BATCH_CHILD_MARKER).is_none() {
        let store = tempfile::tempdir().unwrap();
        let output = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "store::verification::tests::local_store_parallel_batch_matches_nix_dump_and_rejects_tampering",
                "--nocapture",
            ])
            .env(BATCH_CHILD_MARKER, store.path())
            .env("AOS_NIX_EVAL_STORE", format!("local?root={}", store.path().display()))
            .env_remove("AOS_TEST_ABILITY_NIX_STORE_DIR")
            .env_remove("AOS_TEST_ABILITY_NIX_STATE_DIR")
            .env_remove("AOS_TEST_ABILITY_NIX_LOG_DIR")
            .env_remove("AOS_TEST_ABILITY_NIX_REMOTE")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "batch verification child failed:\n{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));
        return;
    }

    let executable = std::env::var_os("AOS_NIX_STORE")
        .map(PathBuf::from)
        .or_else(|| {
            std::env::split_paths(&std::env::var_os("PATH")?)
                .filter(|directory| directory.starts_with("/nix/store"))
                .map(|directory| directory.join("nix-store"))
                .find(|candidate| candidate.is_file())
        })
        .expect("source-built AOS Nix must be available");

    let source = tempfile::tempdir().unwrap();
    let mut roots = Vec::new();
    for index in 0..8 {
        let tree = source.path().join(format!("tree-{index}"));
        std::fs::create_dir_all(tree.join("bin")).unwrap();
        let script = tree.join("bin/run");
        std::fs::write(&script, format!("#!/bin/sh\necho {index}\n")).unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::write(tree.join("data.txt"), vec![b'a' + index as u8; 4096]).unwrap();
        std::os::unix::fs::symlink("data.txt", tree.join("alias.txt")).unwrap();

        let output = live_store_command(Some(&executable))
            .unwrap()
            .args(["--add-fixed", "--recursive", "sha256"])
            .arg(&tree)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let root = String::from_utf8(output.stdout).unwrap().trim().to_string();

        // Confirm byte-for-byte parity between pure-Rust NAR hashing and `nix store dump-path`.
        let local_id = dump_store_path_identity_in(&root, Some(&executable)).unwrap();
        let subprocess_id = dump_store_path_identity_subprocess(&root, Some(&executable)).unwrap();
        assert_eq!(local_id, subprocess_id, "NAR parity mismatch for {root}");

        let refs = query_reference_hashes_in(&root, Some(&executable)).unwrap();
        let subprocess_refs = query_reference_hashes_subprocess(&root, Some(&executable)).unwrap();
        assert_eq!(
            refs, subprocess_refs,
            "reference parity mismatch for {root}"
        );

        roots.push((root, local_id.0, local_id.1, refs));
    }

    let specs: Vec<StoreObjectSpec<'_>> = roots
        .iter()
        .map(|(root, hash, size, refs)| StoreObjectSpec {
            store_path: root,
            expected_hash: *hash,
            expected_size: *size,
            expected_references: refs,
        })
        .collect();
    let proofs = verify_store_objects_in(&specs, Some(&executable)).unwrap();
    assert_eq!(proofs.len(), specs.len());

    // Tamper with one object in the middle of the batch and confirm fail-closed rejection.
    let private_root = PathBuf::from(std::env::var_os(BATCH_CHILD_MARKER).unwrap());
    let tampered = private_root
        .join(roots[4].0.trim_start_matches('/'))
        .join("data.txt");
    std::fs::set_permissions(&tampered, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::write(&tampered, vec![b'Z'; 4096]).unwrap();

    let error = verify_store_objects_in(&specs, Some(&executable))
        .expect_err("parallel batch verification must reject any mutated store object");
    assert!(error.to_string().contains("NAR mismatch"), "{error:#}");
}
