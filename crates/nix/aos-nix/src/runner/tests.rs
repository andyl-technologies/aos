//! Unit tests for NixRunner.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test failures are intentional panic signals"
)]

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::Duration;

use super::checks::{check_failure_report, stderr_tail};
use super::{
    CheckFailure, CheckReport, NixRunner, add_cross_system_arg, add_release_version_arg,
    batches_by_argument_bytes, eval_json_args, instantiate_args, release_platforms_expression,
    require_exact_derivation_paths, run_with_bounded_workers, strip_nix_output_selector,
    target_packages_expression,
};

#[test]
fn deadline_child() {
    if std::env::var_os("AOS_NIX_DEADLINE_TEST_CHILD").is_some() {
        std::thread::sleep(Duration::from_secs(10));
    }
}

#[test]
fn bounded_invocation_stops_a_stalled_process() {
    let executable = std::env::current_exe().expect("test executable should have a path");
    let runner = NixRunner {
        root: std::env::current_dir().expect("test should have a working directory"),
        verbose: 0,
        quiet: true,
        command_environment: vec![(
            OsString::from("AOS_NIX_DEADLINE_TEST_CHILD"),
            OsString::from("1"),
        )],
    };
    let result = runner.run_nix_with_timeout(
        executable
            .to_str()
            .expect("test executable path should be UTF-8"),
        &["deadline_child".to_string()],
        Duration::from_millis(500),
    );

    assert!(
        result
            .expect_err("stalled test child should exceed its deadline")
            .to_string()
            .contains("exceeded the 500ms evaluation limit")
    );
}

/// Builds a store-like derivation path of exactly `length` bytes.
fn derivation_of_length(length: usize) -> PathBuf {
    let prefix = "/nix/store/";
    let suffix = ".drv";
    let name = "x".repeat(length - prefix.len() - suffix.len());
    PathBuf::from(format!("{prefix}{name}{suffix}"))
}

#[test]
fn argument_batches_of_empty_input_are_empty() {
    let batches = batches_by_argument_bytes(&[], 1024);

    assert!(batches.is_empty());
}

#[test]
fn argument_batches_keep_paths_under_budget_together() {
    let paths: Vec<_> = (0..3000).map(|_| derivation_of_length(64)).collect();

    let batches = batches_by_argument_bytes(&paths, super::REALISE_ARGUMENT_BYTE_BUDGET);

    assert_eq!(batches.len(), 1);
    assert_eq!(batches[0].len(), paths.len());
}

#[test]
fn argument_batches_split_when_budget_is_exceeded() {
    // Each path costs 20 bytes including its NUL terminator, so a
    // 50-byte budget fits two paths per batch.
    let paths: Vec<_> = (0..5).map(|_| derivation_of_length(19)).collect();

    let batches = batches_by_argument_bytes(&paths, 50);

    let lengths: Vec<_> = batches.iter().map(|batch| batch.len()).collect();
    assert_eq!(lengths, [2, 2, 1]);
    assert_eq!(batches.concat(), paths);
}

#[test]
fn argument_batches_count_the_terminator_at_the_boundary() {
    // Two 19-byte paths cost exactly 40 bytes and fit; a 39-byte budget
    // does not fit both.
    let paths = vec![derivation_of_length(19), derivation_of_length(19)];

    assert_eq!(batches_by_argument_bytes(&paths, 40).len(), 1);
    assert_eq!(batches_by_argument_bytes(&paths, 39).len(), 2);
}

#[test]
fn argument_batches_isolate_a_path_larger_than_the_budget() {
    let paths = vec![
        derivation_of_length(20),
        derivation_of_length(200),
        derivation_of_length(20),
    ];

    let batches = batches_by_argument_bytes(&paths, 100);

    let lengths: Vec<_> = batches.iter().map(|batch| batch.len()).collect();
    assert_eq!(lengths, [1, 1, 1]);
    assert_eq!(batches[1], &paths[1..2]);
}

#[test]
fn bounded_workers_run_every_item_once_and_keep_going() {
    let items: Vec<usize> = (0..100).collect();
    let seen = Mutex::new(Vec::new());

    let failures = run_with_bounded_workers(&items, 8, |item| {
        seen.lock().expect("lock").push(*item);
        if item % 10 == 3 { Err(*item) } else { Ok(()) }
    });

    let mut seen = seen.into_inner().expect("lock");
    seen.sort_unstable();
    assert_eq!(seen, items);
    let failed: Vec<_> = failures.iter().map(|(_, item)| *item).collect();
    assert_eq!(failed, [3, 13, 23, 33, 43, 53, 63, 73, 83, 93]);
    assert!(failures.iter().all(|(index, item)| index == item));
}

#[test]
fn bounded_workers_never_exceed_the_limit() {
    let items = vec![(); 24];
    let running = AtomicUsize::new(0);
    let peak = AtomicUsize::new(0);

    let failures = run_with_bounded_workers(&items, 4, |_| {
        let now = running.fetch_add(1, Ordering::SeqCst) + 1;
        peak.fetch_max(now, Ordering::SeqCst);
        thread::sleep(Duration::from_millis(5));
        running.fetch_sub(1, Ordering::SeqCst);
        Ok::<(), ()>(())
    });

    assert!(failures.is_empty());
    let peak = peak.load(Ordering::SeqCst);
    assert!((1..=4).contains(&peak), "peak concurrency was {peak}");
}

#[test]
fn bounded_workers_handle_empty_input_and_zero_workers() {
    let empty: [u8; 0] = [];
    assert!(run_with_bounded_workers(&empty, 4, |_| Err(())).is_empty());

    let failures = run_with_bounded_workers(&[1, 2], 0, |item| Err(*item));
    assert_eq!(failures, [(0, 1), (1, 2)]);
}

#[test]
fn stderr_tail_keeps_only_the_last_lines() {
    assert_eq!(stderr_tail("a\nb\nc\nd\n\n", 2), "c\nd");
    assert_eq!(stderr_tail("only\n", 5), "only");
    assert_eq!(stderr_tail("", 5), "");
}

#[test]
fn check_failures_from_nix_build_errors_keep_status_and_tail() {
    let error = anyhow::Error::from(crate::error::NixError::NixBuild {
        exit_code: 104,
        stderr: "building\nerror: may not be deterministic\n".to_string(),
    });

    let failure = CheckFailure::from_error(Path::new("/nix/store/a-x.drv"), &error);

    assert_eq!(failure.exit_code, Some(104));
    assert_eq!(failure.detail, "building\nerror: may not be deterministic");
}

#[test]
fn check_failure_report_names_every_failed_derivation() {
    let failures = [
        CheckFailure {
            derivation: PathBuf::from("/nix/store/a-x.drv"),
            exit_code: Some(104),
            detail: "error: may not be deterministic".to_string(),
        },
        CheckFailure {
            derivation: PathBuf::from("/nix/store/b-y.drv"),
            exit_code: None,
            detail: "failed to spawn nix-store".to_string(),
        },
    ];

    let report = check_failure_report(&failures, 1960);

    assert_eq!(
        report,
        "2 of 1960 derivations failed nix-store --realise --check:\n  \
         /nix/store/a-x.drv (exit code 104)\n    \
         error: may not be deterministic\n  \
         /nix/store/b-y.drv (not run)\n    \
         failed to spawn nix-store"
    );
}

fn failure(derivation: &str, exit_code: Option<i32>, detail: &str) -> CheckFailure {
    CheckFailure {
        derivation: PathBuf::from(derivation),
        exit_code,
        detail: detail.to_string(),
    }
}

#[test]
fn check_failure_reason_prefers_the_first_nix_error_line() {
    let nondeterministic = failure(
        "/nix/store/a-x.drv",
        Some(104),
        "checking outputs of '/nix/store/a-x.drv'...\n  \
         error: derivation '/nix/store/a-x.drv' may not be deterministic\n\
         error: build of '/nix/store/a-x.drv' failed",
    );
    let unlabelled = failure("/nix/store/b-y.drv", Some(1), "line one\nlast line\n\n");
    let silent = failure("/nix/store/c-z.drv", Some(100), "");

    assert_eq!(
        nondeterministic.reason(),
        "error: derivation '/nix/store/a-x.drv' may not be deterministic"
    );
    assert_eq!(unlabelled.reason(), "last line");
    assert_eq!(silent.reason(), "nix-store exited with status 100");
}

#[test]
fn check_report_without_failures_is_reproduced() {
    let report = CheckReport::new(3, vec![]);

    assert!(report.all_reproduced());
    assert!(report.require_all_reproduced().is_ok());
}

#[test]
fn check_report_with_failures_fails_closed_with_every_derivation() {
    let report = CheckReport::new(
        3,
        vec![
            failure("/nix/store/a-x.drv", Some(104), "error: differs"),
            failure("/nix/store/b-y.drv", Some(1), "error: builder failed"),
        ],
    );

    let error = report
        .require_all_reproduced()
        .expect_err("failed checks must fail closed");

    assert!(!report.all_reproduced());
    let Some(crate::error::NixError::NixBuild { exit_code, stderr }) =
        error.downcast_ref::<crate::error::NixError>()
    else {
        panic!("expected a Nix build error, got {error:#}");
    };
    assert_eq!(*exit_code, 104);
    assert!(stderr.starts_with("2 of 3 derivations failed"));
    assert!(stderr.contains("/nix/store/a-x.drv (exit code 104)"));
    assert!(stderr.contains("/nix/store/b-y.drv (exit code 1)"));
}

#[test]
fn exact_derivation_paths_must_be_store_derivations() {
    assert!(require_exact_derivation_paths(&[PathBuf::from("/nix/store/a-x.drv")]).is_ok());
    assert!(require_exact_derivation_paths(&[PathBuf::from("/tmp/a-x.drv")]).is_err());
    assert!(require_exact_derivation_paths(&[PathBuf::from("/nix/store/a-x")]).is_err());
}

#[test]
fn cross_system_argument_uses_canonical_nix_spelling() {
    let mut arguments = vec!["default.nix".to_string()];

    add_cross_system_arg(&mut arguments, Some("aarch64-darwin"));

    assert_eq!(
        arguments,
        ["default.nix", "--argstr", "crossSystem", "aarch64-darwin"]
    );
}

#[test]
fn native_evaluation_adds_no_cross_system_argument() {
    let mut arguments = vec!["default.nix".to_string()];

    add_cross_system_arg(&mut arguments, None);

    assert_eq!(arguments, ["default.nix"]);
}

#[test]
fn release_version_argument_uses_canonical_argstr_spelling_and_rejects_unsafe_values() {
    let mut arguments = vec!["default.nix".to_string()];
    add_release_version_arg(&mut arguments, Some("2026.12.0-dev.20261231.1"))
        .expect("canonical release version should be accepted");
    assert_eq!(
        arguments,
        [
            "default.nix",
            "--argstr",
            "releaseVersion",
            "2026.12.0-dev.20261231.1"
        ]
    );

    let mut omitted = vec!["default.nix".to_string()];
    add_release_version_arg(&mut omitted, None).expect("None should succeed");
    assert_eq!(omitted, ["default.nix"]);

    for invalid in [
        "",
        "2026.12.0; abort",
        "2026.12.0 1",
        " 2026.12.0",
        "2026.12.0\0",
        "--eval",
        "-1.0.0",
        "..",
        ".1",
        "_1.0.0",
    ] {
        assert!(
            add_release_version_arg(&mut omitted, Some(invalid)).is_err(),
            "expected unsafe releaseVersion {invalid:?} to be rejected"
        );
    }

    let inst_args = instantiate_args(
        Path::new("/repo/default.nix"),
        "systems.aos-experimental.config.system.build.unsignedImageAssembly",
        Some("aarch64-linux"),
        Some("2026.12.0-dev.20261231.1"),
    )
    .expect("instantiate_args should succeed");
    assert_eq!(
        inst_args,
        [
            "/repo/default.nix",
            "-A",
            "systems.aos-experimental.config.system.build.unsignedImageAssembly",
            "--argstr",
            "crossSystem",
            "aarch64-linux",
            "--argstr",
            "releaseVersion",
            "2026.12.0-dev.20261231.1",
        ]
    );

    let eval_args = eval_json_args(
        Path::new("/repo/default.nix"),
        "systems.aos-experimental.config.aos.release",
        None,
        None,
        Some("2026.12.0-dev.20261231.1"),
    )
    .expect("eval_json_args should succeed");
    assert_eq!(
        eval_args,
        [
            "--eval",
            "--strict",
            "--json",
            "--option",
            "allow-import-from-derivation",
            "false",
            "/repo/default.nix",
            "-A",
            "systems.aos-experimental.config.aos.release",
            "--argstr",
            "releaseVersion",
            "2026.12.0-dev.20261231.1",
        ]
    );
}

#[test]
fn release_platform_argument_is_an_explicit_nix_list() {
    let expression = release_platforms_expression(&[
        "x86_64-linux",
        "aarch64-linux",
        "x86_64-darwin",
        "aarch64-darwin",
    ])
    .expect("release platform list should be valid");

    assert_eq!(
        expression,
        "[\"x86_64-linux\" \"aarch64-linux\" \"x86_64-darwin\" \"aarch64-darwin\"]"
    );
    assert!(release_platforms_expression(&[]).is_err());
    assert!(release_platforms_expression(&["x86_64-linux", "x86_64-linux"]).is_err());
    assert!(release_platforms_expression(&["x86_64-linux; abort"]).is_err());
}

#[test]
fn target_package_build_rejects_expression_characters() {
    assert!(super::target_platform_name_is_safe("aarch64-darwin"));
    assert!(!super::target_platform_name_is_safe(
        "aarch64-darwin\"; abort"
    ));
}

#[test]
fn target_package_build_selects_filtered_cross_roots() {
    let expression = target_packages_expression();

    assert!(expression.contains("{ crossSystem = target; }"));
    assert!(expression.contains("aos.pkgs.targetPackagesFor target"));
    assert!(!expression.contains("builtins.attrValues aos.pkgs"));
}

#[test]
fn instantiated_output_selectors_are_removed() {
    assert_eq!(
        strip_nix_output_selector("/nix/store/example.drv!config"),
        "/nix/store/example.drv"
    );
    assert_eq!(
        strip_nix_output_selector("/nix/store/example.drv"),
        "/nix/store/example.drv"
    );
}

#[test]
fn repo_root_env_takes_precedence_over_legacy_aos_root() {
    let dir = tempfile::tempdir().expect("tempdir");
    let primary = dir.path().join("repo");
    let legacy = dir.path().join("legacy");
    std::fs::create_dir_all(&primary).expect("create primary");
    std::fs::create_dir_all(&legacy).expect("create legacy");
    std::fs::write(primary.join("default.nix"), "{}\n").expect("write primary default.nix");
    std::fs::write(legacy.join("default.nix"), "{}\n").expect("write legacy default.nix");

    assert_eq!(
        super::find_root_from_env(primary.to_str(), legacy.to_str()),
        Some(primary)
    );
    assert_eq!(
        super::find_root_from_env(None, legacy.to_str()),
        Some(legacy)
    );
    assert_eq!(super::find_root_from_env(None, None), None);
}

#[cfg(unix)]
#[test]
fn is_executable_file_requires_execute_bit() {
    use std::os::unix::fs::PermissionsExt as _;

    let dir = tempfile::tempdir().expect("tempdir");
    let non_exec = dir.path().join("plain");
    let exec = dir.path().join("tool");
    std::fs::write(&non_exec, b"data").unwrap();
    std::fs::write(&exec, b"#!/bin/true\n").unwrap();
    std::fs::set_permissions(&non_exec, std::fs::Permissions::from_mode(0o644)).unwrap();
    std::fs::set_permissions(&exec, std::fs::Permissions::from_mode(0o755)).unwrap();

    assert!(!super::is_executable_file(&non_exec));
    assert!(super::is_executable_file(&exec));
}
