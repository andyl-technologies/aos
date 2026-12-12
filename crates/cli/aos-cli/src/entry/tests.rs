//! Unit tests for CLI entry-point policy and surface separation.

use crate::cli::Cli;

use super::aos::*;
use super::*;

fn parse(args: &[&str]) -> Cli {
    Cli::try_parse_from(args).expect("test command line should parse")
}

#[test]
fn release_rejects_campaign_controls_before_state_access() {
    for (option, value, guidance) in [
        ("--jsonl", None, "--json"),
        ("--state-dir", Some("/missing/campaign"), "--work"),
    ] {
        let mut args = vec!["aos", "maintain", option];
        if let Some(value) = value {
            args.push(value);
        }
        args.extend(["release", "status"]);
        let cli = parse(&args);
        let error = validate_release_options(&cli).expect_err("campaign controls must be rejected");
        assert!(error.to_string().contains(guidance));
    }
    let cli = parse(&[
        "aos",
        "--json",
        "maintain",
        "release",
        "status",
        "--work",
        "release-work",
    ]);
    assert!(validate_release_options(&cli).is_ok());
}

#[test]
fn native_deployment_commands_use_the_private_runtime_surface() {
    for command in ["apply-deployment", "verify-deployment"] {
        let cli = ApmCli::try_parse_from([
            "apm",
            command,
            "--input",
            "/nix/store/00000000000000000000000000000000-transaction",
            "--state-directory",
            "/var/lib/aos/deployment",
            "--profile",
            "/var/lib/profiles/system",
            "--nix-store",
            "/nix/store/00000000000000000000000000000000-nix/bin/nix-store",
            "--admission",
            "/nix/store/00000000000000000000000000000000-admission.json",
            "--admission-sha256",
            "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        ])
        .expect("native deployment command should parse");

        assert!(cli.command.is_runtime_internal());
    }
}

#[test]
fn native_committed_state_commands_preserve_exact_profile_selection() {
    let current = ApmCli::try_parse_from([
        "apm",
        "deployment-current",
        "--profile",
        "/var/lib/profiles/system",
        "--committed-during-recovery",
    ])
    .expect("native committed-state command should parse");
    let result = ApmCli::try_parse_from([
        "apm",
        "deployment-result",
        "--profile",
        "/var/lib/profiles/system",
        "--generation",
        "7",
        "--effect",
        "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    ])
    .expect("native retained-result command should parse");

    let retained = ApmCli::try_parse_from([
        "apm",
        "deployment-retained-effects",
        "--profile",
        "/var/lib/profiles/system",
    ])
    .expect("native retained authority command should parse");

    assert!(retained.command.is_runtime_internal());
    assert!(current.command.is_runtime_internal());
    assert!(matches!(
        result.command,
        ApmCommand::Package(ref command)
            if matches!(
                command.as_ref(),
                aos_package_manager::PackageCommand::DeploymentResult { generation: 7, .. }
            )
    ));
    assert!(
        ApmCli::try_parse_from([
            "apm",
            "deployment-result",
            "--profile",
            "/var/lib/profiles/system",
        ])
        .is_err()
    );
}

#[test]
fn container_rejects_vm_entrypoints() {
    let cli = parse(&["aos", "vm", "run", "aos.qcow2"]);
    let error = validate_runtime(&cli.command, Some(OsStr::new("container")))
        .expect_err("host command should be rejected");

    assert_eq!(
        error.to_string(),
        "this command requires host boot, virtualization, or device access unavailable in an AOS container; run it on an AOS machine or VM"
    );
}

#[test]
fn container_allows_image_downloads_and_repository_builds() {
    for args in [
        ["aos", "image", "list", "--registry", "core"].as_slice(),
        ["aos", "build", "bash"].as_slice(),
        ["aos", "show", "bash"].as_slice(),
    ] {
        let cli = parse(args);
        assert!(
            validate_runtime(&cli.command, Some(OsStr::new("container"))).is_ok(),
            "portable command should remain available: {args:?}"
        );
    }
}

#[test]
fn non_container_runtime_preserves_host_command_admission() {
    let cli = parse(&["aos", "vm", "run", "aos.qcow2"]);

    assert!(validate_runtime(&cli.command, None).is_ok());
    assert!(validate_runtime(&cli.command, Some(OsStr::new("Container"))).is_ok());
}
