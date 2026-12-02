//! Parser contract tests for `aos maintain release` porcelain and `aos maintain release step`.

use std::path::PathBuf;

use clap::Parser as _;

use super::{
    ReleaseCommand, ReleaseFitnessCommand, ReleaseOverrideTemplateKind, ReleaseRetireTarget,
    ReleaseSignCommand, ReleaseStepCommand, ReleaseTemplateCommand,
};
use crate::cli::{Cli, Commands, MaintainArgs, MaintainCommand};

#[test]
fn assembler_accepts_repeatable_image_sets_and_optional_container() {
    let Ok(parsed) = Cli::try_parse_from([
        "aos",
        "maintain",
        "release",
        "step",
        "assemble",
        "--plan",
        "plan.json",
        "--build-report",
        "build.json",
        "--sbom",
        "sbom.json",
        "--contributor-authorization",
        "authorization.json",
        "--advisory-disposition",
        "advisories.json",
        "--cache",
        "cache",
        "--cache-key",
        "cache-1=cache-1.pub",
        "--registry",
        "registry",
        "--registry-result",
        "registry-result.json",
        "--image-set",
        "images/amd64",
        "--image-set",
        "images/arm64",
        "--container",
        "container",
        "--completed-at",
        "2026-09-03T14:00:00Z",
        "--output",
        "assembled",
    ]) else {
        panic!("release assemble arguments should parse");
    };
    let Commands::Maintain(MaintainArgs {
        command:
            Some(MaintainCommand::Release {
                command:
                    ReleaseCommand::Step {
                        command: ReleaseStepCommand::Assemble(args),
                    },
            }),
        ..
    }) = parsed.command
    else {
        panic!("expected release assemble command");
    };
    assert_eq!(args.image_sets.len(), 2);
    assert_eq!(args.container, Some(PathBuf::from("container")));
    assert_eq!(args.output, PathBuf::from("assembled"));
}

#[test]
fn verifier_requires_explicit_trust_input() {
    assert!(
        Cli::try_parse_from(["aos", "maintain", "release", "step", "verify", "bundle"]).is_err()
    );

    let Ok(parsed) = Cli::try_parse_from([
        "aos",
        "maintain",
        "release",
        "step",
        "verify",
        "bundle",
        "--trusted-key",
        "release=/keys/release.pub",
    ]) else {
        panic!("release verifier arguments should parse");
    };
    assert!(matches!(
        parsed.command,
        Commands::Maintain(MaintainArgs {
            command: Some(MaintainCommand::Release { .. }),
            ..
        })
    ));
}

#[test]
fn planner_requires_review_and_authorization_inputs() {
    assert!(
        Cli::try_parse_from([
            "aos",
            "maintain",
            "release",
            "step",
            "plan",
            "--request",
            "request.json",
            "--contributor-authorization",
            "authorization.json",
            "--output",
            "release-plan.json",
        ])
        .is_ok()
    );
}

#[test]
fn build_captures_its_completion_time() {
    let command = [
        "aos",
        "maintain",
        "release",
        "step",
        "build",
        "--plan",
        "release-plan.json",
        "--output",
        "release-build",
        "--started-at",
        "2026-09-03T10:00:00Z",
    ];
    assert!(Cli::try_parse_from(command).is_ok());

    let supplied_completion = command
        .into_iter()
        .chain(["--completed-at", "2026-09-03T12:00:00Z"]);
    assert!(Cli::try_parse_from(supplied_completion).is_err());
}

#[test]
fn image_finalization_requires_explicit_role_keys() {
    assert!(
        Cli::try_parse_from([
            "aos",
            "maintain",
            "release",
            "step",
            "finalize-image",
            "--plan",
            "release-plan.json",
            "--assembly",
            "/nix/store/example-assembly",
            "--signer-executable",
            "/opt/aos/signer",
            "--work",
            "/var/lib/aos-release/work",
        ])
        .is_err()
    );
}

#[test]
fn registry_preparation_requires_provenance_role_key() {
    let base = [
        "aos",
        "maintain",
        "release",
        "step",
        "prepare-registry",
        "--plan",
        "release-plan.json",
        "--build-report",
        "build-report.json",
        "--source-registry",
        "registry",
        "--output",
        "isolated-registry",
        "--transaction",
        "registry-transaction.json",
        "--signer-executable",
        "/opt/aos/signer",
        "--provenance-key",
        "provenance=provenance.pub",
        "--provenance-verification-identity",
        "provider-provenance",
        "--registry-key",
        "registry=registry.pub",
        "--registry-verification-identity",
        "provider-registry",
    ];
    assert!(Cli::try_parse_from(base).is_ok());

    let with_container = base
        .into_iter()
        .chain([
            "--container-release",
            "container-release.json",
            "--container-signature-input",
            "signature-input.json",
            "--container-layout",
            "container-layout",
        ])
        .collect::<Vec<_>>();
    assert!(Cli::try_parse_from(with_container).is_ok());

    let unpaired = base
        .into_iter()
        .chain(["--container-release", "container-release.json"])
        .collect::<Vec<_>>();
    assert!(Cli::try_parse_from(unpaired).is_err());
}

#[test]
fn registry_finalization_requires_reviewed_tree_and_registry_key() {
    let base = [
        "aos",
        "maintain",
        "release",
        "step",
        "finalize-registry",
        "--plan",
        "release-plan.json",
        "--build-report",
        "build-report.json",
        "--transaction",
        "registry-transaction.json",
        "--prepared-registry",
        "isolated-registry",
        "--result",
        "registry-result.json",
        "--signer-executable",
        "/opt/aos/signer",
        "--registry-key",
        "registry=registry.pub",
        "--registry-verification-identity",
        "provider-registry",
        "--git-name",
        "AOS Release",
        "--git-email",
        "release@example.invalid",
        "--git-unix-seconds",
        "1",
    ];
    assert!(Cli::try_parse_from(base).is_ok());

    let with_container = base
        .into_iter()
        .chain([
            "--container-release",
            "container-release.json",
            "--container-signature-input",
            "signature-input.json",
        ])
        .collect::<Vec<_>>();
    assert!(Cli::try_parse_from(with_container).is_ok());

    let unpaired = base
        .into_iter()
        .chain(["--container-release", "container-release.json"])
        .collect::<Vec<_>>();
    assert!(Cli::try_parse_from(unpaired).is_err());
}

#[test]
fn bundle_finalization_requires_provider_identity_for_signers() {
    assert!(
        Cli::try_parse_from([
            "aos",
            "maintain",
            "release",
            "step",
            "finalize",
            "--plan",
            "release-plan.json",
            "--payload",
            "payload",
            "--manifest-payload",
            "manifest-payload.json",
            "--journal",
            "release-journal.jsonl",
            "--signing-key",
            "release-1=release-1.pub",
            "--verification-identity",
            "release-1=provider-slot-1",
            "--signer-executable",
            "/opt/aos/signer",
            "--recorded-at",
            "2026-09-03T12:00:00Z",
            "--output",
            "finalized",
        ])
        .is_ok()
    );
}

#[test]
fn tuf_construction_requires_each_online_release_role() {
    assert!(
        Cli::try_parse_from([
            "aos",
            "maintain",
            "release",
            "step",
            "tuf",
            "--plan",
            "release-plan.json",
            "--bundle",
            "bundle",
            "--manifest-key",
            "release=release.pub",
            "--root",
            "1.root.json",
            "--trusted-root-key",
            "root-1=root-1.pub",
            "--targets-key",
            "targets-1=targets-1.pub",
            "--delegated-key",
            "stable-1=stable-1.pub",
            "--snapshot-key",
            "snapshot-1=snapshot-1.pub",
            "--signer-executable",
            "/opt/aos/signer",
            "--targets-version",
            "1",
            "--delegated-version",
            "1",
            "--snapshot-version",
            "1",
            "--targets-expires",
            "2027-01-01T00:00:00Z",
            "--delegated-expires",
            "2027-01-01T00:00:00Z",
            "--snapshot-expires",
            "2027-01-01T00:00:00Z",
            "--now",
            "2026-09-03T12:00:00Z",
            "--output",
            "tuf",
        ])
        .is_ok()
    );
}

#[test]
fn cache_finalization_requires_external_key_and_provider_identity() {
    assert!(
        Cli::try_parse_from([
            "aos",
            "maintain",
            "release",
            "step",
            "finalize-cache",
            "--plan",
            "release-plan.json",
            "--build-report",
            "build-report.json",
            "--registry",
            "registry",
            "--cache-key",
            "cache-1=cache-1.pub",
            "--verification-identity",
            "provider-cache-slot",
            "--signer-executable",
            "/opt/aos/signer",
            "--output",
            "cache",
        ])
        .is_ok()
    );
}

#[test]
fn signer_executable_is_optional_beside_a_signer_config() {
    let Ok(parsed) = Cli::try_parse_from([
        "aos",
        "maintain",
        "release",
        "step",
        "finalize-cache",
        "--plan",
        "release-plan.json",
        "--build-report",
        "build-report.json",
        "--registry",
        "registry",
        "--cache-key",
        "cache-1=cache-1.pub",
        "--verification-identity",
        "provider-cache-slot",
        "--signer-config",
        "/etc/aos-release/signer.json",
        "--output",
        "cache",
    ]) else {
        panic!("cache finalization without a signer executable should parse");
    };
    let Commands::Maintain(MaintainArgs {
        command:
            Some(MaintainCommand::Release {
                command:
                    ReleaseCommand::Step {
                        command: ReleaseStepCommand::FinalizeCache(args),
                    },
            }),
        ..
    }) = parsed.command
    else {
        panic!("expected release finalize-cache command");
    };
    assert_eq!(args.signer_executable, None);
    assert_eq!(
        args.signer_config,
        Some(PathBuf::from("/etc/aos-release/signer.json"))
    );
}

#[test]
fn qualification_run_requires_native_matrix_and_authority_inputs() {
    assert!(
        Cli::try_parse_from([
            "aos",
            "maintain",
            "release",
            "step",
            "qualify-run",
            "--to",
            "production/candidate",
            "--bundle",
            "bundle",
            "--staging-receipt",
            "staging.json",
            "--trusted-key",
            "release=release.pub",
            "--hub-receipt-key",
            "staging=staging.pub",
            "--executor",
            "x86_64-linux=/opt/aos/qualify-linux-x86",
            "--executor",
            "aarch64-linux=/opt/aos/qualify-linux-arm",
            "--executor",
            "x86_64-darwin=/opt/aos/qualify-darwin-x86",
            "--executor",
            "aarch64-darwin=/opt/aos/qualify-darwin-arm",
            "--executor-identity",
            "x86_64-linux=linux-x86-v1",
            "--executor-identity",
            "aarch64-linux=linux-arm-v1",
            "--executor-identity",
            "x86_64-darwin=darwin-x86-v1",
            "--executor-identity",
            "aarch64-darwin=darwin-arm-v1",
            "--authority-executable",
            "/opt/aos/signer",
            "--authority-key",
            "qualification=qualification.pub",
            "--authority-verification-identity",
            "qualification-provider-v1",
            "--executor-nonce",
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "--authority-nonce",
            "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
            "--qualified-at",
            "2026-09-03T12:00:00Z",
            "--output",
            "qualification",
        ])
        .is_ok()
    );
}

#[test]
fn qualification_response_requires_one_report_source() {
    let base = [
        "aos",
        "maintain",
        "release",
        "step",
        "qualification",
        "respond",
        "--request",
        "request.json",
        "--scenarios",
        "scenarios.json",
        "--identity",
        "linux-x86-v1",
    ];

    assert!(Cli::try_parse_from(base.into_iter().chain(["--report", "report.json"])).is_ok());
    assert!(
        Cli::try_parse_from(
            base.into_iter()
                .chain(["--report-root", "/run/aos-release/reports"])
        )
        .is_ok()
    );
    assert!(Cli::try_parse_from(base).is_err());
    assert!(
        Cli::try_parse_from(base.into_iter().chain([
            "--report",
            "report.json",
            "--report-root",
            "/run/aos-release/reports",
        ]))
        .is_err()
    );
}

#[test]
fn surface_composition_requires_the_complete_tuf_set() {
    assert!(
        Cli::try_parse_from([
            "aos",
            "maintain",
            "release",
            "step",
            "compose-surface",
            "--to",
            "production/stable",
            "--plan",
            "release-plan.json",
            "--bundle",
            "bundle",
            "--manifest-key",
            "release=release.pub",
            "--base-surface",
            "registry-surface",
            "--root",
            "12.root.json",
            "--targets",
            "43.targets.json",
            "--delegated",
            "19.stable.json",
            "--snapshot",
            "44.snapshot.json",
            "--timestamp",
            "87.timestamp.json",
            "--trusted-root-key",
            "root-1=root-1.pub",
            "--now",
            "2026-09-03T12:00:00Z",
            "--output",
            "complete-surface",
        ])
        .is_ok()
    );
}

#[test]
fn publish_requires_a_destination_and_receipt_trust() {
    let base = [
        "aos",
        "maintain",
        "release",
        "step",
        "publish",
        "--to",
        "production/stable",
        "--bundle",
        "bundle",
        "--journal",
        "journal.jsonl",
        "--trusted-key",
        "release=release.pub",
        "--receipt-key",
        "production=production.pub",
        "--evidence",
        "qualification-a",
        "--evidence",
        "qualification-b",
        "--output",
        "published",
    ];
    let Ok(parsed) = Cli::try_parse_from(base) else {
        panic!("publish arguments should parse");
    };
    let Commands::Maintain(MaintainArgs {
        command:
            Some(MaintainCommand::Release {
                command:
                    ReleaseCommand::Step {
                        command: ReleaseStepCommand::Publish(args),
                    },
            }),
        ..
    }) = parsed.command
    else {
        panic!("expected release step publish");
    };
    assert_eq!(args.evidence.len(), 2);
    assert!(
        Cli::try_parse_from(
            base.iter()
                .filter(|value| **value != "--to" && **value != "production/stable")
        )
        .is_err()
    );

    // A composed surface is admitted only against independent TUF root trust.
    let composed = |extra: &[&'static str]| {
        Cli::try_parse_from(base.iter().copied().chain(extra.iter().copied()))
    };
    assert!(composed(&["--surface", "composed"]).is_err());
    assert!(composed(&["--trusted-root-key", "root=root.pub"]).is_err());
    assert!(
        composed(&[
            "--surface",
            "composed",
            "--trusted-root-key",
            "root=root.pub"
        ])
        .is_ok()
    );
}

#[test]
fn rollout_qualification_requires_ring_and_generation() {
    let base = [
        "aos",
        "maintain",
        "release",
        "step",
        "qualify-run",
        "--to",
        "production/stable",
        "--phase",
        "rollout",
        "--bundle",
        "bundle",
        "--staging-receipt",
        "receipt.json",
        "--trusted-key",
        "release=release.pub",
        "--hub-receipt-key",
        "production=production.pub",
        "--executor",
        "x86_64-linux=/opt/aos/qualify",
        "--executor-identity",
        "x86_64-linux=linux-x86-v1",
        "--authority-executable",
        "/opt/aos/signer",
        "--authority-key",
        "qualification=qualification.pub",
        "--authority-verification-identity",
        "qualification-provider-v1",
        "--executor-nonce",
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        "--authority-nonce",
        "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
        "--output",
        "qualification",
    ];
    assert!(Cli::try_parse_from(base).is_err());
    assert!(
        Cli::try_parse_from(
            base.into_iter()
                .chain(["--ring", "2", "--prior-generation", "7"])
        )
        .is_ok()
    );
}

#[test]
fn channel_advance_names_a_ring_not_partitions() {
    let base = [
        "aos",
        "maintain",
        "release",
        "step",
        "channel",
        "advance",
        "--to",
        "staging/edge",
        "--ring",
        "1",
        "--bundle",
        "bundle",
        "--journal",
        "journal.jsonl",
        "--publication-receipt",
        "receipt.json",
        "--trusted-key",
        "release=release.pub",
        "--receipt-key",
        "staging=staging.pub",
        "--output",
        "ring-1",
    ];
    assert!(Cli::try_parse_from(base).is_ok());
    assert!(Cli::try_parse_from(base.into_iter().chain(["--first-partition", "0"])).is_err());
}

#[test]
fn channel_commands_reject_the_retired_production_receipt_alias() {
    for command in ["advance", "complete"] {
        let error = match Cli::try_parse_from([
            "aos",
            "maintain",
            "release",
            "step",
            "channel",
            command,
            "--production-receipt",
            "receipt.json",
        ]) {
            Ok(_) => panic!("retired production receipt flag must be rejected"),
            Err(error) => error,
        };

        assert_eq!(error.kind(), clap::error::ErrorKind::UnknownArgument);
    }
}

#[test]
fn new_requires_registry_version_and_image_decisions() {
    assert!(
        Cli::try_parse_from([
            "aos",
            "maintain",
            "release",
            "new",
            "--registry",
            "andyl/experimental",
            "--version",
            "2026.9.0-dev.1",
        ])
        .is_err()
    );

    let Ok(parsed) = Cli::try_parse_from([
        "aos",
        "maintain",
        "release",
        "new",
        "--registry",
        "andyl/experimental",
        "--version",
        "2026.9.0-dev.20260929.1",
        "--images",
        "images.json",
        "--override",
        "approvals",
        "--work",
        "work",
        "--config",
        "maintainer.toml",
    ]) else {
        panic!("release new arguments should parse");
    };
    let Commands::Maintain(MaintainArgs {
        command:
            Some(MaintainCommand::Release {
                command: ReleaseCommand::New(args),
            }),
        ..
    }) = parsed.command
    else {
        panic!("expected release new command");
    };
    assert_eq!(args.registry, "andyl/experimental");
    assert_eq!(args.release_id, None);
    assert_eq!(args.images, PathBuf::from("images.json"));
    assert_eq!(args.override_dir, Some(PathBuf::from("approvals")));
    assert_eq!(args.work, Some(PathBuf::from("work")));
    assert_eq!(args.config, Some(PathBuf::from("maintainer.toml")));
    assert!(!args.first_release);
    assert_eq!(args.source_registry, None);
    assert!(!args.request_only);
}

#[test]
fn new_first_release_names_its_authoring_clone() {
    let base = [
        "aos",
        "maintain",
        "release",
        "new",
        "--registry",
        "andyl/experimental",
        "--version",
        "2026.9.0-dev.20260929.1",
        "--images",
        "images.json",
    ];

    // Each flag requires the other, so neither half of the input can be dropped.
    for partial in [
        ["--first-release"].as_slice(),
        ["--source-registry", "clone"].as_slice(),
    ] {
        assert!(Cli::try_parse_from(base.iter().chain(partial)).is_err());
    }

    let Ok(parsed) = Cli::try_parse_from(base.iter().chain(&[
        "--first-release",
        "--source-registry",
        "clone",
        "--request-only",
    ])) else {
        panic!("first-release arguments should parse");
    };
    let Commands::Maintain(MaintainArgs {
        command:
            Some(MaintainCommand::Release {
                command: ReleaseCommand::New(args),
            }),
        ..
    }) = parsed.command
    else {
        panic!("expected release new command");
    };
    assert!(args.first_release);
    assert_eq!(args.source_registry, Some(PathBuf::from("clone")));
    assert!(args.request_only);
}

#[test]
fn advance_names_a_destination_and_optional_ring() {
    assert!(Cli::try_parse_from(["aos", "maintain", "release", "advance"]).is_err());

    let Ok(parsed) = Cli::try_parse_from([
        "aos",
        "maintain",
        "release",
        "advance",
        "--to",
        "production/stable",
        "--ring",
        "2",
        "--accept-transaction",
    ]) else {
        panic!("release advance arguments should parse");
    };
    let Commands::Maintain(MaintainArgs {
        command:
            Some(MaintainCommand::Release {
                command: ReleaseCommand::Advance(args),
            }),
        ..
    }) = parsed.command
    else {
        panic!("expected release advance command");
    };
    assert_eq!(args.to, "production/stable");
    assert_eq!(args.ring, Some(2));
    assert!(!args.stop_after_upload);
    assert!(args.accept_transaction);
    assert_eq!(args.override_dir, None);
    assert_eq!(args.work, None);
}

#[test]
fn status_explain_and_review_select_a_work_directory() {
    let Ok(parsed) =
        Cli::try_parse_from(["aos", "maintain", "release", "status", "--work", "work"])
    else {
        panic!("release status arguments should parse");
    };
    assert!(matches!(
        parsed.command,
        Commands::Maintain(MaintainArgs { command: Some(MaintainCommand::Release {
            command: ReleaseCommand::Status(ref args),
        }), .. }) if args.work == Some(PathBuf::from("work"))
    ));

    assert!(Cli::try_parse_from(["aos", "maintain", "release", "explain"]).is_err());
    let Ok(parsed) = Cli::try_parse_from([
        "aos",
        "maintain",
        "release",
        "explain",
        "--to",
        "production/candidate",
    ]) else {
        panic!("release explain arguments should parse");
    };
    assert!(matches!(
        parsed.command,
        Commands::Maintain(MaintainArgs { command: Some(MaintainCommand::Release {
            command: ReleaseCommand::Explain(ref args),
        }), .. }) if args.to == "production/candidate"
    ));

    let Ok(parsed) = Cli::try_parse_from(["aos", "maintain", "release", "review"]) else {
        panic!("release review arguments should parse");
    };
    assert!(matches!(
        parsed.command,
        Commands::Maintain(MaintainArgs { command: Some(MaintainCommand::Release {
            command: ReleaseCommand::Review(ref args),
        }), .. }) if !args.reject && args.reason.is_none()
    ));
}

#[test]
fn review_rejection_requires_a_reason() {
    assert!(Cli::try_parse_from(["aos", "maintain", "release", "review", "--reject"]).is_err());
    assert!(
        Cli::try_parse_from(["aos", "maintain", "release", "review", "--reason", "late"]).is_err()
    );

    let Ok(parsed) = Cli::try_parse_from([
        "aos",
        "maintain",
        "release",
        "review",
        "--reject",
        "--reason",
        "container lifecycle log shows a retried stop",
    ]) else {
        panic!("release review rejection should parse");
    };
    let Commands::Maintain(MaintainArgs {
        command:
            Some(MaintainCommand::Release {
                command: ReleaseCommand::Review(args),
            }),
        ..
    }) = parsed.command
    else {
        panic!("expected release review command");
    };
    assert!(args.reject);
    assert_eq!(
        args.reason.as_deref(),
        Some("container lifecycle log shows a retried stop")
    );
}

#[test]
fn fitness_run_takes_a_kind_and_optional_report() {
    assert!(Cli::try_parse_from(["aos", "maintain", "release", "fitness", "run"]).is_err());

    let Ok(parsed) = Cli::try_parse_from([
        "aos",
        "maintain",
        "release",
        "fitness",
        "run",
        "hub-restore",
        "--report",
        "hub-restore.json",
    ]) else {
        panic!("release fitness run arguments should parse");
    };
    let Commands::Maintain(MaintainArgs {
        command:
            Some(MaintainCommand::Release {
                command:
                    ReleaseCommand::Fitness {
                        command: ReleaseFitnessCommand::Run(args),
                    },
            }),
        ..
    }) = parsed.command
    else {
        panic!("expected release fitness run command");
    };
    assert_eq!(args.kind, "hub-restore");
    assert_eq!(args.report, Some(PathBuf::from("hub-restore.json")));

    let Ok(parsed) = Cli::try_parse_from([
        "aos",
        "maintain",
        "release",
        "fitness",
        "status",
        "--config",
        "maintainer.toml",
    ]) else {
        panic!("release fitness status arguments should parse");
    };
    assert!(matches!(
        parsed.command,
        Commands::Maintain(MaintainArgs {
            command: Some(MaintainCommand::Release {
                command: ReleaseCommand::Fitness {
                    command: ReleaseFitnessCommand::Status(_),
                },
            }),
            ..
        })
    ));
}

#[test]
fn removed_top_level_release_is_rejected() {
    assert!(Cli::try_parse_from(["aos", "release", "status"]).is_err());
}

#[test]
fn upload_stop_and_explicit_publication_are_distinct_commands() {
    let parsed = Cli::try_parse_from([
        "aos",
        "maintain",
        "release",
        "advance",
        "--to",
        "staging/edge",
        "--stop-after-upload",
    ])
    .expect("upload stopping point parses");
    assert!(matches!(parsed.command, Commands::Maintain(MaintainArgs {
        command: Some(MaintainCommand::Release { command: ReleaseCommand::Advance(args) }), ..
    }) if args.stop_after_upload));

    let parsed = Cli::try_parse_from([
        "aos",
        "maintain",
        "release",
        "publish",
        "--to",
        "staging/edge",
        "--work",
        "release-work",
    ])
    .expect("explicit staged publication parses");
    assert!(matches!(parsed.command, Commands::Maintain(MaintainArgs {
        command: Some(MaintainCommand::Release { command: ReleaseCommand::Publish(args) }), ..
    }) if args.work == Some(PathBuf::from("release-work"))));
}

#[test]
fn lifecycle_porcelain_commands_parse_their_flags() {
    let parsed = Cli::try_parse_from(["aos", "maintain", "release", "list", "--config", "m.toml"])
        .expect("list parses");
    assert!(matches!(
        parsed.command,
        Commands::Maintain(MaintainArgs {
            command: Some(MaintainCommand::Release {
                command: ReleaseCommand::List(args),
            }),
            ..
        }) if args.config == Some(PathBuf::from("m.toml"))
    ));

    // abort requires --reason
    assert!(Cli::try_parse_from(["aos", "maintain", "release", "abort"]).is_err());
    let parsed = Cli::try_parse_from([
        "aos",
        "maintain",
        "release",
        "abort",
        "--reason",
        "superseded",
        "--yes",
    ])
    .expect("abort parses");
    assert!(matches!(
        parsed.command,
        Commands::Maintain(MaintainArgs {
            command: Some(MaintainCommand::Release {
                command: ReleaseCommand::Abort(args),
            }),
            ..
        }) if args.reason == "superseded" && args.yes
    ));

    // discard requires --to
    assert!(Cli::try_parse_from(["aos", "maintain", "release", "discard"]).is_err());
    let parsed = Cli::try_parse_from([
        "aos",
        "maintain",
        "release",
        "discard",
        "--to",
        "staging/edge",
        "--stage-revision",
        "2",
        "--yes",
    ])
    .expect("discard parses");
    assert!(matches!(
        parsed.command,
        Commands::Maintain(MaintainArgs {
            command: Some(MaintainCommand::Release {
                command: ReleaseCommand::Discard(args),
            }),
            ..
        }) if args.to == "staging/edge" && args.stage_revision == Some(2) && args.yes
    ));

    // retire accepts target enum + optional selectors
    let parsed = Cli::try_parse_from([
        "aos",
        "maintain",
        "release",
        "retire",
        "--target",
        "qualification",
        "--to",
        "production/stable",
        "--phase",
        "staging",
        "--yes",
    ])
    .expect("retire parses");
    assert!(matches!(
        parsed.command,
        Commands::Maintain(MaintainArgs {
            command: Some(MaintainCommand::Release {
                command: ReleaseCommand::Retire(args),
            }),
            ..
        }) if args.target == ReleaseRetireTarget::Qualification
            && args.to.as_deref() == Some("production/stable")
            && args.phase.as_deref() == Some("staging")
            && args.yes
    ));

    // template images & override
    let parsed = Cli::try_parse_from([
        "aos",
        "maintain",
        "release",
        "template",
        "images",
        "--registry",
        "andyl/main",
    ])
    .expect("template images parses");
    assert!(matches!(
        parsed.command,
        Commands::Maintain(MaintainArgs {
            command: Some(MaintainCommand::Release {
                command: ReleaseCommand::Template {
                    command: ReleaseTemplateCommand::Images(args),
                },
            }),
            ..
        }) if args.registry == "andyl/main"
    ));

    let parsed = Cli::try_parse_from([
        "aos",
        "maintain",
        "release",
        "template",
        "override",
        "--kind",
        "soak-and-rings",
        "--reason",
        "INC-2026-0914",
        "--release-id",
        "release-2026.9.1",
        "--authority-id",
        "release-evidence-v1",
        "--soak-seconds",
        "86400",
        "--ring",
        "32:3600",
        "--ring",
        "256:0",
    ])
    .expect("template override parses");
    assert!(matches!(
        parsed.command,
        Commands::Maintain(MaintainArgs {
            command: Some(MaintainCommand::Release {
                command: ReleaseCommand::Template {
                    command: ReleaseTemplateCommand::Override(args),
                },
            }),
            ..
        }) if args.kind == ReleaseOverrideTemplateKind::SoakAndRings
            && args.reason == "INC-2026-0914"
            && args.rings.len() == 2
    ));
}

#[test]
fn review_and_branch_prefix_flags_parse() {
    let parsed = Cli::try_parse_from([
        "aos",
        "maintain",
        "release",
        "review",
        "--to",
        "production/stable",
        "--phase",
        "rollout-1",
        "--dry-run",
    ])
    .expect("review dry-run parses");
    assert!(matches!(
        parsed.command,
        Commands::Maintain(MaintainArgs {
            command: Some(MaintainCommand::Release {
                command: ReleaseCommand::Review(args),
            }),
            ..
        }) if args.to.as_deref() == Some("production/stable")
            && args.phase.as_deref() == Some("rollout-1")
            && args.dry_run
            && !args.yes
    ));

    let parsed = Cli::try_parse_from([
        "aos",
        "maintain",
        "release",
        "new",
        "--registry",
        "andyl/main",
        "--version",
        "2026.10.1",
        "--images",
        "images.json",
        "--branch-prefix",
        "alice/",
    ])
    .expect("new --branch-prefix parses");
    assert!(matches!(
        parsed.command,
        Commands::Maintain(MaintainArgs {
            command: Some(MaintainCommand::Release {
                command: ReleaseCommand::New(args),
            }),
            ..
        }) if args.branch_prefix.as_deref() == Some("alice/")
    ));

    let parsed = Cli::try_parse_from([
        "aos",
        "maintain",
        "release",
        "step",
        "plan",
        "--request",
        "req.json",
        "--contributor-authorization",
        "auth.json",
        "--branch-prefix",
        "alice",
        "--output",
        "plan.json",
    ])
    .expect("step plan --branch-prefix parses");
    assert!(matches!(
        parsed.command,
        Commands::Maintain(MaintainArgs {
            command: Some(MaintainCommand::Release {
                command: ReleaseCommand::Step {
                    command: ReleaseStepCommand::Plan(args),
                },
            }),
            ..
        }) if args.branch_prefix.as_deref() == Some("alice")
    ));
}

#[test]
fn multiparty_sign_porcelain_subcommands_parse() {
    let status = Cli::try_parse_from([
        "aos",
        "maintain",
        "release",
        "sign",
        "status",
        "--work",
        "work",
        "--config",
        "maintainer.toml",
    ])
    .expect("sign status parses");
    assert!(matches!(
        status.command,
        Commands::Maintain(MaintainArgs {
            command: Some(MaintainCommand::Release {
                command: ReleaseCommand::Sign {
                    command: ReleaseSignCommand::Status(args),
                },
            }),
            ..
        }) if args.work == Some(PathBuf::from("work"))
            && args.config == Some(PathBuf::from("maintainer.toml"))
    ));

    let prepare = Cli::try_parse_from([
        "aos",
        "maintain",
        "release",
        "sign",
        "prepare",
        "--to",
        "production/stable",
    ])
    .expect("sign prepare parses");
    assert!(matches!(
        prepare.command,
        Commands::Maintain(MaintainArgs {
            command: Some(MaintainCommand::Release {
                command: ReleaseCommand::Sign {
                    command: ReleaseSignCommand::Prepare(args),
                },
            }),
            ..
        }) if args.to.as_deref() == Some("production/stable")
    ));

    let contribute = Cli::try_parse_from([
        "aos",
        "maintain",
        "release",
        "sign",
        "contribute",
        "--request",
        "signing-request.json",
        "--key-id",
        "release-1",
        "--output",
        "share-release-1.json",
        "--dry-run",
        "--yes",
    ])
    .expect("sign contribute parses");
    assert!(matches!(
        contribute.command,
        Commands::Maintain(MaintainArgs {
            command: Some(MaintainCommand::Release {
                command: ReleaseCommand::Sign {
                    command: ReleaseSignCommand::Contribute(args),
                },
            }),
            ..
        }) if args.request == PathBuf::from("signing-request.json")
            && args.key_id.as_deref() == Some("release-1")
            && args.output == Some(PathBuf::from("share-release-1.json"))
            && args.dry_run
            && args.yes
    ));

    let collect = Cli::try_parse_from([
        "aos",
        "maintain",
        "release",
        "sign",
        "collect",
        "--share",
        "share-1.json",
        "--share",
        "share-2.json",
    ])
    .expect("sign collect parses");
    assert!(matches!(
        collect.command,
        Commands::Maintain(MaintainArgs {
            command: Some(MaintainCommand::Release {
                command: ReleaseCommand::Sign {
                    command: ReleaseSignCommand::Collect(args),
                },
            }),
            ..
        }) if args.shares.len() == 2
    ));

    // `sign collect` requires at least one --share.
    assert!(Cli::try_parse_from(["aos", "maintain", "release", "sign", "collect"]).is_err());
}

#[test]
fn multiparty_step_flags_and_sign_share_parse() {
    let sign_share = Cli::try_parse_from([
        "aos",
        "maintain",
        "release",
        "step",
        "sign-share",
        "--request",
        "signing-request.json",
        "--key-id",
        "release-1",
        "--config",
        "maintainer.toml",
        "--output",
        "share-release-1.json",
    ])
    .expect("step sign-share parses");
    assert!(matches!(
        sign_share.command,
        Commands::Maintain(MaintainArgs {
            command: Some(MaintainCommand::Release {
                command: ReleaseCommand::Step {
                    command: ReleaseStepCommand::SignShare(args),
                },
            }),
            ..
        }) if args.key_id == "release-1"
            && args.request == PathBuf::from("signing-request.json")
            && args.output == PathBuf::from("share-release-1.json")
    ));

    // Finalize --prepare-only does not require signing keys, and conflicts with --signature-share.
    assert!(
        Cli::try_parse_from([
            "aos",
            "maintain",
            "release",
            "step",
            "finalize",
            "--plan",
            "plan.json",
            "--payload",
            "payload",
            "--manifest-payload",
            "manifest.json",
            "--journal",
            "journal.jsonl",
            "--recorded-at",
            "2026-09-03T12:00:00Z",
            "--prepare-only",
            "--output",
            "signing-request.json",
        ])
        .is_ok()
    );
    assert!(
        Cli::try_parse_from([
            "aos",
            "maintain",
            "release",
            "step",
            "finalize",
            "--plan",
            "plan.json",
            "--payload",
            "payload",
            "--manifest-payload",
            "manifest.json",
            "--journal",
            "journal.jsonl",
            "--recorded-at",
            "2026-09-03T12:00:00Z",
            "--prepare-only",
            "--signature-share",
            "share-1.json",
            "--output",
            "finalized",
        ])
        .is_err()
    );

    // TUF --prepare-only allows round 1 (no shares) and round 2 (with targets/delegated shares).
    assert!(
        Cli::try_parse_from([
            "aos",
            "maintain",
            "release",
            "step",
            "tuf",
            "--to",
            "production/stable",
            "--plan",
            "plan.json",
            "--bundle",
            "bundle",
            "--manifest-key",
            "release-1=release-1.pub",
            "--root",
            "1.root.json",
            "--trusted-root-key",
            "root-1=root-1.pub",
            "--targets-version",
            "1",
            "--delegated-version",
            "1",
            "--snapshot-version",
            "1",
            "--targets-expires",
            "2027-01-01T00:00:00Z",
            "--delegated-expires",
            "2027-01-01T00:00:00Z",
            "--snapshot-expires",
            "2027-01-01T00:00:00Z",
            "--now",
            "2026-09-03T12:00:00Z",
            "--prepare-only",
            "--signature-share",
            "targets-share-1.json",
            "--output",
            "signing",
        ])
        .is_ok()
    );

    // Timestamp refresh --prepare-only does not require --signing-key and conflicts with --signature-share.
    assert!(
        Cli::try_parse_from([
            "aos",
            "maintain",
            "release",
            "step",
            "timestamp",
            "refresh",
            "--to",
            "production/stable",
            "--plan",
            "plan.json",
            "--root",
            "1.root.json",
            "--snapshot",
            "1.snapshot.json",
            "--trusted-root-key",
            "root-1=root-1.pub",
            "--version",
            "1",
            "--issued-at",
            "2026-09-03T12:00:00Z",
            "--expires",
            "2026-09-05T00:00:00Z",
            "--prepare-only",
            "--output",
            "timestamp-signing-request.json",
        ])
        .is_ok()
    );
}
