//! Parser contract tests for `aos maintain release` porcelain and `aos maintain release step`.

use std::path::PathBuf;

use clap::Parser as _;

use super::{
    ReleaseCommand, ReleaseFitnessCommand, ReleaseOverrideTemplateKind, ReleaseRetireTarget,
    ReleaseSignCommand, ReleaseStepCommand, ReleaseTemplateCommand,
};
use crate::cli::{Cli, Commands, MaintainCommand};

fn parse_str(args: &str) -> Result<Cli, clap::Error> {
    Cli::try_parse_from(std::iter::once("aos").chain(args.split_whitespace()))
}

fn parse_slice(args: &[&str]) -> Result<Cli, clap::Error> {
    Cli::try_parse_from(std::iter::once("aos").chain(args.iter().copied()))
}

fn release_cmd(parsed: Cli) -> ReleaseCommand {
    let Commands::Maintain(args) = parsed.command else {
        panic!("expected maintain command");
    };
    let Some(MaintainCommand::Release { command }) = args.command else {
        panic!("expected maintain release command");
    };
    *command
}

#[test]
fn release_step_and_porcelain_commands_accept_valid_invocations() {
    let accepted = [
        "maintain release step verify bundle --trusted-key release=/keys/release.pub",
        "maintain release step plan --request request.json --contributor-authorization authorization.json --output release-plan.json",
        "maintain release step build --plan release-plan.json --output release-build --started-at 2026-09-03T10:00:00Z",
        "maintain release step prepare-registry --plan release-plan.json --build-report build-report.json --source-registry registry --output isolated-registry --transaction registry-transaction.json --signer-executable /opt/aos/signer --provenance-key provenance=provenance.pub --provenance-verification-identity provider-provenance --registry-key registry=registry.pub --registry-verification-identity provider-registry",
        "maintain release step prepare-registry --plan release-plan.json --build-report build-report.json --source-registry registry --output isolated-registry --transaction registry-transaction.json --signer-executable /opt/aos/signer --provenance-key provenance=provenance.pub --provenance-verification-identity provider-provenance --registry-key registry=registry.pub --registry-verification-identity provider-registry --container-release container-release.json --container-signature-input signature-input.json --container-layout container-layout",
        "maintain release step prepare-registry --plan release-plan.json --build-report build-report.json --source-registry registry --output isolated-registry --transaction registry-transaction.json --signer-executable /opt/aos/signer --provenance-key provenance=provenance.pub --provenance-verification-identity provider-provenance --registry-key registry=registry.pub --registry-verification-identity provider-registry --predecessor-bundle predecessor-bundle --predecessor-trusted-key release=release.pub",
        "maintain release step prepare-registry --plan release-plan.json --build-report build-report.json --source-registry registry --output isolated-registry --transaction registry-transaction.json --signer-executable /opt/aos/signer --provenance-key provenance=provenance.pub --provenance-verification-identity provider-provenance --registry-key registry=registry.pub --registry-verification-identity provider-registry --no-delta-reuse",
        "maintain release step finalize --plan release-plan.json --payload payload --manifest-payload manifest-payload.json --journal release-journal.jsonl --signing-key release-1=release-1.pub --verification-identity release-1=provider-slot-1 --signer-executable /opt/aos/signer --recorded-at 2026-09-03T12:00:00Z --output finalized",
        "maintain release step finalize --plan plan.json --payload payload --manifest-payload manifest.json --journal journal.jsonl --recorded-at 2026-09-03T12:00:00Z --prepare-only --output signing-request.json",
        "maintain release step tuf --plan release-plan.json --bundle bundle --manifest-key release=release.pub --root 1.root.json --trusted-root-key root-1=root-1.pub --targets-key targets-1=targets-1.pub --delegated-key stable-1=stable-1.pub --snapshot-key snapshot-1=snapshot-1.pub --signer-executable /opt/aos/signer --targets-version 1 --delegated-version 1 --snapshot-version 1 --targets-expires 2027-01-01T00:00:00Z --delegated-expires 2027-01-01T00:00:00Z --snapshot-expires 2027-01-01T00:00:00Z --now 2026-09-03T12:00:00Z --output tuf",
        "maintain release step tuf --to production/stable --plan plan.json --bundle bundle --manifest-key release-1=release-1.pub --root 1.root.json --trusted-root-key root-1=root-1.pub --targets-version 1 --delegated-version 1 --snapshot-version 1 --targets-expires 2027-01-01T00:00:00Z --delegated-expires 2027-01-01T00:00:00Z --snapshot-expires 2027-01-01T00:00:00Z --now 2026-09-03T12:00:00Z --prepare-only --signature-share targets-share-1.json --output signing",
        "maintain release step timestamp refresh --to production/stable --plan plan.json --root 1.root.json --snapshot 1.snapshot.json --trusted-root-key root-1=root-1.pub --version 1 --issued-at 2026-09-03T12:00:00Z --expires 2026-09-05T00:00:00Z --prepare-only --output timestamp-signing-request.json",
        "maintain release step finalize-cache --plan release-plan.json --build-report build-report.json --registry registry --cache-key cache-1=cache-1.pub --verification-identity provider-cache-slot --signer-executable /opt/aos/signer --output cache",
        "maintain release step qualify-run --to production/candidate --bundle bundle --staging-receipt staging.json --trusted-key release=release.pub --hub-receipt-key staging=staging.pub --executor x86_64-linux=/opt/aos/qualify-linux-x86 --executor aarch64-linux=/opt/aos/qualify-linux-arm --executor x86_64-darwin=/opt/aos/qualify-darwin-x86 --executor aarch64-darwin=/opt/aos/qualify-darwin-arm --executor-identity x86_64-linux=linux-x86-v1 --executor-identity aarch64-linux=linux-arm-v1 --executor-identity x86_64-darwin=darwin-x86-v1 --executor-identity aarch64-darwin=darwin-arm-v1 --authority-executable /opt/aos/signer --authority-key qualification=qualification.pub --authority-verification-identity qualification-provider-v1 --executor-nonce 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef --authority-nonce abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789 --qualified-at 2026-09-03T12:00:00Z --output qualification",
        "maintain release step qualify-run --to production/stable --phase rollout --bundle bundle --staging-receipt receipt.json --trusted-key release=release.pub --hub-receipt-key production=production.pub --executor x86_64-linux=/opt/aos/qualify --executor-identity x86_64-linux=linux-x86-v1 --authority-executable /opt/aos/signer --authority-key qualification=qualification.pub --authority-verification-identity qualification-provider-v1 --executor-nonce 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef --authority-nonce abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789 --output qualification --ring 2 --prior-generation 7",
        "maintain release step qualification respond --request request.json --scenarios scenarios.json --identity linux-x86-v1 --report report.json",
        "maintain release step qualification respond --request request.json --scenarios scenarios.json --identity linux-x86-v1 --report-root /run/aos-release/reports",
        "maintain release step compose-surface --to production/stable --plan release-plan.json --bundle bundle --manifest-key release=release.pub --base-surface registry-surface --root 12.root.json --targets 43.targets.json --delegated 19.stable.json --snapshot 44.snapshot.json --timestamp 87.timestamp.json --trusted-root-key root-1=root-1.pub --now 2026-09-03T12:00:00Z --output complete-surface",
        "maintain release step publish --to production/stable --bundle bundle --journal journal.jsonl --trusted-key release=release.pub --receipt-key production=production.pub --evidence qualification-a --evidence qualification-b --output published --surface composed --trusted-root-key root=root.pub",
        "maintain release step publish --to production/stable --bundle bundle --journal journal.jsonl --trusted-key release=release.pub --receipt-key production=production.pub --output published --verify-all-objects",
        "maintain release step publish --to production/stable --bundle bundle --journal journal.jsonl --trusted-key release=release.pub --receipt-key production=production.pub --output published --full-readback",
        "maintain release advance --to staging/edge --verify-all-objects",
        "maintain release advance --to staging/edge --full-readback",
        "maintain release publish --to staging/edge --verify-all-objects",
        "maintain release publish --to staging/edge --full-readback",
        "maintain release step channel advance --to staging/edge --ring 1 --bundle bundle --journal journal.jsonl --publication-receipt receipt.json --trusted-key release=release.pub --receipt-key staging=staging.pub --output ring-1",
    ];
    for cmd in accepted {
        parse_str(cmd).unwrap_or_else(|err| panic!("expected `{cmd}` to parse: {err}"));
    }

    // `finalize-registry` carries a spaced `--git-name`
    let finalize_reg_base = [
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
    parse_slice(&finalize_reg_base).expect("finalize-registry base parses");
    let with_container: Vec<&str> = finalize_reg_base
        .into_iter()
        .chain([
            "--container-release",
            "container-release.json",
            "--container-signature-input",
            "signature-input.json",
        ])
        .collect();
    parse_slice(&with_container).expect("finalize-registry with paired container flags parses");
    let unpaired: Vec<&str> = finalize_reg_base
        .into_iter()
        .chain(["--container-release", "container-release.json"])
        .collect();
    assert!(parse_slice(&unpaired).is_err());
}

#[test]
fn release_commands_reject_missing_conflicting_and_retired_flags() {
    let rejected = [
        // Missing required inputs
        "maintain release step verify bundle",
        "maintain release step finalize-image --plan release-plan.json --assembly /nix/store/example-assembly --signer-executable /opt/aos/signer --work /var/lib/aos-release/work",
        "maintain release step qualification respond --request request.json --scenarios scenarios.json --identity linux-x86-v1",
        "maintain release step qualify-run --to production/stable --phase rollout --bundle bundle --staging-receipt receipt.json --trusted-key release=release.pub --hub-receipt-key production=production.pub --executor x86_64-linux=/opt/aos/qualify --executor-identity x86_64-linux=linux-x86-v1 --authority-executable /opt/aos/signer --authority-key qualification=qualification.pub --authority-verification-identity qualification-provider-v1 --executor-nonce 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef --authority-nonce abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789 --output qualification",
        "maintain release step publish --bundle bundle --journal journal.jsonl --trusted-key release=release.pub --receipt-key production=production.pub --evidence qualification-a --output published",
        "maintain release new --registry andyl/experimental",
        "maintain release advance",
        "maintain release explain",
        "maintain release fitness run",
        "maintain release abort",
        "maintain release halt",
        "maintain release halt --to production/stable",
        "maintain release revert",
        "maintain release revert --bad release-2026.10.0",
        "maintain release override-emergency",
        "maintain release override-emergency --to production/stable --reason INC-1",
        "maintain release run --emergency-override",
        "maintain release run --emergency-override --emergency-reason INC-1",
        "maintain release discard",
        "maintain release sign collect",
        // Paired/required flag dependencies
        "maintain release step prepare-registry --plan release-plan.json --build-report build-report.json --source-registry registry --output isolated-registry --transaction registry-transaction.json --signer-executable /opt/aos/signer --provenance-key provenance=provenance.pub --provenance-verification-identity provider-provenance --registry-key registry=registry.pub --registry-verification-identity provider-registry --container-release container-release.json",
        "maintain release step publish --to production/stable --bundle bundle --journal journal.jsonl --trusted-key release=release.pub --receipt-key production=production.pub --evidence qualification-a --output published --surface composed",
        "maintain release step publish --to production/stable --bundle bundle --journal journal.jsonl --trusted-key release=release.pub --receipt-key production=production.pub --evidence qualification-a --output published --trusted-root-key root=root.pub",
        "maintain release new --registry andyl/experimental --version 2026.9.0-dev.20260929.1 --images images.json --source-registry clone",
        "maintain release review --reject",
        "maintain release review --reason late",
        // Conflicts and disallowed flags
        "maintain release step build --plan release-plan.json --output release-build --started-at 2026-09-03T10:00:00Z --completed-at 2026-09-03T12:00:00Z",
        "maintain release step qualification respond --request request.json --scenarios scenarios.json --identity linux-x86-v1 --report report.json --report-root /run/aos-release/reports",
        "maintain release step channel advance --to staging/edge --ring 1 --bundle bundle --journal journal.jsonl --publication-receipt receipt.json --trusted-key release=release.pub --receipt-key staging=staging.pub --output ring-1 --first-partition 0",
        "maintain release step finalize --plan plan.json --payload payload --manifest-payload manifest.json --journal journal.jsonl --recorded-at 2026-09-03T12:00:00Z --prepare-only --signature-share share-1.json --output finalized",
        // Removed top-level release command
        "release status",
    ];
    for cmd in rejected {
        assert!(parse_str(cmd).is_err(), "expected `{cmd}` to be rejected");
    }

    for sub in ["advance", "complete"] {
        let Err(error) = parse_slice(&[
            "maintain",
            "release",
            "step",
            "channel",
            sub,
            "--production-receipt",
            "receipt.json",
        ]) else {
            panic!("retired production receipt flag must be rejected for `channel {sub}`");
        };
        assert_eq!(error.kind(), clap::error::ErrorKind::UnknownArgument);
    }
}

#[test]
fn release_parsed_field_and_default_contracts_hold() {
    // Assemble repeatable image sets & optional container
    let cli = parse_str(
        "maintain release step assemble --plan plan.json --build-report build.json --sbom sbom.json \
         --contributor-authorization authorization.json --advisory-disposition advisories.json \
         --cache cache --cache-key cache-1=cache-1.pub --registry registry \
         --registry-result registry-result.json --image-set images/amd64 --image-set images/arm64 \
         --container container --completed-at 2026-09-03T14:00:00Z --output assembled",
    )
    .unwrap();
    assert!(matches!(
        release_cmd(cli),
        ReleaseCommand::Step(step) if matches!(
            *step,
            ReleaseStepCommand::Assemble(ref args)
                if args.image_sets.len() == 2
                    && args.container == Some(PathBuf::from("container"))
                    && args.output == PathBuf::from("assembled")
        )
    ));

    // Signer executable is optional beside --signer-config
    let cli = parse_str(
        "maintain release step finalize-cache --plan release-plan.json --build-report build-report.json \
         --registry registry --cache-key cache-1=cache-1.pub --verification-identity provider-cache-slot \
         --signer-config /etc/aos-release/signer.json --output cache",
    )
    .unwrap();
    assert!(matches!(
        release_cmd(cli),
        ReleaseCommand::Step(step) if matches!(
            *step,
            ReleaseStepCommand::FinalizeCache(ref args)
                if args.signer_executable.is_none()
                    && args.signer_config == Some(PathBuf::from("/etc/aos-release/signer.json"))
        )
    ));

    // Step publish captures multiple --evidence entries
    let cli = parse_str(
        "maintain release step publish --to production/stable --bundle bundle --journal journal.jsonl \
         --trusted-key release=release.pub --receipt-key production=production.pub \
         --evidence qualification-a --evidence qualification-b --output published",
    )
    .unwrap();
    assert!(matches!(
        release_cmd(cli),
        ReleaseCommand::Step(step) if matches!(
            *step,
            ReleaseStepCommand::Publish(ref args) if args.evidence.len() == 2
        )
    ));

    // Porcelain `new` (ordinary, first-release, branch-prefix)
    let cli = parse_str(
        "maintain release new --registry andyl/experimental --version 2026.9.0-dev.20260929.1 \
         --images images.json --override approvals --work work --config maintainer.toml",
    )
    .unwrap();
    assert!(matches!(
        release_cmd(cli),
        ReleaseCommand::New(ref args)
            if args.registry == "andyl/experimental"
                && args.release_id.is_none()
                && args.images == Some(PathBuf::from("images.json"))
                && args.override_dir == Some(PathBuf::from("approvals"))
                && args.work == Some(PathBuf::from("work"))
                && args.config == Some(PathBuf::from("maintainer.toml"))
                && !args.first_release
                && args.source_registry.is_none()
                && !args.request_only
    ));

    let cli = parse_str(
        "maintain release new --registry andyl/experimental --version 2026.9.0-dev.20260929.1",
    )
    .unwrap();
    assert!(matches!(
        release_cmd(cli),
        ReleaseCommand::New(ref args)
            if args.registry == "andyl/experimental" && args.images.is_none()
    ));

    let cli = parse_str(
        "maintain release new --registry andyl/experimental --version 2026.9.0-dev.20260929.1 \
         --images images.json --first-release",
    )
    .unwrap();
    assert!(matches!(
        release_cmd(cli),
        ReleaseCommand::New(ref args) if args.first_release && args.source_registry.is_none()
    ));

    let cli = parse_str(
        "maintain release run --registry andyl/experimental --version 2026.9.0-dev.20260929.1 \
         --first-release",
    )
    .unwrap();
    assert!(matches!(
        release_cmd(cli),
        ReleaseCommand::Run(ref args) if args.first_release && args.source_registry.is_none()
    ));

    let cli = parse_str(
        "maintain release new --registry andyl/experimental --version 2026.9.0-dev.20260929.1 \
         --images images.json --first-release --source-registry clone --request-only",
    )
    .unwrap();
    assert!(matches!(
        release_cmd(cli),
        ReleaseCommand::New(ref args)
            if args.first_release
                && args.source_registry == Some(PathBuf::from("clone"))
                && args.request_only
    ));

    let cli = parse_str(
        "maintain release new --registry andyl/main --version 2026.10.1 --images images.json \
         --branch-prefix alice/",
    )
    .unwrap();
    assert!(matches!(
        release_cmd(cli),
        ReleaseCommand::New(ref args) if args.branch_prefix.as_deref() == Some("alice/")
    ));

    let cli = parse_str(
        "maintain release step plan --request req.json --contributor-authorization auth.json \
         --branch-prefix alice --output plan.json",
    )
    .unwrap();
    assert!(matches!(
        release_cmd(cli),
        ReleaseCommand::Step(step)
            if matches!(step.as_ref(), ReleaseStepCommand::Plan(args) if args.branch_prefix.as_deref() == Some("alice"))
    ));

    // Advance, publish, status, explain, review, fitness
    let cli =
        parse_str("maintain release advance --to production/stable --ring 2 --accept-transaction")
            .unwrap();
    assert!(matches!(
        release_cmd(cli),
        ReleaseCommand::Advance(ref args)
            if args.to == "production/stable"
                && args.ring == Some(2)
                && !args.stop_after_upload
                && args.accept_transaction
                && args.override_dir.is_none()
                && args.work.is_none()
    ));

    assert!(matches!(
        release_cmd(parse_str("maintain release advance --to staging/edge --stop-after-upload").unwrap()),
        ReleaseCommand::Advance(args) if args.stop_after_upload
    ));
    assert!(matches!(
        release_cmd(parse_str("maintain release publish --to staging/edge --work release-work").unwrap()),
        ReleaseCommand::Publish(args) if args.work == Some(PathBuf::from("release-work"))
    ));
    assert!(matches!(
        release_cmd(parse_str("maintain release status --work work").unwrap()),
        ReleaseCommand::Status(args) if args.work == Some(PathBuf::from("work"))
    ));
    assert!(matches!(
        release_cmd(parse_str("maintain release explain --to production/candidate").unwrap()),
        ReleaseCommand::Explain(args) if args.to == "production/candidate"
    ));
    assert!(matches!(
        release_cmd(parse_str("maintain release review").unwrap()),
        ReleaseCommand::Review(args) if !args.reject && args.reason.is_none()
    ));
    assert!(matches!(
        release_cmd(parse_str("maintain release review --to production/stable --phase rollout-1 --dry-run").unwrap()),
        ReleaseCommand::Review(args)
            if args.to.as_deref() == Some("production/stable")
                && args.phase.as_deref() == Some("rollout-1")
                && args.dry_run
                && !args.yes
    ));
    let rejected_review = parse_slice(&[
        "maintain",
        "release",
        "review",
        "--reject",
        "--reason",
        "container lifecycle log shows a retried stop",
    ])
    .unwrap();
    assert!(matches!(
        release_cmd(rejected_review),
        ReleaseCommand::Review(args)
            if args.reject && args.reason.as_deref() == Some("container lifecycle log shows a retried stop")
    ));

    assert!(matches!(
        release_cmd(parse_str("maintain release fitness run hub-restore --report hub-restore.json").unwrap()),
        ReleaseCommand::Fitness(ReleaseFitnessCommand::Run(args))
            if args.kind == "hub-restore" && args.report == Some(PathBuf::from("hub-restore.json"))
    ));
    assert!(matches!(
        release_cmd(parse_str("maintain release fitness status --config maintainer.toml").unwrap()),
        ReleaseCommand::Fitness(ReleaseFitnessCommand::Status(_))
    ));

    // Lifecycle & template commands
    assert!(matches!(
        release_cmd(parse_str("maintain release list --config m.toml").unwrap()),
        ReleaseCommand::List(args) if args.config == Some(PathBuf::from("m.toml"))
    ));
    assert!(matches!(
        release_cmd(parse_str("maintain release abort --reason superseded --yes").unwrap()),
        ReleaseCommand::Abort(args) if args.reason == "superseded" && args.yes
    ));
    assert!(matches!(
        release_cmd(parse_str("maintain release discard --to staging/edge --stage-revision 2 --yes").unwrap()),
        ReleaseCommand::Discard(args)
            if args.to == "staging/edge" && args.stage_revision == Some(2) && args.yes
    ));
    assert!(matches!(
        release_cmd(parse_str("maintain release retire --target qualification --to production/stable --phase staging --yes").unwrap()),
        ReleaseCommand::Retire(args)
            if args.target == ReleaseRetireTarget::Qualification
                && args.to.as_deref() == Some("production/stable")
                && args.phase.as_deref() == Some("staging")
                && args.yes
    ));
    assert!(matches!(
        release_cmd(parse_str("maintain release template images --registry andyl/main").unwrap()),
        ReleaseCommand::Template(ReleaseTemplateCommand::Images(args)) if args.registry == "andyl/main"
    ));
    assert!(matches!(
        release_cmd(parse_str(
            "maintain release template override --kind soak-and-rings --reason INC-2026-0914 \
             --release-id release-2026.9.1 --authority-id release-evidence-v1 \
             --soak-seconds 86400 --ring 32:3600 --ring 256:0"
        ).unwrap()),
        ReleaseCommand::Template(ReleaseTemplateCommand::Override(args))
            if args.kind == ReleaseOverrideTemplateKind::SoakAndRings
                && args.reason == "INC-2026-0914"
                && args.rings.len() == 2
    ));

    // Multi-party sign porcelain and step sign-share
    assert!(matches!(
        release_cmd(parse_str("maintain release sign status --work work --config maintainer.toml").unwrap()),
        ReleaseCommand::Sign(ReleaseSignCommand::Status(args))
            if args.work == Some(PathBuf::from("work"))
                && args.config == Some(PathBuf::from("maintainer.toml"))
    ));
    assert!(matches!(
        release_cmd(parse_str("maintain release sign prepare --to production/stable").unwrap()),
        ReleaseCommand::Sign(ReleaseSignCommand::Prepare(args))
            if args.to.as_deref() == Some("production/stable")
    ));
    assert!(matches!(
        release_cmd(parse_str(
            "maintain release sign contribute --request signing-request.json --key-id release-1 \
             --output share-release-1.json --dry-run --yes"
        ).unwrap()),
        ReleaseCommand::Sign(ReleaseSignCommand::Contribute(args))
            if args.request == PathBuf::from("signing-request.json")
                && args.key_id.as_deref() == Some("release-1")
                && args.output == Some(PathBuf::from("share-release-1.json"))
                && args.dry_run
                && args.yes
    ));
    assert!(matches!(
        release_cmd(parse_str("maintain release sign collect --share share-1.json --share share-2.json").unwrap()),
        ReleaseCommand::Sign(ReleaseSignCommand::Collect(args)) if args.shares.len() == 2
    ));
    assert!(matches!(
        release_cmd(parse_str(
            "maintain release step sign-share --request signing-request.json --key-id release-1 \
             --config maintainer.toml --output share-release-1.json"
        ).unwrap()),
        ReleaseCommand::Step(step) if matches!(
            step.as_ref(),
            ReleaseStepCommand::SignShare(args)
                if args.key_id == "release-1"
                    && args.request == PathBuf::from("signing-request.json")
                    && args.output == PathBuf::from("share-release-1.json")
        )
    ));

    // Unified 6-stage `run` and operational recovery commands (`halt`, `revert`, `override-emergency`)
    let run_cli = parse_slice(&[
        "maintain",
        "release",
        "run",
        "--to",
        "production/stable",
        "--no-delta-reuse",
        "--emergency-override",
        "--emergency-reason",
        "INC-2026-1001",
        "--emergency-justification",
        "critical kernel fix",
        "--yes",
    ])
    .unwrap();
    assert!(matches!(
        release_cmd(run_cli),
        ReleaseCommand::Run(args)
            if args.to.as_deref() == Some("production/stable")
                && args.no_delta_reuse
                && args.emergency_override
                && args.emergency_reason.as_deref() == Some("INC-2026-1001")
                && args.emergency_justification.as_deref() == Some("critical kernel fix")
                && args.yes
    ));

    let halt_cli = parse_slice(&[
        "maintain",
        "release",
        "halt",
        "--to",
        "production/stable",
        "--reason",
        "canary error budget exhausted",
        "--yes",
    ])
    .unwrap();
    assert!(matches!(
        release_cmd(halt_cli),
        ReleaseCommand::Halt(args)
            if args.to == "production/stable"
                && args.reason == "canary error budget exhausted"
                && args.yes
    ));

    let revert_cli = parse_str(
        "maintain release revert --bad release-2026.10.0 \
         --to-commit aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa --prepare-only",
    )
    .unwrap();
    assert!(matches!(
        release_cmd(revert_cli),
        ReleaseCommand::Revert(args)
            if args.bad == "release-2026.10.0"
                && args.to_commit == "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                && args.prepare_only
    ));

    let override_cli = parse_slice(&[
        "maintain",
        "release",
        "override-emergency",
        "--to",
        "production/stable",
        "--reason",
        "INC-2026-1002",
        "--justification",
        "urgent security patch",
        "--yes",
    ])
    .unwrap();
    assert!(matches!(
        release_cmd(override_cli),
        ReleaseCommand::OverrideEmergency(args)
            if args.to == "production/stable"
                && args.reason == "INC-2026-1002"
                && args.justification == "urgent security patch"
                && args.yes
    ));
}

#[test]
fn release_commands_parse_hub_and_tier_flags() {
    let new_cli = parse_str(
        "maintain release new --registry acme/experimental --version 2026.9.0-dev.20260929.1 \
         --hub https://hub.acme.example --tier testing",
    )
    .unwrap();
    assert!(matches!(
        release_cmd(new_cli),
        ReleaseCommand::New(args)
            if args.registry == "acme/experimental"
                && args.hub.as_deref() == Some("https://hub.acme.example")
                && args.tier.as_deref() == Some("testing")
    ));

    let run_cli = parse_str(
        "maintain release run --registry acme/experimental --version 2026.9.0-dev.20260929.1 \
         --hub https://hub.acme.example --tier testing --to production/edge",
    )
    .unwrap();
    assert!(matches!(
        release_cmd(run_cli),
        ReleaseCommand::Run(args)
            if args.hub.as_deref() == Some("https://hub.acme.example")
                && args.tier.as_deref() == Some("testing")
                && args.to.as_deref() == Some("production/edge")
    ));

    let advance_cli =
        parse_str("maintain release advance --to production/edge --hub https://hub.acme.example")
            .unwrap();
    assert!(matches!(
        release_cmd(advance_cli),
        ReleaseCommand::Advance(args)
            if args.hub.as_deref() == Some("https://hub.acme.example")
    ));

    let publish_cli =
        parse_str("maintain release publish --to production/edge --hub https://hub.acme.example")
            .unwrap();
    assert!(matches!(
        release_cmd(publish_cli),
        ReleaseCommand::Publish(args)
            if args.hub.as_deref() == Some("https://hub.acme.example")
    ));

    let step_publish_cli = parse_str(
        "maintain release step publish --to production/edge --hub https://hub.acme.example \
         --bundle bundle --journal journal.jsonl --trusted-key release=release.pub \
         --receipt-key production=production.pub --output published",
    )
    .unwrap();
    assert!(matches!(
        release_cmd(step_publish_cli),
        ReleaseCommand::Step(step) if matches!(
            step.as_ref(),
            ReleaseStepCommand::Publish(args)
                if args.hub.as_deref() == Some("https://hub.acme.example")
        )
    ));

    let contract_cli =
        parse_str("maintain release step contract --registry acme/dev --tier testing").unwrap();
    assert!(matches!(
        release_cmd(contract_cli),
        ReleaseCommand::Step(step) if matches!(
            step.as_ref(),
            ReleaseStepCommand::Contract(args)
                if args.registry == "acme/dev"
                    && args.tier.as_deref() == Some("testing")
        )
    ));

    let template_cli =
        parse_str("maintain release template images --registry acme/main --tier production")
            .unwrap();
    assert!(matches!(
        release_cmd(template_cli),
        ReleaseCommand::Template(ReleaseTemplateCommand::Images(args))
            if args.registry == "acme/main" && args.tier.as_deref() == Some("production")
    ));

    assert!(
        parse_str(
            "maintain release new --registry acme/experimental --version 2026.9.0-dev.1 --tier invalid"
        )
        .is_err(),
        "unknown --tier value must fail closed"
    );
}
