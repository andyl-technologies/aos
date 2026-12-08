//! Command-line contract for local package-maintenance automation.
//!
//! Package-maintenance subcommand definitions live once in
//! [`aos_maintain_engine::options`] behind its optional `clap` feature. This
//! module adds the outer `release` wrapper (dispatched independently to
//! [`aos_release_engine`]) and flattens all package-maintenance subcommands
//! onto `aos maintain`.

use std::path::PathBuf;

use clap::{Args, Subcommand};

#[derive(Args)]
pub struct MaintainArgs {
    #[command(subcommand)]
    pub command: Option<MaintainCommand>,

    /// Stream typed events and one terminal result as JSON Lines
    #[arg(long)]
    pub jsonl: bool,

    /// Use stable ASCII output ordered for assistive technology
    #[arg(long)]
    pub screen_reader: bool,

    /// Override the repository-bound durable maintenance state root
    #[arg(long, value_name = "PATH")]
    pub state_dir: Option<PathBuf>,

    /// Branch namespace prefix for managed update branches (e.g. `alice/`)
    #[arg(long, env = "AOS_BRANCH_PREFIX", value_name = "PREFIX", global = true)]
    pub branch_prefix: Option<String>,
}

#[derive(Subcommand)]
pub enum MaintainCommand {
    /// Plan, build, verify, and publish canonical AOS releases
    Release {
        #[command(subcommand)]
        command: Box<super::ReleaseCommand>,
    },
    #[command(flatten)]
    Package(Box<aos_maintain_engine::options::MaintainCommand>),
}

#[cfg(test)]
mod tests {
    use aos_maintain_engine::options::{
        MaintainAgentMode, MaintainCommand as EngineMaintainCommand, MaintainMigrateRisk,
    };
    use clap::{CommandFactory as _, Parser as _};

    use super::*;
    use crate::cli::{Cli, Commands};

    #[test]
    fn clap_command_tree_passes_debug_assert() {
        Cli::command().debug_assert();
    }

    #[test]
    fn parses_inventory_check_with_an_explicit_target() {
        let cli = Cli::try_parse_from([
            "aos",
            "maintain",
            "inventory",
            "--check",
            "--target",
            "aarch64-linux",
        ])
        .expect("maintenance inventory arguments should parse");

        let Commands::Maintain(args) = cli.command else {
            panic!("expected maintain command");
        };
        let Some(MaintainCommand::Package(command)) = args.command else {
            panic!("expected package maintenance command");
        };
        let EngineMaintainCommand::Inventory(inventory) = *command else {
            panic!("expected inventory command");
        };
        assert!(inventory.check);
        assert_eq!(inventory.target.as_deref(), Some("aarch64-linux"));
    }

    #[test]
    fn run_requires_exactly_one_unit_or_plan() {
        assert!(Cli::try_parse_from(["aos", "maintain", "run"]).is_err());
        assert!(
            Cli::try_parse_from(["aos", "maintain", "run", "zlib-1", "--plan", "plan-fixture"])
                .is_err()
        );
        assert!(
            Cli::try_parse_from([
                "aos",
                "maintain",
                "run",
                "--plan",
                "plan-fixture",
                "--until",
                "worktree-ready"
            ])
            .is_ok()
        );
        assert!(
            Cli::try_parse_from(["aos", "maintain", "run", "--campaign", "llvm-suite"]).is_ok()
        );
        let confirmed = Cli::try_parse_from([
            "aos",
            "maintain",
            "run",
            "--plan",
            "plan-fixture",
            "--confirm-plan",
            "sha256:fixture",
        ])
        .expect("plan confirmation should parse");
        let Commands::Maintain(args) = confirmed.command else {
            panic!("expected maintain command");
        };
        let Some(MaintainCommand::Package(command)) = args.command else {
            panic!("expected package maintenance command");
        };
        let EngineMaintainCommand::Run(run) = *command else {
            panic!("expected run command");
        };
        assert_eq!(run.confirm_plan.as_deref(), Some("sha256:fixture"));
        assert!(
            Cli::try_parse_from([
                "aos",
                "maintain",
                "run",
                "zlib-1",
                "--campaign",
                "llvm-suite",
            ])
            .is_err()
        );
    }

    #[test]
    fn plan_accepts_complete_component_selectors_and_diff_modes_conflict() {
        assert!(
            Cli::try_parse_from(["aos", "maintain", "plan", "--campaign", "llvm-suite"]).is_ok()
        );
        assert!(
            Cli::try_parse_from([
                "aos",
                "maintain",
                "plan",
                "--campaign",
                "llvm-suite",
                "--target",
                "20.1.0",
            ])
            .is_err()
        );
        assert!(
            Cli::try_parse_from([
                "aos",
                "maintain",
                "plan",
                "compound-1",
                "--component",
                "server=v1",
                "--component",
                "client=v2",
            ])
            .is_ok()
        );
        assert!(
            Cli::try_parse_from([
                "aos",
                "maintain",
                "plan",
                "compound-1",
                "--target",
                "1.2.3",
                "--component",
                "main=1.2.3",
            ])
            .is_err()
        );
        assert!(
            Cli::try_parse_from([
                "aos",
                "maintain",
                "diff",
                "run-example",
                "--semantic",
                "--patch",
            ])
            .is_err()
        );
    }

    #[test]
    fn repair_defaults_to_no_agent_and_requires_an_explicit_local_adapter() {
        let cli = Cli::try_parse_from(["aos", "maintain", "repair", "run-fixture"])
            .expect("no-agent repair should parse");
        let Commands::Maintain(args) = cli.command else {
            panic!("expected maintain command");
        };
        let Some(MaintainCommand::Package(command)) = args.command else {
            panic!("expected package maintenance command");
        };
        let EngineMaintainCommand::Repair(repair) = *command else {
            panic!("expected repair command");
        };
        assert_eq!(repair.agent, MaintainAgentMode::None);
        assert!(repair.adapter.is_none());

        assert!(
            Cli::try_parse_from([
                "aos",
                "maintain",
                "repair",
                "run-fixture",
                "--agent",
                "local"
            ])
            .is_err()
        );
        assert!(
            Cli::try_parse_from([
                "aos",
                "maintain",
                "repair",
                "run-fixture",
                "--agent",
                "local",
                "--adapter",
                "/nix/store/adapter"
            ])
            .is_ok()
        );
    }

    #[test]
    fn worktree_adoption_is_an_explicit_accept_mode() {
        assert!(
            Cli::try_parse_from([
                "aos",
                "maintain",
                "accept",
                "run-fixture",
                "--adopt-worktree",
                "--confirm",
                "sha256-fixture",
            ])
            .is_ok()
        );
    }

    #[test]
    fn remote_effects_require_specific_confirmation_inputs() {
        assert!(
            Cli::try_parse_from([
                "aos",
                "maintain",
                "publish-pr",
                "run-fixture",
                "--expected-remote-head",
                "absent"
            ])
            .is_ok()
        );
        assert!(Cli::try_parse_from(["aos", "maintain", "publish-pr", "run-fixture"]).is_err());
        assert!(
            Cli::try_parse_from([
                "aos",
                "maintain",
                "observe-pr",
                "run-fixture",
                "--authorization-check",
                "contributor-authorization"
            ])
            .is_ok()
        );
        assert!(Cli::try_parse_from(["aos", "maintain", "observe-pr", "run-fixture"]).is_ok());
    }

    #[test]
    fn branch_prefix_and_expedite_plan_options_parse_and_validate_pairs() {
        let cli = Cli::try_parse_from([
            "aos",
            "maintain",
            "--branch-prefix",
            "alice/",
            "plan",
            "zlib-1",
            "--expedite",
            "--reason",
            "CVE-2026-0001 remote DoS",
        ])
        .expect("branch prefix and expedited plan should parse");
        let Commands::Maintain(args) = cli.command else {
            panic!("expected maintain command");
        };
        assert_eq!(args.branch_prefix.as_deref(), Some("alice/"));
        let Some(MaintainCommand::Package(command)) = args.command else {
            panic!("expected package maintenance command");
        };
        let EngineMaintainCommand::Plan(plan) = *command else {
            panic!("expected plan command");
        };
        assert!(plan.expedite);
        assert_eq!(plan.reason.as_deref(), Some("CVE-2026-0001 remote DoS"));

        // `--expedite` and `--reason` must be paired.
        assert!(Cli::try_parse_from(["aos", "maintain", "plan", "zlib-1", "--expedite"]).is_err());
        assert!(
            Cli::try_parse_from([
                "aos",
                "maintain",
                "plan",
                "zlib-1",
                "--reason",
                "CVE-2026-0001"
            ])
            .is_err()
        );
    }

    #[test]
    fn advisory_subcommands_parse_cleanly() {
        assert!(
            Cli::try_parse_from([
                "aos",
                "maintain",
                "advisory",
                "status",
                "--today",
                "2026-10-22"
            ])
            .is_ok()
        );
        assert!(
            Cli::try_parse_from([
                "aos",
                "maintain",
                "advisory",
                "check",
                "--offline",
                "--today",
                "2026-10-22"
            ])
            .is_ok()
        );
        assert!(
            Cli::try_parse_from([
                "aos",
                "maintain",
                "advisory",
                "refresh-inventory",
                "--check"
            ])
            .is_ok()
        );
        assert!(
            Cli::try_parse_from([
                "aos",
                "maintain",
                "advisory",
                "generate-disposition",
                "--plan",
                "plan.json",
                "--sbom",
                "sbom.spdx.json",
                "--output",
                "advisory-disposition.json",
                "--osv-report",
                "osv.json",
                "--allow-unresolved"
            ])
            .is_ok()
        );
        assert!(
            Cli::try_parse_from([
                "aos",
                "maintain",
                "advisory",
                "verify-disposition",
                "--plan",
                "plan.json",
                "--sbom",
                "sbom.spdx.json",
                "--disposition",
                "advisory-disposition.json"
            ])
            .is_ok()
        );
        assert!(
            Cli::try_parse_from([
                "aos",
                "maintain",
                "advisory",
                "scan",
                "--sbom",
                "sbom.spdx.json",
                "--live",
                "--osv-url",
                "http://127.0.0.1:8080",
                "--ghsa",
                "--output",
                "osv-report.json"
            ])
            .is_ok()
        );
        assert!(Cli::try_parse_from(["aos", "maintain", "advisory", "scan"]).is_ok());
        assert!(
            Cli::try_parse_from([
                "aos",
                "maintain",
                "advisory",
                "scan",
                "--osv-url",
                "https://api.osv.dev"
            ])
            .is_err()
        );
        assert!(
            Cli::try_parse_from([
                "aos",
                "maintain",
                "advisory",
                "generate-disposition",
                "--plan",
                "plan.json",
                "--sbom",
                "sbom.spdx.json",
                "--output",
                "advisory-disposition.json",
                "--live",
                "--osv-url",
                "http://127.0.0.1:8080"
            ])
            .is_ok()
        );
        assert!(
            Cli::try_parse_from([
                "aos",
                "maintain",
                "advisory",
                "refresh-snapshot",
                "--today",
                "2026-10-25",
                "--rustsec-rev",
                "640bf5a9f06e66d8721e8772766531fe77c8630d",
                "--check"
            ])
            .is_ok()
        );
    }

    #[test]
    fn migrate_subcommand_parses_targets_and_rejects_conflicting_modes() {
        let cli = Cli::try_parse_from([
            "aos",
            "maintain",
            "migrate",
            "openssl",
            "pkgs/tools/curl.nix",
            "--write",
            "--risk",
            "critical",
            "--series",
            "4",
            "--repology",
            "openssl",
        ])
        .expect("migrate invocation should parse");
        let Commands::Maintain(args) = cli.command else {
            panic!("expected maintain command");
        };
        let Some(MaintainCommand::Package(command)) = args.command else {
            panic!("expected package maintenance command");
        };
        let EngineMaintainCommand::Migrate(migrate) = *command else {
            panic!("expected migrate command");
        };
        assert_eq!(migrate.targets, vec!["openssl", "pkgs/tools/curl.nix"]);
        assert!(migrate.write);
        assert!(!migrate.check);
        assert_eq!(migrate.risk, Some(MaintainMigrateRisk::Critical));
        assert_eq!(migrate.series.as_deref(), Some("4"));
        assert_eq!(migrate.repology.as_deref(), Some("openssl"));

        assert!(Cli::try_parse_from(["aos", "maintain", "migrate"]).is_err());
        assert!(
            Cli::try_parse_from([
                "aos", "maintain", "migrate", "openssl", "--write", "--check"
            ])
            .is_err()
        );
    }

    #[test]
    fn assess_subcommands_parse_cleanly() {
        assert!(
            Cli::try_parse_from([
                "aos",
                "maintain",
                "assess",
                "run",
                "--unit",
                "zlib-1",
                "--profile",
                "updates,vulnerabilities",
                "--fail-on",
                "vulnerabilities,coverage",
                "--min-severity",
                "high",
                "--offline",
                "--export-bundle",
                "bundle.json",
                "--export-intent",
                "intent.json",
            ])
            .is_ok()
        );
        assert!(
            Cli::try_parse_from([
                "aos",
                "maintain",
                "assess",
                "reproduce",
                "--bundle",
                "bundle.json",
                "--fail-on",
                "vulnerabilities",
            ])
            .is_ok()
        );
        assert!(Cli::try_parse_from(["aos", "maintain", "assess", "status"]).is_ok());
    }
}
