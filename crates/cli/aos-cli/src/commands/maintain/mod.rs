//! Thin CLI adapter bridging `aos maintain` Clap arguments and the local
//! Linux confinement backend (`confinement.rs`) to [`aos_maintain_engine`].

mod confinement;

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus};

use anyhow::Result;
use aos_cli_ui::output::Printer;
use aos_maintain_engine::confinement::{
    ConfinementBackend, ConfinementProfile, ConfinementProvider,
};
use aos_maintain_engine::options as engine;
use aos_package_maintenance::presentation::CommandCompletion;
use aos_package_maintenance::run::ConfinementEvidence;

use crate::cli::{
    Cli, ColorChoice, MaintainAdvisoryCommand, MaintainAgentMode, MaintainArgs,
    MaintainAssessCommand, MaintainCommand, MaintainMigrateRisk, MaintainRunUntil, ProgressChoice,
};

struct LocalConfinementBackend(confinement::Backend);

impl ConfinementBackend for LocalConfinementBackend {
    fn command(
        &self,
        executable: &Path,
        arguments: &[OsString],
        read_only: &[PathBuf],
        read_write: &[PathBuf],
        allow_nix_daemon: bool,
        profile: ConfinementProfile,
    ) -> Result<(Command, ConfinementEvidence)> {
        let limits = match profile {
            ConfinementProfile::Gates => confinement::ResourceLimits::gates(),
            ConfinementProfile::Agent => confinement::ResourceLimits::agent(),
        };
        self.0.command(
            executable,
            arguments,
            read_only,
            read_write,
            allow_nix_daemon,
            limits,
        )
    }
}

struct LocalConfinementProvider;

impl ConfinementProvider for LocalConfinementProvider {
    fn detect(&self) -> Result<Box<dyn ConfinementBackend>> {
        let backend = confinement::Backend::detect()?;
        Ok(Box::new(LocalConfinementBackend(backend)))
    }

    fn wait_with_timeout(&self, child: &mut Child, wall_seconds: u64) -> Result<(ExitStatus, bool)> {
        confinement::wait_with_timeout(child, wall_seconds)
    }
}

/// Dispatches one recognized maintenance command to a typed completion.
///
/// # Errors
///
/// Returns an error only when constructing an internally inconsistent
/// presentation contract or when a release command is misrouted.
pub async fn run(cli: &Cli, args: &MaintainArgs, printer: &Printer) -> Result<CommandCompletion> {
    if matches!(args.command, Some(MaintainCommand::Release { .. })) {
        anyhow::bail!("release commands must use the independent release dispatcher");
    }
    let engine_cli = to_engine_cli(cli);
    let engine_args = to_engine_args(args)?;
    aos_maintain_engine::run(&engine_cli, &engine_args, &LocalConfinementProvider, printer).await
}

/// Renders one typed maintenance command completion to standard output/error.
///
/// # Errors
///
/// Returns an error when serializing or writing the output fails.
pub fn render(
    cli: &Cli,
    args: &MaintainArgs,
    completion: &CommandCompletion,
    printer: &Printer,
) -> Result<()> {
    let engine_cli = to_engine_cli(cli);
    let engine_args = to_engine_args(args)?;
    aos_maintain_engine::render(&engine_cli, &engine_args, completion, printer)
}

/// Constructs the typed completion emitted after an interactive interruption.
///
/// # Errors
///
/// Returns an error only when constructing the presentation contract fails.
pub fn interrupted(command: &str) -> Result<CommandCompletion> {
    aos_maintain_engine::interrupted(command)
}

fn to_engine_cli(cli: &Cli) -> engine::Cli {
    engine::Cli {
        json: cli.json,
        verbose: cli.verbose,
        quiet: cli.quiet,
        color: match cli.color {
            ColorChoice::Auto => engine::ColorChoice::Auto,
            ColorChoice::Always => engine::ColorChoice::Always,
            ColorChoice::Never => engine::ColorChoice::Never,
        },
        progress: match cli.progress {
            ProgressChoice::Auto => engine::ProgressChoice::Auto,
            ProgressChoice::Tty => engine::ProgressChoice::Tty,
            ProgressChoice::Plain => engine::ProgressChoice::Plain,
            ProgressChoice::Off => engine::ProgressChoice::Off,
        },
    }
}

fn to_engine_until(until: MaintainRunUntil) -> engine::MaintainRunUntil {
    match until {
        MaintainRunUntil::WorktreeReady => engine::MaintainRunUntil::WorktreeReady,
        MaintainRunUntil::Materialized => engine::MaintainRunUntil::Materialized,
        MaintainRunUntil::PolicyValid => engine::MaintainRunUntil::PolicyValid,
        MaintainRunUntil::QuickGated => engine::MaintainRunUntil::QuickGated,
    }
}

fn to_engine_args(args: &MaintainArgs) -> Result<engine::MaintainArgs> {
    let command = match &args.command {
        None => None,
        Some(MaintainCommand::Release { .. }) => {
            anyhow::bail!("release commands must use the independent release dispatcher");
        }
        Some(MaintainCommand::Inventory(sub)) => {
            Some(engine::MaintainCommand::Inventory(engine::MaintainInventoryArgs {
                check: sub.check,
                target: sub.target.clone(),
            }))
        }
        Some(MaintainCommand::Scan(sub)) => {
            Some(engine::MaintainCommand::Scan(engine::MaintainScanArgs {
                offline: sub.offline,
                target: sub.target.clone(),
                token_env: sub.token_env.clone(),
                repology_fallback: sub.repology_fallback,
                repology_limit: sub.repology_limit,
            }))
        }
        Some(MaintainCommand::Report(sub)) => {
            Some(engine::MaintainCommand::Report(engine::MaintainReportArgs {
                outdated: sub.outdated,
                unknown: sub.unknown,
                advisory: sub.advisory,
                vulnerable: sub.vulnerable,
                license_change: sub.license_change,
                family: sub.family.clone(),
            }))
        }
        Some(MaintainCommand::Status(sub)) => {
            Some(engine::MaintainCommand::Status(engine::MaintainStatusArgs {
                run: sub.run.clone(),
                active: sub.active,
            }))
        }
        Some(MaintainCommand::Ui(sub)) => {
            Some(engine::MaintainCommand::Ui(engine::MaintainUiArgs {
                run: sub.run.clone(),
            }))
        }
        Some(MaintainCommand::Plan(sub)) => {
            Some(engine::MaintainCommand::Plan(engine::MaintainPlanArgs {
                unit: sub.unit.clone(),
                campaign: sub.campaign.clone(),
                target: sub.target.clone(),
                component: sub.component.clone(),
                expedite: sub.expedite,
                reason: sub.reason.clone(),
            }))
        }
        Some(MaintainCommand::RefreshHashes(sub)) => Some(
            engine::MaintainCommand::RefreshHashes(engine::MaintainRefreshHashesArgs {
                unit: sub.unit.clone(),
                target: sub.target.clone(),
                check: sub.check,
            }),
        ),
        Some(MaintainCommand::Run(sub)) => {
            Some(engine::MaintainCommand::Run(engine::MaintainRunArgs {
                unit: sub.unit.clone(),
                campaign: sub.campaign.clone(),
                plan: sub.plan.clone(),
                confirm_plan: sub.confirm_plan.clone(),
                until: to_engine_until(sub.until),
                worktree: sub.worktree.clone(),
            }))
        }
        Some(MaintainCommand::Resume(sub)) => {
            Some(engine::MaintainCommand::Resume(engine::MaintainResumeArgs {
                run: sub.run.clone(),
                until: to_engine_until(sub.until),
            }))
        }
        Some(MaintainCommand::Inspect(sub)) => {
            Some(engine::MaintainCommand::Inspect(engine::MaintainInspectArgs {
                run: sub.run.clone(),
                plan: sub.plan.clone(),
                failure: sub.failure,
                log: sub.log.clone(),
                log_file: sub.log_file.clone(),
            }))
        }
        Some(MaintainCommand::Diff(sub)) => {
            Some(engine::MaintainCommand::Diff(engine::MaintainDiffArgs {
                run: sub.run.clone(),
                semantic: sub.semantic,
                patch: sub.patch,
            }))
        }
        Some(MaintainCommand::Abandon(sub)) => {
            Some(engine::MaintainCommand::Abandon(engine::MaintainRunIdentityArgs {
                run: sub.run.clone(),
            }))
        }
        Some(MaintainCommand::Clean(sub)) => {
            Some(engine::MaintainCommand::Clean(engine::MaintainCleanArgs {
                run: sub.run.clone(),
                confirm: sub.confirm.clone(),
            }))
        }
        Some(MaintainCommand::Accept(sub)) => {
            Some(engine::MaintainCommand::Accept(engine::MaintainAcceptArgs {
                run: sub.run.clone(),
                confirm: sub.confirm.clone(),
                adopt_worktree: sub.adopt_worktree,
            }))
        }
        Some(MaintainCommand::Commit(sub)) => {
            Some(engine::MaintainCommand::Commit(engine::MaintainCommitArgs {
                run: sub.run.clone(),
                confirm: sub.confirm.clone(),
            }))
        }
        Some(MaintainCommand::Test(sub)) => {
            Some(engine::MaintainCommand::Test(engine::MaintainTestArgs {
                run: sub.run.clone(),
                quick: sub.quick,
                final_gate: sub.final_gate,
            }))
        }
        Some(MaintainCommand::Repair(sub)) => {
            Some(engine::MaintainCommand::Repair(engine::MaintainRepairArgs {
                run: sub.run.clone(),
                agent: match sub.agent {
                    MaintainAgentMode::None => engine::MaintainAgentMode::None,
                    MaintainAgentMode::Local => engine::MaintainAgentMode::Local,
                },
                adapter: sub.adapter.clone(),
                confirm: sub.confirm.clone(),
            }))
        }
        Some(MaintainCommand::PreparePr(sub)) => Some(engine::MaintainCommand::PreparePr(
            engine::MaintainRunIdentityArgs {
                run: sub.run.clone(),
            },
        )),
        Some(MaintainCommand::PublishPr(sub)) => Some(engine::MaintainCommand::PublishPr(
            engine::MaintainPublishPrArgs {
                run: sub.run.clone(),
                expected_remote_head: sub.expected_remote_head.clone(),
                confirm: sub.confirm.clone(),
                token_env: sub.token_env.clone(),
            },
        )),
        Some(MaintainCommand::ObservePr(sub)) => Some(engine::MaintainCommand::ObservePr(
            engine::MaintainObservePrArgs {
                run: sub.run.clone(),
                authorization_check: sub.authorization_check.clone(),
                token_env: sub.token_env.clone(),
            },
        )),
        Some(MaintainCommand::Handoff(sub)) => {
            Some(engine::MaintainCommand::Handoff(engine::MaintainHandoffArgs {
                run: sub.run.clone(),
                confirm: sub.confirm.clone(),
            }))
        }
        Some(MaintainCommand::Advisory(sub)) => Some(engine::MaintainCommand::Advisory(Box::new(
            engine::MaintainAdvisoryArgs {
                command: match &sub.command {
                    MaintainAdvisoryCommand::Status(inner) => {
                        engine::MaintainAdvisoryCommand::Status(
                            engine::MaintainAdvisoryStatusArgs {
                                today: inner.today.clone(),
                            },
                        )
                    }
                    MaintainAdvisoryCommand::Check(inner) => {
                        engine::MaintainAdvisoryCommand::Check(engine::MaintainAdvisoryCheckArgs {
                            today: inner.today.clone(),
                            offline: inner.offline,
                        })
                    }
                    MaintainAdvisoryCommand::Scan(inner) => {
                        engine::MaintainAdvisoryCommand::Scan(engine::MaintainAdvisoryScanArgs {
                            sbom: inner.sbom.clone(),
                            live: inner.live,
                            osv_url: inner.osv_url.clone(),
                            ghsa: inner.ghsa,
                            ghsa_url: inner.ghsa_url.clone(),
                            token_env: inner.token_env.clone(),
                            osv_report: inner.osv_report.clone(),
                            output: inner.output.clone(),
                            today: inner.today.clone(),
                        })
                    }
                    MaintainAdvisoryCommand::RefreshInventory(inner) => {
                        engine::MaintainAdvisoryCommand::RefreshInventory(
                            engine::MaintainAdvisoryRefreshInventoryArgs { check: inner.check },
                        )
                    }
                    MaintainAdvisoryCommand::RefreshSnapshot(inner) => {
                        engine::MaintainAdvisoryCommand::RefreshSnapshot(
                            engine::MaintainAdvisoryRefreshSnapshotArgs {
                                today: inner.today.clone(),
                                rustsec_rev: inner.rustsec_rev.clone(),
                                maximum_age_days: inner.maximum_age_days,
                                check: inner.check,
                            },
                        )
                    }
                    MaintainAdvisoryCommand::GenerateDisposition(inner) => {
                        engine::MaintainAdvisoryCommand::GenerateDisposition(
                            engine::MaintainAdvisoryGenerateDispositionArgs {
                                plan: inner.plan.clone(),
                                sbom: inner.sbom.clone(),
                                output: inner.output.clone(),
                                today: inner.today.clone(),
                                osv_report: inner.osv_report.clone(),
                                live: inner.live,
                                osv_url: inner.osv_url.clone(),
                                ghsa: inner.ghsa,
                                ghsa_url: inner.ghsa_url.clone(),
                                token_env: inner.token_env.clone(),
                                allow_unresolved: inner.allow_unresolved,
                                authority: inner.authority.clone(),
                            },
                        )
                    }
                    MaintainAdvisoryCommand::VerifyDisposition(inner) => {
                        engine::MaintainAdvisoryCommand::VerifyDisposition(
                            engine::MaintainAdvisoryVerifyDispositionArgs {
                                plan: inner.plan.clone(),
                                sbom: inner.sbom.clone(),
                                disposition: inner.disposition.clone(),
                            },
                        )
                    }
                },
            },
        ))),
        Some(MaintainCommand::Migrate(sub)) => {
            Some(engine::MaintainCommand::Migrate(engine::MaintainMigrateArgs {
                targets: sub.targets.clone(),
                write: sub.write,
                check: sub.check,
                risk: sub.risk.map(|risk| match risk {
                    MaintainMigrateRisk::Low => engine::MaintainMigrateRisk::Low,
                    MaintainMigrateRisk::Normal => engine::MaintainMigrateRisk::Normal,
                    MaintainMigrateRisk::High => engine::MaintainMigrateRisk::High,
                    MaintainMigrateRisk::Critical => engine::MaintainMigrateRisk::Critical,
                }),
                series: sub.series.clone(),
                repology: sub.repology.clone(),
            }))
        }
        Some(MaintainCommand::Assess(sub)) => {
            Some(engine::MaintainCommand::Assess(engine::MaintainAssessArgs {
                command: match &sub.command {
                    MaintainAssessCommand::Run(cmd) => {
                        engine::MaintainAssessCommand::Run(engine::MaintainAssessRunArgs {
                            units: cmd.units.clone(),
                            profile: cmd.profile.clone(),
                            fail_on: cmd.fail_on.clone(),
                            min_severity: cmd.min_severity.clone(),
                            offline: cmd.offline,
                            freshness_seconds: cmd.freshness_seconds,
                            target: cmd.target.clone(),
                            token_env: cmd.token_env.clone(),
                            osv_url: cmd.osv_url.clone(),
                            nvd_url: cmd.nvd_url.clone(),
                            kev_url: cmd.kev_url.clone(),
                            export_bundle: cmd.export_bundle.clone(),
                            export_intent: cmd.export_intent.clone(),
                        })
                    }
                    MaintainAssessCommand::Reproduce(cmd) => {
                        engine::MaintainAssessCommand::Reproduce(
                            engine::MaintainAssessReproduceArgs {
                                bundle: cmd.bundle.clone(),
                                fail_on: cmd.fail_on.clone(),
                                min_severity: cmd.min_severity.clone(),
                            },
                        )
                    }
                    MaintainAssessCommand::Status(cmd) => {
                        engine::MaintainAssessCommand::Status(engine::MaintainAssessStatusArgs {
                            units: cmd.units.clone(),
                        })
                    }
                },
            }))
        }
    };

    Ok(engine::MaintainArgs {
        command,
        jsonl: args.jsonl,
        screen_reader: args.screen_reader,
        state_dir: args.state_dir.clone(),
        branch_prefix: args.branch_prefix.clone(),
    })
}
#[cfg(test)]
mod tests {
    use aos_cli_ui::output::Printer;
    use aos_package_maintenance::presentation::CommandDisposition;
    use clap::Parser as _;

    use super::*;
    use crate::cli::{Cli, Commands};

    #[tokio::test]
    async fn accepts_both_machine_formats_for_typed_invocation_diagnostics() {
        let cli = Cli::try_parse_from(["aos", "maintain", "--json", "--jsonl"])
            .expect("recognized maintenance invocations must reach typed diagnostics");
        let Commands::Maintain(args) = &cli.command else {
            panic!("expected maintain command");
        };
        let printer = Printer::new(0, false, true);
        let completion = run(&cli, args, &printer)
            .await
            .expect("output-mode conflict should produce a valid completion");

        assert_eq!(
            completion.result.disposition,
            CommandDisposition::InvalidInvocation
        );
        assert_eq!(completion.exit_code(), 2);
    }
}
