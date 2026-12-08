//! Top-level dispatch, status/inbox reporting, cached views, and option validation
//! for `aos maintain`.

use std::collections::BTreeMap;

use anyhow::{Context as _, Result};
use aos_cli_ui::output::Printer;
use aos_core::Sha256Digest;
use aos_nix::NixRunner;
use aos_package_maintenance::inventory::Classification;
use aos_package_maintenance::presentation::{
    CommandCompletion, CommandData, CommandDisposition, Diagnostic, DiagnosticSeverity,
    EffectClass, NextAction, PrimaryValue,
};
use aos_package_maintenance::workflow::TaskStatus;

use crate::options::{Cli, ColorChoice, MaintainArgs, MaintainCommand, ProgressChoice};

use super::lifecycle::{
    abandon_command, accept_command, clean_command, commit_command, diff_command, inspect_command,
    repair_command, resume_command, run_command, test_command,
};
use super::plan_cmd::{plan_command, refresh_hashes_command};
use super::pr_workflow::{
    handoff_command, observe_pr_command, prepare_pr_command, publish_pr_command,
};
use super::{
    JsonlStream, MAX_SCAN_DIAGNOSTICS, advisory, assess, completion, current_store, diagnostic,
    discovery, inventory, migrate, resolve_run, run_view_completion, state, tui,
};

/// Dispatches one recognized package maintenance command to a typed completion.
///
/// # Errors
///
/// Returns an error only when constructing an internally inconsistent
/// presentation result, which indicates a controller bug rather than an update
/// outcome.
pub async fn run(
    cli: &Cli,
    args: &MaintainArgs,
    confinement: &dyn super::confinement::ConfinementProvider,
    printer: &Printer,
) -> Result<CommandCompletion> {
    if let Some(problem) = option_conflict(cli, args) {
        return completion(
            command_name(args),
            CommandDisposition::InvalidInvocation,
            CommandData::default(),
            vec![diagnostic(
                "maintain.invalid-output-mode",
                DiagnosticSeverity::Error,
                &problem,
            )],
            Vec::new(),
            Vec::new(),
        );
    }

    let stream = JsonlStream::new(args.jsonl);
    if !matches!(
        &args.command,
        Some(
            MaintainCommand::Inventory(_)
                | MaintainCommand::Scan(_)
                | MaintainCommand::Run(_)
                | MaintainCommand::Resume(_)
                | MaintainCommand::Test(_)
        )
    ) {
        stream.emit(
            command_name(args),
            None,
            TaskStatus::Running,
            activity_label(args).unwrap_or("Resolving local maintenance state"),
            None,
            None,
        )?;
    }

    let _activity = activity_label(args).map(|label| printer.activity(label));

    match &args.command {
        None => cached_completion("home", args, None),
        Some(MaintainCommand::Inventory(command)) => {
            stream.emit(
                "inventory",
                None,
                TaskStatus::Running,
                "Evaluating package maintenance inventory",
                None,
                None,
            )?;
            let evaluated = NixRunner::new(cli.verbose, cli.quiet).and_then(|nix| {
                let envelope = inventory::evaluate(&nix, command.target.as_deref())?;
                let audited = if command.check {
                    stream.emit(
                        "inventory",
                        None,
                        TaskStatus::Running,
                        "Auditing fixed-output derivation associations",
                        None,
                        None,
                    )?;
                    inventory::audit_fixed_outputs(&nix, &envelope, command.target.as_deref())?
                } else {
                    0
                };
                let store =
                    state::StateStore::open_for_envelope(args.state_dir.as_deref(), &envelope)?;
                store.write_inventory(&envelope)?;
                Ok((envelope, audited))
            });
            match evaluated {
                Ok((envelope, audited)) => {
                    stream.emit(
                        "inventory",
                        None,
                        TaskStatus::Completed,
                        &format!(
                            "Evaluated {} maintenance units",
                            envelope.inventory.units.len()
                        ),
                        None,
                        None,
                    )?;
                    let mut values = BTreeMap::new();
                    values.insert(
                        "unitCount".to_string(),
                        envelope.inventory.units.len().to_string(),
                    );
                    values.insert(
                        "repositoryState".to_string(),
                        if envelope.content.permits_write_plan() {
                            "clean"
                        } else {
                            "dirty"
                        }
                        .to_string(),
                    );
                    if command.check {
                        values.insert("fixedOutputsAudited".to_string(), audited.to_string());
                        values.insert("inventoryCheck".to_string(), "true".to_string());
                    }
                    let digest = envelope.inventory_digest.to_string();
                    completion(
                        "inventory",
                        CommandDisposition::Success,
                        CommandData {
                            values,
                            inventory: Some(envelope),
                            ..CommandData::default()
                        },
                        Vec::new(),
                        vec![PrimaryValue {
                            name: "inventoryDigest".to_string(),
                            value: digest,
                        }],
                        Vec::new(),
                    )
                }
                Err(error) => completion(
                    "inventory",
                    CommandDisposition::OperationFailed,
                    CommandData::default(),
                    vec![diagnostic(
                        "maintain.inventory-evaluation-failed",
                        DiagnosticSeverity::Error,
                        &format!("{error:#}"),
                    )],
                    Vec::new(),
                    vec![NextAction {
                        label: "Inspect the repository and retry".to_string(),
                        argv: vec![
                            "aos".to_string(),
                            "maintain".to_string(),
                            "inventory".to_string(),
                            "--check".to_string(),
                        ],
                        reason: "inventory evaluation did not reach a verified boundary"
                            .to_string(),
                        prerequisites: vec!["resolve the reported diagnostic".to_string()],
                        effect_class: EffectClass::ReadOnly,
                        bound_context: None,
                    }],
                ),
            }
        }
        Some(MaintainCommand::Scan(command)) => {
            stream.emit(
                "inventory",
                None,
                TaskStatus::Running,
                "Evaluating package maintenance inventory",
                None,
                None,
            )?;
            let evaluated = NixRunner::new(cli.verbose, cli.quiet)
                .and_then(|nix| inventory::evaluate(&nix, command.target.as_deref()));
            let envelope = match evaluated {
                Ok(envelope) => {
                    stream.emit(
                        "inventory",
                        None,
                        TaskStatus::Completed,
                        &format!(
                            "Evaluated {} maintenance units",
                            envelope.inventory.units.len()
                        ),
                        None,
                        None,
                    )?;
                    envelope
                }
                Err(error) => {
                    return completion(
                        "scan",
                        CommandDisposition::InfrastructureUnavailable,
                        CommandData::default(),
                        vec![diagnostic(
                            "maintain.inventory-evaluation-failed",
                            DiagnosticSeverity::Error,
                            &format!("{error:#}"),
                        )],
                        Vec::new(),
                        Vec::new(),
                    );
                }
            };
            let store = state::StateStore::open_for_envelope(args.state_dir.as_deref(), &envelope)?;
            store.write_inventory(&envelope)?;
            match discovery::scan(
                &envelope,
                &store,
                command.offline,
                &command.token_env,
                command.repology_fallback,
                command.repology_limit,
                &stream,
            )
            .await
            {
                Ok(outcome) => {
                    let digest = store.write_discovery(&outcome.snapshot)?;
                    scan_completion(envelope, outcome, digest)
                }
                Err(error) => completion(
                    "scan",
                    CommandDisposition::InfrastructureUnavailable,
                    CommandData::default(),
                    vec![diagnostic(
                        "maintain.scan-failed",
                        DiagnosticSeverity::Error,
                        &format!("{error:#}"),
                    )],
                    Vec::new(),
                    Vec::new(),
                ),
            }
        }
        Some(MaintainCommand::Report(command)) => cached_completion("report", args, Some(command)),
        Some(MaintainCommand::Status(command)) => status_command(args, command),
        Some(MaintainCommand::Ui(command)) => ui_command(args, command).await,
        Some(MaintainCommand::Plan(command)) => plan_command(args, command),
        Some(MaintainCommand::RefreshHashes(command)) => {
            refresh_hashes_command(cli, command, printer).await
        }
        Some(MaintainCommand::Run(command)) => {
            run_command(cli, args, command, confinement, printer, &stream).await
        }
        Some(MaintainCommand::Resume(command)) => {
            resume_command(cli, args, command, confinement, printer, &stream).await
        }
        Some(MaintainCommand::Inspect(command)) => inspect_command(args, command),
        Some(MaintainCommand::Diff(command)) => diff_command(args, command),
        Some(MaintainCommand::Abandon(command)) => abandon_command(args, command),
        Some(MaintainCommand::Clean(command)) => clean_command(cli, args, command, printer),
        Some(MaintainCommand::Accept(command)) => {
            accept_command(cli, args, command, confinement, printer)
        }
        Some(MaintainCommand::Commit(command)) => commit_command(cli, args, command, printer),
        Some(MaintainCommand::Test(command)) => {
            test_command(args, command, confinement, printer, &stream)
        }
        Some(MaintainCommand::Repair(command)) => {
            repair_command(cli, args, command, confinement, printer, &stream).await
        }
        Some(MaintainCommand::PreparePr(command)) => prepare_pr_command(args, command),
        Some(MaintainCommand::PublishPr(command)) => {
            publish_pr_command(cli, args, command, printer).await
        }
        Some(MaintainCommand::ObservePr(command)) => observe_pr_command(args, command).await,
        Some(MaintainCommand::Handoff(command)) => handoff_command(cli, args, command, printer),
        Some(MaintainCommand::Advisory(command)) => {
            advisory::run(cli, args, command, printer).await
        }
        Some(MaintainCommand::Assess(command)) => assess::run(cli, args, command, printer).await,
        Some(MaintainCommand::Migrate(command)) => migrate::run(cli, args, command, printer),
    }
}

fn status_command(
    args: &MaintainArgs,
    command: &crate::options::MaintainStatusArgs,
) -> Result<CommandCompletion> {
    let (store, _) = current_store(args)?;
    if let Some(query) = &command.run {
        let run = resolve_run(&store, query)?;
        return run_view_completion("status", &store, run, None);
    }
    let mut runs = store.list_runs()?;
    if command.active {
        runs.retain(|run| !run.state.is_terminal());
    }
    let mut values = BTreeMap::new();
    values.insert("runCount".to_string(), runs.len().to_string());
    values.insert(
        "activeRunCount".to_string(),
        runs.iter()
            .filter(|run| !run.state.is_terminal())
            .count()
            .to_string(),
    );
    completion(
        "status",
        CommandDisposition::Success,
        CommandData {
            values,
            runs,
            ..CommandData::default()
        },
        Vec::new(),
        Vec::new(),
        Vec::new(),
    )
}

async fn ui_command(
    args: &MaintainArgs,
    command: &crate::options::MaintainUiArgs,
) -> Result<CommandCompletion> {
    let (store, _) = current_store(args)?;
    let runs = store.list_runs()?;
    let selected = command
        .run
        .as_deref()
        .map(|query| resolve_run(&store, query).map(|run| run.run_id))
        .transpose()?;
    let inventory = store.read_inventory()?;
    let discovery = store.read_discovery()?;
    let now = state::now_unix()?;
    let warning = snapshot_warning_banner(inventory.as_ref(), discovery.as_ref(), now)?;
    tui::run(runs.clone(), discovery, selected.as_ref(), warning).await?;
    completion(
        "ui",
        CommandDisposition::Success,
        CommandData {
            values: BTreeMap::from([("interactiveRendered".to_string(), "true".to_string())]),
            runs,
            ..CommandData::default()
        },
        Vec::new(),
        Vec::new(),
        Vec::new(),
    )
}

pub(super) fn snapshot_warning_banner(
    inventory: Option<&aos_package_maintenance::envelope::InventoryEnvelopeV1>,
    discovery: Option<&aos_package_maintenance::discovery::DiscoverySnapshotV1>,
    now_unix: u64,
) -> Result<Option<String>> {
    let Some(inventory) = inventory else {
        return Ok(Some(
            "No cached inventory found. Run `aos maintain inventory` and `aos maintain scan`."
                .to_string(),
        ));
    };
    let Some(snapshot) = discovery else {
        return Ok(Some(
            "No cached discovery snapshot found. Run `aos maintain scan`.".to_string(),
        ));
    };
    let inventory_digest = Sha256Digest::of_canonical(
        aos_package_maintenance::MAINTENANCE_INVENTORY_ENVELOPE_V1,
        inventory,
    )?;
    if snapshot.inventory_envelope_digest != inventory_digest {
        return Ok(Some(
            "Discovery snapshot does not match the current cached inventory digest. Run `aos maintain scan` to refresh."
                .to_string(),
        ));
    }
    if now_unix < snapshot.evaluated_at_unix
        || now_unix.saturating_sub(snapshot.evaluated_at_unix) > 24 * 60 * 60
    {
        return Ok(Some(
            "Discovery snapshot is stale (>24h old). Run `aos maintain scan` to refresh."
                .to_string(),
        ));
    }
    Ok(None)
}

fn cached_completion(
    command: &str,
    args: &MaintainArgs,
    report: Option<&crate::options::MaintainReportArgs>,
) -> Result<CommandCompletion> {
    let directory = std::env::current_dir().context("resolving current directory")?;
    let coordinates = inventory::repository_coordinates(&directory)?;
    let store = state::StateStore::open(args.state_dir.as_deref(), &coordinates)?;
    cached_completion_from_store(command, &store, report)
}

fn cached_completion_from_store(
    command: &str,
    store: &state::StateStore,
    report: Option<&crate::options::MaintainReportArgs>,
) -> Result<CommandCompletion> {
    use aos_package_maintenance::workflow::DiscoveryDecision;

    let Some(inventory) = store.read_inventory()? else {
        return completion(
            command,
            CommandDisposition::ActionRequired,
            CommandData::default(),
            vec![diagnostic(
                "maintain.inventory-not-cached",
                DiagnosticSeverity::Warning,
                "No cached maintenance inventory is available for this clone",
            )],
            Vec::new(),
            vec![NextAction {
                label: "Evaluate the maintenance inventory".to_string(),
                argv: vec![
                    "aos".to_string(),
                    "maintain".to_string(),
                    "inventory".to_string(),
                    "--check".to_string(),
                ],
                reason: "cached views never evaluate Nix implicitly".to_string(),
                prerequisites: Vec::new(),
                effect_class: EffectClass::ReadOnly,
                bound_context: None,
            }],
        );
    };
    let mut discovery = store.read_discovery()?;
    let inventory_digest = aos_core::Sha256Digest::of_canonical(
        aos_package_maintenance::MAINTENANCE_INVENTORY_ENVELOPE_V1,
        &inventory,
    )?;
    if discovery
        .as_ref()
        .is_some_and(|snapshot| snapshot.inventory_envelope_digest != inventory_digest)
    {
        discovery = None;
    }
    if let Some(snapshot) = &mut discovery {
        let now = state::now_unix()?;
        if now < snapshot.evaluated_at_unix
            || now.saturating_sub(snapshot.evaluated_at_unix) > 24 * 60 * 60
        {
            for unit in &mut snapshot.units {
                unit.decision = DiscoveryDecision::Unknown;
                for component in &mut unit.components {
                    component.decision = DiscoveryDecision::Unknown;
                    component.selected = None;
                }
            }
        }
        snapshot.units.retain(|unit| {
            let declared = inventory
                .inventory
                .units
                .iter()
                .find(|candidate| candidate.unit_id.as_str() == unit.unit_id);
            let family_matches = report
                .and_then(|selection| selection.family.as_ref())
                .is_none_or(|family| {
                    declared.is_some_and(|candidate| candidate.family.as_str() == family)
                });
            let required = declared.is_some_and(|candidate| {
                matches!(
                    candidate.classification,
                    Classification::Automatic | Classification::Assisted
                )
            });
            let state_matches = match report {
                Some(selection) if selection.outdated => {
                    unit.decision == DiscoveryDecision::UpdateAvailable
                }
                Some(selection) if selection.unknown => unit.decision == DiscoveryDecision::Unknown,
                Some(selection) if selection.advisory => !unit.advisories.is_empty(),
                Some(selection) if selection.vulnerable => unit.advisories.iter().any(|finding| {
                    finding.kind
                        == aos_package_maintenance::discovery::AdvisoryKind::VulnerableCurrent
                }),
                Some(selection) if selection.license_change => {
                    unit.advisories.iter().any(|finding| {
                        finding.kind
                            == aos_package_maintenance::discovery::AdvisoryKind::LicenseChange
                    })
                }
                Some(_) => true,
                None => {
                    matches!(
                        unit.decision,
                        DiscoveryDecision::UpdateAvailable | DiscoveryDecision::Quarantined
                    ) || (required && unit.decision == DiscoveryDecision::Unknown)
                }
            };
            family_matches && state_matches
        });
        let retained = snapshot
            .units
            .iter()
            .map(|unit| format!("{}/", unit.unit_id))
            .collect::<Vec<_>>();
        snapshot
            .observations
            .retain(|key, _| retained.iter().any(|prefix| key.starts_with(prefix)));
    }

    let mut values = BTreeMap::new();
    values.insert(
        "repositoryState".to_string(),
        if inventory.content.permits_write_plan() {
            "clean"
        } else {
            "dirty"
        }
        .to_string(),
    );
    values.insert("stateRoot".to_string(), store.root().display().to_string());
    values.insert("inventoryDigest".to_string(), inventory_digest.to_string());
    values.insert(
        "unitCount".to_string(),
        discovery
            .as_ref()
            .map_or(0, |snapshot| snapshot.units.len())
            .to_string(),
    );
    if let Some(snapshot) = &discovery {
        for (name, decision) in [
            ("current", DiscoveryDecision::Current),
            ("updateAvailable", DiscoveryDecision::UpdateAvailable),
            ("unknown", DiscoveryDecision::Unknown),
            ("quarantined", DiscoveryDecision::Quarantined),
        ] {
            values.insert(
                name.to_string(),
                snapshot
                    .units
                    .iter()
                    .filter(|unit| unit.decision == decision)
                    .count()
                    .to_string(),
            );
        }
        let advisory_count = |kind| {
            snapshot
                .units
                .iter()
                .flat_map(|unit| &unit.advisories)
                .filter(|finding| finding.kind == kind)
                .count()
                .to_string()
        };
        values.insert(
            "advisoryNewer".to_string(),
            advisory_count(aos_package_maintenance::discovery::AdvisoryKind::NewerVersion),
        );
        values.insert(
            "advisoryVulnerable".to_string(),
            advisory_count(aos_package_maintenance::discovery::AdvisoryKind::VulnerableCurrent),
        );
        values.insert(
            "advisoryLicenseChange".to_string(),
            advisory_count(aos_package_maintenance::discovery::AdvisoryKind::LicenseChange),
        );
        values.insert(
            "repologyFallbacks".to_string(),
            snapshot
                .observations
                .keys()
                .filter(|key| key.ends_with("/fallback-repology"))
                .count()
                .to_string(),
        );
    }
    let mut diagnostics = Vec::new();
    let mut actions = Vec::new();
    if discovery.is_none() {
        diagnostics.push(diagnostic(
            "maintain.discovery-not-cached",
            DiagnosticSeverity::Warning,
            "No matching discovery snapshot is cached",
        ));
        actions.push(NextAction {
            label: "Refresh upstream evidence".to_string(),
            argv: vec![
                "aos".to_string(),
                "maintain".to_string(),
                "scan".to_string(),
            ],
            reason: "reports require repository-bound upstream evidence".to_string(),
            prerequisites: Vec::new(),
            effect_class: EffectClass::ReadOnly,
            bound_context: Some(inventory_digest.to_string()),
        });
    }
    completion(
        command,
        CommandDisposition::Success,
        CommandData {
            values,
            inventory: (command == "inventory").then_some(inventory),
            discovery,
            ..CommandData::default()
        },
        diagnostics,
        Vec::new(),
        actions,
    )
}

pub(super) fn scan_completion(
    envelope: aos_package_maintenance::envelope::InventoryEnvelopeV1,
    outcome: discovery::ScanOutcome,
    digest: aos_core::Sha256Digest,
) -> Result<CommandCompletion> {
    use aos_package_maintenance::workflow::DiscoveryDecision;

    let mut counts = BTreeMap::from([
        ("current".to_string(), 0_u64),
        ("quarantined".to_string(), 0),
        ("unknown".to_string(), 0),
        ("updateAvailable".to_string(), 0),
    ]);
    for unit in &outcome.snapshot.units {
        let key = match unit.decision {
            DiscoveryDecision::Current => "current",
            DiscoveryDecision::UpdateAvailable => "updateAvailable",
            DiscoveryDecision::Unknown => "unknown",
            DiscoveryDecision::Quarantined => "quarantined",
        };
        if let Some(count) = counts.get_mut(key) {
            *count += 1;
        }
    }
    let required = outcome
        .snapshot
        .units
        .iter()
        .filter(|unit| {
            envelope.inventory.units.iter().any(|candidate| {
                candidate.unit_id.as_str() == unit.unit_id
                    && matches!(
                        candidate.classification,
                        Classification::Automatic | Classification::Assisted
                    )
            })
        })
        .fold((0_u64, 0_u64), |(unknown, quarantined), unit| {
            match unit.decision {
                DiscoveryDecision::Unknown => (unknown + 1, quarantined),
                DiscoveryDecision::Quarantined => (unknown, quarantined + 1),
                DiscoveryDecision::Current | DiscoveryDecision::UpdateAvailable => {
                    (unknown, quarantined)
                }
            }
        });
    let (disposition, clean_no_change) = if required.1 > 0 {
        (CommandDisposition::Quarantined, false)
    } else if required.0 > 0 {
        (CommandDisposition::UpstreamUnknown, false)
    } else if counts["updateAvailable"] == 0 {
        (CommandDisposition::Success, true)
    } else {
        (CommandDisposition::Success, false)
    };
    let mut values: BTreeMap<String, String> = counts
        .into_iter()
        .map(|(key, value)| (key, value.to_string()))
        .chain([
            ("requiredUnknown".to_string(), required.0.to_string()),
            ("requiredQuarantined".to_string(), required.1.to_string()),
            (
                "repologyFallbacks".to_string(),
                outcome.repology_fallbacks.to_string(),
            ),
            (
                "advisoryNewer".to_string(),
                outcome.advisory_newer.to_string(),
            ),
            (
                "advisoryVulnerable".to_string(),
                outcome.advisory_vulnerable.to_string(),
            ),
            (
                "advisoryLicenseChange".to_string(),
                outcome.advisory_license_change.to_string(),
            ),
            (
                "repositoryState".to_string(),
                if envelope.content.permits_write_plan() {
                    "clean"
                } else {
                    "dirty"
                }
                .to_string(),
            ),
        ])
        .collect();
    let (status, no_change) = if clean_no_change {
        values.insert("status".to_string(), "no_change".to_string());
        values.insert("noChange".to_string(), "true".to_string());
        (Some("no_change".to_string()), Some(true))
    } else {
        (None, None)
    };
    let diagnostics = scan_diagnostics(&outcome.warnings);
    completion(
        "scan",
        disposition,
        CommandData {
            values,
            status,
            no_change,
            inventory: Some(envelope),
            discovery: Some(outcome.snapshot),
            ..CommandData::default()
        },
        diagnostics,
        vec![PrimaryValue {
            name: "discoverySnapshotDigest".to_string(),
            value: digest.to_string(),
        }],
        Vec::new(),
    )
}

pub(super) fn scan_diagnostics(warnings: &[String]) -> Vec<Diagnostic> {
    let detail_limit = if warnings.len() > MAX_SCAN_DIAGNOSTICS {
        MAX_SCAN_DIAGNOSTICS - 1
    } else {
        warnings.len()
    };
    let mut diagnostics = warnings
        .iter()
        .take(detail_limit)
        .map(|warning| {
            diagnostic(
                "maintain.advisory-unavailable",
                DiagnosticSeverity::Warning,
                warning,
            )
        })
        .collect::<Vec<_>>();
    if warnings.len() > MAX_SCAN_DIAGNOSTICS {
        diagnostics.push(diagnostic(
            "maintain.advisory-warning-limit",
            DiagnosticSeverity::Warning,
            &format!(
                "{} additional provider warnings omitted; inspect the cached snapshot for coverage",
                warnings.len() - detail_limit
            ),
        ));
    }
    diagnostics
}

pub(super) fn command_name(args: &MaintainArgs) -> &'static str {
    match &args.command {
        None => "home",
        Some(MaintainCommand::Inventory(_)) => "inventory",
        Some(MaintainCommand::Scan(_)) => "scan",
        Some(MaintainCommand::Report(_)) => "report",
        Some(MaintainCommand::Status(_)) => "status",
        Some(MaintainCommand::Ui(_)) => "ui",
        Some(MaintainCommand::Plan(_)) => "plan",
        Some(MaintainCommand::RefreshHashes(_)) => "refresh-hashes",
        Some(MaintainCommand::Run(_)) => "run",
        Some(MaintainCommand::Resume(_)) => "resume",
        Some(MaintainCommand::Inspect(_)) => "inspect",
        Some(MaintainCommand::Diff(_)) => "diff",
        Some(MaintainCommand::Abandon(_)) => "abandon",
        Some(MaintainCommand::Clean(_)) => "clean",
        Some(MaintainCommand::Accept(_)) => "accept",
        Some(MaintainCommand::Commit(_)) => "commit",
        Some(MaintainCommand::Test(_)) => "test",
        Some(MaintainCommand::Repair(_)) => "repair",
        Some(MaintainCommand::PreparePr(_)) => "prepare-pr",
        Some(MaintainCommand::PublishPr(_)) => "publish-pr",
        Some(MaintainCommand::ObservePr(_)) => "observe-pr",
        Some(MaintainCommand::Handoff(_)) => "handoff",
        Some(MaintainCommand::Advisory(command)) => advisory::command_name(command),
        Some(MaintainCommand::Assess(command)) => assess::command_name(command),
        Some(MaintainCommand::Migrate(_)) => "migrate",
    }
}

pub(super) fn activity_label(args: &MaintainArgs) -> Option<&'static str> {
    match args.command.as_ref()? {
        MaintainCommand::Inventory(_) => Some("Evaluating package maintenance inventory"),
        MaintainCommand::Scan(_) => Some("Checking direct upstreams and advisory evidence"),
        MaintainCommand::RefreshHashes(_) => Some("Refreshing fixed-output package hashes"),
        MaintainCommand::Test(_) => Some("Running the immutable package gate plan"),
        MaintainCommand::ObservePr(_) => Some("Refreshing exact-head pull-request evidence"),
        // Interactive confirmation commands manage per-step spinners so TTY
        // `[y/N]` prompts are never overwritten by a background spinner.
        MaintainCommand::Run(_)
        | MaintainCommand::Resume(_)
        | MaintainCommand::Repair(_)
        | MaintainCommand::PublishPr(_)
        | MaintainCommand::Ui(_)
        | MaintainCommand::Report(_)
        | MaintainCommand::Status(_)
        | MaintainCommand::Plan(_)
        | MaintainCommand::Inspect(_)
        | MaintainCommand::Diff(_)
        | MaintainCommand::Abandon(_)
        | MaintainCommand::Clean(_)
        | MaintainCommand::Accept(_)
        | MaintainCommand::Commit(_)
        | MaintainCommand::PreparePr(_)
        | MaintainCommand::Handoff(_)
        | MaintainCommand::Migrate(_) => None,
        MaintainCommand::Advisory(command) => advisory::activity_label(command),
        MaintainCommand::Assess(command) => assess::activity_label(command),
    }
}

pub(super) fn option_conflict(cli: &Cli, args: &MaintainArgs) -> Option<String> {
    if cli.json && args.jsonl {
        return Some("--json cannot be combined with --jsonl".to_string());
    }
    if let Some(MaintainCommand::Report(report)) = &args.command
        && report.outdated
        && report.unknown
    {
        return Some("--outdated cannot be combined with --unknown".to_string());
    }
    if let Some(MaintainCommand::Status(status)) = &args.command
        && status.run.is_some()
        && status.active
    {
        return Some("RUN cannot be combined with --active".to_string());
    }
    let machine = cli.json || args.jsonl;
    if machine
        && matches!(
            args.command,
            Some(MaintainCommand::Diff(ref command)) if command.patch
        )
    {
        return Some("--patch cannot be combined with JSON or JSONL output".to_string());
    }
    if matches!(args.command, Some(MaintainCommand::Ui(_))) {
        use std::io::IsTerminal as _;

        if machine || args.screen_reader {
            return Some("maintain ui requires human terminal output".to_string());
        }
        if !std::io::stdin().is_terminal() || !std::io::stdout().is_terminal() {
            return Some("maintain ui requires interactive stdin and stdout terminals".to_string());
        }
    }
    if machine && !matches!(cli.progress, ProgressChoice::Auto | ProgressChoice::Off) {
        return Some("machine output requires --progress auto or --progress off".to_string());
    }
    if args.screen_reader && cli.progress == ProgressChoice::Tty {
        return Some("--screen-reader cannot be combined with --progress tty".to_string());
    }
    if args.screen_reader && cli.color == ColorChoice::Always {
        return Some("--screen-reader cannot be combined with --color always".to_string());
    }
    if std::env::var("TERM").is_ok_and(|term| term == "dumb") && cli.progress == ProgressChoice::Tty
    {
        return Some("TERM=dumb cannot be combined with --progress tty".to_string());
    }
    None
}

#[cfg(test)]
mod tests {
    use aos_package_maintenance::discovery::{
        AdvisoryFinding, AdvisoryKind, ComponentDiscovery, DiscoverySnapshotV1, UnitDiscovery,
    };
    use aos_package_maintenance::envelope::{
        ControllerIdentity, GitObjectFormat, GitObjectId, InventoryEnvelopeV1, RepositoryContent,
    };
    use aos_package_maintenance::identity::{ComponentId, FamilyId, MemberId, UnitId};
    use aos_package_maintenance::inventory::{
        Classification, Component, ComponentVersion, DiscoveryProvider, Lifecycle,
        MaintenanceInventoryV1, PackageProjection, ProjectionField, ReleasePolicy, ReleaseStrategy,
        RiskLevel, UnitPolicy, UpdateUnit, VersionProjection, VersionScheme,
    };
    use aos_package_maintenance::workflow::DiscoveryDecision;

    use super::*;
    use crate::options::{MaintainDiffArgs, MaintainReportArgs, MaintainStatusArgs};

    fn sample_envelope() -> Result<InventoryEnvelopeV1> {
        let inventory = MaintenanceInventoryV1 {
            schema: aos_package_maintenance::MAINTENANCE_INVENTORY_V1.to_string(),
            units: vec![UpdateUnit {
                unit_id: UnitId::parse("zlib-1")?,
                family: FamilyId::parse("zlib")?,
                stream: "1".to_string(),
                cohort: None,
                classification: Classification::Manual,
                package: Some(PackageProjection {
                    current_version: "1.3.1".to_string(),
                    version_projection: VersionProjection::ComponentField {
                        component: ComponentId::parse("main")?,
                        field: ProjectionField::ComparisonVersion,
                    },
                }),
                components: BTreeMap::from([(
                    ComponentId::parse("main")?,
                    Component {
                        current: ComponentVersion {
                            upstream_id: "v1.3.1".to_string(),
                            comparison_version: "1.3.1".to_string(),
                        },
                        primary: Some(DiscoveryProvider::GoReleases),
                        advisors: Vec::new(),
                        release_policy: ReleasePolicy {
                            strategy: ReleaseStrategy::LatestInSeries,
                            version_scheme: VersionScheme::Semver,
                            series_major: Some(1),
                            series_minor: None,
                            allow_prerelease: false,
                            minimum_age_days: 0,
                        },
                        sources: BTreeMap::new(),
                        security: None,
                    },
                )]),
                artifacts: BTreeMap::new(),
                owner: "pkgs/compression/zlib.nix".to_string(),
                members: vec![MemberId::parse("zlib")?],
                platforms: vec!["x86_64-linux".to_string()],
                policy: UnitPolicy {
                    lifecycle: Lifecycle::Supported,
                    risk_floor: RiskLevel::Normal,
                    successor_unit: None,
                    repair_scope: Vec::new(),
                },
                reason: Some("manual test fixture".to_string()),
                owner_unit: None,
                owner_member: None,
                review_after: None,
            }],
        };
        let inventory_digest = Sha256Digest::of_canonical(
            aos_package_maintenance::MAINTENANCE_INVENTORY_V1,
            &inventory,
        )?;
        Ok(InventoryEnvelopeV1 {
            schema: aos_package_maintenance::MAINTENANCE_INVENTORY_ENVELOPE_V1.to_string(),
            canonical_remote: "https://github.com/example/aos.git".to_string(),
            repository_root: "/tmp/aos".to_string(),
            git_common_dir: "/tmp/aos/.git".to_string(),
            content: RepositoryContent::Clean {
                commit: GitObjectId {
                    algorithm: GitObjectFormat::Sha1,
                    value: "a".repeat(40),
                },
                tree: GitObjectId {
                    algorithm: GitObjectFormat::Sha1,
                    value: "b".repeat(40),
                },
            },
            target_evaluations: vec![aos_package_maintenance::envelope::TargetEvaluation {
                target: "x86_64-linux".to_string(),
                inventory_digest,
            }],
            controller: ControllerIdentity {
                version: "0.1.0".to_string(),
                executable_digest: Sha256Digest::of_bytes(b"aos"),
                policy_digest: Sha256Digest::of_bytes(b"policy"),
            },
            inventory_digest,
            inventory,
        })
    }

    #[test]
    fn option_conflict_catches_incompatible_flag_combinations() {
        let mut cli = Cli {
            json: true,
            ..Cli::default()
        };
        let mut args = MaintainArgs {
            jsonl: true,
            ..MaintainArgs::default()
        };
        assert!(option_conflict(&cli, &args).is_some_and(|m| m.contains("--json")));

        cli.json = false;
        args.jsonl = false;
        args.command = Some(MaintainCommand::Report(MaintainReportArgs {
            outdated: true,
            unknown: true,
            advisory: false,
            vulnerable: false,
            license_change: false,
            family: None,
        }));
        assert!(option_conflict(&cli, &args).is_some_and(|m| m.contains("--outdated")));

        args.command = Some(MaintainCommand::Status(MaintainStatusArgs {
            run: Some("run-1".to_string()),
            active: true,
        }));
        assert!(option_conflict(&cli, &args).is_some_and(|m| m.contains("--active")));

        cli.json = true;
        args.command = Some(MaintainCommand::Diff(MaintainDiffArgs {
            run: "run-1".to_string(),
            semantic: false,
            patch: true,
        }));
        assert!(option_conflict(&cli, &args).is_some_and(|m| m.contains("--patch")));

        cli.json = false;
        args.command = None;
        args.screen_reader = true;
        cli.color = ColorChoice::Always;
        assert!(option_conflict(&cli, &args).is_some_and(|m| m.contains("--color always")));

        cli.color = ColorChoice::Never;
        cli.progress = ProgressChoice::Tty;
        assert!(option_conflict(&cli, &args).is_some_and(|m| m.contains("--progress tty")));

        cli.progress = ProgressChoice::Off;
        assert_eq!(option_conflict(&cli, &args), None);
    }

    #[test]
    fn cached_completion_reports_missing_inventory_and_filters_cached_inbox() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = state::StateStore::open_fixture(dir.path())?;

        // Missing cached inventory requests explicit `aos maintain inventory --check`.
        let uncached = cached_completion_from_store("home", &store, None)?;
        assert_eq!(
            uncached.result.disposition,
            CommandDisposition::ActionRequired
        );
        assert_eq!(
            uncached.result.diagnostics[0].code,
            "maintain.inventory-not-cached"
        );
        assert!(!uncached.result.next_actions.is_empty());

        let envelope = sample_envelope()?;
        store.write_inventory(&envelope)?;
        let inv_digest = Sha256Digest::of_canonical(
            aos_package_maintenance::MAINTENANCE_INVENTORY_ENVELOPE_V1,
            &envelope,
        )?;
        let now = state::now_unix()?;
        let snapshot = DiscoverySnapshotV1 {
            schema: aos_package_maintenance::DISCOVERY_SNAPSHOT_V1.to_string(),
            inventory_envelope_digest: inv_digest,
            evaluated_at_unix: now,
            units: vec![UnitDiscovery {
                unit_id: "zlib-1".to_string(),
                decision: DiscoveryDecision::UpdateAvailable,
                components: vec![ComponentDiscovery {
                    component: "main".to_string(),
                    decision: DiscoveryDecision::UpdateAvailable,
                    selected: Some(ComponentVersion {
                        upstream_id: "v1.3.2".to_string(),
                        comparison_version: "1.3.2".to_string(),
                    }),
                    rejected: Vec::new(),
                }],
                advisories: vec![AdvisoryFinding {
                    component: "main".to_string(),
                    provider: "repology".to_string(),
                    project: "zlib".to_string(),
                    kind: AdvisoryKind::VulnerableCurrent,
                    current_version: "1.3.1".to_string(),
                    candidate_versions: vec!["1.3.2".to_string()],
                    current_licenses: Vec::new(),
                    candidate_licenses: Vec::new(),
                }],
            }],
            observations: BTreeMap::new(),
        };
        store.write_discovery(&snapshot)?;

        let home = cached_completion_from_store("home", &store, None)?;
        assert_eq!(home.result.disposition, CommandDisposition::Success);
        assert_eq!(
            home.result.data.values.get("updateAvailable").map(String::as_str),
            Some("1")
        );
        assert_eq!(
            home.result.data.values.get("advisoryVulnerable").map(String::as_str),
            Some("1")
        );

        let filtered = cached_completion_from_store(
            "report",
            &store,
            Some(&MaintainReportArgs {
                outdated: false,
                unknown: false,
                advisory: false,
                vulnerable: true,
                license_change: false,
                family: Some("other".to_string()),
            }),
        )?;
        assert_eq!(
            filtered.result.data.values.get("unitCount").map(String::as_str),
            Some("0")
        );
        Ok(())
    }

    #[test]
    fn scan_diagnostics_caps_warnings_and_appends_limit_notice() {
        let warnings: Vec<String> = (0..=MAX_SCAN_DIAGNOSTICS + 5)
            .map(|i| format!("warning-{i}"))
            .collect();
        let diags = scan_diagnostics(&warnings);
        assert_eq!(diags.len(), MAX_SCAN_DIAGNOSTICS);
        assert_eq!(
            diags.last().map(|d| d.code.as_str()),
            Some("maintain.advisory-warning-limit")
        );
    }
}
