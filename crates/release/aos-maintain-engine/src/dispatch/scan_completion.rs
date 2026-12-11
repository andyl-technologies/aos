//! Inventory evaluation and upstream discovery scan execution and completion builders.

use std::collections::BTreeMap;

use anyhow::Result;
use aos_nix::NixRunner;
use aos_package_maintenance::inventory::Classification;
use aos_package_maintenance::presentation::{
    CommandCompletion, CommandData, CommandDisposition, Diagnostic, DiagnosticSeverity,
    EffectClass, NextAction, PrimaryValue,
};
use aos_package_maintenance::workflow::{DiscoveryDecision, TaskStatus};

use crate::options::{Cli, MaintainArgs, MaintainInventoryArgs, MaintainScanArgs};

use super::super::{
    JsonlStream, MAX_SCAN_DIAGNOSTICS, completion, diagnostic, discovery, inventory, state,
};

pub(super) fn run_inventory_command(
    cli: &Cli,
    args: &MaintainArgs,
    command: &MaintainInventoryArgs,
    stream: &JsonlStream,
) -> Result<CommandCompletion> {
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
        let store = state::StateStore::open_for_envelope(args.state_dir.as_deref(), &envelope)?;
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
                reason: "inventory evaluation did not reach a verified boundary".to_string(),
                prerequisites: vec!["resolve the reported diagnostic".to_string()],
                effect_class: EffectClass::ReadOnly,
                bound_context: None,
            }],
        ),
    }
}

pub(super) async fn run_scan_command(
    cli: &Cli,
    args: &MaintainArgs,
    command: &MaintainScanArgs,
    stream: &JsonlStream,
) -> Result<CommandCompletion> {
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
        stream,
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

pub(in super::super) fn scan_completion(
    envelope: aos_package_maintenance::envelope::InventoryEnvelopeV1,
    outcome: discovery::ScanOutcome,
    digest: aos_core::Sha256Digest,
) -> Result<CommandCompletion> {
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

pub(in super::super) fn scan_diagnostics(warnings: &[String]) -> Vec<Diagnostic> {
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
