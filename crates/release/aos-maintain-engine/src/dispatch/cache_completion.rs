//! Cached inbox, report filtering, and discovery freshness banners.
//!
//! Reads repository-bound cached inventory and discovery projections without
//! implicitly evaluating Nix, applies report filters and 24-hour staleness
//! degradation, and renders freshness warning banners for the interactive UI.

use std::collections::BTreeMap;

use anyhow::{Context as _, Result};
use aos_core::Sha256Digest;
use aos_package_maintenance::inventory::Classification;
use aos_package_maintenance::presentation::{
    CommandCompletion, CommandData, CommandDisposition, DiagnosticSeverity, EffectClass, NextAction,
};
use aos_package_maintenance::workflow::DiscoveryDecision;

use crate::options::{MaintainArgs, MaintainReportArgs};

use super::super::{completion, diagnostic, inventory, state};

pub(in super::super) fn snapshot_warning_banner(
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

pub(super) fn cached_completion(
    command: &str,
    args: &MaintainArgs,
    report: Option<&MaintainReportArgs>,
) -> Result<CommandCompletion> {
    let directory = std::env::current_dir().context("resolving current directory")?;
    let coordinates = inventory::repository_coordinates(&directory)?;
    let store = state::StateStore::open(args.state_dir.as_deref(), &coordinates)?;
    cached_completion_from_store(command, &store, report)
}

pub(super) fn cached_completion_from_store(
    command: &str,
    store: &state::StateStore,
    report: Option<&MaintainReportArgs>,
) -> Result<CommandCompletion> {
    let Some(inventory) = store.read_inventory()? else {
        return missing_inventory_completion(command);
    };
    let inventory_digest = Sha256Digest::of_canonical(
        aos_package_maintenance::MAINTENANCE_INVENTORY_ENVELOPE_V1,
        &inventory,
    )?;
    let discovery = load_filtered_discovery(store, &inventory, &inventory_digest, report)?;
    let values = build_summary_values(store, &inventory, &inventory_digest, discovery.as_ref());
    let (diagnostics, actions) = missing_discovery_guidance(discovery.is_some(), &inventory_digest);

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

fn missing_inventory_completion(command: &str) -> Result<CommandCompletion> {
    completion(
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
    )
}

fn load_filtered_discovery(
    store: &state::StateStore,
    inventory: &aos_package_maintenance::envelope::InventoryEnvelopeV1,
    inventory_digest: &Sha256Digest,
    report: Option<&MaintainReportArgs>,
) -> Result<Option<aos_package_maintenance::discovery::DiscoverySnapshotV1>> {
    let mut discovery = store
        .read_discovery()?
        .filter(|snapshot| snapshot.inventory_envelope_digest == *inventory_digest);

    if let Some(snapshot) = &mut discovery {
        degrade_stale_snapshot(snapshot)?;
        filter_snapshot_units(snapshot, inventory, report);
    }
    Ok(discovery)
}

fn degrade_stale_snapshot(
    snapshot: &mut aos_package_maintenance::discovery::DiscoverySnapshotV1,
) -> Result<()> {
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
    Ok(())
}

fn filter_snapshot_units(
    snapshot: &mut aos_package_maintenance::discovery::DiscoverySnapshotV1,
    inventory: &aos_package_maintenance::envelope::InventoryEnvelopeV1,
    report: Option<&MaintainReportArgs>,
) {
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
        family_matches && unit_matches_report(unit, required, report)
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

fn unit_matches_report(
    unit: &aos_package_maintenance::discovery::UnitDiscovery,
    required: bool,
    report: Option<&MaintainReportArgs>,
) -> bool {
    match report {
        Some(selection) if selection.outdated => {
            unit.decision == DiscoveryDecision::UpdateAvailable
        }
        Some(selection) if selection.unknown => unit.decision == DiscoveryDecision::Unknown,
        Some(selection) if selection.advisory => !unit.advisories.is_empty(),
        Some(selection) if selection.vulnerable => unit.advisories.iter().any(|finding| {
            finding.kind == aos_package_maintenance::discovery::AdvisoryKind::VulnerableCurrent
        }),
        Some(selection) if selection.license_change => unit.advisories.iter().any(|finding| {
            finding.kind == aos_package_maintenance::discovery::AdvisoryKind::LicenseChange
        }),
        Some(_) => true,
        None => {
            matches!(
                unit.decision,
                DiscoveryDecision::UpdateAvailable | DiscoveryDecision::Quarantined
            ) || (required && unit.decision == DiscoveryDecision::Unknown)
        }
    }
}

fn build_summary_values(
    store: &state::StateStore,
    inventory: &aos_package_maintenance::envelope::InventoryEnvelopeV1,
    inventory_digest: &Sha256Digest,
    discovery: Option<&aos_package_maintenance::discovery::DiscoverySnapshotV1>,
) -> BTreeMap<String, String> {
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
            .map_or(0, |snapshot| snapshot.units.len())
            .to_string(),
    );
    if let Some(snapshot) = discovery {
        insert_discovery_counts(&mut values, snapshot);
    }
    values
}

fn insert_discovery_counts(
    values: &mut BTreeMap<String, String>,
    snapshot: &aos_package_maintenance::discovery::DiscoverySnapshotV1,
) {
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

fn missing_discovery_guidance(
    has_discovery: bool,
    inventory_digest: &Sha256Digest,
) -> (
    Vec<aos_package_maintenance::presentation::Diagnostic>,
    Vec<NextAction>,
) {
    if has_discovery {
        return (Vec::new(), Vec::new());
    }
    (
        vec![diagnostic(
            "maintain.discovery-not-cached",
            DiagnosticSeverity::Warning,
            "No matching discovery snapshot is cached",
        )],
        vec![NextAction {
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
        }],
    )
}
