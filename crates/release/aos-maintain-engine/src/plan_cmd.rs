//! Package-update plan creation, target selection, and fixed-output hash refresh.

use std::collections::BTreeMap;

use anyhow::{Context as _, Result};
use aos_cli_ui::output::Printer;
use aos_core::Sha256Digest;
use aos_nix::NixRunner;
use aos_package_maintenance::discovery::DiscoverySnapshotV1;
use aos_package_maintenance::envelope::InventoryEnvelopeV1;
use aos_package_maintenance::identity::{CohortId, UnitId};
use aos_package_maintenance::plan::PackageUpdatePlanV1;
use aos_package_maintenance::presentation::{
    CommandCompletion, CommandData, CommandDisposition, DiagnosticSeverity, EffectClass,
    NextAction, PrimaryValue,
};
use aos_package_maintenance::workflow::DiscoveryDecision;

use crate::options::{Cli, MaintainArgs, MaintainPlanArgs};

use super::{completion, diagnostic, hash_refresh, inventory, state};

enum StepOutcome<T> {
    Continue(T),
    Stop(Box<CommandCompletion>),
}

impl<T> StepOutcome<T> {
    fn stop(completion: CommandCompletion) -> Self {
        Self::Stop(Box::new(completion))
    }
}

struct PlanSelection {
    cohort: Option<CohortId>,
    unit_id: Option<UnitId>,
    unit_ids: Vec<UnitId>,
    expedite_reason: Option<String>,
}

pub(super) async fn refresh_hashes_command(
    cli: &Cli,
    command: &crate::options::MaintainRefreshHashesArgs,
    printer: &Printer,
) -> Result<CommandCompletion> {
    let activity = printer.activity(&format!("Refresh fixed-output hashes: {}", command.unit));
    let evaluated = NixRunner::new(cli.verbose, cli.quiet).and_then(|nix| {
        // Unit ownership is repository-wide. Evaluate the native inventory so
        // a cross target cannot introduce target-package recursion before the
        // selected member is instantiated for that target below.
        inventory::evaluate(&nix, None)
    });
    let refreshed = match evaluated {
        Ok(envelope) => {
            hash_refresh::execute(
                &envelope,
                &command.unit,
                command.target.as_deref(),
                command.check,
                cli.verbose,
            )
            .await
        }
        Err(error) => Err(error),
    };
    activity.finish();

    match refreshed {
        Ok(outcome) => {
            let changed = outcome
                .hashes
                .iter()
                .filter(|hash| hash.previous != hash.refreshed)
                .count();
            let mut values = BTreeMap::new();
            values.insert("owner".to_string(), outcome.owner.clone());
            values.insert("hashCount".to_string(), outcome.hashes.len().to_string());
            values.insert("changedHashCount".to_string(), changed.to_string());
            values.insert("repositoryUpdated".to_string(), outcome.wrote.to_string());

            if command.check && changed > 0 {
                let mut argv = vec![
                    "aos".to_string(),
                    "maintain".to_string(),
                    "refresh-hashes".to_string(),
                    command.unit.clone(),
                ];
                if let Some(target) = &command.target {
                    argv.extend(["--target".to_string(), target.clone()]);
                }
                return completion(
                    "refresh-hashes",
                    CommandDisposition::ActionRequired,
                    CommandData {
                        values,
                        ..CommandData::default()
                    },
                    vec![diagnostic(
                        "maintain.fixed-output-hashes-stale",
                        DiagnosticSeverity::Error,
                        &format!("{changed} fixed-output hashes differ from their declared values"),
                    )],
                    Vec::new(),
                    vec![NextAction {
                        label: "Write the refreshed hashes".to_string(),
                        argv,
                        reason: "the check restored the package owner without changing it"
                            .to_string(),
                        prerequisites: vec!["review the edited package version".to_string()],
                        effect_class: EffectClass::LocalMutation,
                        bound_context: None,
                    }],
                );
            }

            let (status, no_change) = if changed == 0 {
                values.insert("status".to_string(), "no_change".to_string());
                values.insert("noChange".to_string(), "true".to_string());
                (Some("no_change".to_string()), Some(true))
            } else {
                (None, None)
            };

            completion(
                "refresh-hashes",
                CommandDisposition::Success,
                CommandData {
                    values,
                    status,
                    no_change,
                    ..CommandData::default()
                },
                Vec::new(),
                Vec::new(),
                Vec::new(),
            )
        }
        Err(error) => completion(
            "refresh-hashes",
            CommandDisposition::OperationFailed,
            CommandData::default(),
            vec![diagnostic(
                "maintain.hash-refresh-failed",
                DiagnosticSeverity::Error,
                &format!("{error:#}"),
            )],
            Vec::new(),
            Vec::new(),
        ),
    }
}

pub(super) fn plan_command(
    args: &MaintainArgs,
    command: &MaintainPlanArgs,
) -> Result<CommandCompletion> {
    let directory = std::env::current_dir().context("resolving current directory")?;
    let coordinates = inventory::repository_coordinates(&directory)?;
    let store = state::StateStore::open(args.state_dir.as_deref(), &coordinates)?;

    let (envelope, mut snapshot) = match load_clean_plan_inputs(&store)? {
        StepOutcome::Continue(inputs) => inputs,
        StepOutcome::Stop(stopped) => return Ok(*stopped),
    };

    let selection = match resolve_plan_selection(&envelope, command)? {
        StepOutcome::Continue(selection) => selection,
        StepOutcome::Stop(stopped) => return Ok(*stopped),
    };

    let now = state::now_unix()?;
    if let Some(stopped) =
        apply_target_overrides(&envelope, &mut snapshot, &selection, command, now)?
    {
        return Ok(stopped);
    }

    if let Some(stopped) = verify_unit_decisions(&snapshot, &selection.unit_ids)? {
        return Ok(stopped);
    }

    let mut plan = match aos_package_maintenance::plan::create_campaign_plan_with_expedite(
        &envelope,
        &snapshot,
        selection.cohort.as_ref(),
        &selection.unit_ids,
        now,
        selection.expedite_reason.as_deref(),
    ) {
        Ok(plan) => plan,
        Err(error) => {
            return completion(
                "plan",
                CommandDisposition::Stale,
                CommandData::default(),
                vec![diagnostic(
                    "maintain.plan-stale-input",
                    DiagnosticSeverity::Error,
                    &error.to_string(),
                )],
                Vec::new(),
                Vec::new(),
            );
        }
    };

    let digest = persist_or_verify_plan(&store, &mut plan)?;
    build_plan_success_completion(plan, digest)
}

fn load_clean_plan_inputs(
    store: &state::StateStore,
) -> Result<StepOutcome<(InventoryEnvelopeV1, DiscoverySnapshotV1)>> {
    let Some(envelope) = store.read_inventory()? else {
        return Ok(StepOutcome::stop(missing_plan_input(
            "inventory",
            CommandDisposition::ActionRequired,
        )?));
    };
    if !envelope.content.permits_write_plan() {
        return Ok(StepOutcome::stop(completion(
            "plan",
            CommandDisposition::Stale,
            CommandData::default(),
            vec![diagnostic(
                "maintain.plan-dirty-base",
                DiagnosticSeverity::Error,
                "Write plans require an inventory evaluated from a clean committed tree",
            )],
            Vec::new(),
            vec![NextAction {
                label: "Refresh inventory from a clean tree".to_string(),
                argv: vec![
                    "aos".to_string(),
                    "maintain".to_string(),
                    "inventory".to_string(),
                    "--check".to_string(),
                ],
                reason: "dirty source can be inspected but cannot become a write-plan base"
                    .to_string(),
                prerequisites: vec!["clean Git worktree".to_string()],
                effect_class: EffectClass::ReadOnly,
                bound_context: None,
            }],
        )?));
    }
    let Some(snapshot) = store.read_discovery()? else {
        return Ok(StepOutcome::stop(missing_plan_input(
            "discovery",
            CommandDisposition::UpstreamUnknown,
        )?));
    };
    Ok(StepOutcome::Continue((envelope, snapshot)))
}

fn resolve_plan_selection(
    envelope: &InventoryEnvelopeV1,
    command: &MaintainPlanArgs,
) -> Result<StepOutcome<PlanSelection>> {
    let cohort = match command.campaign.as_ref().map(CohortId::parse).transpose() {
        Ok(cohort) => cohort,
        Err(error) => {
            return Ok(StepOutcome::stop(invalid_plan_selection(
                "maintain.invalid-campaign",
                &error,
            )?));
        }
    };
    let unit_id = match command.unit.as_ref().map(UnitId::parse).transpose() {
        Ok(unit) => unit,
        Err(error) => {
            return Ok(StepOutcome::stop(invalid_plan_selection(
                "maintain.invalid-unit",
                &error,
            )?));
        }
    };
    let unit_ids = if let Some(cohort) = &cohort {
        let units = envelope
            .inventory
            .units
            .iter()
            .filter(|unit| unit.cohort.as_ref() == Some(cohort))
            .map(|unit| unit.unit_id.clone())
            .collect::<Vec<_>>();
        if units.len() < 2 {
            return Ok(StepOutcome::stop(invalid_plan_selection(
                "maintain.invalid-campaign",
                &anyhow::anyhow!("campaign cohort is absent or does not contain multiple units"),
            )?));
        }
        units
    } else {
        vec![
            unit_id
                .clone()
                .ok_or_else(|| anyhow::anyhow!("plan requires a unit or campaign"))?,
        ]
    };
    let expedite_reason = match parse_expedite_reason(command)? {
        StepOutcome::Continue(reason) => reason,
        StepOutcome::Stop(stopped) => return Ok(StepOutcome::Stop(stopped)),
    };

    Ok(StepOutcome::Continue(PlanSelection {
        cohort,
        unit_id,
        unit_ids,
        expedite_reason,
    }))
}

fn parse_expedite_reason(command: &MaintainPlanArgs) -> Result<StepOutcome<Option<String>>> {
    if !command.expedite {
        return Ok(StepOutcome::Continue(None));
    }
    let Some(reason) = command.reason.as_deref() else {
        return Ok(StepOutcome::stop(invalid_plan_selection(
            "maintain.invalid-expedite-reason",
            &anyhow::anyhow!("--expedite requires --reason TEXT"),
        )?));
    };
    let trimmed = reason.trim();
    if trimmed.is_empty()
        || trimmed.len() > 1024
        || trimmed
            .bytes()
            .any(|byte| byte == 0 || byte.is_ascii_control())
    {
        return Ok(StepOutcome::stop(invalid_plan_selection(
            "maintain.invalid-expedite-reason",
            &anyhow::anyhow!(
                "--reason must be non-empty text (<= 1024 bytes) without control characters"
            ),
        )?));
    }
    Ok(StepOutcome::Continue(Some(trimmed.to_string())))
}

fn apply_target_overrides(
    envelope: &InventoryEnvelopeV1,
    snapshot: &mut DiscoverySnapshotV1,
    selection: &PlanSelection,
    command: &MaintainPlanArgs,
    now: u64,
) -> Result<Option<CommandCompletion>> {
    if let Some(target) = &command.target {
        let unit_id = selection
            .unit_id
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("target requires a unit"))?;
        if let Err(error) =
            select_explicit_target(envelope, snapshot, unit_id, target, now, command.expedite)
        {
            return Ok(Some(invalid_plan_selection(
                "maintain.invalid-target",
                &error,
            )?));
        }
    } else if !command.component.is_empty() {
        let selections = match parse_component_selections(&command.component) {
            Ok(selections) => selections,
            Err(error) => {
                return Ok(Some(invalid_plan_selection(
                    "maintain.invalid-component-target",
                    &error,
                )?));
            }
        };
        let unit_id = selection
            .unit_id
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("components require a unit"))?;
        if let Err(error) = select_explicit_components(
            envelope,
            snapshot,
            unit_id,
            &selections,
            now,
            command.expedite,
        ) {
            return Ok(Some(invalid_plan_selection(
                "maintain.invalid-component-target",
                &error,
            )?));
        }
    } else if command.expedite {
        for selected in &selection.unit_ids {
            if let Err(error) = select_expedited_unit(envelope, snapshot, selected, now) {
                return Ok(Some(invalid_plan_selection(
                    "maintain.expedite-selection-failed",
                    &error,
                )?));
            }
        }
    }
    Ok(None)
}

fn verify_unit_decisions(
    snapshot: &DiscoverySnapshotV1,
    unit_ids: &[UnitId],
) -> Result<Option<CommandCompletion>> {
    for selected in unit_ids {
        let Some(discovered) = snapshot
            .units
            .iter()
            .find(|unit| unit.unit_id == selected.as_str())
        else {
            return Ok(Some(missing_plan_input(
                "unit discovery",
                CommandDisposition::UpstreamUnknown,
            )?));
        };
        match discovered.decision {
            DiscoveryDecision::Current => {
                return Ok(Some(completion(
                    "plan",
                    CommandDisposition::NoChange,
                    CommandData::default(),
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                )?));
            }
            DiscoveryDecision::Unknown => {
                return Ok(Some(missing_plan_input(
                    "complete upstream evidence",
                    CommandDisposition::UpstreamUnknown,
                )?));
            }
            DiscoveryDecision::Quarantined => {
                return Ok(Some(missing_plan_input(
                    "unconflicted upstream evidence",
                    CommandDisposition::Quarantined,
                )?));
            }
            DiscoveryDecision::UpdateAvailable => {}
        }
    }
    Ok(None)
}

fn persist_or_verify_plan(
    store: &state::StateStore,
    plan: &mut PackageUpdatePlanV1,
) -> Result<Sha256Digest> {
    if let Some(existing) = store.read_plan(plan.plan_id.as_str())? {
        plan.created_at_unix = existing.created_at_unix;
        if *plan != existing {
            anyhow::bail!("existing immutable plan disagrees with its deterministic identity");
        }
        Sha256Digest::of_canonical(aos_package_maintenance::PACKAGE_UPDATE_PLAN_V1, &existing)
    } else {
        store.write_plan(plan)
    }
}

fn build_plan_success_completion(
    plan: PackageUpdatePlanV1,
    digest: Sha256Digest,
) -> Result<CommandCompletion> {
    let mut values = BTreeMap::from([("repositoryState".to_string(), "clean".to_string())]);
    if let Some(reason) = &plan.expedite_reason {
        values.insert("expediteReason".to_string(), reason.clone());
    }
    completion(
        "plan",
        CommandDisposition::Success,
        CommandData {
            values,
            plan: Some(plan.clone()),
            ..CommandData::default()
        },
        Vec::new(),
        vec![PrimaryValue {
            name: "planId".to_string(),
            value: plan.plan_id.to_string(),
        }],
        vec![NextAction {
            label: "Run the update through quick gates".to_string(),
            argv: vec![
                "aos".to_string(),
                "maintain".to_string(),
                "run".to_string(),
                "--plan".to_string(),
                plan.plan_id.to_string(),
                "--confirm-plan".to_string(),
                digest.to_string(),
                "--until".to_string(),
                "quick-gated".to_string(),
            ],
            reason: "creates the isolated worktree, materializes sources, and runs quick gates"
                .to_string(),
            prerequisites: Vec::new(),
            effect_class: EffectClass::LocalMutation,
            bound_context: Some(digest.to_string()),
        }],
    )
}

fn invalid_plan_selection(code: &str, error: &anyhow::Error) -> Result<CommandCompletion> {
    completion(
        "plan",
        CommandDisposition::InvalidInvocation,
        CommandData::default(),
        vec![diagnostic(
            code,
            DiagnosticSeverity::Error,
            &error.to_string(),
        )],
        Vec::new(),
        Vec::new(),
    )
}

pub(super) fn missing_plan_input(
    label: &str,
    disposition: CommandDisposition,
) -> Result<CommandCompletion> {
    completion(
        "plan",
        disposition,
        CommandData::default(),
        vec![diagnostic(
            "maintain.plan-input-unavailable",
            DiagnosticSeverity::Error,
            &format!("Required {label} is unavailable"),
        )],
        Vec::new(),
        Vec::new(),
    )
}

fn select_explicit_target(
    envelope: &aos_package_maintenance::envelope::InventoryEnvelopeV1,
    snapshot: &mut aos_package_maintenance::discovery::DiscoverySnapshotV1,
    unit_id: &aos_package_maintenance::identity::UnitId,
    target: &str,
    now_unix: u64,
    expedite: bool,
) -> Result<()> {
    let unit = envelope
        .inventory
        .units
        .iter()
        .find(|unit| &unit.unit_id == unit_id)
        .ok_or_else(|| anyhow::anyhow!("unknown update unit {unit_id}"))?;
    if unit.components.len() != 1 {
        anyhow::bail!("--target is valid only for one-component update units");
    }
    let (component_id, _) = unit
        .components
        .first_key_value()
        .ok_or_else(|| anyhow::anyhow!("update unit has no components"))?;
    select_explicit_components(
        envelope,
        snapshot,
        unit_id,
        &BTreeMap::from([(component_id.to_string(), target.to_string())]),
        now_unix,
        expedite,
    )
}

fn select_expedited_unit(
    envelope: &aos_package_maintenance::envelope::InventoryEnvelopeV1,
    snapshot: &mut aos_package_maintenance::discovery::DiscoverySnapshotV1,
    unit_id: &aos_package_maintenance::identity::UnitId,
    now_unix: u64,
) -> Result<()> {
    let unit = envelope
        .inventory
        .units
        .iter()
        .find(|unit| &unit.unit_id == unit_id)
        .ok_or_else(|| anyhow::anyhow!("unknown update unit {unit_id}"))?;
    let mut observations = BTreeMap::new();
    for component in unit.components.keys() {
        let key = format!("{unit_id}/{component}/primary");
        if let Some(observation) = snapshot.observations.get(&key) {
            observations.insert(component.to_string(), observation.clone());
        }
    }
    let mut selected = aos_package_maintenance::discovery::select_unit_expedited(
        unit,
        &observations,
        now_unix,
        24 * 60 * 60,
        true,
    )?;
    let discovery = snapshot
        .units
        .iter_mut()
        .find(|candidate| candidate.unit_id == unit_id.as_str())
        .ok_or_else(|| anyhow::anyhow!("unit discovery is unavailable"))?;
    selected.advisories = discovery.advisories.clone();
    *discovery = selected;
    Ok(())
}

pub(super) fn parse_component_selections(values: &[String]) -> Result<BTreeMap<String, String>> {
    let mut output = BTreeMap::new();
    for value in values {
        let (name, identity) = value
            .split_once('=')
            .ok_or_else(|| anyhow::anyhow!("component target must use NAME=IDENTITY"))?;
        if name.is_empty()
            || identity.is_empty()
            || output
                .insert(name.to_string(), identity.to_string())
                .is_some()
        {
            anyhow::bail!("component targets must be non-empty and unique");
        }
    }
    Ok(output)
}

fn select_explicit_components(
    envelope: &aos_package_maintenance::envelope::InventoryEnvelopeV1,
    snapshot: &mut aos_package_maintenance::discovery::DiscoverySnapshotV1,
    unit_id: &aos_package_maintenance::identity::UnitId,
    selections: &BTreeMap<String, String>,
    now_unix: u64,
    expedite: bool,
) -> Result<()> {
    use aos_package_maintenance::workflow::DiscoveryDecision;

    let unit = envelope
        .inventory
        .units
        .iter()
        .find(|unit| &unit.unit_id == unit_id)
        .ok_or_else(|| anyhow::anyhow!("unknown update unit {unit_id}"))?;
    let expected = unit
        .components
        .keys()
        .map(ToString::to_string)
        .collect::<std::collections::BTreeSet<_>>();
    if selections
        .keys()
        .cloned()
        .collect::<std::collections::BTreeSet<_>>()
        != expected
    {
        anyhow::bail!("--component must select every component in the update unit");
    }
    let mut observations = BTreeMap::new();
    for (component, target) in selections {
        let key = format!("{unit_id}/{component}/primary");
        let observation = snapshot
            .observations
            .get(&key)
            .ok_or_else(|| anyhow::anyhow!("primary observation for {component} is unavailable"))?;
        let matches = observation
            .candidates
            .iter()
            .filter(|candidate| candidate.raw_id == *target || candidate.raw_version == *target)
            .collect::<Vec<_>>();
        if matches.len() != 1 {
            anyhow::bail!("component {component} target must match exactly one observed candidate");
        }
        let matched = matches
            .first()
            .ok_or_else(|| anyhow::anyhow!("component target disappeared during selection"))?;
        let mut exact = observation.clone();
        exact
            .candidates
            .retain(|candidate| candidate.raw_id == matched.raw_id);
        observations.insert(component.clone(), exact);
    }
    let selected = aos_package_maintenance::discovery::select_unit_expedited(
        unit,
        &observations,
        now_unix,
        24 * 60 * 60,
        expedite,
    )?;
    if selected.decision != DiscoveryDecision::UpdateAvailable {
        anyhow::bail!("explicit target is not selectable under current unit policy");
    }
    let discovery = snapshot
        .units
        .iter_mut()
        .find(|unit| unit.unit_id == unit_id.as_str())
        .ok_or_else(|| anyhow::anyhow!("unit discovery is unavailable"))?;
    *discovery = selected;
    Ok(())
}
