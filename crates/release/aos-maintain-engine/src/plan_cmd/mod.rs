//! Package-update plan creation, target selection, and fixed-output hash refresh.

mod selection;

use std::collections::BTreeMap;

use anyhow::{Context as _, Result};
use aos_cli_ui::output::Printer;
use aos_core::Sha256Digest;
use aos_nix::NixRunner;
use aos_package_maintenance::discovery::DiscoverySnapshotV1;
use aos_package_maintenance::envelope::InventoryEnvelopeV1;
use aos_package_maintenance::identity::UnitId;
use aos_package_maintenance::plan::PackageUpdatePlanV1;
use aos_package_maintenance::presentation::{
    CommandCompletion, CommandData, CommandDisposition, DiagnosticSeverity, EffectClass,
    NextAction, PrimaryValue,
};
use aos_package_maintenance::workflow::DiscoveryDecision;

use crate::options::{Cli, MaintainArgs, MaintainPlanArgs};

use self::selection::{apply_target_overrides, resolve_plan_selection};
use super::{completion, diagnostic, hash_refresh, inventory, state};

pub(super) enum StepOutcome<T> {
    Continue(T),
    Stop(Box<CommandCompletion>),
}

impl<T> StepOutcome<T> {
    pub(super) fn stop(completion: CommandCompletion) -> Self {
        Self::Stop(Box::new(completion))
    }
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

pub(super) fn invalid_plan_selection(
    code: &str,
    error: &anyhow::Error,
) -> Result<CommandCompletion> {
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
