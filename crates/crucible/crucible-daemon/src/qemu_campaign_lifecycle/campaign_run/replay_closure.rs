//! Authenticated choice records needed to replay a selected campaign schedule.
//!
//! The bounded canonical binary layout is:
//!
//! ```text
//! magic:          8 bytes, "CCRC\0\0\0\x01"
//! selection_count: u32 little-endian
//! selections:     selection_count repetitions of:
//!   domain:       u32 little-endian byte length, canonical ChoiceDomain bytes
//!   declaration:  u32 little-endian byte length, canonical SelectableDeclaration bytes
//!   opportunity:  u32 little-endian byte length, canonical ChoiceOpportunity bytes
//!   selection:    u32 little-endian byte length, canonical Selection bytes
//! ```

use std::collections::{BTreeMap, BTreeSet};

#[cfg(test)]
use crucible_campaign::ChoiceValue;
use crucible_campaign::{
    CampaignCodecError, CampaignExecutorStore, CampaignHash, CampaignRepository,
    CampaignRepositoryError, ChoiceDiscovery, ChoiceDomain, ChoiceOpportunity, ChoiceSource,
    ResolvedSelection, SelectableDeclaration, Selection, SelectionId, SelectionOrigin,
};
use crucible_engine::{Configuration, Decision, ScenarioDefForm, Schedule};
use thiserror::Error;

const REPLAY_CLOSURE_MAGIC: &[u8; 8] = b"CCRC\0\0\0\x01";
const MAX_REPLAY_CLOSURE_SELECTIONS: usize = 65_536;
const MAX_REPLAY_CLOSURE_BYTES: usize = 128 * 1024 * 1024;

/// A bounded canonical set of records needed to authenticate schedule selections.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GuardedCampaignReplayClosure {
    selections: Vec<GuardedCampaignReplaySelection>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct GuardedCampaignReplaySelection {
    domain: ChoiceDomain,
    declaration: SelectableDeclaration,
    opportunity: ChoiceOpportunity,
    selection: Selection,
}

impl GuardedCampaignReplayClosure {
    /// Canonical schema version carried by the remote resume envelope.
    pub const SCHEMA_VERSION: u32 = 1;

    pub(crate) fn empty() -> Self {
        Self {
            selections: Vec::new(),
        }
    }

    /// Builds the root-bound choice records that this execution discovered.
    ///
    /// Earlier schedule selections remain in the campaign repository. A raw
    /// checkpoint must retain newly discovered records before the observation
    /// that would otherwise publish them exists.
    pub(crate) fn from_owned_discoveries(
        scenario: &ScenarioDefForm,
        schedule: &Schedule,
        discoveries: &BTreeMap<crucible_campaign::ChoiceOpportunityId, ChoiceDiscovery>,
    ) -> Result<Self, GuardedCampaignReplayClosureError> {
        let mut records = Vec::new();
        let mut encoded_bytes = REPLAY_CLOSURE_MAGIC.len() + std::mem::size_of::<u32>();
        for decision in schedule.decisions() {
            let Decision::Selection(decision) = decision else {
                continue;
            };
            let selection = decision.selection()?;
            let Some(discovery) = discoveries.get(&selection.opportunity()) else {
                continue;
            };
            let record = GuardedCampaignReplaySelection {
                domain: discovery.domain().clone(),
                declaration: discovery.declaration().clone(),
                opportunity: discovery.opportunity().clone(),
                selection,
            };
            charge_selection_record(&mut encoded_bytes, &record)?;
            records.push(record);
        }
        let closure = Self::new(records)?;
        closure.validate_for_schedule_with_coverage(scenario, schedule, false)?;
        Ok(closure)
    }

    /// Completes a raw-root choice closure from already published records.
    ///
    /// # Errors
    ///
    /// Returns an error if any inherited selection is unavailable or the
    /// combined records fail exact scenario and schedule validation.
    pub(crate) fn complete_from_repository(
        &self,
        store: &CampaignExecutorStore,
        scenario: &ScenarioDefForm,
        schedule: &Schedule,
    ) -> Result<Self, GuardedCampaignReplayClosureError> {
        self.validate_for_schedule_with_coverage(scenario, schedule, false)?;
        let mut encoded_bytes = REPLAY_CLOSURE_MAGIC.len() + std::mem::size_of::<u32>();
        for record in &self.selections {
            charge_selection_record(&mut encoded_bytes, record)?;
        }
        let mut records = self.selections.clone();
        let owned = records
            .iter()
            .map(|record| record.selection.id())
            .collect::<Result<BTreeSet<_>, _>>()?;
        for selection in schedule_selection_ids(schedule)? {
            if owned.contains(&selection) {
                continue;
            }
            let resolved = store.resolve_selection(selection)?;
            charge_resolved_selection(&mut encoded_bytes, &resolved)?;
            records.push(GuardedCampaignReplaySelection::from_resolved(&resolved));
        }
        let complete = Self::new(records)?;
        complete.validate_for_schedule(scenario, schedule)?;
        Ok(complete)
    }

    /// Returns the authenticated choice record for one schedule decision.
    ///
    /// # Errors
    ///
    /// Returns an error if a recorded selection cannot be decoded or is absent
    /// from this closure.
    pub(crate) fn selection_for_decision(
        &self,
        index: usize,
        schedule: &Schedule,
    ) -> Result<Option<&GuardedCampaignReplaySelection>, GuardedCampaignReplayClosureError> {
        let Some(decision) = schedule.decisions().get(index) else {
            return Err(GuardedCampaignReplayClosureError::Invalid {
                reason: "replay decision index is outside the schedule",
            });
        };
        let Decision::Selection(decision) = decision else {
            return Ok(None);
        };
        let selection = decision.selection()?;
        self.selections
            .iter()
            .find(|record| record.selection == selection)
            .map(Some)
            .ok_or(GuardedCampaignReplayClosureError::Invalid {
                reason: "replay closure is missing a schedule selection",
            })
    }

    pub(crate) fn collect(
        store: &CampaignExecutorStore,
        scenario: &ScenarioDefForm,
        schedule: &Schedule,
    ) -> Result<Self, GuardedCampaignReplayClosureError> {
        let selection_ids = schedule_selection_ids(schedule)?;
        let mut records = Vec::new();
        records
            .try_reserve(selection_ids.len())
            .map_err(GuardedCampaignReplayClosureError::Allocation)?;
        let mut encoded_bytes = REPLAY_CLOSURE_MAGIC.len() + std::mem::size_of::<u32>();
        // A single selection can reference a 32 MiB domain. Singleton loads
        // keep the repository's independent 128 MiB resolution cap meaningful.
        for selection in selection_ids {
            let resolved = store.resolve_selection(selection)?;
            charge_resolved_selection(&mut encoded_bytes, &resolved)?;
            records.push(GuardedCampaignReplaySelection::from_resolved(&resolved));
        }

        let closure = Self::new(records)?;
        closure.validate_for_schedule(scenario, schedule)?;
        Ok(closure)
    }

    pub(crate) fn from_resolved_selections(
        scenario: &ScenarioDefForm,
        schedule: &Schedule,
        selections: &[ResolvedSelection],
    ) -> Result<Self, GuardedCampaignReplayClosureError> {
        let mut encoded_bytes = REPLAY_CLOSURE_MAGIC.len() + std::mem::size_of::<u32>();
        for resolved in selections {
            charge_resolved_selection(&mut encoded_bytes, resolved)?;
        }
        let records = selections
            .iter()
            .map(GuardedCampaignReplaySelection::from_resolved)
            .collect();
        let closure = Self::new(records)?;
        closure.validate_for_schedule(scenario, schedule)?;
        Ok(closure)
    }

    fn new(
        records: Vec<GuardedCampaignReplaySelection>,
    ) -> Result<Self, GuardedCampaignReplayClosureError> {
        if records.len() > MAX_REPLAY_CLOSURE_SELECTIONS {
            return Err(GuardedCampaignReplayClosureError::Invalid {
                reason: "selection count exceeds the replay-closure bound",
            });
        }

        let mut by_selection = BTreeMap::new();
        let mut encoded_bytes = REPLAY_CLOSURE_MAGIC.len() + std::mem::size_of::<u32>();
        for record in records {
            record.validate_references()?;
            charge_selection_record(&mut encoded_bytes, &record)?;
            let selection = record.selection.id()?;
            if by_selection.insert(selection, record).is_some() {
                return Err(GuardedCampaignReplayClosureError::Invalid {
                    reason: "replay closure contains a duplicate selection",
                });
            }
        }
        Ok(Self {
            selections: by_selection.into_values().collect(),
        })
    }

    #[cfg(test)]
    pub(super) fn with_alternate_boolean_branch_selection(
        &self,
    ) -> Result<Self, GuardedCampaignReplayClosureError> {
        let mut records = self.selections.clone();
        let record = records
            .first_mut()
            .ok_or(GuardedCampaignReplayClosureError::Invalid {
                reason: "test replay closure has no selection",
            })?;
        let ChoiceValue::Boolean(selected) = record.selection.value() else {
            return Err(GuardedCampaignReplayClosureError::Invalid {
                reason: "test replay closure selection is not boolean",
            });
        };
        let SelectionOrigin::CampaignBranch { branch_point, .. } = record.selection.origin() else {
            return Err(GuardedCampaignReplayClosureError::Invalid {
                reason: "test replay closure selection is not a campaign branch",
            });
        };
        record.selection = Selection::new_campaign_branch(
            &record.opportunity,
            &record.domain,
            ChoiceValue::Boolean(!selected),
            branch_point,
        )?;
        Self::new(records)
    }

    /// Encodes the closure in canonical selection-identity order.
    ///
    /// # Errors
    ///
    /// Returns [`GuardedCampaignReplayClosureError`] when a record or the
    /// aggregate encoded closure exceeds its fixed bound.
    pub fn to_canonical_bytes(&self) -> Result<Vec<u8>, GuardedCampaignReplayClosureError> {
        let count = u32::try_from(self.selections.len()).map_err(|_| {
            GuardedCampaignReplayClosureError::Invalid {
                reason: "selection count cannot be represented",
            }
        })?;
        let mut bytes = Vec::from(REPLAY_CLOSURE_MAGIC.as_slice());
        append_bytes(&mut bytes, &count.to_le_bytes())?;
        for record in &self.selections {
            append_record(&mut bytes, &record.domain.canonical_bytes())?;
            append_record(&mut bytes, &record.declaration.canonical_bytes())?;
            append_record(&mut bytes, &record.opportunity.canonical_bytes())?;
            append_record(&mut bytes, &record.selection.canonical_bytes())?;
        }
        Ok(bytes)
    }

    /// Decodes and authenticates one canonical replay closure.
    ///
    /// The decoded records remain unusable until
    /// [`Self::validate_for_schedule`] proves exact coverage for a scenario and
    /// schedule.
    ///
    /// # Errors
    ///
    /// Returns [`GuardedCampaignReplayClosureError`] for a malformed,
    /// noncanonical, duplicate, oversized, or internally inconsistent closure.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, GuardedCampaignReplayClosureError> {
        if bytes.len() > MAX_REPLAY_CLOSURE_BYTES {
            return Err(GuardedCampaignReplayClosureError::Invalid {
                reason: "replay closure exceeds its encoded byte bound",
            });
        }
        let mut decoder = ReplayClosureDecoder::new(bytes)?;
        let count = decoder.read_u32()? as usize;
        if count > MAX_REPLAY_CLOSURE_SELECTIONS {
            return Err(GuardedCampaignReplayClosureError::Invalid {
                reason: "selection count exceeds the replay-closure bound",
            });
        }
        let mut records = Vec::new();
        records
            .try_reserve(count)
            .map_err(GuardedCampaignReplayClosureError::Allocation)?;
        for _ in 0..count {
            records.push(GuardedCampaignReplaySelection {
                domain: ChoiceDomain::from_canonical_bytes(decoder.read_record()?)?,
                declaration: SelectableDeclaration::from_canonical_bytes(decoder.read_record()?)?,
                opportunity: ChoiceOpportunity::from_canonical_bytes(decoder.read_record()?)?,
                selection: Selection::from_canonical_bytes(decoder.read_record()?)?,
            });
        }
        decoder.finish()?;

        let closure = Self::new(records)?;
        if closure.to_canonical_bytes()?.as_slice() != bytes {
            return Err(GuardedCampaignReplayClosureError::Invalid {
                reason: "replay closure is not canonically ordered",
            });
        }
        Ok(closure)
    }

    /// Validates exact record coverage and provenance for a selected schedule.
    ///
    /// # Errors
    ///
    /// Returns [`GuardedCampaignReplayClosureError`] when any schedule
    /// selection is missing, any closure selection is unused, or exact
    /// scenario, domain, default, model, or branch provenance differs.
    pub fn validate_for_schedule(
        &self,
        scenario: &ScenarioDefForm,
        schedule: &Schedule,
    ) -> Result<(), GuardedCampaignReplayClosureError> {
        self.validate_for_schedule_with_coverage(scenario, schedule, true)
    }

    fn validate_for_schedule_with_coverage(
        &self,
        scenario: &ScenarioDefForm,
        schedule: &Schedule,
        require_complete: bool,
    ) -> Result<(), GuardedCampaignReplayClosureError> {
        let scenario_id = crucible_campaign::ScenarioDefId::from_hash(CampaignHash::from_bytes(
            scenario.id().bytes,
        ));
        let records = self
            .selections
            .iter()
            .map(|record| Ok((record.selection.id()?, record)))
            .collect::<Result<BTreeMap<_, _>, GuardedCampaignReplayClosureError>>()?;
        let mut used = BTreeSet::new();

        for (index, decision) in schedule.decisions().iter().enumerate() {
            let Decision::Selection(decision) = decision else {
                continue;
            };
            let selection = decision.selection()?;
            let selection_id = selection.id()?;
            let Some(record) = records.get(&selection_id) else {
                if require_complete {
                    return Err(GuardedCampaignReplayClosureError::Invalid {
                        reason: "replay closure is missing a schedule selection",
                    });
                }
                continue;
            };
            if record.selection != selection || record.opportunity.scenario() != scenario_id {
                return Err(GuardedCampaignReplayClosureError::Invalid {
                    reason: "replay selection record differs from its schedule or scenario",
                });
            }
            record.validate_references()?;
            // Model-sampled app-random choices use the white-box doorbell rather
            // than the guest selectable catalog; their provenance is checked below.
            if matches!(record.opportunity.source(), ChoiceSource::Guest { .. })
                && !matches!(selection.origin(), SelectionOrigin::ModelSample(_))
                && scenario
                    .selectables()
                    .declaration(record.declaration.name())
                    != Some(&record.declaration)
            {
                return Err(GuardedCampaignReplayClosureError::Invalid {
                    reason: "guest replay choice is not declared by its scenario",
                });
            }
            match selection.origin() {
                SelectionOrigin::Default | SelectionOrigin::LockedReplay => {
                    selection.validate_replay(&record.opportunity, &record.domain)?;
                }
                SelectionOrigin::CampaignBranch { .. } => {
                    let prefix = schedule.prefix(index)?;
                    let parent = Configuration {
                        def: scenario.scenario_def(),
                        schedule: prefix,
                    };
                    let parent = crucible_campaign::ConfigurationId::from_hash(
                        CampaignHash::from_bytes(parent.id().bytes),
                    );
                    selection.validate_branch_replay(
                        &record.opportunity,
                        &record.domain,
                        record.opportunity.branch_point_id(parent),
                    )?;
                }
                SelectionOrigin::ModelSample(_) => {
                    crucible_engine::validate_app_random_model_selection(
                        &selection,
                        &record.declaration,
                        &record.opportunity,
                        &record.domain,
                    )
                    .map_err(|_| {
                        GuardedCampaignReplayClosureError::Invalid {
                            reason: "replay closure has unverified model-sample provenance",
                        }
                    })?;
                }
            }
            used.insert(selection_id);
        }
        if used.len() != records.len() {
            return Err(GuardedCampaignReplayClosureError::Invalid {
                reason: "replay closure contains a selection absent from the schedule",
            });
        }
        Ok(())
    }

    pub(super) fn publish(
        &self,
        repository: &CampaignRepository,
        scenario: &ScenarioDefForm,
        schedule: &Schedule,
    ) -> Result<(), GuardedCampaignReplayClosureError> {
        self.validate_for_schedule(scenario, schedule)?;
        for record in &self.selections {
            let domain = repository.publish_choice_domain(&record.domain)?;
            let declaration = repository.publish_selectable(&record.declaration)?;
            let opportunity = repository.publish_choice_opportunity(&record.opportunity)?;
            let selection = repository.publish_selection(&record.selection)?;
            if domain != record.selection.domain()
                || declaration != record.opportunity.declaration()
                || opportunity != record.selection.opportunity()
                || selection != record.selection.id()?
            {
                return Err(GuardedCampaignReplayClosureError::Invalid {
                    reason: "published replay closure identity changed",
                });
            }
        }
        Ok(())
    }
}

/// Configures a [`crate::ProductionVmLifecycleConfig`] to replay an authenticated
/// artifact schedule and optional campaign choice closure.
///
/// Installs promoted signal-fault and network-fault campaign branch plans from
/// `closure`, app-random producer substitutions derived from `schedule`, and
/// live World-network campaign branch choices not already present on `config`.
///
/// # Errors
///
/// Returns [`GuardedCampaignReplayClosureError`] when `closure` fails schedule
/// validation, a signal-fault or network-fault selection cannot be reconstructed
/// from its authenticated closure record, or an app-random branch references a
/// missing or white-box-disabled node.
pub fn configure_lifecycle_for_schedule_replay(
    mut config: crate::ProductionVmLifecycleConfig,
    scenario: &ScenarioDefForm,
    schedule: &Schedule,
    closure: Option<&GuardedCampaignReplayClosure>,
) -> Result<crate::ProductionVmLifecycleConfig, GuardedCampaignReplayClosureError> {
    if let Some(closure) = closure {
        closure.validate_for_schedule(scenario, schedule)?;
    }

    let target = Configuration {
        def: scenario.scenario_def(),
        schedule: schedule.clone(),
    };

    if let Some(closure) = closure {
        let mut signal_fault_branches = Vec::new();
        let mut network_fault_branches = Vec::new();
        let mut covered_signal_fault_overrides = BTreeSet::new();

        for (index, decision) in schedule.decisions().iter().enumerate() {
            let Some(record) = closure.selection_for_decision(index, schedule)? else {
                continue;
            };
            let Decision::Selection(_) = decision else {
                continue;
            };
            let selection = record.selection();
            match selection.origin() {
                SelectionOrigin::Default => {
                    if matches!(
                        record.opportunity().source(),
                        ChoiceSource::Environment { adapter, .. }
                            if adapter == crucible_engine::NETWORK_FAULT_CAMPAIGN_ADAPTER
                    ) {
                        let parent = Configuration {
                            def: target.def.clone(),
                            schedule: schedule.prefix(index)?,
                        };
                        let selectable = crucible_engine::NetworkFaultSelectable::from_records(
                            scenario,
                            &parent,
                            record.declaration(),
                            record.opportunity(),
                            record.domain(),
                        )
                        .map_err(|_| {
                            GuardedCampaignReplayClosureError::Invalid {
                                reason: "network-fault default selection record is invalid",
                            }
                        })?;
                        let branch = selectable.resolve_default(selection).map_err(|_| {
                            GuardedCampaignReplayClosureError::Invalid {
                                reason: "network-fault default branch failed to resolve",
                            }
                        })?;
                        network_fault_branches.push(branch);
                    }
                }
                SelectionOrigin::CampaignBranch { .. } => {
                    let parent = Configuration {
                        def: target.def.clone(),
                        schedule: schedule.prefix(index)?,
                    };
                    if matches!(
                        record.opportunity().source(),
                        ChoiceSource::Environment { adapter, .. }
                            if adapter == crucible_engine::SIGNAL_FAULT_CAMPAIGN_ADAPTER
                    ) {
                        let selectable = crucible_engine::SignalFaultSelectable::from_records(
                            &parent,
                            record.declaration(),
                            record.opportunity(),
                            record.domain(),
                        )
                        .map_err(|_| {
                            GuardedCampaignReplayClosureError::Invalid {
                                reason: "signal-fault branch selection record is invalid",
                            }
                        })?;
                        let branch = selectable.resolve_branch(selection).map_err(|_| {
                            GuardedCampaignReplayClosureError::Invalid {
                                reason: "signal-fault branch failed to resolve",
                            }
                        })?;
                        let end = index.checked_add(branch.decisions().len()).ok_or(
                            GuardedCampaignReplayClosureError::Invalid {
                                reason: "signal-fault branch schedule length overflowed",
                            },
                        )?;
                        if end > schedule.len()
                            || schedule.decisions()[index..end] != *branch.decisions()
                        {
                            return Err(GuardedCampaignReplayClosureError::Invalid {
                                reason: "signal-fault branch decisions differ from schedule",
                            });
                        }
                        if branch.decisions().len() == 2 {
                            covered_signal_fault_overrides.insert(index + 1);
                        }
                        signal_fault_branches.push(branch);
                    }
                    if matches!(
                        record.opportunity().source(),
                        ChoiceSource::Environment { adapter, .. }
                            if adapter == crucible_engine::NETWORK_FAULT_CAMPAIGN_ADAPTER
                    ) {
                        let selectable = crucible_engine::NetworkFaultSelectable::from_records(
                            scenario,
                            &parent,
                            record.declaration(),
                            record.opportunity(),
                            record.domain(),
                        )
                        .map_err(|_| {
                            GuardedCampaignReplayClosureError::Invalid {
                                reason: "network-fault branch selection record is invalid",
                            }
                        })?;
                        let branch = selectable.resolve_branch(selection).map_err(|_| {
                            GuardedCampaignReplayClosureError::Invalid {
                                reason: "network-fault branch failed to resolve",
                            }
                        })?;
                        network_fault_branches.push(branch);
                    }
                }
                SelectionOrigin::LockedReplay | SelectionOrigin::ModelSample(_) => {}
            }
        }

        if schedule.decisions().iter().enumerate().any(|(index, decision)| {
            matches!(decision, Decision::Override(override_decision) if override_decision.point.key.starts_with("signal-fault/"))
                && !covered_signal_fault_overrides.contains(&index)
        }) {
            return Err(GuardedCampaignReplayClosureError::Invalid {
                reason: "schedule contains an unbound signal-fault override",
            });
        }

        if !signal_fault_branches.is_empty() || !network_fault_branches.is_empty() {
            let plan = crucible_engine::SignalFaultCampaignReplayPlan::new(
                target.clone(),
                signal_fault_branches,
            )
            .map_err(|_| GuardedCampaignReplayClosureError::Invalid {
                reason: "signal-fault campaign replay plan is invalid",
            })?
            .with_network_branches(network_fault_branches)
            .map_err(|_| GuardedCampaignReplayClosureError::Invalid {
                reason: "network-fault campaign replay plan is invalid",
            })?;
            config = config.with_signal_fault_campaign_replay(plan);
        }
    }

    let (app_random_selections, app_random_plans) =
        crate::qemu_campaign_lifecycle::app_random_branch_replay(&target).map_err(|_| {
            GuardedCampaignReplayClosureError::Invalid {
                reason: "app-random branch replay plan is invalid",
            }
        })?;
    if app_random_plans.keys().any(|node| {
        !scenario
            .world()
            .vm_nodes()
            .iter()
            .any(|vm| vm.id == *node && vm.white_box == crucible_engine::WhiteBoxPolicy::Enabled)
    }) {
        return Err(GuardedCampaignReplayClosureError::Invalid {
            reason: "app-random branch plan names a missing or white-box-disabled VM",
        });
    }
    if !app_random_selections.is_empty() || !app_random_plans.is_empty() {
        config = config.with_app_random_branch_replay(app_random_selections, app_random_plans);
    }

    let mut additional_network_choices = Vec::new();
    for decision in schedule.decisions() {
        let Decision::Selection(selection_decision) = decision else {
            continue;
        };
        let selection = selection_decision.selection()?;
        if selection_decision.is_campaign_branch()
            && crucible_engine::is_live_world_network_selection(&selection)
            && !config.branch_network_choices().contains(selection_decision)
            && !additional_network_choices.contains(selection_decision)
        {
            additional_network_choices.push(selection_decision.clone());
        }
    }
    if !additional_network_choices.is_empty() {
        config = config.append_branch_network_choices(additional_network_choices);
    }

    Ok(config)
}

/// Authenticates a remote resume envelope against its exact checkpoint source.
///
/// # Errors
///
/// Returns [`GuardedCampaignReplayClosureError`] when the envelope uses an
/// unknown schema, the restored checkpoint identity differs, or the canonical
/// closure does not cover the exact supplied scenario and schedule.
pub fn validate_remote_resume_replay_closure(
    scenario: &ScenarioDefForm,
    configuration: &Configuration,
    checkpoint: &crucible_engine::Checkpoint,
    envelope: &crucible_control_api::ResumeReplayClosure,
) -> Result<(), GuardedCampaignReplayClosureError> {
    if envelope.schema_version() != GuardedCampaignReplayClosure::SCHEMA_VERSION {
        return Err(GuardedCampaignReplayClosureError::UnsupportedSchema {
            actual: envelope.schema_version(),
            expected: GuardedCampaignReplayClosure::SCHEMA_VERSION,
        });
    }

    let scenario_def = scenario.scenario_def();
    let configuration_id = configuration.id();
    if scenario_def != configuration.def
        || checkpoint.id != configuration_id
        || checkpoint.configuration != configuration_id
        || checkpoint.scenario_ref != scenario_def.id()
    {
        return Err(GuardedCampaignReplayClosureError::ResumeSourceMismatch);
    }

    let closure = GuardedCampaignReplayClosure::from_canonical_bytes(envelope.payload())?;
    closure.validate_for_schedule(scenario, &configuration.schedule)
}

fn charge_resolved_selection(
    encoded_bytes: &mut usize,
    resolved: &ResolvedSelection,
) -> Result<(), GuardedCampaignReplayClosureError> {
    charge_canonical_record(encoded_bytes, resolved.domain().canonical_bytes())?;
    charge_canonical_record(encoded_bytes, resolved.declaration().canonical_bytes())?;
    charge_canonical_record(encoded_bytes, resolved.opportunity().canonical_bytes())?;
    charge_canonical_record(encoded_bytes, resolved.selection().canonical_bytes())?;
    Ok(())
}

fn charge_selection_record(
    encoded_bytes: &mut usize,
    record: &GuardedCampaignReplaySelection,
) -> Result<(), GuardedCampaignReplayClosureError> {
    charge_canonical_record(encoded_bytes, record.domain.canonical_bytes())?;
    charge_canonical_record(encoded_bytes, record.declaration.canonical_bytes())?;
    charge_canonical_record(encoded_bytes, record.opportunity.canonical_bytes())?;
    charge_canonical_record(encoded_bytes, record.selection.canonical_bytes())?;
    Ok(())
}

fn charge_canonical_record(
    encoded_bytes: &mut usize,
    record: Vec<u8>,
) -> Result<(), GuardedCampaignReplayClosureError> {
    *encoded_bytes = encoded_bytes
        .checked_add(std::mem::size_of::<u32>())
        .and_then(|bytes| bytes.checked_add(record.len()))
        .ok_or(GuardedCampaignReplayClosureError::Invalid {
            reason: "replay closure encoded size overflowed",
        })?;
    if *encoded_bytes > MAX_REPLAY_CLOSURE_BYTES {
        return Err(GuardedCampaignReplayClosureError::Invalid {
            reason: "replay closure exceeds its encoded byte bound",
        });
    }
    Ok(())
}

impl GuardedCampaignReplaySelection {
    fn from_resolved(resolved: &ResolvedSelection) -> Self {
        Self {
            domain: resolved.domain().clone(),
            declaration: resolved.declaration().clone(),
            opportunity: resolved.opportunity().clone(),
            selection: resolved.selection().clone(),
        }
    }

    pub(crate) const fn selection(&self) -> &Selection {
        &self.selection
    }

    pub(crate) const fn opportunity(&self) -> &ChoiceOpportunity {
        &self.opportunity
    }

    pub(crate) const fn declaration(&self) -> &SelectableDeclaration {
        &self.declaration
    }

    pub(crate) const fn domain(&self) -> &ChoiceDomain {
        &self.domain
    }

    #[cfg(test)]
    pub(crate) fn guest_owner(&self) -> Option<&str> {
        match self.opportunity.source() {
            ChoiceSource::Guest { node, .. } => Some(node),
            _ => None,
        }
    }

    fn validate_references(&self) -> Result<(), GuardedCampaignReplayClosureError> {
        self.opportunity
            .validate_references(&self.declaration, &self.domain)?;
        self.selection
            .validate_resolved_references(&self.opportunity, &self.domain)?;
        Ok(())
    }
}

/// Failure while encoding, decoding, or authenticating a replay closure.
#[derive(Debug, Error)]
pub enum GuardedCampaignReplayClosureError {
    /// The remote envelope uses a closure schema this daemon does not understand.
    #[error("unsupported campaign replay closure schema version {actual}; expected {expected}")]
    UnsupportedSchema {
        /// Version supplied by the caller.
        actual: u32,
        /// Version supported by this daemon.
        expected: u32,
    },
    /// The envelope source differs from the checkpoint configuration being restored.
    #[error("campaign replay closure source differs from the restored checkpoint configuration")]
    ResumeSourceMismatch,
    /// A canonical campaign choice record was invalid.
    #[error("campaign replay closure record is invalid: {0}")]
    Codec(#[from] CampaignCodecError),
    /// A schedule prefix could not be reconstructed canonically.
    #[error("campaign replay closure schedule is invalid: {0}")]
    Schedule(#[from] crucible_engine::ScheduleError),
    /// Publishing or resolving a closure record failed.
    #[error("campaign replay closure repository operation failed: {0}")]
    Repository(#[from] CampaignRepositoryError),
    /// Reserving bounded closure storage failed.
    #[error("campaign replay closure allocation failed: {0}")]
    Allocation(#[source] std::collections::TryReserveError),
    /// The closure did not match its canonical schema or selected schedule.
    #[error("campaign replay closure is invalid: {reason}")]
    Invalid {
        /// Stable failure reason.
        reason: &'static str,
    },
}

pub(super) fn schedule_selection_ids(
    schedule: &Schedule,
) -> Result<Vec<SelectionId>, GuardedCampaignReplayClosureError> {
    let mut ids = BTreeSet::new();
    for decision in schedule.decisions() {
        if let Decision::Selection(decision) = decision {
            ids.insert(decision.selection()?.id()?);
            if ids.len() > MAX_REPLAY_CLOSURE_SELECTIONS {
                return Err(GuardedCampaignReplayClosureError::Invalid {
                    reason: "selection count exceeds the replay-closure bound",
                });
            }
        }
    }
    Ok(ids.into_iter().collect())
}

fn append_record(
    output: &mut Vec<u8>,
    record: &[u8],
) -> Result<(), GuardedCampaignReplayClosureError> {
    let length =
        u32::try_from(record.len()).map_err(|_| GuardedCampaignReplayClosureError::Invalid {
            reason: "replay closure record length cannot be represented",
        })?;
    append_bytes(output, &length.to_le_bytes())?;
    append_bytes(output, record)
}

fn append_bytes(
    output: &mut Vec<u8>,
    bytes: &[u8],
) -> Result<(), GuardedCampaignReplayClosureError> {
    let next = output.len().checked_add(bytes.len()).ok_or(
        GuardedCampaignReplayClosureError::Invalid {
            reason: "replay closure encoded size overflowed",
        },
    )?;
    if next > MAX_REPLAY_CLOSURE_BYTES {
        return Err(GuardedCampaignReplayClosureError::Invalid {
            reason: "replay closure exceeds its encoded byte bound",
        });
    }
    output
        .try_reserve(bytes.len())
        .map_err(GuardedCampaignReplayClosureError::Allocation)?;
    output.extend_from_slice(bytes);
    Ok(())
}

struct ReplayClosureDecoder<'a> {
    bytes: &'a [u8],
    cursor: usize,
}

impl<'a> ReplayClosureDecoder<'a> {
    fn new(bytes: &'a [u8]) -> Result<Self, GuardedCampaignReplayClosureError> {
        if bytes.get(..REPLAY_CLOSURE_MAGIC.len()) != Some(REPLAY_CLOSURE_MAGIC) {
            return Err(GuardedCampaignReplayClosureError::Invalid {
                reason: "replay closure has an invalid header",
            });
        }
        Ok(Self {
            bytes,
            cursor: REPLAY_CLOSURE_MAGIC.len(),
        })
    }

    fn read_u32(&mut self) -> Result<u32, GuardedCampaignReplayClosureError> {
        let end = self
            .cursor
            .checked_add(4)
            .ok_or(GuardedCampaignReplayClosureError::Invalid {
                reason: "replay closure offset overflowed",
            })?;
        let value =
            self.bytes
                .get(self.cursor..end)
                .ok_or(GuardedCampaignReplayClosureError::Invalid {
                    reason: "replay closure is truncated",
                })?;
        self.cursor = end;
        Ok(u32::from_le_bytes(value.try_into().map_err(|_| {
            GuardedCampaignReplayClosureError::Invalid {
                reason: "replay closure integer is truncated",
            }
        })?))
    }

    fn read_record(&mut self) -> Result<&'a [u8], GuardedCampaignReplayClosureError> {
        let length = self.read_u32()? as usize;
        let end =
            self.cursor
                .checked_add(length)
                .ok_or(GuardedCampaignReplayClosureError::Invalid {
                    reason: "replay closure record offset overflowed",
                })?;
        let record =
            self.bytes
                .get(self.cursor..end)
                .ok_or(GuardedCampaignReplayClosureError::Invalid {
                    reason: "replay closure record is truncated",
                })?;
        self.cursor = end;
        Ok(record)
    }

    fn finish(self) -> Result<(), GuardedCampaignReplayClosureError> {
        if self.cursor != self.bytes.len() {
            return Err(GuardedCampaignReplayClosureError::Invalid {
                reason: "replay closure has trailing bytes",
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collection_charge_includes_record_framing_before_retention() {
        let mut encoded_bytes = MAX_REPLAY_CLOSURE_BYTES - std::mem::size_of::<u32>();
        assert!(matches!(
            charge_canonical_record(&mut encoded_bytes, vec![0]),
            Err(GuardedCampaignReplayClosureError::Invalid {
                reason: "replay closure exceeds its encoded byte bound"
            })
        ));
    }
}
