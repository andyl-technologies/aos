//! Canonical campaign observation construction after final QEMU drain.

use super::*;
use crucible_store::content_store::ObjectKind;

pub(super) fn project_boundary(
    mut pending: QemuFreshPendingObservation,
    project_stop: bool,
    supplemental_oracle: Option<(&dyn GuardedCampaignFindingOracle, ContentId)>,
) -> Result<QemuBoundaryProjection, QemuFreshModeledDriverError> {
    validate_live_network_preselection(&pending)?;
    let timeout = retain_modeled_timeout(&mut pending)?;
    let guest_crash = retain_modeled_guest_crash(&pending);
    if project_stop {
        record_assertion_seal_input(&pending);
    }
    let report = check_pending_assertions(&pending)?;
    retain_assertion_proximities(&mut pending, &report)?;
    if project_stop {
        crate::crucible_execution::record_execution_phase_diagnostic(
            "seal-assertions-return",
            format_args!("outcomes={}", report.outcomes().len()),
        );
    }
    let supplemental = supplemental_oracle
        .map(|(oracle, source)| {
            oracle
                .evaluate(&pending.configuration)
                .map(|evaluation| evaluation.map(|evaluation| (evaluation, source)))
        })
        .transpose()
        .map_err(QemuFreshModeledDriverError::SupplementalFinding)?
        .flatten();
    if let Some((evaluation, _)) = &supplemental
        && !report
            .outcomes()
            .iter()
            .any(|outcome| outcome.assertion.name == evaluation.property())
        && !pending
            .input
            .scenario()
            .properties()
            .assertions()
            .iter()
            .any(|assertion| assertion.id.name == evaluation.property())
    {
        return Err(QemuFreshModeledDriverError::ScenarioMismatch);
    }
    let properties = property_verdicts(&report, supplemental.as_ref())?;
    let mut failures: Vec<_> = report
        .violations()
        .iter()
        .cloned()
        .map(FailurePropertyViolationRecord::new)
        .map(FailureClusterReportFailure::property)
        .collect();
    if let Some((evaluation, _)) = &supplemental {
        failures.retain(|failure| {
            !matches!(
                failure,
                FailureClusterReportFailure::Property(record)
                    if record.violation.assertion.name == evaluation.property()
            )
        });
        failures.push(FailureClusterReportFailure::property(
            FailurePropertyViolationRecord::new(evaluation.violation().clone()),
        ));
    }
    if let Some(guest_crash) = guest_crash {
        failures.push(FailureClusterReportFailure::guest_crash(guest_crash));
    }
    if let Some(timeout) = timeout {
        failures.push(FailureClusterReportFailure::timeout(timeout));
    }

    if project_stop {
        crate::crucible_execution::record_execution_phase_diagnostic(
            "seal-configuration-enter",
            format_args!("events={}", pending.event_log.len()),
        );
    }
    let scenario_artifact = encode_crucible_scenario_artifact(pending.input.scenario())?;
    if scenario_artifact.id()? != pending.input.lineage().scenario_content()
        || scenario_artifact.scenario() != pending.input.lineage().scenario()
    {
        return Err(QemuFreshModeledDriverError::ScenarioMismatch);
    }
    let child = encode_crucible_configuration_artifact(
        &scenario_artifact,
        &pending.configuration.schedule,
    )?;
    if project_stop {
        crate::crucible_execution::record_execution_phase_diagnostic(
            "seal-configuration-return",
            format_args!("completed=true"),
        );
        crate::crucible_execution::record_execution_phase_diagnostic(
            "seal-measurements-enter",
            format_args!("events={}", pending.event_log.len()),
        );
    }
    let measurement_publication = campaign_measurements(&pending, child.configuration())?;
    if project_stop {
        crate::crucible_execution::record_execution_phase_diagnostic(
            "seal-measurements-return",
            format_args!("completed=true"),
        );
    }
    let (measurement_evidence, _, measurements) = measurement_publication.into_parts();
    let mut stop = project_stop
        .then(|| stop_outcome(pending.stop, &report))
        .transpose()?;
    if report.verdict().failures().is_empty()
        && let Some((evaluation, _)) = &supplemental
        && let Some(stop) = &mut stop
    {
        *stop = StopOutcome::AssertionFailure(evaluation.property().to_owned());
    }
    if project_stop {
        crate::crucible_execution::record_execution_phase_diagnostic(
            "seal-coverage-enter",
            format_args!("events={}", pending.event_log.len()),
        );
    }
    let coverage = coverage_projection(&pending.event_log)?;
    if project_stop {
        crate::crucible_execution::record_execution_phase_diagnostic(
            "seal-coverage-return",
            format_args!("completed=true"),
        );
    }
    let discovered_choices = pending.discoveries.into_values().collect::<Vec<_>>();
    let discovered_ids = discovered_choices
        .iter()
        .map(|discovery| discovery.opportunity().id())
        .collect::<Result<BTreeSet<_>, _>>()?;
    let produced_selections = produced_selections_after_start(
        pending.input.start().configuration(),
        &pending.configuration,
        &discovered_ids,
    )?;
    Ok(QemuBoundaryProjection {
        input: pending.input,
        child,
        measurement_evidence,
        measurements,
        properties,
        failures,
        coverage,
        discovered_choices,
        discovered_ids,
        produced_selections,
        stop,
    })
}

/// Counts retained input classes only after the existing opt-in notice is admitted.
/// These counts do not authenticate the log or decide checker eligibility.
fn record_assertion_seal_input(pending: &QemuFreshPendingObservation) {
    crate::crucible_execution::record_execution_phase_diagnostic_lazy(
        "seal-assertions-enter",
        || {
            let mut observable = 0;
            let mut causal = 0;
            let mut boundaries = 0;
            let mut enabled_markers = 0;
            let mut backwards_points = 0;
            let mut latest_ticks = 0;
            for entry in &pending.event_log {
                match entry.payload() {
                    SchedulerEventLogPayload::Observable(payload) => {
                        observable += 1;
                        if let ObservableEventPayload::GuestAssertionMarker { node, .. } = payload
                            && pending.input.scenario().world().vm_nodes().iter().any(
                                |world_node| {
                                    world_node.id == *node
                                        && world_node.white_box
                                            == crucible_engine::WhiteBoxPolicy::Enabled
                                },
                            )
                        {
                            enabled_markers += 1;
                        }
                    }
                    SchedulerEventLogPayload::ResolvedHappening(_)
                    | SchedulerEventLogPayload::Decision(_) => causal += 1,
                    SchedulerEventLogPayload::EvaluationBoundary(_) => boundaries += 1,
                    _ => {}
                }
                latest_ticks = latest_ticks.max(entry.at().ticks);
                if latest_ticks
                    > crucible_engine::EventEvaluationPoint::event_log_entry(entry)
                        .at()
                        .ticks
                {
                    backwards_points += 1;
                }
            }
            format!(
                "events={} properties={} observable={observable} causal={causal} boundaries={boundaries} enabled_markers={enabled_markers} backwards_points={backwards_points}",
                pending.event_log.len(),
                pending.input.scenario().properties().assertions().len()
            )
        },
    );
}

pub(super) fn campaign_measurements(
    pending: &QemuFreshPendingObservation,
    configuration: crucible_campaign::ConfigurationId,
) -> Result<crate::CrucibleMeasurementPublication, QemuFreshModeledDriverError> {
    let definitions = pending.input.scenario().measurements();
    let mut node_icounts = BTreeMap::new();
    for entry in &pending.event_log {
        if let (Some(node), Some(retired)) = (&entry.time().stamp.node, entry.time().stamp.retired)
        {
            node_icounts
                .entry(node.clone())
                .and_modify(|value: &mut crucible_engine::Icount| {
                    *value = (*value).max(retired);
                })
                .or_insert(retired);
        }
    }
    let terminal = MeasurementTerminalState {
        scenario_ready_at: pending
            .event_log
            .iter()
            .find(|entry| entry.event_payload().kind() == "scenario_ready")
            .map(SchedulerEventLogEntry::at),
        at: pending
            .event_log
            .last()
            .map_or(pending.terminal_at, |entry| {
                pending.terminal_at.max(entry.at())
            }),
        node_icounts,
        scheduler_quiescent: pending
            .terminal_quiescence
            .as_ref()
            .is_some_and(SchedulerQuiescence::is_quiescent),
    };
    let publication = match &pending.stop {
        ModeledStop::ObservationReached { evidence, .. } => {
            evaluate_crucible_observation_measurement_publication(
                pending.input.lineage().scenario(),
                configuration,
                definitions,
                pending.event_log.clone(),
                terminal,
                *evidence,
                MAX_QEMU_CAMPAIGN_EVENT_LOG_BYTES,
            )
        }
        _ => evaluate_crucible_measurement_publication(
            pending.input.lineage().scenario(),
            configuration,
            definitions,
            pending.event_log.clone(),
            terminal,
            MAX_QEMU_CAMPAIGN_EVENT_LOG_BYTES,
        ),
    };
    publication.map_err(QemuFreshModeledDriverError::Measurements)
}

fn retain_assertion_proximities(
    pending: &mut QemuFreshPendingObservation,
    report: &crucible_engine::HostAssertionReport,
) -> Result<(), QemuFreshModeledDriverError> {
    if report.proximities().is_empty() {
        return Ok(());
    }
    let terminal_at = pending
        .event_log
        .last()
        .map_or(pending.terminal_at, |entry| {
            pending.terminal_at.max(entry.at())
        });
    let mut entries = Vec::with_capacity(report.proximities().len());
    let mut next_sequence = pending
        .event_log
        .last()
        .map_or(Some(0), |entry| entry.sequence().checked_add(1))
        .ok_or(QemuFreshModeledDriverError::LimitExceeded {
            limit: "fresh-campaign-event-log-sequence",
        })?;
    for proximity in report.proximities() {
        let already_retained = pending.event_log.iter().any(|entry| {
            matches!(
                entry.payload(),
                SchedulerEventLogPayload::Observable(
                    ObservableEventPayload::AssertionProximity {
                        assertion,
                        quantifier,
                        distance,
                        ..
                    }
                ) if *assertion == proximity.assertion
                    && *quantifier == proximity.quantifier
                    && *distance == proximity.distance
            )
        });
        if already_retained {
            continue;
        }
        let at = if proximity.at <= terminal_at {
            proximity.at
        } else {
            terminal_at
        };
        entries.push(SchedulerEventLogEntry::assertion_proximity(
            next_sequence,
            at,
            proximity,
        ));
        next_sequence =
            next_sequence
                .checked_add(1)
                .ok_or(QemuFreshModeledDriverError::LimitExceeded {
                    limit: "fresh-campaign-event-log-sequence",
                })?;
    }
    if !entries.is_empty() {
        append_event_entries(
            &mut pending.event_log,
            &mut pending.event_log_bytes,
            entries,
        )?;
    }
    Ok(())
}

pub(super) fn property_verdicts(
    report: &crucible_engine::HostAssertionReport,
    supplemental: Option<&(GuardedCampaignFindingOracleEvaluation, ContentId)>,
) -> Result<PropertyVerdictSet, QemuFreshModeledDriverError> {
    let mut proximities_by_assertion = BTreeMap::<&str, u64>::new();
    for proximity in report.proximities() {
        let distance = u64::try_from(proximity.distance).unwrap_or(u64::MAX);
        proximities_by_assertion
            .entry(proximity.assertion.name.as_str())
            .and_modify(|current| *current = (*current).min(distance))
            .or_insert(distance);
    }
    let mut properties = BTreeMap::new();
    for outcome in report.outcomes() {
        let verdict = match outcome.kind {
            HostAssertionOutcomeKind::Passed | HostAssertionOutcomeKind::Satisfied => {
                PropertyVerdict::Passed
            }
            HostAssertionOutcomeKind::Violated | HostAssertionOutcomeKind::NeverReachedFail => {
                PropertyVerdict::Failed
            }
            HostAssertionOutcomeKind::Warning
            | HostAssertionOutcomeKind::NeverEvaluated
            | HostAssertionOutcomeKind::NeverTriggered
            | HostAssertionOutcomeKind::NeverReachedWarn => PropertyVerdict::Inconclusive,
        };
        let evidence = PropertyEvidence::new_with_proximity(
            verdict,
            BTreeSet::new(),
            proximities_by_assertion
                .get(outcome.assertion.name.as_str())
                .copied(),
        )?;
        if properties
            .insert(outcome.assertion.name.clone(), evidence)
            .is_some()
        {
            return Err(QemuFreshModeledDriverError::LimitExceeded {
                limit: "fresh-campaign-duplicate-property-outcome",
            });
        }
    }
    if let Some((evaluation, source)) = supplemental {
        properties.insert(
            evaluation.property().to_owned(),
            PropertyEvidence::new(PropertyVerdict::Failed, BTreeSet::from([*source]))?,
        );
    }
    PropertyVerdictSet::new(properties).map_err(Into::into)
}

pub(super) fn build_observation_candidate(
    pending: QemuFreshPendingObservation,
    resolved_effect_trace: Option<Vec<u8>>,
) -> Result<AttemptExecutionProduct, QemuFreshModeledDriverError> {
    build_observation_candidate_inner(pending, None, resolved_effect_trace)
}

pub(super) fn build_observation_candidate_with_supplemental(
    pending: QemuFreshPendingObservation,
    oracle: &dyn GuardedCampaignFindingOracle,
    source: ContentId,
    resolved_effect_trace: Option<Vec<u8>>,
) -> Result<AttemptExecutionProduct, QemuFreshModeledDriverError> {
    build_observation_candidate_inner(pending, Some((oracle, source)), resolved_effect_trace)
}

fn build_observation_candidate_inner(
    pending: QemuFreshPendingObservation,
    supplemental_oracle: Option<(&dyn GuardedCampaignFindingOracle, ContentId)>,
    resolved_effect_trace: Option<Vec<u8>>,
) -> Result<AttemptExecutionProduct, QemuFreshModeledDriverError> {
    crate::crucible_execution::record_execution_phase_diagnostic(
        "seal-effect-trace-enter",
        format_args!(
            "bytes={}",
            resolved_effect_trace.as_ref().map_or(0, Vec::len)
        ),
    );
    if let Some(bytes) = &resolved_effect_trace {
        crucible_engine::model::ResolvedEffectTrace::from_canonical_bytes(
            bytes,
            pending
                .input
                .scenario()
                .plan()
                .fault_signals()
                .resource_limits(),
        )
        .map_err(QemuFreshModeledDriverError::ResolvedEffectTrace)?;
    }
    crate::crucible_execution::record_execution_phase_diagnostic(
        "seal-effect-trace-return",
        format_args!("completed=true"),
    );
    let projection = project_boundary(pending, true, supplemental_oracle)?;
    crate::crucible_execution::record_execution_phase_diagnostic(
        "seal-candidate-enter",
        format_args!("completed_projection=true"),
    );
    let observation = Observation::new(
        projection.input.attempt().id()?,
        Observation::outcome(
            projection.child.configuration(),
            projection.child.id()?,
            projection.input.path().id()?,
            projection
                .stop
                .ok_or(QemuFreshModeledDriverError::SelectedResumeBoundaryMismatch)?,
            projection.measurements.id()?,
            projection.properties.id()?,
            projection.coverage.id()?,
        ),
        projection.discovered_ids,
    )?;
    let observation = match &resolved_effect_trace {
        Some(bytes) => observation.with_resolved_effect_trace(ContentId::for_bytes(
            ObjectKind::Trace,
            1,
            bytes,
        ))?,
        None => observation,
    };
    let candidate = ObservationCandidate::new(
        projection.child,
        projection.measurements,
        projection.properties,
        projection.coverage,
        projection.discovered_choices,
        observation,
    )
    .and_then(|candidate| candidate.with_produced_selections(projection.produced_selections))?;
    let candidate = match resolved_effect_trace {
        Some(bytes) => candidate.with_resolved_effect_trace(bytes)?,
        None => candidate,
    };
    let result =
        PreparedSemanticAttemptResult::new(candidate, vec![projection.measurement_evidence], None)?;
    crate::crucible_execution::record_execution_phase_diagnostic(
        "seal-candidate-return",
        format_args!("completed=true"),
    );
    Ok(AttemptExecutionProduct::prepared_semantic(result))
}

#[cfg(test)]
// crucible-lint: allow panic-shortcut -- unit tests use expect for exact failure localization.
#[allow(clippy::expect_used)]
mod tests {
    use super::*;
    use crucible_engine::{
        AssertionDef, AssertionId, Icount, MemPlace, MemoryCmp, MemoryWidth, NodeId, NodeTemplate,
        ObservableEvent, OfflineAssertionChecker, Predicate, Properties, Property, ReadyPoint,
        ResolvedMemPlace, SchedulerLivenessScenario, SimInstant, SingleScheduler, VirtualTime,
        VmArchitecture, WhiteBoxPolicy, World, WorldNode,
    };

    #[test]
    fn property_verdicts_attach_host_assertion_proximity_distances() {
        let guest = NodeId {
            name: String::from("guest"),
        };
        let world = World::from_nodes(vec![WorldNode {
            id: guest.clone(),
            arch: VmArchitecture::X86_64,
            memory_mib: NodeTemplate::DEFAULT_MEMORY_MIB,
            cmdline: String::new(),
            ready_point: ReadyPoint::FixedIcount {
                icount: Icount { retired: 1 },
            },
            white_box: WhiteBoxPolicy::Disabled,
            smp_vcpus: NodeTemplate::DEFAULT_SMP_VCPUS,
            kernel: None,
            root_image: None,
            initrd: None,
        }])
        .expect("world");
        let properties = Properties::from_assertions_for_world(
            &world,
            vec![AssertionDef {
                id: AssertionId::from_name("counter-reaches-ten"),
                message: String::from("counter reaches ten"),
                property: Property::Sometimes {
                    predicate: Predicate::memory_predicate(
                        guest.clone(),
                        MemPlace::register("rax", MemoryWidth::U64),
                        MemoryCmp::Ge,
                        10,
                    ),
                },
            }],
        )
        .expect("properties");

        let mut scheduler =
            SingleScheduler::new(SchedulerLivenessScenario::from_canonical_material(
                "daemon-proximity-verdicts",
                1,
                SimInstant { ticks: 1 },
                Vec::new(),
                Vec::new(),
            ))
            .expect("scheduler");
        let appended = scheduler
            .append_observable_events([ObservableEvent::memory_sample(
                VirtualTime { ticks: 5 },
                Icount { retired: 5 },
                guest,
                ResolvedMemPlace::register("rax", 8),
                7,
            )])
            .expect("append memory sample");
        let report = OfflineAssertionChecker::new()
            .check_run(&properties, &appended.entries)
            .expect("offline check");
        assert_eq!(report.proximities().len(), 1);
        assert_eq!(report.proximities()[0].distance, 3);

        // Verify SchedulerEventLogEntry::assertion_proximity projects cleanly via
        // event_log_assertion_proximity_projection.
        let proximity_entry = SchedulerEventLogEntry::assertion_proximity(
            1,
            report.proximities()[0].at,
            &report.proximities()[0],
        );
        let projection = crucible_engine::event_log_assertion_proximity_projection(
            std::slice::from_ref(&proximity_entry),
        );
        assert_eq!(projection.entries().len(), 1);
        assert_eq!(projection.entries()[0].distance, 3);

        let verdicts = property_verdicts(&report, None).expect("property verdicts");
        assert_eq!(
            verdicts.properties()["counter-reaches-ten"].proximity_distance(),
            Some(3)
        );
        assert_eq!(
            PropertyVerdictSet::from_canonical_bytes(&verdicts.canonical_bytes())
                .expect("round trip verdicts"),
            verdicts
        );
    }
}
