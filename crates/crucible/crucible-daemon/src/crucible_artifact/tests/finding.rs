//! Finding replay and minimization preparation tests.

use super::*;

#[test]
fn verifier_backed_store_replays_finding_before_reproduction_publication() {
    let scenario = crucible_engine::happy_path_scenario()
        .expect("happy-path scenario")
        .scenario;
    let configuration = Configuration {
        def: scenario.scenario_def(),
        schedule: Schedule::empty(),
    };
    let finding = FindingReproductionArtifact::capture(
        FindingDiscoveryPath::StateSpaceSearch,
        ContentHash::from_bytes(b"stable-failure-fingerprint"),
        &scenario,
        &configuration,
    )
    .expect("capture finding reproduction");
    let repository = Arc::new(CampaignRepository::new(
        Arc::new(MemoryBlobBackend::new(
            "crucible-reproduction-import",
            u64::MAX,
        )),
        Arc::new(MemoryRefBackend::new()),
    ));
    let store = CrucibleCampaignArtifactStore::new(Arc::clone(&repository));

    let id = store
        .import_reproduction(&finding)
        .expect("import verified reproduction");
    let stored = repository
        .load_reproduction_artifact(id)
        .expect("load stored reproduction");
    assert_eq!(
        stored.finding_fingerprint(),
        CampaignHash::from_bytes(finding.finding_fingerprint.bytes)
    );
    assert_eq!(
        crucible_engine::ReproductionArtifact::from_compact_binary(stored.payload())
            .expect("decode stored reproduction")
            .replay()
            .expect("replay stored reproduction"),
        finding.replay
    );

    let minimization_config = MinimizationConfig::automatic_interesting_suffix(
        crucible_engine::Seed::from_u64(0x5151),
        finding.artifact.schedule(),
    );
    let run = finding
        .minimize(minimization_config.clone(), |_| {
            Ok(Some(finding.finding_fingerprint))
        })
        .expect("verify deterministic minimization");
    let mislabeled = repository
        .publish_reproduction_artifact(
            stored.scenario(),
            stored.scenario_artifact(),
            stored.configuration(),
            stored.configuration_artifact(),
            stored.finding_fingerprint(),
            CRUCIBLE_REPRODUCTION_PAYLOAD_SCHEMA_V4 + 1,
            stored.payload().to_vec(),
        )
        .expect("publish structurally valid mislabeled reproduction");
    assert!(matches!(
        store.import_minimized_reproduction(mislabeled, &run, |_| {
            Ok(Some(finding.finding_fingerprint))
        }),
        Err(CrucibleArtifactError::SemanticIdentityMismatch {
            artifact: "minimization original"
        })
    ));
    let minimized = store
        .import_minimized_reproduction(id, &run, |_| Ok(Some(finding.finding_fingerprint)))
        .expect("import minimized reproduction");
    let minimized = repository
        .load_reproduction_artifact(minimized)
        .expect("load minimized reproduction");
    assert_eq!(minimized.schema_version(), 2);
    let minimization = minimized
        .minimization()
        .expect("retained minimization evidence");
    assert_eq!(minimization.original(), id);
    assert_eq!(
        minimization.policy_schema(),
        CRUCIBLE_MINIMIZATION_POLICY_SCHEMA_V3
    );
    assert!(
        minimization
            .policy()
            .starts_with(CRUCIBLE_MINIMIZATION_POLICY_MAGIC_V3)
    );
    assert_eq!(
        minimization.policy(),
        encode_crucible_minimization_policy(minimization_config)
    );
}

#[test]
fn finding_candidate_preparation_deduplicates_bounded_replay_records_without_writes() {
    let scenario = crucible_engine::happy_path_scenario()
        .expect("happy-path scenario")
        .scenario;
    let schedule = Schedule::empty().appended(Decision::DeliveryOrder(DeliveryOrderDecision {
        at: VirtualTime { ticks: 1 },
        order: Vec::new(),
    }));
    let configuration = Configuration {
        def: scenario.scenario_def(),
        schedule,
    };
    let fingerprint = ContentHash::from_bytes(b"prepared-finding-fingerprint");
    let finding = FindingReproductionArtifact::capture(
        FindingDiscoveryPath::StateSpaceSearch,
        fingerprint,
        &scenario,
        &configuration,
    )
    .expect("capture finding reproduction");
    let signature = FindingSignature::new(
        FindingKind::Divergence,
        CampaignHash::from_bytes(fingerprint.bytes),
        None,
        String::from("qemu.replay-divergence"),
        None,
        BTreeSet::new(),
    )
    .expect("stable finding signature");
    let seed = crucible_engine::Seed::from_u64(0x5eed);
    let mut transcript = CrucibleFindingReplayTranscript::new();
    let first = minimize_signature_preserving_finding(
        &finding,
        &signature,
        seed,
        FindingReplayPass::Minimization,
        &mut transcript,
        |candidate| Ok(replay_evidence(candidate, signature.clone())),
    )
    .expect("first replay pass");
    let second = minimize_signature_preserving_finding(
        &finding,
        &signature,
        seed,
        FindingReplayPass::Verification,
        &mut transcript,
        |candidate| Ok(replay_evidence(candidate, signature.clone())),
    )
    .expect("second replay pass");
    assert_eq!(first, second);
    assert!(first.shrank());
    assert_eq!(transcript.minimization_pass.len(), first.attempts.len() + 1);
    assert_eq!(transcript.verification_pass.len(), first.attempts.len() + 1);

    let observation_content = ContentId::for_bytes(
        ObjectKind::Observation,
        crucible_campaign::CampaignRecordKind::Observation.schema_version(),
        b"prepared-finding-observation",
    );
    let observation = ObservationId::parse(&format!(
        "crucible.campaign.observation@{observation_content}"
    ))
    .expect("observation ID");
    let repository = Arc::new(CampaignRepository::new(
        Arc::new(MemoryBlobBackend::new(
            "prepared-finding-no-write",
            u64::MAX,
        )),
        Arc::new(MemoryRefBackend::new()),
    ));
    let mut truncated = transcript.clone();
    truncated.verification_pass.pop();
    assert!(matches!(
        prepare_signature_preserving_minimized_finding_candidate(
            signature.clone(),
            observation,
            &finding,
            FindingExactPins::default(),
            seed,
            truncated,
        ),
        Err(CrucibleArtifactError::SemanticIdentityMismatch {
            artifact: "finding minimization replay observation count"
        })
    ));

    let prepared = prepare_signature_preserving_minimized_finding_candidate(
        signature,
        observation,
        &finding,
        FindingExactPins::default(),
        seed,
        transcript,
    )
    .expect("prepare finding candidate");
    assert_eq!(prepared.replay_record_count(), 5);
    assert!(prepared.replay_record_bytes() > 0);
    assert!(
        repository
            .load_scenario_artifact(prepared.scenario().id().expect("scenario ID"))
            .is_err()
    );
    assert!(
        repository
            .load_reproduction_artifact(prepared.original().id().expect("original ID"))
            .is_err()
    );
}

#[test]
fn finding_replay_retains_nonempty_configuration_target_and_causal_evidence() {
    let scenario = crucible_engine::happy_path_scenario()
        .expect("happy-path scenario")
        .scenario;
    let schedule = Schedule::empty().appended(Decision::DeliveryOrder(DeliveryOrderDecision {
        at: VirtualTime { ticks: 1 },
        order: Vec::new(),
    }));
    let configuration = Configuration {
        def: scenario.scenario_def(),
        schedule,
    };
    let fingerprint = ContentHash::from_bytes(b"owned-replay-evidence-fingerprint");
    let finding = FindingReproductionArtifact::capture(
        FindingDiscoveryPath::StateSpaceSearch,
        fingerprint,
        &scenario,
        &configuration,
    )
    .expect("capture finding reproduction");
    let scenario_record = encode_crucible_scenario_artifact(&scenario).expect("scenario record");
    let original_configuration =
        encode_crucible_configuration_artifact(&scenario_record, finding.artifact.schedule())
            .expect("original configuration");
    let properties = PropertyVerdictSet::new(BTreeMap::new()).expect("empty properties");
    let property_id = properties.id().expect("property ID");
    let signature = FindingSignature::new(
        FindingKind::Divergence,
        CampaignHash::from_bytes(fingerprint.bytes),
        None,
        String::from("qemu.replay-divergence"),
        Some(FindingTarget::Configuration(
            original_configuration.id().expect("configuration ID"),
        )),
        BTreeSet::from([property_id.content_id()]),
    )
    .expect("targeted finding signature");
    let seed = crucible_engine::Seed::from_u64(0xe71d);
    let mut transcript = CrucibleFindingReplayTranscript::new();
    for pass in [
        FindingReplayPass::Minimization,
        FindingReplayPass::Verification,
    ] {
        minimize_signature_preserving_finding(
            &finding,
            &signature,
            seed,
            pass,
            &mut transcript,
            |candidate| {
                let scenario =
                    encode_crucible_scenario_artifact(candidate.artifact.scenario_form())
                        .expect("candidate scenario");
                let candidate_configuration = encode_crucible_configuration_artifact(
                    &scenario,
                    candidate.artifact.schedule(),
                )
                .expect("candidate configuration");
                let candidate_signature = FindingSignature::new(
                    FindingKind::Divergence,
                    CampaignHash::from_bytes(fingerprint.bytes),
                    None,
                    String::from("qemu.replay-divergence"),
                    Some(FindingTarget::Configuration(
                        candidate_configuration
                            .id()
                            .expect("candidate configuration ID"),
                    )),
                    BTreeSet::from([property_id.content_id()]),
                )
                .expect("candidate signature");
                Ok(CrucibleFindingReplayEvidence::new(
                    Some(candidate_signature),
                    candidate_configuration,
                    crate::crucible_measurement::empty_test_measurement_set(),
                    properties.clone(),
                    CoverageProjection::new(BTreeSet::new(), BTreeSet::new()).expect("coverage"),
                    Vec::new(),
                    Vec::new(),
                )
                .expect("candidate replay evidence"))
            },
        )
        .expect("targeted replay pass");
    }
    let observation_content = ContentId::for_bytes(
        ObjectKind::Observation,
        crucible_campaign::CampaignRecordKind::Observation.schema_version(),
        b"targeted-finding-observation",
    );
    let observation = ObservationId::parse(&format!(
        "crucible.campaign.observation@{observation_content}"
    ))
    .expect("observation ID");
    let prepared = prepare_signature_preserving_minimized_finding_candidate(
        signature.clone(),
        observation,
        &finding,
        FindingExactPins::default(),
        seed,
        transcript,
    )
    .expect("prepare targeted finding");
    let retained = prepared
        .bundle()
        .signature_minimization()
        .minimization_pass();
    assert!(
        retained.iter().flatten().all(|observed| {
            observed.target().is_some() && !observed.causal_evidence().is_empty()
        })
    );
    assert!(prepared.replay_records.configurations.iter().any(|record| {
        record.id().ok() == Some(original_configuration.id().expect("configuration ID"))
    }));
    assert!(
        prepared
            .replay_records
            .properties
            .iter()
            .any(|record| record.id().ok() == Some(property_id))
    );
}

#[test]
fn finding_preparation_minimizes_across_multiple_campaign_branches_using_full_controllable_window()
{
    let scenario = crucible_engine::happy_path_scenario()
        .expect("happy-path scenario")
        .scenario;
    let scenario_def = scenario.scenario_def();
    let node_id = scenario
        .world()
        .vm_nodes()
        .first()
        .expect("happy-path node")
        .id
        .clone();
    let selectable_first = crucible_engine::AppRandomSelectable::new(
        &scenario_def,
        node_id.clone(),
        crucible_engine::RngStreamId::from_name("daemon-finding-prep/multi-branch"),
        1,
        8,
    )
    .expect("first app-random selectable");
    let selectable_second = crucible_engine::AppRandomSelectable::new(
        &scenario_def,
        node_id,
        crucible_engine::RngStreamId::from_name("daemon-finding-prep/multi-branch"),
        2,
        8,
    )
    .expect("second app-random selectable");
    let make_override = |key: &str| {
        Decision::Override(crucible_engine::OverrideDecision {
            point: crucible_engine::SchedulingPoint {
                key: key.to_owned(),
            },
            choice: crucible_engine::ChoiceTag {
                name: String::from("active"),
            },
        })
    };

    // Build a multi-branch schedule:
    //   [noise-0, earlier-branch, noise-1, later-branch, causal-crash, noise-2]
    // Under the pre-fix LatestCampaignBranch suffix window, indices 0..3 would
    // be frozen forever; under FullControllableWindow + causal ddmin, ALL
    // earlier irrelevant branches and overrides are shrunk away to [causal-crash].
    let mut decisions = vec![make_override("noise-0")];
    let parent_first = Configuration {
        def: scenario_def.clone(),
        schedule: Schedule::from_decisions(decisions.clone()),
    };
    let branch_first = selectable_first
        .branch_selection(&parent_first, 2)
        .expect("earlier branch selection");
    let discovery_first = selectable_first
        .into_discovery()
        .expect("earlier branch discovery");
    decisions.push(Decision::Selection(SelectionDecision::new(&branch_first)));
    decisions.push(make_override("noise-1"));
    let parent_second = Configuration {
        def: scenario_def.clone(),
        schedule: Schedule::from_decisions(decisions.clone()),
    };
    let branch_second = selectable_second
        .branch_selection(&parent_second, 5)
        .expect("later branch selection");
    let discovery_second = selectable_second
        .into_discovery()
        .expect("later branch discovery");
    decisions.push(Decision::Selection(SelectionDecision::new(&branch_second)));
    decisions.push(make_override("causal-crash"));
    decisions.push(make_override("noise-2"));

    let branch_records = [
        (
            branch_first.id().expect("branch_first id"),
            discovery_first,
            branch_first,
        ),
        (
            branch_second.id().expect("branch_second id"),
            discovery_second,
            branch_second,
        ),
    ];

    let configuration = Configuration {
        def: scenario_def,
        schedule: Schedule::from_decisions(decisions),
    };
    let fingerprint = ContentHash::from_bytes(b"multi-branch-guest-crash-fingerprint");
    let finding = FindingReproductionArtifact::capture(
        FindingDiscoveryPath::StateSpaceSearch,
        fingerprint,
        &scenario,
        &configuration,
    )
    .expect("capture multi-branch finding");

    for (kind, detail) in [
        (FindingKind::GuestCrash, "guest-crash:kernel-panic"),
        (FindingKind::Timeout, "timeout:execution-quanta"),
    ] {
        let signature = FindingSignature::new(
            kind,
            CampaignHash::from_bytes(fingerprint.bytes),
            None,
            detail.to_owned(),
            None,
            BTreeSet::new(),
        )
        .expect("finding signature");
        let seed = crucible_engine::Seed::from_u64(0x4242);
        let mut transcript = CrucibleFindingReplayTranscript::new();
        let mut runs = Vec::new();
        for pass in [
            FindingReplayPass::Minimization,
            FindingReplayPass::Verification,
        ] {
            let run = minimize_signature_preserving_finding(
                &finding,
                &signature,
                seed,
                pass,
                &mut transcript,
                |candidate| {
                    let has_causal = candidate.artifact.schedule().decisions().iter().any(
                        |d| matches!(d, Decision::Override(ov) if ov.point.key == "causal-crash"),
                    );
                    let observed = has_causal.then(|| signature.clone());
                    let scenario_record =
                        encode_crucible_scenario_artifact(candidate.artifact.scenario_form())
                            .expect("candidate scenario");
                    let config_record = encode_crucible_configuration_artifact(
                        &scenario_record,
                        candidate.artifact.schedule(),
                    )
                    .expect("candidate configuration");
                    let mut discoveries = Vec::new();
                    let mut selections = Vec::new();
                    for decision in candidate.artifact.schedule().decisions() {
                        if let Decision::Selection(sel_dec) = decision {
                            let sel_id = sel_dec
                                .selection()
                                .expect("decode selection")
                                .id()
                                .expect("selection id");
                            if let Some((_, disc, sel)) =
                                branch_records.iter().find(|(id, _, _)| *id == sel_id)
                            {
                                discoveries.push(disc.clone());
                                selections.push(sel.clone());
                            }
                        }
                    }
                    Ok(CrucibleFindingReplayEvidence::new(
                        observed,
                        config_record,
                        crate::crucible_measurement::empty_test_measurement_set(),
                        PropertyVerdictSet::new(BTreeMap::new()).expect("empty properties"),
                        CoverageProjection::new(BTreeSet::new(), BTreeSet::new())
                            .expect("empty coverage"),
                        discoveries,
                        selections,
                    )
                    .expect("replay evidence"))
                },
            )
            .expect("signature-preserving minimization pass");
            runs.push(run);
        }

        assert_eq!(runs[0], runs[1]);
        assert!(runs[0].shrank());
        assert_eq!(
            runs[0].interesting_window.map(|w| w.basis()),
            Some(crucible_engine::InterestingScheduleWindowBasis::FullControllableWindow)
        );
        assert_eq!(
            runs[0].minimized.artifact.schedule().len(),
            1,
            "full controllable window must shrink earlier campaign branches for {kind:?}"
        );
        assert!(matches!(
            &runs[0].minimized.artifact.schedule().decisions()[0],
            Decision::Override(ov) if ov.point.key == "causal-crash"
        ));

        let observation_content = ContentId::for_bytes(
            ObjectKind::Observation,
            crucible_campaign::CampaignRecordKind::Observation.schema_version(),
            detail.as_bytes(),
        );
        let observation = ObservationId::parse(&format!(
            "crucible.campaign.observation@{observation_content}"
        ))
        .expect("observation ID");
        let prepared = prepare_signature_preserving_minimized_finding_candidate(
            signature,
            observation,
            &finding,
            FindingExactPins::default(),
            seed,
            transcript,
        )
        .expect("prepare minimized finding candidate");
        assert_eq!(
            prepared
                .minimized()
                .minimization()
                .expect("minimization evidence")
                .policy(),
            encode_crucible_minimization_policy(runs[0].config())
        );
    }
}
