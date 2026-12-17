//! Campaign finding export round-trip and tamper tests.

use super::*;

struct AllowCampaignFindingExport;

impl crucible_campaign::CampaignPrincipalAuthorizer for AllowCampaignFindingExport {
    fn authorize(
        &self,
        _principal: &crucible_campaign::CampaignPrincipal,
        _operation: crucible_campaign::CampaignServiceOperation,
        _campaign: &crucible_campaign::CampaignName,
        _request_digest: crucible_campaign::CampaignHash,
    ) -> Result<(), crucible_campaign::CampaignAuthorizationError> {
        Ok(())
    }
}

#[test]
pub(super) fn campaign_findings_round_trip_authenticates_occurrence_objects_and_tampering()
-> Result<(), Box<dyn Error>> {
    use std::collections::{BTreeMap, BTreeSet};
    use std::sync::Arc;

    if let Some(input) = std::env::var_os("CRUCIBLE_FINDING_BUNDLE_VALID_ARCHIVE_CHILD") {
        let cli = <crate::Cli as clap::Parser>::try_parse_from([
            std::ffi::OsString::from("crucible"),
            std::ffi::OsString::from("--format"),
            std::ffi::OsString::from("json"),
            std::ffi::OsString::from("campaign"),
            std::ffi::OsString::from("finding-bundle"),
            std::ffi::OsString::from("verify"),
            input,
        ])?;
        let crate::Commands::Campaign(campaign) = &cli.command else {
            return Err(std::io::Error::other("missing parsed campaign command").into());
        };
        let crate::CampaignCommand::FindingBundle(bundle) = &campaign.command else {
            return Err(std::io::Error::other("missing finding bundle command").into());
        };
        let crate::CampaignFindingBundleCommand::Verify(verify) = &bundle.command else {
            return Err(std::io::Error::other("missing finding bundle verification").into());
        };
        let report = crate::cli_campaign::finding_bundle::verify_exported_finding(
            &cli,
            verify,
            cli.output_format(),
        )?;
        let report: serde_json::Value = serde_json::from_str(&report)?;
        let minimization = &report["minimization"];
        assert_eq!(minimization["disposition"], "candidate-accepted");
        assert_eq!(minimization["retained"]["policy_schema"], 3);
        assert_eq!(minimization["retained"]["attempts"][0]["accepted"], true);
        assert!(
            minimization["retained"]["original_schedule_decisions"]
                .as_u64()
                .ok_or_else(|| std::io::Error::other("missing original schedule count"))?
                > minimization["retained"]["minimized_schedule_decisions"]
                    .as_u64()
                    .ok_or_else(|| std::io::Error::other("missing minimized schedule count"))?
        );
        crate::cli_campaign::run_campaign_invocation(&cli, campaign)?;
        return Ok(());
    }

    if let Some(input) = std::env::var_os("CRUCIBLE_FINDING_BUNDLE_INVALID_ARCHIVE_CHILD") {
        let cli = <crate::Cli as clap::Parser>::try_parse_from([
            std::ffi::OsString::from("crucible"),
            std::ffi::OsString::from("--format"),
            std::ffi::OsString::from("json"),
            std::ffi::OsString::from("campaign"),
            std::ffi::OsString::from("finding-bundle"),
            std::ffi::OsString::from("verify"),
            input,
        ])?;
        let crate::Commands::Campaign(campaign) = &cli.command else {
            return Err(std::io::Error::other("missing parsed campaign command").into());
        };
        let error = crate::cli_campaign::run_campaign_invocation(&cli, campaign)
            .err()
            .ok_or_else(|| std::io::Error::other("missing archive unexpectedly verified"))?;
        assert!(error.to_string().contains("archive"));
        return Ok(());
    }

    use crucible_campaign::{
        BudgetGrant, CampaignArchivePolicy, CampaignClient, CampaignCommandId,
        CampaignControlAction, CampaignHash, CampaignLineage, CampaignMode, CampaignName,
        CampaignPolicy, CampaignPrincipal, CampaignRepository, CampaignSeed, ConfigurationId,
        ControlRequest, CoverageProjection, ExplorerPolicy, FairnessPolicy, FindingCandidateBundle,
        FindingCandidateCore, FindingExactPins, FindingExactRetention,
        FindingExactRetentionDisposition, FindingKind, FindingMinimizationAttempt,
        FindingMinimizationEvidence, FindingSignature, FindingSignatureMinimizationEvidence,
        FindingTarget, FindingTriageEvidenceSet, FindingTriageReplayEvidence, MeasurementSet,
        Observation, PropertyEvidence, PropertyVerdict, PropertyVerdictSet,
        RepositoryCampaignService, RetentionPolicy, ScenarioDefId, StopOutcome,
    };
    use crucible_daemon::campaign_store_composition::{
        DirectoryBlobBackend, DirectoryRefBackend, DurabilityRequirement,
    };
    use crucible_store::content_store::{MemoryBlobBackend, MemoryRefBackend};

    const CAMPAIGN: &str = "cli-campaign-findings-finding-export";
    const PROPERTY: &str = "cli-campaign-findings-property";
    const FOREIGN_PROPERTY: &str = "cli-campaign-findings-foreign-property";

    let world = search_frontier_world()?;
    let assertions = [PROPERTY, FOREIGN_PROPERTY]
        .into_iter()
        .map(|name| crucible_engine::AssertionDef {
            id: crucible_engine::AssertionId::from_name(name),
            message: format!("{name} must not fail at the recorded boundary"),
            property: crucible_engine::Property::Always {
                predicate: crucible_engine::Predicate::not(crucible_engine::Predicate::At {
                    at: crucible_engine::VirtualTime { ticks: 7 },
                }),
            },
        })
        .collect();
    let properties = crucible_engine::Properties::from_assertions_for_world(&world, assertions)?;
    let form = crucible_engine::ScenarioDefForm::from_components(
        &world,
        &crucible_engine::Plan::empty(),
        &properties,
        crucible_engine::Seed::default(),
    )?;
    let configuration = crucible_engine::Configuration {
        def: form.scenario_def(),
        schedule: crucible_engine::Schedule::from_decisions(search_frontier_decisions()),
    };
    let minimized_configuration = crucible_engine::Configuration::genesis(form.scenario_def());
    let fingerprint =
        crucible_engine::ContentHash::from_bytes(b"cli-campaign-findings-finding-fingerprint");
    let model_finding = crucible_engine::FindingReproductionArtifact::capture(
        crucible_engine::FindingDiscoveryPath::StateSpaceSearch,
        fingerprint,
        &form,
        &configuration,
    )?;
    let minimized_model_finding = crucible_engine::FindingReproductionArtifact::capture(
        crucible_engine::FindingDiscoveryPath::StateSpaceSearch,
        fingerprint,
        &form,
        &minimized_configuration,
    )?;
    let report = triage_property_evidence_for_violation(
        model_finding.clone(),
        finding_export_violation(&model_finding, PROPERTY)?,
    )?;

    let repository = CampaignRepository::new(
        Arc::new(MemoryBlobBackend::new(
            "cli-campaign-findings-finding-export",
            u64::MAX,
        )),
        Arc::new(MemoryRefBackend::new()),
    );
    let scenario = ScenarioDefId::from_hash(CampaignHash::from_bytes(form.id().bytes));
    let scenario_artifact =
        repository.publish_scenario_artifact(scenario, 1, form.to_compact_binary())?;
    let genesis = ConfigurationId::from_hash(CampaignHash::derive(
        "cli-campaign-findings-test-configuration",
        b"genesis",
    ));
    let genesis_artifact = repository.publish_configuration_artifact(
        scenario,
        scenario_artifact,
        genesis,
        1,
        b"cli v4 genesis".to_vec(),
    )?;
    let lineage = CampaignLineage::new(
        scenario,
        scenario_artifact,
        genesis,
        genesis_artifact,
        "cli-campaign-findings-engine",
        "cli-campaign-findings-qemu",
        BTreeMap::from([(String::from("control"), 1)]),
        1,
        1,
    )?;
    let policy = CampaignPolicy::new(
        CampaignPolicy::identity(
            scenario,
            CampaignSeed::from_bytes([0x47; 32]),
            CampaignMode::Strict,
            ExplorerPolicy::Exhaustive {
                maximum_cardinality: 1,
            },
        ),
        CampaignPolicy::rules(
            BTreeMap::new(),
            BTreeMap::new(),
            BTreeMap::new(),
            BTreeSet::new(),
            FairnessPolicy::new(0, 0)?,
            RetentionPolicy::new(true, 1, false, true),
            true,
        ),
    )?;
    let created = repository.create(CAMPAIGN, &lineage, &policy, &BTreeMap::new())?;
    let resumed = repository.apply_control(
        CAMPAIGN,
        &ControlRequest {
            command: CampaignCommandId::from_hash(CampaignHash::derive(
                "cli-campaign-findings-test-command",
                b"resume",
            )),
            expected_snapshot: created.snapshot_id(),
            action: CampaignControlAction::Resume,
        },
    )?;
    let _funded = repository.apply_control(
        CAMPAIGN,
        &ControlRequest {
            command: CampaignCommandId::from_hash(CampaignHash::derive(
                "cli-campaign-findings-test-command",
                b"fund",
            )),
            expected_snapshot: resumed.new_snapshot,
            action: CampaignControlAction::GrantBudget(BudgetGrant::new(0, 1)?),
        },
    )?;
    let attempt = repository
        .admit_initial_discovery_if_ready(CAMPAIGN)?
        .ok_or_else(|| std::io::Error::other("missing admitted discovery"))?;
    let attempt_record = repository.load_attempt(attempt)?;
    let child = ConfigurationId::from_hash(CampaignHash::from_bytes(configuration.id().bytes));
    let child_artifact = repository.publish_configuration_artifact(
        scenario,
        scenario_artifact,
        child,
        1,
        b"cli v4 child".to_vec(),
    )?;
    let minimized_child =
        ConfigurationId::from_hash(CampaignHash::from_bytes(minimized_configuration.id().bytes));
    let minimized_child_artifact = repository.publish_configuration_artifact(
        scenario,
        scenario_artifact,
        minimized_child,
        1,
        b"cli v4 minimized child".to_vec(),
    )?;
    let measurements = repository.publish_measurement_set(&MeasurementSet::from_evaluation(
        CampaignHash::derive(
            "crucible.cli.verify-dispatch.measurements.v1",
            b"definitions",
        ),
        1,
        CampaignHash::derive("crucible.cli.verify-dispatch.evaluation.v1", b"evaluation"),
        b"empty evaluation".to_vec(),
        BTreeSet::new(),
    )?)?;
    let properties =
        repository.publish_property_verdict_set(&PropertyVerdictSet::new(BTreeMap::from([(
            String::from(PROPERTY),
            PropertyEvidence::new(PropertyVerdict::Failed, BTreeSet::new())?,
        )]))?)?;
    let coverage = repository
        .publish_coverage_projection(&CoverageProjection::new(BTreeSet::new(), BTreeSet::new())?)?;
    let observation = Observation::new(
        attempt,
        Observation::outcome(
            child,
            child_artifact,
            attempt_record.path(),
            StopOutcome::AssertionFailure(String::from(PROPERTY)),
            measurements,
            properties,
            coverage,
        ),
        BTreeSet::new(),
    )?;
    let observation_snapshot = repository.head(CAMPAIGN)?.snapshot_id();
    let retention_basis =
        repository.attempt_retention_policy_basis_at(observation_snapshot, attempt)?;
    let exact_retention = FindingExactRetention::new(
        retention_basis.snapshot(),
        retention_basis.policy(),
        retention_basis.admission(),
        0,
        FindingExactRetentionDisposition::Disabled,
    )?;
    let observed = repository.publish_observation(CAMPAIGN, observation_snapshot, &observation)?;
    let campaign_fingerprint = CampaignHash::from_bytes(fingerprint.bytes);
    let reproduction_payload = model_finding.artifact.to_compact_binary();
    assert_eq!(
        model_finding.artifact.scenario_form().id().to_hex(),
        scenario.to_hex()
    );
    assert_eq!(configuration.id().to_hex(), child.to_hex());
    assert_eq!(
        model_finding.artifact.id().to_hex(),
        crucible_engine::ContentHash::from_bytes(&reproduction_payload).to_hex()
    );
    let original = repository.publish_reproduction_artifact(
        scenario,
        scenario_artifact,
        child,
        child_artifact,
        campaign_fingerprint,
        crucible_daemon::CRUCIBLE_REPRODUCTION_PAYLOAD_SCHEMA_V4,
        reproduction_payload.clone(),
    )?;
    let replayed_state = CampaignHash::from_bytes(minimized_model_finding.replay.state.bytes);
    let minimization = FindingMinimizationEvidence::new(
        original,
        3,
        b"cli v4 deterministic minimizer".to_vec(),
        vec![FindingMinimizationAttempt::new(
            0,
            CampaignHash::from_bytes(minimized_model_finding.artifact.id().bytes),
            CampaignHash::from_bytes(
                minimized_model_finding
                    .artifact
                    .schedule()
                    .content_hash()
                    .bytes,
            ),
            replayed_state,
            Some(campaign_fingerprint),
            true,
        )],
        replayed_state,
    )?;
    let minimized = repository.publish_minimized_reproduction_artifact(
        scenario,
        scenario_artifact,
        minimized_child,
        minimized_child_artifact,
        campaign_fingerprint,
        crucible_daemon::CRUCIBLE_REPRODUCTION_PAYLOAD_SCHEMA_V4,
        minimized_model_finding.artifact.to_compact_binary(),
        minimization.clone(),
    )?;
    let signature = FindingSignature::new(
        FindingKind::PropertyViolation,
        campaign_fingerprint,
        Some(String::from(PROPERTY)),
        String::from("cli.campaign-findings-property-violation"),
        Some(FindingTarget::Configuration(child_artifact)),
        BTreeSet::from([properties.content_id()]),
    )?;
    let minimized_signature = FindingSignature::new(
        FindingKind::PropertyViolation,
        campaign_fingerprint,
        Some(String::from(PROPERTY)),
        String::from("cli.campaign-findings-property-violation"),
        Some(FindingTarget::Configuration(minimized_child_artifact)),
        BTreeSet::from([properties.content_id()]),
    )?;
    let replay_pass = vec![Some(signature.clone()), Some(minimized_signature.clone())];
    let signature_minimization = FindingSignatureMinimizationEvidence::new(
        &signature,
        &minimization,
        replay_pass.clone(),
        replay_pass,
    )?;
    let native_replay = crucible_engine::FailureTriageReplayEvidence::new(
        report.finding.clone(),
        report.failure.clone(),
        report.causal_entries.clone(),
        report.recorded_event_log.coverage_fingerprint(),
        report.recorded_event_frames.clone(),
    )?;
    let minimized_report = triage_evidence_for_finding(minimized_model_finding.clone(), &report)?;
    let minimized_native_replay = crucible_engine::FailureTriageReplayEvidence::new(
        minimized_report.finding.clone(),
        minimized_report.failure.clone(),
        minimized_report.causal_entries.clone(),
        minimized_report.recorded_event_log.coverage_fingerprint(),
        minimized_report.recorded_event_frames.clone(),
    )?;
    let mut verification_entries = minimized_report.causal_entries.clone();
    // A later diagnostic distinguishes the independent replay's raw log while
    // preserving the exact causal failure and its host-checked violation.
    verification_entries.push(finding_export_observational_entry(
        "finding-export-verification-complete",
    ));
    let verification_selected_native_replay = crucible_engine::FailureTriageReplayEvidence::new(
        minimized_report.finding.clone(),
        minimized_report.failure.clone(),
        verification_entries,
        minimized_report.recorded_event_log.coverage_fingerprint(),
        minimized_report.recorded_event_frames.clone(),
    )?;
    assert_eq!(
        minimized_native_replay.signature(),
        verification_selected_native_replay.signature()
    );
    assert_ne!(
        minimized_native_replay.to_compact_binary()?,
        verification_selected_native_replay.to_compact_binary()?
    );

    let publish_triage_replay = |reproduction,
                                 observed_signature: &FindingSignature,
                                 payload: Vec<u8>|
     -> Result<_, Box<dyn Error>> {
        let evidence = FindingTriageReplayEvidence::new(
            reproduction,
            observed_signature.clone(),
            crucible_engine::FAILURE_TRIAGE_REPLAY_EVIDENCE_SCHEMA_VERSION,
            payload,
        )?;
        Ok(repository.publish_finding_triage_replay_evidence(&evidence)?)
    };
    let triage_evidence = FindingTriageEvidenceSet::new(
        publish_triage_replay(original, &signature, native_replay.to_compact_binary()?)?,
        publish_triage_replay(
            minimized,
            &minimized_signature,
            minimized_native_replay.to_compact_binary()?,
        )?,
        publish_triage_replay(original, &signature, native_replay.to_compact_binary()?)?,
        publish_triage_replay(
            minimized,
            &minimized_signature,
            verification_selected_native_replay.to_compact_binary()?,
        )?,
    );
    let bundle = FindingCandidateBundle::new_with_exact_retention(
        FindingCandidateCore::new(
            observed.observation,
            signature.clone(),
            original,
            minimized,
            signature_minimization.clone(),
            FindingExactPins::default(),
        ),
        Some(triage_evidence),
        exact_retention,
    )?;
    let bundle = repository.publish_finding_candidate_bundle(&bundle)?;
    let published =
        repository.incorporate_finding_candidate_bundle(CAMPAIGN, observed.new_snapshot, bundle)?;
    let client = CampaignClient::new(RepositoryCampaignService::new(
        &repository,
        AllowCampaignFindingExport,
    ));
    let evidence = crate::cli_triage_debug::campaign_evidence::capture_campaign_triage_finding(
        &client,
        CampaignPrincipal::new("operator:cli-campaign-findings")?,
        CampaignName::new(CAMPAIGN)?,
        published.new_snapshot,
        published.finding,
        report,
    )?;
    let service_evidence =
        crate::cli_triage_debug::campaign_evidence::capture_campaign_triage_finding_from_service(
            &client,
            CampaignPrincipal::new("operator:cli-campaign-findings")?,
            CampaignName::new(CAMPAIGN)?,
            published.new_snapshot,
            published.finding,
        )?;
    assert_eq!(service_evidence.report, evidence.report);

    let artifact_dir = tempfile::tempdir()?;
    let bytes = crate::cli_triage_debug::campaign_evidence::campaign_findings_ledger_bytes(
        std::slice::from_ref(&evidence),
    )?;
    let executable = repository.plan_campaign_archive(
        published.new_snapshot,
        CampaignArchivePolicy::Executable,
        [],
        None,
    )?;
    repository.stage_campaign_archive_metadata(&executable)?;
    let portable_root = tempfile::tempdir()?;
    let portable_bundle = portable_root.path().join("finding");
    let archive_root = portable_bundle.join("archive");
    let private_archive = CampaignRepository::new(
        Arc::new(DirectoryBlobBackend::new(
            "cli-finding-bundle-test",
            archive_root.join("objects"),
        )),
        Arc::new(DirectoryRefBackend::new(archive_root.join("refs"))),
    );
    repository.transfer_campaign_archive_objects(
        &private_archive,
        &executable,
        DurabilityRequirement::new(1, false)?,
    )?;
    assert_eq!(
        private_archive.inspect_archived_finding(executable.manifest_id(), published.finding)?,
        evidence.finding
    );
    std::fs::write(
        portable_bundle.join("manifest"),
        format!(
            "crucible.campaign.finding-bundle.v2\narchive_manifest={}\n",
            executable.manifest_id()
        ),
    )?;
    std::fs::write(portable_bundle.join("ledger"), &bytes)?;
    let child = std::process::Command::new(std::env::current_exe()?)
        .arg("campaign_findings_round_trip_authenticates_occurrence_objects_and_tampering")
        .arg("--test-threads=1")
        .env(
            "CRUCIBLE_FINDING_BUNDLE_VALID_ARCHIVE_CHILD",
            &portable_bundle,
        )
        .output()?;
    assert!(
        child.status.success() && String::from_utf8_lossy(&child.stdout).contains("1 passed"),
        "fresh-process archive verification failed: {}{}",
        String::from_utf8_lossy(&child.stdout),
        String::from_utf8_lossy(&child.stderr)
    );

    let external_objects = portable_root.path().join("external-objects");
    std::fs::rename(archive_root.join("objects"), &external_objects)?;
    std::os::unix::fs::symlink(&external_objects, archive_root.join("objects"))?;
    let cli = <crate::Cli as clap::Parser>::try_parse_from([
        std::ffi::OsString::from("crucible"),
        std::ffi::OsString::from("campaign"),
        std::ffi::OsString::from("finding-bundle"),
        std::ffi::OsString::from("verify"),
        portable_bundle.as_os_str().to_owned(),
    ])?;
    let crate::Commands::Campaign(campaign) = &cli.command else {
        return Err(std::io::Error::other("missing parsed campaign command").into());
    };
    let error = crate::cli_campaign::run_campaign_invocation(&cli, campaign)
        .err()
        .ok_or_else(|| std::io::Error::other("external archive unexpectedly verified"))?;
    assert!(error.to_string().contains("symlink"));

    let plan = repository.plan_campaign_archive(
        published.new_snapshot,
        CampaignArchivePolicy::Findings,
        [],
        None,
    )?;
    let invalid_bundle = portable_root.path().join("invalid-finding");
    std::fs::create_dir_all(invalid_bundle.join("archive"))?;
    std::fs::write(
        invalid_bundle.join("manifest"),
        format!(
            "crucible.campaign.finding-bundle.v2\narchive_manifest={}\n",
            plan.manifest_id()
        ),
    )?;
    std::fs::write(invalid_bundle.join("ledger"), &bytes)?;
    let child = std::process::Command::new(std::env::current_exe()?)
        .arg("campaign_findings_round_trip_authenticates_occurrence_objects_and_tampering")
        .arg("--test-threads=1")
        .env(
            "CRUCIBLE_FINDING_BUNDLE_INVALID_ARCHIVE_CHILD",
            &invalid_bundle,
        )
        .output()?;
    assert!(
        child.status.success() && String::from_utf8_lossy(&child.stdout).contains("1 passed"),
        "fresh-process archive rejection failed: {}{}",
        String::from_utf8_lossy(&child.stdout),
        String::from_utf8_lossy(&child.stderr)
    );
    let store_temp = tempfile::tempdir()?;
    let store = crucible_engine::LocalDagStore::new(store_temp.path().join("store"));
    let loaded = crate::cli_triage_debug::campaign_evidence::parse_campaign_findings_ledger_bytes(
        &store,
        &bytes,
        std::str::from_utf8(&bytes)?,
    )?;
    assert_eq!(loaded.campaign_evidence, vec![evidence.clone()]);
    assert_eq!(loaded.ledger.signed_findings().len(), 1);
    let ledger_text = std::str::from_utf8(&bytes)?;
    for rejected in [
        ledger_text.replacen(
            "crucible.failure-triage.findings-ledger.v4",
            "crucible.failure-triage.findings-ledger.v3",
            1,
        ),
        ledger_text.replacen("ledger_kind=campaign", "ledger_kind=reproduction", 1),
    ] {
        assert!(
            crate::cli_triage_debug::campaign_evidence::parse_campaign_findings_ledger_bytes(
                &store,
                rejected.as_bytes(),
                &rejected,
            )
            .is_err()
        );
    }
    assert_eq!(
        loaded.ledger.signed_findings()[0].signature,
        native_replay.signature().clone()
    );
    assert!(
        loaded.campaign_evidence[0].occurrences[0]
            .triage_replays
            .is_some()
    );
    let policy = crucible_engine::SignaturePolicy::exact();
    let clustering = crucible_engine::FailureClusteringResult::from_findings(
        policy,
        loaded.ledger.signed_findings().iter().cloned(),
    )?;
    let triage_plan = TriageInvocationPlan {
        policy,
        minimize: TriageMinimizeArg::All,
        report_dir: artifact_dir.path().join("reports"),
        format: crucible_engine::FailureClusterReportFormat::JsonLines,
        recompute_signatures: true,
        store_root: store_temp.path().join("triage-store"),
    };
    let minimization = build_triage_minimization(&triage_plan, &clustering, &loaded)?;
    assert_eq!(minimization.runs.len(), 1);
    assert!(minimization.runs[0].preserves_signature());
    assert_eq!(
        minimization.runs[0].representative_artifact,
        model_finding.artifact.id()
    );
    assert_eq!(
        minimization.runs[0].minimized_artifact(),
        minimized_model_finding.artifact.id()
    );
    let report_set = build_triage_report_set(policy, &clustering, &minimization, &loaded)?;
    assert_eq!(report_set.reports.len(), 1);
    assert_eq!(
        report_set.reports[0].minimal_representative,
        minimized_model_finding.artifact.id()
    );
    assert_eq!(
        report_set.reports[0].signature,
        minimized_native_replay.signature().clone()
    );

    let text = String::from_utf8(bytes)?;
    let selected_hex = ledger_hex(
        &evidence.occurrences[0]
            .triage_replays
            .as_ref()
            .ok_or_else(|| std::io::Error::other("missing native triage replays"))?
            .verification_selected
            .canonical_bytes(),
    );
    let mut wrong_bytes = evidence.occurrences[0]
        .triage_replays
        .as_ref()
        .ok_or_else(|| std::io::Error::other("missing native triage replays"))?
        .verification_selected
        .canonical_bytes();
    if let Some(last) = wrong_bytes.last_mut() {
        *last ^= 0xff;
    }
    let wrong_hex = ledger_hex(&wrong_bytes);
    assert_ne!(selected_hex, wrong_hex);
    let tampered = text.replacen(&selected_hex, &wrong_hex, 1);
    assert!(
        crate::cli_triage_debug::campaign_evidence::parse_campaign_findings_ledger_bytes(
            &store,
            tampered.as_bytes(),
            &tampered,
        )
        .is_err()
    );

    let mut alternate_selected_entries = minimized_report.causal_entries.clone();
    alternate_selected_entries.push(finding_export_observational_entry(
        "finding-export-second-valid-occurrence",
    ));
    let alternate_selected_replay = crucible_engine::FailureTriageReplayEvidence::new(
        minimized_report.finding.clone(),
        minimized_report.failure.clone(),
        alternate_selected_entries,
        minimized_report.recorded_event_log.coverage_fingerprint(),
        minimized_report.recorded_event_frames.clone(),
    )?;
    assert_eq!(
        alternate_selected_replay.signature(),
        minimized_native_replay.signature()
    );
    let alternate_selected = publish_triage_replay(
        minimized,
        &minimized_signature,
        alternate_selected_replay.to_compact_binary()?,
    )?;
    let duplicate_bundle = FindingCandidateBundle::new_with_exact_retention(
        FindingCandidateCore::new(
            observed.observation,
            signature.clone(),
            original,
            minimized,
            signature_minimization.clone(),
            FindingExactPins::default(),
        ),
        Some(FindingTriageEvidenceSet::new(
            triage_evidence.minimization_original(),
            triage_evidence.minimization_selected(),
            triage_evidence.verification_original(),
            alternate_selected,
        )),
        exact_retention,
    )?;
    let duplicate_bundle = repository.publish_finding_candidate_bundle(&duplicate_bundle)?;
    let duplicate_published = repository.incorporate_finding_candidate_bundle(
        CAMPAIGN,
        published.new_snapshot,
        duplicate_bundle,
    )?;
    let duplicate_evidence =
        crate::cli_triage_debug::campaign_evidence::capture_campaign_triage_finding(
            &client,
            CampaignPrincipal::new("operator:cli-campaign-findings")?,
            CampaignName::new(CAMPAIGN)?,
            duplicate_published.new_snapshot,
            duplicate_published.finding,
            evidence.report.clone(),
        )?;
    assert_eq!(duplicate_evidence.occurrences.len(), 2);
    let duplicate_bytes =
        crate::cli_triage_debug::campaign_evidence::campaign_findings_ledger_bytes(
            std::slice::from_ref(&duplicate_evidence),
        )?;
    let duplicate_loaded =
        crate::cli_triage_debug::campaign_evidence::parse_campaign_findings_ledger_bytes(
            &store,
            &duplicate_bytes,
            std::str::from_utf8(&duplicate_bytes)?,
        )?;
    assert_eq!(duplicate_loaded.ledger.signed_findings().len(), 1);
    assert_eq!(duplicate_loaded.campaign_evidence[0].occurrences.len(), 2);

    let frame_distinct_replay = crucible_engine::FailureTriageReplayEvidence::new(
        evidence.report.finding.clone(),
        evidence.report.failure.clone(),
        evidence.report.causal_entries.clone(),
        evidence.report.recorded_event_log.coverage_fingerprint(),
        vec![b"distinct authenticated event frame".to_vec()],
    )?;
    assert_ne!(frame_distinct_replay.signature(), native_replay.signature());
    let frame_distinct_original = publish_triage_replay(
        original,
        &signature,
        frame_distinct_replay.to_compact_binary()?,
    )?;
    let conflicting_bundle = FindingCandidateBundle::new_with_exact_retention(
        FindingCandidateCore::new(
            observed.observation,
            signature.clone(),
            original,
            minimized,
            signature_minimization.clone(),
            FindingExactPins::default(),
        ),
        Some(FindingTriageEvidenceSet::new(
            frame_distinct_original,
            triage_evidence.minimization_selected(),
            triage_evidence.verification_original(),
            triage_evidence.verification_selected(),
        )),
        exact_retention,
    )?;
    let conflicting_bundle = repository.publish_finding_candidate_bundle(&conflicting_bundle)?;
    let conflicting_published = repository.incorporate_finding_candidate_bundle(
        CAMPAIGN,
        duplicate_published.new_snapshot,
        conflicting_bundle,
    )?;
    let conflicting_evidence =
        crate::cli_triage_debug::campaign_evidence::capture_campaign_triage_finding(
            &client,
            CampaignPrincipal::new("operator:cli-campaign-findings")?,
            CampaignName::new(CAMPAIGN)?,
            conflicting_published.new_snapshot,
            conflicting_published.finding,
            evidence.report.clone(),
        )?;
    let conflicting_bytes =
        crate::cli_triage_debug::campaign_evidence::campaign_findings_ledger_bytes(
            std::slice::from_ref(&conflicting_evidence),
        )?;
    assert!(matches!(
        crate::cli_triage_debug::campaign_evidence::parse_campaign_findings_ledger_bytes(
            &store,
            &conflicting_bytes,
            std::str::from_utf8(&conflicting_bytes)?,
        ),
        Err(CliError::Artifact(message))
            if message.contains("conflicting authenticated native signatures")
    ));

    let foreign_report = triage_property_evidence_for_violation(
        model_finding.clone(),
        finding_export_violation(&model_finding, FOREIGN_PROPERTY)?,
    )?;
    let foreign_native_replay = crucible_engine::FailureTriageReplayEvidence::new(
        foreign_report.finding,
        foreign_report.failure,
        foreign_report.causal_entries,
        foreign_report.recorded_event_log.coverage_fingerprint(),
        foreign_report.recorded_event_frames,
    )?;
    assert_ne!(
        foreign_native_replay.signature().property,
        native_replay.signature().property
    );
    let foreign_original = publish_triage_replay(
        original,
        &signature,
        foreign_native_replay.to_compact_binary()?,
    )?;
    let foreign_bundle = FindingCandidateBundle::new_with_exact_retention(
        FindingCandidateCore::new(
            observed.observation,
            signature,
            original,
            minimized,
            signature_minimization,
            FindingExactPins::default(),
        ),
        Some(FindingTriageEvidenceSet::new(
            foreign_original,
            triage_evidence.minimization_selected(),
            triage_evidence.verification_original(),
            triage_evidence.verification_selected(),
        )),
        exact_retention,
    )?;
    let foreign_bundle = repository.publish_finding_candidate_bundle(&foreign_bundle)?;
    let foreign_published = repository.incorporate_finding_candidate_bundle(
        CAMPAIGN,
        conflicting_published.new_snapshot,
        foreign_bundle,
    )?;
    let foreign_capture =
        crate::cli_triage_debug::campaign_evidence::capture_campaign_triage_finding(
            &client,
            CampaignPrincipal::new("operator:cli-campaign-findings")?,
            CampaignName::new(CAMPAIGN)?,
            foreign_published.new_snapshot,
            foreign_published.finding,
            evidence.report,
        );
    assert!(matches!(
        foreign_capture,
        Err(CliError::Artifact(message))
            if message.contains("disagrees with its observed campaign signature")
    ));
    Ok(())
}

fn finding_export_violation(
    finding: &crucible_engine::FindingReproductionArtifact,
    property: &str,
) -> Result<crucible_model::HostAssertionViolation, Box<dyn Error>> {
    let scenario = finding.artifact.scenario_form();
    let entry = crucible_engine::SchedulerEventLogEntry::assertion_state_observation(
        0,
        crucible_engine::VirtualTime { ticks: 7 },
        crucible_engine::AssertionId::from_name(property),
        crucible_engine::AssertionPhase::Violated,
    );
    let report = ::crucible_engine::OfflineAssertionChecker::new()
        .with_world_white_box_policies(scenario.world())
        .check_run(scenario.properties(), &[entry])?;
    let mut violation = report
        .violations()
        .iter()
        .find(|violation| violation.assertion.name == property)
        .cloned()
        .ok_or_else(|| std::io::Error::other("fixture assertion did not fail at its boundary"))?;
    violation.reproduction_artifact = finding.artifact.id();
    Ok(violation)
}

fn finding_export_observational_entry(name: &str) -> crucible_engine::SchedulerEventLogEntry {
    crucible_engine::SchedulerEventLogEntry::diagnostic(
        1,
        crucible_engine::VirtualTime { ticks: 8 },
        crucible_engine::EventDiagnosticPayload::new(
            name,
            crucible_engine::EventLevel::Info,
            Default::default(),
        ),
    )
}

#[test]
fn search_and_fuzz_cli_flags_parse_optional_minimize_defaulting_to_false()
-> Result<(), Box<dyn Error>> {
    let temp = tempfile::TempDir::new()?;
    let store_root = temp.path().join("store");
    fs::create_dir_all(&store_root)?;
    let scenario_path = temp.path().join("scenario.toml");
    let scenario_toml = crucible_engine::happy_path_scenario()?
        .scenario
        .to_canonical_toml()?;
    fs::write(&scenario_path, &scenario_toml)?;
    let scenario_arg = scenario_path.display().to_string();

    let search_default = Cli::try_parse_from(["crucible", "search", &scenario_arg])?;
    let Commands::Search(ref default_search_args) = search_default.command else {
        panic!("expected search command");
    };
    assert!(!default_search_args.minimize);
    let default_search_plan = plan_search_invocation(default_search_args, &store_root)?;
    assert!(!default_search_plan.minimize);

    let search_min = Cli::try_parse_from(["crucible", "search", &scenario_arg, "--minimize"])?;
    let Commands::Search(ref min_search_args) = search_min.command else {
        panic!("expected search command");
    };
    assert!(min_search_args.minimize);
    let min_search_plan = plan_search_invocation(min_search_args, &store_root)?;
    assert!(min_search_plan.minimize);

    let fuzz_default = Cli::try_parse_from([
        "crucible",
        "--seed",
        "42",
        "fuzz",
        crucible_engine::FAULT_CAMPAIGN_FAMILY_NAME,
    ])?;
    let seed_plan = plan_determinism_ergonomics(
        &fuzz_default,
        &FakeSeedEnvironment::default(),
        &mut FakeSeedEntropySource::new(0),
    )?
    .expect("fuzz should resolve a seed");
    let Commands::Fuzz(ref default_fuzz_args) = fuzz_default.command else {
        panic!("expected fuzz command");
    };
    assert!(!default_fuzz_args.minimize);
    let default_fuzz_plan = plan_fuzz_invocation(default_fuzz_args, &seed_plan, &store_root)?;
    assert!(!default_fuzz_plan.minimize);

    let fuzz_min = Cli::try_parse_from([
        "crucible",
        "--seed",
        "42",
        "fuzz",
        crucible_engine::FAULT_CAMPAIGN_FAMILY_NAME,
        "--minimize",
    ])?;
    let Commands::Fuzz(ref min_fuzz_args) = fuzz_min.command else {
        panic!("expected fuzz command");
    };
    assert!(min_fuzz_args.minimize);
    let min_fuzz_plan = plan_fuzz_invocation(min_fuzz_args, &seed_plan, &store_root)?;
    assert!(min_fuzz_plan.minimize);

    Ok(())
}

#[test]
fn triage_minimization_minimizes_timeout_and_guest_crash_findings() -> Result<(), Box<dyn Error>> {
    let scenario = crucible_engine::happy_path_scenario()?.scenario;
    let scenario_def = scenario.scenario_def();
    let node_id = scenario
        .world()
        .vm_nodes()
        .first()
        .expect("happy-path node")
        .id
        .clone();
    let schedule = crucible_engine::Schedule::from_decisions([
        crucible_engine::Decision::Override(crucible_engine::OverrideDecision {
            point: crucible_engine::SchedulingPoint {
                key: String::from("triage-noise-0"),
            },
            choice: crucible_engine::ChoiceTag {
                name: String::from("enabled"),
            },
        }),
        crucible_engine::Decision::Override(crucible_engine::OverrideDecision {
            point: crucible_engine::SchedulingPoint {
                key: String::from("triage-noise-1"),
            },
            choice: crucible_engine::ChoiceTag {
                name: String::from("enabled"),
            },
        }),
    ]);
    let configuration = crucible_engine::Configuration {
        def: scenario_def,
        schedule,
    };

    let timeout_finding = crucible_engine::FindingReproductionArtifact::capture(
        crucible_engine::FindingDiscoveryPath::StateSpaceSearch,
        crucible_engine::ContentHash::from_bytes(b"triage-timeout-finding"),
        &scenario,
        &configuration,
    )?;
    let timeout_record = crucible_model::FailureTimeoutRecord::new(
        crucible_model::FailureTimeoutBudgetKind::ExecutionQuanta,
        Some(64),
        64,
        crucible_engine::VirtualTime { ticks: 640 },
        Some(crucible_engine::Icount { retired: 120 }),
        Some(node_id.clone()),
        timeout_finding.artifact.id(),
    );
    let timeout_evidence = crate::cli_triage_debug::triage_timeout_evidence(
        timeout_finding.clone(),
        timeout_record,
        crucible_engine::ContentHash::from_bytes(b"timeout-coverage"),
        Vec::new(),
    )?;

    let crash_finding = crucible_engine::FindingReproductionArtifact::capture(
        crucible_engine::FindingDiscoveryPath::CoverageGuidedFuzzing,
        crucible_engine::ContentHash::from_bytes(b"triage-guest-crash-finding"),
        &scenario,
        &configuration,
    )?;
    let crash_record = crucible_engine::FailureGuestCrashRecord::new(
        "kernel-panic",
        16,
        crucible_engine::VirtualTime { ticks: 160 },
        Some(crucible_engine::Icount { retired: 48 }),
        Some(node_id),
        crash_finding.artifact.id(),
    );
    let crash_evidence = crate::cli_triage_debug::triage_guest_crash_evidence(
        crash_finding.clone(),
        crash_record,
        crucible_engine::ContentHash::from_bytes(b"crash-coverage"),
        Vec::new(),
    )?;

    let temp = tempfile::TempDir::new()?;
    let policy = crucible_engine::SignaturePolicy::default_policy();
    for (label, item) in [
        ("timeout", timeout_evidence),
        ("guest-crash", crash_evidence),
    ] {
        let artifact_id = item.finding.artifact.id();
        let cluster_finding = crucible_engine::FailureClusterFinding::new(
            artifact_id,
            item.discovery_signature.clone(),
        );
        let ledger =
            crucible_engine::FailureFindingsLedger::from_signed_findings(
                [cluster_finding.clone()],
            )?;
        let clustering =
            crucible_engine::FailureClusteringResult::from_findings(policy, [cluster_finding])?;
        let loaded = LoadedTriageFindings {
            ledger,
            evidence: BTreeMap::from([(artifact_id, item)]),
            campaign_evidence: Vec::new(),
            artifact_bytes: Vec::new(),
        };
        let plan = TriageInvocationPlan {
            policy,
            minimize: TriageMinimizeArg::Representative,
            report_dir: temp.path().join(label),
            format: crucible_engine::FailureClusterReportFormat::JsonLines,
            recompute_signatures: false,
            store_root: temp.path().join(format!("{label}-store")),
        };

        let result = build_triage_minimization(&plan, &clustering, &loaded)?;
        assert_eq!(
            result.runs.len(),
            1,
            "{label} should emit one minimization run"
        );
        assert_eq!(
            result.runs[0].disposition,
            crucible_model::FailureMinimizationDisposition::Minimized,
            "{label} triage should execute minimization"
        );
        assert!(result.runs[0].preserves_signature());
        assert!(
            result.runs[0].minimization.shrank(),
            "{label} triage minimization should shrink irrelevant decisions"
        );
        assert_eq!(
            result.runs[0]
                .minimization
                .minimized
                .artifact
                .schedule()
                .len(),
            0
        );
    }

    Ok(())
}
