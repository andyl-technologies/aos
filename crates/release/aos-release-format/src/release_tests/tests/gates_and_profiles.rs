//! Gate enforcement, observation validation, and destination-profile contract tests.

use crate::artifact::ArtifactKind;
use crate::evidence::{Outcome, TestResult};
use crate::qualification::QualificationPhase;
use crate::release_tests::{assess_observations, cases, validate_observations};
use crate::verify::tests::{
    EDGE, STABLE, digest, observations, qualification_fixture, rebind, testing_fixture,
};

#[test]
fn missing_oci_artifact_and_removed_plan_gate_fail_closed() -> anyhow::Result<()> {
    let (mut plan, mut manifest) = qualification_fixture()?;
    plan.destinations
        .iter_mut()
        .find(|destination| destination.name == STABLE)
        .unwrap()
        .gates
        .pop();
    assert!(plan.validate().is_err());
    let (plan, _) = qualification_fixture()?;
    manifest
        .artifacts
        .retain(|artifact| artifact.kind != ArtifactKind::OciManifest);
    assert!(cases(&plan, &manifest, Some(STABLE), QualificationPhase::Staging).is_err());
    Ok(())
}

#[test]
fn qualification_rejects_missing_failed_replayed_and_stale_observations() -> anyhow::Result<()> {
    let (plan, manifest) = qualification_fixture()?;
    let records = observations(&plan, &manifest, Some(STABLE), QualificationPhase::Staging)?;
    let check = |records: &[TestResult], now| {
        validate_observations(
            &plan,
            &manifest,
            Some(STABLE),
            QualificationPhase::Staging,
            records,
            now,
            None,
        )
    };
    let now = "2026-09-01T00:00:02Z";
    assert!(check(&records[1..], now).is_err());
    let mut failed = records.clone();
    failed[0].result = Outcome::Failed;
    assert!(check(&failed, now).is_err());
    let mut replay = records.clone();
    replay[0].qualification.as_mut().unwrap().case_digest = digest("another-case");
    assert!(check(&replay, now).is_err());
    let mut missing = records.clone();
    missing[0].qualification.as_mut().unwrap().checks.clear();
    assert!(check(&missing, now).is_err());
    let mut future = records.clone();
    future[0].finished_at = "2026-09-02T00:00:00Z".into();
    assert!(check(&future, now).is_err());
    assert!(check(&records, "2026-10-02T00:00:02Z").is_err());
    let mut wrong_prior = records.clone();
    let update = wrong_prior
        .iter_mut()
        .find(|record| {
            record
                .qualification
                .as_ref()
                .is_some_and(|observation| observation.predecessor.is_some())
        })
        .unwrap();
    update.qualification.as_mut().unwrap().predecessor = None;
    assert!(check(&wrong_prior, now).is_err());
    assert!(
        validate_observations(
            &plan,
            &manifest,
            Some(STABLE),
            QualificationPhase::Complete,
            &records,
            now,
            None,
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn completion_requires_measured_soak_and_nonzero_operation_denominators() -> anyhow::Result<()> {
    let (plan, manifest) = qualification_fixture()?;
    let mut records = observations(&plan, &manifest, Some(STABLE), QualificationPhase::Complete)?;
    let check = |records: &[TestResult]| {
        validate_observations(
            &plan,
            &manifest,
            Some(STABLE),
            QualificationPhase::Complete,
            records,
            "2026-09-15T00:00:01Z",
            None,
        )
    };
    assert!(check(&records).is_err());
    for record in &mut records {
        record.finished_at = "2026-09-15T00:00:00Z".into();
        record.qualification.as_mut().unwrap().observed_seconds = 1209600;
    }
    check(&records)?;
    records[0]
        .qualification
        .as_mut()
        .unwrap()
        .operations
        .clear();
    assert!(check(&records).is_err());
    Ok(())
}

#[test]
fn gates_follow_each_destination_profile() -> anyhow::Result<()> {
    let (plan, manifest) = qualification_fixture()?;
    let ids = |name: &str| -> Vec<String> {
        plan.destination(name)
            .unwrap()
            .gates
            .iter()
            .map(|gate| gate.policy_id.clone())
            .collect()
    };

    assert_eq!(ids("staging/stable"), ["build-integrity"]);
    let candidate = ids("production/candidate");
    assert!(candidate.contains(&"rollout-health".to_owned()));
    assert!(!candidate.contains(&"rollout-observation".to_owned()));
    assert!(candidate.iter().any(|id| id.ends_with("-functional")));
    assert!(!candidate.iter().any(|id| id.ends_with("-qualified")));
    let stable = ids(STABLE);
    assert!(stable.contains(&"rollout-observation".to_owned()));
    assert!(stable.iter().any(|id| id.ends_with("-qualified")));

    // A build-profile destination has nothing to observe after the build.
    assert!(
        cases(
            &plan,
            &manifest,
            Some("staging/stable"),
            QualificationPhase::Staging
        )?
        .is_empty()
    );
    assert_eq!(
        cases(
            &plan,
            &manifest,
            Some("staging/stable"),
            QualificationPhase::Build
        )?
        .len(),
        1
    );
    assert!(
        cases(
            &plan,
            &manifest,
            Some("production/candidate"),
            QualificationPhase::Complete
        )?
        .is_empty()
    );
    assert!(
        cases(
            &plan,
            &manifest,
            Some("production/edge"),
            QualificationPhase::Staging
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn smoke_drops_image_claims_when_the_release_is_not_image_affecting() -> anyhow::Result<()> {
    // `smoke` is the production-tier edge profile; rebind the edge fixture to
    // `andyl/main` to exercise change-scoped smoke obligations.
    let (mut plan, mut manifest) = testing_fixture()?;
    plan.registry = crate::registry::MAIN_REGISTRY.into();
    if let Some(predecessor) = &mut plan.qualification_predecessor {
        predecessor.registry = plan.registry.clone();
    }
    manifest.registry = plan.registry.clone();
    rebind(&mut plan)?;
    plan.validate()?;

    let smoke = cases(&plan, &manifest, Some(EDGE), QualificationPhase::Staging)?;
    assert!(
        !smoke
            .iter()
            .any(|case| case.requirement_id.starts_with("claim-disk-"))
    );
    assert!(
        smoke
            .iter()
            .any(|case| case.requirement_id.starts_with("claim-container-"))
    );
    let packages: Vec<_> = smoke
        .iter()
        .filter(|case| case.requirement_id == "package-function")
        .map(|case| case.id.as_str())
        .collect();
    assert_eq!(packages, ["package-function/example/x86_64-linux"]);
    assert!(
        cases(
            &plan,
            &manifest,
            Some("staging/edge"),
            QualificationPhase::Staging
        )?
        .is_empty()
    );

    let records = observations(&plan, &manifest, Some(EDGE), QualificationPhase::Staging)?;
    validate_observations(
        &plan,
        &manifest,
        Some(EDGE),
        QualificationPhase::Staging,
        &records,
        "2026-09-01T00:00:02Z",
        None,
    )?;

    plan.change_scope.as_mut().unwrap().image_affecting = true;
    rebind(&mut plan)?;
    let affected = cases(&plan, &manifest, Some(EDGE), QualificationPhase::Staging)?;
    assert!(
        affected
            .iter()
            .any(|case| case.requirement_id.starts_with("claim-disk-"))
    );

    // Without a recorded scope a change-scoped destination cannot be planned.
    plan.change_scope = None;
    assert!(plan.validate().is_err());

    // By contrast, testing-tier `production/edge` uses the `build` profile and
    // expands no staging qualification cases.
    let (testing_plan, testing_manifest) = testing_fixture()?;
    assert_eq!(testing_plan.destination(EDGE)?.profile, "build");
    assert!(
        cases(
            &testing_plan,
            &testing_manifest,
            Some(EDGE),
            QualificationPhase::Staging
        )?
        .is_empty()
    );
    Ok(())
}

#[test]
fn soak_profile_requires_a_week_of_observation_for_qualified_claims() -> anyhow::Result<()> {
    let (plan, manifest) = qualification_fixture()?;
    let complete = cases(&plan, &manifest, Some(STABLE), QualificationPhase::Complete)?;
    assert!(
        complete
            .iter()
            .filter(|case| case.claim.is_some())
            .all(|case| case.minimum_observed_seconds == Some(604_800))
    );

    let mut records = observations(&plan, &manifest, Some(STABLE), QualificationPhase::Complete)?;
    let now = "2026-09-08T00:00:01Z";
    for record in &mut records {
        record.finished_at = "2026-09-08T00:00:00Z".into();
        record.qualification.as_mut().unwrap().observed_seconds = 604_800;
    }
    let check = |records: &[TestResult]| {
        validate_observations(
            &plan,
            &manifest,
            Some(STABLE),
            QualificationPhase::Complete,
            records,
            now,
            None,
        )
    };
    check(&records)?;
    for index in 0..records.len() {
        let mut short = records.clone();
        short[index]
            .qualification
            .as_mut()
            .unwrap()
            .observed_seconds = 604_799;
        assert!(
            check(&short).is_err(),
            "accepted a short window for {}",
            short[index].id
        );
    }
    Ok(())
}

#[test]
fn effective_profile_must_match_the_planned_destination() -> anyhow::Result<()> {
    let (plan, manifest) = qualification_fixture()?;
    let records = observations(&plan, &manifest, Some(STABLE), QualificationPhase::Staging)?;
    let planned = plan.destination(STABLE)?.effective();
    let now = "2026-09-01T00:00:02Z";
    assess_observations(
        &plan,
        &manifest,
        Some(STABLE),
        QualificationPhase::Staging,
        &records,
        now,
        Some(&planned),
    )?;
    let mut relaxed = planned;
    relaxed.soak_seconds = 86_400;
    assert!(
        assess_observations(
            &plan,
            &manifest,
            Some(STABLE),
            QualificationPhase::Staging,
            &records,
            now,
            Some(&relaxed),
        )
        .is_err()
    );
    Ok(())
}
