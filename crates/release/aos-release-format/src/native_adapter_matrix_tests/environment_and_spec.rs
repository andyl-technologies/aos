//! Predecessor, typed environment, specification partition, and central-phase validation tests.

use super::*;

#[test]
fn matrix_case_requires_a_frozen_predecessor() -> Result<()> {
    let (mut case, environment, observation) = fixture()?;
    case.predecessor = None;

    assert!(
        validate_native_adapter_matrix_observation(
            &case,
            environment,
            digest("executor"),
            &observation,
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn matrix_environment_is_typed_and_bound_to_case_and_executor() -> Result<()> {
    let (case, _, observation) = fixture()?;
    let mut mutations = Vec::new();

    let mut candidate = observation.clone();
    candidate.environment.candidate_subjects_digest = digest("foreign candidate");
    mutations.push(candidate);

    let mut predecessor = observation.clone();
    predecessor.environment.predecessor_manifest_digest = digest("foreign predecessor");
    mutations.push(predecessor);

    let mut registry = observation.clone();
    registry.environment.scenario_registry_digest = digest("foreign scenario registry");
    mutations.push(registry);

    let mut incomplete = observation.clone();
    incomplete.environment.qemu = None;
    mutations.push(incomplete);

    let mut empty_harness = observation;
    empty_harness
        .environment
        .harness
        .as_mut()
        .expect("production fixture has a harness")
        .name
        .clear();
    mutations.push(empty_harness);

    for mut mutation in mutations {
        let environment = recommit_environment(&mut mutation)?;
        assert!(
            validate_native_adapter_matrix_observation(
                &case,
                environment,
                digest("executor"),
                &mutation,
            )
            .is_err()
        );
    }
    Ok(())
}

#[test]
fn unqualified_environment_can_only_retain_a_failed_matrix() -> Result<()> {
    let (case, _, mut observation) = fixture()?;
    observation.environment.status = NativeAdapterMatrixEnvironmentStatus::Unqualified;
    observation.environment.unqualified_reason = Some("production cohort unavailable".into());
    observation.environment.cohort = None;
    observation.environment.qemu = None;
    observation.environment.firmware = None;
    observation.environment.guest_kernel = None;
    observation.environment.fault_injection_tool = None;
    observation.environment.harness = None;
    let environment = recommit_environment(&mut observation)?;

    assert!(
        validate_native_adapter_matrix_observation(
            &case,
            environment,
            digest("executor"),
            &observation,
        )
        .is_err()
    );

    for cell in &mut observation.cohorts[0].cells {
        for postcondition in cell.postconditions.values_mut() {
            postcondition.passed = false;
        }
        cell.cohort_subject = None;
        cell.probes.clear();
    }
    assert!(!validate_native_adapter_matrix_observation(
        &case,
        environment,
        digest("executor"),
        &observation,
    )?);
    Ok(())
}

#[test]
fn unknown_status_and_regression_fields_are_rejected() -> Result<()> {
    let (case, _, observation) = fixture()?;
    let mut value = serde_json::to_value(&observation)?;
    let first = value["cohorts"][0]["cells"][0]
        .as_object_mut()
        .expect("fixture cell must be an object");
    first.insert("passed".into(), serde_json::Value::Bool(true));
    first.insert(
        "regressions".into(),
        serde_json::json!(["checks.fleet.ability-native-activation"]),
    );

    assert!(serde_json::from_value::<NativeAdapterMatrixObservation>(value).is_err());

    let mut value = serde_json::to_value(&observation)?;
    value["cohorts"][0]["cells"][0]["probes"]["at-most-one-resource-owner"]
        .as_object_mut()
        .expect("fixture probe must be an object")
        .insert("claimed_by_adapter".into(), serde_json::json!(true));
    assert!(serde_json::from_value::<NativeAdapterMatrixObservation>(value).is_err());

    let mut value = serde_json::to_value(matrix_spec(&case))?;
    value["surface"]
        .as_object_mut()
        .expect("fixture surface must be an object")
        .insert("surface_claim".into(), serde_json::json!("unbound"));
    assert!(
        serde_json::from_value::<crate::release_tests::NativeAdapterMatrixSpec>(value).is_err()
    );

    let mut value = serde_json::to_value(&observation)?;
    value["environment"]
        .as_object_mut()
        .expect("fixture environment must be an object")
        .insert("host_claim".into(), serde_json::json!("unbound-host"));
    assert!(serde_json::from_value::<NativeAdapterMatrixObservation>(value).is_err());

    let mut value = serde_json::to_value(matrix_spec(&case))?;
    value["cells"][0]
        .as_object_mut()
        .expect("fixture specification cell must be an object")
        .insert(
            "evidence".into(),
            serde_json::json!({
                "status": "passed",
                "regressions": ["checks.fleet.ability-native-activation"]
            }),
        );
    assert!(
        serde_json::from_value::<crate::release_tests::NativeAdapterMatrixSpec>(value).is_err()
    );
    Ok(())
}

#[test]
fn specification_order_and_partition_are_enforced() -> Result<()> {
    let (mut case, _, mut observation) = fixture()?;
    matrix_spec_mut(&mut case).surface.adapters.swap(0, 1);
    let environment = recommit(&mut case, &mut observation)?;
    assert!(
        validate_native_adapter_matrix_observation(
            &case,
            environment,
            digest("executor"),
            &observation,
        )
        .is_err()
    );

    let (mut case, _, mut observation) = fixture()?;
    matrix_spec_mut(&mut case).cells.swap(0, 1);
    observation.cohorts[0].cells.swap(0, 1);
    let environment = recommit(&mut case, &mut observation)?;
    assert!(
        validate_native_adapter_matrix_observation(
            &case,
            environment,
            digest("executor"),
            &observation,
        )
        .is_err()
    );

    let (mut case, _, _) = fixture()?;
    matrix_spec_mut(&mut case)
        .applicability
        .applicable_cell_ids
        .pop();
    assert!(validate_native_adapter_matrix_spec(matrix_spec(&case)).is_err());

    let (mut case, _, _) = fixture()?;
    let forged_cell = matrix_spec(&case).cells[0].id.clone();
    matrix_spec_mut(&mut case)
        .applicability
        .inapplicable_cells
        .push(crate::release_tests::NativeAdapterInapplicableCell {
            cell_id: forged_cell,
            reason: "non-persistent-lifetime".into(),
        });
    assert!(validate_native_adapter_matrix_spec(matrix_spec(&case)).is_err());

    let (mut case, _, mut observation) = fixture()?;
    let first_interface = matrix_spec(&case).cells[0].operation.clone();
    for cell in &mut matrix_spec_mut(&mut case).cells[1..] {
        cell.operation.clone_from(&first_interface);
    }
    let environment = recommit(&mut case, &mut observation)?;
    assert!(
        validate_native_adapter_matrix_observation(
            &case,
            environment,
            digest("executor"),
            &observation,
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn configured_lifetime_changes_are_identity_bearing_without_rust_reexpansion() -> Result<()> {
    let (mut case, _, _) = fixture()?;
    let original = crate::canonical::to_vec(matrix_spec(&case))?;
    matrix_spec_mut(&mut case).surface.adapters[0]
        .state_contract
        .resource_lifetimes = vec![Lifetime::Instance];
    matrix_spec_mut(&mut case).surface.adapters[0].effects[0].lifetime = Lifetime::Instance;
    let changed = crate::canonical::to_vec(matrix_spec(&case))?;

    assert_ne!(original, changed);
    assert!(validate_native_adapter_matrix_spec(matrix_spec(&case)).is_ok());
    Ok(())
}

#[test]
fn referential_validation_rejects_matrix_drift() -> Result<()> {
    let assert_rejected = |mutate: fn(&mut crate::release_tests::NativeAdapterMatrixSpec)| {
        let (mut case, _, mut observation) = fixture()?;
        mutate(matrix_spec_mut(&mut case));
        let environment = recommit(&mut case, &mut observation)?;
        assert!(
            validate_native_adapter_matrix_observation(
                &case,
                environment,
                digest("executor"),
                &observation,
            )
            .is_err()
        );
        Ok::<_, anyhow::Error>(())
    };

    assert_rejected(|spec| {
        spec.surface.adapters[0].operation.name = "changed-operation".into();
    })?;
    assert_rejected(|spec| {
        spec.surface.adapters[0].actions =
            vec![crate::release_tests::NativeOperationAction::Remove];
    })?;
    assert_rejected(|spec| {
        spec.surface.scenarios[0].candidate = "replacement".into();
    })?;
    assert_rejected(|spec| {
        spec.cells[0].boundary = "after-acquisition".into();
    })?;
    Ok(())
}

#[test]
fn aggregate_check_and_operation_denominators_are_derived() -> Result<()> {
    let (case, environment, matrix) = fixture()?;
    let observation = complete_observation(&case, environment, matrix)?;
    assert_eq!(validate_matrix_for_case(&case, &observation)?, Some(true));

    let mut arbitrary_detail = observation.clone();
    let matrix_check = case
        .checks
        .iter()
        .find(|name| name.as_str() == crate::release_tests::NATIVE_ADAPTER_MATRIX_CHECK)
        .context("matrix fixture case lacks its policy check")?;
    arbitrary_detail
        .checks
        .get_mut(matrix_check)
        .unwrap()
        .detail = "a coarse regression passed".into();
    assert!(validate_matrix_for_case(&case, &arbitrary_detail).is_err());

    let mut extra_operation = observation.clone();
    extra_operation
        .operations
        .insert("coarse_regressions_passed".into(), 4);
    assert!(validate_matrix_for_case(&case, &extra_operation).is_err());

    let mut missing_operation = observation;
    missing_operation.operations.remove("matrix_cells_reported");
    assert!(validate_matrix_for_case(&case, &missing_operation).is_err());
    Ok(())
}

#[test]
fn central_phase_rejects_failed_cells_and_prepared_environment_mutation() -> Result<()> {
    const NOW: &str = "2026-09-01T00:00:02Z";

    let (plan, manifest) = qualification_fixture()?;

    let complete = observations(&plan, &manifest, Some(STABLE), QualificationPhase::Staging)?;
    let matrix_index = complete
        .iter()
        .position(|record| record.policy_id == NATIVE_ADAPTER_MATRIX_REQUIREMENT)
        .expect("fixture includes the production matrix requirement");

    let mut failed = complete.clone();
    let failed_record = &mut failed[matrix_index];
    let failed_observation = failed_record
        .qualification
        .as_mut()
        .expect("matrix record has an observation");
    let failed_matrix = failed_observation
        .native_adapter_matrix
        .as_mut()
        .expect("matrix record has cell evidence");
    let failed_name = failed_matrix.cohorts[0].cells[0]
        .postconditions
        .keys()
        .next()
        .expect("matrix cell has a postcondition")
        .clone();
    failed_matrix.cohorts[0].cells[0]
        .postconditions
        .get_mut(&failed_name)
        .expect("matrix cell retains the selected postcondition")
        .passed = false;
    failed_matrix.cohorts[0].cells[0]
        .probes
        .remove(&failed_name);
    let check_name = failed_observation
        .checks
        .keys()
        .next()
        .expect("matrix observation has its aggregate check")
        .clone();
    let failed_check = native_adapter_matrix_check(failed_matrix, false)?;
    failed_observation.checks.insert(check_name, failed_check);
    failed_record.result = Outcome::Failed;
    assert!(
        crate::release_tests::assess_observations(
            &plan,
            &manifest,
            Some(STABLE),
            QualificationPhase::Staging,
            &failed,
            NOW,
            None,
        )
        .is_err()
    );

    let mut changed_environment = complete;
    changed_environment[matrix_index]
        .qualification
        .as_mut()
        .and_then(|observation| observation.native_adapter_matrix.as_mut())
        .and_then(|matrix| matrix.environment.qemu.as_mut())
        .expect("production matrix fixture has QEMU identity")
        .version = "mutated-after-observation".into();
    assert!(
        crate::release_tests::assess_observations(
            &plan,
            &manifest,
            Some(STABLE),
            QualificationPhase::Staging,
            &changed_environment,
            NOW,
            None,
        )
        .is_err()
    );
    Ok(())
}
