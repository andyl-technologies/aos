//! Native subject custody, composition identity, operation selection, and adoption baseline tests.

use super::*;

#[test]
fn native_subject_rejects_foreign_executable_and_forged_effect_identity() -> Result<()> {
    let (mut case, _, _) = fixture()?;
    let crate::release_tests::NativeOperationHandler::Process { executable, .. } =
        &mut matrix_spec_mut(&mut case).surface.adapters[0].handler;
    *executable = "/nix/store/0123456789abcdfghijklmnpqrsvwxyz-foreign/bin/handler".into();
    assert!(validate_native_adapter_matrix_spec(matrix_spec(&case)).is_err());

    let (mut case, _, _) = fixture()?;
    matrix_spec_mut(&mut case).surface.adapters[0].effects[0].id = "0".repeat(64);
    assert!(validate_native_adapter_matrix_spec(matrix_spec(&case)).is_err());
    Ok(())
}

#[test]
fn native_subject_cannot_claim_unconfigured_lifetimes() -> Result<()> {
    let (mut case, _, _) = fixture()?;
    matrix_spec_mut(&mut case).surface.adapters[0]
        .state_contract
        .resource_lifetimes = vec![Lifetime::Instance];
    assert!(validate_native_adapter_matrix_spec(matrix_spec(&case)).is_err());
    Ok(())
}

#[test]
fn native_wire_rejects_undeclared_handler_claims() -> Result<()> {
    let (case, _, _) = fixture()?;
    let mut value = serde_json::to_value(matrix_spec(&case))?;
    value["surface"]["adapters"][0]["handler"]["guarantees"] = serde_json::json!(["safe"]);
    assert!(
        serde_json::from_value::<crate::release_tests::NativeAdapterMatrixSpec>(value).is_err()
    );
    Ok(())
}

#[test]
fn native_composition_environment_identity_preserves_graph_semantics() -> Result<()> {
    let (mut case, _, _) = fixture()?;
    let adapter = &mut matrix_spec_mut(&mut case).surface.adapters[0];
    adapter.scope.clear();
    let effect = &mut adapter.effects[0];
    effect.identity = vec![
        "@environment".into(),
        adapter.operation.ability.clone(),
        adapter.operation.name.clone(),
        "child".into(),
    ];
    let digest = Sha256Digest::of_bytes(crate::canonical::to_vec(&effect.identity)?).to_string();
    effect.id = digest
        .strip_prefix("sha256:")
        .context("identity digest lacks its algorithm")?
        .into();
    for cell in &mut matrix_spec_mut(&mut case).cells {
        if cell.adapter == "fixture-a" {
            cell.scope.clear();
        }
    }
    assert!(validate_native_adapter_matrix_spec(matrix_spec(&case)).is_ok());
    Ok(())
}

#[test]
fn required_operation_selection_is_closed_nonempty_and_ordered() -> Result<()> {
    let spec = crate::test_support::qualification::native_adapter_matrix_spec()?;
    assert!(validate_native_adapter_matrix_spec(&spec).is_ok());

    for operation_selection in [
        Vec::new(),
        vec![spec.required_operations[0].clone(); 2],
        spec.required_operations.iter().rev().cloned().collect(),
    ] {
        let mut changed = spec.clone();
        changed.required_operations = operation_selection;
        assert!(validate_native_adapter_matrix_spec(&changed).is_err());
    }

    let mut malformed = spec.clone();
    malformed.required_operations[0].ability = "1invalid".into();
    assert!(validate_native_adapter_matrix_spec(&malformed).is_err());

    let mut missing = serde_json::to_value(&spec)?;
    missing
        .as_object_mut()
        .expect("fixture is an object")
        .remove("required_operations");
    assert!(
        serde_json::from_value::<crate::release_tests::NativeAdapterMatrixSpec>(missing).is_err()
    );
    Ok(())
}

#[test]
fn adoption_evaluation_is_mandatory_and_separate_from_target_custody() -> Result<()> {
    let mut spec = crate::test_support::qualification::native_operation_spec()?;
    spec.cohorts[0]
        .adoption_evaluation
        .locator
        .push_str("-inactive");
    assert!(crate::release_tests::validate_native_operation_qualification_spec(&spec).is_ok());

    let mut missing = serde_json::to_value(&spec)?;
    missing["cohorts"][0]
        .as_object_mut()
        .expect("fixture cohort is an object")
        .remove("adoption_evaluation");
    assert!(
        serde_json::from_value::<crate::release_tests::NativeOperationQualificationSpec>(missing)
            .is_err()
    );

    spec.cohorts[0].adoption_evaluation.locator = "/tmp/untrusted-baseline".into();
    assert!(crate::release_tests::validate_native_operation_qualification_spec(&spec).is_err());
    Ok(())
}

#[test]
fn observation_cannot_substitute_another_adopted_baseline() -> Result<()> {
    let (case, environment, mut observation) = fixture()?;
    observation.cohorts[0]
        .adoption_evaluation
        .locator
        .push_str("-foreign");
    assert!(
        validate_native_adapter_matrix_observation(
            &case,
            environment,
            digest("executor"),
            &observation
        )
        .is_err()
    );

    let mut missing = serde_json::to_value(observation)?;
    missing["cohorts"][0]
        .as_object_mut()
        .expect("fixture cohort is an object")
        .remove("adoption_digest");
    assert!(serde_json::from_value::<NativeAdapterMatrixObservation>(missing).is_err());
    Ok(())
}
