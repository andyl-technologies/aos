//! Matrix cell population, ordering, postcondition commitment, and probe isolation tests.

use super::*;

#[test]
fn exact_cells_derive_the_matrix_result() -> Result<()> {
    let (case, environment, mut observation) = fixture()?;
    assert!(validate_native_adapter_matrix_observation(
        &case,
        environment,
        digest("executor"),
        &observation
    )?);

    observation.cohorts[0].cells[0]
        .postconditions
        .get_mut("at-most-one-resource-owner")
        .unwrap()
        .passed = false;
    observation.cohorts[0].cells[0]
        .probes
        .remove("at-most-one-resource-owner");
    assert!(!validate_native_adapter_matrix_observation(
        &case,
        environment,
        digest("executor"),
        &observation
    )?);
    Ok(())
}

#[test]
fn cell_population_and_order_are_exact() -> Result<()> {
    let (case, environment, observation) = fixture()?;
    let mut mutations = Vec::new();
    let mut missing = observation.clone();
    missing.cohorts[0].cells.pop();
    mutations.push(missing);
    let mut extra = observation.clone();
    let duplicate_cell = extra.cohorts[0].cells[0].clone();
    extra.cohorts[0].cells.push(duplicate_cell);
    mutations.push(extra);
    let mut reordered = observation.clone();
    reordered.cohorts[0].cells.swap(0, 1);
    mutations.push(reordered);
    let mut duplicate = observation.clone();
    duplicate.cohorts[0].cells[1] = duplicate.cohorts[0].cells[0].clone();
    mutations.push(duplicate);

    for mutation in mutations {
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
fn committed_identities_and_postconditions_are_exact() -> Result<()> {
    let (case, environment, observation) = fixture()?;
    let mut mutations = Vec::new();
    let mut cell_digest = observation.clone();
    cell_digest.cohorts[0].cells[0].cell_digest = digest("foreign cell");
    mutations.push(cell_digest);
    let mut cell_environment = observation.clone();
    cell_environment.cohorts[0].cells[0].environment_digest = digest("foreign environment");
    mutations.push(cell_environment);
    let mut missing_postcondition = observation.clone();
    missing_postcondition.cohorts[0].cells[0]
        .postconditions
        .remove("at-most-one-resource-owner");
    mutations.push(missing_postcondition);
    let mut extra_postcondition = observation.clone();
    extra_postcondition.cohorts[0].cells[0]
        .postconditions
        .insert(
            "coarse-regression-passed".into(),
            CheckResult {
                passed: true,
                detail: "source regression".into(),
            },
        );
    mutations.push(extra_postcondition);
    let mut blank_detail = observation;
    blank_detail.cohorts[0].cells[0]
        .postconditions
        .get_mut("at-most-one-resource-owner")
        .unwrap()
        .detail
        .clear();
    mutations.push(blank_detail);

    for mutation in mutations {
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
fn passing_postconditions_require_independent_subject_bound_probes() -> Result<()> {
    let (case, environment, observation) = fixture()?;
    let first_name = observation.cohorts[0].cells[0]
        .postconditions
        .keys()
        .next()
        .expect("fixture cell has a postcondition")
        .clone();
    let second_name = observation.cohorts[0].cells[0]
        .postconditions
        .keys()
        .nth(1)
        .expect("fixture cell has a second postcondition")
        .clone();
    let mut mutations = Vec::new();

    let mut missing = observation.clone();
    missing.cohorts[0].cells[0].probes.remove(&first_name);
    mutations.push(missing);

    let mut foreign_subject = observation.clone();
    foreign_subject.cohorts[0].cells[0]
        .probes
        .get_mut(&first_name)
        .expect("fixture cell retains its probe")
        .subject_digest = digest("foreign subject");
    mutations.push(foreign_subject);

    let mut missing_cohort_subject = observation.clone();
    missing_cohort_subject.cohorts[0].cells[0].cohort_subject = None;
    mutations.push(missing_cohort_subject);

    let mut foreign_cohort_subject = observation.clone();
    foreign_cohort_subject.cohorts[0].cells[0].cohort_subject = Some(serde_json::json!({
        "schema": "aos.test.native-adapter-cohort-subject/v1",
        "cell": "foreign-cell",
    }));
    mutations.push(foreign_cohort_subject);

    let mut foreign_cohort_digest = observation.clone();
    foreign_cohort_digest.cohorts[0].cells[0]
        .probes
        .get_mut(&first_name)
        .expect("fixture cell retains its probe")
        .cohort_subject_digest = digest("foreign cohort subject");
    mutations.push(foreign_cohort_digest);

    let mut false_digest = observation.clone();
    false_digest.cohorts[0].cells[0]
        .probes
        .get_mut(&first_name)
        .expect("fixture cell retains its probe")
        .observation_digest = digest("invented probe");
    mutations.push(false_digest);

    let mut wrong_kind = observation.clone();
    wrong_kind.cohorts[0].cells[0]
        .probes
        .get_mut(&first_name)
        .expect("fixture cell retains its probe")
        .kind = "dependency-barrier".into();
    mutations.push(wrong_kind);

    let mut wrong_cell = observation.clone();
    wrong_cell.cohorts[0].cells[0]
        .probes
        .get_mut(&first_name)
        .expect("fixture cell retains its probe")
        .cell_digest = wrong_cell.cohorts[0].cells[1].cell_digest;
    mutations.push(wrong_cell);

    let mut wrong_cell_id = observation.clone();
    wrong_cell_id.cohorts[0].cells[0]
        .probes
        .get_mut(&first_name)
        .expect("fixture cell retains its probe")
        .cell_id = wrong_cell_id.cohorts[0].cells[1].id.clone();
    mutations.push(wrong_cell_id);

    let mut wrong_disposition = observation.clone();
    wrong_disposition.cohorts[0].cells[0]
        .probes
        .get_mut(&first_name)
        .expect("fixture cell retains its probe")
        .disposition = "invented-success".into();
    mutations.push(wrong_disposition);

    for (field, value) in [
        ("cell_id", serde_json::json!("foreign-cell")),
        ("boundary", serde_json::json!("after-acquisition")),
        ("failure", serde_json::json!("foreign-failure")),
    ] {
        let mut wrong_binding = observation.clone();
        wrong_binding.cohorts[0].cells[0]
            .cohort_subject
            .as_mut()
            .and_then(serde_json::Value::as_object_mut)
            .expect("fixture cell has a bound cohort subject")
            .insert(field.into(), value);
        let subject_digest = Sha256Digest::of_bytes(crate::canonical::to_vec(
            wrong_binding.cohorts[0].cells[0]
                .cohort_subject
                .as_ref()
                .expect("fixture cell has a bound cohort subject"),
        )?);
        for probe in wrong_binding.cohorts[0].cells[0].probes.values_mut() {
            probe.cohort_subject_digest = subject_digest;
        }
        mutations.push(wrong_binding);
    }

    let mut duplicate = observation;
    let first_observations = duplicate.cohorts[0].cells[0].probes[&first_name]
        .observations
        .clone();
    let second_probe = duplicate.cohorts[0].cells[0]
        .probes
        .get_mut(&second_name)
        .expect("fixture cell retains its second probe");
    second_probe.observation_digest =
        Sha256Digest::of_bytes(crate::canonical::to_vec(&first_observations)?);
    second_probe.observations = first_observations;
    mutations.push(duplicate);

    for mutation in mutations {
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
fn production_probes_cannot_be_replayed_across_cells() -> Result<()> {
    let (case, environment, mut observation) = fixture()?;
    let postcondition = "at-most-one-resource-owner";
    let replayed = observation.cohorts[0].cells[0]
        .probes
        .get(postcondition)
        .expect("fixture source cell has its probe")
        .clone();
    let target = observation.cohorts[0].cells[1]
        .probes
        .get_mut(postcondition)
        .expect("fixture target cell has its probe");
    target.observation_digest = replayed.observation_digest;
    target.observations = replayed.observations;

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
