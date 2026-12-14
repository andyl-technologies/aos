//! Pure retained correlation and finite live acceptance tests.

use super::*;

fn head_fixture() -> (StorageWorkPlan, StorageWorkResult) {
    let plan = StorageWorkPlan {
        version: 1,
        plan_id: "a".repeat(32),
        operation_id: None,
        deployment_id: "deployment-1".into(),
        issued_at: 100,
        expires_at: 130,
        placement_id: 4,
        placement_resource_version: 2,
        binding_id: 3,
        binding_resource_version: 1,
        binding_kind: "deployment_r2".into(),
        binding_snapshot_revision: None,
        credential_references: Vec::new(),
        placement_prefix: "registry".into(),
        operation: StorageWorkOperation::Head {
            path: "objects/sample".into(),
        },
    };
    let result = StorageWorkResult {
        versioned_sources: Vec::new(),
        plan_id: plan.plan_id.clone(),
        placement_id: plan.placement_id,
        placement_resource_version: plan.placement_resource_version,
        binding_id: plan.binding_id,
        binding_resource_version: plan.binding_resource_version,
        source_bytes: 0,
        outcome: StorageWorkOutcome::NotFound,
    };
    (plan, result)
}

#[test]
fn ordinary_storage_work_operations_reject_expired_replies() {
    let oci_blob_path = format!("oci/blobs/sha256/{}", "e".repeat(64));
    let cases = [
        (
            StorageWorkOperation::Head {
                path: oci_blob_path.clone(),
            },
            StorageWorkOutcome::NotFound,
        ),
        (
            StorageWorkOperation::ListPage {
                prefix: "oci/blobs".into(),
                cursor: None,
                limit: 10,
            },
            StorageWorkOutcome::ListPage {
                objects: Vec::new(),
                cursor: None,
            },
        ),
        (
            StorageWorkOperation::InspectOciRange {
                path: oci_blob_path.clone(),
                start: 0,
                end: 63,
            },
            StorageWorkOutcome::NotFound,
        ),
        (
            StorageWorkOperation::CopyObject {
                source_binding_id: None,
                source_placement_id: 2,
                source_placement_resource_version: 1,
                source_prefix: "source".into(),
                path: oci_blob_path.clone(),
                expected_size: 16,
                expected_etag: "\"etag-1\"".into(),
            },
            StorageWorkOutcome::NotFound,
        ),
        (
            StorageWorkOperation::DeleteIfMatches {
                path: oci_blob_path,
                claim_id: "claim-1".into(),
                expected_etag: "\"etag-1\"".into(),
                expected_size: 16,
                delete_binding_write_revision: None,
                expected_provider_version: None,
                expected_hash: Some(format!("sha256:{}", "e".repeat(64))),
                expected_incarnation: None,
            },
            StorageWorkOutcome::NotFound,
        ),
    ];

    for (operation, outcome) in cases {
        let (mut plan, mut result) = head_fixture();
        plan.operation = operation;
        result.outcome = outcome;

        assert!(validate_result_acceptance_at(&plan, &result, 100).is_ok());
        assert!(validate_result_acceptance_at(&plan, &result, 129).is_ok());
        assert!(validate_result_acceptance_at(&plan, &result, 130).is_err());
        assert!(validate_result_acceptance_at(&plan, &result, 131).is_err());
        assert!(validate_result_acceptance_at(&plan, &result, 94).is_err());
    }
}

#[test]
fn long_running_storage_work_operations_enforce_finite_cutoff() {
    let (mut plan, mut result) = head_fixture();
    let empty_sha = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    plan.operation = StorageWorkOperation::ComposeOciBlob {
        managed_effect: None,
        path: format!("oci/blobs/sha256/{empty_sha}"),
        staging_prefix: "staging".into(),
        chunks: Vec::new(),
        expected_size: 0,
        expected_sha256: empty_sha.into(),
    };
    result.outcome = StorageWorkOutcome::NotFound;

    assert!(validate_result_acceptance_at(&plan, &result, 100).is_ok());
    assert!(validate_result_acceptance_at(&plan, &result, 699).is_ok());
    assert!(validate_result_acceptance_at(&plan, &result, 700).is_err());
    assert!(validate_result_acceptance_at(&plan, &result, 99).is_err());
}
