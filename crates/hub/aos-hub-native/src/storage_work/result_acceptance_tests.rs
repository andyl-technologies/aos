//! Pure retained correlation and finite live semantic-read acceptance tests.

use super::*;
use aos_hub_db::mirror_tree_inventory::MirrorTreeInventoryQuery;
use aos_hub_db::mirror_tree_inventory::MirrorTreeInventorySource;

fn inventory() -> (StorageWorkPlan, StorageWorkResult) {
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
        operation: StorageWorkOperation::InspectMirrorTreeInventory {
            query: MirrorTreeInventoryQuery {
                source: MirrorTreeInventorySource::Loose {
                    registry_id: 1,
                    registry_resource_version: 2,
                    mirror_resource_version: 3,
                    upstream_base: "https://mirror.example.org/registry".into(),
                    protected_profile_digest: "b".repeat(64),
                },
                tree_oid: "c".repeat(64),
                cursor: None,
            },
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
fn retained_inventory_correlation_does_not_renew_live_acceptance() {
    let (plan, mut result) = inventory();

    // Old captures remain structurally inspectable. Their zero-byte absence
    // has only the original short execution horizon at the production boundary.
    assert!(validate_result(&plan, &result).is_ok());
    assert!(validate_result_acceptance_at(&plan, &result, 129).is_ok());
    assert!(validate_result_acceptance_at(&plan, &result, 130).is_ok());
    assert!(validate_result_acceptance_at(&plan, &result, 131).is_err());
    assert!(validate_result_acceptance_at(&plan, &result, 94).is_err());

    result.binding_resource_version += 1;
    assert!(validate_result(&plan, &result).is_err());
}

#[test]
fn cold_semantic_reads_keep_the_original_finite_horizon() {
    let (mut plan, mut result) = inventory();
    result.source_bytes = 1;

    assert!(validate_result_acceptance_at(&plan, &result, 699).is_ok());
    assert!(validate_result_acceptance_at(&plan, &result, 700).is_err());
    assert!(validate_result_acceptance_at(&plan, &result, 99).is_err());
    // A nonzero accounting field alone cannot fabricate a valid cold result.
    assert!(validate_result(&plan, &result).is_err());

    plan.operation = StorageWorkOperation::InspectMirrorMembership {
        query: aos_hub_db::mirror_membership::MirrorMembershipQuery {
            inspection: aos_hub_db::mirror_inspection::MirrorPackInspection {
                registry_id: 1,
                registry_resource_version: 2,
                mirror_resource_version: 3,
                upstream_base: "https://mirror.example.org/registry".into(),
                index_path: format!("objects/pack/pack-{}.idx", "d".repeat(64)),
                protected_profile_digest: "b".repeat(64),
                selections: Vec::new(),
            },
            oids: vec!["c".repeat(64)],
            expected_source: None,
        },
    };
    assert!(validate_result_acceptance_at(&plan, &result, 699).is_ok());
    assert!(validate_result_acceptance_at(&plan, &result, 700).is_err());
    result.source_bytes = 0;
    assert!(validate_result_acceptance_at(&plan, &result, 129).is_ok());
    assert!(validate_result_acceptance_at(&plan, &result, 131).is_err());
}

#[test]
fn live_batch_reply_keeps_the_original_short_permission_horizon() {
    use aos_hub_db::hybrid_ingress::live::HybridLiveDeliveryClass;
    use aos_hub_db::hybrid_ingress::live::HybridLiveDeliveryTarget;
    use aos_hub_db::storage_work::live_metadata_batch;
    use aos_hub_db::storage_work::live_metadata_batch::LiveMetadataObservation;
    use aos_hub_db::storage_work::live_metadata_batch::LiveMetadataOutcome;

    let (mut plan, mut result) = inventory();
    let target = HybridLiveDeliveryTarget {
        registry_id: 1,
        registry_resource_version: 1,
        mirror_resource_version: 1,
        placement_id: plan.placement_id,
        placement_resource_version: plan.placement_resource_version,
        binding_id: plan.binding_id,
        binding_resource_version: plan.binding_resource_version,
        write_spec_version: 1,
        placement_prefix: plan.placement_prefix.clone(),
        protected_profile_digest: "a".repeat(64),
        upstream_base: "https://example.org/registry/".into(),
        path: "channels/stable/00".into(),
        class: HybridLiveDeliveryClass::Metadata,
        maximum_bytes: 128 * 1024,
    };
    result.outcome = StorageWorkOutcome::MirrorLiveMetadataBatch {
        items: vec![LiveMetadataObservation {
            target_digest: live_metadata_batch::target_digest(&target).unwrap(),
            source_bytes: Some(0),
            outcome: LiveMetadataOutcome::NotFound,
        }],
    };
    plan.operation = StorageWorkOperation::InspectMirrorLiveMetadataBatch {
        targets: vec![target],
    };

    // Historical structural inspection grants no new permission at the live boundary.
    assert!(validate_result(&plan, &result).is_ok());
    assert!(validate_result_acceptance_at(&plan, &result, 129).is_ok());
    assert!(validate_result_acceptance_at(&plan, &result, 130).is_err());
    assert!(validate_result_acceptance_at(&plan, &result, 699).is_err());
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
        let (mut plan, mut result) = inventory();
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
    let (mut plan, mut result) = inventory();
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
