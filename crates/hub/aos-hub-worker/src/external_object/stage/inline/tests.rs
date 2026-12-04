use super::*;

const SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
const CHECKSUM: &str = "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=";

fn positive() -> Response<'static> {
    Response {
        status: 200,
        etag: Some("\"0123abcd\""),
        version: Some("v1"),
        checksum: Some(CHECKSUM),
        length: None,
    }
}

#[test]
fn condition_follows_native_record() {
    assert_eq!(
        write_condition(&DirectInlineCondition::Absent {}),
        DirectWriteCondition::Absent
    );
    let recorded = DirectInlineCondition::Match {
        etag: "\"abc\"".into(),
    };
    assert_eq!(
        write_condition(&recorded),
        DirectWriteCondition::Match("\"abc\"")
    );
}

#[test]
fn checksum_header_is_base64_of_the_declared_digest() {
    assert_eq!(checksum_header(SHA256).unwrap(), CHECKSUM);
    for invalid in ["", "00", &SHA256.to_uppercase(), &format!("{SHA256}00")] {
        assert!(checksum_header(invalid).is_err(), "{invalid}");
    }
}

#[test]
fn positive_put_with_strong_etag_is_applied() {
    assert_eq!(
        classify_put(&positive(), CHECKSUM),
        Written::Applied {
            final_etag: "\"0123abcd\"".into(),
            provider_version: Some("v1".into()),
        }
    );

    // An unversioned bucket reports `null`; a provider may omit the checksum echo.
    let unversioned = Response {
        version: Some("null"),
        checksum: None,
        ..positive()
    };
    assert_eq!(
        classify_put(&unversioned, CHECKSUM),
        Written::Applied {
            final_etag: "\"0123abcd\"".into(),
            provider_version: None,
        }
    );
}

#[test]
fn precondition_failure_is_definitive_only_for_412() {
    let refused = Response {
        status: 412,
        ..Response::default()
    };
    assert_eq!(
        classify_put(&refused, CHECKSUM),
        Written::PreconditionFailed
    );

    // A concurrent conditional write may or may not have won.
    let conflict = Response {
        status: 409,
        ..Response::default()
    };
    assert_eq!(classify_put(&conflict, CHECKSUM), Written::Unknown);
}

#[test]
fn unacknowledged_or_mismatched_put_is_unknown() {
    let cases = [
        Response {
            status: 500,
            ..positive()
        },
        Response {
            status: 400,
            ..positive()
        },
        Response {
            status: 301,
            ..positive()
        },
        Response {
            etag: None,
            ..positive()
        },
        Response {
            etag: Some("W/\"weak\""),
            ..positive()
        },
        Response {
            checksum: Some("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="),
            ..positive()
        },
        Response {
            version: Some("bad\nversion"),
            ..positive()
        },
    ];
    for response in cases {
        assert_eq!(
            classify_put(&response, CHECKSUM),
            Written::Unknown,
            "{response:?}"
        );
    }
}

#[test]
fn head_reports_identity_and_full_object_checksum() {
    let observed = observe_head(&Response {
        length: Some("0"),
        ..positive()
    })
    .unwrap()
    .unwrap();

    assert_eq!(
        observed,
        Observed {
            etag: "\"0123abcd\"".into(),
            provider_version: Some("v1".into()),
            sha256: Some(SHA256.into()),
            byte_size: 0,
        }
    );
}

#[test]
fn head_without_full_object_checksum_cannot_settle() {
    for checksum in [None, Some("AAAA-2"), Some("not base64")] {
        let observed = observe_head(&Response {
            checksum,
            length: Some("0"),
            ..positive()
        })
        .unwrap()
        .unwrap();
        assert_eq!(observed.sha256, None);
    }
}

#[test]
fn head_absence_and_failures() {
    let missing = Response {
        status: 404,
        ..Response::default()
    };
    assert_eq!(observe_head(&missing).unwrap(), None);

    for response in [
        Response {
            status: 403,
            ..positive()
        },
        Response {
            length: Some("0"),
            etag: None,
            ..positive()
        },
        Response {
            length: None,
            ..positive()
        },
    ] {
        assert!(observe_head(&response).is_err(), "{response:?}");
    }
}

#[test]
fn conditional_put_qualification_defaults_off_and_keeps_old_encodings() {
    use super::super::config::ProviderContract;

    let old = serde_json::json!({
        "contract_id": "provider", "evidence_digest": "7".repeat(64),
        "private_completed_stage": true, "completed_upload_id_rejects_late_parts": true,
        "multipart_abort_closes_upload_id": true, "multipart_copy_from_immutable_source": true,
        "upload_part_checksum_enforced": true,
    });
    let parsed: ProviderContract = serde_json::from_value(old.clone()).unwrap();
    assert!(!parsed.conditional_put_enforced);
    assert_eq!(serde_json::to_value(&parsed).unwrap(), old);

    let mut qualified = old;
    qualified["conditional_put_enforced"] = true.into();
    let parsed: ProviderContract = serde_json::from_value(qualified.clone()).unwrap();
    assert!(parsed.conditional_put_enforced);
    assert_eq!(serde_json::to_value(&parsed).unwrap(), qualified);
}

#[test]
fn replay_accepts_only_the_original_checksum_and_length() {
    use crate::direct_guard::inline::journal::{resolve_refused, InlineEffect, InlineState};

    let intent = DirectUploadIntent {
        version: 1,
        client_operation_id: "11".repeat(32),
        target: DirectUploadTarget::CacheObject {
            cache_id: "cache".into(),
            path: "nar/probe.nar".into(),
        },
        expected_sha256: SHA256.into(),
        byte_size: WireInteger::new(0),
        part_size: WireInteger::new(MIN_DIRECT_PART_BYTES),
        dependency_phase: DirectDependencyPhase::Visibility,
        transfer_mode: DirectTransferMode::DirectRequired,
    };
    let pending = InlineEffect {
        version: 1,
        operation_id: "22".repeat(32),
        intent_digest: "33".repeat(32),
        state: InlineState::Pending {},
    };
    let observed = |sha256: Option<&str>, byte_size| Observed {
        etag: "\"0123abcd\"".into(),
        provider_version: None,
        sha256: sha256.map(str::to_owned),
        byte_size,
    };

    let settled = resolve_refused(&pending, &intent, Some(&observed(Some(SHA256), 0)))
        .unwrap()
        .unwrap();
    assert!(matches!(settled.state, InlineState::Applied { .. }));

    for other in [
        observed(None, 0),
        observed(Some(&"00".repeat(32)), 0),
        observed(Some(SHA256), 1),
    ] {
        assert_eq!(
            resolve_refused(&pending, &intent, Some(&other)).unwrap(),
            None
        );
    }
    assert_eq!(resolve_refused(&pending, &intent, None).unwrap(), None);
}

#[test]
fn inline_visible_receipt_projects_closed_copy_source_and_rejects_tampering() {
    use aos_hub_db::storage_authority::control::StorageAuthorityObjectScope;
    use aos_hub_db::storage_authority::lease::{
        EpochLeaseFloor, LeaseClock, LeaseInteger, LeaseTimingProfile,
    };
    use aos_hub_db::storage_authority::{
        CreatePhysicalStorageAuthority, PhysicalStorageAuthorityId,
    };

    let authority_id =
        PhysicalStorageAuthorityId::parse("00000000-0000-4000-8000-000000000001").unwrap();
    let scope = StorageAuthorityObjectScope {
        guard_namespace_id: "permanent-guard-namespace".into(),
        physical_authority_id: authority_id.clone(),
        full_key: "tenant/prefix/registry-a/info/refs".into(),
    };
    let authority = CreatePhysicalStorageAuthority {
        authority_id,
        guard_namespace_id: "permanent-guard-namespace".into(),
        physical_resource_evidence_digest: "1".repeat(64),
        qualification_digest: "2".repeat(64),
        qualified_managed_prefix: "tenant/prefix".into(),
    };
    let profile = LeaseTimingProfile {
        profile_id: "fixture-reviewed-clock".into(),
        review_digest: "9".repeat(64),
        maximum_lifetime: LeaseInteger::new(30).unwrap(),
        maximum_clock_uncertainty: LeaseInteger::new(2).unwrap(),
    };
    let floor = EpochLeaseFloor::initialize_fresh_guard(
        authority,
        "exec-1".into(),
        scope.full_key.clone(),
        &profile,
        LeaseClock {
            observed_at: 100,
            uncertainty: 1,
        },
    )
    .unwrap();

    let receipt = InlineVisibleReceipt {
        version: 1,
        operation_id: "22".repeat(32),
        scope: scope.clone(),
        context_digest: "33".repeat(32),
        incarnation: WireInteger::new(1),
        sha256: SHA256.into(),
        byte_size: WireInteger::new(42),
        etag: "\"0123abcd\"".into(),
    };
    let visible = VisibleReceipt {
        kind: VisibleKind::InlineDirect,
        operation_id: receipt.operation_id.clone(),
        receipt_digest: digest(&receipt).unwrap(),
        context_digest: receipt.context_digest.clone(),
        incarnation: receipt.incarnation,
        stage_configuration: None,
    };
    let head = Head {
        version: 1,
        scope,
        configuration: "44".repeat(32),
        floor,
        pending: None,
        observation: None,
        visible_receipt: Some(visible.clone()),
        receipts: LeaseInteger::new(0).unwrap(),
        incarnation: WireInteger::new(1),
        stage: None,
        copy: None,
        oci: None,
        mirror: None,
    };

    let closure = receipt.to_closure(&head, &visible).unwrap();
    assert_eq!(closure.sha256, SHA256);
    assert_eq!(closure.bytes.get(), 42);
    assert_eq!(closure.etag.as_deref(), Some("\"0123abcd\""));
    assert_eq!(closure.guard_stamp.incarnation.as_str(), "1");
    assert_eq!(closure.receipt_digest, visible.receipt_digest);

    let mut wrong_incarnation = head.clone();
    wrong_incarnation.incarnation = WireInteger::new(2);
    assert!(receipt.to_closure(&wrong_incarnation, &visible).is_err());

    let mut tampered = receipt.clone();
    tampered.byte_size = WireInteger::new(43);
    assert!(tampered.to_closure(&head, &visible).is_err());

    let mut weak_etag = receipt;
    weak_etag.etag = "W/\"0123abcd\"".into();
    let weak_visible = VisibleReceipt {
        receipt_digest: digest(&weak_etag).unwrap(),
        ..visible
    };
    assert!(weak_etag.to_closure(&head, &weak_visible).is_err());
}
