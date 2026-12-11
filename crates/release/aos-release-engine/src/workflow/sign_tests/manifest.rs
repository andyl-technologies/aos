//! Threshold manifest share collection and quorum enforcement tests.

use super::*;

#[tokio::test]
async fn manifest_share_quorum_and_fail_closed_collection() -> Result<()> {
    let fixture = MultipartyFixture::new()?;
    let manifest_req = fixture.prepare_manifest_request().await?;
    assert_eq!(manifest_req.threshold, 2);
    assert_eq!(
        manifest_req.eligible_key_ids,
        vec!["evidence-1", "evidence-2", "evidence-3"]
    );

    let share_ev1 = fixture.ev1.sign_threshold_request(&manifest_req, 0x11)?;
    let share_ev3 = fixture.ev3.sign_threshold_request(&manifest_req, 0x33)?;
    let shares_staging = fixture.temp.path().join("incoming-shares");
    fs::create_dir_all(&shares_staging)?;
    let share_ev1_path = shares_staging.join("share-evidence-1.json");
    let share_ev3_path = shares_staging.join("share-evidence-3.json");
    sign_share::write_new_canonical(&share_ev1_path, &share_ev1, "share ev1")?;
    sign_share::write_new_canonical(&share_ev3_path, &share_ev3, "share ev3")?;

    // Tampered request_digest is rejected by `sign collect`.
    let mut foreign_share = share_ev1;
    foreign_share.request_digest = Sha256Digest::of_bytes("foreign-request");
    let foreign_path = shares_staging.join("foreign.json");
    sign_share::write_new_canonical(&foreign_path, &foreign_share, "foreign share")?;
    assert!(
        super::run_collect(
            &ReleaseSignCollectArgs {
                shares: vec![foreign_path],
                work: Some(fixture.work_path.clone()),
                config: Some(fixture.cfg_path.clone()),
            },
            &fixture.printer,
        )
        .is_err()
    );

    // Unauthorized rogue key is rejected.
    let mut rogue_req = manifest_req.clone();
    rogue_req.eligible_key_ids.push("rogue-9".to_owned());
    rogue_req.eligible_key_ids.sort();
    let rogue_share = fixture.rogue.sign_threshold_request(&rogue_req, 0x99)?;
    let rogue_path = shares_staging.join("rogue.json");
    sign_share::write_new_canonical(&rogue_path, &rogue_share, "rogue share")?;
    assert!(
        super::run_collect(
            &ReleaseSignCollectArgs {
                shares: vec![rogue_path],
                work: Some(fixture.work_path.clone()),
                config: Some(fixture.cfg_path.clone()),
            },
            &fixture.printer,
        )
        .is_err()
    );

    // Collect share 1 via porcelain `sign collect`, then verify no-clobber.
    super::run_collect(
        &ReleaseSignCollectArgs {
            shares: vec![share_ev1_path.clone()],
            work: Some(fixture.work_path.clone()),
            config: Some(fixture.cfg_path.clone()),
        },
        &fixture.printer,
    )?;
    assert!(
        super::run_collect(
            &ReleaseSignCollectArgs {
                shares: vec![share_ev1_path],
                work: Some(fixture.work_path.clone()),
                config: Some(fixture.cfg_path.clone()),
            },
            &fixture.printer,
        )
        .is_err()
    );

    // Below-threshold (1 of 2) finalize fails closed.
    let all_ev_keys = fixture.all_evidence_keys();
    let all_ev_ids = fixture.all_evidence_identities();
    assert!(
        finalize::run(
            &ReleaseFinalizeArgs {
                plan: fixture.work.plan(),
                payload: fixture.work.assembled().join("payload"),
                manifest_payload: fixture
                    .work
                    .assembled()
                    .join("release-manifest-payload.json"),
                journal: fixture.work.build_journal(),
                signing_keys: all_ev_keys.clone(),
                verification_identities: all_ev_ids.clone(),
                prepare_only: false,
                signature_shares: vec![fixture.work.finalized_share("evidence-1")],
                signer_executable: None,
                signer_config: None,
                signer_timeout_seconds: 120,
                recorded_at: "2026-09-29T13:00:00Z".to_owned(),
                output: fixture.work.finalized(),
            },
            &fixture.printer,
        )
        .await
        .is_err()
    );

    // Duplicate key_id share fails closed even when count == 2.
    let share_ev1_dup = fixture.ev1.sign_threshold_request(&manifest_req, 0x12)?;
    let dup_path = shares_staging.join("share-evidence-1-dup.json");
    sign_share::write_new_canonical(&dup_path, &share_ev1_dup, "dup share")?;
    assert!(
        finalize::run(
            &ReleaseFinalizeArgs {
                plan: fixture.work.plan(),
                payload: fixture.work.assembled().join("payload"),
                manifest_payload: fixture
                    .work
                    .assembled()
                    .join("release-manifest-payload.json"),
                journal: fixture.work.build_journal(),
                signing_keys: all_ev_keys.clone(),
                verification_identities: all_ev_ids.clone(),
                prepare_only: false,
                signature_shares: vec![fixture.work.finalized_share("evidence-1"), dup_path],
                signer_executable: None,
                signer_config: None,
                signer_timeout_seconds: 120,
                recorded_at: "2026-09-29T13:00:00Z".to_owned(),
                output: fixture.work.finalized(),
            },
            &fixture.printer,
        )
        .await
        .is_err()
    );

    // Collect share 3, inspect status, finalize with 2-of-3 quorum, and verify offline.
    super::run_collect(
        &ReleaseSignCollectArgs {
            shares: vec![share_ev3_path],
            work: Some(fixture.work_path.clone()),
            config: Some(fixture.cfg_path.clone()),
        },
        &fixture.printer,
    )?;
    super::run_status(
        &ReleaseWorkArgs {
            work: Some(fixture.work_path.clone()),
            config: Some(fixture.cfg_path.clone()),
        },
        &fixture.printer,
    )?;
    finalize::run(
        &ReleaseFinalizeArgs {
            plan: fixture.work.plan(),
            payload: fixture.work.assembled().join("payload"),
            manifest_payload: fixture
                .work
                .assembled()
                .join("release-manifest-payload.json"),
            journal: fixture.work.build_journal(),
            signing_keys: all_ev_keys.clone(),
            verification_identities: all_ev_ids,
            prepare_only: false,
            signature_shares: vec![
                fixture.work.finalized_share("evidence-3"),
                fixture.work.finalized_share("evidence-1"),
            ],
            signer_executable: None,
            signer_config: None,
            signer_timeout_seconds: 120,
            recorded_at: "2026-09-29T13:30:00Z".to_owned(),
            output: fixture.work.finalized(),
        },
        &fixture.printer,
    )
    .await?;

    verify::run(
        &ReleaseVerifyArgs {
            bundle: fixture.work.bundle(),
            trusted_keys: all_ev_keys,
            journal: Some(fixture.work.finalized_journal()),
        },
        &fixture.printer,
    )
}
