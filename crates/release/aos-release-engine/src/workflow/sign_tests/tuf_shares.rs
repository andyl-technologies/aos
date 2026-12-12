//! Threshold TUF targets/delegated/snapshot and timestamp refresh tests.

use super::*;

#[tokio::test]
async fn tuf_targets_delegated_and_snapshot_share_collection() -> Result<()> {
    let fixture = MultipartyFixture::new()?;
    fixture.finalize_bundle_with_quorum().await?;

    let now = SystemTime::now();
    let (_tuf_output, set) = fixture.assemble_tuf_set(now).await?;
    let manifest_envelope_digest = Sha256Digest::of_bytes(fs::read(
        fixture.work.bundle().join("release-manifest.json"),
    )?);
    let root_trusted = [fixture.root1.trusted(), fixture.root2.trusted()];
    verify_immutable_set(
        &set,
        &TufRootTrust {
            keys: &root_trusted,
            threshold: 2,
        },
        None,
        now,
        &TufReleaseExpectation {
            registry: &fixture.plan.registry,
            release_id: &fixture.plan.release_id,
            release_class: fixture.plan.release_class,
            manifest_digest: manifest_envelope_digest,
        },
    )
}

#[tokio::test]
async fn timestamp_refresh_enforces_quorum_and_verifies_signatures() -> Result<()> {
    let fixture = MultipartyFixture::new()?;
    fixture.finalize_bundle_with_quorum().await?;

    let now = SystemTime::now();
    let (tuf_output, set) = fixture.assemble_tuf_set(now).await?;
    let ts_req_path = fixture.temp.path().join("timestamp-signing-request.json");
    let ts_issued = humantime::format_rfc3339_seconds(now - Duration::from_secs(60)).to_string();
    let ts_expires =
        humantime::format_rfc3339_seconds(now + Duration::from_secs(24 * 3600)).to_string();

    timestamp::run(
        &ReleaseTimestampCommand::Refresh(ReleaseTimestampRefreshArgs {
            to: "staging/edge".to_owned(),
            plan: fixture.work.plan(),
            root: tuf_output.join("1.root.json"),
            snapshot: tuf_output.join("1.snapshot.json"),
            previous_timestamp: None,
            trusted_root_keys: vec![fixture.root1.spec(), fixture.root2.spec()],
            trusted_root_threshold: 2,
            signing_keys: Vec::new(),
            prepare_only: true,
            signature_shares: Vec::new(),
            signer_executable: None,
            signer_config: None,
            signer_timeout_seconds: 120,
            version: 1,
            issued_at: ts_issued.clone(),
            expires: ts_expires.clone(),
            output: ts_req_path.clone(),
        }),
        &fixture.printer,
    )
    .await?;

    let ts_req = sign_share::read_canonical_request(&ts_req_path)?;
    let ts_s1_path = fixture.temp.path().join("timestamp-share-1.json");
    let ts_s3_path = fixture.temp.path().join("timestamp-share-3.json");
    sign_share::write_new_canonical(
        &ts_s1_path,
        &fixture.ts1.sign_threshold_request(&ts_req, 0x81)?,
        "timestamp share 1",
    )?;
    sign_share::write_new_canonical(
        &ts_s3_path,
        &fixture.ts3.sign_threshold_request(&ts_req, 0x83)?,
        "timestamp share 3",
    )?;

    let ts_output = fixture.temp.path().join("timestamp.json");
    // Below-threshold timestamp fails closed.
    assert!(
        timestamp::run(
            &ReleaseTimestampCommand::Refresh(ReleaseTimestampRefreshArgs {
                to: "staging/edge".to_owned(),
                plan: fixture.work.plan(),
                root: tuf_output.join("1.root.json"),
                snapshot: tuf_output.join("1.snapshot.json"),
                previous_timestamp: None,
                trusted_root_keys: vec![fixture.root1.spec(), fixture.root2.spec()],
                trusted_root_threshold: 2,
                signing_keys: vec![fixture.ts1.spec(), fixture.ts2.spec(), fixture.ts3.spec()],
                prepare_only: false,
                signature_shares: vec![ts_s1_path.clone()],
                signer_executable: None,
                signer_config: None,
                signer_timeout_seconds: 120,
                version: 1,
                issued_at: ts_issued.clone(),
                expires: ts_expires.clone(),
                output: ts_output.clone(),
            }),
            &fixture.printer,
        )
        .await
        .is_err()
    );

    // 2-of-3 timestamp succeeds and passes independent verification.
    timestamp::run(
        &ReleaseTimestampCommand::Refresh(ReleaseTimestampRefreshArgs {
            to: "staging/edge".to_owned(),
            plan: fixture.work.plan(),
            root: tuf_output.join("1.root.json"),
            snapshot: tuf_output.join("1.snapshot.json"),
            previous_timestamp: None,
            trusted_root_keys: vec![fixture.root1.spec(), fixture.root2.spec()],
            trusted_root_threshold: 2,
            signing_keys: vec![fixture.ts1.spec(), fixture.ts2.spec(), fixture.ts3.spec()],
            prepare_only: false,
            signature_shares: vec![ts_s3_path, ts_s1_path],
            signer_executable: None,
            signer_config: None,
            signer_timeout_seconds: 120,
            version: 1,
            issued_at: ts_issued,
            expires: ts_expires,
            output: ts_output.clone(),
        }),
        &fixture.printer,
    )
    .await?;

    let signed_ts: TufEnvelopeV1<TimestampMetadataV1> =
        canonical::from_slice(&fs::read(&ts_output)?, "timestamp")?;
    verify_timestamp(&signed_ts, &set.root.signed, &set.snapshot, None, now)?;
    assert_eq!(signed_ts.signatures.len(), 2);
    assert_eq!(signed_ts.signatures[0].request.key_id, "timestamp-1");
    assert_eq!(signed_ts.signatures[1].request.key_id, "timestamp-3");
    Ok(())
}
