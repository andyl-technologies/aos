//! Post-restore direct-upload session and guard reconciliation (`UP-17`).
//!
//! Coordinates restored non-terminal/unknown `direct_upload_sessions` rows
//! against their authoritative object guard or native storage provider before
//! exiting post-restore quarantine:
//! - Guard-committed promotions are adopted rather than aborted (preventing
//!   stranded final bytes).
//! - Guard-aborted sessions settle cleanly to `aborted` with target accounting
//!   released and canonical abort receipts persisted.
//! - Open unpromoted sessions that are already expired or aborting release
//!   their guard book first and then settle SQL to `aborted`; live sessions
//!   (including `promoting` rows awaiting token reissue) remain open and are
//!   returned in [`DirectUploadRestoreReconcileReport::confirmed_open_direct_upload_sessions`]
//!   for [`Database::reconcile_post_restore`].
//! - Forgotten guard books whose SQL rows disappeared in the restore are
//!   verified absent from SQL and closed as orphans to free their final keys.

use std::collections::BTreeSet;

use anyhow::{Result, ensure};
use aos_hub_db::db::{
    Database, DirectUploadGuardBookOutcome, DirectUploadRestoreAction, DirectUploadSessionRecord,
    MAX_DIRECT_UPLOAD_REAP_PAGE,
};
use aos_hub_db::direct_upload::DirectSessionState;
use async_trait::async_trait;

/// External guard/provider probe used during post-restore direct-upload
/// reconciliation (`UP-17`).
#[async_trait]
pub trait DirectUploadRestoreGuardProbe: Send + Sync {
    /// Inspects the authoritative guard book (and/or storage provider) for one
    /// restored non-terminal `direct_upload_sessions` row.
    ///
    /// # Errors
    ///
    /// Returns an error if the probe encounters an unrecoverable transport or
    /// verification error.
    async fn probe_session(
        &self,
        record: &DirectUploadSessionRecord,
        now: i64,
    ) -> Result<DirectUploadGuardBookOutcome>;

    /// Releases an open, unpromoted guard reservation as aborted BEFORE SQL
    /// marks the restored session `aborted`, returning a 64-hex canonical
    /// settlement receipt digest.
    ///
    /// # Errors
    ///
    /// Returns an error if the guard refuses release (for example, because a
    /// promotion actually ran or a pending effect remains unknown).
    async fn release_aborted_guard(
        &self,
        record: &DirectUploadSessionRecord,
        now: i64,
    ) -> Result<String>;

    /// Closes an orphaned guard book whose SQL row was forgotten by a database
    /// restore, freeing the final key while preserving its permanent closure
    /// record (`UP-17` / `UP-21`).
    ///
    /// # Errors
    ///
    /// Returns an error if the guard refuses orphan closure.
    async fn close_orphan_guard(
        &self,
        deployment_id: &str,
        session_id: &str,
        final_key: &str,
        now: i64,
    ) -> Result<()>;
}

/// Summary of one post-restore direct-upload reconciliation pass (`UP-17`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DirectUploadRestoreReconcileReport {
    /// Total non-terminal restored `direct_upload_sessions` inspected.
    pub sessions_scanned: u64,
    /// Restored sessions whose guard confirmed promotion (adopted, not aborted).
    pub adopted_committed: u64,
    /// Restored sessions settled cleanly to `aborted` after guard confirmation.
    pub settled_aborted: u64,
    /// Live restored sessions left open (including `promoting` token reissue).
    pub kept_open: u64,
    /// Restored sessions whose guard state remained unknown (failed closed).
    pub deferred_unknown: u64,
    /// Forgotten guard books verified absent in SQL and closed as orphans.
    pub orphans_closed: u64,
    /// Session IDs to pass into
    /// `PostRestoreReconciliationEvidence::confirmed_open_direct_upload_sessions`
    /// so `Database::reconcile_post_restore` never aborts adopted, live, or
    /// unknown-guard sessions.
    pub confirmed_open_direct_upload_sessions: Vec<String>,
}

/// Reconciles all restored non-terminal `direct_upload_sessions` rows against
/// `probe` and closes any `orphan_guard_sessions` (`(deployment_id, session_id,
/// final_key)`) whose SQL rows were forgotten by the database restore (`UP-17`).
///
/// # Errors
///
/// Returns an error for an invalid timestamp, database failure, or when an
/// orphan guard close fails. Individual session probe failures fail closed by
/// treating the session as [`DirectUploadGuardBookOutcome::Unknown`] (keeping
/// it out of orphan abortion) and incrementing `deferred_unknown`.
pub async fn reconcile_restored_direct_uploads(
    db: &Database,
    probe: &dyn DirectUploadRestoreGuardProbe,
    orphan_guard_sessions: &[(String, String, String)],
    now: i64,
) -> Result<DirectUploadRestoreReconcileReport> {
    ensure!(
        now > 0,
        "direct upload restore reconciliation timestamp must be positive"
    );

    let mut report = DirectUploadRestoreReconcileReport::default();
    let mut confirmed_open = BTreeSet::new();
    let mut after_session_id = String::new();

    loop {
        let page = db
            .list_non_terminal_direct_upload_sessions(
                &after_session_id,
                MAX_DIRECT_UPLOAD_REAP_PAGE,
            )
            .await?;
        let page_len = page.len();
        if page.is_empty() {
            break;
        }
        for record in &page {
            after_session_id.clone_from(&record.admission.session_id);
            report.sessions_scanned = report.sessions_scanned.saturating_add(1);

            let outcome = match probe.probe_session(record, now).await {
                Ok(outcome) => outcome,
                Err(_) => DirectUploadGuardBookOutcome::Unknown,
            };

            let effective_outcome = match outcome {
                DirectUploadGuardBookOutcome::OpenNoPromotion => {
                    let expired =
                        i64::try_from(record.admission.expires_at.get()).unwrap_or(i64::MAX) <= now;
                    let already_aborting = matches!(
                        record.state,
                        DirectSessionState::Aborting | DirectSessionState::BlockedUnknown
                    );
                    if expired || already_aborting {
                        match probe.release_aborted_guard(record, now).await {
                            Ok(receipt_digest) => {
                                DirectUploadGuardBookOutcome::ClosedAbortedAtGuard {
                                    receipt_digest,
                                }
                            }
                            Err(_) => DirectUploadGuardBookOutcome::Unknown,
                        }
                    } else {
                        DirectUploadGuardBookOutcome::OpenNoPromotion
                    }
                }
                other => other,
            };

            match db
                .reconcile_restored_direct_upload_session(record, &effective_outcome, now)
                .await?
            {
                DirectUploadRestoreAction::AdoptedCommitted => {
                    report.adopted_committed = report.adopted_committed.saturating_add(1);
                    confirmed_open.insert(record.admission.session_id.clone());
                }
                DirectUploadRestoreAction::SettledAborted => {
                    report.settled_aborted = report.settled_aborted.saturating_add(1);
                }
                DirectUploadRestoreAction::KeptOpen => {
                    report.kept_open = report.kept_open.saturating_add(1);
                    confirmed_open.insert(record.admission.session_id.clone());
                }
                DirectUploadRestoreAction::DeferredUnknown => {
                    report.deferred_unknown = report.deferred_unknown.saturating_add(1);
                    confirmed_open.insert(record.admission.session_id.clone());
                }
            }
        }
        if page_len < MAX_DIRECT_UPLOAD_REAP_PAGE as usize {
            break;
        }
    }

    // Close any guard book whose SQL row disappeared in the database restore.
    for (deployment_id, session_id, final_key) in orphan_guard_sessions {
        let row_exists = db
            .direct_upload_session(deployment_id, session_id)
            .await?
            .is_some();
        if !row_exists {
            probe
                .close_orphan_guard(deployment_id, session_id, final_key, now)
                .await?;
            report.orphans_closed = report.orphans_closed.saturating_add(1);
        }
    }

    report.confirmed_open_direct_upload_sessions = confirmed_open.into_iter().collect();
    Ok(report)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Mutex;

    use super::*;
    use aos_hub_db::db::{DirectSqlOwner, NewSurfacePlacementSpec, SurfaceTarget};
    use aos_hub_db::direct_upload::*;

    struct StubGuardProbe {
        outcomes: Mutex<BTreeMap<String, DirectUploadGuardBookOutcome>>,
        released: Mutex<Vec<String>>,
        closed_orphans: Mutex<Vec<(String, String, String)>>,
    }

    impl StubGuardProbe {
        fn new(outcomes: impl IntoIterator<Item = (String, DirectUploadGuardBookOutcome)>) -> Self {
            Self {
                outcomes: Mutex::new(outcomes.into_iter().collect()),
                released: Mutex::new(Vec::new()),
                closed_orphans: Mutex::new(Vec::new()),
            }
        }
    }

    #[async_trait]
    impl DirectUploadRestoreGuardProbe for StubGuardProbe {
        async fn probe_session(
            &self,
            record: &DirectUploadSessionRecord,
            _now: i64,
        ) -> Result<DirectUploadGuardBookOutcome> {
            Ok(self
                .outcomes
                .lock()
                .unwrap()
                .get(&record.admission.session_id)
                .cloned()
                .unwrap_or(DirectUploadGuardBookOutcome::Unknown))
        }

        async fn release_aborted_guard(
            &self,
            record: &DirectUploadSessionRecord,
            _now: i64,
        ) -> Result<String> {
            self.released
                .lock()
                .unwrap()
                .push(record.admission.session_id.clone());
            Ok("ee".repeat(32))
        }

        async fn close_orphan_guard(
            &self,
            deployment_id: &str,
            session_id: &str,
            final_key: &str,
            _now: i64,
        ) -> Result<()> {
            self.closed_orphans.lock().unwrap().push((
                deployment_id.to_owned(),
                session_id.to_owned(),
                final_key.to_owned(),
            ));
            Ok(())
        }
    }

    async fn seed_restored_session(
        db: &Database,
        session_id: &str,
        op_byte: &str,
        expires_at: u64,
    ) -> (DirectUploadAdmission, String) {
        let org_id = db
            .create_org(&format!("org-{session_id}"), "Restore Org")
            .await
            .unwrap();
        let user_id = db
            .create_user(&format!("{session_id}@restore.test"), None)
            .await
            .unwrap();
        db.grant_membership("user", user_id, "instance", "owner")
            .await
            .unwrap();
        let (token_id, _) = db
            .create_token(
                aos_hub_model::domain::Principal::user(user_id),
                "instance",
                &[aos_hub_model::domain::Permission::Publish],
                None,
                None,
            )
            .await
            .unwrap();
        let incarnation = db
            .principal_incarnation(aos_hub_model::domain::Principal::user(user_id))
            .await
            .unwrap()
            .unwrap();
        let actor_slot = DirectActorSlot {
            kind: DirectActorKind::User,
            numeric_id: WireInteger::new(u64::try_from(user_id).unwrap()),
            incarnation,
        };
        let registry_id = db
            .create_managed_registry(
                org_id,
                "",
                &format!("reg-{session_id}"),
                "private",
                &[],
                false,
            )
            .await
            .unwrap();
        let registry = db.registry_by_id(registry_id).await.unwrap().unwrap();
        let binding = db
            .ensure_instance_default_binding("deployment_r2", None, Some("bucket"))
            .await
            .unwrap();
        db.grant_consumer_scope(
            aos_hub_db::db::GrantResource::Binding {
                id: binding.id,
                stable_id: &binding.stable_id,
            },
            &registry.owner_scope_key,
            "instance_default",
            "system:test",
            "reconcile-test",
        )
        .await
        .unwrap();
        let placement_row = db
            .create_surface_placement(&NewSurfacePlacementSpec {
                surface: SurfaceTarget::Registry(registry_id),
                name: "primary".into(),
                binding_id: binding.id,
                prefix: format!("oci-{session_id}"),
                kind: "complete".into(),
                desired_state: "active".into(),
                hash_range: None,
                desired_read_enabled: true,
                read_order: 0,
                requires_conditional_writes: false,
            })
            .await
            .unwrap();
        db.observe_surface_placement(placement_row.id, "ready", "complete", 1)
            .await
            .unwrap();
        db.bind_surface_placement_write_capability(placement_row.id, 1)
            .await
            .unwrap();
        db.create_surface_write_authority(
            SurfaceTarget::Registry(registry_id),
            &format!("reconcile-writer-{session_id}"),
            placement_row.id,
            placement_row.resource_version,
            placement_row.write_spec_version,
            1,
        )
        .await
        .unwrap();
        let placement_row = db
            .surface_placement(placement_row.id)
            .await
            .unwrap()
            .unwrap();

        let repo_name = aos_oci_types::RepositoryName::parse("app/image").unwrap();
        let repo = db
            .ensure_oci_repository(registry_id, &repo_name, 50)
            .await
            .unwrap();
        let digest_hex = op_byte.repeat(32);
        let digest = aos_oci_types::Sha256Digest::parse(&format!("sha256:{digest_hex}")).unwrap();
        let upload = db
            .begin_direct_oci_upload(&aos_hub_db::db::BeginDirectOciUpload {
                deployment_id: "deploy-1".into(),
                actor: actor_slot.clone(),
                client_operation_id: op_byte.repeat(32),
                registry_id,
                registry_stable_id: registry.stable_id.clone(),
                repository_id: repo.id,
                repository_name: "app/image".into(),
                expected_digest: digest,
                expected_size: 16,
                authorization_token_id: token_id,
                expires_at: i64::try_from(expires_at).unwrap(),
                now: 50,
            })
            .await
            .unwrap();

        let credential = |purpose: &str| DirectCredentialRevision {
            purpose: purpose.into(),
            credential_id: "cred-1".into(),
            generation: WireInteger::new(1),
            secret_version_ref: "env:TEST".into(),
            credential_fingerprint: "11".repeat(32),
        };
        let placement = DirectPlacement {
            placement_id: WireInteger::new(u64::try_from(placement_row.id).unwrap()),
            placement_resource_version: WireInteger::new(
                u64::try_from(placement_row.resource_version).unwrap(),
            ),
            write_spec_version: WireInteger::new(
                u64::try_from(placement_row.write_spec_version).unwrap(),
            ),
            binding_id: WireInteger::new(u64::try_from(binding.id).unwrap()),
            binding_resource_version: WireInteger::new(
                u64::try_from(binding.resource_version).unwrap(),
            ),
            binding_write_revision: WireInteger::new(1),
            final_key: format!(
                "oci-{session_id}/{}",
                aos_hub_db::db::oci_blob_object_key(digest)
            ),
            staging_prefix: ".aos-direct-upload/deployment".into(),
            private_stage_policy: DirectPrivateStagePolicyRef {
                policy_id: "private-stage".into(),
                policy_digest: "22".repeat(32),
                namespace: "bucket".into(),
            },
            protected_profile_digest: "33".repeat(32),
            checksum_algorithm: DirectChecksumAlgorithm::Sha256,
            physical: DirectPhysicalContext::DeploymentR2 {
                deployment_id: "deploy-1".into(),
                bucket_namespace: "bucket".into(),
            },
            write_credential: credential("write"),
            read_credential: credential("read"),
            presign_credential: credential("presign"),
        };
        let mut admission = DirectUploadAdmission {
            session_id: session_id.into(),
            principal_id: upload.writer_id.clone(),
            actor_slot,
            intent: DirectUploadIntent {
                version: 1,
                client_operation_id: op_byte.repeat(32),
                target: DirectUploadTarget::OciBlob {
                    upload_id: upload.id.clone(),
                },
                expected_sha256: digest_hex.clone(),
                byte_size: WireInteger::new(16),
                part_size: WireInteger::new(MIN_DIRECT_PART_BYTES),
                dependency_phase: DirectDependencyPhase::Content,
                transfer_mode: DirectTransferMode::DirectRequired,
            },
            logical_fingerprint: String::new(),
            expires_at: WireInteger::new(expires_at),
            placements: vec![placement],
        };
        admission.logical_fingerprint = admission.fingerprint("deploy-1").unwrap();
        db.admit_direct_upload(
            "deploy-1",
            &admission,
            &registry.scope_key,
            &DirectSqlOwner::Oci,
            52,
        )
        .await
        .unwrap();
        (admission, digest_hex)
    }

    #[tokio::test]
    async fn up17_reconcile_adopts_guard_commits_settles_aborts_and_closes_orphans() {
        let db = Database::open_in_memory().await.unwrap();
        let (committed_adm, committed_sha) =
            seed_restored_session(&db, "sess-committed", "11", 200).await;
        let (aborted_adm, _) = seed_restored_session(&db, "sess-aborted", "22", 200).await;
        let (expired_open_adm, _) =
            seed_restored_session(&db, "sess-expired-open", "33", 100).await;
        let (live_open_adm, _) = seed_restored_session(&db, "sess-live-open", "44", 500).await;
        let (unknown_adm, _) = seed_restored_session(&db, "sess-unknown", "55", 100).await;

        let probe = StubGuardProbe::new([
            (
                committed_adm.session_id.clone(),
                DirectUploadGuardBookOutcome::CommittedAtGuard {
                    final_sha256: committed_sha,
                    final_etag: Some("\"etag-final\"".into()),
                    evidence_digest: "aa".repeat(32),
                },
            ),
            (
                aborted_adm.session_id.clone(),
                DirectUploadGuardBookOutcome::ClosedAbortedAtGuard {
                    receipt_digest: "bb".repeat(32),
                },
            ),
            (
                expired_open_adm.session_id.clone(),
                DirectUploadGuardBookOutcome::OpenNoPromotion,
            ),
            (
                live_open_adm.session_id.clone(),
                DirectUploadGuardBookOutcome::OpenNoPromotion,
            ),
            (
                unknown_adm.session_id.clone(),
                DirectUploadGuardBookOutcome::Unknown,
            ),
        ]);

        let orphans = vec![(
            "deploy-1".to_owned(),
            "sess-forgotten-by-restore".to_owned(),
            "oci/blobs/sha256/orphan".to_owned(),
        )];

        let report = reconcile_restored_direct_uploads(&db, &probe, &orphans, 250)
            .await
            .unwrap();

        assert_eq!(report.sessions_scanned, 5);
        assert_eq!(report.adopted_committed, 1);
        assert_eq!(report.settled_aborted, 2);
        assert_eq!(report.kept_open, 1);
        assert_eq!(report.deferred_unknown, 1);
        assert_eq!(report.orphans_closed, 1);

        // Guard-committed, live-open, and unknown sessions MUST be protected from
        // orphan abortion in `PostRestoreReconciliationEvidence`.
        assert!(
            report
                .confirmed_open_direct_upload_sessions
                .contains(&committed_adm.session_id)
        );
        assert!(
            report
                .confirmed_open_direct_upload_sessions
                .contains(&live_open_adm.session_id)
        );
        assert!(
            report
                .confirmed_open_direct_upload_sessions
                .contains(&unknown_adm.session_id)
        );
        assert!(
            !report
                .confirmed_open_direct_upload_sessions
                .contains(&aborted_adm.session_id)
        );
        assert!(
            !report
                .confirmed_open_direct_upload_sessions
                .contains(&expired_open_adm.session_id)
        );

        // Expired open session released its guard BEFORE SQL marked it `aborted`.
        assert_eq!(*probe.released.lock().unwrap(), vec!["sess-expired-open"]);
        assert_eq!(
            *probe.closed_orphans.lock().unwrap(),
            vec![(
                "deploy-1".to_owned(),
                "sess-forgotten-by-restore".to_owned(),
                "oci/blobs/sha256/orphan".to_owned()
            )]
        );

        // Settled-aborted rows remain fully valid under `direct_upload_session()`.
        let aborted_row = db
            .direct_upload_session("deploy-1", "sess-aborted")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(aborted_row.state, DirectSessionState::Aborted);
        assert!(aborted_row.abort_intent.is_some());

        let expired_row = db
            .direct_upload_session("deploy-1", "sess-expired-open")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(expired_row.state, DirectSessionState::Aborted);
        assert!(expired_row.abort_intent.is_some());

        // Guard-committed row was NOT aborted (bytes never stranded).
        let committed_row = db
            .direct_upload_session("deploy-1", "sess-committed")
            .await
            .unwrap()
            .unwrap();
        assert_ne!(committed_row.state, DirectSessionState::Aborted);
    }
}
