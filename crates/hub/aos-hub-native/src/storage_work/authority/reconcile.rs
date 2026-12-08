//! Metadata delivery and exact SQL reconciliation for the paired authority ledger.
//!
//! A synchronized control plane does not establish provider exclusivity, object
//! readiness, or deletion authorization. A current denial can bridge undelivered
//! history using an exact fresh remote CAS; admission keeps a strict predecessor.

use anyhow::{Context, Result, ensure};
use aos_hub_db::db::Database;
use aos_hub_db::storage_authority::PhysicalStorageAuthorityId;
use aos_hub_db::storage_authority::StorageAuthorityAdmissionState;
use aos_hub_db::storage_authority::StorageAuthorityRemoteWatermark;
use aos_hub_db::storage_authority::control::StorageAuthorityDeniedTransition;
use aos_hub_db::storage_authority::control::StorageAuthorityPublication;
use aos_hub_db::storage_authority::lease::control::{
    ISSUER_CONTROL_PATH, IssuerInstallation, IssuerOperation, IssuerReply, IssuerRequest,
    MAX_ISSUER_CONTROL_BYTES, sign_issuer_request, verify_issuer_reply_at_time,
};
use aos_hub_db::storage_authority::lease::{EpochLeaseVerifier, LeaseClock, LeaseInteger};
use aos_hub_db::storage_work::{STORAGE_WORK_SIGNATURE_HEADER, StorageWorkKey};
use rand::TryRngCore as _;
use serde::Serialize;

use super::RemoteStorageWorkClient;

/// Authenticated live issuer endpoint paired with a physical storage authority.
///
/// When supplied to
/// [`RemoteStorageWorkClient::synchronize_storage_authority_with_issuer`],
/// reconciliation enforces an ordered Ledger -> Issuer -> DB-acknowledge
/// pipeline so SQL never acknowledges a denial or publication before the live
/// issuer has durably recorded it.
#[derive(Clone)]
pub struct StorageAuthorityIssuerTarget {
    /// Base URL of the dedicated Native authority server or Worker issuer.
    pub endpoint: String,
    /// Immutable installation marker pinned to this authority.
    pub installation: IssuerInstallation,
    /// Publisher HMAC key authenticating control requests to the issuer.
    pub publisher_key: StorageWorkKey,
    /// Pinned Ed25519 verifier authenticating signed issuer replies.
    pub verifier: EpochLeaseVerifier,
    /// Qualified absolute clock uncertainty, in seconds, for reply validation.
    pub clock_uncertainty: LeaseInteger,
}

/// Metadata acknowledgement from one authenticated control exchange.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StorageAuthorityControlSynchronization {
    /// Exact permanent physical authority whose reviewed metadata was delivered.
    pub authority_id: PhysicalStorageAuthorityId,
    /// Desired generation agreed by current SQL and the fresh remote ledger.
    pub desired_generation: i64,
    /// Canonical digest of the exact desired admission specification.
    pub desired_digest: String,
    /// True only after the exact SQL acknowledgement commits.
    pub control_synchronized: bool,
    /// True only when a live issuer also cryptographically confirmed the
    /// exact desired generation and state before SQL acknowledgement.
    pub issuer_synchronized: bool,
    /// Always false: metadata control does not probe or qualify provider I/O.
    pub provider_readiness_evaluated: bool,
}

impl RemoteStorageWorkClient {
    /// Synchronizes one reviewed desired authority generation with its paired ledger.
    ///
    /// Reads only metadata and the client's existing control signing key. Both
    /// observations use fresh signed nonces. A response-loss retry republishes
    /// identical facts; SQL restored behind the ledger remains blocked. This
    /// method does not activate provider capabilities or settle pending effects.
    ///
    /// # Errors
    /// Returns an error for stale or oversized metadata, missing predecessor
    /// history, remote advance/rollback, unauthenticated replies, SQL changes
    /// during the exchange, or atomic acknowledgement failure. Desired SQL state
    /// remains pending reconciliation on failure.
    pub async fn synchronize_storage_authority(
        &self,
        db: &Database,
        authority_id: &PhysicalStorageAuthorityId,
        namespace: &str,
        executor: &str,
    ) -> Result<StorageAuthorityControlSynchronization> {
        self.synchronize_storage_authority_inner(db, authority_id, namespace, executor, None)
            .await
    }

    /// Synchronizes one reviewed desired authority generation through the
    /// ordered Ledger -> Issuer -> DB-acknowledge pipeline.
    ///
    /// The SQL database acknowledges the publication or denial ONLY after both
    /// the remote ledger and the authenticated live issuer confirm the exact
    /// desired generation, digest, and admission state. If issuer delivery or
    /// verification fails, SQL remains unacknowledged so callers retry rather
    /// than observing a premature denial acknowledgement.
    ///
    /// # Errors
    /// Returns an error for any ledger, issuer, verification, or SQL failure;
    /// desired SQL state remains unacknowledged on failure.
    pub async fn synchronize_storage_authority_with_issuer(
        &self,
        db: &Database,
        authority_id: &PhysicalStorageAuthorityId,
        namespace: &str,
        executor: &str,
        issuer: &StorageAuthorityIssuerTarget,
    ) -> Result<StorageAuthorityControlSynchronization> {
        self.synchronize_storage_authority_inner(
            db,
            authority_id,
            namespace,
            executor,
            Some(issuer),
        )
        .await
    }

    async fn synchronize_storage_authority_inner(
        &self,
        db: &Database,
        authority_id: &PhysicalStorageAuthorityId,
        namespace: &str,
        executor: &str,
        issuer: Option<&StorageAuthorityIssuerTarget>,
    ) -> Result<StorageAuthorityControlSynchronization> {
        let publication = db
            .storage_authority_publication(authority_id, namespace, executor)
            .await?;
        let before = self
            .fresh_storage_authority_watermark(authority_id.clone(), namespace.to_owned())
            .await?;
        let exact_history = match &before {
            None => publication.admission.expected_generation == 0,
            Some(remote) => {
                let exact_replay = remote.generation == publication.generation
                    && remote.digest == publication.digest;
                let exact_predecessor = remote.generation
                    == publication.admission.expected_generation
                    && Some(remote.digest.as_str())
                        == publication.admission.expected_digest.as_deref();
                exact_replay || exact_predecessor
            }
        };
        let deny_gap = !exact_history
            && matches!(
                publication.admission.state,
                StorageAuthorityAdmissionState::Blocked | StorageAuthorityAdmissionState::Retired
            )
            && before.as_ref().map_or(0, |remote| remote.generation)
                < publication.admission.expected_generation;
        ensure!(
            exact_history || deny_gap,
            "authority remote watermark differs from desired state or exact predecessor; reconciliation is blocked"
        );

        // The preflight itself awaits remote I/O. Refuse a decision superseded
        // during that exchange before sending any publication.
        ensure!(
            db.storage_authority_publication(authority_id, namespace, executor)
                .await?
                == publication,
            "authority facts changed during control preflight"
        );
        let published = if deny_gap {
            self.deny_storage_authority_from_watermark(StorageAuthorityDeniedTransition {
                publication: publication.clone(),
                expected_remote: before,
            })
            .await?
        } else {
            self.publish_storage_authority(publication.clone()).await?
        };
        require_exact_watermark(&published, &publication)?;
        let fresh = self
            .fresh_storage_authority_watermark(authority_id.clone(), namespace.to_owned())
            .await?
            .context("authority ledger disappeared after publication")?;
        require_exact_watermark(&fresh, &publication)?;

        // Stage 2: Confirm the live issuer has durably recorded this exact
        // revision (especially denials) before acknowledging in SQL.
        let issuer_synchronized = if let Some(issuer) = issuer {
            self.confirm_issuer_revision(issuer, &publication).await?;
            true
        } else {
            false
        };

        // Stage 3: Acknowledge in SQL only after remote confirmation completes.
        db.reconcile_storage_authority_publication(&publication, &fresh, namespace, executor)
            .await?;

        Ok(StorageAuthorityControlSynchronization {
            authority_id: authority_id.clone(),
            desired_generation: publication.generation,
            desired_digest: publication.digest,
            control_synchronized: true,
            issuer_synchronized,
            provider_readiness_evaluated: false,
        })
    }

    async fn confirm_issuer_revision(
        &self,
        issuer: &StorageAuthorityIssuerTarget,
        publication: &StorageAuthorityPublication,
    ) -> Result<()> {
        ensure!(
            issuer.installation.authority == publication.authority,
            "issuer installation authority differs from reviewed publication"
        );
        let current_reply = self
            .issuer_request(issuer, IssuerOperation::Current)
            .await
            .context("reading live issuer head before SQL acknowledgement")?;
        let head = &current_reply.current.journal;
        if issuer_head_matches(head, publication) {
            return Ok(());
        }

        let operation = if head.generation.get() == publication.admission.expected_generation
            && Some(head.admission_digest.as_str())
                == publication.admission.expected_digest.as_deref()
        {
            IssuerOperation::Publish(publication.clone())
        } else if matches!(
            publication.admission.state,
            StorageAuthorityAdmissionState::Blocked | StorageAuthorityAdmissionState::Retired
        ) && head.generation.get() < publication.generation
        {
            IssuerOperation::Deny(StorageAuthorityDeniedTransition {
                publication: publication.clone(),
                expected_remote: Some(StorageAuthorityRemoteWatermark {
                    authority_id: publication.authority.authority_id.clone(),
                    guard_namespace_id: publication.authority.guard_namespace_id.clone(),
                    generation: head.generation.get(),
                    digest: head.admission_digest.clone(),
                }),
            })
        } else {
            anyhow::bail!(
                "live issuer head (generation {}) differs from reviewed desired generation {}; reconciliation is blocked",
                head.generation.get(),
                publication.generation
            );
        };

        let applied_reply = self
            .issuer_request(issuer, operation)
            .await
            .context("delivering reviewed authority revision to live issuer")?;
        ensure!(
            issuer_head_matches(&applied_reply.current.journal, publication),
            "live issuer reply did not confirm reviewed desired generation and state"
        );
        Ok(())
    }

    async fn issuer_request(
        &self,
        issuer: &StorageAuthorityIssuerTarget,
        operation: IssuerOperation,
    ) -> Result<IssuerReply> {
        let now = aos_hub_model::clock::now_unix_secs();
        let mut nonce = [0_u8; 32];
        rand::rngs::OsRng
            .try_fill_bytes(&mut nonce)
            .map_err(|_| anyhow::anyhow!("issuer nonce generation failed"))?;
        let request = IssuerRequest {
            protocol_version: 1,
            installation: issuer.installation.clone(),
            nonce: hex::encode(nonce),
            issued_at: LeaseInteger::new(now)?,
            expires_at: LeaseInteger::new(
                now.checked_add(30)
                    .context("issuer request deadline overflowed")?,
            )?,
            operation,
        };
        let body = serde_json::to_vec(&request)?;
        let signature = sign_issuer_request(&issuer.publisher_key, &body)?;
        let mut endpoint = url::Url::parse(&issuer.endpoint)?;
        endpoint.set_path(ISSUER_CONTROL_PATH);

        let _permit = self
            .in_flight
            .acquire()
            .await
            .context("storage client is closed")?;
        let mut response = self
            .http
            .post(endpoint.as_str())
            .header("content-type", "application/json")
            .header(STORAGE_WORK_SIGNATURE_HEADER, signature)
            .body(body)
            .send()
            .await
            .context("sending control request to live authority issuer")?;
        ensure!(
            response.status() == reqwest::StatusCode::OK,
            "live authority issuer returned status {}",
            response.status()
        );
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await? {
            ensure!(
                chunk.len() <= MAX_ISSUER_CONTROL_BYTES.saturating_sub(bytes.len()),
                "live authority issuer response exceeds wire bound"
            );
            bytes.extend_from_slice(&chunk);
        }
        let uncertainty = issuer.clock_uncertainty.get();
        verify_issuer_reply_at_time(&issuer.verifier, &request, &bytes, || {
            Ok(LeaseClock {
                observed_at: aos_hub_model::clock::now_unix_secs(),
                uncertainty,
            })
        })
    }
}

fn issuer_head_matches(
    head: &aos_hub_db::storage_authority::lease::EpochLeaseIssuerJournal,
    publication: &StorageAuthorityPublication,
) -> bool {
    head.generation.get() == publication.generation
        && head.admission_digest == publication.digest
        && head.state == publication.admission.state
}

fn require_exact_watermark(
    remote: &StorageAuthorityRemoteWatermark,
    publication: &StorageAuthorityPublication,
) -> Result<()> {
    ensure!(
        remote.authority_id == publication.authority.authority_id
            && remote.guard_namespace_id == publication.authority.guard_namespace_id
            && remote.generation == publication.generation
            && remote.digest == publication.digest,
        "authority latest remote watermark differs from reviewed desired generation"
    );
    Ok(())
}

#[cfg(test)]
mod tests;
