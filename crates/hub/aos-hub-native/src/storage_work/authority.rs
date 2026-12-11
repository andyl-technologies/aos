//! Fresh authenticated authority control over the existing paired Worker client.
//!
//! These methods transport root-reviewed SQL decisions and verify nonce-bound
//! executor state. They never infer admission from a persisted acknowledgement
//! and never execute provider cleanup. Callers still reconcile exact SQL state.

use anyhow::{Context, Result, ensure};
use aos_hub_db::storage_authority::PhysicalStorageAuthorityId;
use aos_hub_db::storage_authority::StorageAuthorityRemoteWatermark;
use aos_hub_db::storage_authority::control::MAX_AUTHORITY_CONTROL_BYTES;
use aos_hub_db::storage_authority::control::NonceBoundStorageAuthorityWatermark;
use aos_hub_db::storage_authority::control::STORAGE_AUTHORITY_CONTROL_PATH;
use aos_hub_db::storage_authority::control::SignedLedgerReceipt;
use aos_hub_db::storage_authority::control::StorageAuthorityControlReceipt;
use aos_hub_db::storage_authority::control::StorageAuthorityDeniedTransition;
use aos_hub_db::storage_authority::control::StorageAuthorityOperation;
use aos_hub_db::storage_authority::control::StorageAuthorityPublication;
use aos_hub_db::storage_authority::control::StorageAuthorityRequest;
use aos_hub_db::storage_authority::control::StorageAuthorityResponse;
use aos_hub_db::storage_authority::control::WatermarkChallengePurpose;
use aos_hub_db::storage_authority::control::WatermarkNonceTracker;
use aos_hub_db::storage_authority::control::sign_authority_message;
use aos_hub_db::storage_authority::control::verify_authority_message;
use aos_hub_db::storage_work::STORAGE_WORK_SIGNATURE_HEADER;

use super::RemoteStorageWorkClient;

mod reconcile;

pub use reconcile::{StorageAuthorityControlSynchronization, StorageAuthorityIssuerTarget};

impl RemoteStorageWorkClient {
    /// Delivers the current reviewed denial from an exact fresh remote observation.
    ///
    /// This closes new metadata admission without delivering historical admitted
    /// generations or settling pending provider effects. The caller must load the
    /// exact current SQL publication and authenticate its remote CAS freshly.
    ///
    /// # Errors
    /// Returns an error for conflicting control, unavailable or unauthenticated
    /// evidence, or an oversized request. Response loss requires fresh lookup.
    pub async fn deny_storage_authority_from_watermark(
        &self,
        transition: StorageAuthorityDeniedTransition,
    ) -> Result<StorageAuthorityRemoteWatermark> {
        Ok(self
            .deny_storage_authority_from_watermark_with_receipt(transition)
            .await?
            .0)
    }

    pub(crate) async fn deny_storage_authority_from_watermark_with_receipt(
        &self,
        transition: StorageAuthorityDeniedTransition,
    ) -> Result<(
        StorageAuthorityRemoteWatermark,
        StorageAuthorityControlReceipt,
        Option<SignedLedgerReceipt>,
    )> {
        let namespace = transition.publication.authority.guard_namespace_id.clone();
        let response = self
            .authority_request(
                namespace,
                StorageAuthorityOperation::DenyFromWatermark(transition),
            )
            .await?;
        let watermark = response
            .watermark
            .context("denied authority has no durable remote watermark")?;
        let receipt = response
            .control_receipt
            .context("denied authority has no durable control receipt")?;
        Ok((watermark, receipt, response.ledger_receipt))
    }

    /// Publishes an exact root-reviewed desired generation and reads latest state.
    ///
    /// The caller must load immutable facts from the authenticated operator/SQL
    /// decision path. A historical control receipt does not authorize replaying
    /// its generation: this method always returns the latest remote watermark.
    ///
    /// # Errors
    /// Returns an error for unavailable, stale, uncorrelated or unauthenticated
    /// executor evidence. Response loss requires a new nonce with the same facts.
    pub async fn publish_storage_authority(
        &self,
        publication: StorageAuthorityPublication,
    ) -> Result<StorageAuthorityRemoteWatermark> {
        Ok(self
            .publish_storage_authority_with_receipt(publication)
            .await?
            .0)
    }

    pub(crate) async fn publish_storage_authority_with_receipt(
        &self,
        publication: StorageAuthorityPublication,
    ) -> Result<(
        StorageAuthorityRemoteWatermark,
        StorageAuthorityControlReceipt,
        Option<SignedLedgerReceipt>,
    )> {
        let namespace = publication.authority.guard_namespace_id.clone();
        let response = self
            .authority_request(namespace, StorageAuthorityOperation::Publish(publication))
            .await?;
        let watermark = response
            .watermark
            .context("published authority has no durable remote watermark")?;
        let receipt = response
            .control_receipt
            .context("published authority has no durable control receipt")?;
        Ok((watermark, receipt, response.ledger_receipt))
    }

    /// Obtains current executor state with a new cryptographic nonce.
    ///
    /// Absence is not admission or provider absence. A returned value must pass
    /// exact desired SQL reconciliation before any authority becomes usable.
    ///
    /// # Errors
    /// Returns an error for unavailable, stale, uncorrelated or unauthenticated
    /// executor evidence; SQL snapshots cannot replace this exchange.
    pub async fn fresh_storage_authority_watermark(
        &self,
        authority: PhysicalStorageAuthorityId,
        guard_namespace_id: String,
    ) -> Result<Option<StorageAuthorityRemoteWatermark>> {
        Ok(self
            .authority_request(
                guard_namespace_id,
                StorageAuthorityOperation::Watermark(authority),
            )
            .await?
            .watermark)
    }

    /// Obtains a fresh remote watermark bound to a single-use challenge nonce
    /// registered in this live reconciler's in-memory tracker (`AUTH-10`).
    ///
    /// The caller must consume the returned proof through the matching SQL
    /// adoption or acknowledgement API; a crash or restart voids every issued
    /// nonce, and a consumed nonce can never be replayed.
    ///
    /// # Errors
    /// Returns an error for unavailable, stale, uncorrelated, or
    /// unauthenticated executor evidence.
    pub async fn fresh_nonce_bound_storage_authority_watermark(
        &self,
        authority: PhysicalStorageAuthorityId,
        guard_namespace_id: String,
        purpose: WatermarkChallengePurpose,
    ) -> Result<Option<NonceBoundStorageAuthorityWatermark>> {
        let now = aos_hub_model::clock::now_unix_secs();
        let expires_at = now
            .checked_add(30)
            .context("authority request deadline overflowed")?;
        let nonce = aos_crypto::nonce::try_random_hex_fixed::<32>()
            .map_err(|_| anyhow::anyhow!("authority nonce generation failed"))?;
        self.watermark_nonces.register(
            &nonce,
            authority.clone(),
            guard_namespace_id.clone(),
            purpose,
            now,
            expires_at,
        )?;
        let reply = match self
            .authority_request_with_challenge(
                guard_namespace_id,
                StorageAuthorityOperation::Watermark(authority),
                nonce.clone(),
                now,
                expires_at,
            )
            .await
        {
            Ok(reply) => reply,
            Err(error) => {
                self.watermark_nonces.discard(&nonce);
                return Err(error);
            }
        };
        let Some(watermark) = reply.watermark else {
            self.watermark_nonces.discard(&nonce);
            return Ok(None);
        };
        let watermark_nonce = reply
            .watermark_nonce
            .context("authority watermark response omitted challenge nonce")?;
        ensure!(
            watermark_nonce == nonce,
            "authority watermark response nonce does not match issued challenge"
        );
        Ok(Some(NonceBoundStorageAuthorityWatermark {
            watermark_nonce,
            request_digest: reply.request_digest,
            watermark,
        }))
    }

    /// Returns this live reconciler's process-ephemeral watermark challenge
    /// tracker (`AUTH-10`).
    #[must_use]
    pub fn watermark_nonces(&self) -> &WatermarkNonceTracker {
        &self.watermark_nonces
    }

    async fn authority_request(
        &self,
        guard_namespace_id: String,
        operation: StorageAuthorityOperation,
    ) -> Result<StorageAuthorityResponse> {
        let now = aos_hub_model::clock::now_unix_secs();
        let expires_at = now
            .checked_add(30)
            .context("authority request deadline overflowed")?;
        let nonce = aos_crypto::nonce::try_random_hex_fixed::<32>()
            .map_err(|_| anyhow::anyhow!("authority nonce generation failed"))?;
        self.authority_request_with_challenge(guard_namespace_id, operation, nonce, now, expires_at)
            .await
    }

    async fn authority_request_with_challenge(
        &self,
        guard_namespace_id: String,
        operation: StorageAuthorityOperation,
        nonce: String,
        now: i64,
        expires_at: i64,
    ) -> Result<StorageAuthorityResponse> {
        let request = StorageAuthorityRequest {
            version: 1,
            deployment_id: self.deployment_id.clone(),
            guard_namespace_id,
            nonce,
            issued_at: now,
            expires_at,
            operation,
        };
        request.validate(&self.deployment_id, &request.guard_namespace_id, now)?;
        let body = serde_json::to_vec(&request)?;
        let signature = sign_authority_message(&self.key, false, &body)?;
        let mut endpoint = url::Url::parse(&self.endpoint)?;
        endpoint.set_path(STORAGE_AUTHORITY_CONTROL_PATH);

        let _permit = self
            .in_flight
            .acquire()
            .await
            .context("storage client is closed")?;
        let mut outbound = crate::outbound_inventory::Observation::start(
            crate::outbound_inventory::Owner::StorageAuthority,
            crate::outbound_inventory::Image::Nonsecret(&body),
            None,
        );
        let response = self
            .http
            .post(endpoint.as_str())
            .header("content-type", "application/json")
            .header(STORAGE_WORK_SIGNATURE_HEADER, signature)
            .body(body)
            .send()
            .await
            .context("requesting fresh authority control evidence")?;
        outbound.response(response.status().as_u16());
        ensure!(
            response.status() == reqwest::StatusCode::OK,
            "authority control returned status {}",
            response.status()
        );
        let signature = response
            .headers()
            .get(STORAGE_WORK_SIGNATURE_HEADER)
            .context("authority response signature is missing")?
            .to_str()?
            .to_owned();
        let bytes = aos_http::body::read_body_capped_observed(
            response,
            MAX_AUTHORITY_CONTROL_BYTES as u64,
            |chunk| outbound.exposed(chunk),
        )
        .await
        .map_err(|error| match error {
            aos_http::body::BodyReadError::Oversized { .. } => {
                anyhow::anyhow!("authority response exceeds its wire bound")
            }
            other => anyhow::Error::new(other),
        })?;
        outbound.eof();
        verify_authority_message(&self.key, true, &signature, &bytes)?;
        let reply: StorageAuthorityResponse = serde_json::from_slice(&bytes)?;
        reply.validate_for(&request, aos_hub_model::clock::now_unix_secs())?;
        Ok(reply)
    }
}
