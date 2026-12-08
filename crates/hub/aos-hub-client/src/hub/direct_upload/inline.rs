//! `PublishInlineBatch` transport and closed reply validation.
//!
//! An inline batch carries small Visibility pointer bodies inside the control,
//! so it uses the separate inline control bound in both directions instead of
//! the ordinary advertised control limit. The reply reuses the ordinary
//! [`DirectUploadResponse`] shape with inline counts:
//!
//! ```text
//! sessions: Committed statuses, one per committed batch item, echoing its intent
//! errors:   per-item refusals keyed by client operation (or by session ID)
//! grants:   always empty
//! ```
//!
//! Validation here proves only that the reply is about this exact batch.
//! Interpreting each item's outcome remains the coordinator's responsibility.

use std::collections::{BTreeMap, BTreeSet};

use aos_hub_api::direct_upload::*;
use aos_transfer::direct_upload::DirectClientError;

use super::DirectHubControl;

impl DirectHubControl {
    /// Publishes one inline Visibility pointer batch and validates its reply.
    ///
    /// The request is checked locally, including every body's digest and
    /// length, before any network dispatch. Item refusals are values inside a
    /// successful reply; this method does not interpret them.
    ///
    /// # Errors
    /// Returns [`DirectClientError::Invalid`] for an invalid batch or a reply
    /// that does not belong to it, [`DirectClientError::Denied`] or
    /// [`DirectClientError::Blocked`] for authorization or request-level
    /// refusals, and [`DirectClientError::ControlUnavailable`] for transport
    /// failures, timeouts and temporary server failures.
    pub async fn publish_inline(
        &self,
        batch: &DirectInlineBatch,
    ) -> Result<DirectUploadResponse, DirectClientError> {
        batch.validate().map_err(|_| DirectClientError::Invalid)?;
        let body = encode_direct_inline_control(batch).map_err(|_| DirectClientError::Invalid)?;

        let bytes = self
            .post_encoded(
                &format!("aos.hub.v1.DirectUploadService/{DIRECT_INLINE_METHOD}"),
                body,
                MAX_DIRECT_INLINE_CONTROL_BYTES,
            )
            .await?;
        let reply: DirectUploadResponse =
            decode_direct_inline_control(&bytes).map_err(|_| DirectClientError::Invalid)?;

        validate_inline_reply(batch, &reply)?;
        Ok(reply)
    }
}

/// Checks that a reply describes exactly the sent inline batch.
///
/// Every session must name one sent item by client operation, echo that
/// item's exact intent and be Committed; inline publication has no other
/// public session state. Error identities must be well formed and distinct,
/// but may name a session or an unknown identity: the caller treats an error
/// that matches no item as applying to none.
///
/// # Errors
/// Returns [`DirectClientError::Invalid`] for a different operation, any grant,
/// excess or duplicate entries, a foreign or changed intent, a non-Committed
/// session or a malformed status or error identity.
pub(super) fn validate_inline_reply(
    batch: &DirectInlineBatch,
    reply: &DirectUploadResponse,
) -> Result<(), DirectClientError> {
    let shaped = reply.operation_id == batch.operation_id
        && reply.grants.is_empty()
        && reply.sessions.len() <= batch.items.len()
        && reply.sessions.len() + reply.errors.len() <= MAX_DIRECT_INLINE_ITEMS;
    if !shaped {
        return Err(DirectClientError::Invalid);
    }

    let sent: BTreeMap<_, _> = batch
        .items
        .iter()
        .map(|item| (item.intent.client_operation_id.as_str(), &item.intent))
        .collect();
    let mut sessions = BTreeSet::new();
    let mut operations = BTreeSet::new();
    for status in &reply.sessions {
        status.validate().map_err(|_| DirectClientError::Invalid)?;
        let operation = status.intent.client_operation_id.as_str();
        let belongs = sent
            .get(operation)
            .is_some_and(|intent| **intent == status.intent);
        if !belongs
            || status.state != DirectSessionState::Committed
            || !sessions.insert(status.session.session_id.as_str())
            || !operations.insert(operation)
        {
            return Err(DirectClientError::Invalid);
        }
    }

    let mut errors = BTreeSet::new();
    for error in &reply.errors {
        if !valid_direct_identity(&error.item_id) || !errors.insert(error.item_id.as_str()) {
            return Err(DirectClientError::Invalid);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use sha2::{Digest as _, Sha256};

    use super::*;

    fn object(bytes: &[u8], operation: char) -> DirectInlineObject {
        let intent = DirectUploadIntent {
            version: 1,
            client_operation_id: operation.to_string().repeat(64),
            target: DirectUploadTarget::PublicationObject {
                publication_id: "publication-1".into(),
                surface_object_id: WireInteger::new(7),
                path: format!("refs/{operation}"),
            },
            expected_sha256: hex::encode(Sha256::digest(bytes)),
            byte_size: WireInteger::new(bytes.len() as u64),
            part_size: WireInteger::new(MIN_DIRECT_PART_BYTES),
            dependency_phase: DirectDependencyPhase::Visibility,
            transfer_mode: DirectTransferMode::DirectRequired,
        };
        DirectInlineObject::new(intent, bytes).unwrap()
    }

    fn batch() -> DirectInlineBatch {
        DirectInlineBatch {
            operation_id: "f".repeat(64),
            items: vec![object(b"one", 'a'), object(b"two", 'b')],
        }
    }

    fn committed(item: &DirectInlineObject, session: &str) -> DirectSessionStatus {
        DirectSessionStatus {
            session: DirectSessionRef {
                session_id: session.into(),
                logical_fingerprint: item.intent.fingerprint().unwrap(),
            },
            resource_version: WireInteger::new(2),
            intent: item.intent.clone(),
            placements: vec![DirectPlacementRef {
                placement_id: WireInteger::new(1),
                placement_fingerprint: "ab".repeat(32),
                placement_resource_version: WireInteger::new(1),
                write_spec_version: WireInteger::new(1),
                binding_id: WireInteger::new(1),
                binding_resource_version: WireInteger::new(1),
                binding_write_revision: WireInteger::new(1),
                profile_fingerprint: "af".repeat(32),
                private_policy_digest: "fe".repeat(32),
                checksum_algorithm: DirectChecksumAlgorithm::Sha256,
            }],
            state: DirectSessionState::Committed,
            parts: Vec::new(),
            next_cursor: None,
            outstanding_grants: false,
        }
    }

    fn reply(batch: &DirectInlineBatch) -> DirectUploadResponse {
        DirectUploadResponse {
            operation_id: batch.operation_id.clone(),
            sessions: vec![committed(&batch.items[0], "session-a")],
            grants: Vec::new(),
            errors: vec![DirectItemError {
                item_id: batch.items[1].intent.client_operation_id.clone(),
                code: DirectItemErrorCode::StagedRequired,
            }],
        }
    }

    #[test]
    fn accepts_committed_sessions_and_item_errors_of_the_batch() {
        let batch = batch();
        assert_eq!(validate_inline_reply(&batch, &reply(&batch)), Ok(()));

        // An error naming no item is well formed; the coordinator ignores it.
        let mut unknown = reply(&batch);
        unknown.errors[0].item_id = "session-unknown".into();
        assert_eq!(validate_inline_reply(&batch, &unknown), Ok(()));
    }

    #[test]
    fn refuses_a_reply_for_another_batch_or_with_grants() {
        let batch = batch();

        let mut other = reply(&batch);
        other.operation_id = "e".repeat(64);
        assert_eq!(
            validate_inline_reply(&batch, &other),
            Err(DirectClientError::Invalid)
        );

        let mut duplicate_error = reply(&batch);
        duplicate_error
            .errors
            .push(duplicate_error.errors[0].clone());
        assert_eq!(
            validate_inline_reply(&batch, &duplicate_error),
            Err(DirectClientError::Invalid)
        );
    }

    #[test]
    fn refuses_foreign_changed_pending_or_duplicate_sessions() {
        let batch = batch();

        let foreign = object(b"three", 'c');
        let mut foreign_reply = reply(&batch);
        foreign_reply.sessions = vec![committed(&foreign, "session-c")];

        let mut changed = reply(&batch);
        changed.sessions[0].intent.expected_sha256 = "0".repeat(64);
        changed.sessions[0].session.logical_fingerprint =
            changed.sessions[0].intent.fingerprint().unwrap();

        let mut pending = reply(&batch);
        pending.sessions[0].state = DirectSessionState::Active;

        let mut duplicate = reply(&batch);
        duplicate
            .sessions
            .push(committed(&batch.items[0], "session-a2"));

        for invalid in [foreign_reply, changed, pending, duplicate] {
            assert_eq!(
                validate_inline_reply(&batch, &invalid),
                Err(DirectClientError::Invalid)
            );
        }
    }
}
