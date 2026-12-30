//! Pure item selection, outcome folding and reply assembly of inline batches.
//!
//! Every public item settles independently. Worker refusals name the item by
//! its client operation, which the caller already knows for every item; Native
//! `InlineCommit` refusals keyed by admitted session are translated back to
//! their original `client_operation_id` so clients recognize terminal refusals
//! immediately. One identity receives at most one refusal.
//!
//! When an item's placements disagree, the most severe outcome wins:
//!
//! ```text
//! blocked_unknown > staged_required > unavailable
//! ```
//!
//! An unknown write must be settled before anything else, and a definitive
//! precondition failure cannot succeed by retrying the inline path.

use anyhow::{Result, ensure};
use aos_hub_db::direct_upload::*;
use aos_hub_db::storage_work::StorageWorkKey;
use std::collections::BTreeSet;

use super::super::batches::{item_error, merge_status};

/// One admitted item and the permission of each of its placements.
pub(crate) struct Admitted<'a> {
    /// Position of the item in the public batch.
    pub(crate) item: usize,
    /// Native's retained admission, whose intent equals the public one.
    pub(crate) admission: &'a DirectUploadAdmission,
    /// Verified permissions in admission placement order.
    pub(crate) permissions: Vec<&'a DirectSignedInlinePermission>,
}

/// Guard result of one placement of one item.
pub(crate) enum Outcome {
    /// Guard-signed receipt of an applied write.
    Applied(DirectSignedInlineReceipt),
    /// The destination differs from Native's record.
    PreconditionFailed,
    /// The guard refused or could not be reached.
    Refused(DirectItemErrorCode),
}

/// Builds the public reply skeleton with Native's authorize refusals.
pub(crate) fn response(
    operation_id: String,
    native_errors: &[DirectItemError],
) -> DirectUploadResponse {
    let mut response = DirectUploadResponse {
        operation_id,
        sessions: Vec::new(),
        grants: Vec::new(),
        errors: Vec::new(),
    };
    for error in native_errors {
        refuse(&mut response, &error.item_id, error.code);
    }
    response
}

/// Selects the items whose every placement has a verified Native permission.
///
/// Originals Native reports as already committed join the reply directly.
/// Any other item without a complete, verified admission is refused here.
pub(crate) fn admit<'a>(
    intents: &[&DirectUploadIntent],
    reply: &'a DirectInlineLogicalReply,
    key: &StorageWorkKey,
    deployment: &str,
    latest_now: u64,
    response: &mut DirectUploadResponse,
) -> Vec<Admitted<'a>> {
    let mut admitted = Vec::new();
    for (item, intent) in intents.iter().enumerate() {
        let identity = intent.client_operation_id.as_str();
        if refused(response, identity) {
            continue;
        }

        if let Some(status) = reply.sessions.iter().find(|status| {
            status.intent.client_operation_id == identity
                && status.state == DirectSessionState::Committed
        }) {
            merge_status(response, status.clone());
            continue;
        }

        let Some(admission) = reply
            .admissions
            .iter()
            .find(|admission| admission.intent.client_operation_id == identity)
        else {
            refuse(response, identity, DirectItemErrorCode::Unavailable);
            continue;
        };
        if refused(response, &admission.session_id) {
            continue;
        }

        match select(intent, admission, reply, key, deployment, latest_now) {
            Ok(permissions) => admitted.push(Admitted {
                item,
                admission,
                permissions,
            }),
            Err(code) => refuse(response, identity, code),
        }
    }
    admitted
}

/// Checks one admission and returns one verified permission per placement.
fn select<'a>(
    intent: &DirectUploadIntent,
    admission: &DirectUploadAdmission,
    reply: &'a DirectInlineLogicalReply,
    key: &StorageWorkKey,
    deployment: &str,
    latest_now: u64,
) -> Result<Vec<&'a DirectSignedInlinePermission>, DirectItemErrorCode> {
    // The Worker hashed the public bytes against the public intent; Native's
    // admission must name exactly that declaration.
    // Managed and external placements alike take one guard turn each; the
    // guard selects the provider's conditional write from the placement.
    if admission.intent != *intent || admission.placements.is_empty() {
        return Err(DirectItemErrorCode::Unavailable);
    }

    admission
        .placements
        .iter()
        .map(|placement| {
            let mut matching = reply.permissions.iter().filter(|signed| {
                signed.permission.session.session_id == admission.session_id
                    && signed.permission.placement_id == placement.placement_id
            });
            let (Some(signed), None) = (matching.next(), matching.next()) else {
                return Err(DirectItemErrorCode::Unavailable);
            };
            signed
                .verify(key, deployment, latest_now)
                .and_then(|permission| permission.validate_for(admission))
                .map_err(|_| DirectItemErrorCode::Unavailable)?;
            Ok(signed)
        })
        .collect()
}

/// Classifies a guard turn failure without exposing its error text.
pub(crate) fn refused_by(error: &anyhow::Error) -> Outcome {
    Outcome::Refused(item_error("inline", error).code)
}

/// Folds one item's placement outcomes into its receipts or one refusal.
///
/// # Errors
/// Returns the most severe refusal when any placement was not applied.
pub(crate) fn fold(
    outcomes: Vec<Outcome>,
) -> Result<Vec<DirectSignedInlineReceipt>, DirectItemErrorCode> {
    let mut receipts = Vec::with_capacity(outcomes.len());
    let mut worst: Option<DirectItemErrorCode> = None;
    for outcome in outcomes {
        let code = match outcome {
            Outcome::Applied(receipt) => {
                receipts.push(receipt);
                continue;
            }
            Outcome::PreconditionFailed => DirectItemErrorCode::StagedRequired,
            Outcome::Refused(code) => code,
        };
        if worst.is_none_or(|current| severity(code) > severity(current)) {
            worst = Some(code);
        }
    }
    match worst {
        Some(code) => Err(code),
        None => Ok(receipts),
    }
}

fn severity(code: DirectItemErrorCode) -> u8 {
    match code {
        DirectItemErrorCode::BlockedUnknown => 2,
        DirectItemErrorCode::StagedRequired => 1,
        _ => 0,
    }
}

/// One original submitted to InlineCommit.
pub(crate) struct Committing<'a> {
    /// Public item identity.
    pub(crate) client_operation_id: &'a str,
    /// Native session identity.
    pub(crate) session_id: &'a str,
}

/// Merges Native's commit reply and refuses originals it did not settle.
pub(crate) fn settle(
    committing: &[Committing<'_>],
    reply: DirectInlineLogicalReply,
    response: &mut DirectUploadResponse,
) {
    for status in reply.sessions {
        merge_status(response, status);
    }
    for error in &reply.errors {
        let identity = committing
            .iter()
            .find(|original| original.session_id == error.item_id)
            .map_or(error.item_id.as_str(), |original| {
                original.client_operation_id
            });
        refuse(response, identity, error.code);
    }
    for original in committing {
        let committed = response.sessions.iter().any(|status| {
            status.intent.client_operation_id == original.client_operation_id
                && status.state == DirectSessionState::Committed
        });
        if !committed
            && !refused(response, original.client_operation_id)
            && !refused(response, original.session_id)
        {
            refuse(
                response,
                original.client_operation_id,
                DirectItemErrorCode::Unavailable,
            );
        }
    }
}

/// Records one refusal unless the identity already has one.
pub(crate) fn refuse(
    response: &mut DirectUploadResponse,
    identity: &str,
    code: DirectItemErrorCode,
) {
    if !refused(response, identity) {
        response.errors.push(DirectItemError {
            item_id: identity.to_owned(),
            code,
        });
    }
}

fn refused(response: &DirectUploadResponse, identity: &str) -> bool {
    response
        .errors
        .iter()
        .any(|error| error.item_id == identity)
}

/// Validates the inline reply shape and encodes it within the inline bound.
///
/// The ordinary reply bound is too small for 256 committed statuses, so the
/// reply keeps the ordinary per-item rules under the inline count and size.
///
/// # Errors
/// Returns an error for an invalid identity, duplicate or excess items, a grant,
/// an invalid status or an encoding that exceeds the inline control bound.
pub(crate) fn encode(response: &DirectUploadResponse) -> Result<Vec<u8>> {
    ensure!(
        valid_direct_digest(&response.operation_id)
            && response.grants.is_empty()
            && response.sessions.len() + response.errors.len() <= MAX_DIRECT_INLINE_ITEMS,
        "direct inline reply shape invalid"
    );

    let mut identities = BTreeSet::new();
    for status in &response.sessions {
        status.validate()?;
        ensure!(
            identities.insert(status.session.session_id.as_str()),
            "direct inline reply duplicates a session"
        );
    }
    identities.clear();
    for error in &response.errors {
        ensure!(
            valid_direct_identity(&error.item_id) && identities.insert(error.item_id.as_str()),
            "direct inline reply error identity invalid"
        );
    }

    Ok(encode_direct_inline_control(response)?)
}
