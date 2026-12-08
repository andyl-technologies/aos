//! Pure authorization of inline guard turns and construction of their receipts.
//!
//! The guard trusts nothing the broker forwards: it re-verifies Native's
//! permission with the storage-work key, binds it to the exact admission,
//! and re-hashes the exact bytes it will write.

use anyhow::{ensure, Result};
use aos_hub_db::direct_upload::*;
use aos_hub_db::storage_work::StorageWorkKey;

use super::InlineTurn;

/// Turn inputs that passed every check before any durable write.
pub(crate) struct Authorized<'a> {
    /// Verified Native permission.
    pub(crate) permission: &'a DirectInlinePermission,
    /// Placement the permission names.
    pub(crate) placement: &'a DirectPlacement,
    /// Exact bytes whose digest and length equal the declaration.
    pub(crate) bytes: Vec<u8>,
}

/// Authenticates a turn's permission and checks its exact bytes.
///
/// # Errors
/// Returns an error for another key, audience or admission, an expired
/// permission or admission, an absent placement, a declaration that is not an
/// inline Visibility pointer, or bytes that differ from the declaration.
pub(crate) fn authorize<'a>(
    turn: &'a InlineTurn,
    native_key: &StorageWorkKey,
    deployment: &str,
    latest_now: u64,
) -> Result<Authorized<'a>> {
    let permission = turn.permission.verify(native_key, deployment, latest_now)?;
    permission.validate_for(&turn.admission)?;
    ensure!(
        latest_now < turn.admission.expires_at.get(),
        "direct guard original admission expired"
    );
    let placement = turn
        .admission
        .placements
        .iter()
        .find(|placement| placement.placement_id == permission.placement_id)
        .ok_or_else(|| anyhow::anyhow!("direct inline placement absent"))?;

    // The shared decoder enforces Visibility, the size limit, canonical
    // base64 and the declared digest and length in one place.
    let object = DirectInlineObject {
        intent: turn.admission.intent.clone(),
        body: turn.body.clone(),
    };
    let bytes = object
        .decoded()
        .map_err(|_| anyhow::anyhow!("direct inline body differs from its declaration"))?;

    Ok(Authorized {
        permission,
        placement,
        bytes,
    })
}

/// Builds and signs the receipt of a positively applied write.
///
/// The receipt names the digest of the turn's own signed permission, so a
/// replay under a re-signed permission receives a receipt for that permission.
///
/// # Errors
/// Returns an error when the receipt would not validate against the admission,
/// or encoding or signing fails.
pub(crate) fn receipt(
    turn: &InlineTurn,
    deployment: &str,
    guard_key: &StorageWorkKey,
    final_etag: String,
    provider_version: Option<String>,
) -> Result<DirectSignedInlineReceipt> {
    let permission = &turn.permission.permission;
    let receipt = DirectInlineReceipt {
        deployment_id: deployment.to_owned(),
        session: permission.session.clone(),
        admission_digest: permission.admission_digest.clone(),
        placement_id: permission.placement_id,
        operation_id: direct_inline_operation_id(&permission.session, permission.placement_id)?,
        permission_digest: turn.permission.digest()?,
        sha256: turn.admission.intent.expected_sha256.clone(),
        byte_size: turn.admission.intent.byte_size,
        final_etag,
        provider_version,
    };
    receipt.validate_for(&turn.admission, deployment)?;
    receipt.sign(guard_key)
}

/// Checks a guard receipt before the broker forwards it to Native.
///
/// # Errors
/// Returns an error for another guard key, admission or permission.
pub(crate) fn accept_receipt(
    signed: &DirectSignedInlineReceipt,
    guard_key: &StorageWorkKey,
    admission: &DirectUploadAdmission,
    permission: &DirectSignedInlinePermission,
    deployment: &str,
) -> Result<()> {
    let receipt = signed.verify(guard_key)?;
    receipt.validate_for(admission, deployment)?;
    ensure!(
        receipt.placement_id == permission.permission.placement_id
            && receipt.permission_digest == permission.digest()?,
        "direct inline receipt names another permission"
    );
    Ok(())
}
