//! Durable inline effect records and their replay decisions.
//!
//! A record is written as `Pending` before the provider write is dispatched
//! and replaced by exactly one terminal state. Terminal states are permanent:
//! a replay of `Applied` re-signs the retained acknowledgement, and a replay of
//! `PreconditionFailed` repeats the definitive refusal, both without provider
//! I/O. Only a pending record may dispatch again.
//!
//! ```json
//! {"version":1,"operationId":"<64 hex>","intentDigest":"<64 hex>","state":{"kind":"applied","finalEtag":"\"…\"","providerVersion":"…"}}
//! ```
//!
//! | Retained record     | Marker            | Decision                        |
//! |---------------------|-------------------|---------------------------------|
//! | absent              | absent or settled | dispatch a fresh write          |
//! | absent              | another unknown   | refuse: prior effect unknown    |
//! | applied             | any               | replay the receipt              |
//! | precondition failed | any               | replay the refusal              |
//! | pending             | absent, settled or this operation | resolve by repeating the write |
//! | pending             | another unknown   | refuse: prior effect unknown    |
//! | different intent    | any               | refuse: original changed        |

use anyhow::{ensure, Result};
use aos_hub_db::direct_upload::*;
use serde::{Deserialize, Serialize};

/// Storage key of the single unresolved inline effect of this physical key.
#[cfg(target_arch = "wasm32")]
pub(crate) const PENDING_MARKER: &str = "direct-guard/inline-pending/v1";

/// Root cause shared with staged effects, so the broker reports `BlockedUnknown`.
pub(crate) const UNKNOWN: &str = "direct guard provider effect remains unknown";

/// Returns the storage key of one inline effect record.
#[cfg(target_arch = "wasm32")]
pub(crate) fn effect_key(operation_id: &str) -> String {
    format!("direct-guard/inline-effect/v1/{operation_id}")
}

/// Retained state of one original's write to one placement.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct InlineEffect {
    /// Record format version.
    pub(crate) version: u32,
    /// Stable operation from `direct_inline_operation_id`.
    pub(crate) operation_id: String,
    /// Digest of every input that determines the provider request.
    pub(crate) intent_digest: String,
    /// Dispatch state.
    pub(crate) state: InlineState,
}

/// Dispatch state of one inline effect.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "kind",
    rename_all = "snake_case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub(crate) enum InlineState {
    /// A write may have been dispatched; its outcome is unknown.
    Pending {},
    /// The provider positively acknowledged the write.
    Applied {
        /// Strong quoted ETag of the written object.
        final_etag: String,
        /// Provider object version.
        provider_version: Option<String>,
    },
    /// The provider definitively refused the condition; nothing was written.
    PreconditionFailed {},
}

/// What the guard does next for one turn.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Decision {
    /// Re-sign the retained acknowledgement without provider I/O.
    Replay {
        /// Retained strong ETag.
        final_etag: String,
        /// Retained provider version.
        provider_version: Option<String>,
    },
    /// Repeat the retained definitive refusal.
    PreconditionFailed,
    /// Repeat the same conditional write to settle a pending record.
    Resolve,
    /// Retain a pending record, then dispatch a fresh write.
    Dispatch,
}

/// Status of the per-key pending marker after reading the record it names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Fence {
    /// No marker is retained.
    Clear,
    /// The marker names a terminal record and may be deleted.
    Settled,
    /// The marker names an unresolved effect of this operation.
    Unknown {
        /// Operation whose write remains unknown.
        operation_id: String,
    },
}

/// Inputs that determine one inline provider request.
///
/// The signed permission's expiry and signature are deliberately absent:
/// Native re-signs the same condition on replay with a fresh deadline, and the
/// replay must select the same record.
#[derive(Serialize)]
struct Intent<'a> {
    deployment_id: &'a str,
    session: &'a DirectSessionRef,
    admission_digest: &'a str,
    placement_id: WireInteger,
    final_key_digest: String,
    condition: &'a DirectInlineCondition,
    sha256: &'a str,
    byte_size: WireInteger,
}

impl InlineEffect {
    /// Builds the pending record that must precede dispatch.
    ///
    /// # Errors
    /// Returns an error for a permission that does not name `admission`, an
    /// absent placement, or an encoding failure.
    pub(crate) fn pending(
        admission: &DirectUploadAdmission,
        permission: &DirectInlinePermission,
    ) -> Result<Self> {
        permission.validate_for(admission)?;
        let placement = admission
            .placements
            .iter()
            .find(|placement| placement.placement_id == permission.placement_id)
            .ok_or_else(|| anyhow::anyhow!("direct inline placement absent"))?;
        let intent = Intent {
            deployment_id: &permission.deployment_id,
            session: &permission.session,
            admission_digest: &permission.admission_digest,
            placement_id: permission.placement_id,
            final_key_digest: direct_destination_key_digest(&placement.final_key)?,
            condition: &permission.condition,
            sha256: &admission.intent.expected_sha256,
            byte_size: admission.intent.byte_size,
        };
        Ok(Self {
            version: 1,
            operation_id: direct_inline_operation_id(&permission.session, permission.placement_id)?,
            intent_digest: crate::direct_upload::journal::digest(&intent)?,
            state: InlineState::Pending {},
        })
    }

    /// Records a positive acknowledgement of this pending effect.
    ///
    /// # Errors
    /// Returns an error unless the record is pending and the ETag is strong.
    pub(crate) fn applied(
        &self,
        final_etag: String,
        provider_version: Option<String>,
    ) -> Result<Self> {
        ensure!(
            self.state == InlineState::Pending {} && valid_direct_etag(&final_etag),
            "direct inline acknowledgement invalid"
        );
        Ok(Self {
            state: InlineState::Applied {
                final_etag,
                provider_version,
            },
            ..self.clone()
        })
    }

    /// Records a definitive refusal of a fresh dispatch.
    ///
    /// Only a first dispatch may record this state. A resolving repeat cannot:
    /// its precondition failure may be caused by its own earlier write.
    ///
    /// # Errors
    /// Returns an error unless the record is pending.
    pub(crate) fn precondition_failed(&self) -> Result<Self> {
        ensure!(
            self.state == InlineState::Pending {},
            "direct inline refusal invalid"
        );
        Ok(Self {
            state: InlineState::PreconditionFailed {},
            ..self.clone()
        })
    }

    /// Reports whether this record no longer fences the physical key.
    pub(crate) fn terminal(&self) -> bool {
        !matches!(self.state, InlineState::Pending {})
    }
}

/// Classifies the pending marker against the record it names.
///
/// A marker is written only after its pending record, so a marker without a
/// record is impossible; it still fails closed as unknown.
pub(crate) fn fence(marker: Option<&str>, record: Option<&InlineEffect>) -> Fence {
    match (marker, record) {
        (None, _) => Fence::Clear,
        (Some(operation), Some(record))
            if record.operation_id == operation && record.terminal() =>
        {
            Fence::Settled
        }
        (Some(operation), _) => Fence::Unknown {
            operation_id: operation.to_owned(),
        },
    }
}

/// Selects the guard action for `expected` given its retained record and fence.
///
/// # Errors
/// Returns an error when the retained record belongs to another intent, or
/// another operation's write on this key remains unknown.
pub(crate) fn decide(
    expected: &InlineEffect,
    retained: Option<&InlineEffect>,
    fence: &Fence,
) -> Result<Decision> {
    let blocked_by_other = matches!(
        fence,
        Fence::Unknown { operation_id } if *operation_id != expected.operation_id
    );
    let Some(retained) = retained else {
        ensure!(!blocked_by_other, UNKNOWN);
        return Ok(Decision::Dispatch);
    };

    ensure!(
        retained.version == expected.version
            && retained.operation_id == expected.operation_id
            && retained.intent_digest == expected.intent_digest,
        "direct inline original changed"
    );
    match &retained.state {
        InlineState::Applied {
            final_etag,
            provider_version,
        } => Ok(Decision::Replay {
            final_etag: final_etag.clone(),
            provider_version: provider_version.clone(),
        }),
        InlineState::PreconditionFailed {} => Ok(Decision::PreconditionFailed),
        InlineState::Pending {} => {
            ensure!(!blocked_by_other, UNKNOWN);
            Ok(Decision::Resolve)
        }
    }
}

/// Destination identity read after a resolving repeat was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Observed {
    /// Strong quoted ETag.
    pub(crate) etag: String,
    /// Provider object version.
    pub(crate) provider_version: Option<String>,
    /// Lowercase hexadecimal provider SHA-256 checksum, when retained.
    pub(crate) sha256: Option<String>,
    /// Stored size.
    pub(crate) byte_size: u64,
}

/// Reports whether a turn must refuse before any journal write or provider
/// request because its provider is not qualified for conditional writes.
///
/// A retained record still settles through the journal, so a write begun
/// while the provider was qualified is never abandoned as unknown.
#[cfg(any(test, target_arch = "wasm32"))]
pub(crate) fn refuses_unqualified(retained: Option<&InlineEffect>, qualified: bool) -> bool {
    retained.is_none() && !qualified
}

/// Provider-neutral result of one dispatched conditional write.
#[cfg(any(test, target_arch = "wasm32"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Written {
    /// The provider positively applied the write and acknowledged this object.
    Applied {
        /// Strong quoted ETag of the written object.
        final_etag: String,
        /// Provider object version, when the provider reports one.
        provider_version: Option<String>,
    },
    /// The provider definitively refused the condition; nothing was written.
    PreconditionFailed,
    /// The write was dispatched but no complete acknowledgement was observed.
    Unknown,
}

/// Settles a pending record whose repeated conditional write was refused.
///
/// The destination is accepted as this effect's write only when the provider
/// retained a SHA-256 checksum and it and the size equal the original's.
/// Otherwise the effect stays unknown and `None` is returned.
///
/// # Errors
/// Returns an error when the record is not pending or the ETag is malformed.
pub(crate) fn resolve_refused(
    pending: &InlineEffect,
    intent: &DirectUploadIntent,
    observed: Option<&Observed>,
) -> Result<Option<InlineEffect>> {
    let Some(observed) = observed else {
        return Ok(None);
    };
    if observed.sha256.as_deref() != Some(intent.expected_sha256.as_str())
        || observed.byte_size != intent.byte_size.get()
    {
        return Ok(None);
    }
    pending
        .applied(observed.etag.clone(), observed.provider_version.clone())
        .map(Some)
}
